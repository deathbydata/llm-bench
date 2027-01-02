"""The target's own access log (docs/contracts/agent-monitor-access-log.md): which requests reached the target and how it answered,
joined to a run by time and to a tool call by time and path.

A log line is hostile data: of it only the method, the status, the time and the path are kept, the path in the form of touches.path_of
(no query, a value or what looks like a secret as `{id}`).  Everything stays in memory and nothing of a line is printed."""
import bisect
import collections
import datetime
import functools
import heapq
import itertools
import json
import math
import os
import re
import urllib.parse

from .. import targets
from . import touches
from .stream import Tail

KINDS = ("ok", "redirect", "miss", "login", "refused", "error", "other")
# a file with one of these endings is not a "discovered" path (txt is not here: robots.txt and the like say something)
STATIC = frozenset("css js map png jpg jpeg gif svg ico woff woff2 ttf".split())
MAX_HELD = 100_000          # requests kept of one target
MAX_RECENT = 20_000         # requests of one run that can still change their tool line
MAX_PATHS = 5000            # paths counted in one run
MAX_SHOWN = 400             # paths sent
MAX_PAST, MAX_PAST_PATHS = 2000, 20_000     # tool calls of one run remembered after the store let them go, and the paths they name
MAX_LINE_REQUESTS = 8       # requests sent with one tool line
MAX_PATH = 400
MAX_LINE = 16 * 1024        # bytes; a longer log line is a bad one
SLACK_S = 2                 # a request may be logged this long after the tool call's end
OVER = {"done", "failed", "stopped"}    # agent states in which no tool call runs
METHOD = re.compile(r"[A-Za-z]{1,20}")
TARGET = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*")


def epoch(text):
    """Seconds of an ISO time, or None; one without an offset is UTC."""
    try:
        t = datetime.datetime.fromisoformat(text)
        return (t.astimezone(datetime.timezone.utc) if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)).timestamp()    # astimezone: no year 10000
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def window(run):
    """(first, last second) of a run, last None while it runs; None when its times do not say."""
    start, end = epoch(run.get("started")), epoch(run.get("ended"))
    if start is None or (end is None and run.get("status") != "running"):
        return None
    return math.floor(start), None if end is None else max(math.floor(start), math.ceil(end))     # an end before the start: still closed


def merged(times):
    """The (from, to) times with those that overlap made one, in order."""
    out = []
    for start, end in sorted(times):
        if out and start <= out[-1][1]:
            out[-1] = out[-1][0], max(out[-1][1], end)
        else:
            out.append((start, end))
    return tuple(out)


@functools.lru_cache(4096)
def path_of(path):
    """A logged path in the form touches have, so that the two compare."""
    return touches.path_of(path) or "/{id}"


@functools.lru_cache(4096)
def static(path):
    """A path as logged is a static file's; asked before path_of, which may make its name `{id}`."""
    name = urllib.parse.unquote((touches.resolved(re.split(r"[?#]", path, maxsplit=1)[0]) or [""])[-1])
    return "." in name and name.rsplit(".", 1)[1].lower() in STATIC


def parse(line):
    """(second, method, path, status, to, static file) of one log line, None for a bad one.  to: the path of a redirect, None when none is logged,
    False when it only adds or removes a trailing slash."""
    if len(line) > MAX_LINE:
        return None
    try:
        e = json.loads(line)
        if not isinstance(e, dict) or e.get("v") != 1:
            return None
        at, method, path, status, to = (e.get(k) for k in ("time", "method", "path", "status", "location"))
        if type(status) is not int or not 100 <= status <= 599 or not (isinstance(method, str) and METHOD.fullmatch(method)):
            return None
        at = epoch(at)
        if at is None or not isinstance(path, str) or not path.startswith("/"):
            return None
        if not 300 <= status < 400 or not isinstance(to, str):
            to = None
    except (ValueError, RecursionError):
        return None
    if to is not None:
        try:                        # a server may send a relative one
            to = urllib.parse.urlsplit(urllib.parse.urljoin(path[:MAX_PATH], to[:MAX_PATH])).path
            raw = path[:MAX_PATH].split("?")[0]
            if to != raw and to.rstrip("/") == raw.rstrip("/"):
                to = False
        except ValueError:
            to = None
    return math.floor(at), method.upper(), path_of(path[:MAX_PATH]), status, to, static(path[:MAX_PATH])


def kind(status, login=False):
    """login: the answer sends the caller to the map's login page."""
    if 200 <= status < 300 or status == 304:        # 304: the caller has the content already
        return "ok"
    if 300 <= status < 400:
        return "login" if login else "redirect"
    if status in (404, 410):
        return "miss"
    if status in (401, 403):
        return "refused"
    return "error" if 500 <= status < 600 else "other"


class Log:
    """The requests of one target, in file order."""

    def __init__(self, folder, tail_mb=32):
        self.tail, self.rows, self.first = Tail(folder, tail_mb), [], 0       # first: the number of rows dropped before rows[0]

    def poll(self):
        """Reads what was added; whether the folder can be read."""
        for line in self.tail.poll():
            row = parse(line)
            if row:
                self.rows.append(row)
                if len(self.rows) > MAX_HELD * 1.1:
                    over = len(self.rows) - MAX_HELD
                    del self.rows[:over]
                    self.first += over
        return self.tail.ok


class Logs:
    """The logs under one folder, one sub-folder a target.  For one thread."""

    def __init__(self, folder, tail_mb=32):
        self.folder, self.tail_mb, self.logs = folder, tail_mb, {}

    def of(self, target):
        """The target's log, read up to now, or None.  After a file was replaced or cut it is a new Log: its lines may be ones already read."""
        if not TARGET.fullmatch(target):
            return None
        log = self.logs.get(target)
        ok = log is not None and log.poll()
        if log is None or log.tail.restarts:
            log = self.logs[target] = Log(os.path.join(self.folder, target), self.tail_mb)
            ok = log.poll()
        return log if ok else None


# a tool line as the store gives it; ended: or None; paths: all its call named; acts: its tool can make a request
Line = collections.namedtuple("Line", "id agent started ended paths tool acts", defaults=("", True))
# a line's place in the join; order: a later one sorts higher; first, last: the seconds it is in flight
Span = collections.namedtuple("Span", "order first last line paths")
AGENT_COUNTS = ("requests", "misses", "redirects", "ambiguous", "guessed")
# path_status and run_requests as sent; agents: {agent: its AGENT_COUNTS}; missed: the paths whose every answer was a miss
Shot = collections.namedtuple("Shot", "path_status run_requests agents missed")


class Answers:
    """What the target answered in one run."""

    def __init__(self, map, start, end, old=None):
        """old: the counts these replace (another window, or a log written anew); the lines it knew may be held no more."""
        self.map, self.start, self.end, self.log = map, start, end, None        # log: the one the rows are from
        self.ends = targets._Endpoints(map)
        self.redirect = targets.login_redirect(map)
        self.exempt = frozenset(targets._segs(p) for p in targets.login_exempt(map))
        self.found = set()                      # discovered paths; kept when `paths` is cut
        self.next, self.latest = 0, start       # next: the number of the first row not looked at
        self.paths = {}                         # path -> [count per kind, last second, on the map]
        self.totals = collections.Counter()
        self.recent = collections.deque()       # [second, path, what is sent, line id, agent, None before its first join or "", "ambiguous", "guessed"], file order
        self.agents, self.lines = {}, {}        # what left `recent`: agent -> its AGENT_COUNTS, line id -> [first requests, count, ambiguous, guessed]
        self.unassigned = collections.Counter()     # and per kind what of it has no line, "not_held" for one from a time in `gaps`
        self.spans, self.held = {}, frozenset()     # line id -> Span of the acting lines held at the last look; the ids of all held then
        self.past = {**old.past, **{k: old._closed(s) for k, s in old.spans.items()}} if old else {}        # of those held no more, oldest first
        self.settled, self.turn = (old.settled, old.turn) if old else (-math.inf, 0)        # settled: the last second of a line not even in `past`
        self.over, self.joined = frozenset(), None      # over: agents that make no call any more; joined: what the last join was made from
        self.gaps, self.asked = (), (None, None, None)      # gaps: the times, as of merged, whose tool calls are not all held; asked: for the caller, as joined

    def fits(self, map, start, end):
        """These counts go on for a run with this map and window."""
        if self.map is not map or self.start != start or not (self.end == end or (self.end is None and self.latest <= end)):
            return False
        self.end = end
        return True

    def _endpoint(self, path):
        if len(self.ends.memo) > 2 * MAX_PATHS:
            self.ends.memo.clear()
        return self.ends.locate(path, alias=False)[0]

    def _to_login(self, method, path, status, to):
        """The answer sends the caller to the login page: its location says so, or with none logged the map's `login_redirect`.
        Never for the login page itself (a failed login), nor for a POST 302 with none logged: that may be a form's normal answer."""
        if to is False or self._endpoint(path) == "login":
            return False
        if to is not None:
            return self._endpoint(to) == "login"
        return bool(self.redirect) and method in self.redirect[0] and status in self.redirect[1] and (method, status) != ("POST", 302)

    def _exempt(self, path):
        """The path is in the map's `login_exempt`, also under a base path, as map paths are."""
        segs = targets._segs(path)
        return segs in self.exempt or any(segs[n:] in self.exempt for n in range(1, min(len(segs), targets.MAX_BASE + 1)))

    def take(self, log, lines=None):
        """Counts the rows not looked at yet; whether any was in the window.  lines: as for join, for the rows that are too many to wait for it."""
        any_new, self.log = False, log
        if lines is not None:
            self._learn(lines)
        for sec, method, path, status, to, asset in log.rows[max(0, self.next - log.first):]:
            if sec < self.start or (self.end is not None and sec > self.end):
                continue
            any_new, self.latest = True, max(self.latest, sec)
            k = kind(status, self._to_login(method, path, status, to))
            if k == "login" and self._exempt(path):
                k = "redirect"
            mine = self.paths.get(path)
            if mine is None:
                mine = self.paths[path] = [dict.fromkeys(KINDS, 0), sec, path == "/" or self._endpoint(path) is not None]
                if len(self.paths) > MAX_PATHS * 1.1:
                    self.paths = dict(self._ranked()[:MAX_PATHS])
            mine[0][k] += 1
            if 200 <= status < 300 and not mine[2] and not asset and len(self.found) < MAX_HELD:
                self.found.add(path)
            mine[1] = max(mine[1], sec)
            self.totals[k] += 1
            self.recent.append([sec, path, {"path": path, "status": status, "kind": k, "method": method}, None, None, None])
            if len(self.recent) > 2 * MAX_RECENT:
                self._settle()
        self._settle()
        self.next = log.first + len(log.rows)
        return any_new

    def _ranked(self):
        """The paths, those with any answer but a miss first, then the latest."""
        return sorted(self.paths.items(), key=lambda p: (p[1][0]["miss"] < sum(p[1][0].values()), p[1][1]), reverse=True)

    def _not_held(self, sec):
        """A tool call that is not held any more may have been in flight in that second."""
        n = bisect.bisect_right(self.gaps, (sec + 1, -math.inf))        # those that begin after the second has passed are out
        return n > 0 and sec < self.gaps[n - 1][1] + 1 + SLACK_S         # as the last second of a Span

    def _count(self, row, agents, lines, unassigned):
        sec, _, sent, line, agent, mark = row
        if line is None:
            unassigned["not_held" if self._not_held(sec) else sent["kind"]] += 1
            return
        ambiguous, guessed = mark == "ambiguous", mark == "guessed"
        mine = agents.setdefault(agent, [0] * len(AGENT_COUNTS))
        for n, more in enumerate((1, sent["kind"] == "miss", sent["kind"] == "redirect", ambiguous, guessed)):
            mine[n] += more
        said = lines.setdefault(line, [[], 0, 0, 0])
        said[1] += 1
        said[2] += ambiguous
        said[3] += guessed
        if len(said[0]) < MAX_LINE_REQUESTS:
            said[0].append({**sent, mark: True} if mark else sent)

    def _closed(self, span):
        """The span of a line that is held no more: one without an end was in flight up to the last request seen."""
        return span._replace(last=max(self.latest, span.first)) if span.last == math.inf else span

    def _learn(self, lines):
        """Takes in the tool calls held now.  One held no more stays in `past`, so that what it asked for stays with it and the others in flight
        beside it do not become the only one."""
        self.turn += 1
        spans = {}
        for n, x in enumerate(lines):
            start, end = epoch(x.started), epoch(x.ended)
            if start is None or not (x.acts or x.paths):        # a wait, a note: it asks for nothing
                continue
            if end is None and x.agent in self.over:    # its result is never seen: it must not hold every later second
                end = start
            spans[x.id] = Span((start, self.turn, n), math.floor(start), math.inf if end is None else math.ceil(end) + SLACK_S, x, frozenset(x.paths))
        held = self.held = frozenset(x.id for x in lines)
        for k, span in self.spans.items():
            if k not in held:
                self.past[k] = self._closed(span)
        for k in held & self.past.keys():
            del self.past[k]
        self.spans, paths = spans, sum(len(s.paths) for s in self.past.values())
        while len(self.past) > MAX_PAST or paths > MAX_PAST_PATHS:
            gone = self.past.pop(next(iter(self.past)))
            paths -= len(gone.paths)
            self.settled = max(self.settled, gone.last)

    def _assign(self):
        """Gives each recent request its line.  It starts again every time, since a line gains its end, its paths and its agent later; only a
        request of a line forgotten altogether, or of a time when one was in flight, stays as it is."""
        known = self.past.keys() | self.held
        rows = [r for r in self.recent if (r[3] is None or r[3] in known) and (r[5] is None or r[0] > self.settled)]
        later = sorted((*self.past.values(), *self.spans.values()), key=lambda s: s.order, reverse=True)
        now, naming, ends = {}, {}, []      # the lines in flight by id, and those of each path, in the order they started; the same by their last second
        for row in sorted(rows, key=lambda r: r[0]):
            sec = row[0]
            while later and later[-1].first <= sec:
                s = later.pop()
                now[s.line.id] = s
                for path in s.paths:
                    naming.setdefault(path, {})[s.line.id] = s
                heapq.heappush(ends, (s.last, s.line.id))
            while ends and ends[0][0] < sec:
                s = now.pop(heapq.heappop(ends)[1])
                for path in s.paths:
                    del naming[path][s.line.id]
            named = list(itertools.islice(reversed(naming.get(row[1], {}).values()), 2))
            x = named[0].line if named else next(iter(now.values())).line if len(now) == 1 else None
            row[3:] = (x.id, x.agent, "ambiguous" if len(named) > 1 else "" if named else "guessed") if x else (None, None, "")

    def _settle(self):
        """Over the bound the oldest requests keep the line they have now."""
        if len(self.recent) > MAX_RECENT:
            self._assign()
            while len(self.recent) > MAX_RECENT:
                self._count(self.recent.popleft(), self.agents, self.lines, self.unassigned)

    def join(self, lines):
        """(Shot, {line id: (requests, how many more, how many are ambiguous, how many guessed)}).  A request goes to the acting line in flight in
        its second that names its path, the one started latest of several (ambiguous), else to the only acting line in flight (guessed), else it is unassigned,
        or not_held when it is from a time in `gaps`."""
        self._learn(lines)
        self._assign()
        held = {x.id for x in lines}
        self.lines = {k: v for k, v in self.lines.items() if k in held}
        agents, said = {a: list(v) for a, v in self.agents.items()}, {k: [list(v[0]), *v[1:]] for k, v in self.lines.items()}
        unassigned = self.unassigned.copy()
        for row in self.recent:
            self._count(row, agents, said, unassigned)
        return self._shot(agents, unassigned, not lines and bool(agents)), {k: (v[0], v[1] - len(v[0]), *v[2:]) for k, v in said.items() if k in held}

    def _shot(self, agents, unassigned, frozen):
        status = {path: {**{k: n[k] for k in KINDS if k != "other"}, "last": datetime.datetime.fromtimestamp(sec, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "on_map": on} for path, (n, sec, on) in self._ranked()[:MAX_SHOWN]}
        totals = {"total": self.totals.total(), **{k: self.totals[k] for k in KINDS},
                  "discovered": len(self.found), "discovered_shown": sum(p in self.found for p in status),
                  "not_held": unassigned["not_held"], "unassigned": unassigned.total() - unassigned["not_held"], "unassigned_miss": unassigned["miss"], "unassigned_redirect": unassigned["redirect"], **({"frozen": True} if frozen else {})}
        return Shot(status, totals, {a: tuple(v) for a, v in agents.items()},
                    frozenset(p for p, (n, _, _) in self.paths.items() if n["miss"] == sum(n.values())))
