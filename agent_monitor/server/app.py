"""The monitor's web server: loopback only, read only (docs/agent-monitor.md)."""
import argparse
import collections
import contextlib
import functools
import http.server
import itertools
import json
import math
import os
import re
import select
import socket
import socketserver
import sys
import threading
import time
import urllib.parse

from .. import __version__, plugins, targets
from ..core import requests, touches
from ..core.stream import NO_CONVERSATION, Store, Tail, clean

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # agent_monitor/
STATIC = os.path.join(HERE, "static")
SHIPPED_MAPS = os.path.dirname(os.path.abspath(targets.__file__))
SETTINGS = os.path.join(HERE, "settings.json")
DEFAULTS = {"port": 8791, "prompt_stream_dir": "", "tail_mb": 32, "max_conversations": 400, "max_calls": 300, "max_mb": 256,
            "strix_runs_dir": "", "target_maps_dir": "", "access_log_dir": "", "grafana_panel_urls": []}
FORBIDDEN_PORTS = {3000, 3001, 4000, 8080, 8081, 8082, 8083, 8090, 8765, 18080, 18181, 18182, 18183}
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2"}
MAX_CLIENTS = 8
PING_S = 15
STALL_S = 300
POLL_S = 1
REST_AFTER_S = 600                      # a run that is over and whose files are this long unchanged is at rest
REST_LOOK_S = 30                        # how often the folder of a run at rest is looked into
# A ping is also filler: small ones would sit in the socket buffers for hours, and a client that stopped reading never show.
PING = b": ping\n" + (b":" + b"." * 1022 + b"\n") * 64 + b"\n"
HELD_RUNS = 8                           # runs whose data is kept parsed
MAX_FILES, MAX_DIRS = 500, 50           # looked at per folder of a run
MAX_CHECK = 20 * 1024 * 1024            # a larger file counts as one that cannot be read
MAX_RETRY_S = 30
MAX_LOST = 1000                         # times remembered of one run's conversations that are forgotten
TOUCH_BATCH = 100                       # finished calls between two looks at who waits for the lock
BUSY_S = 5                              # a request waits this long for a plugin that is being read


def load_settings(path=None):
    """(settings with the defaults filled in, the keys the file holds).  ValueError says what is wrong, never a value."""
    raw = {}
    if path or os.path.exists(SETTINGS):
        try:
            with open(path or SETTINGS, encoding="utf-8-sig") as f:
                raw = json.load(f)
        except OSError as e:
            raise ValueError(f"the settings file cannot be read ({type(e).__name__})") from None
        except (ValueError, RecursionError):
            raise ValueError("the settings file is not valid JSON") from None
        if not isinstance(raw, dict):
            raise ValueError("the settings file is not a JSON object")
    return check_settings(raw)


def check_settings(raw, any_port=False):
    """(the settings `raw` with the defaults filled in, its keys), or ValueError.  any_port: port 0, any free one, is allowed."""
    s = {**DEFAULTS, **raw}
    check_port(s["port"], any_port)
    for k in ("max_conversations", "max_calls"):
        if type(s[k]) is not int or s[k] < 1:
            raise ValueError(f"{k} must be a whole number from 1")
    for k, top in (("tail_mb", 1024), ("max_mb", 65536)):
        if type(s[k]) not in (int, float) or not 0 < s[k] <= top:
            raise ValueError(f"{k} must be a number above 0, at most {top}")
    for k in ["prompt_stream_dir", "target_maps_dir", "access_log_dir", *sorted(runs_settings())]:
        d = s.get(k, "")
        if not isinstance(d, str) or (d and not os.path.isabs(os.path.expanduser(d))):
            raise ValueError(f"{k} must be an absolute path")
        s[k] = os.path.expanduser(d)
    return s, sorted(raw)


def runs_settings(folder=None):
    """The settings keys that name a plugin's run folder."""
    return {p["runs_setting"] for p in plugins.plugins(folder) if not p["error"] and p.get("runs_setting")}


def panel_urls(value):
    """(the usable Grafana addresses, their origins, what was dropped and why, without its value)."""
    if not isinstance(value, list):
        return [], [], ["not a list"] if value else []
    urls, origins, dropped = [], [], []
    for n, url in enumerate(value, 1):
        try:
            if not isinstance(url, str) or re.search(r"[^!-~]", url):
                raise ValueError
            u = urllib.parse.urlsplit(url)
            # the origin goes into a header: only a plain host name or IPv4 address, and no user name or password
            if u.scheme not in ("http", "https") or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(:[0-9]{1,5})?", u.netloc):
                raise ValueError
            origin = f"{u.scheme}://{u.hostname}" + (f":{u.port}" if u.port is not None else "")
        except ValueError:
            dropped.append(f"entry {n}: not an http or https address with a plain host")
            continue
        urls.append(url)
        if origin not in origins:
            origins.append(origin)
    return urls, origins, dropped


def check_port(port, any_port=False):
    if any_port and type(port) is int and port == 0:
        return
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be a whole number from 1 to 65535")
    if port in FORBIDDEN_PORTS:
        raise ValueError(f"port {port} belongs to another service: choose another")


def json_bytes(obj):
    return json.dumps(clean(obj), ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")


def static_path(name, root=STATIC):
    """The file of static/ with this name, or None: no hidden names, no other extensions, nothing outside the folder."""
    if not all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", p) for p in name.split("/")) or os.path.splitext(name)[1] not in TYPES:
        return None
    root = os.path.realpath(root)
    path = os.path.realpath(os.path.join(root, *name.split("/")))
    return path if path.startswith(root + os.sep) and os.path.isfile(path) else None


# ---------------------------------------------------------------- the runs of the plugins

class LiveStore(Store):
    """The stream's store, which also knows each conversation's plugin and agent, and carries the run-state events."""

    def __init__(self, *a, plugins_dir=None, **kw):
        super().__init__(*a, **kw)
        self.plugins_dir = plugins_dir
        self.tried = {}                 # conversation id -> (what was tried, tries, when to try again)
        self.homes = {}                 # conversation id -> (plugin, run id) of its agent
        self.finished = {}              # plugin -> [(span id, the target's addresses to look for, None for all, whether counted before)] not read for touches yet
        self.answers = {}               # tool line id -> (its requests in the target's log, how many more, how many ambiguous, how many guessed)
        self.rows = {}                  # (plugin, run id) -> (what its tool calls were made from, they as lines_of gives them)
        self.lost = {}                  # (plugin, run id or None) -> when tool calls were in flight of the conversations not even in `past`

    def _link(self, c, old):
        super()._link(c, old)
        # an end line read again is no second call; one after a failed attempt's is the retry, whose tool calls were made
        if not c.open and not (old and not old.open and old.info["status"] not in ("unfinished", "error")):
            self._to_read(c)

    def _drop_call(self, conv):
        _counted(conv).discard(conv.calls[0].info["span_id"])
        conv.starts = _starts(conv)         # the calls let go still count, so when they began must stay known
        super()._drop_call(conv)

    def _leaving(self, conv):
        """Its agent goes with it into `past`: it cannot be matched again when it comes back, as its first call is not held then."""
        conv.starts = _starts(conv)
        conv.place = self.agents.pop(conv.id, None), self.homes.pop(conv.id, None)
        self.tried.pop(conv.id, None)
        conv.caller = _caller(conv)

    def _forgotten(self, conv):
        if conv.lost:
            owner = self._owner(conv)
            self.lost[owner] = requests.merged([*self.lost.get(owner, ()), conv.lost])[-MAX_LOST:]

    def _owner(self, conv):
        """(plugin, run id) of a conversation, also of a dropped one; no run id for one that was not matched, nor a plugin for the calls without one."""
        if conv.id == NO_CONVERSATION:      # no run is ever found for them, held or not
            return None, None
        home = self.homes.get(conv.id) if conv.id in self.conversations else conv.place[1]
        return home or (plugins.for_caller(_caller(conv), self.plugins_dir), None)

    def _set_gone(self, span, what):
        old = super()._set_gone(span, what)
        conv = old and (self.past.get(old[1][0]) or self.conversations.get(old[1][0]))
        if conv and conv.began == old[1][1]:        # else `past` would hold the span ids of all its calls, without a bound
            _counted(conv).discard(old[0])
        return old

    def _recall(self, cid):
        conv = super()._recall(cid)
        if conv and None not in conv.place:
            self.agents[cid], self.homes[cid] = conv.place
        return conv

    def _to_read(self, c, where=None):
        home = self.homes.get(c.info["conversation"])
        if home and c.output and c.info["status"] != "error":       # the tool calls of a broken reply were not made
            span, counted = c.info["span_id"], _counted(self.conversations[c.info["conversation"]])
            self.finished.setdefault(home[0], []).append((span, where, where is None and span in counted))
            counted.add(span)

    def homed(self, plugin):
        """The ids of the plugin's runs that a conversation was matched to."""
        with self.changed:
            return {rid for name, rid in self.homes.values() if name == plugin}

    def read_again(self, home, where):
        """The run's target got more addresses: every call held is read for those."""
        with self.changed:
            waiting = {span for span, *_ in self.finished.get(home[0], ())}
            for cid, conv in self.conversations.items():
                if self.homes.get(cid) == home:
                    for c in conv.calls:
                        if c.info["span_id"] not in waiting:
                            self._to_read(c, where)

    def take_finished(self, plugin):
        """[(run id, agent, time, reply, addresses or None, span id, whether its touches were counted before)] of the calls that
        finished since the last time, oldest first.  A log read again from its start brings a retried call's two end lines again."""
        with self.changed:
            out = []
            for span, where, *again in self.finished.pop(plugin, ()):
                c = self.calls.get(span)
                cid = c and c.info["conversation"]
                if cid in self.homes and cid in self.agents:
                    out.append((self.homes[cid][1], self.agents[cid], c.info["end_time"] or c.info["start_time"] or "", c.output, where, span, any(again)))
            return sorted(out, key=lambda t: t[2])

    def run_event(self, name):
        with self.changed:
            self._event("run", None)
            self.events[-1]["run"] = name

    def _shown(self, x):
        out = super()._shown(x)
        out.update({k: v for k, v in (("started", x.time), ("ended", x.ended), ("paths", x.paths)) if v})
        if x.id in self.answers:
            out["requests"], *counts = self.answers[x.id]
            out.update({k: n for k, n in zip(("requests_more", "requests_ambiguous", "requests_guessed"), counts) if n})
        return out

    def add_paths(self, found):
        """found: {(span id, place in its reply): paths}, new or more of them.  Each line that changes is sent again, with an event of its
        conversation; the conversation itself is as it was."""
        with self.changed:
            changed, calls = {}, [self.calls[s] for s in dict.fromkeys(span for span, _ in found) if s in self.calls]
            made = {m.id: m for x in self.lines.values() for m in (x.made,)}       # a line may outlive its call
            made.update((m.id, m) for c in calls for m in c.made)
            for m in made.values():
                new = found.get((m.span, m.place))
                if not new:
                    continue
                every = {*new, *m.paths}
                m.paths = touches.of_join(every)
                if m.conversation in self.conversations:
                    self.conversations[m.conversation].stirred += 1
                x, paths = self.lines.get(m.id), touches.of_line(every)
                if x and paths != (x.paths or []):
                    x.paths = paths
                    self._resize(x)
                    changed.setdefault(x.conversation, []).append(x)
            for c in calls:
                self._weigh(c)
            self._send_again(changed)

    def _send_again(self, changed):
        """changed: {conversation id: its lines that changed}."""
        for cid, lines in changed.items():
            self._event("conversation", cid)
            for x in lines:
                x.seq = self.seq

    def lines_of(self, home):
        """The tool calls of a run's agents, for the join with the target's log: those of every held call, and the lines whose call is let go.
        The same list as before when nothing of them changed."""
        with self.changed:
            convs = [self.conversations[cid] for cid, at in self.homes.items() if at == home and cid in self.conversations]
            now = [(v, v.stirred, self.agents.get(v.id)) for v in convs]
            had = self.rows.get(home)
            if not had or had[0] != now:
                made = {x.id: x.made for x in self.lines.values() if self.homes.get(x.conversation) == home}
                made.update((m.id, m) for v in convs for c in v.calls for m in c.made)
                had = self.rows[home] = now, [requests.Line(m.id, self.agents.get(m.conversation), m.time, m.ended, m.paths, m.tool)
                                              for m in sorted(made.values(), key=lambda m: m.born)]
            return had[1]

    def _unknown(self, conv):
        """(from, to) when tool calls of the conversation were in flight that are not held any more, or None.  Also those held, when no run can be
        found for it any more (see unmatched): its first calls are not held."""
        first = conv.calls[0] if conv.calls else None
        if conv.id in self.homes or not first or not (conv.dropped or first.base):
            return conv.lost
        had = conv.__dict__.get("unknown")
        if not had or had[0] != conv.stirred:
            at = [requests.epoch(t) for c in conv.calls for m in c.made for t in (m.time, m.ended)] + list(conv.lost or ())
            if not conv.dropped:        # one from before the lines read may have been in flight until its first call
                at += [requests.epoch(first.info["start_time"]), self.first_at if self.cut else None]
            at = [t for t in at if t is not None]
            had = conv.unknown = conv.stirred, (min(at), max(at)) if at else None
        return had[1]

    def gaps_of(self, home, start, end):
        """The times, as requests.merged gives them, inside `start` to `end` (None: open) for which tool calls of the run are not held any more, or may
        have been: a conversation of its plugin that no run was found for before its first calls were dropped, and what is from before the first line read."""
        end = math.inf if end is None else end
        with self.changed:
            out = [*self.lost.get(home, ()), *self.lost.get((home[0], None), ())]
            out += [t for d in (self.conversations, self.past) for v in d.values() for t in (self._unknown(v),) if t and self._owner(v) in (home, (home[0], None))]
            if self.cut:
                out.append((-math.inf, math.inf if self.first_at is None else self.first_at))
        return requests.merged((max(a, start), min(b, end)) for a, b in requests.merged(out) if b >= start and a <= end)

    def set_answers(self, home, found):
        """found: {line id: (requests, how many more, ambiguous, guessed)}, all of the run's lines that have any.  Lines that change are sent again."""
        with self.changed:
            changed = {}
            for x in self.lines.values():
                if self.homes.get(x.conversation) == home and found.get(x.id) != self.answers.get(x.id):
                    if x.id in found:
                        self.answers[x.id] = found[x.id]
                    else:
                        del self.answers[x.id]
                    changed.setdefault(x.conversation, []).append(x)
            for gone in self.answers.keys() - self.lines.keys():
                del self.answers[gone]
            self._send_again(changed)

    def state(self, after=0):
        with self.changed:
            out = super().state(after)
            for c in out["conversations"]:
                c["plugin"], c["agent"] = plugins.for_caller(c["caller"], self.plugins_dir), self.agents.get(c["id"])
                home = self.homes.get(c["id"])
                c["run"] = home and {"plugin": home[0], "id": home[1]}
                if not home:            # the page counts it for a run only when it lies in the run's time
                    c["first_start"], c["last_start"] = _starts(self.conversations[c["id"]])
            for k in out["calls"]:
                k["tool_names"] = tool_names(self.calls[k["span_id"]].output)
            return out

    def unmatched(self):
        """[(id, caller, first span, first record, first time, the end of its first user message if that was cut,
        the token counts, and the start, of the first call for which the stream gives both)] of the conversations with no agent yet.
        Calls that ended without counts, or with 0 and 0, failed: the next one may speak for them.  One still running is waited for.
        One whose beginning was not read is left out: a later message may name other agents."""
        with self.changed:
            for d in (self.agents, self.tried, self.homes):
                for cid in [x for x in d if x not in self.conversations]:
                    del d[cid]
            for home in self.rows.keys() - set(self.homes.values()):
                del self.rows[home]
            out = []
            for cid, conv in self.conversations.items():
                first = conv.calls[0] if conv.calls else None
                if cid in self.agents or cid == NO_CONVERSATION or not first or conv.dropped or first.base or first.input is None:
                    continue
                caller = _caller(conv)
                record = {"system": self.defs["system"].get(first.info["system_hash"]), "messages": first.input}
                ended = itertools.takewhile(lambda c: not c.open, conv.calls)
                used = next((c for c in ended if any(_usage(c) or ())), first)
                usage = _usage(used) and dict(zip(("input_tokens", "output_tokens"), _usage(used)))
                out.append((cid, caller, first.info["span_id"], record, first.info["start_time"], first.tail, usage, used.info["start_time"]))
            return out

    def set_agent(self, cid, agent, home):
        with self.changed:
            if cid in self.past:        # dropped while the plugin was asked
                self.past[cid].place = agent, home
            if cid in self.conversations:
                self.agents[cid], self.homes[cid] = agent, home
                for c in self.conversations[cid].calls:
                    self._to_read(c)
                self._event("conversation", cid)        # so that /api/state?after= sends it again
                self.conversations[cid].seq = self.seq
                for x in self.lines.values():
                    if x.conversation == cid:
                        x.seq = self.seq


def _usage(call):
    """(input, output) tokens of a call, or None when the stream does not give both."""
    counts = call.info["input_tokens"], call.info["output_tokens"]
    return counts if all(isinstance(n, int) for n in counts) else None


def _caller(conv):
    """Who made the conversation's calls: the latest that says so, or as it was when it was dropped whole."""
    return next((c.info["caller"] for c in reversed(conv.calls) if c.info["caller"]), conv.__dict__.get("caller"))


def _counted(conv):
    """The span ids of the conversation's calls that were given to be read for touches."""
    return conv.__dict__.setdefault("counted", set())


def _starts(conv):
    """The start times of the conversation's earliest and latest call, those let go included; None and None when one is not known."""
    times = [c.info["start_time"] for c in conv.calls] + list(conv.starts if conv.dropped else ())
    at = [(requests.epoch(t), t) for t in times]
    if not at or any(e is None for e, _ in at):
        return None, None
    return min(at)[1], max(at)[1]


def tool_names(output):
    parts = [p for m in output or () if isinstance(m, dict) and isinstance(m.get("parts"), list) for p in m["parts"]]
    return [p["name"][:300] for p in parts if isinstance(p, dict) and p.get("type") == "tool_call" and isinstance(p.get("name"), str)]


def _stat(path):
    try:
        st = os.stat(path, follow_symlinks=False)
        return st.st_size, st.st_mtime_ns
    except OSError:
        return None


def _is_link(entry):
    """A link or junction could lead out of the run folder."""
    return entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction())       # Python 3.12


def _files(folder):
    """{relative name: (size, mtime)} of a run folder's files and those one level down.  Logs are left out: they change all the time."""
    out = {}

    def scan(path, prefix):
        try:
            with os.scandir(path) as it:
                entries = [e for e in itertools.islice(it, MAX_FILES) if not _is_link(e)]
        except OSError:
            return []
        out.update({prefix + e.name: _stat(e.path) for e in entries if e.is_file() and not e.name.endswith(".log")})
        return sorted((e.name, e.path) for e in entries if e.is_dir())[:MAX_DIRS]

    for name, path in scan(folder, ""):
        scan(path, name + "/")
    return out


def _rests(files, changed, clock):
    """No file of the run folder was written, or seen to change, for REST_AFTER_S.  changed: when a change was last seen."""
    if not isinstance(files, dict) or (changed is not None and clock - changed < REST_AFTER_S):
        return False
    before = (time.time() - REST_AFTER_S) * 1e9
    return all(sig is not None and sig[1] <= before for sig in files.values())


def _parses(path):
    """Not so: half-written, or larger or deeper than an adapter reads."""
    try:
        if os.path.getsize(path) > MAX_CHECK:
            return False
        with open(path, "rb") as f:
            json.loads(f.read().decode("utf-8-sig"))
        return True
    except (OSError, ValueError, RecursionError):
        return False


def _keep_good(old, new):
    """The new value while a file is half-written: what is empty in it stays as it was."""
    if isinstance(old, dict) and isinstance(new, dict):
        return {k: new.get(k) or old.get(k) for k in {**old, **new}}
    return new or old


def with_touches(surface, touched, missed=(), map=None):
    """The surface Strix or another framework recorded, with the touches added: nothing recorded is changed.  A touch is on the recorded
    point whose label names the same path, the worst when there are several, else on a point of its own.  `path_points`: which point each touched path is on.
    missed: paths the target's log only has misses for: they are not there, so touching them is no touch.
    map: the run's target map, if any.  A path with a placeholder `{id}` that is on none of its endpoints gets no point: nobody knows what was asked for."""
    points, own, ids = targets._rows(surface.get("points")), {}, set()
    key = lambda segs: tuple("{" if s[0] in "{:<" else s for s in segs)
    for p in sorted(points, key=lambda p: -targets.RANK.get(targets._text(p.get("state")), 0)):
        if isinstance(p.get("id"), str):
            ids.add(p["id"])
            for segs, whole, _ in targets._paths(p.get("label"))[0]:
                if whole:
                    own.setdefault(key(segs), p["id"])
    new, links, on, ends = [], {}, {}, None
    for path, by in touched.paths.items():
        if path in missed:
            continue
        pid = path if path in ids else own.get(key(targets._segs(path)), path)
        if pid == path and path not in ids:
            if map and "{id}" in path.split("/"):
                ends = ends or targets._Endpoints(map)
                if ends.locate(path, alias=False)[0] is None:
                    continue
            new.append({"id": path, "label": path, "state": "untested", "inferred": True})
        on[path] = pid
        for agent, (at, count, tool) in by.items():
            had = links.get((agent, pid))
            if had:                     # two paths on one recorded point
                count += had["count"]
                at, tool = max((had["time"], had["tool"]), (at, tool))
            links[agent, pid] = {"agent": agent, "point": pid, "recorded": False, "time": at, "count": count, "tool": tool}
    return {**surface, "points": [*surface["points"], *new], "links": [*surface["links"], *links.values()], "touches_dropped": touched.dropped,
            "path_points": on}


class Busy(Exception):
    """The plugin is still being read: its folder is slow or its adapter hangs."""


class Runs:
    """The run state of one plugin, read through its adapter and polled by size and mtime.  Thread-safe.
    The lock is held while files are read, so each plugin has its own.  Lock order: this lock, then the store's."""

    def __init__(self, store, settings, plugins_dir, only, maps=None):
        self.store, self.folder, self.maps = store, plugins_dir, maps
        self.lock = threading.RLock()
        self.plugins = {p["name"]: p for p in plugins.plugins(plugins_dir) if p["name"] == only}
        self.roots = {n: settings.get(p.get("runs_setting") or "") or "" for n, p in self.plugins.items()}
        self.runs = {n: [] for n in self.plugins}
        self.seen = {}                  # plugin -> {name in the run folder: its files}, as of before they were read
        self.held = collections.OrderedDict()       # (plugin, run id) -> {capability: (value, its JSON)}
        self.checked = {}               # path -> (size and mtime, does it parse)
        self.version = 0
        self.looked = {}                # plugin -> {folder: (its own size and time, when looked into, when seen to change)}
        self.rested = set()             # (plugin, folder) the last poll did not look into
        self.early = set()              # (plugin, run id) read for a request while its folder was not looked into
        self.touched = {}               # run id -> its touches; only the watcher changes them
        self.where = {}                 # run id -> the addresses of its target, all it ever had
        self.hosts = {}                 # run id -> (what it was made from, its target map or None)
        self.answers = {}               # run id -> what the target's log says of it; only the access log's thread uses them
        self.answered = {}              # run id -> the requests.Shot of that, as sent
        self.merged = {}                # (plugin, run id) -> (what was read, the touches' version, all together, the log's Shot, the target map)

    @contextlib.contextmanager
    def _asked(self):
        """The lock for a request.  It gives up in time, so that a hanging adapter does not collect request threads."""
        if not self.lock.acquire(timeout=BUSY_S):
            raise Busy
        try:
            yield
        finally:
            self.lock.release()

    def poll(self):
        with self.lock:
            for name in self.plugins:
                self._poll(name)

    def _poll(self, name):
        root = self.roots[name]
        if not root:
            return
        old, now = self.seen.get(name), {}
        had, looked, clock = self.looked.get(name, {}), {}, time.monotonic()
        running = {self._entry(r) for r in self.runs[name] if r.get("status") == "running"}
        over = {self._entry(r) for r in self.runs[name]} - running
        self.rested -= {k for k in self.rested if k[0] == name}
        try:
            with os.scandir(root) as it:
                for e in it:
                    if _is_link(e):
                        continue
                    if not e.is_dir():
                        now[e.name] = _stat(e.path)
                        continue
                    try:
                        st = e.stat(follow_symlinks=False)
                        own = st.st_size, st.st_mtime_ns
                    except OSError:
                        own = None
                    was, at, changed = had.get(e.name, (None, 0, None))
                    files = (old or {}).get(e.name)
                    if e.name in over and own is not None and own == was and clock - at < REST_LOOK_S and _rests(files, changed, clock):
                        now[e.name], looked[e.name] = files, had[e.name]
                        self.rested.add((name, e.name))
                        continue
                    now[e.name] = _files(e.path)
                    if old is not None and (files != now[e.name] or own != was):
                        changed = clock
                    looked[e.name] = own, clock, changed
        except OSError:                 # not there: no runs
            now = {}
        self.looked[name] = looked
        if now == old:
            return
        self.version += 1
        before, listed = self.runs[name], {}
        for r in plugins.call(name, "runs", root, folder=self.folder) or ():
            if isinstance(r, dict) and isinstance(r.get("id"), str):
                listed.setdefault(r["id"], r)
        runs = list(listed.values())
        for at, r in enumerate(before):         # a run whose file is half-written is still a run
            d = self._entry(r)
            if r["id"] not in listed and isinstance(now.get(d), dict) and self._unsteady(os.path.join(root, d), now[d]):
                runs.insert(at, r)
        self.runs[name], self.seen[name] = runs, now
        was = {r["id"]: json_bytes(r) for r in before}
        for r in runs:
            key, d = (name, r["id"]), self._entry(r)
            if old is not None and was.get(r["id"]) != json_bytes(r):
                self.store.run_event(f"{name}/{r['id']}/runs")
            if d in now and old is not None and old.get(d) == now[d]:
                continue
            if key in self.held:
                self._load(name, r, key in self.early)
                self.early.discard(key)
            elif r["id"] in was:                # not held, so not compared: any of it may have changed
                for cap in self.plugins[name]["capabilities"]:
                    self.store.run_event(f"{name}/{r['id']}/{cap}")
        for gone in was.keys() - {r["id"] for r in runs}:
            self.held.pop((name, gone), None)
            self.store.run_event(f"{name}/{gone}/runs")

    @staticmethod
    def _entry(run):
        """The run's name in the run folder.  An adapter may keep the path as an attribute; else it is the id."""
        folder = getattr(run, "folder", None)
        return os.path.basename(folder) if isinstance(folder, str) else run["id"]

    def _unsteady(self, folder, files):
        """One of these files is half-written, or changed since `files` was taken."""
        bad = False
        for rel, sig in files.items():
            if rel.endswith((".json", ".sarif")):
                path = os.path.join(folder, *rel.split("/"))
                if self.checked.get(path, (None,))[0] != sig:
                    if len(self.checked) > 10000:
                        self.checked.clear()
                    self.checked[path] = (sig, _parses(path))
                bad = bad or not self.checked[path][1]
        return bad or _files(folder) != files

    def _load(self, name, run, tell=False):
        """Reads every capability of a run; an event for each that changed, with `tell` for every one."""
        key, d = (name, run["id"]), self._entry(run)
        files = self.seen[name].get(d)
        had = self.held.get(key, {})
        caps = {c: plugins.call(name, c, run, folder=self.folder) for c in self.plugins[name]["capabilities"]}
        if had and isinstance(files, dict) and self._unsteady(os.path.join(self.roots[name], d), files):
            caps = {c: _keep_good(had[c][0], v) for c, v in caps.items()}
        self.held[key] = {c: (v, json_bytes(v)) for c, v in caps.items()}
        for c, (_, text) in self.held[key].items():
            if tell or had and had[c][1] != text:
                self.store.run_event(f"{name}/{run['id']}/{c}")

    def list(self, name):
        """The runs of a plugin, newest first; None for no such plugin."""
        with self._asked():
            if name not in self.plugins:
                return None
            if name not in self.seen:
                self._poll(name)
            return self.runs[name]

    def get(self, name, rid):
        """(run, {capability: (value, JSON)}) or None.  The id is only compared with those the adapter listed."""
        with self._asked():
            run = next((r for r in self.list(name) or () if r["id"] == rid), None)
            if run is None:
                return None
            key = (name, rid)
            if key not in self.held:
                self._load(name, run)
                if (name, self._entry(run)) in self.rested:     # it may be newer than a page has: the next look must tell
                    self.early.add(key)
            self.held.move_to_end(key)
            while len(self.held) > HELD_RUNS:
                self.held.popitem(last=False)
            return run, self._with_touches(key, run)

    def _with_touches(self, key, run):
        caps, touched, shot = self.held[key], self.touched.get(key[1]), self.answered.get(key[1])
        if not (touched and touched.paths) and not shot:
            return caps
        had = self.merged.pop(key, None)
        version = touched.version if touched else 0
        own = self._pick(run, caps, self.maps.load()) if self.maps else None
        if not (had and had[0] is caps and had[1] == version and had[3] is shot and had[4] is own):
            surface, new = caps["surface"][0], dict(caps)
            if touched and touched.paths:
                surface = with_touches(surface, touched, shot.missed if shot else (), own)
            if shot:
                surface = {**surface, "path_status": shot.path_status, "run_requests": shot.run_requests}
                if "tree" in caps:
                    tree = caps["tree"][0]
                    tree = {**tree, "agents": [{**a, **dict(zip(requests.AGENT_COUNTS, shot.agents.get(targets._text(a.get("id")), (0,) * len(requests.AGENT_COUNTS))))}
                                               for a in targets._rows(tree.get("agents"))]}
                    new["tree"] = tree, json_bytes(tree)
            new["surface"] = surface, json_bytes(surface)
            had = caps, version, new, shot, own
        self.merged[key] = had
        while len(self.merged) > HELD_RUNS:
            del self.merged[next(iter(self.merged))]
        return had[2]

    def _map_hosts(self, name, run):
        """The `hosts` of the run's target map: other names of its target.  A map is looked for only when one has any."""
        maps = self.maps.load() if self.maps else ({}, [])
        if not any(m["match"].get("hosts") for m in maps[0].values()):
            return []
        found = self._own_map(name, run, maps)
        return found["match"].get("hosts", []) if found else []

    def _own_map(self, name, run, maps):
        """The target map that fits the run by itself, or None."""
        with self.lock:
            had, caps = self.hosts.get(run["id"]), self.held.get((name, run["id"]))
            if had and had[0][0] is maps and had[0][2] == run and (caps is None or caps is had[0][1]):      # not held: nobody looks at the run
                return had[1]
            self.get(name, run["id"])
            return self._pick(run, self.held[name, run["id"]], maps)

    def _pick(self, run, caps, maps):
        """The target map for what was read of the run, looked for again only when that, the run or a map changed."""
        had = self.hosts.get(run["id"])
        if not (had and had[0][0] is maps and had[0][1] is caps and had[0][2] == run):
            had = self.hosts[run["id"]] = (maps, caps, dict(run)), targets.pick(maps[0], run, caps["surface"][0]["points"])
        return had[1]

    def touch(self):
        """Reads the calls that finished since the last time for touches.  Its cost is that of those calls."""
        for name in self.plugins:
            if "surface" not in self.plugins[name]["capabilities"]:
                self.store.take_finished(name)
                continue
            addresses, reshape = plugins.hook(name, "addresses", self.folder), plugins.hook(name, "touch_args", self.folder)
            with self.lock:
                runs, homed = {r["id"]: r for r in self.runs[name]}, self.store.homed(name)
                for d in (self.touched, self.where, self.hosts):
                    for rid in d.keys() - homed - runs.keys():
                        del d[rid]
            for rid in homed & runs.keys():
                run, had = runs[rid], self.where.get(rid)
                now = touches.site([run.get("target"), *(addresses and addresses(run) or ())], self._map_hosts(name, run))
                self.where[rid] = now | (had or frozenset())
                if had is not None and now - had:
                    self.store.read_again((name, rid), now - had)
            calls = self.store.take_finished(name)
            for at in range(0, len(calls), TOUCH_BATCH):
                found, named = {}, {}
                for rid, agent, when, output, where, span, again in calls[at:at + TOUCH_BATCH]:
                    try:
                        hit = touches.of_call(output, self.where.get(rid, ()) if where is None else where, reshape)
                    except Exception:           # one call's text must not cost the others theirs
                        continue
                    if hit and not again:       # its lines are new and need their paths all the same
                        found.setdefault(rid, []).append((agent, when, hit))
                    for _, paths, place in hit:
                        named.setdefault((span, place), set()).update(paths)
                with self.lock:
                    for rid, rows in found.items():
                        touched = self.touched.setdefault(rid, touches.Touched())
                        for row in rows:
                            touched.add(*row)
                        touched.trim()
                for rid in found:
                    self.store.run_event(f"{name}/{rid}/surface")
                if named:
                    self.store.add_paths(named)

    def answer(self, logs):
        """Joins what the targets' access logs gained to the runs matched or looked at."""
        for name in self.plugins:
            if "surface" not in self.plugins[name]["capabilities"]:
                continue
            with self.lock:
                runs = {r["id"]: r for r in self.runs[name]}
                asked = (self.store.homed(name) | {rid for _, rid in self.held}) & runs.keys()
                for d in (self.answers, self.answered):
                    for rid in d.keys() - runs.keys():
                        del d[rid]
            for rid in asked:
                self._answer(name, runs[rid], logs)

    def _answer(self, name, run, logs):
        rid, span = run["id"], requests.window(run)
        found = self._own_map(name, run, self.maps.load()) if self.maps and span else None
        log = logs.of(found["name"]) if found else None
        if log is None:
            if rid in self.answers:         # kept for the lines it knows, should the log come back
                self.answers[rid].joined = None
            self._show_answers(name, rid, None, {})
            return
        mine = self.answers.get(rid)
        if mine is None or mine.log is not log or not mine.fits(found, *span):
            mine = self.answers[rid] = requests.Answers(found, *span, old=mine)
        with self.lock:
            caps = self.held.get((name, rid))
            if caps and "tree" in caps:             # not held: as it was last known
                mine.over = frozenset(targets._text(a.get("id")) for a in targets._rows(caps["tree"][0].get("agents")) if a.get("status") in requests.OVER)
        rows, acts = self.store.lines_of((name, rid)), plugins.hook(name, "touch_args", self.folder)
        mine.gaps = self.store.gaps_of((name, rid), *span)
        can = acts and {tool: acts(tool, {}) is not None for tool in {x.tool for x in rows}}       # by its name alone, so at once: a line's paths are read a little later
        if mine.asked[0] is not rows or mine.asked[1] != can:
            mine.asked = rows, can, [x._replace(acts=can[x.tool]) for x in rows] if acts else rows
        lines = mine.asked[2]
        now = lines, mine.gaps, mine.over
        fresh = mine.take(log, lines if mine.joined != now else None)
        if fresh or mine.joined != now:
            mine.joined = now
            self._show_answers(name, rid, *mine.join(lines))

    def _show_answers(self, name, rid, shot, lines):
        with self.lock:
            had = self.answered.get(rid)
            if shot == had:
                changed = ()
            else:
                changed = ("surface",) if had and shot and had.agents == shot.agents else ("surface", "tree")
                if shot:
                    self.answered[rid] = shot
                else:
                    del self.answered[rid]
        for cap in changed:
            if cap in self.plugins[name]["capabilities"]:
                self.store.run_event(f"{name}/{rid}/{cap}")
        self.store.set_answers((name, rid), lines)

    def match(self):
        """Asks the plugins which agent each conversation without one belongs to; again when their runs change, ever less often,
        and at once when its first call or the first token counts do."""
        now = time.monotonic()
        for cid, caller, span, record, first_time, tail, usage, used_at in self.store.unmatched():
            name = plugins.for_caller(caller, self.folder)
            what, tries, at = self.store.tried.get(cid, (None, 0, 0))
            if what and what[:3] != (span, usage, name):
                what, tries, at = None, 0, 0
            with self.lock:
                if not self.runs.get(name) or what == (span, usage, name, self.version) or now < at:
                    continue
                with self.store.changed:        # the other plugins' threads go through it
                    self.store.tried[cid] = ((span, usage, name, self.version), tries + 1, now + min(MAX_RETRY_S, 2 ** min(tries, 10)))
                conversation = {"id": cid, "caller": caller, "first_record": record, "first_time": first_time}
                if tail is not None:
                    conversation["first_user_tail"] = tail
                if usage is not None:
                    conversation["first_usage"] = dict(usage)      # its own: `tried` holds the other
                    if used_at != first_time:                      # the counts are of a later call
                        conversation["first_usage_time"] = used_at
                agent, rid = next(((a, r["id"]) for r in self.runs[name] for a in [plugins.call(name, "match", r, conversation, folder=self.folder)]
                                   if isinstance(a, str)), (None, None))
            if agent is not None:
                self.store.set_agent(cid, agent, (name, rid))


class Maps:
    """The shipped and local target maps, loaded again when a file changes."""

    def __init__(self, local, shipped=SHIPPED_MAPS):
        self.folders, self.lock, self.sig, self.loaded = (shipped, local or None), threading.Lock(), None, ({}, [])

    def load(self):
        with self.lock:
            sig = []
            for folder in filter(None, self.folders):
                try:
                    sig.append([(n, _stat(os.path.join(folder, n))) for n in sorted(os.listdir(folder)) if n.lower().endswith(".json")])
                except OSError:
                    sig.append(None)
            if sig != self.sig:
                maps, errors = targets.load_all(*self.folders)
                if self.folders[1] and sig[1] is None:          # its error names the folder, a settings value
                    errors[-1] = {**errors[-1], "file": "target_maps_dir"}
                self.sig, self.loaded = sig, (maps, errors)
            return self.loaded


# ---------------------------------------------------------------- the server

class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "agent-monitor"
    sys_version = ""
    timeout = 30

    def log_message(self, *args):       # paths hold conversation ids: nothing is logged
        pass

    def __getattr__(self, name):        # every method comes here, so that an unknown one gets the same checks
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    def _head(self, code, ctype, length=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        if code == 405:
            self.send_header("Allow", "GET, HEAD")
        self.send_header("Content-Security-Policy", self.server.app.csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _send(self, code, body, ctype="application/json"):
        body = body if isinstance(body, bytes) else json_bytes(body)
        self._head(code, ctype, len(body))
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):     # http.server's own refusals of a malformed request
        self.close_connection = True
        self._send(int(code), {"error": "bad request"})

    def _host_ok(self):
        hosts = self.headers.get_all("Host") or []
        port = self.server.server_address[1]
        return len(hosts) == 1 and hosts[0].strip().lower() in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _refuse(self, code, text):
        try:                            # an unread body would reset the connection before the reply is read
            self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20) if self.headers.get("Content-Length", "0").isdecimal() else 0)
        except (OSError, ValueError):
            pass
        self._send(code, {"error": text})

    def _handle(self):
        if self.request_version == "HTTP/0.9":      # it has no headers, in the request or the reply
            self.request_version = "HTTP/1.0"
            return self.send_error(400)
        try:
            if not self._host_ok():
                return self._refuse(403, "wrong Host")
            if self.command not in ("GET", "HEAD"):
                return self._refuse(405, "GET and HEAD only")
            self._route()
        except Busy:
            self._send(503, {"error": "the plugin is busy"})
        except OSError:                 # the client went away
            self.close_connection = True

    def _route(self):
        path, _, query = self.path.partition("?")
        app = self.server.app
        args = {k: v[-1] for k, v in urllib.parse.parse_qs(query).items()}
        if path == "/" or path.startswith("/static/"):
            f = static_path("index.html" if path == "/" else urllib.parse.unquote(path[len("/static/"):]), app.static)
            if f:
                with open(f, "rb") as h:
                    return self._send(200, h.read(), TYPES[os.path.splitext(f)[1]])
        elif path == "/api/info":
            return self._send(200, app.info())
        elif path == "/api/state":
            after = args.get("after", "0")
            if not re.fullmatch(r"[0-9]{1,16}", after):
                return self._send(400, {"error": "after must be a sequence number"})
            return self._send(200, {**app.store.state(int(after)), "stream": app.stream_health()})
        elif path.startswith("/api/conversation/"):
            c = app.store.conversation(urllib.parse.unquote(path[len("/api/conversation/"):]))
            if c is not None:
                return self._send(200, c)
        elif path == "/api/events":
            return self._events(app)
        elif path == "/api/plugins":
            return self._send(200, {"plugins": plugins.plugins(app.store.plugins_dir)})
        elif path == "/api/runs":
            name = args.get("plugin")
            if name in app.runs:
                return self._send(200, {"runs": app.runs[name].list(name)})
        elif path.startswith("/api/run/"):
            parts = [urllib.parse.unquote(p) for p in path[len("/api/run/"):].split("/")]
            found = app.run(*parts[:2]) if len(parts) == 3 else None
            if found and parts[2] in found[1]:
                return self._send(200, found[1][parts[2]][1])
        elif path == "/api/map":
            found = app.run(args.get("plugin"), args.get("run"))
            if found:
                return self._send(200, app.map(args["plugin"], *found, args.get("map")))
        elif path.startswith("/api/plugin/"):
            name, _, file = path[len("/api/plugin/"):].partition("/")
            if name in app.runs and file in ("theme.css", "view.js"):
                f = static_path(file, os.path.join(app.store.plugins_dir or os.path.dirname(plugins.__file__), name))
                if f:
                    with open(f, "rb") as h:
                        return self._send(200, h.read(), TYPES[os.path.splitext(f)[1]])
        self._send(404, {"error": "not found"})

    def _events(self, app):
        if self.command == "HEAD":
            return self._head(200, "text/event-stream; charset=utf-8")
        if not app.clients.acquire(blocking=False):
            return self._send(503, {"error": "too many event clients"})
        try:
            last = (self.headers.get("Last-Event-ID") or "").strip()
            after = int(last) if re.fullmatch(r"[0-9]{1,16}", last) else app.store.seq
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)      # so that a client that stopped reading shows soon
            self.connection.settimeout(app.stall_s)     # a write that waits this long: the client is not reading
            self._head(200, "text/event-stream; charset=utf-8")
            self.close_connection = True
            pinged = time.monotonic()
            while not app.stopping.is_set() and not self._gone():
                events, reset, seq = app.store.wait(after, min(1, app.ping_s))
                out = b""
                if reset:               # the changes since `after` are no longer all held: load /api/state again
                    out, after = f"event: reset\nid: {seq}\ndata: {{\"seq\":{seq}}}\n\n".encode(), seq
                elif events:
                    out = b"".join(b"id: %d\ndata: %s\n\n" % (e["seq"], json_bytes(e)) for e in events)
                    after = events[-1]["seq"]
                if time.monotonic() - pinged >= app.ping_s:         # also between events: a few of them fill no buffer
                    out += PING
                    pinged = time.monotonic()
                if out:
                    self.wfile.write(out)
        finally:
            app.clients.release()

    def _gone(self):
        """The client closed its end.  Without this a reloaded page would hold its slot until the next ping."""
        try:
            return bool(select.select([self.connection], [], [], 0)[0]) and self.connection.recv(1, socket.MSG_PEEK) == b""
        except (OSError, ValueError):
            return True


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = os.name != "nt"       # on Windows it would let two programs share the port
    allow_reuse_port = False

    def server_bind(self):
        if self.server_address[0] != "127.0.0.1":
            raise ValueError("the monitor serves 127.0.0.1 only")
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)        # http.server's own looks the host name up
        self.server_name, self.server_port = self.server_address

    def handle_error(self, request, client_address):
        print(f"agent_monitor: a request failed ({type(sys.exc_info()[1]).__name__})", file=sys.stderr)


class App:
    """One store, its watcher thread and its server on 127.0.0.1."""

    def __init__(self, settings, keys=(), static=STATIC, ping_s=PING_S, stall_s=STALL_S, poll_s=POLL_S,
                 plugins_dir=None, any_port=False, frame_ancestors=None):
        check_port(settings["port"], any_port)
        self.keys, self.static, self.ping_s, self.stall_s, self.poll_s = list(keys), static, ping_s, stall_s, poll_s
        self.store = LiveStore(settings["max_conversations"], settings["max_calls"], max_bytes=int(settings["max_mb"] * 1024 * 1024),
                               plugins_dir=plugins_dir)
        self.maps = Maps(settings.get("target_maps_dir"))
        self.runs = {p["name"]: Runs(self.store, settings, plugins_dir, p["name"], self.maps) for p in plugins.plugins(plugins_dir) if not p["error"]}
        self.mapped, self.map_lock = {}, threading.Lock()       # (plugin, run id, pinned map) -> (what it was made from, its JSON)
        self.present = {k: k in self.keys and settings.get(k) not in ("", [], None)
                        for k in sorted({*DEFAULTS, *runs_settings(plugins_dir), *self.keys})}
        self.panels, origins, self.panels_dropped = panel_urls(settings.get("grafana_panel_urls"))
        self.csp = "default-src 'self'" + ("; frame-src " + " ".join(origins) if origins else "")
        if frame_ancestors:             # who may show the page in a frame (embed.py)
            self.csp += "; frame-ancestors " + frame_ancestors
        d = settings["prompt_stream_dir"]
        self.tail = Tail(d, settings["tail_mb"]) if d else None
        d = settings.get("access_log_dir")
        self.logs = requests.Logs(d, settings["tail_mb"]) if d else None
        self.clients = threading.BoundedSemaphore(MAX_CLIENTS)
        self.stopping = threading.Event()
        self.loaded = threading.Event()         # the stream's first load is done
        self.server = Server(("127.0.0.1", settings["port"]), Handler)
        self.server.app = self

    def stream_state(self):
        return "not set" if self.tail is None else "ok" if self.tail.ok else "folder not found"

    def stream_health(self):
        """For /api/state: whether the feed is alive.  The age is that of the newest line: a log read late was last written earlier."""
        at = self.store.last_line
        return {"state": self.stream_state(), "readable": bool(self.tail and self.tail.ok),
                "last_line_age_s": None if at is None else max(0, int(self.store.clock() - at)), "bad_lines": self.store.bad}

    def info(self):
        return {"version": __version__, "settings": self.keys, "settings_present": self.present, "stream": self.stream_state(),
                "bad_lines": self.store.bad, "grafana_panel_urls": self.panels, "grafana_panel_urls_dropped": self.panels_dropped,
                "target_map_errors": self.maps.load()[1]}

    def run(self, plugin, rid):
        return self.runs[plugin].get(plugin, rid) if plugin in self.runs else None

    def map(self, plugin, run, caps, pinned=None):
        """The annotated target map of a run as JSON, null when no map fits.  Made again only when the run or a map changed."""
        loaded, key = self.maps.load(), (plugin, run["id"], pinned)
        if pinned and pinned not in loaded[0]:
            return b"null"
        with self.map_lock:
            had = self.mapped.pop(key, None)
            if not (had and had[0] is caps and had[1] is loaded and had[2] == run):
                had = caps, loaded, run, json_bytes(self._map(loaded[0], run, caps, pinned))
            self.mapped[key] = had
            while len(self.mapped) > HELD_RUNS:
                del self.mapped[next(iter(self.mapped))]
            return had[3]

    @staticmethod
    def _map(maps, run, caps, pinned):
        surface, findings = (caps[c][0] if c in caps else plugins.EMPTY[c] for c in ("surface", "findings"))
        recorded = [p for p in targets._rows(surface["points"]) if p.get("inferred") is not True]
        found = targets.pick(maps, run, recorded, pinned)       # a path an agent only tried says little about what the target is
        if not found:
            return found
        out = targets.apply(found, surface["points"], surface["links"], findings, run.get("status") != "running")
        tested = {targets._text(p.get("id")) for p in recorded if p.get("state") in targets.RANK and p["state"] != "untested"}
        tested |= {targets._text(x.get("point")) for x in targets._rows(surface["links"]) if x.get("recorded") is not False}
        figures = out["figures"]
        figures["endpoints_recorded"] = sum(not tested.isdisjoint(e["points"]) for e in out["endpoints"])
        figures["endpoints_inferred"] = figures["endpoints_touched"] - figures["endpoints_recorded"]
        return out

    def watch(self, *steps):
        failed = {}
        while not self.stopping.is_set():
            for what, step in steps:
                try:
                    step()
                except Exception as e:      # the watcher must outlive any one line or file; its text is not printed
                    if failed.get(what) != type(e):
                        failed[what] = type(e)
                        print(f"agent_monitor: reading {what} failed ({type(e).__name__})", file=sys.stderr)
                if self.stopping.is_set():
                    return
            self.stopping.wait(self.poll_s)

    def _read_stream(self):
        for line in self.tail.poll() if self.tail else ():
            self.store.cut = self.tail.cut
            self.store.feed(line, *self.tail.at)
            if self.stopping.is_set():
                return
        if self.tail:
            self.store.cut = self.tail.cut
        self.loaded.set()
        if self.tail and self.tail.ok:      # with the folder away nobody knows whether a call still runs
            self.store.sweep()

    def start_watch(self):
        """A thread for the stream and one per plugin: a slow folder or a hanging adapter delays only itself.  A target's log is joined once the calls
        of the stream's first load were matched and read for paths: over requests.MAX_RECENT a request keeps what its first join gave it."""
        begun, ready = set(), set()     # plugins whose thread began a round after that load; those that went through one

        def begin(n):
            if self.loaded.is_set():
                begun.add(n)

        jobs = [[("the stream", self._read_stream)]] + [
            [("the load", functools.partial(begin, n)), (f"the runs of {n}", r.poll), (f"the agents of {n}", r.match), (f"the touches of {n}", r.touch),
             ("the load", lambda n=n: ready.update(begun & {n}))] for n, r in self.runs.items()]
        if self.logs:
            jobs.append([(f"the access log for {n}", lambda n=n, r=r: n in ready and r.answer(self.logs)) for n, r in self.runs.items()])
        for steps in jobs:
            threading.Thread(target=self.watch, args=steps, daemon=True, name="watcher").start()

    def close(self):
        self.stopping.set()
        self.server.shutdown()
        self.server.server_close()


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m agent_monitor", description="Agent live monitor, on 127.0.0.1 only")
    p.add_argument("--settings", metavar="PATH", help="settings file (default: agent_monitor/settings.json)")
    p.add_argument("--access-log-dir", metavar="PATH", help="folder of the targets' access logs (overrides access_log_dir of the settings file)")
    p.add_argument("--selftest", action="store_true", help="run the offline self-test")
    args = p.parse_args(argv)
    if args.selftest:
        from ..tests.run import run_selftests
        return 1 if run_selftests()[1] else 0
    try:
        settings, keys = load_settings(args.settings)
        if args.access_log_dir:
            settings["access_log_dir"] = os.path.abspath(os.path.expanduser(args.access_log_dir))
            keys = sorted({*keys, "access_log_dir"})
        app = App(settings, keys)
    except ValueError as e:
        print(f"agent_monitor: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"agent_monitor: port {settings['port']} cannot be opened ({type(e).__name__})", file=sys.stderr)
        return 2
    print(f"agent monitor on http://127.0.0.1:{settings['port']}/ (prompt stream: {'set' if app.tail else 'not set'})", flush=True)
    app.start_watch()
    try:
        app.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.stopping.set()
        app.server.server_close()
    return 0
