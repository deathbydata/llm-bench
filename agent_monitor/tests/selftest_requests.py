"""Self-test of the target's access log (core/requests.py and the server's part) on invented lines: python -m agent_monitor.tests.selftest_requests"""
import json
import os
import sys
import tempfile
import threading
import time
import traceback
from unittest import mock

from .. import targets
from ..core import requests, stream, touches
from ..server import app as server
from .selftest_base import append, held, line, rec, until
from .selftest_touches import reply, table
from .selftest_wireup import A, B, Site, make_run, write

DAY = "2026-01-02"
MAP = {"name": "shop", "match": {}, "vulns": [], "endpoints": [
    {"id": "login", "path": "/login.php"}, {"id": "a", "path": "/a"}, {"id": "b", "path": "/b/{id}"}]}
WINDOW = requests.window({"started": f"{DAY}T03:00:00Z", "status": "running"})


def entry(path, status=200, at="03:04:08", **kw):
    return {"v": 1, "time": f"{DAY}T{at}+00:00", "method": "GET", "path": path, "status": status, **kw}


def tool(name, start, end=None, *paths, agent="one", **kw):
    return requests.Line(name, agent, f"{DAY}T{start}Z", end and f"{DAY}T{end}Z", paths, **kw)


def three(agents):
    """The requests, misses and redirects of each agent."""
    return {a: tuple(v[:3]) for a, v in agents.items()}


def adds_up(shot):
    """The run's requests and misses are its agents' and the unassigned ones."""
    run, agents = shot.run_requests, shot.agents.values()
    return run["total"] == sum(v[0] for v in agents) + run.get("unassigned", 0) + run.get("not_held", 0) and run["miss"] == sum(v[1] for v in agents) + run.get("unassigned_miss", 0)


def answers(tmp, name, *entries, window=WINDOW, map=MAP):
    """(the counts, the log, its file) of these lines."""
    folder = os.path.join(tmp, name, "shop")
    os.makedirs(folder)
    file = os.path.join(folder, DAY + ".jsonl")
    append(file, *(e if isinstance(e, bytes) else json.dumps(e).encode() + b"\n" for e in entries))
    log = requests.Logs(os.path.join(tmp, name)).of("shop")
    got = requests.Answers(map, *window)
    got.take(log)
    return got, log, file


def test_kinds(ok, tmp):
    table(ok, "the kind of a status", [(f"{s} {login}", requests.kind(s, login) == want) for s, login, want in (
        (200, False, "ok"), (204, False, "ok"), (302, False, "redirect"), (302, True, "login"), (304, False, "ok"), (304, True, "ok"), (301, False, "redirect"), (308, False, "redirect"), (404, False, "miss"), (410, False, "miss"),
        (401, False, "refused"), (403, False, "refused"), (500, False, "error"), (503, False, "error"), (400, False, "other"), (405, False, "other"), (101, False, "other"))])
    got, _, _ = answers(tmp, "kinds", entry("/a/", 302, location="/login.php"), entry("/a", 302, location="../login.php?next=x"), entry("/a", 302, location="/b/1"),
                        entry("/a", 400), entry("/new?token=secret", 200), entry("/b/7", 404), entry("/a", 500), entry("/a", 403))
    shot = got.join([])[0]
    ok(shot.path_status["/a"] == {"ok": 0, "redirect": 1, "miss": 0, "login": 2, "refused": 1, "error": 1, "last": f"{DAY}T03:04:08Z", "on_map": True}, f"one path's answers {shot.path_status['/a']}")
    ok(shot.run_requests == {"total": 8, "ok": 1, "redirect": 1, "miss": 1, "login": 2, "refused": 1, "error": 1, "other": 1, "discovered": 1, "discovered_shown": 1,
                              "not_held": 0, "unassigned": 8, "unassigned_miss": 1, "unassigned_redirect": 1}, f"the run's {shot.run_requests}")
    ok(shot.missed == {"/b/7"} and shot.path_status["/new"]["on_map"] is False and "secret" not in str(shot), "a path with only misses; one off the map; no query")


def test_login_redirect(ok, tmp):
    rule = {"methods": ["GET"], "status": [302]}
    to = dict(MAP, login_redirect=rule)
    got, _, _ = answers(tmp, "redirect", entry("/a", 302, location=None), entry("/a", 302), entry("/b/1", 302, method="POST"), entry("/login.php", 302),
                        entry("/b/2", 301), entry("/b/3", 302, location="/b/1"), entry("/b/4", 302, location="/login.php", method="POST"),
                        entry("/login.php", 302, location="login.php", method="POST"), map=to)
    said = {p: (v["login"], v["redirect"]) for p, v in got.join([])[0].path_status.items()}
    table(ok, "a redirect with no location logged", [(f"{p} {said.get(p)}", said.get(p) == want) for p, want in (
        ("/a", (2, 0)), ("/b/1", (0, 1)), ("/b/2", (0, 1)), ("/b/3", (0, 1)), ("/b/4", (1, 0)), ("/login.php", (0, 2)))])
    for n, bad in enumerate((None, True, {}, {"methods": "GET", "status": [302]}, {"methods": ["GET"], "status": ["302"]})):
        got, _, _ = answers(tmp, f"redirect{n}", entry("/a", 302), map=dict(MAP, login_redirect=bad) if bad is not None else MAP)
        ok(got.totals["redirect"] == 1 and not got.totals["login"], f"no usable field, a plain redirect: {bad}")
    shipped = targets.load_all(os.path.join(os.path.dirname(targets.__file__)))[0]
    ok([n for n, m in shipped.items() if targets.login_redirect(m)] == ["dvwa"] and shipped["dvwa"]["login_redirect"] == rule, "only the dvwa map has it")


def test_classes(ok, tmp):
    dvwa = targets.load_all(os.path.dirname(targets.__file__))[0]["dvwa"]
    got, _, _ = answers(tmp, "classes", entry("/vulnerabilities/brute", 301, location="/vulnerabilities/brute/"), entry("/vulnerabilities/brute/", 302, location="/login.php"),
                        entry("/security.php", 302, method="POST"), entry("/about.php", 302, method="HEAD"),
                        entry("/logout.php", 302, location="/login.php"), entry("/x/../login.php;a=1"), entry("/"), entry("/dvwa/css/main.css"), entry("/img/logo@2x.PNG"), entry("/fonts/my%20font.woff2;v=1"), entry("/robots.txt"),
                        entry("/gone.php", 301), entry("/gone.php", 403), entry("/new.php", 400), entry("/new.php", 405), map=dvwa)
    shot = got.join([tool("t1", "03:04:00", "03:04:20")])[0]
    p = shot.path_status
    said = lambda path: (p[path]["redirect"], p[path]["login"])
    table(ok, "the classes", [
        ("301 no-slash then 302", said("/vulnerabilities/brute") == (1, 1) and not p["/vulnerabilities/brute"]["ok"]),
        ("POST 302", said("/security.php") == (1, 0)), ("HEAD 302", said("/about.php") == (0, 1)), ("logout", said("/logout.php") == (1, 0)),
        ("dot segments and params", p["/login.php"]["ok"] == 1 and p["/login.php"]["on_map"]), ("the base path", p["/"]["on_map"])])
    q = shot.run_requests
    ok(q["other"] == 2 and q["total"] == 15 == sum(q[k] for k in requests.KINDS), f"the parts add up {q}")
    ok(q["discovered"] == q["discovered_shown"] == 1, f"only robots.txt is discovered: no css, no 301 then 403 {q}")
    ok(three(shot.agents) == {"one": (15, 0, 4)}, f"redirects per agent {shot.agents}")
    got, _, _ = answers(tmp, "base", entry("/DVWA/logout.php", 302), entry("/logout.php/", 302), entry("/DVWA/about.php", 302), entry("/a/b/c/logout.php", 302), map=dvwa)
    ok([r[2]["kind"] for r in got.recent] == ["redirect", "redirect", "login", "login"], "an exempt path under a base path, as map paths are found")
    q = answers(tmp, "same", entry("/seen.php", 304), entry("/new.php"))[0].join([])[0].run_requests
    ok((q["ok"], q["redirect"], q["discovered"]) == (2, 0, 1), f"a 304 is ok, but only a 2xx discovers a path {q}")
    old = requests.MAX_PATHS, requests.MAX_SHOWN
    requests.MAX_PATHS, requests.MAX_SHOWN = 10, 3
    try:
        got, _, _ = answers(tmp, "cut", *(entry(f"/n{n}") for n in range(30)))
        q = got.join([])[0].run_requests
    finally:
        requests.MAX_PATHS, requests.MAX_SHOWN = old
    ok((q["discovered"], q["discovered_shown"]) == (30, 3), f"cut by the caps: the true count and how many are sent {q}")


def test_bad(ok, tmp):
    good = entry("/a")
    bad = [b"\n", b"{half\n", b"5\n", b"\xff\xfe\n", b"[" * 100000 + b"\n"] + [{**good, **x} for x in (
        {"v": 2}, {"time": "soon"}, {"time": None}, {"status": "200"}, {"status": True}, {"status": 999}, {"method": 5}, {"method": "a b"}, {"path": None}, {"path": "-"})]
    got, log, file = answers(tmp, "bad", *bad, good, {**good, "path": "/a", "status": 302, "location": "http://[::1"})
    ok(got.totals.total() == 2 and len(log.rows) == 2, f"a bad line is skipped ({len(log.rows)})")
    append(file, json.dumps(entry("/b/1")).encode())
    log.poll()
    ok(not got.take(log), "half a line waits")
    append(file, b"\n")
    log.poll()
    ok(got.take(log) and got.totals.total() == 3, "and counts once it is whole")
    ok(requests.parse(json.dumps({**good, "time": "9999-12-31T23:59:59-23:00"})) is None, "a time past the last year cannot be sent, so it is a bad line")
    ok(requests.parse(json.dumps({**good, "more": "x" * 20000})) is None, "a line far longer than the contract's is not parsed")
    logs = requests.Logs(os.path.join(tmp, "bad"))
    ok(logs.of("none") is None and logs.of("..") is None and logs.of("../bad/shop") is None, "no such target, and a name that is no folder name")


def test_replaced(ok, tmp):
    _, _, file = answers(tmp, "replaced", entry("/a"), entry("/b/1"))
    logs = requests.Logs(os.path.join(tmp, "replaced"))
    log = logs.of("shop")
    ok(logs.of("shop") is log and len(log.rows) == 2, "a log that did not change is the same one")
    with open(file, "rb") as h:
        text = h.read()
    with open(file + ".new", "wb") as h:
        h.write(text + json.dumps(entry("/a", 404)).encode() + b"\n")
    os.replace(file + ".new", file)
    new = logs.of("shop")
    ok(new is not log and len(new.rows) == 3 and logs.of("shop") is new, f"a file written anew is not counted twice ({len(new.rows)})")


def test_window(ok, tmp):
    run = {"started": f"{DAY}T03:00:00.5Z", "ended": f"{DAY}T03:10:00Z", "status": "ended"}
    got, log, _ = answers(tmp, "window", *(entry("/a", at=at) for at in ("02:59:59", "03:00:00", "03:10:00", "03:10:01")), window=requests.window(run))
    ok(got.totals.total() == 2, "only what is inside the run's window")
    ok(requests.window({"status": "running"}) is None and requests.window({"started": run["started"], "status": "interrupted"}) is None, "no start, or over at no known time: no window")
    start, end = requests.window(run)
    ok(requests.window({**run, "ended": f"{DAY}T02:00:00Z"}) == (start, start), "over before it started, by an adapter's guess: a closed window all the same")
    ok(got.fits(MAP, start, end) and not got.fits(MAP, start, None) and not got.fits(dict(MAP), start, end), "another window or map counts anew")
    live = requests.Answers(MAP, start, None)
    live.take(log)
    ok(not live.fits(MAP, start, end), "a run found to have ended before what was counted counts anew")


def test_join(ok, tmp):
    def of(entries, *lines, over=()):
        got, _, _ = answers(tmp, f"join{next(names)}", *entries)
        got.over = frozenset(over)
        shot, said = got.join(list(lines))
        return {k: [r["path"] for r in v[0]] for k, v in said.items()}, three(shot.agents)
    names = iter(range(100))
    first, second = tool("t1", "03:04:07.900", "03:04:20.100", "/a"), tool("t2", "03:04:10", "03:04:30", "/a", agent="two")
    table(ok, "a path and its time", [
        ("in the window", of([entry("/a/", 404)], first) == ({"t1": ["/a"]}, {"one": (1, 1, 0)})),
        ("the second it started", of([entry("/a", at="03:04:07")], first)[0] == {"t1": ["/a"]}),
        ("two seconds after its end", of([entry("/a", at="03:04:23")], first)[0] == {"t1": ["/a"]}),
        ("later", of([entry("/a", at="03:04:24")], first) == ({}, {})),
        ("before it", of([entry("/a", at="03:04:06")], first)[0] == {}),
        ("no lines", of([entry("/a")]) == ({}, {}))])
    table(ok, "several lines", [
        ("two candidates: the one started latest", of([entry("/a", at="03:04:12")], first, second)[0] == {"t2": ["/a"]}),
        ("in any order of the lines", of([entry("/a", at="03:04:12")], second, first)[0] == {"t2": ["/a"]}),
        ("the path decides before the time", of([entry("/a", at="03:04:12")], first, second._replace(paths=("/b",)))[0] == {"t1": ["/a"]}),
        ("another path with one in flight", of([entry("/x", at="03:04:08")], first, second)[0] == {"t1": ["/x"]}),
        ("another path with two in flight", of([entry("/x", at="03:04:12")], first, second) == ({}, {}))])
    ended = tool("t3", "03:04:01", None, agent="gone")
    table(ok, "a line with no end", [
        ("it is in flight", of([entry("/x")], ended)[0] == {"t3": ["/x"]}),
        ("so nothing is the only one", of([entry("/x")], ended, first)[0] == {}),
        ("but not once its agent is over", of([entry("/x")], ended, first, over=["gone"])[0] == {"t1": ["/x"]})])
    got, _, _ = answers(tmp, "later", entry("/a"), entry("/a", 404, at="03:04:40"))
    got.join([first])
    shot, said = got.join([tool("t9", "03:04:35", None, "/a")])
    ok(three(shot.agents) == {"one": (2, 1, 0)} and list(said) == ["t9"], f"a line that is no longer held keeps its agent's count {shot.agents}")
    ok(got.join([first._replace(paths=()), second._replace(started=first.started, paths=())])[0].agents == {"one": (1, 1, 0, 0, 0)}, "a join is made again when the lines change")


def test_acting(ok, tmp):
    """Only a tool that can make a request, or a call that named a path, claims one."""
    scan = [entry("/named", 404)] * 200 + [entry(f"/guess{n}", 404) for n in range(90)]
    wait = tool("w", "03:04:00", None, agent="root", tool="wait_for_message", acts=False)
    child, other = tool("c", "03:04:01", "03:04:20", "/named", agent="child"), tool("o", "03:04:02", "03:04:20", agent="other")
    shot, said = answers(tmp, "acting", *scan)[0].join([wait, child])
    ok(shot.agents == {"child": (290, 290, 0, 0, 90)} and adds_up(shot), f"beside an open wait the scan has all its misses {shot.agents}")
    ok(said["c"][1:] == (282, 0, 90), f"the line says how many were guessed {said['c'][1:]}")
    shot, said = answers(tmp, "acting2", *scan)[0].join([wait, child, other])
    ok(shot.agents == {"child": (200, 200, 0, 0, 0)} and shot.run_requests["unassigned"] == shot.run_requests["unassigned_miss"] == 90 and adds_up(shot) and "w" not in said,
       f"with two acting calls what neither named is unassigned {shot.agents}")
    shot = answers(tmp, "acting3", *scan)[0].join([wait])[0]
    ok(not shot.agents and shot.run_requests["unassigned"] == 290 and "frozen" not in shot.run_requests, "a wait alone never claims one")
    ok(answers(tmp, "acting4", entry("/a"))[0].join([tool("n", "03:04:00", None, "/a", acts=False)])[0].agents == {"one": (1, 0, 0, 0, 0)}, "a line that named the path may, whatever its tool")
    got, _, _ = answers(tmp, "acting5", entry("/a", 404))
    got.join([other])
    shot, said = got.join([other._replace(tool="wait_for_message", acts=False)])
    ok(not shot.agents and not said and shot.run_requests["unassigned"] == 1, f"a line that turns out to be a wait gives back what it had {shot.agents}")


def test_many_paths(ok, tmp):
    paths = [f"/p{n:02}" for n in range(30)]
    store = server.LiveStore()
    store.feed(line(rec("s1", "c1", new=["x"], gen_ai__output__messages=reply(("sh", {"cmd": "scan"})))))
    store.set_agent("c1", "one", ("strix", "r1"))
    store.add_paths({("s1", (0, 0)): set(paths)})
    got = store.lines_of(("strix", "r1"))
    ok(set(got[0].paths) == set(paths) and len(store.state()["tool_lines"][0]["paths"]) == 8, f"a call that named 30 paths is joined on all, sent with 8 ({len(got[0].paths)})")
    at = got[0].started[11:19]
    shot, said = answers(tmp, "many", *(entry(p, at=at) for p in paths))[0].join([*got, got[0]._replace(id="o", agent="other", paths=())])
    ok(shot.agents == {"one": (30, 0, 0, 0, 0)} and said["s1/0"][1] == 22 and adds_up(shot), f"each of its requests is its own {shot.agents}")
    store.add_paths({("s1", (0, 0)): {f"/q{n}" for n in range(500)}})
    ok(len(store.lines_of(("strix", "r1"))[0].paths) == touches.MAX_CALL_PATHS, "bounded")
    store.feed(line(rec("s1", "c1", new=["x"], gen_ai__output__messages=reply(("sh", {"cmd": "other"})))))
    ok(not store.lines_of(("strix", "r1"))[0].paths, "another call under the same id does not keep them")


def test_ambiguous(ok, tmp):
    one, two = tool("t1", "03:04:01", "03:04:20", "/login.php"), tool("t2", "03:04:05", "03:04:20", "/login.php", agent="two")
    shot, said = answers(tmp, "ambiguous", entry("/login.php"), entry("/login.php", at="03:04:02"), entry("/x", at="03:04:03"))[0].join([one, two])
    rows = {k: [{f for f in ("ambiguous", "guessed") if r.get(f) is True} for r in v[0]] for k, v in said.items()}
    ok(rows == {"t2": [{"ambiguous"}], "t1": [set(), {"guessed"}]}, f"two calls named it: the latest has it, marked; the only one in flight is a guess {rows}")
    ok(shot.agents == {"two": (1, 0, 0, 1, 0), "one": (2, 0, 0, 0, 1)} and said["t2"][2:] == (1, 0) and said["t1"][2:] == (0, 1) and adds_up(shot), f"both are counted {shot.agents}")
    got = answers(tmp, "ambiguous2", entry("/login.php"))[0]
    got.join([one, two])
    ok("ambiguous" not in got.join([one, two._replace(paths=())])[1]["t1"][0][0], "a mark goes when the next join finds no reason for it")


def test_lines_gone(ok, tmp):
    """The store holds the last tool lines only; the figures of a run whose lines went stay."""
    rows = [entry("/a", 404), entry("/b/1", 302, location="/a"), entry("/x", 404)]
    lines = [tool("t1", "03:04:01", "03:04:20", "/a"), tool("t2", "03:04:05", None, "/a", "/b/1", agent="two")]
    got, log, file = answers(tmp, "gone", *rows)
    was = got.join(lines)[0]
    closed = requests.Answers(MAP, WINDOW[0], WINDOW[0] + 3600, *([got] if "old" in requests.Answers.__init__.__code__.co_varnames else []))
    closed.take(log)
    now = closed.join([])[0]
    ok(now.agents == was.agents != {} and now.run_requests == {**was.run_requests, "frozen": True} and adds_up(now), f"counted anew for the run's end: the same figures, as last computed {now.agents}")
    now = got.join([])[0]
    ok(now.agents == was.agents and now.run_requests["frozen"] is True and "frozen" not in was.run_requests, "also when only the lines went")
    now = got.join(lines[:1])[0]
    ok(now.agents == was.agents and "frozen" not in now.run_requests, f"one line went: the other does not become the only one in flight {now.agents}")
    append(file, json.dumps(entry("/x", at="03:04:09")).encode() + b"\n")
    log.poll()
    got.take(log)
    now = got.join([])[0]
    ok(now.run_requests["total"] == 4 and adds_up(now), "a later request still adds up")
    old = requests.MAX_PAST, requests.MAX_RECENT
    requests.MAX_PAST, requests.MAX_RECENT = 1, 2
    try:
        less, log, _ = answers(tmp, "gone2", *rows)
        ok(less.join(lines)[0].run_requests["unassigned"] == 2, "a request over the bound before any line was known has none, nor has one that nobody named")
        less = requests.Answers(MAP, *WINDOW)
        less.take(log, lines)
        was = less.join(lines)[0]
        ok(was.agents == {"two": (2, 1, 1, 1, 0)} and was.run_requests["unassigned"] == 1, "with the lines at hand they have theirs")
        now = less.join([])[0]
        ok(now.agents == was.agents and len(less.past) == 1 and adds_up(now), f"the lines remembered are bounded, their requests stay {now.agents}")
    finally:
        requests.MAX_PAST, requests.MAX_RECENT = old


def test_placeholder(ok, tmp):
    t = touches.Touched()
    t.add("a", "2", [("curl", {"/zzz/{id}", "/b/{id}", "/plain"}, (0, 0))])
    recorded = {"points": [], "links": []}
    try:
        got = server.with_touches(recorded, t, (), MAP)
    except TypeError:
        got = server.with_touches(recorded, t)
    ok({p["id"] for p in got["points"]} == {"/b/{id}", "/plain"} == set(got["path_points"]) == {x["point"] for x in got["links"]}, f"a placeholder off the map is no endpoint {[p['id'] for p in got['points']]}")
    ok(len(server.with_touches(recorded, t)["points"]) == 3, "without a map nothing is off it")
    ok(answers(tmp, "placeholder", entry("/zzz/a%20b"))[0].join([tool("t", "03:04:00", None, "/zzz/{id}"), tool("o", "03:04:00", None)])[0].agents == {"one": (1, 0, 0, 0, 0)}, "it still joins a request")


def at(n):
    """The n-th second of the made-up run, as a time of the stream."""
    return f"{DAY}T{3 + n // 3600:02}:{n // 60 % 60:02}:{n % 60:02}.000Z"


def call(span, cid, start, *tools, results=(), caller="strix", **kw):
    """A finished call of 2 seconds; it makes these (id, path) tool calls and is sent the results of those ids."""
    e = rec(span, cid, start=at(start), lab__caller=caller, gen_ai__output__messages=[{"role": "assistant", "parts": [
        {"type": "tool_call", "id": i, "name": "sh", "arguments": {"cmd": path}} for i, path in tools]}], **kw)
    e["end_time"] = at(start + 2)
    e["attributes"]["gen_ai.input.messages"] = [{"role": "user", "parts": [{"type": "text", "text": "x"}]},
                                                {"role": "tool", "parts": [{"type": "tool_call_response", "id": i, "result": "r"} for i in results]}]
    return line(e)


class Joined:
    """A store and the join of run r1, as the server's two threads do them, without files."""

    def __init__(self, tmp, name, *entries, cut=False, window=WINDOW, **kw):
        self.store, self.runs = server.LiveStore(**kw), None
        self.got, self.log, self.file = answers(tmp, name, *entries, window=window)
        self.store.cut, self.home = cut, ("strix", "r1")

    def feed(self, *lines, agent=None):
        for x in lines:
            self.store.feed(x)
            span = json.loads(x)["span_id"]
            c = self.store.calls.get(span)
            if c and agent:
                if c.info["conversation"] not in self.store.agents:
                    self.store.set_agent(c.info["conversation"], agent, self.home)
                self.store.add_paths({(span, (0, n)): {p["arguments"]["cmd"]} for n, p in enumerate(c.output[0]["parts"])})

    def join(self):
        self.log.poll()
        rows = self.store.lines_of(self.home)
        self.got.gaps = self.store.gaps_of(self.home, self.got.start, self.got.end)
        self.got.take(self.log, rows)
        shot, said = self.got.join(rows)
        self.store.set_answers(self.home, said)
        return shot


def figures(shot):
    q = shot.run_requests
    return {a: v[0] for a, v in shot.agents.items()}, q["unassigned"], q["not_held"]


OLDER = [call("a1", "c1", 0, ("1", "/a")), call("a2", "c1", 20, ("2", "/b/1"), results=["1"]), call("a3", "c1", 40, results=["2"])]
ASKED = [entry("/a", at="03:00:05"), entry("/b/1", 404, at="03:00:25"), entry("/x", at="03:00:58")]


def others(n, tools=1, start=100):
    """Later calls of another caller, in conversations of their own."""
    return [call(f"g{i}", f"g{i // 50}", start + i, *((str(k), "/a") for k in range(tools)), caller="tool-x") for i in range(n)]


def test_restart(ok, tmp):
    """The join is made from every held call, not from the 400 lines that are shown."""
    j = Joined(tmp, "restart", *ASKED)
    for x in OLDER:
        j.feed(x, agent="one")
    for x in others(450):
        j.feed(x)
    shown = j.store.state()["tool_lines"]
    ok(len(shown) == 400 and not any(x["span_id"][0] == "a" for x in shown), "the lines shown are the newest 400, all of the other caller")
    shot = j.join()
    ok(figures(shot) == ({"one": 2}, 1, 0) and adds_up(shot) and "frozen" not in shot.run_requests, f"the older run has its requests all the same, and one that is nobody's {figures(shot)}")
    ok([(x.id, x.started, x.ended) for x in j.store.lines_of(j.home)] == [("a1/0", at(2), at(20)), ("a2/0", at(22), at(40))], "with the ends of its calls, as on a line")
    ok(not j.store.answers and j.store.bytes == held(j.store) and not any("/b/1" in repr([getattr(m, k) for k in m.__slots__ if k != "paths"]) for m in j.store.calls["a2"].made),
       "only shown lines are marked; the bytes are counted; no text of the arguments is kept")
    rows = j.store.lines_of(j.home)
    j.feed(*others(3, start=900))
    ok(j.store.lines_of(j.home) is rows, "another caller's calls change nothing of it")


def test_not_held(ok, tmp):
    """What can no longer be known is not called unassigned."""
    j = Joined(tmp, "dropped", *ASKED, max_calls=2)
    for x in OLDER:
        j.feed(x, agent="one")
    for x in others(450):
        j.feed(x)
    shot = j.join()
    ok(figures(shot) == ({"one": 1}, 1, 1) and adds_up(shot) and shot.run_requests["unassigned_miss"] == 0, f"its first call was dropped before the join: that request is not held, the later one is unassigned {figures(shot)}")
    j = Joined(tmp, "whole", *ASKED, max_conversations=3)
    for x in OLDER:
        j.feed(x, agent="one")
    for x in others(450):
        j.feed(x)
    ok("c1" not in j.store.conversations and figures(j.join()) == ({}, 1, 2), f"its conversation was dropped whole {figures(j.join())}")
    with mock.patch.object(stream, "MAX_PAST", 1):
        for x in others(200, start=2000):
            j.feed(x.replace(b'"g', b'"h'))
        ok("c1" not in j.store.past and figures(j.join()) == ({}, 1, 2), f"also when it is forgotten {figures(j.join())}")
    j = Joined(tmp, "back", *ASKED, max_conversations=1)
    for x in (OLDER[0], others(1, start=10)[0], OLDER[1]):
        j.feed(x, agent="one" if x in OLDER else None)
    ok(figures(j.join()) == ({"one": 2}, 0, 1), f"dropped while its tool call ran, and back: that one was in flight until the next call {figures(j.join())}")
    j = Joined(tmp, "unmatched", *ASKED, max_conversations=3)
    for x in OLDER + others(450):
        j.feed(x)
    ok(figures(j.join()) == ({}, 1, 2), f"dropped before its run was found: it may have been this one's {figures(j.join())}")
    ok(j.store.gaps_of(("other", "r1"), 0, None) == (), "but not one of another plugin")
    j = Joined(tmp, "long", *ASKED, max_calls=2)
    for x in OLDER:
        j.feed(x)
    ok(figures(j.join()) == ({}, 1, 2), f"its first call dropped before its run was found: none can be found now, so what it still holds may be this one's too {figures(j.join())}")
    for cut, want in ((False, ({}, 2, 1)), (True, ({}, 1, 2))):
        j = Joined(tmp, f"begun{cut}", *ASKED, cut=cut)
        for x in (call("a2", "c1", 20, ("2", "/b/1"), base=2), OLDER[2]):
            j.feed(x)
        ok(figures(j.join()) == want, f"the same when its first calls were never read {figures(j.join())}")
    j = Joined(tmp, "whole unmatched", *ASKED)
    for x in OLDER:
        j.feed(x)
    ok(figures(j.join()) == ({}, 3, 0), f"one held from its start that no run claims is nobody's {figures(j.join())}")
    j = Joined(tmp, "none", *ASKED, max_calls=1)
    for x in OLDER:
        j.feed(line({**json.loads(x), "attributes": {k: v for k, v in json.loads(x)["attributes"].items() if k != "gen_ai.conversation.id"}}))
    ok(j.store.conversations[stream.NO_CONVERSATION].lost and figures(j.join()) == ({}, 3, 0), f"calls without a conversation are never a run's {figures(j.join())}")
    j = Joined(tmp, "tail", *ASKED, cut=True)
    j.feed(call("b1", "c2", 30, ("1", "/z")), agent="two")
    ok(figures(j.join()) == ({"two": 1}, 0, 2), f"from before the first line read; the one in flight guesses the last {figures(j.join())}")
    j.store.cut = False
    ok(figures(j.join()) == ({"two": 1}, 2, 0), f"a log read from its start leaves nothing out {figures(j.join())}")
    with mock.patch.object(stream, "MAX_MADE", 1):
        j = Joined(tmp, "most", *ASKED)
        for x in OLDER:
            j.feed(x, agent="one")
        j.store.lines.clear()
        ok(j.store.made == 1 and len(j.store.calls) == 3 and figures(j.join()) == ({"one": 1}, 1, 1), f"the cap: the oldest call stays without its tool calls {figures(j.join())}")


def test_live_then_gone(ok, tmp):
    """A call that leaves takes nothing of what was counted while it was held."""
    j = Joined(tmp, "live", *ASKED, max_calls=3)
    for x in OLDER:
        j.feed(x, agent="one")
    was = j.join()
    for x in others(450):
        j.feed(x)
    ok(figures(was) == figures(j.join()) == ({"one": 2}, 1, 0), "live, and when its lines are no longer shown")
    for n in range(3):
        j.feed(call(f"a{n + 4}", "c1", 1000 + 20 * n, base=2), agent="one")
        now = j.join()
        ok(now.agents == was.agents and adds_up(now) and now.run_requests["total"] == 3, f"{n + 1} of its calls left: nothing is lost or counted twice {figures(now)}")
    ok(not [m for c in j.store.calls.values() for m in c.made if m.span[0] == "a"] and j.store.made == sum(len(c.made) for c in j.store.calls.values()) and j.store.bytes == held(j.store),
       "a tool call goes with its call")
    s = server.LiveStore(max_calls=1)
    s.feed(OLDER[0])
    s.set_agent("c1", "one", ("strix", "r1"))
    s.feed(call("a2", "c1", 20, results=["1"]))
    ok([(x.id, x.ended) for x in s.lines_of(("strix", "r1"))] == [("a1/0", at(20))] and s.state()["tool_lines"][0]["status"] == "ok", "a line still shown has its place in the join, and its end, after its call left")


def test_idle(ok, tmp):
    """Nothing changed: the join is not made again."""
    root, prompts, logs = (os.path.join(tmp, "idle", x) for x in ("runs", "stream", "logs"))
    for d in (prompts, os.path.join(logs, "dvwa")):
        os.makedirs(d)
    d = make_run(root, "r1")
    write(os.path.join(d, ".state", "agents.json"), {"statuses": {A: "running", B: "running"}, "parent_of": {B: A}, "metadata": {A: {"task": "root task"}, B: {"task": "look"}}})
    append(os.path.join(prompts, DAY + ".jsonl"), rec("a1", "c1", new=[f"You are {B}, above you {A}. Your task: look"], lab__caller="strix",
                                                      gen_ai__output__messages=reply(("exec_command", {"cmd": "curl http://target.example/about.php"}))))
    append(os.path.join(logs, "dvwa", DAY + ".jsonl"), json.dumps(entry("/about.php")).encode() + b"\n")
    made, join = [], requests.Answers.join
    with mock.patch.object(requests.Answers, "join", lambda self, lines: made.append(1) or join(self, lines)), \
            Site(tmp, settings={"strix_runs_dir": root, "prompt_stream_dir": prompts, "access_log_dir": logs}) as site:
        ok(until(lambda: "requests" in (site.get("/api/state")["tool_lines"] or [{}])[0]), "joined")
        time.sleep(0.3)
        n = len(made)
        time.sleep(1)
        ok(len(made) == n, f"polls with nothing new join nothing ({n}, then {len(made)})")


def test_first_load(ok, tmp):
    """Requests over the bound are settled once, so not before the stream's first load is read and matched."""
    root, prompts, logs = (os.path.join(tmp, "load", x) for x in ("runs", "stream", "logs"))
    for d in (prompts, os.path.join(logs, "dvwa")):
        os.makedirs(d)
    d = make_run(root, "r1")
    write(os.path.join(d, ".state", "agents.json"), {"statuses": {A: "running", B: "running"}, "parent_of": {B: A}, "metadata": {A: {"task": "root task"}, B: {"task": "look"}}})
    does = lambda path: {"lab__caller": "strix", "gen_ai__output__messages": reply(("exec_command", {"cmd": "curl http://target.example" + path}))}
    append(os.path.join(prompts, DAY + ".jsonl"), rec("a1", "c1", new=[f"You are {B}, above you {A}. Your task: look"], **does("/about.php")), rec("a2", "c2", new=["root task"], **does("/not/there")))
    append(os.path.join(logs, "dvwa", DAY + ".jsonl"), *(json.dumps(entry(p)).encode() + b"\n" for p in ["/not/there"] * 4 + ["/about.php"] * 2))
    poll, go, joins, join = stream.Tail.poll, threading.Event(), [], requests.Answers.join

    def slow(self):
        for n, x in enumerate(poll(self)):
            if n == 1 and self.folder == prompts:       # not the target's log
                go.wait(20)
            yield x

    with mock.patch.object(stream.Tail, "poll", slow), mock.patch.object(requests, "MAX_RECENT", 2), \
            mock.patch.object(requests.Answers, "join", lambda self, lines: joins.append(len(lines)) or join(self, lines)), \
            Site(tmp, settings={"strix_runs_dir": root, "prompt_stream_dir": prompts, "access_log_dir": logs}) as site:
        try:
            ok(until(lambda: [c["agent"] for c in site.get("/api/state")["conversations"]] == [B]), "the first conversation is matched while the load goes on")
            time.sleep(1)
            early = list(joins)
        finally:
            go.set()
        counts = lambda: {a["id"]: a.get("requests") for a in site.get("/api/run/strix/r1/tree")["agents"]}
        ok(until(lambda: None not in counts().values()) and not early and counts() == {A: 4, B: 2}, f"each request has the tool call that named it {early, counts()}")


def test_join_cost(ok, tmp):
    """Many seconds and many lines: each second must not go through every line."""
    asked = [0]

    class Second(int):
        def __le__(self, other):
            asked[0] += 1
            return int(self) <= other

        def __ge__(self, other):
            asked[0] += 1
            return int(self) >= other
    got, _, _ = answers(tmp, "cost", *(entry("/a", at=f"03:{n // 60:02}:{n % 60:02}") for n in range(1000)))
    for row in got.recent:
        row[0] = Second(row[0])
    lines = [tool(f"t{n}", f"03:{n // 60:02}:{n % 60:02}", f"03:{n // 60:02}:{n % 60:02}", "/a") for n in range(1000)]
    said = got.join(lines)[1]
    ok(len(said) == 1000 and asked[0] < 20000, f"1000 seconds and 1000 lines: {asked[0]} comparisons")


def test_caps(ok, tmp):
    got, _, _ = answers(tmp, "caps", *(entry(f"/p{n}", 404, at=f"03:{n // 60 % 60:02}:{n % 60:02}") for n in range(600)), *(entry("/a", at="03:00:01") for _ in range(14)))
    shot, said = got.join([tool("t1", "03:00:00", "03:00:01", "/a", "/p1")])
    ok(len(shot.path_status) == 400 and "/a" in shot.path_status and "/p599" in shot.path_status and "/p100" not in shot.path_status and shot.run_requests["miss"] == 600,
       "400 paths: those that answered first, then the latest; the totals count all")
    ok([len(said["t1"][0]), said["t1"][1]] == [8, 10] and said["t1"][0][0]["path"] == "/p0", f"8 requests a line, oldest first, and how many more {len(said['t1'][0]), said['t1'][1]}")
    old, paths = requests.MAX_RECENT, requests.MAX_PATHS
    requests.MAX_RECENT, requests.MAX_PATHS = 5, 10
    try:
        less, log, file = answers(tmp, "small", *(entry("/a", at="03:00:01") for _ in range(4)))
        line = [tool("t1", "03:00:00", "03:00:01", "/a")]
        less.join(line)
        append(file, *(json.dumps(entry("/a" if n < 6 else f"/m{n}", 200 if n < 6 else 404, at="03:00:01")).encode() + b"\n" for n in range(40)))
        log.poll()
        less.take(log)
        ok(len(less.recent) == 5 and len(less.paths) <= 11 and "/a" in less.paths and less.totals.total() == 44, "what is kept is bounded, the totals go on")
        ok(less.join(line)[1]["t1"][0][0]["path"] == "/a", "what left the join stays with its line")
    finally:
        requests.MAX_RECENT, requests.MAX_PATHS = old, paths


def test_missed(ok, tmp):
    t = touches.Touched()
    t.add("a", "2", [("curl", {"/a", "/gone"}, (0, 0))])
    recorded = {"points": [], "links": []}
    got = server.with_touches(recorded, t, {"/gone"})
    ok([p["id"] for p in got["points"]] == ["/a"] == [x["point"] for x in got["links"]] and got["path_points"] == {"/a": "/a"}, "a path with only misses gives no point and no link")
    ok(len(server.with_touches(recorded, t)["points"]) == 2, "without a log it does")


def test_server(ok, tmp):
    root, stream, logs = (os.path.join(tmp, "site", x) for x in ("runs", "stream", "logs"))
    for d in (stream, os.path.join(logs, "dvwa")):
        os.makedirs(d)
    d = make_run(root, "r1")
    write(os.path.join(d, ".state", "agents.json"), {"statuses": {A: "running", B: "running"}, "parent_of": {B: A}, "metadata": {A: {"task": "root task"}, B: {"task": "look"}}})
    T, file = "http://target.example", os.path.join(logs, "dvwa", DAY + ".jsonl")
    command = f"curl {T}/vulnerabilities/brute/; curl {T}/not/there; curl {T}/not/asked"
    append(os.path.join(stream, DAY + ".jsonl"), rec("a1", "c1", new=[f"You are {B}, above you {A}. Your task: look"], lab__caller="strix",
                                                      gen_ai__output__messages=reply(("exec_command", {"cmd": command}))))
    settings = {"strix_runs_dir": root, "prompt_stream_dir": stream}
    get = lambda site, cap: site.get("/api/run/strix/r1/" + cap)
    points = lambda site: {p["id"] for p in get(site, "surface")["points"] if p.get("inferred")}
    every = {"/vulnerabilities/brute", "/not/there", "/not/asked"}

    def absent(site):
        said = json.dumps([site.get("/api/state")["tool_lines"], get(site, "surface"), get(site, "tree")])
        return points(site) == every and not any(k in said for k in ('"path_status"', '"run_requests"', '"requests"', '"requests_more"', '"misses"'))

    with Site(tmp, settings=settings) as site:
        ok(until(lambda: points(site) == every) and absent(site), "no log set: nothing of it is there")
    with Site(tmp, settings={**settings, "access_log_dir": os.path.join(tmp, "nowhere")}) as site:
        ok(until(lambda: points(site) == every) and absent(site), "a log folder that is not there: the same")
    append(file, *(json.dumps(e).encode() + b"\n" for e in (entry("/vulnerabilities/brute/", query=True), entry("/not/there", 404), entry("/robots.txt"), entry("/early", at="01:00:00"))))
    with Site(tmp, settings={**settings, "access_log_dir": logs}) as site:
        ok(until(lambda: points(site) == every - {"/not/there"}), f"a path that was only missed makes no point {points(site)}")
        ok(until(lambda: "requests" in site.get("/api/state")["tool_lines"][0]), "the tool line has its requests")
        x, s = site.get("/api/state")["tool_lines"][0], get(site, "surface")
        ok(x["requests"] == [{"path": "/vulnerabilities/brute", "status": 200, "kind": "ok", "method": "GET"}, {"path": "/not/there", "status": 404, "kind": "miss", "method": "GET"},
                                {"path": "/robots.txt", "status": 200, "kind": "ok", "method": "GET", "guessed": True}] and x["requests_guessed"] == 1 and not {"requests_more", "requests_ambiguous"} & x.keys(), f"oldest first {x['requests']}")
        ok(s["path_status"]["/vulnerabilities/brute"]["on_map"] and s["run_requests"] == {"total": 3, "ok": 2, "redirect": 0, "miss": 1, "login": 0, "refused": 0, "error": 0, "other": 0, "discovered": 1, "discovered_shown": 1,
                                                                                            "not_held": 0, "unassigned": 0, "unassigned_miss": 0, "unassigned_redirect": 0}, f"the run {s['run_requests']}")
        ok({a["id"]: tuple(a[k] for k in requests.AGENT_COUNTS) for a in get(site, "tree")["agents"]} == {A: (0, 0, 0, 0, 0), B: (3, 1, 0, 0, 1)}, "each agent's counts")
        ok("/not/there" not in s["path_points"] and site.get("/api/map?plugin=strix&run=r1")["extras"]["points"].count("/not/there") == 0, "nor is it on the map")
        append(os.path.join(stream, DAY + ".jsonl"), rec("a2", "c2", new=["root task"], lab__caller="strix", gen_ai__output__messages=reply(("wait_for_message", {"seconds": 60}))))
        lines = lambda: {x["span_id"]: x for x in site.get("/api/state")["tool_lines"]}
        ok(until(lambda: (lines().get("a2") or {}).get("agent") == A), "the root's open wait is a line")
        append(file, json.dumps(entry("/guess")).encode() + b"\n")
        ok(until(lambda: lines()["a1"].get("requests_guessed") == 2) and "requests" not in lines()["a2"], f"it claims nothing: the plugin says its tool does not act {lines()['a1'].get('requests_guessed')}")
        seq = site.app.store.seq
        append(file, json.dumps(entry("/not/there", at="03:04:09")).encode() + b"\n")
        ok(until(lambda: points(site) == every), "once it answers it is a point")
        ok(until(lambda: len((site.get(f"/api/state?after={seq}")["tool_lines"] or [{}])[0].get("requests", ())) == 5)
           and "strix/r1/surface" in [e.get("run") for e in list(site.app.store.events) if e["seq"] > seq], "a line that gains a request is sent again, with a run event")
        os.rename(os.path.join(logs, "dvwa"), os.path.join(logs, "away"))
        ok(until(lambda: absent(site)), "the log goes away: all as without one")


def run():
    counts = [0, 0]

    def ok(cond, name):
        counts[0 if cond else 1] += 1
        if not cond:
            print("FAIL", name)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for test in (test_kinds, test_login_redirect, test_classes, test_bad, test_replaced, test_window, test_join, test_acting, test_many_paths, test_ambiguous, test_lines_gone, test_restart, test_not_held, test_live_then_gone, test_idle, test_first_load, test_placeholder, test_join_cost, test_caps, test_missed, test_server):
            try:
                test(ok, tmp)
            except Exception as e:
                traceback.print_exc()
                ok(False, f"{test.__name__} stopped: {type(e).__name__}")
    return tuple(counts)


if __name__ == "__main__":
    passed, failed = run()
    print(f"passed {passed}, failed {failed}")
    sys.exit(1 if failed else 0)
