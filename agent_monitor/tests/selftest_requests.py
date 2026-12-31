"""Self-test of the target's access log (core/requests.py and the server's part) on invented lines: python -m agent_monitor.tests.selftest_requests"""
import json
import os
import sys
import tempfile
import traceback

from .. import targets
from ..core import requests, touches
from ..server import app as server
from .selftest_base import append, rec, until
from .selftest_touches import reply, table
from .selftest_wireup import A, B, Site, make_run, write

DAY = "2026-01-02"
MAP = {"name": "shop", "match": {}, "vulns": [], "endpoints": [
    {"id": "login", "path": "/login.php"}, {"id": "a", "path": "/a"}, {"id": "b", "path": "/b/{id}"}]}
WINDOW = requests.window({"started": f"{DAY}T03:00:00Z", "status": "running"})


def entry(path, status=200, at="03:04:08", **kw):
    return {"v": 1, "time": f"{DAY}T{at}+00:00", "method": "GET", "path": path, "status": status, **kw}


def tool(name, start, end=None, *paths, agent="one"):
    return requests.Line(name, agent, f"{DAY}T{start}Z", end and f"{DAY}T{end}Z", paths)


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
    ok(shot.run_requests == {"total": 8, "ok": 1, "redirect": 1, "miss": 1, "login": 2, "refused": 1, "error": 1, "other": 1, "discovered": 1, "discovered_shown": 1}, f"the run's {shot.run_requests}")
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
    ok(shot.agents == {"one": (15, 0, 4)}, f"redirects per agent {shot.agents}")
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
    ok(got.fits(MAP, start, end) and not got.fits(MAP, start, None) and not got.fits(dict(MAP), start, end), "another window or map counts anew")
    live = requests.Answers(MAP, start, None)
    live.take(log)
    ok(not live.fits(MAP, start, end), "a run found to have ended before what was counted counts anew")


def test_join(ok, tmp):
    def of(entries, *lines, over=()):
        got, _, _ = answers(tmp, f"join{next(names)}", *entries)
        got.over = frozenset(over)
        shot, said = got.join(list(lines))
        return {k: [r["path"] for r in v[0]] for k, v in said.items()}, shot.agents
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
    ok(shot.agents == {"one": (2, 1, 0)} and list(said) == ["t9"], f"a line that is no longer held keeps its agent's count {shot.agents}")
    ok(got.join([first._replace(paths=()), second._replace(started=first.started, paths=())])[0].agents == {"one": (1, 1, 0)}, "a join is made again when the lines change")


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
        line, s = site.get("/api/state")["tool_lines"][0], get(site, "surface")
        ok(line["requests"] == [{"path": "/vulnerabilities/brute", "status": 200, "kind": "ok", "method": "GET"}, {"path": "/not/there", "status": 404, "kind": "miss", "method": "GET"},
                                {"path": "/robots.txt", "status": 200, "kind": "ok", "method": "GET"}] and "requests_more" not in line, f"oldest first {line['requests']}")
        ok(s["path_status"]["/vulnerabilities/brute"]["on_map"] and s["run_requests"] == {"total": 3, "ok": 2, "redirect": 0, "miss": 1, "login": 0, "refused": 0, "error": 0, "other": 0, "discovered": 1, "discovered_shown": 1}, f"the run {s['run_requests']}")
        ok({a["id"]: (a["requests"], a["misses"], a["redirects"]) for a in get(site, "tree")["agents"]} == {A: (0, 0, 0), B: (3, 1, 0)}, "each agent's counts")
        ok("/not/there" not in s["path_points"] and site.get("/api/map?plugin=strix&run=r1")["extras"]["points"].count("/not/there") == 0, "nor is it on the map")
        seq = site.app.store.seq
        append(file, json.dumps(entry("/not/there", at="03:04:09")).encode() + b"\n")
        ok(until(lambda: points(site) == every), "once it answers it is a point")
        ok(until(lambda: len((site.get(f"/api/state?after={seq}")["tool_lines"] or [{}])[0].get("requests", ())) == 4)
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
        for test in (test_kinds, test_login_redirect, test_classes, test_bad, test_replaced, test_window, test_join, test_join_cost, test_caps, test_missed, test_server):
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
