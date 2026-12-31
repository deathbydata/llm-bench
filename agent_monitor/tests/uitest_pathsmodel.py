"""The shared data and state of the call paths (static/paths-model.js) alone: a blank page with a made-up model in ONE headless
Edge, under the shared test lock."""
import functools, http.server, json, os, shutil, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
ROOT = os.path.dirname(APP)
sys.path[:0] = [ROOT, os.path.join(ROOT, "devtools"), os.path.join(ROOT, "devtools", "uitest")]
import select_tests, uihelp
from uitest import WS
from agent_monitor.tests import drop_lock, take_lock

passed, failed = [], []

PAGE = """<!doctype html><meta charset="utf-8"><script type="module">
import * as P from "/static/paths-model.js";
window.P = P; window.ready = 1;
</script>"""
BASE = "http://shop.test:3001"
T = 1767322800000        # 2026-01-02T03:00:00Z in ms: the clock of flights


def check(name, cond, detail=""):
    (passed if cond else failed).append(name)
    if not cond:
        print("FAIL:", name, detail)


def line(i, agent="a1", paths=None, **more):
    t = f"2026-01-02T03:00:{i:02}.000Z"
    return {"id": f"l{i}", "agent": agent, "conversation": "c-" + agent, "tool": "shell", "text": f"n{i}", "status": "ok",
            "time": t, "started": t, "ended": t, **({"paths": paths} if paths else {}), **more}


MODEL = {
    "tool_lines": [line(3, "a2", [BASE + "/search"]), line(1), line(2, "a1", [BASE + "/login"]),
                   line(4, "a1", [BASE + "/about", BASE + "/login"]), line(5, "a2", [BASE + "/nowhere"], ended=None)],
    "surface": {"points": [{"id": "p-login", "label": "/login", "state": "vulnerable"}, {"id": "p-search", "label": "/search", "state": "untested"},
                           {"id": "p-about", "label": "/about", "state": "untested"}], "links": [],
                "path_points": {BASE + "/login": "p-login", BASE + "/search": "p-search", BASE + "/about": "p-about"}},
    "map": {"layers": [{"id": "shell"}, {"id": "data"}], "assets": [{"id": "db", "layer": "data"}],
            "endpoints": [{"id": "e-login", "path": "/login", "points": ["p-login"]}],
            "vulns": [{"id": "v1", "endpoint": "e-login", "state": "found", "title": "injection", "reaches": ["shell", "db"]}]},
    "findings": [{"id": "f1", "title": "SQL injection", "level": "critical", "raw": "crit", "location": "/login", "agent": "a1"}],
}


def call(i, start=0, end=None):
    iso = lambda s: time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(T / 1000 + s))
    return {"id": i, "started": iso(start), "ended": None if end is None else iso(end)}


def main():
    if not take_lock(1800):
        print("could not get the test lock; nothing was run")
        return 2
    tmp = tempfile.mkdtemp(prefix="am_pathsmodel_")
    edge = srv = None
    try:
        shutil.copytree(os.path.join(APP, "static"), os.path.join(tmp, "static"))
        with open(os.path.join(tmp, "index.html"), "w", encoding="utf-8") as f:
            f.write(PAGE)

        class H(http.server.SimpleHTTPRequestHandler):
            extensions_map = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(H, directory=tmp))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = uihelp.free_port()
        edge = uihelp.start_edge(tmp, port, "600,400")
        ws = uihelp.connect(WS, port)

        def ev(js):
            r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in r:
                raise RuntimeError(json.dumps(r["exceptionDetails"])[:600])
            return r["result"].get("value")

        def until(js, secs=30):
            t0 = time.time()
            while time.time() - t0 < secs:
                if ev(js):
                    return True
                time.sleep(0.05)
            return False

        def start():
            ws.call("Page.navigate", url=f"http://127.0.0.1:{srv.server_address[1]}/index.html")
            if not until("window.ready === 1"):
                raise RuntimeError("the test page did not start")

        start()
        check("exports", ev("Object.keys(P).sort()") == ["callPaths", "flights", "onPath", "pathState", "setPath", "visibleCalls"], ev("Object.keys(P)"))
        calls = ev(f"window.calls = P.callPaths({json.dumps(MODEL)})")
        by = {c["id"]: c for c in calls}
        check("oldest first, one per line", [c["id"] for c in calls] == ["l1", "l2", "l3", "l4", "l5"])
        check("a call's keys", sorted(by["l1"]) == sorted("id agent tool text time started ended reach point asset finding touched".split()), sorted(by["l1"]))
        got = [(by[i]["reach"], by[i]["point"], by[i]["asset"], by[i]["finding"], by[i]["touched"]) for i in ("l1", "l5")]
        check("reach: none", got == [("none", None, None, None, 0)] * 2, got)
        check("reach: endpoint", (by["l3"]["reach"], by["l3"]["point"], by["l3"]["asset"], by["l3"]["finding"]) == ("endpoint", "p-search", None, None), by["l3"])
        check("reach: asset, with the finding", (by["l2"]["reach"], by["l2"]["point"], by["l2"]["asset"], by["l2"]["finding"]) == ("asset", "p-login", "db", {"title": "SQL injection", "level": "critical", "raw": "crit"}), by["l2"])
        check("of several paths the one that reaches furthest", by["l4"]["point"] == "p-login")
        check("touched counts the run's calls on the point", [c["touched"] for c in calls] == [0, 2, 1, 2, 0], [c["touched"] for c in calls])
        check("a model without path_points or a map", ev("P.callPaths({tool_lines: [{id: 'x', paths: ['/a']}], surface: {points: [], links: []}, findings: []})[0].reach") == "none")

        def seen(agents, only):
            return ev(f"P.visibleCalls(calls, {json.dumps({'agents': agents, 'targetOnly': only})}).map(c => c.id)")
        check("no filter", seen([], False) == ["l1", "l2", "l3", "l4", "l5"])
        check("by agent", seen(["a2"], False) == ["l3", "l5"])
        check("target calls only", seen([], True) == ["l2", "l3", "l4"])
        check("both filters", seen(["a2"], True) == ["l3"])

        def fly(cs, secs, keep=True):
            return ev(f"(() => {{ const r = P.flights({json.dumps(cs)}, {T + int(secs * 1000)}, {'window.had' if keep else 'null'}); window.had = r.had; return r.live; }})()")
        running = [call("r")]
        check("in flight is live, however long", fly(running, 100, False) == ["r"] and fly(running, 500) == ["r"])
        check("seen in flight: no replay after its end", fly([call("r", 0, 500)], 500.1) == [])
        quick = [call("q", 10, 10)]
        got = [fly(quick, 11, False), fly(quick, 12.4), fly(quick, 12.6), fly(quick, 13)]
        check("a quick call replays 1.5 s", got == [["q"], ["q"], [], []], got)
        slow = [call("s", 0, 2)]
        got = [fly(slow, 5, False), fly(slow, 6.9), fly(slow, 7.1)]
        check("a longer call replays its real duration", got == [["s"], ["s"], []], got)
        check("first seen older than 30 s: never", fly([call("o", 0, 1)], 31.5, False) == [] and fly([call("o", 0, 1)], 31.6) == [])
        check("first seen within 30 s: replayed", fly([call("y", 0, 1)], 30.9, False) == ["y"])
        five = [call(i, n, n) for n, i in enumerate("abcde")]
        got = [fly(five, 6, False), fly(five, 7), fly(five, 7.6), fly(five, 9.2), fly(five, 40)]
        check("three at once, the rest queued in order", got == [["a", "b", "c"], ["a", "b", "c"], ["d", "e"], [], []], got)
        got = [fly(five, 6, False), fly(five, 40)]
        check("a queued replay older than 30 s is dropped", got[1] == [] and fly(five, 41) == [], got)
        long = [call("t", 0, 600)]
        got = [fly(long, 620, False), fly(long, 622.9), fly(long, 623.1)]
        check("a 10-minute call that ended 20 s ago replays at most 3 s", got == [["t"], ["t"], []], got)
        old = {"tool_lines": [{"id": "m", "agent": "a1", "started": call("m")["started"], "ended": None,
                               "requests": [{"kind": "miss", "path": "/x", "status": 404}]}]}
        got = ev(f"import('/static/requests-model.js').then(R => {{ const m = {json.dumps(old)}; return [R.sparks(m, {T + 60000}).live.length, R.sparks(m, {T + 60000}, {{seen: {{}}, queue: []}}).live.length]; }})")
        check("an old miss of a call in flight does not spark on the first look", got == [0, 1], got)
        fly(five, 6, False)
        check("in flight does not take a replay's place", fly(five + [call("r", 6)], 6.1) == ["a", "b", "c", "r"])
        check("had is not changed", ev(f"(() => {{ const h = P.flights({json.dumps(five)}, {T + 6000}).had, s = JSON.stringify(h); P.flights({json.dumps(five)}, {T + 9000}, h); return JSON.stringify(h) === s; }})()"))

        state = lambda: ev("P.pathState")
        check("defaults", state() == {"pinned": None, "hover": None, "follow": True, "agents": [], "targetOnly": False, "level": "full",
                                      "hideKinds": [], "breachedLabelsOnly": False, "transcript": "open", "expanded": False}, state())
        ev("window.told = []; window.off = P.onPath(s => told.push([s.pinned, s.follow])); P.setPath({pinned: 'l2'})")
        check("a pin stops following", ev("told") == [["l2", False]], ev("told"))
        ev("P.setPath({follow: true})")
        check("follow clears the pin", ev("told.at(-1)") == [None, True], ev("told"))
        ev("off(); P.setPath({hover: 'l1'})")
        check("unsubscribe", ev("told.length") == 2)
        ev("P.setPath({pinned: 'l2', agents: ['a1'], targetOnly: true, expanded: true, level: 'min', hideKinds: ['sqli'], breachedLabelsOnly: true, transcript: 'min'}); window.ready = 0")
        start()
        s = state()
        check("four keys persist across a reload", (s["level"], s["hideKinds"], s["breachedLabelsOnly"], s["transcript"]) == ("min", ["sqli"], True, "min"), s)
        check("the others do not", (s["pinned"], s["hover"], s["follow"], s["agents"], s["targetOnly"], s["expanded"]) == (None, None, True, [], False, False), s)
        ev("localStorage.setItem('am-paths', 'not json'); window.ready = 0")
        start()
        check("a bad saved value leaves the defaults", state()["level"] == "full")
    finally:
        if edge:
            select_tests.kill_tree(edge)
        if srv:
            srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        drop_lock()
    print(f"uitest_pathsmodel: {len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
