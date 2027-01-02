"""The page model of the target's access log (static/requests-model.js) alone: a blank page with a made-up model in ONE
headless Edge, under the shared test lock."""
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
import * as R from "/static/requests-model.js";
window.R = R; window.ready = 1;
</script>"""
T = 1767322800000        # 2026-01-02T03:00:00Z in ms: the clock of sparks


def check(name, cond, detail=""):
    (passed if cond else failed).append(name)
    if not cond:
        print("FAIL:", name, detail)


def iso(secs):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(T / 1000 + secs))


def req(path, kind="miss", status=404):
    return {"path": path, "status": status, "kind": kind, "method": "GET"}


def line(i, reqs=None, end=0, agent="a1"):
    return {"id": i, "agent": agent, "started": iso(end or 0), "ended": None if end is None else iso(end),
            **({"requests": reqs} if reqs else {})}


def answer(on_map=True, **n):
    return {**{k: 0 for k in ("ok", "miss", "login", "refused", "error")}, **n, "last": iso(0), "on_map": on_map}


MODEL = {"surface": {"points": [], "links": [],
                     "path_status": {"/a": answer(ok=2), "/new": answer(False, ok=1, miss=1), "/gone": answer(False, miss=3),
                                     "/admin": answer(login=2), "/mixed": answer(login=1, ok=1), "/shut": answer(False, login=1)},
                     "run_requests": {"total": 12, "ok": 4, "miss": 4, "login": 4, "refused": 0, "error": 0, "discovered": 1}},
         "tool_lines": [line("l1", [req("/gone"), req("/a", "ok", 200)])], "agents": [{"id": "a1", "status": "running"}]}


def main():
    if not take_lock(1800):
        print("could not get the test lock; nothing was run")
        return 2
    tmp = tempfile.mkdtemp(prefix="am_requestsmodel_")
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
        check("exports", ev("Object.keys(R).sort()") == ["answers", "callRequests", "missRate", "sparks"], ev("Object.keys(R)"))
        got = ev(f"(() => {{ const a = R.answers({json.dumps(MODEL)}); return {{...a, map: a.byPath instanceof Map, byPath: [...a.byPath.keys()], n: a.byPath.get('/gone').miss}}; }})()")
        check("answers: has, totals, byPath", got["has"] and got["totals"] == MODEL["surface"]["run_requests"] and got["map"] and len(got["byPath"]) == 6 and got["n"] == 3, got)
        check("discovered: ok and off the map", got["discovered"] == ["/new"], got["discovered"])
        check("blocked: every answer is login", got["blocked"] == ["/admin", "/shut"], got["blocked"])
        bare = {"surface": {"points": [], "links": []}, "tool_lines": [line("l1")], "agents": []}
        got = ev(f"(() => {{ const m = {json.dumps(bare)}, a = R.answers(m); return [a.has, a.totals, a.byPath.size, a.discovered, a.blocked, R.callRequests(m, 'l1'), R.sparks(m, {T}, null).live]; }})()")
        check("without a log: nothing", got == [False, None, 0, [], [], [], []], got)
        css = {"surface": {"path_status": {"/s.CSS": answer(False, ok=1), "/a.min.js": answer(False, ok=2), "/r.txt": answer(False, ok=1), "/d.x/page": answer(False, ok=1)}}}
        got = ev(f"R.answers({json.dumps(css)}).discovered")
        check("discovered: not a static file", got == ["/r.txt", "/d.x/page"], got)
        got = ev(f"[R.callRequests({json.dumps(MODEL)}, 'l1'), R.callRequests({json.dumps(MODEL)}, 'none')]")
        check("callRequests", got == [MODEL["tool_lines"][0]["requests"], []], got)

        def spark(lines, secs, keep=True, status="running"):
            m = {"tool_lines": lines, "agents": [{"id": "a1", "status": status}]}
            return ev(f"(() => {{ const r = R.sparks({json.dumps(m)}, {T + int(secs * 1000)}, {'window.had' if keep else 'null'}); window.had = r.had; return r.live; }})()")
        ids = lambda *a, **k: [s["id"] for s in spark(*a, **k)]
        one = MODEL["tool_lines"]
        got = spark(one, 1, False)
        check("a spark: misses only, its keys", got == [{"id": "l1:0", "agent": "a1", "path": "/gone", "status": 404, "at": T + 1000}], got)
        got = [ids(one, 2.4), ids(one, 2.5), ids(one, 3)]
        check("live 1.5 s, no replay", got == [["l1:0"], [], []], got)
        check("older than 30 s: never", ids(one, 31, False) == [] and ids(one, 31.1) == [])
        check("within 30 s", ids(one, 30, False) == ["l1:0"])
        flying = [line("f", [req("/x")], None)]
        ev(f"window.had = R.sparks({json.dumps({'tool_lines': []})}, {T}, null).had")       # a prior look: the line is new since then
        check("a line in flight sparks, however long", ids(flying, 500) == ["f:0"])
        check("an agent that is over has no line in flight", ids(flying, 500, False, "done") == [])
        six = [line("m", [req(f"/{n}") for n in range(6)])]
        got = [ids(six, 1, False), ids(six, 2), ids(six, 2.5), ids(six, 40)]
        check("4 at once, the rest queued and kept", got == [[f"m:{n}" for n in range(4)]] * 2 + [["m:4", "m:5"], []], got)
        check("had is not changed", ev(f"(() => {{ const m = {json.dumps({'tool_lines': six})}, h = R.sparks(m, {T}, null).had, s = JSON.stringify(h); R.sparks(m, {T + 9000}, h); return JSON.stringify(h) === s; }})()"))
        got = ev("[R.missRate({requests: 8, misses: 2}), R.missRate({requests: 3, misses: 0}), R.missRate({requests: 0, misses: 0}), R.missRate({})]")
        check("missRate", got == [0.25, 0, None, None], got)
    finally:
        if edge:
            select_tests.kill_tree(edge)
        if srv:
            srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        drop_lock()
    print(f"uitest_requestsmodel: {len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
