"""The PATHS strip of the Target view alone, and the small page runner the other call-path panel tests use.
--shots <folder> also saves a screenshot there."""
import base64, functools, http.server, json, os, shutil, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
ROOT = os.path.dirname(APP)
sys.path[:0] = [ROOT, os.path.join(ROOT, "devtools"), os.path.join(ROOT, "devtools", "uitest")]
import select_tests, uihelp
from uitest import WS
from agent_monitor.tests import drop_lock, take_lock

BASE = "http://shop.test:3001"
HEAD = """<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/static/base.css"><style>body{padding:20px}#root{width:%s}</style><div id="root"></div>
<script type="module">
window.$ = s => document.querySelector(s); window.$$ = s => [...document.querySelectorAll(s)];
%s
window.ready = 1;
</script>"""


def line(i, agent="a1", paths=None, text=None, **more):
    t = f"2026-01-02T03:{i:02}:00.000Z"
    return {"id": f"l{i}", "agent": agent, "conversation": "c-" + agent, "tool": "shell", "text": text or f"n{i}", "status": "ok",
            "time": t, "started": t, "ended": t, **({"paths": [BASE + p for p in paths]} if paths else {}), **more}


# l1 reaches nothing, l2 an endpoint only, l3 and l4 an asset through a finding
MODEL = {
    "run": {"id": "r", "status": "done"}, "plugin": {"name": "x"}, "live": True, "settled": True, "conversations": [], "selection": None,
    "agents": [{"id": "a1", "name": "worker", "status": "running"}, {"id": "a2", "name": "planner", "status": "done"}], "branch": {"a1": 1, "a2": 2},
    "tool_lines": [line(1, "a2", text="add the upload form"), line(2, "a2", ["/about"]), line(3, "a1", ["/login"]), line(4, "a1", ["/login"])],
    "surface": {"points": [{"id": "p-login", "label": "/login", "state": "vulnerable"}, {"id": "p-about", "label": "/about", "state": "untested"}], "links": [],
                "path_points": {BASE + "/login": "p-login", BASE + "/about": "p-about"}},
    "map": {"layers": [{"id": "shell"}, {"id": "data"}], "assets": [{"id": "db", "layer": "data", "label": "database"}],
            "endpoints": [{"id": "e-login", "path": "/login", "points": ["p-login"]}],
            "vulns": [{"id": "v1", "endpoint": "e-login", "state": "found", "title": "injection", "reaches": ["db"]}]},
    "findings": [{"id": "f1", "title": "SQL injection", "level": "critical", "location": "/login", "agent": "a1"}],
}


def run(name, script, body, width="1100px", size="1160,600"):
    """A blank page with `script` as its module, then body(ev, check, shot, until)."""
    shots = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else None
    if not take_lock(1800):
        print("could not get the test lock; nothing was run")
        return 2
    passed, failed = [], []
    tmp = tempfile.mkdtemp(prefix="am_" + name + "_")
    edge = srv = None
    try:
        shutil.copytree(os.path.join(APP, "static"), os.path.join(tmp, "static"))
        with open(os.path.join(tmp, "index.html"), "w", encoding="utf-8") as f:
            f.write(HEAD % (width, script))

        class H(http.server.SimpleHTTPRequestHandler):
            extensions_map = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(H, directory=tmp))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = uihelp.free_port()
        edge = uihelp.start_edge(tmp, port, size)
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

        def check(label, cond, detail=""):
            (passed if cond else failed).append(label)
            if not cond:
                print("FAIL:", label, detail)

        def shot(file):
            if shots:
                os.makedirs(shots, exist_ok=True)
                time.sleep(0.3)
                with open(os.path.join(shots, file), "wb") as f:
                    f.write(base64.b64decode(ws.call("Page.captureScreenshot", format="png")["data"]))

        ws.call("Page.navigate", url=f"http://127.0.0.1:{srv.server_address[1]}/index.html")
        if not until("window.ready === 1"):
            raise RuntimeError("the test page did not start")
        body(ev, check, shot, until)
    finally:
        if edge:
            select_tests.kill_tree(edge)
        if srv:
            srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        drop_lock()
    print(f"uitest_{name}: {len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


SCRIPT = """import { pathsStrip } from "/static/views/paths.js";
import * as P from "/static/paths-model.js";
window.P = P; window.strip = pathsStrip($("#root"));"""


def body(ev, check, shot, until):
    ev(f"strip.update({json.dumps(MODEL)})")
    until("$('.cp-strip').style.visibility === '' && getComputedStyle($('.cp-strip')).display === 'grid'")
    check("a row per agent", ev("$$('.cp-lane').map(l => [l.dataset.agent, l.children.length])") == [["a1", 2], ["a2", 2]], ev("$$('.cp-lane').map(l => l.children.length)"))
    check("tick style by reach", ev("$$('.cp-tk').map(t => [t.dataset.call, ['none', 'endpoint', 'asset'].find(r => t.classList.contains('cp-' + r))]).sort()")
          == [["l1", "none"], ["l2", "endpoint"], ["l3", "asset"], ["l4", "asset"]])
    check("the newest call is at the live edge", ev("$('[data-call=l4]').style.left === '100%' && $('[data-call=l4]').classList.contains('cp-now')"))
    check("ticks are labelled buttons", ev("$$('.cp-tk').every(t => t.tagName === 'BUTTON' && t.getAttribute('aria-label'))"))
    check("no chip pressed at first", ev("$$('.cp-chip').map(c => c.textContent + c.getAttribute('aria-pressed'))") == ["workerfalse", "plannerfalse", "target calls onlyfalse"])
    ev("$$('.cp-chip')[0].click()")
    check("an agent chip sets the state and dims the other row", ev("P.pathState.agents") == ["a1"] and ev("$$('.cp-lane').map(l => l.classList.contains('cp-dim'))") == [False, True])
    ev("$$('.cp-chip')[0].click(); $$('.cp-chip')[2].click()")
    check("target calls only sets the state and dims the rest", ev("[P.pathState.agents.length, P.pathState.targetOnly]") == [0, True] and ev("$$('.cp-tk.cp-dim').map(t => t.dataset.call)") == ["l1"])
    ev("$$('.cp-chip')[2].click(); $('[data-call=l3]').click()")
    check("a tick pins and is ringed", ev("[P.pathState.pinned, P.pathState.follow]") == ["l3", False] and ev("$$('.cp-tk.cp-pin').map(t => t.dataset.call)") == ["l3"])
    shot("strip.png")
    check("an ended run's strip does not say live", ev("!$('.cp-live') && !!$('.cp-window') && $('.cp-window').textContent.startsWith('last 10 min')"), ev("$('.cp-axis').textContent"))
    now = time.time()
    iso = lambda s: time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(now - s))
    long = dict(MODEL, run={"id": "r", "status": "running"}, tool_lines=[line(1, "a1", started=iso(900), time=iso(900), ended=None)])
    ev(f"strip.update({json.dumps(long)})")
    got = ev("$$('.cp-tk').map(t => [t.closest('.cp-lane').dataset.agent, t.style.left, t.style.width])")
    check("a call running for 15 minutes shows on its agent's row", got == [["a1", "0%", "100%"]], got)
    ev("P.setPath({level: 'min'})")
    check("hidden at min", ev("$('.cp-strip').hidden && getComputedStyle($('.cp-strip')).display === 'none'"))
    ev("P.setPath({level: 'full'}); strip.destroy()")
    check("destroy leaves nothing", ev("!$('.cp-strip')"))


if __name__ == "__main__":
    sys.exit(run("paths", SCRIPT, body))
