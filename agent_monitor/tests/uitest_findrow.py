"""The findings filter row of the call paths (static/views/findrow.js) alone: a blank page with made-up runs in ONE headless
Edge, under the shared test lock.  --shots <folder> also saves one screenshot there."""
import base64, functools, http.server, json, os, shutil, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
ROOT = os.path.dirname(APP)
sys.path[:0] = [ROOT, os.path.join(ROOT, "devtools"), os.path.join(ROOT, "devtools", "uitest")]
import select_tests, uihelp
from uitest import WS
from agent_monitor.tests import drop_lock, take_lock

passed, failed = [], []

PAGE = """<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/static/base.css"><style>body{padding:20px}</style>
<div id="host"></div>
<script type="module">
import { findingsRow } from "/static/views/findrow.js";
import * as P from "/static/paths-model.js";
window.P = P; window.row = null;
window.mount = model => { row?.destroy(); row = findingsRow(document.getElementById("host"), {}); row.update(model); };
window.ready = 1;
</script>"""
BASE = "http://shop.test:3001"
T = "2026-01-02T03:00:%02d.000Z"


def check(name, cond, detail=""):
    (passed if cond else failed).append(name)
    if not cond:
        print("FAIL:", name, detail)


def run(points, findings):
    """A made-up run: one call per point, each on the path of its point; findings are placed on the points' labels."""
    pts = [{"id": f"p{i}", "label": f"/p{i}", "state": "vulnerable"} for i in range(points)]
    lines = [{"id": f"c{i}", "agent": "a1", "conversation": "c1", "tool": "shell", "text": f"t{i}", "status": "ok",
              "time": T % i, "started": T % i, "ended": T % i, "paths": [BASE + f"/p{i}"]} for i in range(points)]
    return {"run": {"id": "r", "status": "running"}, "plugin": {"name": "x"}, "live": True, "settled": True, "tool_lines": lines,
            "conversations": [], "agents": [{"id": "a1", "name": "a1", "status": "running"}],
            "surface": {"points": pts, "links": [], "path_points": {BASE + f"/p{i}": f"p{i}" for i in range(points)}},
            "map": {"layers": [], "assets": [], "endpoints": [], "vulns": []},
            "findings": [dict(f, location=f"/p{i}", agent="a1") for i, f in findings]}


SMALL = run(3, [(0, {"id": "f0", "title": "SQL injection", "level": "critical"}), (1, {"id": "f1", "title": "XSS", "level": "high"}),
                (2, {"id": "f2", "title": "XSS again", "level": "high"})])
WIDE = run(9, [(i, {"id": f"f{i}", "rule": f"kind {i}", "title": "made up"}) for i in range(9)])
NONE = run(2, [])
LOOSE = dict(run(0, []), findings=[{"id": "g0", "rule": "sqli", "level": "error", "raw": "high"}, {"id": "g1", "level": "error", "raw": "high"}, {"id": "g2", "level": "note"}])      # no call names them


def main():
    shots = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else None
    if not take_lock(1800):
        print("could not get the test lock; nothing was run")
        return 2
    tmp = tempfile.mkdtemp(prefix="cp_findrow_")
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
        edge = uihelp.start_edge(tmp, port, "900,300")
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

        ws.call("Page.navigate", url=f"http://127.0.0.1:{srv.server_address[1]}/index.html")
        if not until("window.ready === 1"):
            raise RuntimeError("the test page did not start")
        box = "document.querySelector('.cp-find')"

        ev(f"window.SMALL = {json.dumps(SMALL)}; window.WIDE = {json.dumps(WIDE)}; window.NONE = {json.dumps(NONE)}; mount(SMALL)")
        check("one toggle per kind, each pressed", ev(f"[...{box}.querySelectorAll('.cp-kind')].map(b => [b.dataset.kind, b.getAttribute('aria-pressed')])") == [["critical", "true"], ["high", "true"]], ev(f"{box}.innerHTML"))
        check("the row is shown", ev(f"!{box}.hidden"))
        ev("document.querySelector('[data-kind=critical]').click()")
        check("a toggle sets hideKinds", ev("P.pathState.hideKinds") == ["critical"] and ev("document.querySelector('[data-kind=critical]').getAttribute('aria-pressed')") == "false")
        ev("document.querySelector('[data-kind=critical]').click()")
        check("the toggle back shows it again", ev("P.pathState.hideKinds") == [] and ev("document.querySelector('[data-kind=critical]').getAttribute('aria-pressed')") == "true")
        ev("document.querySelector('.cp-switch').click()")
        check("labels: breached only is a switch", ev("P.pathState.breachedLabelsOnly") is True and ev("document.querySelector('.cp-switch').getAttribute('aria-checked')") == "true")
        ev("document.querySelector('.cp-switch').click()")
        check("the switch goes back", ev("P.pathState.breachedLabelsOnly") is False)

        ev("mount(WIDE)")
        check("eight toggles, then +1 more", ev(f"document.querySelectorAll('.cp-find > .cp-kind').length") == 8 and ev("document.querySelector('.cp-more').textContent") == "+1 more")
        check("the rest sit in the hidden list", ev("document.querySelector('.cp-more-list').hidden") is True and ev("document.querySelectorAll('.cp-more-list .cp-kind').length") == 1)
        ev("document.querySelector('.cp-more').click()")
        check("+1 more opens the rest", ev("!document.querySelector('.cp-more-list').hidden") and ev("document.querySelector('.cp-more').getAttribute('aria-expanded')") == "true")
        ev("document.querySelector('[data-kind=\"kind 8\"]').click()")
        check("a toggle in the rest sets hideKinds", ev("P.pathState.hideKinds") == ["kind 8"])
        if shots:
            os.makedirs(shots, exist_ok=True)
            with open(os.path.join(shots, "findrow.png"), "wb") as f:
                f.write(base64.b64decode(ws.call("Page.captureScreenshot", format="png")["data"]))
        ev("P.setPath({hideKinds: []})")

        ev(f"mount({json.dumps(LOOSE)})")
        kinds = f"[...{box}.querySelectorAll('.cp-kind')].map(b => b.dataset.kind)"
        check("a finding no call is tied to has its toggle: its rule, else its level in the framework's word", ev(kinds) == ["sqli", "high", "note"], ev(kinds))
        ev(f"window.first = {box}.querySelector('.cp-kind'); first.focus(); row.update({json.dumps(dict(LOOSE, tool_lines=SMALL['tool_lines']))})")
        check("a change of the model that brings no new kind keeps the buttons and the focus", ev("first.isConnected && document.activeElement === first"))
        ev("mount(NONE)")
        check("no findings: hidden", ev(f"{box}.hidden") is True)
        ev("mount(SMALL); P.setPath({level: 'min'})")
        check("level min: hidden", ev(f"{box}.hidden") is True)
        ev("P.setPath({level: 'full'})")
        check("back at full: shown again", ev(f"!{box}.hidden"))
        ev("row.destroy()")
        check("destroy removes the row", ev(f"!{box}") and ev("P.pathState.hideKinds") == [])
    finally:
        if edge:
            select_tests.kill_tree(edge)
        if srv:
            srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        drop_lock()
    print(f"uitest_findrow: {len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
