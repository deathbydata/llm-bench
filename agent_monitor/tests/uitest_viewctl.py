"""The view controls of the call paths (static/views/viewctl.js) alone: a blank page with a made-up target in ONE headless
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
<div id="host"></div><div id="tgt" style="height:120px">made-up target
<div class="tv-legend">legend</div><div class="gv-legend">legend</div><div class="al-ticker">ticker</div><div class="cp-strip">paths</div>
<span class="tv-label point">endpoint</span><span class="tv-label agent" data-kind="asset">asset</span><span class="tv-label region">region</span><span class="tv-label agent">agent name</span>
<span class="tv-label call">call</span><button class="cp-ride" style="display:flex">ride</button><span class="cp-hop" style="display:grid">1</span></div>
<script type="module">
import { viewControls } from "/static/views/viewctl.js";
import * as P from "/static/paths-model.js";
window.P = P; window.c = null;
window.mount = (withTarget) => { c?.destroy(); c = viewControls(document.getElementById("host"), {}, withTarget ? { target: document.getElementById("tgt") } : {}); };
window.ready = 1;
</script>"""


def check(name, cond, detail=""):
    (passed if cond else failed).append(name)
    if not cond:
        print("FAIL:", name, detail)


def main():
    shots = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else None
    if not take_lock(1800):
        print("could not get the test lock; nothing was run")
        return 2
    tmp = tempfile.mkdtemp(prefix="cp_viewctl_")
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
        edge = uihelp.start_edge(tmp, port, "700,400")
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

        def shot(name):
            if shots:
                os.makedirs(shots, exist_ok=True)
                with open(os.path.join(shots, name), "wb") as f:
                    f.write(base64.b64decode(ws.call("Page.captureScreenshot", format="png")["data"]))

        start()
        ev("mount(true)")
        check("five buttons: expand, full screen and three levels", ev("document.querySelectorAll('.cp-ctl .cp-btn').length") == 5)
        check("full screen shows with a target", ev("!document.querySelector('.cp-full').hidden"))
        check("the level starts at full", ev("document.querySelector('[data-level=full]').getAttribute('aria-pressed')") == "true")

        ev("document.querySelector('.cp-expand').click()")
        check("expand fills the window", ev("P.pathState.expanded") is True and ev("document.getElementById('tgt').classList.contains('cp-expanded')"))
        check("expand says return and is pressed", ev("document.querySelector('.cp-expand').textContent") == "return" and ev("document.querySelector('.cp-expand').getAttribute('aria-pressed')") == "true")
        ev("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))")
        check("Escape returns", ev("P.pathState.expanded") is False and ev("!document.getElementById('tgt').classList.contains('cp-expanded')"))
        ev("document.querySelector('.cp-expand').click()")
        ev("document.querySelector('.cp-expand').click()")
        check("the button returns too", ev("P.pathState.expanded") is False and ev("document.querySelector('.cp-expand').textContent") == "expand")

        ev("document.querySelector('[data-level=less]').click()")
        check("less is the level, and pressed alone", ev("P.pathState.level") == "less" and ev("[...document.querySelectorAll('.cp-level')].filter(b => b.getAttribute('aria-pressed') === 'true').map(b => b.dataset.level)") == ["less"])
        ev("document.querySelector('[data-level=min]').click()")
        check("min is the level", ev("P.pathState.level") == "min")
        start()
        ev("mount(true)")
        check("the level survives a reload", ev("document.querySelector('[data-level=min]').getAttribute('aria-pressed')") == "true" and ev("P.pathState.level") == "min")
        shot("viewctl.png")
        ev("document.querySelector('[data-level=full]').click()")

        order = ["legend", "ticker", "paths", "labels", "calls"]
        owns = {"legend": [".tv-legend", ".gv-legend"], "ticker": [".al-ticker"], "paths": [".cp-strip"],
                "labels": [".tv-label.point", ".tv-label[data-kind=asset]", ".tv-label.region"],
                "calls": [".tv-label.call", ".cp-ride", ".cp-hop"]}
        every = [s for p in order for s in owns[p]] + [".tv-label.agent:not([data-kind])"]

        def gone():
            return ev("%s.filter(s => getComputedStyle(document.querySelector('#tgt ' + s)).display === 'none')" % json.dumps(every))

        def pressed():
            return ev("[...document.querySelectorAll('.cp-show .cp-btn')].map(b => b.getAttribute('aria-pressed'))")

        check("five toggles in order, after the view controls", ev("[...document.querySelectorAll('#host > :last-child.cp-show button.cp-btn')].map(b => b.textContent)") == order)
        check("all on, nothing hidden", pressed() == ["true"] * 5 and gone() == [], gone())
        for p in order:
            click = "document.querySelector('[data-part=%s]').click()" % p
            ev(click)
            check(p + " off hides its part and only its part", gone() == owns[p] and pressed() == [str(q != p).lower() for q in order], gone())
            ev(click)
            check(p + " on again shows it", gone() == [], gone())
        ev("document.querySelector('[data-part=ticker]').focus()")
        for kind in ("keyDown", "keyUp"):
            ws.call("Input.dispatchKeyEvent", type=kind, key="Enter", code="Enter", windowsVirtualKeyCode=13, **({"text": "\r"} if kind == "keyDown" else {}))
        check("a toggle works from the keyboard", until("document.querySelector('[data-part=ticker]').getAttribute('aria-pressed') === 'false'", 5))
        ev("window.ready = 0")      # so that start() waits for the new page, not this one
        start()
        ev("mount(true)")
        check("the choice survives a reload", gone() == owns["ticker"] and pressed() == ["true", "false", "true", "true", "true"], gone())
        ev("c.destroy()")
        check("destroy takes the toggles and the hiding away", ev("!document.querySelector('.cp-show')") and gone() == [], gone())
        ev("mount(true); document.querySelector('[data-part=ticker]').click()")

        ev("mount(false)")
        check("no target: full screen is hidden", ev("document.querySelector('.cp-full').hidden"))
        ev("mount(true); c.destroy()")
        check("destroy removes the controls", ev("!document.querySelector('.cp-ctl')"))
        check("a destroyed view leaves no expanded target", ev("!document.getElementById('tgt').classList.contains('cp-expanded')"))
    finally:
        if edge:
            select_tests.kill_tree(edge)
        if srv:
            srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        drop_lock()
    print(f"uitest_viewctl: {len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
