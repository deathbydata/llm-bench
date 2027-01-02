"""The notification bell and its popover, in ONE headless Edge instance against a TEMP results folder. The two routes,
GET /api/alerts and POST /api/alerts/dismiss, are answered by this script with made-up events in the recorded shape.
Set BELL_SHOTS to a folder to save three screenshots there.
Run: uv run --no-project python devtools/uitest/uitest_bell.py"""
import base64, datetime, json, os, shutil, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dashboard
import uihelp
from uitest import WS, ok, fails, passes

TODAY = datetime.date.today().isoformat()
MARKUP = '<img src=x onerror="window.__bad=1">bold <b>title</b>'


def event(i, kind, severity, title, at, **kw):
    e = {"id": i, "kind": kind, "type": i, "severity": severity, "title": title, "lane": "Lane A", "model": "Example 8B", "caller": "agent-x", "route": "/v1/chat",
         "number": None, "time": f"{TODAY}T{at}:00", "last_time": f"{TODAY}T{at}:00", "count": 1, "evidence": [], "focus": None, "dismissed": False}
    e.update(kw)
    return e


def events():
    return [
        event("agent_start", "update", "mint", "New agent started", "20:41", number="agent 2 began, 2 agents active", evidence=["Agent: 2", "Active: 2 agents"], focus={"page": "tap", "query": {"tp": "demo-run_0001"}}),
        event("run_resume", "update", "mint", "Run resumed", "20:39", number="run demo-run_0001 is back", focus={"page": "live", "query": {}}),
        event("runaway", "alert", "red", "Runaway generation", "20:32", number="25,300 output tokens and still generating", evidence=["Started: 20:23:21", "Duration: about 9 min, still running", "Finish reason: none yet"], focus={"page": "tap", "query": {"tp": "demo-run_0001"}}),
        event("client_gone", "alert", "amber", "Client gave up", "20:31", number="10 of 23 calls disconnected", count=10, lane="Lane B", focus={"page": "queue", "query": {}}),
        event("markup", "alert", "amber", MARKUP, "20:28", number="<i>219 s</i> before the first token", evidence=["<script>window.__bad=1</script>"]),
    ]


class Fake:
    def __init__(self):
        self.events = events(); self.posts = []; self.gets = []

    def body(self, inc):
        live = [e for e in self.events if not e["dismissed"]]
        return {"seq": len(self.posts), "events": self.events if inc else live,
                "unreviewed": {"alerts": sum(e["kind"] == "alert" for e in live), "updates": sum(e["kind"] == "update" for e in live)}}

    def only(self, *ids):
        self.events = events()
        for e in self.events:
            e["dismissed"] = e["id"] not in ids


def install_fake(srv, fk):
    Orig = srv.RequestHandlerClass

    class H(Orig):
        def _fsend(self, obj):
            b = json.dumps(obj).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            path, _, q = self.path.partition("?")
            if path == "/api/alerts":
                fk.gets.append(q)
                return self._fsend(fk.body("dismissed=1" in q))
            return Orig.do_GET(self)

        def do_POST(self):
            if self.path == "/api/alerts/dismiss":
                ids = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}").get("ids")
                fk.posts.append(ids)
                for e in fk.events:
                    e["dismissed"] = e["dismissed"] or e["id"] in ids
                return self._fsend({"ok": True, "dismissed": len(ids)})
            return Orig.do_POST(self)
    srv.RequestHandlerClass = H


def main():
    hard = threading.Timer(280, lambda: (print("HARD TIMEOUT 280 s"), os._exit(2))); hard.daemon = True; hard.start()
    tmp = tempfile.mkdtemp(prefix="dash-bell-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(res)
    cfg_path = os.path.join(tmp, "models.json")
    with open(cfg_path, "w") as f:
        json.dump({"llama_server": "llama-server", "base_args": [], "models": {}}, f)
    ctl = dashboard.Control(res, True, cfg_path, queue_path=os.path.join(tmp, "q.json"))
    ctl.port_busy = lambda port=dashboard.BENCH_PORT: False
    ctl.settings_path = os.path.join(tmp, "settings.json")
    srv = dashboard.make_server(res, 0, ctl=ctl)
    fk = Fake()
    install_fake(srv, fk)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    port = uihelp.free_port()
    edge = uihelp.start_edge(tmp, port, "1100,900")
    shots = os.environ.get("BELL_SHOTS")
    try:
        ws = uihelp.connect(WS, port)
        ws.call("Emulation.setDeviceMetricsOverride", width=1100, height=900, deviceScaleFactor=1, mobile=False)

        def ev(js):
            r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in r:
                raise RuntimeError(json.dumps(r["exceptionDetails"])[:600])
            return r["result"].get("value")

        def until(js, secs=15):
            t0 = time.time()
            while time.time() - t0 < secs:
                try:
                    if ev(js):
                        return True
                except RuntimeError:
                    pass
                time.sleep(0.2)
            return False

        def goto(tab, wait="true"):
            ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
            ws.call("Page.navigate", url=base + "/#tab=" + tab)
            r = until(f"!!document.getElementById('albell') && ({wait})", 25)
            time.sleep(0.2)
            return r

        def shot(name):
            if shots:
                os.makedirs(shots, exist_ok=True)
                with open(os.path.join(shots, name + ".png"), "wb") as f:
                    f.write(base64.b64decode(ws.call("Page.captureScreenshot", format="png")["data"]))

        J = json.dumps
        LABEL = "document.getElementById('albell').getAttribute('aria-label')"
        COUNT = "(document.querySelector('#albell .al-count:not([hidden])')||{}).textContent"
        DOT = "!!document.querySelector('#albell .al-newdot:not([hidden])')"
        OPEN = "!document.getElementById('alpop').hidden"
        ROWS = "[...document.querySelectorAll('.al-row')].map((r) => r.dataset.id)"
        BELL_FOCUSED = "document.activeElement === document.getElementById('albell')"
        click = lambda sel: (ev(f"(() => {{ const e = {sel}; if (!e) throw new Error('no element'); e.focus(); e.click(); }})()"), time.sleep(0.3))
        bell = lambda: click("document.getElementById('albell')")
        chip = lambda t: click(f"[...document.querySelectorAll('.al-chip')].find((b) => b.textContent.startsWith({J(t)}))")
        foot = lambda t: click(f"[...document.querySelectorAll('.al-foot button')].find((b) => b.textContent === {J(t)})")
        inrow = lambda i, sel: f"document.querySelector('.al-row[data-id=\"{i}\"] {sel}')"

        def key(name, code, vk):
            for t in ("keyDown", "keyUp"):
                ws.call("Input.dispatchKeyEvent", type=t, key=name, code=code, windowsVirtualKeyCode=vk)
            time.sleep(0.3)

        def mouse(x, y):
            for t in ("mousePressed", "mouseReleased"):
                ws.call("Input.dispatchMouseEvent", type=t, x=x, y=y, button="left", clickCount=1)
            time.sleep(0.3)

        # ---------------- the three bell states, first item of the header on two pages
        fk.only()
        ok(goto("live", f"{LABEL}.includes('0 alerts')"), "quiet: the bell loads")
        ok(ev(COUNT) is None and not ev(DOT), "quiet: no badge and no dot")
        FIRST = "document.querySelector('header.bar').firstElementChild.contains(document.getElementById('albell'))"
        ok(ev(FIRST), "the bell is the first header item (Live monitor)")
        shot("quiet")
        fk.only("agent_start", "run_resume")
        ok(goto("settings", DOT), "updates only: mint dot")
        ok(ev(COUNT) is None, "updates only: no number")
        ok(ev(FIRST), "the bell is the first header item (Settings)")
        fk.events = events()
        ok(goto("live", f"{COUNT} === '3'") and not ev(DOT), "alerts: the badge counts the alerts only")

        # ---------------- popover, chips, rows
        bell()
        ok(ev(OPEN) and ev("document.getElementById('albell').getAttribute('aria-expanded')") == "true", "the bell opens the popover")
        ok(ev("document.querySelector('#alpop .al-head b').textContent") == "Notifications", "heading")
        ok(ev("[...document.querySelectorAll('.al-chip')].map((c) => c.textContent)") == ["All 5", "Alerts 3", "Updates 2"], "chips with counts")
        ok(ev(ROWS) == ["agent_start", "run_resume", "runaway", "client_gone", "markup"], "All: every event, newest first")
        row = ev(inrow("client_gone", "") + ".textContent")
        ok(all(s in row for s in ("×10", "Lane B · Example 8B · agent-x", "10 of 23 calls disconnected", "20:31")), "row: repeat count, lane, model, caller, key number, time")
        ok(ev("!document.querySelector('.al-row .al-ev')"), "evidence starts folded")
        click(inrow("runaway", ".al-name"))
        ok(ev(inrow("runaway", ".al-ev") + ".children.length") == 3 and "about 9 min" in ev(inrow("runaway", ".al-ev") + ".textContent") and ev(OPEN), "a click on the title expands the evidence")
        shot("alerts-open")
        click(inrow("runaway", ".al-name"))
        ok(ev("!document.querySelector('.al-ev')"), "a second click folds it")
        click(inrow("markup", ".al-name"))
        ok(ev(inrow("markup", ".al-name") + ".textContent") == MARKUP and ev("!document.querySelector('#alpop img, #alpop b b, #alpop i, #alpop script') && !window.__bad")
           and "<script>" in ev(inrow("markup", ".al-ev") + ".textContent"), "markup in an event is shown as text")
        ok(ev("!" + inrow("markup", ".al-act.pri")), "focus null: no Focus action")
        chip("Updates")
        ok(ev(ROWS) == ["agent_start", "run_resume"], "Updates chip")
        shot("updates-chip")
        chip("Alerts")
        ok(ev(ROWS) == ["runaway", "client_gone", "markup"], "Alerts chip")

        # ---------------- dismiss
        click(inrow("client_gone", "[data-k^=dismiss]"))
        ok(until(f"{COUNT} === '2'") and fk.posts == [["client_gone"]] and ev(ROWS) == ["runaway", "markup"], f"Dismiss sends the one id and the row leaves: {fk.posts}")
        ok(ev(OPEN) and ev("document.getElementById('alpop').contains(document.activeElement)"), "focus stays in the popover after a dismiss")
        foot("Dismiss all")
        ok(until(f"{COUNT} === undefined && {DOT}") and fk.posts[-1] == ["runaway", "markup"] and ev(ROWS) == [] and "No alerts waiting" in ev("document.getElementById('alpop').textContent"),
           f"Dismiss all sends what the chip shows: {fk.posts[-1]}")
        chip("All")
        ok(ev(ROWS) == ["agent_start", "run_resume"], "the updates were not dismissed with the alerts")
        foot("Include dismissed")
        ok(until("document.querySelectorAll('.al-row').length === 5") and "dismissed=1" in fk.gets[-1], "Include dismissed lists all five")
        ok(ev("document.querySelectorAll('.al-row.done').length") == 3 and ev("!" + inrow("runaway", "[data-k^=dismiss]")), "dismissed rows are marked and have no Dismiss")
        foot("Waiting only")
        ok(until("document.querySelectorAll('.al-row').length === 2"), "Waiting only hides them again")

        # ---------------- close
        key("Escape", "Escape", 27)
        ok(not ev(OPEN) and ev(BELL_FOCUSED), "Escape closes and focus returns to the bell")
        key("Enter", "Enter", 13)
        ev("document.getElementById('albell').click()") if not ev(OPEN) else None
        time.sleep(0.3)
        ok(ev(OPEN), "the focused bell opens the popover again")
        mouse(1000, 860)
        ok(not ev(OPEN) and ev(BELL_FOCUSED), "a click outside closes and focus returns to the bell")

        # ---------------- Focus
        fk.events = events()
        ok(goto("live", f"{COUNT} === '3'"), "reload")
        bell()
        click(inrow("runaway", ".al-act.pri"))
        ok(until("location.hash.includes('tab=tap') && location.hash.includes('tp=demo-run_0001')") and not ev(OPEN), f"Focus builds the Prompt stream address: {ev('location.hash')}")
        ok(until("document.getElementById('crumb').textContent.includes('Prompt stream')"), "the Prompt stream page is drawn")
        bell()
        ok(ev(inrow("runaway", "") + ".classList.contains('focused')"), "the focused row is marked")
        click(inrow("client_gone", ".al-act.pri"))
        ok(until("location.hash === '#tab=queue'"), f"Focus goes to the queue view: {ev('location.hash')}")
    finally:
        edge.terminate()
        try:
            edge.wait(10)
        except Exception:
            edge.kill()
        srv.shutdown(); srv.server_close()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"{passes[0]} passed, {len(fails)} failed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
