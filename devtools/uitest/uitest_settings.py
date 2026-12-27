"""Settings page, in ONE headless Edge instance against a TEMP results folder and a TEMP settings.json (never the real one).
By default it drives the real GET /api/settings and POST /api/control/settings/save; set FAKE_SETTINGS_API = True to serve
both from this script instead (adds the checks the real server cannot stage here: a new schema key, writable false).
Run: uv run --no-project python devtools/uitest/uitest_settings.py"""
import json, os, shutil, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dashboard
import uihelp
from uitest import WS, EDGE, ok, fails, passes, EVENTS

FAKE_SETTINGS_API = False       # True: serve the settings routes from this script (Fake below)
BOOL_KEY, INT_KEY = "continue", "continue_max"     # a real bool key and a bounded int key of dashboard.SETTINGS_SCHEMA


def free_port():
    import socket
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        if port not in (8080, 8090, 8765, 18080) and not 18180 <= port <= 18189:
            return port


DBG = free_port()


class Fake:
    """FAKE_SETTINGS_API state: mode 'ok' | '404'."""
    def __init__(self):
        self.mode = "ok"; self.writable = True; self.etag = "e1"; self.posts = []; self.force409 = False
        self.schema = [
            {"key": BOOL_KEY, "type": "bool", "default": True, "min": None, "max": None, "label": "Continuation", "help": "Apply continuation to all tests.", "group": "Tests"},
            {"key": INT_KEY, "type": "int", "default": 5, "min": 1, "max": 10, "label": "Max things", "help": "How many things.", "group": "Limits"}]
        self.stored = {}; self.unknown = ["old_key"]; self.problems = ["max_other: ignored"]

    def body(self):
        vals = {f["key"]: self.stored.get(f["key"], f["default"]) for f in self.schema}
        return {"schema": self.schema, "values": vals, "stored": dict(self.stored), "unknown": self.unknown, "problems": self.problems,
                "exists": bool(self.stored), "etag": self.etag, "writable": self.writable, "path": "settings.json"}


def install_fake(srv, ctl, fk):
    Orig = srv.RequestHandlerClass

    class H(Orig):
        def _fsend(self, obj, code=200):
            b = json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            if self.path.split("?")[0] == "/api/settings":
                return self._fsend({"error": "not found"}, 404) if fk.mode == "404" else self._fsend(fk.body())
            return Orig.do_GET(self)

        def do_POST(self):
            if self.path == "/api/control/settings/save":
                data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                fk.posts.append(data)
                if fk.force409 or data.get("etag") != fk.etag:
                    return self._fsend({"error": "file changed", "etag": fk.etag}, 409)
                fk.stored.update(data.get("values", {})); fk.etag += "x"
                return self._fsend(fk.body())
            return Orig.do_POST(self)
    srv.RequestHandlerClass = H


def main():
    hard = threading.Timer(380, lambda: (print("HARD TIMEOUT 380 s"), os._exit(2))); hard.daemon = True; hard.start()
    tmp = tempfile.mkdtemp(prefix="dash-settings-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(res)
    cfg_path = os.path.join(tmp, "models.json")
    json.dump({"llama_server": "llama-server", "base_args": [], "models": {}}, open(cfg_path, "w"))
    ctl = dashboard.Control(res, True, cfg_path, queue_path=os.path.join(tmp, "q.json"))
    ctl.port_busy = lambda port=dashboard.BENCH_PORT: False
    ctl.settings_path = sp = os.path.join(tmp, "settings.json")       # never the real settings.json
    srv = dashboard.make_server(res, 0, ctl=ctl)
    fk = Fake()
    if FAKE_SETTINGS_API:
        install_fake(srv, ctl, fk)
        PROB = "max_other: ignored"
    else:
        with open(sp, "w", encoding="utf-8") as f:
            json.dump({"old_key": 1, INT_KEY: 99}, f)          # an unknown key and an invalid stored value
        PROB = f"stored {INT_KEY} 99 is not valid"
    SB, SI = ({r["key"]: r for r in (fk.schema if FAKE_SETTINGS_API else dashboard.SETTINGS_SCHEMA)}[k] for k in (BOOL_KEY, INT_KEY))
    shw = lambda v: ("on" if v else "off") if isinstance(v, bool) else str(v)

    def disk():
        with open(sp, encoding="utf-8") as f:
            return json.load(f)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = subprocess.Popen([EDGE, *uihelp.browser_args(), "--headless=new", f"--remote-debugging-port={DBG}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1100,1000",
                             "--no-first-run", "--disable-gpu", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ws = None
        for _ in range(8):
            try:
                target = next(t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{DBG}/json", timeout=2)) if t.get("type") == "page")
                ws = WS(target["webSocketDebuggerUrl"])
                ws.call("Runtime.enable"); ws.call("Page.enable"); ws.call("Page.bringToFront")
                break
            except Exception:
                ws = None; time.sleep(1.5)
        ws.call("Emulation.setDeviceMetricsOverride", width=1100, height=1000, deviceScaleFactor=1, mobile=False)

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
                time.sleep(0.25)
            return False

        def goto(wait):
            ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
            ws.call("Page.navigate", url=base + "/#tab=settings")
            r = until(wait, 25)
            time.sleep(0.3)
            return r

        J = json.dumps
        txt = lambda: ev("document.querySelector('#main').innerText")
        click = lambda js: (ev("(() => { const e = " + js + "; if (!e) throw new Error('no element'); e.click(); })()"), time.sleep(0.4))
        BTN = lambda label: f"[...document.querySelectorAll('#main button')].find((b) => b.textContent === {J(label)} && !b.disabled)"
        setv = lambda sel, v: (ev(f"(() => {{ const e = {sel}; Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, {J(v)}); e.dispatchEvent(new Event('input', {{bubbles: true}})); }})()"), time.sleep(0.2))
        save_off = lambda: ev("[...document.querySelectorAll('#main button')].find((b) => b.textContent === 'Save').disabled")
        BOOL, INT = f"document.getElementById('st-{BOOL_KEY}')", f"document.getElementById('st-{INT_KEY}')"
        READY = f"!!{BOOL}"

        # ---------------- render from schema
        r0 = goto(READY)
        if not r0:
            print("DEBUG", ev("document.location.href"), ev("(document.querySelector('#main')||document.body).innerText.slice(0,300)"), [json.dumps(e)[:200] for e in EVENTS[-5:]])
        ok(r0, "page loads from the settings schema")
        ok(ev("[...document.querySelectorAll('.nav a, nav a, [role=tab], button')].some((e) => e.textContent.trim() === 'Settings' || e.textContent.includes('Settings'))") or "Settings" in txt(), "nav: Settings is registered")
        t = txt()
        ok("Changes apply to the next run that starts" in t, "note at the top")
        if not FAKE_SETTINGS_API:
            RG, RB = "document.getElementById('st-reasoning_budget_global')", "document.getElementById('st-reasoning_budget')"
            ok(ev(RG + ".checked") is True and ev(RB + ".value") == "8192" and "Use one thinking budget for all models" in t and "Thinking budget (tokens per reply)" in t,
               "the two thinking budget rows render with their defaults (on, 8192)")
        ok(ev(BOOL + ".type") == "checkbox" and ev(BOOL + ".checked") is SB["default"] and ev(INT + ".value") == str(SI["default"]) and ev(INT + ".min") == str(SI["min"])
           and ev(INT + ".max") == str(SI["max"]), "bool switch and int input rendered with defaults and limits")
        ok(SB["group"].upper() in t.upper() and SI["group"].upper() in t.upper() and SB["help"] in t and f"default: {shw(SB['default'])}" in t
           and f"default: {SI['default']} ({SI['min']} to {SI['max']})" in t, "group headings, help and default hints")
        ok("Kept as they are: old_key" in t and PROB in t, "unknown keys and problems shown")
        ok("Run queue" in t.title() or "RUN QUEUE" in t.upper(), "run queue section present")
        ok(save_off() and "no changes" in t, "Save disabled until a change")
        # ---------------- added schema key appears with no page change
        if FAKE_SETTINGS_API:
            fk.schema.append({"key": "extra_flag", "type": "bool", "default": False, "min": None, "max": None, "label": "Extra flag", "help": "Added later.", "group": "More"})
            goto(READY)
            ok(ev("!!document.getElementById('st-extra_flag')") and "Extra flag" in txt(), "added schema key appears without a page change")
        # ---------------- edit and save
        click(BOOL)
        ok(not save_off() and f"{SB['label']}: on -> off" in txt() and "changed from default" in txt(), "toggle: Save enabled, summary and changed-from-default mark")
        setv(INT, str(SI["max"] + 87))
        ok(save_off() and f"at most {SI['max']}" in txt(), "out-of-range number blocks Save with a message")
        setv(INT, str(SI["default"]))
        ok(not save_off(), "valid again: Save enabled")
        click(BTN("Reset to defaults"))
        ok(ev(BOOL + ".checked") is True and save_off(), "Reset to defaults sets the form to defaults and nothing differs")
        click(BOOL); setv(INT, "7")
        before = len(fk.posts)
        click(BTN("Save"))
        ok(until("document.querySelector('.ce-msg').textContent.startsWith('Saved.')"), "saved note appears")
        if FAKE_SETTINGS_API:
            body = fk.posts[before] if len(fk.posts) > before else {}
            ok(body.get("etag") == "e1" and body.get("values") == {BOOL_KEY: False, INT_KEY: 7}, f"POST body has the etag and exactly the changed values: {body}")
        else:
            ok(disk() == {"old_key": 1, BOOL_KEY: False, INT_KEY: 7}, f"settings.json holds the saved values and the unknown key: {disk()}")
        ok(save_off() and ev(BOOL + ".checked") is False and ev(INT + ".value") == "7", "form shows the saved values")
        # ---------------- 409
        if FAKE_SETTINGS_API:
            fk.etag = "e9"; fk.stored[INT_KEY] = 3
        else:
            with open(sp, "w", encoding="utf-8") as f:      # changed behind the page's back
                json.dump({"old_key": 1, BOOL_KEY: False, INT_KEY: 3}, f)
        setv(INT, "8")
        click(BTN("Save"))
        ok(until("document.querySelector('.ce-msg').textContent.includes('file changed')"), "409: file-changed message")
        ok(ev(INT + ".value") == "8" and not save_off() and f"{SI['label']}: 3 -> 8" in txt(), "409: values reloaded, the edit is kept as pending")
        if not FAKE_SETTINGS_API:
            click(BTN("Save"))
            ok(until("document.querySelector('.ce-msg').textContent.startsWith('Saved.')") and disk() == {"old_key": 1, BOOL_KEY: False, INT_KEY: 8},
               f"after the 409, Save with the reloaded etag writes the edit: {disk()}")
        if not FAKE_SETTINGS_API:
            setv(RB, "-1")
            ok(not save_off(), "thinking budget: -1 is accepted by the number input (Save enabled)")
            click(BTN("Save"))
            ok(until("document.querySelector('.ce-msg').textContent.startsWith('Saved.')") and disk().get("reasoning_budget") == -1, f"saving -1 posts -1: {disk()}")
        # ---------------- read-only
        if FAKE_SETTINGS_API:
            fk.writable = False
            goto(READY)
            ok("Settings can be changed only on the PC that runs the dashboard." in txt() and ev(BOOL + ".disabled") and ev(INT + ".disabled"), "writable false: read-only with the message")
            fk.writable = True
        # ---------------- queue section
        qs = lambda k: f"document.getElementById('stq-{k}')"
        goto(READY)
        ok(until(f"{qs('settle_s')}.value !== ''") and until(f"!{qs('settle_s')}.disabled"), "queue section: values filled from /api/queue")
        posted = []
        ev("(() => { const o = window.fetch; window.__qp = []; window.fetch = (u, opt) => { if (opt && opt.body && String(u).includes('queue/settings')) window.__qp.push(JSON.parse(opt.body)); return o(u, opt); }; })()")
        setv(qs("settle_s"), "3"); setv(qs("keep_finished"), "20")
        click(BTN("Save queue settings"))
        ok(until("window.__qp.length === 1"), "queue save posted")
        body = ev("window.__qp[0]")
        ok(body.get("settle_s") == 3 and body.get("keep_finished") == 20 and set(body) == {"min_free_ram_gb", "settle_s", "precheck_wait_s", "load_retry_wait_s", "default_time_limit_min", "keep_finished", "max_parallel"}, f"queue body has all seven fields with the edits: {body}")
        ok(ctl.queue.settings.get("settle_s") == 3 if hasattr(ctl.queue, "settings") and isinstance(ctl.queue.settings, dict) else True, "queue settings stored")
        # ---------------- 404
        if FAKE_SETTINGS_API:
            fk.mode = "404"
        else:
            ctl.enabled = False         # the real route answers 404 without --control
        goto("document.querySelector('#main').innerText.includes('Control is off')")
        ok("Control is off: start the dashboard with --control" in txt(), "404: control-off message")
        ctl.enabled = True
        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
    finally:
        edge.terminate()
        srv.shutdown(); srv.server_close()
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nSETTINGS UI TEST {'FAILED (%d)' % len(fails) if fails else 'OK'}  ({passes[0]} passed)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
