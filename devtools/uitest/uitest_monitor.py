"""The Agent monitor page, in ONE headless Edge instance against a TEMP results folder. GET /api/monitor/info is answered by
this script with made-up replies, and a second temp server stands in for the monitor.
Set MONITOR_SHOTS to a folder to save screenshots there.
Run: uv run --no-project python devtools/uitest/uitest_monitor.py"""
import base64, http.server, json, os, shutil, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dashboard
import uihelp
from uitest import WS, ok, fails, passes


class Monitor(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = (b"<!doctype html><meta name=color-scheme content=dark><body style='margin:0;background:#101614;color:#D5DFDA;font:14px sans-serif'>"
             b"<p id=h>made-up monitor</p><script>h.textContent='made-up monitor '+location.hash</script>")
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def log_message(self, *a):
        pass


def main():
    hard = threading.Timer(110, lambda: (print("HARD TIMEOUT 110 s"), os._exit(2))); hard.daemon = True; hard.start()
    tmp = tempfile.mkdtemp(prefix="dash-monitor-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(res)
    cfg_path = os.path.join(tmp, "models.json")
    with open(cfg_path, "w") as f:
        json.dump({"llama_server": "llama-server", "base_args": [], "models": {}}, f)
    ctl = dashboard.Control(res, True, cfg_path, queue_path=os.path.join(tmp, "q.json"))
    ctl.port_busy = lambda port=dashboard.BENCH_PORT: False
    ctl.settings_path = os.path.join(tmp, "settings.json")
    srv = dashboard.make_server(res, 0, ctl=ctl)
    mon = http.server.ThreadingHTTPServer(("127.0.0.1", uihelp.free_port()), Monitor)
    murl = f"http://127.0.0.1:{mon.server_address[1]}/"
    info = {}

    class H(srv.RequestHandlerClass):
        def do_GET(self):
            if self.path != "/api/monitor/info":
                return super().do_GET()
            b = json.dumps(info).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    srv.RequestHandlerClass = H
    for s in (srv, mon):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    port = uihelp.free_port()
    edge = uihelp.start_edge(tmp, port, "1300,900")
    shots = os.environ.get("MONITOR_SHOTS")
    try:
        ws = uihelp.connect(WS, port, 40)
        ws.call("Emulation.setDeviceMetricsOverride", width=1300, height=900, deviceScaleFactor=1, mobile=False)
        ws.call("Page.setBypassCSP", enabled=True)      # the frame-src entry for the monitor's port is the server's part

        def ev(js):
            r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in r:
                raise RuntimeError(json.dumps(r["exceptionDetails"])[:600])
            return r["result"].get("value")

        def until(js, secs=10):
            t0 = time.time()
            while time.time() - t0 < secs:
                try:
                    if ev(js):
                        return True
                except RuntimeError:
                    pass
                time.sleep(0.2)
            return False

        def goto(extra="", **reply):
            info.clear(); info.update(reply)
            ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
            ws.call("Page.navigate", url=base + "/#tab=monitor" + extra)
            return until("!!document.querySelector('.mon-body') && !document.querySelector('.mon-body').textContent.includes('Loading')", 20)

        def shot(name):
            if shots:
                time.sleep(0.8)
                os.makedirs(shots, exist_ok=True)
                with open(os.path.join(shots, name + ".png"), "wb") as f:
                    f.write(base64.b64decode(ws.call("Page.captureScreenshot", format="png")["data"]))

        TEXT = "document.querySelector('.mon-body').textContent"
        SRC = "(document.querySelector('iframe.mon-frame')||{}).src"
        LINK = "(document.querySelector('.mon-head a')||{}).href"
        NONE = "!document.querySelector('.mon iframe, .mon-head a')"

        ok(goto(enabled=False, running=False, url=None), "not enabled: the page is drawn")
        ok("Not set up" in ev(TEXT) and "agent_monitor" in ev(TEXT) and ev(NONE), "not enabled: Not set up, names the settings block")
        labels = ev("[...document.querySelectorAll('.navgroup')[0].querySelectorAll('.navtext')].map((e) => e.textContent)")
        ok("Agent monitor" in labels and labels.index("Agent monitor") == labels.index("Prompt stream") + 1, f"menu: under Observe, after Prompt stream: {labels}")
        shot("not-set-up")

        ok(goto(enabled=True, running=True, url=None) and "Opens on this PC only" in ev(TEXT) and ev(NONE), "url null: this PC only")
        shot("this-pc-only")

        ok(goto(enabled=True, running=False, url=None) and "Not running" in ev(TEXT) and ev(NONE), "not running")
        ok(ev("document.querySelector('.mon-body button').textContent") == "Retry", "not running: Retry")
        shot("not-running")
        info.update(running=True, url=murl)
        ev("document.querySelector('.mon-body button').click()")
        ok(until(f"{SRC} === {json.dumps(murl)}"), "Retry: the frame appears once the monitor runs")

        hsh = "run=demo%201&view=graph"
        ok(goto("&m=" + "run%3Ddemo%25201%26view%3Dgraph", enabled=True, running=True, url=murl), "running: the page is drawn")
        ok(ev(SRC) == murl + "#" + hsh, f"m is the frame's address hash: {ev(SRC)}")
        ok(ev(LINK) == murl + "#" + hsh and ev("document.querySelector('.mon-head a').target") == "_blank", "own-tab link has the same address")
        ok(ev("location.hash").endswith("m=run%3Ddemo%25201%26view%3Dgraph"), "the dashboard's hash keeps m")
        fill = ev("(() => { const f = document.querySelector('iframe.mon-frame'), r = f.getBoundingClientRect(), m = document.querySelector('main').getBoundingClientRect();"
                  " return [r.width === m.width, Math.abs(r.bottom - innerHeight) < 2, getComputedStyle(f).borderTopWidth, document.documentElement.scrollHeight <= innerHeight]; })()")
        ok(fill == [True, True, "0px", True], f"the frame fills the content area, no border, no page scroll: {fill}")
        ok(ev("document.querySelector('iframe.mon-frame').allowFullscreen === true"), "the frame may go full screen (call paths: full screen)")
        ok(ev("!document.querySelector('.mon [style]')"), "no inline styles")
        shot("running")
        ev("location.hash = '#tab=queue'")
        ok(until("!document.querySelector('.mon') && !location.hash.includes('m=')"), "m stays with the monitor page only")
    finally:
        edge.terminate()
        try:
            edge.wait(10)
        except Exception:
            edge.kill()
        for s in (srv, mon):
            s.shutdown(); s.server_close()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"{passes[0]} passed, {len(fails)} failed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
