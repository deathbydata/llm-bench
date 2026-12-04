"""Headless browser smoke test: load every dashboard page (read-only, no --control) on synthetic temp results and fail on a
"Rendering failed" message, a JS exception or a console error.  Prints one PASS/FAIL line per page and check, exits non-zero on any
failure.  One browser instance, hard 240 s limit."""
import json, os, re, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dashboard
import uihelp
from uitest_columns import WS
from uitest_runs_test import synthetic

fails = []
npass = [0]
edge = None


def ok(c, m):
    print(("PASS " if c else "FAIL ") + m, flush=True)
    npass[0] += bool(c)
    if not c:
        fails.append(m)


class EvWS(WS):
    """WS that keeps the events that arrive while a call waits, so exceptions and console errors can be read per page."""
    events = []

    def call(self, method, **params):
        self.n += 1
        self.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            m = json.loads(self.recv())
            if m.get("id") == self.n:
                return m.get("result", m)
            if "method" in m:
                self.events.append(m)

    def drain(self, secs=0.1):
        """Read events for a moment (the socket only delivers while we read)."""
        self.s.settimeout(secs)
        try:
            while True:
                m = json.loads(self.recv())
                if "method" in m:
                    self.events.append(m)
        except Exception:
            pass
        finally:
            self.s.settimeout(30)

    def problems(self):
        out = []
        for m in self.events:
            p = m.get("params", {})
            if m["method"] == "Runtime.exceptionThrown":
                d = p.get("exceptionDetails", {})
                out.append("exception: " + str((d.get("exception") or {}).get("description") or d.get("text"))[:160])
            elif m["method"] == "Runtime.consoleAPICalled" and p.get("type") == "error":
                out.append("console error: " + " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))[:160])
        return out


def main():
    global edge
    dbg = uihelp.free_port()
    tmp = tempfile.mkdtemp(prefix="dash-render-ui-")
    res = os.path.join(tmp, "res")
    os.makedirs(res)
    synthetic(res)
    ro = dashboard.Control(res, False, os.path.join(tmp, "none.json")); ro.port_busy = lambda port=dashboard.BENCH_PORT: False   # no --control: read-only state
    srv = dashboard.make_server(res, 0, ctl=ro)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = uihelp.start_edge(tmp, dbg, "1500,1000")
    ws = uihelp.connect(EvWS, dbg)
    ws.call("Emulation.setDeviceMetricsOverride", width=1500, height=1000, deviceScaleFactor=1, mobile=False)

    def ev(js):
        r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(json.dumps(r["exceptionDetails"])[:500])
        return r["result"].get("value")

    def until(js, secs=30):
        t0 = time.time()
        while time.time() - t0 < secs:
            try:
                if ev(js):
                    return True
            except RuntimeError:
                pass
            time.sleep(0.25)
        return False

    def goto(url):
        ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
        ws.call("Page.navigate", url=url); ws.call("Page.bringToFront")

    # the page list: click each nav item the app renders and read the tab it goes to
    goto(base + "/")
    ok(until("document.querySelectorAll('#nav .navitem').length > 0"), "dashboard loads and renders a nav")
    n = ev("[...document.querySelectorAll('#nav .navitem')].filter((b) => b.id !== 'aboutbtn').length") or 0
    ids = []
    for i in range(n):
        ev(f"[...document.querySelectorAll('#nav .navitem')].filter((b) => b.id !== 'aboutbtn')[{i}].click()")
        time.sleep(0.3)
        m = re.search(r"tab=([^&]+)", ev("location.hash") or "")
        if m and m.group(1) not in ids:
            ids.append(m.group(1))
    print("pages:", ids, flush=True)
    ok(len(ids) > 0, f"the nav offers pages ({len(ids)})")

    # pages the nav does not list: a run's detail (by hash, for a synthetic row) and the Compare tabs (clicked)
    rid = ev("fetch('/api/runs').then((r) => r.json()).then((j) => ((j.rows || j.runs || j)[0] || {}).id || '')") or ""
    ok(bool(rid), f"a synthetic run id for the detail page ({rid})")
    routes = [(pid, "#tab=" + pid, None) for pid in ids]
    if rid:
        routes.append(("detail", "#tab=detail&run=" + rid, None))
    if "compare" in ids:
        for t in ("score", "trends", "tests", "details"):
            routes.append(("compare/" + t, "#tab=compare", t))
    for pid, hashq, sub in routes:
        ws.events.clear()
        goto(base + "/" + hashq)
        loaded = until("(() => { const m = document.querySelector('#main'); return !!m && m.children.length > 0 && !/^Loading/.test(m.innerText.trim()); })()")
        if sub and loaded:
            ev(f"[...document.querySelectorAll('#main .tabbtn')].find((b) => b.textContent === {json.dumps(dict(score='Scoreboard', trends='Trends', tests='Tests', details='Details')[sub])})?.click()")
        time.sleep(0.8)
        ws.drain()
        ok(loaded, f"{pid}: main has content")
        bad = ev("[...document.querySelectorAll('#main *')].find((e) => /^Rendering failed/.test((e.textContent || '').trim()))?.textContent") if loaded else None
        ok(not bad, f"{pid}: no render error" + (f" ({str(bad)[:160]})" if bad else ""))
        probs = ws.problems()
        ok(not probs, f"{pid}: no JS exception or console error" + (f" ({probs[:3]})" if probs else ""))


def summary():
    print("\nUI RENDER %s  (%d passed, %d failed)" % ("FAILED" if fails else "OK", npass[0], len(fails)) + "".join("\n  failed: " + m[:200] for m in fails), flush=True)


def run():
    try:
        main()
    except Exception as e:
        import traceback; traceback.print_exc(); ok(False, f"test crashed: {type(e).__name__}: {e}")
    finally:
        if edge:
            edge.kill()
    summary()
    return 1 if fails else 0


def _timeout():
    print("FAIL overall 240 s timeout", flush=True)
    fails.append("overall 240 s timeout"); summary()
    if edge:
        edge.kill()
    os._exit(2)


if __name__ == "__main__":
    tm = threading.Timer(240, _timeout); tm.daemon = True; tm.start()
    code = run()
    sys.stdout.flush()
    os._exit(code)
