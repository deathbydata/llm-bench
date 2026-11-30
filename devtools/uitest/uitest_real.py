"""READ-ONLY page sweep of the dashboard over the REAL results folder (default c:\\Users\\slide\\dev\\llm-bench\\results).

Safety: this script never writes, moves or deletes anything under that folder.  The dashboard child is started WITHOUT --control
(no control endpoints, no launch, no delete), bound to 127.0.0.1 on a free port other than 8080, 8090, 8765, 18080.  The browser only
visits pages and clicks navigation / the first run row.  Edge's profile lives in a temp folder.

For every nav page: uncaught JS exceptions and console errors, non-empty main area, no 'undefined' / 'NaN' / '[object Object]' in the
visible text.  Also opens the first run's detail page from the Runs page.  One PASS/FAIL line per page; exit non-zero on any FAIL.
One Edge instance, hard 300 s limit; Edge and the dashboard child are always killed."""
import argparse, base64, json, os, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
DEFAULT_RESULTS = r"c:\Users\slide\dev\llm-bench\results"
TAKEN = {8080, 8090, 8765, 18080}
BAD_TEXT = re.compile(r"undefined|NaN|\[object Object\]")
fails, passes = [], []
edge = srv = None


def result(c, m):
    print(("PASS " if c else "FAIL ") + m, flush=True)
    (passes if c else fails).append(m)


def free_port():
    while True:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        if p not in TAKEN:
            return p


class WS:
    def __init__(self, url):
        hostport, path = url[5:].split("/", 1)
        host, port = hostport.split(":")
        self.s = socket.create_connection((host, int(port)), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.s.recv(4096)
        assert b" 101 " in buf.split(b"\r\n")[0], buf
        self.buf, self.n = buf.split(b"\r\n\r\n", 1)[1], 0
        self.events = []

    def _read(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError
            self.buf += d
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        data = b""
        while True:
            b0, b1 = self._read(2)
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", self._read(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", self._read(8))[0]
            data += self._read(ln)
            if b0 & 0x80:
                return data.decode("utf-8", "replace")

    def send(self, text):
        p = text.encode()
        mask = os.urandom(4)
        hdr = bytes([0x81]) + (bytes([0x80 | len(p)]) if len(p) < 126 else bytes([0x80 | 126]) + struct.pack(">H", len(p)) if len(p) < 65536
                               else bytes([0x80 | 127]) + struct.pack(">Q", len(p)))
        self.s.sendall(hdr + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(p)))

    def call(self, method, **params):
        self.n += 1
        self.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            m = json.loads(self.recv())
            if m.get("id") == self.n:
                return m.get("result", m)
            if "method" in m:
                self.events.append(m)

    def pump(self, secs):
        """Collect pending protocol events for up to secs."""
        self.s.settimeout(0.2)
        t0 = time.time()
        try:
            while time.time() - t0 < secs:
                try:
                    self.events.append(json.loads(self.recv()))
                except (socket.timeout, TimeoutError):
                    pass
        finally:
            self.s.settimeout(30)


def main(results):
    global edge, srv
    if not os.path.isdir(results):
        result(False, f"results folder not found: {results}")
        return
    tmp = tempfile.mkdtemp(prefix="dash-real-ui-")
    port, dbg = free_port(), free_port()
    srv = subprocess.Popen([sys.executable, os.path.join(ROOT, "dashboard.py"), "--port", str(port), "--host", "127.0.0.1", "--results", results],
                           cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}/"
    for _ in range(100):
        try:
            urllib.request.urlopen(base, timeout=2).read(10)
            break
        except Exception:
            time.sleep(0.2)
    else:
        result(False, "dashboard did not start")
        return
    edge = subprocess.Popen([EDGE, "--headless=new", f"--remote-debugging-port={dbg}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1500,1000",
                             "--no-first-run", "--disable-gpu", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    target = None
    for _ in range(100):
        try:
            target = next(t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{dbg}/json", timeout=2)) if t.get("type") == "page")
            break
        except Exception:
            time.sleep(0.2)
    if not target:
        result(False, "Edge did not start")
        return
    ws = WS(target["webSocketDebuggerUrl"])
    ws.call("Runtime.enable"); ws.call("Page.enable")
    ws.call("Emulation.setDeviceMetricsOverride", width=1500, height=1000, deviceScaleFactor=1, mobile=False)
    ws.call("Page.addScriptToEvaluateOnNewDocument", source="window.__errs = []; window.addEventListener('error', (e) => window.__errs.push(String(e.message)));"
            "window.addEventListener('unhandledrejection', (e) => window.__errs.push('rej ' + String(e.reason)));"
            "const __ce = console.error; console.error = function () { window.__errs.push('console.error ' + [].map.call(arguments, String).join(' ')); return __ce.apply(console, arguments); };")

    def ev(js):
        r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(json.dumps(r["exceptionDetails"])[:300])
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

    ws.call("Page.navigate", url=base)
    if not until("document.querySelectorAll('.navitem').length > 0"):
        result(False, "nav never rendered")
        return
    time.sleep(1.0)
    labels = ev("[...document.querySelectorAll('#nav .navitem')].map((b) => b.getAttribute('aria-label') || b.title || b.textContent.trim())")
    # the About button sits in the nav footer and opens a dialog, not a page: skip it
    pages = [(i, l) for i, l in enumerate(labels) if l != "About"]
    ev("window.__errs = []")

    def verdict(name):
        """Check the current view; returns (ok, reasons)."""
        time.sleep(0.4)
        reasons = []
        errs = ev("window.__errs.splice(0)") or []
        if errs:
            reasons.append("js errors: " + " | ".join(e[:120] for e in errs[:3]))
        info = ev("(() => { const m = document.querySelector('main') || document.getElementById('main') || document.getElementById('view') || document.body;"
                  " return { len: (m.innerText || '').trim().length, text: m.innerText || '' }; })()") or {"len": 0, "text": ""}
        if info["len"] == 0:
            reasons.append("main area empty")
        found = sorted(set(BAD_TEXT.findall(info["text"])))
        if found:
            reasons.append("visible text contains " + ", ".join(found))
        return reasons

    for i, label in pages:
        ev(f"document.querySelectorAll('#nav .navitem')[{i}].click()")
        time.sleep(1.5)
        until("(document.querySelector('main') || document.body).innerText.trim().length > 0", 8)
        reasons = verdict(label)
        result(not reasons, f"page '{label}'" + ("" if not reasons else ": " + "; ".join(reasons)))
        if label.lower() == "runs":
            clicked = ev("(() => { const r = document.querySelector('tbody tr'); if (!r) return 'none'; const before = location.hash;"
                         " (r.querySelector('button.link') || r).click(); return 'clicked'; })()")
            if clicked == "none":
                result(True, "page 'Runs' first run detail: skipped, no run rows listed")
            else:
                time.sleep(2.0)
                moved = ev("/detail/.test(location.hash + location.search) || !!document.querySelector('[data-page=detail], #detail')")
                reasons = verdict("detail")
                if not moved:
                    reasons.insert(0, "clicking the first run row did not open a detail page (url " + str(ev("location.hash || location.search")) + ")")
                result(not reasons, "page 'Runs' first run detail" + ("" if not reasons else ": " + "; ".join(reasons)))


def run(results):
    try:
        main(results)
    except Exception as e:
        result(False, f"sweep crashed: {type(e).__name__}: {e}")
    finally:
        for p in (edge, srv):
            if p:
                try:
                    p.kill()
                except Exception:
                    pass
    print(f"{len(passes)} passed, {len(fails)} failed", flush=True)
    return 1 if fails else 0


def _timeout():
    print("FAIL overall 300 s timeout", flush=True)
    for p in (edge, srv):
        if p:
            try:
                p.kill()
            except Exception:
                pass
    os._exit(2)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="read-only page sweep over the real results")
    ap.add_argument("--results", default=DEFAULT_RESULTS)
    a = ap.parse_args()
    tm = threading.Timer(300, _timeout); tm.daemon = True; tm.start()
    code = run(a.results)
    sys.stdout.flush()
    os._exit(code)
