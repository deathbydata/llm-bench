"""Headless Edge test of the shared table-column helper (resize, reorder, reset, saved layout) on synthetic temp results.
Prints one PASS/FAIL line per check, exits non-zero on any failure.  One Edge instance, hard 420 s limit."""
import base64, json, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dashboard
import uihelp

EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
DBG = None      # a free port per run
fails = []
edge = None


def ok(c, m):
    print(("PASS " if c else "FAIL ") + m, flush=True)
    npass[0] += bool(c)
    if not c:
        fails.append(m)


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


def synthetic(res):
    os.makedirs(os.path.join(res, "live"))
    pf = [{"frac": 0.25, "pp_tps": 900.0, "recall": True}]

    def row(t, model, ctx, fp, **kw):
        r = {"time": t, "model": model, "ctx": ctx, "repeat": 1, "seed": 42, "temperature": 0.0, "top_p": None, "top_k": None, "min_p": None, "repeat_penalty": None,
             "profile": False, "system_prefix": "", "tests": "gen,prefill,tools", "error": "", "config_fp": fp, "module_status": {m: "ok" for m in ("gen", "prefill", "tools")},
             "module_fps": {m: m + "-v1" for m in ("gen", "prefill", "tools")}, "gen_tps": 20.0, "prefill": pf, "tools_ok": 8, "tools_total": 10}
        r.update(kw)
        return r
    rows = [row("2026-01-01T10:00:00", "alpha", 4096, "aaaa1111aaaa"), row("2026-01-01T11:00:00", "alpha", 4096, "aaaa1111aaaa", gen_tps=22.0, tools_ok=10),
            row("2026-01-02T10:00:00", "beta", 8192, "bbbb2222bbbb", gen_tps=31.0, tools_ok=6), row("2026-01-02T11:00:00", "beta", 8192, "bbbb2222bbbb", gen_tps=29.0, tools_ok=7)]
    rows += [row("2026-01-03T10:00:00", "gamma", 8192, "cccc3333cccc", tools_ok=0, hard_score=7, sast_f1=0.4, sqli_f1=0.6, scan_found=3, scan_total=7, scanplus_found=11, scanplus_total=17,
                 juice_solved=1, juice_total=5, run_s=125, live_file="live/rec1.jsonl"),
             row("2026-01-03T11:00:00", "delta", 8192, "dddd4444dddd", error="out of memory", gen_tps=None, tools_ok=None),
             row("2026-01-03T12:00:00", "epsilon", 8192, "eeee5555eeee", error="cancelled", gen_tps=None, tools_ok=None)]
    with open(os.path.join(res, "live", "rec1.jsonl"), "w") as f:
        f.write(json.dumps({"ev": "run_start", "t": 1}) + "\n" + json.dumps({"ev": "run_end", "t": 2, "status": "ok"}) + "\n")
    json.dump({"meta": {}, "rows": rows}, open(os.path.join(res, "20260101-100000.json"), "w"))


def main():
    global edge, DBG
    DBG = uihelp.free_port()
    tmp = tempfile.mkdtemp(prefix="dash-cols-ui-")
    res = os.path.join(tmp, "res")
    os.makedirs(res)
    synthetic(res)
    ro = dashboard.Control(res, False, os.path.join(tmp, "none.json")); ro.port_busy = lambda port=dashboard.BENCH_PORT: False
    srv = dashboard.make_server(res, 0, ctl=ro)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = uihelp.start_edge(tmp, DBG, "1500,1000")
    ws = uihelp.connect(WS, DBG)
    ws.call("Emulation.setDeviceMetricsOverride", width=1500, height=1000, deviceScaleFactor=1, mobile=False)
    ws.call("Page.addScriptToEvaluateOnNewDocument", source="window.__errs = []; window.addEventListener('error', (e) => window.__errs.push(String(e.message)));"
            "window.addEventListener('unhandledrejection', (e) => window.__errs.push('rej ' + String(e.reason)));")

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

    def settled(secs=15):
        """Wait until the table layout (header texts and widths) is identical for 0.5 s: a background re-render or a late fetch moves the grips."""
        sig = lambda: ev("(() => { const t = document.querySelector('#main table'); return t && t.tHead ? [...t.tHead.rows[t.tHead.rows.length - 1].cells].map((c) => c.textContent + c.getBoundingClientRect().width).join('|') : ''; })()")
        t0, prev = time.time(), None
        while time.time() - t0 < secs:
            cur = sig()
            if cur and cur == prev:
                return True
            prev = cur; time.sleep(0.5)
        return False

    def goto(url, wait):
        ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
        ws.call("Page.navigate", url=url); ws.call("Page.bringToFront")
        r = until(wait)
        if not r:      # a page that has not painted after the full wait gets one fresh navigation
            ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
            ws.call("Page.navigate", url=url); ws.call("Page.bringToFront"); r = until(wait)
        settled()
        return r

    def mouse(typ, x, y, **kw):
        ws.call("Input.dispatchMouseEvent", type=typ, x=x, y=y, button="left", buttons=1 if typ != "mouseReleased" else 0, clickCount=1, **kw)

    def drag(x0, y0, x1, y1):
        mouse("mousePressed", x0, y0)
        for i in range(1, 9):
            mouse("mouseMoved", x0 + (x1 - x0) * i / 8, y0 + (y1 - y0) * i / 8)
            time.sleep(0.02)
        mouse("mouseReleased", x1, y1); time.sleep(0.5)

    def click(x, y):
        mouse("mouseMoved", x, y); mouse("mousePressed", x, y); mouse("mouseReleased", x, y); time.sleep(0.5)

    HEAD = "[...document.querySelector('#main table').tHead.rows[document.querySelector('#main table').tHead.rows.length - 1].cells]"
    heads = lambda: ev(f"{HEAD}.map((c) => c.firstChild.textContent.replace(/[\\u25B2\\u25BC]/g, '').trim())")
    sortmark = lambda: ev(f"{HEAD}.map((c) => /[\\u25B2\\u25BC]/.test(c.textContent) ? c.firstChild.textContent : '').join('|')")
    widths = lambda: ev(f"{HEAD}.map((c) => Math.round(c.getBoundingClientRect().width))")
    keys = lambda: ev("Object.keys(localStorage).filter((k) => k.startsWith('tbl:')).sort()")
    body_first = lambda: ev("[...document.querySelector('#main table tbody tr').cells].slice(0, 8).map((c) => c.textContent.trim().slice(0, 12))")
    hdr_first = lambda: ev(f"{HEAD}.slice(0, 8).map((c) => c.firstChild.textContent.replace(/[\\u25B2\\u25BC]/g, '').trim().slice(0, 12))")
    box = lambda sel, i: ev(f"(() => {{ const r = {HEAD}[{i}].querySelector('{sel}' ) ? {HEAD}[{i}].querySelector('{sel}').getBoundingClientRect() : {HEAD}[{i}].getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; }})()")
    th_box = lambda i: box("", i) if False else ev(f"(() => {{ const r = {HEAD}[{i}].getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; }})()")
    grip_box = lambda i: box(".col-grip", i)
    RUNS = base + "/#tab=runs"
    loaded = "document.querySelectorAll('#main table tbody tr').length >= 3 && document.querySelectorAll('#main table .col-grip').length >= 3"
    ok(goto(RUNS, loaded), "runs page loads with grips: " + str(ev("window.__errs.concat([document.querySelector('#main').innerText.slice(0, 200)])")))
    # OWASP scan (found) column exists and sorts; the two "Time" columns resize independently
    hh = heads()
    ok("Scan" in hh and hh.count("Started") == 1 and hh.count("Took") == 1, f"Scan header present, Started and Took columns ({hh})")
    ok(ev(f"{HEAD}[{hh.index('Scan')}].classList.contains('sortable')"), "Scan is sortable")
    i1 = hh.index("Started"); i2 = hh.index("Took")
    wa = widths(); gt = grip_box(i1)
    drag(gt[0] + 4, gt[1] + gt[3] / 2, gt[0] + 44, gt[1] + gt[3] / 2)
    wb = widths()
    ok(wb[i1] >= wa[i1] + 30 and wb[i2] == wa[i2], f"Started and Took columns resize independently ({wa[i1]}->{wb[i1]}, {wa[i2]}->{wb[i2]})")
    ev("localStorage.clear()")
    goto(RUNS, loaded)
    h0, w0 = heads(), widths()
    n = len(h0)
    print("headers:", h0)
    # grip sits at the header's right edge (css: sticky th is the containing block)
    g, t = grip_box(3), th_box(3)
    ok(abs((g[0] + g[2]) - (t[0] + t[2])) <= 1.5 and abs(g[1] - t[1]) <= 1.5, f"grip sits at the header's right edge ({g} vs {t})")
    sort0 = sortmark()
    # 1. resize
    drag(g[0] + 4, g[1] + g[3] / 2, g[0] + 64, g[1] + g[3] / 2)
    w1 = widths()
    ok(w1[3] >= w0[3] + 40 and w1[2] == w0[2], f"1 resize: column 3 widened {w0[3]} -> {w1[3]}, column 2 unchanged")
    ok(sortmark() == sort0, "3a resize does not change the sort")
    goto(RUNS, loaded)
    ok(abs(widths()[3] - w1[3]) <= 1, f"1 resize survives reload ({widths()[3]} vs {w1[3]})")
    # 2. reorder: drag header 2 onto header 5
    a, b = th_box(3), th_box(6)
    drag(a[0] + a[2] / 2, a[1] + a[3] / 2, b[0] + b[2] * 0.8, b[1] + b[3] / 2)
    h1 = heads()
    want = h0[:3] + h0[4:7] + [h0[3]] + h0[7:]
    ok(h1 == want, f"2 reorder: header moved ({h0[3]!r} now at 6): {h1 == want}")
    # body cells move with the header: the Model column's cells sit under the header at position 6
    ok(ev("[...document.querySelector('#main table tbody').rows].every((r) => /alpha|beta|gamma|delta|epsilon/.test(r.cells[6].textContent))"), "2 body cells follow the moved header")
    ok(ev("(() => { const t = document.querySelector('#main table'); return [...t.tBodies[0].rows].every((r) => r.cells.length === t.tHead.rows[0].cells.length); })()"), "2 every body row keeps all cells")
    ok(sortmark() == sort0, "3b move does not change the sort")
    goto(RUNS, loaded)
    ok(heads() == want, "2 order survives reload")
    # 7. rebuild keeps layout, one grip per header
    ev("location.hash = '#tab=board'"); time.sleep(0.8); ev("location.hash = '#tab=runs'"); until(loaded); time.sleep(0.6)
    ok(heads() == want and ev(f"{HEAD}.every((c) => c.querySelectorAll('.col-grip').length === 1)") and abs(widths()[want.index(h0[3])] - w1[3]) <= 1,
       "7 rebuilt table keeps layout and has exactly one grip per header")
    # 8. keys differ
    ev("location.hash = '#tab=board'"); until("document.querySelectorAll('#main table .col-grip').length >= 2"); time.sleep(0.5)
    gb = grip_box(1)
    drag(gb[0] + 4, gb[1] + gb[3] / 2, gb[0] + 40, gb[1] + gb[3] / 2)
    ks = keys()
    ok(len(ks) == 2 and ks[0] != ks[1], f"8 different tables use different keys: {ks}")
    ev("location.hash = '#tab=runs'"); until(loaded); time.sleep(0.5)
    # reset view: the Runs page's own button restores default order and widths after a resize and a reorder
    ok(ev("(() => { const b = [...document.querySelectorAll('#main button')].find((x) => x.textContent === 'Reset view'); if (!b) return false; b.click(); return true; })()"), "R Reset view button exists")
    time.sleep(0.8)
    ok(heads() == h0 and all(abs(a - b) <= 1 for a, b in zip(widths(), w0)), f"R Reset view restores default order and widths ({heads() == h0})")
    # 3. plain click on a sortable header sorts
    t3 = th_box(4)
    before = sortmark()
    click(t3[0] + 10, t3[1] + t3[3] / 2)
    ok(sortmark() != before and sortmark() != "", f"3c plain click still sorts ({before!r} -> {sortmark()!r})")
    # 4. reset link
    ev("localStorage.clear()")
    goto(RUNS, loaded)
    vis = lambda: ev("(() => { const e = document.querySelector('#main .tbl-tools'); return !!e && !e.hidden && e.offsetParent !== null; })()")
    ok(not vis(), "4 no Reset columns link when nothing is saved")
    g = grip_box(3); drag(g[0] + 4, g[1] + g[3] / 2, g[0] + 50, g[1] + g[3] / 2)
    a, b = th_box(2), th_box(5); drag(a[0] + a[2] / 2, a[1] + a[3] / 2, b[0] + b[2] * 0.8, b[1] + b[3] / 2)
    ok(vis() and heads() != h0, f"4 Reset columns appears once a layout is saved (vis={vis()}, moved={heads() != h0}, keys={keys()}, a={a}, b={b}, {ev('document.querySelectorAll(\"#main table .col-grip\").length')})")
    key = (keys() or ["tbl:runs|runs|select"])[0]
    ev("[...document.querySelectorAll('#main .tbl-tools button')].find((b) => b.textContent === 'Reset columns').click()"); time.sleep(0.4)
    ok(heads() == h0 and all(abs(x - y) <= 1 for x, y in zip(widths(), w0)) and ev("localStorage.getItem(%s)" % json.dumps(key)) is None and not vis(),
       f"4 reset restores order, widths, clears storage and hides the link (widths {widths()} vs {w0})")
    # 5. stale / incomplete saved orders
    for name, order in (("names a vanished column", ["no such column"] + h0[::-1][:-1]), ("lacks a current column", [h0[4], h0[1], h0[3]])):
        ev("localStorage.setItem(%s, %s)" % (json.dumps(key), json.dumps(json.dumps({"order": [x.lower() for x in order], "widths": {"no such column": 90}}))))
        goto(RUNS, loaded)
        hh = heads()
        ok(sorted(hh) == sorted(h0) and len(hh) == n and not ev("window.__errs.length"), f"5 saved order that {name}: every column once, no error ({ev('window.__errs')})")
    ev("localStorage.clear()")
    # 6. dyn-cols table: resize yes, move no
    goto(RUNS, loaded)
    ev("""(() => { const t = document.createElement('table'); t.id = 'dyntest'; t.className = 'dyn-cols'; t.innerHTML = '<thead><tr><th>metric</th><th>run A</th><th>run B</th></tr></thead><tbody><tr><td>x</td><td>1</td><td>2</td></tr></tbody>';
      const w = document.createElement('div'); w.className = 'tablewrap'; w.appendChild(t); document.querySelector('#main').insertBefore(w, document.querySelector('#main').firstChild); })()""")
    until("document.querySelectorAll('#dyntest .col-grip').length === 3"); time.sleep(0.3)
    dh = lambda: ev("[...document.querySelectorAll('#dyntest th')].map((c) => c.firstChild.textContent)")
    dr = lambda i: ev(f"(() => {{ const r = document.querySelectorAll('#dyntest th')[{i}].getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; }})()")
    r1 = dr(1); dw = r1[2]
    drag(r1[0] + r1[2] - 4, r1[1] + r1[3] / 2, r1[0] + r1[2] + 56, r1[1] + r1[3] / 2)
    ok(dr(1)[2] >= dw + 40, f"6 dyn-cols table resizes ({dw} -> {dr(1)[2]})")
    r1, r2 = dr(1), dr(2)
    drag(r1[0] + r1[2] / 2, r1[1] + r1[3] / 2, r2[0] + r2[2] * 0.8, r2[1] + r2[3] / 2)
    ok(dh() == ["metric", "run A", "run B"], f"6 dyn-cols table does not reorder ({dh()})")
    ev("localStorage.clear()")
    # 10. drag-abort, same-width resize, duplicate stored keys, rebuild mid-drag, no text selection
    ev("localStorage.clear()")
    goto(RUNS, loaded)
    PD = lambda target, typ, x, y: f"{target}.dispatchEvent(new PointerEvent('{typ}', {{bubbles: true, cancelable: true, clientX: {x}, clientY: {y}, button: 0, pointerId: 1}}))"
    TH = lambda i: f"{HEAD}[{i}]"
    a = th_box(2); ax = a[0] + a[2] / 2; ay = a[1] + a[3] / 2
    h0 = heads(); sort0 = sortmark()
    ev(PD(TH(2), "pointerdown", ax, ay)); ev(PD("document", "pointermove", ax + 30, ay)); ev(PD("document", "pointermove", ax + 60, ay))
    ev(PD("document", "pointercancel", ax + 60, ay))
    t4 = th_box(4); click(t4[0] + 10, t4[1] + t4[3] / 2)
    ok(heads() == h0 and sortmark() != sort0 and sortmark() != "" and not keys(), f"10.1 pointercancel aborts a header drag: later click sorts, order same, nothing saved ({sortmark()!r}, {keys()})")
    ev("localStorage.clear()"); goto(RUNS, loaded)
    sort0 = sortmark(); g4 = grip_box(4); gx = g4[0] + 4; gy = g4[1] + g4[3] / 2
    ev("(() => { const t = document.querySelector('#main table'); window.__sw = []; })()")
    r = ev(f"""(() => {{ const hd = {HEAD}[4], gr = hd.querySelector('.col-grip'); const f = (t, typ, x) => t.dispatchEvent(new PointerEvent(typ, {{bubbles: true, cancelable: true, clientX: x, clientY: {gy}, button: 0, pointerId: 1}}));
      f(gr, 'pointerdown', {gx}); f(document, 'pointermove', {gx + 40}); f(document, 'pointermove', {gx}); f(document, 'pointerup', {gx});
      hd.dispatchEvent(new MouseEvent('click', {{bubbles: true, cancelable: true}})); return true; }})()""")
    time.sleep(0.4)
    ok(sortmark() == sort0 and not keys(), f"10.2 grip drag back to its start width is swallowed (sort {sort0!r} -> {sortmark()!r}) and saves nothing ({keys()})")
    goto(RUNS, loaded)
    ev("localStorage.clear()")
    g = grip_box(3); drag(g[0] + 4, g[1] + g[3] / 2, g[0] + 50, g[1] + g[3] / 2)
    key = (keys() or ["tbl:runs|runs|select"])[0]; goto(RUNS, loaded)
    h0 = heads()
    dup = [h0[1], h0[1]] + h0[2:] + [h0[0]]
    ev("localStorage.setItem(%s, %s)" % (json.dumps(key), json.dumps(json.dumps({"order": [x.lower() for x in dup], "widths": {}}))))
    goto(RUNS, loaded)
    hh = heads(); w3 = widths()
    g = grip_box(2); drag(g[0] + 4, g[1] + g[3] / 2, g[0] + 60, g[1] + g[3] / 2)
    w4 = widths(); chg = [i for i in range(len(w3)) if abs(w3[i] - w4[i]) > 3]
    ok(sorted(hh) == sorted(h0) and len(hh) == n and ev("(() => { const t = document.querySelector('#main table'); return [...t.tBodies[0].rows].every((r) => r.cells.length === t.tHead.rows[0].cells.length); })()")
       and chg == [2], f"10.3 duplicate stored key: each header once, body in step, resize hits the dragged column (changed {chg})")
    ev("localStorage.clear()"); goto(RUNS, loaded); ev("window.__errs = []")
    a, b = th_box(2), th_box(5); ax = a[0] + a[2] / 2; ay = a[1] + a[3] / 2
    ev(PD(TH(2), "pointerdown", ax, ay)); ev(PD("document", "pointermove", ax + 30, ay)); ev(PD("document", "pointermove", b[0] + b[2] * 0.8, ay))
    ev("location.hash = '#tab=board'"); until("document.querySelectorAll('#main table .col-grip').length >= 2"); time.sleep(0.4)
    ev("location.hash = '#tab=runs'"); until(loaded); time.sleep(0.4)
    ev(PD("document", "pointerup", b[0] + b[2] * 0.8, ay)); time.sleep(0.3)
    ok(not keys() and not ev("window.__errs.length"), f"10.4 table rebuilt mid-drag: release saves nothing and throws nothing ({keys()}, {ev('window.__errs')})")
    ev("localStorage.clear()"); goto(RUNS, loaded); a = th_box(2); ax = a[0] + a[2] / 2; ay = a[1] + a[3] / 2
    us = lambda: ev(f"getComputedStyle(document.querySelector('#main table')).userSelect")
    ev(PD(TH(2), "pointerdown", ax, ay)); ev(PD("document", "pointermove", ax + 30, ay)); during = us()
    ev(PD("document", "pointerup", ax + 30, ay)); after = us()
    ok(during == "none" and after != "none", f"10.5 header drag has user-select none, released afterwards ({during!r} -> {after!r})")
    ev("localStorage.clear()")
    # 11. the Runs table in the kit look
    vis = lambda: ev("(() => { const e = document.querySelector('#main .tbl-tools'); return !!e && !e.hidden && e.offsetParent !== null; })()")
    ev("localStorage.clear()"); goto(RUNS, loaded)
    COLS = ["", "", "Started", "Model", "Suite", "Ctx", "Score", "Tok/s", "Tools", "Agent", "Hard", "Code F1", "Scan", "Scan+", "Took", ""]
    ok(heads() == COLS, f"11 column set and order ({heads()})")
    ok(ev(f"{HEAD}.every((c) => getComputedStyle(c).whiteSpace === 'nowrap' && c.getBoundingClientRect().height < 40)"), "11 every header is one line")
    ok(not any(x in heads() for x in ("Tests run", "Turn cap", "Status", "Web scan (found)", "OWASP scan (found)")) and not ev("/PASS/.test(document.querySelector('#main table').innerText)"), "11 removed columns are gone, no PASS badge")
    ROW = lambda m: f"[...document.querySelectorAll('#main table tbody tr')].find((r) => r.cells[3].textContent.includes('{m}'))"
    CELL = lambda m, i: f"{ROW(m)}.cells[{i}]"
    COLOR = lambda m, i: ev(f"getComputedStyle({CELL(m, i)}.querySelector('span')).color")
    ok(ev(f"{CELL('gamma', 1)}.textContent") == "[ok]" and ev(f"{CELL('delta', 1)}.textContent") == "[!!]" and ev(f"{CELL('epsilon', 1)}.textContent") == "[--]", "11 status glyph text")
    ok(ev(f"{CELL('delta', 1)}.querySelector('.k-glyph.k-fail') !== null && {CELL('epsilon', 1)}.querySelector('.k-glyph.k-warn') !== null && {CELL('gamma', 1)}.querySelector('.k-glyph.k-ok') !== null"), "11 glyph colours: ok green, failed red, stopped amber")
    ok("out of memory" in ev(f"{CELL('delta', 3)}.textContent") and ev(f"{CELL('delta', 3)}.querySelector('.rsn.k-fail') !== null") and "stopped" in ev(f"{CELL('epsilon', 3)}.textContent"), "11 failure reason beside the model, stopped tag")
    ok(COLOR("gamma", 8) == "rgb(255, 138, 122)" and ev(f"{CELL('gamma', 8)}.textContent") == "0/10", f"11 a zero score is red ({COLOR('gamma', 8)})")
    ok(COLOR("gamma", 10) == "rgb(92, 242, 165)" and ev(f"{CELL('gamma', 10)}.textContent") == "7/10", f"11 a non-zero score is green ({COLOR('gamma', 10)})")
    ok(ev(f"[...{ROW('delta')}.cells].every((c) => getComputedStyle(c).backgroundColor === 'rgba(0, 0, 0, 0)')"), "11 a failed row is not coloured")
    ok(ev(f"{CELL('delta', 8)}.textContent") == "\u2013" and ev(f"{CELL('delta', 12)}.textContent") == "\u2013", "11 a test the run did not have shows a dash")
    tt = lambda i: ev(f"{CELL('gamma', i)}.querySelector('span').title")
    ok(ev(f"{CELL('gamma', 11)}.textContent") == "0.50" and "sast 0.40" in tt(11) and "sqli 0.60" in tt(11), f"11 Code F1 is the mean of the F1 values, hover lists each ({tt(11)})")
    ok(ev(f"{CELL('gamma', 12)}.textContent") == "3/7" and "web scan 3/7" in tt(12) and "OWASP scan 1/5" in tt(12) and ev(f"{CELL('gamma', 13)}.textContent") == "11/17", f"11 Scan is web scan (hover lists OWASP scan too), Scan+ has its own column ({tt(12)})")
    ok(ev(f"{CELL('gamma', 14)}.textContent") == "2:05", f"11 Took shows the duration ({ev(CELL('gamma', 14) + '.textContent')})")
    ok(ev("[...document.querySelectorAll('#main table tbody tr')].every((r) => [...r.cells[15].querySelectorAll('.k-act')].some((a) => a.textContent === 'Relaunch'))"), "11 Relaunch on every row, last column")
    ok(ev(f"{CELL('gamma', 15)}.querySelector('a.k-act.k-pri').textContent") == "Replay" and ev(f"{CELL('gamma', 15)}.querySelector('a.k-act.k-pri').getAttribute('href')") == "#tab=live&lf=rec1", "11 Replay opens the recording")
    ok(ev(f"{CELL('alpha', 15)}.querySelector('.k-off').textContent") == "no replay" and ev(f"{CELL('alpha', 15)}.querySelector('.k-off').title") != "" and "Detail" not in ev(f"{CELL('alpha', 15)}.textContent"), "11 no recording: dim 'no replay' with a title, no Detail")
    # the table scrolls sideways in its own box: a re-render (here: ticking a row) must not jump it back to the left
    ev("document.querySelector('#main').style.width = '620px'")
    ev("document.querySelector('.runs-wrap').scrollLeft = 140")
    time.sleep(0.3)
    ev("document.querySelector('#main table tbody input[type=checkbox]').click()")
    time.sleep(0.6)
    sl = ev("document.querySelector('.runs-wrap').scrollLeft")
    ok(sl == 140, f"11 sideways scroll survives a re-render ({sl})")
    ev("document.querySelector('#main table tbody input[type=checkbox]').click()"); ev("document.querySelector('#main').style.width = ''"); time.sleep(0.4)
    # sort
    hd = ev(f"{HEAD}.findIndex((c) => c.firstChild.textContent === 'Hard')"); t3 = th_box(hd)
    click(t3[0] + 10, t3[1] + t3[3] / 2)
    ok("Hard" in sortmark() and "gamma" in ev("document.querySelector('#main table tbody tr').cells[3].textContent"), f"11 clicking Hard sorts by it ({sortmark()!r})")
    # status chips
    goto(RUNS, loaded)
    chips = lambda: ev("[...document.querySelectorAll('#main .k-chip')].map((b) => b.textContent + (b.classList.contains('k-on') ? '*' : ''))")
    ok(chips() == ["all*", "ok 5", "failed 2"], f"11 status chips ({chips()})")
    ev("[...document.querySelectorAll('#main .k-chip')].find((b) => b.textContent.startsWith('failed')).click()"); time.sleep(0.5)
    ok(ev("document.querySelectorAll('#main table tbody tr').length") == 2 and "hide=f" in ev("location.hash"), "11 failed chip shows the 2 failed rows")
    ev("[...document.querySelectorAll('#main .k-chip')].find((b) => b.textContent.startsWith('ok')).click()"); time.sleep(0.5)
    ok(ev("document.querySelectorAll('#main table tbody tr').length") == 5, "11 ok chip shows the 5 ok rows")
    # an old saved layout (different columns, old key) is dropped
    ev("localStorage.clear()"); ev("localStorage.setItem('tbl:runs|runs|cmp', JSON.stringify({order: ['model', 'cmp', 'time'], widths: {ctx: 400}}))")
    goto(RUNS, loaded)
    ok(heads() == COLS and ev(f"{HEAD}[4].getBoundingClientRect().width") < 300 and not vis(), f"11 an old saved layout is dropped ({heads() == COLS})")
    # the From date filter survives a Relaunch click
    ev("localStorage.clear()"); goto(RUNS + "&from=2026-01-01", loaded)
    ev(f"[...{ROW('gamma')}.querySelectorAll('.k-act')].find((a) => a.textContent === 'Relaunch').click()")
    went = until("location.hash.includes('tab=launch')"); time.sleep(1.5)
    ok(went and "from=2026-01-01" in ev("location.hash"), f"11 Relaunch keeps the From date filter ({ev('location.hash')})")
    ev("localStorage.clear()")
    # 9. every page, no uncaught exception
    ids = ev("[...document.querySelectorAll('.navitem')].map((b) => b.title)")
    ev("window.__errs = []")
    bad = {}
    for i in range(len(ids)):
        ev(f"document.querySelectorAll('.navitem')[{i}].click()"); time.sleep(1.0)
        e = ev("window.__errs.splice(0)")
        if e:
            bad[ids[i]] = e
    ok(len(ids) >= 8 and not bad, f"9 no uncaught exception on {len(ids)} nav pages {bad}")
    print(f"{len(fails)} failed")


npass = [0]


def summary():
    print("\nUI COLUMNS %s  (%d passed, %d failed)" % ("FAILED" if fails else "OK", npass[0], len(fails)) + "".join("\n  failed: " + m[:160] for m in fails), flush=True)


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
    print("FAIL overall 420 s timeout", flush=True)
    fails.append("overall 420 s timeout"); summary()
    if edge:
        edge.kill()
    os._exit(2)


if __name__ == "__main__":
    tm = threading.Timer(420, _timeout); tm.daemon = True; tm.start()
    code = run()
    sys.stdout.flush()
    os._exit(code)
