"""Queue page, Launch page (queue and hosted-endpoint parts), Tune and Configurations pages, in ONE headless Edge instance.
The server has an enabled control object with a temp queue file; the benchmark child is the self-test's fake (no real run can start).
Run: uv run --no-project python devtools/uitest/uitest_queue.py"""
import json, os, re, shutil, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dashboard
import uihelp
from uitest import WS, EDGE, ok, fails, passes, EVENTS


def free_port():
    import socket
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        if port not in (8080, 8090, 8765, 18080):
            return port


DBG = free_port()
KEYVAR = "UITEST_QUEUE_KEY"


def main():
    hard = threading.Timer(380, lambda: (print("HARD TIMEOUT 380 s"), os._exit(2))); hard.daemon = True; hard.start()
    os.environ[KEYVAR] = "not-a-real-key"
    tmp = tempfile.mkdtemp(prefix="dash-queue-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(res)
    child = os.path.join(tmp, "qchild.py"); open(child, "w").write(dashboard.QUEUE_CHILD)
    cfg_path = os.path.join(tmp, "models.json")
    json.dump({"models": {
        "okm": {"ctx": [4096], "path": "okm"},
        "slow": {"ctx": [4096], "path": "slow"},
        "pubr": {"ctx": [4096], "endpoint": "https://api.example.com/v1", "api_model": "big-1", "api_key_env": KEYVAR},
        "rigr": {"ctx": [4096], "endpoint": "http://127.0.0.1:9/v1", "api_model": "x", "server": "llama"},
        "loopr": {"ctx": [4096], "endpoint": "http://127.0.0.1:9/v1", "api_model": "x"}}}, open(cfg_path, "w"))
    ctl = dashboard.Control(res, True, cfg_path, queue_path=os.path.join(tmp, "q.json"))
    ctl.build_cmd = ctl.build_tune_cmd = lambda args: [sys.executable, child, *args]
    ctl.port_busy = lambda port=dashboard.BENCH_PORT: False
    ctl._real_pre = lambda it: []
    ctl.grace = 3.0
    ctl.queue.tick_s = 0.05
    ctl.queue.set_settings({"settle_s": 0, "load_retry_wait_s": 0})
    srv = dashboard.make_server(res, 0, ctl=ctl)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = subprocess.Popen([EDGE, *uihelp.browser_args(), "--headless=new", f"--remote-debugging-port={DBG}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1500,1100",
                             "--no-first-run", "--disable-gpu", "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def retry(fn):
        for n in range(4):
            try:
                return fn()
            except (urllib.error.URLError, ConnectionError, TimeoutError):
                if n == 3:
                    raise
                time.sleep(1.0)

    def get(path):
        return retry(lambda: json.load(urllib.request.urlopen(base + path, timeout=45)))

    def post(path, body):
        tok = get("/api/control/info")["token"]
        r = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "X-Bench-Token": tok}, method="POST")
        def once():
            try:
                with urllib.request.urlopen(r, timeout=45) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as e:
                return json.loads(e.read() or b"{}")
        return retry(once)

    items = lambda: get("/api/queue")["items"]
    waiting = lambda: [i.get("note") for i in items() if i["state"] == "waiting"]
    byid = lambda note: [i for i in items() if i.get("note") == note][0]["id"]
    try:
        ws = None
        for _ in range(8):
            try:
                target = next(t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{DBG}/json", timeout=2)) if t.get("type") == "page")
                ws = WS(target["webSocketDebuggerUrl"])
                ws.call("Runtime.enable"); ws.call("Page.enable")
                break
            except Exception:
                ws = None; time.sleep(1.5)
        ws.call("Emulation.setFocusEmulationEnabled", enabled=True)   # a headless page reports visibilityState hidden; keep its timers unthrottled
        ws.call("Emulation.setDeviceMetricsOverride", width=1500, height=1100, deviceScaleFactor=1, mobile=False)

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

        def goto(url, wait):
            ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
            ws.call("Page.navigate", url=url)
            r = until(wait, 25)
            if not r:
                ws.call("Page.navigate", url=url + "&r=1" if "?" not in url else url); r = until(wait, 25)
            time.sleep(0.4)
            ev("window.confirm = () => true")
            return r

        text = lambda: ev("document.querySelector('#main').innerText")
        BTN = lambda label, scope="document": f"[...{scope}.querySelectorAll('button')].find((b) => b.textContent === {json.dumps(label)} && !b.disabled)"
        click = lambda js: (ev("(() => { const e = " + js + "; if (!e) throw new Error('no element'); e.click(); })()"), time.sleep(0.5))
        ROW = lambda note: f"[...document.querySelectorAll('table.queue')[0].querySelectorAll('tbody tr')].find((r) => r.innerText.includes({json.dumps(note)}))"
        rowclick = lambda note, label: click(BTN(label, ROW(note)))
        setv = lambda sel, v: ev(f"(() => {{ const e = {sel}; const s = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set; s.call(e, {json.dumps(v)}); e.dispatchEvent(new Event('input', {{bubbles: true}})); }})()")
        nrows = lambda n: f"document.querySelectorAll('table.queue')[0].querySelectorAll('tbody tr').length === {n}"
        first = lambda s: f"document.querySelector('table.queue tbody tr').innerText.includes('{s}')"
        okm_chip = "[...document.querySelectorAll('.panel.launch .chipbtn')].find((b) => b.textContent.startsWith('okm'))"
        CMD = "document.querySelector('input[aria-label=\"llmbench command (editable)\"]')"
        launch_notes = lambda: ev("[...document.querySelectorAll('.panel.launch .note')].map((n) => n.textContent).join(' | ')")
        launch_ready = "!!" + CMD + " && document.querySelectorAll('.chipbtn').length > 3"

        # ---------------- Launch page: Add to queue and the hosted-endpoint confirmation
        ok(goto(base + "/#tab=launch", launch_ready), "launch: loads")
        setv(CMD, "--models okm --ctx 4096 --tests tools --suite baseline"); time.sleep(0.8)
        click(BTN("Add to queue"))
        ok(until("/Added to queue: baseline \\(position 1\\)/.test(document.querySelector('#main').innerText)") and any(i["state"] == "waiting" and "okm" in i["args"] for i in items()),
           f"launch: Add to queue adds the command and shows the position: {items()}")
        click(BTN("show queue"))
        ok(until("document.querySelector('#crumb').textContent.endsWith('Queue')") and ev("!document.querySelector('input[aria-label=\"llmbench command (editable)\"]')") and not ev("!!document.querySelector('.panel.launch')"),
           "launch: 'show queue' opens the Queue page (crumb ends Queue, no command field)")
        ok(goto(base + "/#tab=launch", launch_ready), "launch: loads again")
        for i in items():
            post("/api/control/queue/remove", {"id": i["id"]})
        ok(items() == [], "launch: test item removed through the API")
        setv(CMD, "--models pubr --ctx 4096 --tests tools --suite baseline"); time.sleep(0.8)
        vis = lambda: ev("(() => { const l = [...document.querySelectorAll('label')].find((x) => x.textContent.includes('I confirm')); return !!l && !l.parentElement.hidden; })()")
        ok(vis() and "api.example.com" in text() and ev("document.querySelector('#allowremote').checked") is False, "launch: public remote model shows the notice and an unticked confirmation")
        click(BTN("Run now")); time.sleep(1.0)
        calls = get("/api/calls")["calls"]
        msgtxt = ev("[...document.querySelectorAll('.panel.launch .note')].map((n) => n.textContent).join(' | ')")
        ok(not calls and "started" not in msgtxt.lower() and "confirm" in msgtxt.lower() or "allow-remote" in msgtxt.lower() or "hosted" in msgtxt.lower() and not calls,
           f"launch: Run is refused by the server until the box is ticked (calls {len(calls)}): {msgtxt[-250:]!r}")
        click("document.querySelector('#allowremote')")
        ok("--allow-remote" in ev(CMD + ".value"), f"launch: ticking adds --allow-remote: {ev(CMD + '.value')}")
        setv(CMD, "--models okm --ctx 4096 --tests tools --allow-remote --suite baseline"); time.sleep(0.8)
        ok("--allow-remote" not in ev(CMD + ".value") and not vis(), f"launch: changing the model unticks the confirmation: {ev(CMD + '.value')}")
        setv(CMD, "--models loopr --ctx 4096 --tests tools --suite baseline"); time.sleep(0.8)
        ok(not vis(), "launch: loopback remote model shows no confirmation")
        ok("repeat penalty are not sent" in text(), "launch: a hosted model's note says which settings are not sent")
        setv(CMD, "--models rigr --ctx 4096 --tests tools --suite baseline"); time.sleep(0.8)
        ok("are not sent" not in text() and "Remote llama-server" in text(), "launch: a server: llama model's note does not call them unsent (#195)")
        # Launch history: a hosted run's consent is never re-used: "run again" loads it without --allow-remote, box unticked, nothing starts
        r = post("/api/control/launch", {"args": ["--models", "pubr", "--ctx", "4096", "--tests", "tools", "--allow-remote"]})
        ok(r.get("id") and "--allow-remote" in r.get("argv", []), f"history: a hosted run launched with consent: {r}")
        t0 = time.time()
        while time.time() - t0 < 20 and not any(c.get("id") == r.get("id") for c in get("/api/calls")["calls"]):     # the child logs its own start
            time.sleep(0.3)
        post("/api/control/stop", {})
        t0 = time.time()
        while time.time() - t0 < 20 and any(c.get("status") == "running" for c in get("/api/calls")["calls"]):
            time.sleep(0.3)
        n_calls = len(get("/api/calls")["calls"])
        ok(goto(base + "/#tab=launch", launch_ready), "launch: loads with a hosted run in the history")
        HR = "[...document.querySelectorAll('.histrow')].find((r) => r.innerText.includes('pubr'))"
        ok(until("!!" + HR) and "--allow-remote" not in ev(HR + ".querySelector('code').textContent"),
           f"history: the hosted run's command is shown without --allow-remote: {ev('(' + HR + ' || {}).innerText')!r} | {ev('(document.querySelector(\".hist\") || {}).innerText')!r:.300}")
        click(BTN("run again", HR)); time.sleep(1.0)
        cv = ev(CMD + ".value")
        ok("pubr" in cv and "--allow-remote" not in cv and vis() and ev("document.querySelector('#allowremote').checked") is False
           and len(get("/api/calls")["calls"]) == n_calls and "tick the confirmation" in text(),
           f"history: run again on a hosted run fills the command with an unticked box and starts nothing: {cv!r} calls {len(get('/api/calls')['calls'])}/{n_calls}")
        click("document.querySelector('#allowremote')")
        ticked = ev(CMD + ".value")
        goto(base + "/#tab=launch", launch_ready)
        ok("--allow-remote" in ticked and "pubr" in ev(CMD + ".value") and "--allow-remote" not in ev(CMD + ".value")
           and ev("document.querySelector('#allowremote').checked") is False,
           f"launch: a reload never restores the consent from the saved draft: {ticked!r} -> {ev(CMD + '.value')!r}")
        setv(CMD, "--models loopr --ctx 4096 --tests tools --suite baseline"); time.sleep(0.8)

        # ---------------- Tune and Configurations
        ok(goto(base + "/#tab=tune", "document.querySelectorAll('select option').length > 1"), "tune: loads")
        opts = ev("[...document.querySelectorAll('select option')].map((o) => [o.value, o.disabled])")
        ok(all(d for v, d in opts if v in ("pubr", "loopr")) and any(v == "pubr" for v, _ in opts) and not any(d for v, d in opts if v in ("okm", "slow")), f"tune: remote models are disabled in the select: {opts}")
        ok(goto(base + "/#tab=configs", "/pubr/.test(document.querySelector('#main').innerText)"), "configs: loads")
        t = text()
        click("[...document.querySelectorAll('summary')].find((s) => s.textContent.startsWith('pubr'))")
        t = text()
        ok("REMOTE" in t and f"key: {KEYVAR} set" in t, f"configs: opened pubr shows REMOTE badge and key line: {[l for l in t.splitlines() if 'key' in l or 'hosted' in l][:3]}")

        # ---------------- Queue page: Queue and Finished panels
        ok(goto(base + "/#tab=queue", "!!document.getElementById('queue-panel') && /\\[paused\\]|\\[running\\]/.test(document.querySelector('#main').innerText)"), "queue: #tab=queue shows the queue panel")
        ok(not ev("!!document.querySelector('input[aria-label=\"llmbench command (editable)\"]')") and ev("document.querySelector('#crumb').textContent").endswith("Queue"), "queue: #tab=queue shows the Queue page, not Launch")
        ok(ev("[...document.querySelectorAll('#nav .navitem')].map((b) => b.getAttribute('aria-label')).join(',').includes('Launch,Queue')"), "nav: Queue entry follows Launch")
        ok(goto(base + "/#tab=launch", launch_ready) and not ev("!!document.getElementById('queue-panel')"), "launch: has no queue panel")
        ok(goto(base + "/#tab=queue", "!!document.getElementById('queue-panel') && /\\[paused\\]|\\[running\\]/.test(document.querySelector('#main').innerText)"), "queue: Queue page again")
        t = text()
        ok("[paused]" in t and "nothing waiting" in t and "nothing finished yet" in t and "0 running" in t, f"queue: empty queue shows [paused]: {t[t.find('QUEUE'):][:160]!r}")
        ok(not re.search(r"null|undefined|NaN", t), f"queue: no stray null/undefined/NaN text on the empty page: {re.findall(r'.{0,20}(?:null|undefined|NaN).{0,10}', t)}")
        A, N, T = 'input[aria-label="arguments"]', 'input[aria-label="note"]', 'input[aria-label="time limit (minutes)"]'
        QR = "[...document.querySelectorAll('#queue-panel .qrow')]"
        ROW = lambda note: f"{QR}.find((r) => r.innerText.includes({json.dumps(note)}))"
        rowclick = lambda note, label: click(BTN(label, ROW(note)))
        nrows = lambda n: f"{QR}.length === {n}"
        first = lambda s: f"!!{QR}[0] && {QR}[0].innerText.includes('{s}')"

        def add(args, note, mins=None):
            setv(f"document.querySelector('{A}')", args); setv(f"document.querySelector('{N}')", note)
            if mins is not None:
                setv(f"document.querySelector('{T}')", str(mins))
            click(BTN("Add item")); time.sleep(0.4)
        ev("document.querySelector('details.qadd').open = true")
        add("--bogus-flag 1", "bad")
        notes = lambda: ev("[...document.querySelectorAll('.qadd .note')].map((n) => n.textContent).filter((x) => x)")
        ok(not items() and notes() and not any(n == "added" for n in notes()), f"queue: a bad argument shows the server's error under the form and adds nothing: {notes()}")
        add("--models slow --ctx 4096 --tests tools --quick", "n1", 30)
        ok(until("!!" + ROW("n1")) and waiting() == ["n1"], "queue: an added item appears in Waiting")
        ok("quick" in ev(ROW("n1") + ".innerText") and "30 m" in ev(ROW("n1") + ".innerText") and "tools" in ev(ROW("n1") + ".innerText"), f"queue: waiting row shows ctx, tags (flag as tag) and limit: {ev(ROW('n1') + '.innerText')!r}")
        add("--models okm --ctx 4096 --tests tools", "n2", 30)
        add("--models okm --ctx 4096 --tests tools", "n3", 30)
        until(nrows(3))
        ok(waiting() == ["n1", "n2", "n3"], f"queue: three items in order: {waiting()}")
        rowclick("n1", "down"); until(first("n2"))
        ok(waiting() == ["n2", "n1", "n3"], f"queue: down moves n1 below n2: {waiting()}")
        rowclick("n1", "up"); until(first("n1"))
        ok(waiting() == ["n1", "n2", "n3"], f"queue: up moves n1 back: {waiting()}")
        rowclick("n3", "to top"); until(first("n3"))
        ok(waiting() == ["n3", "n1", "n2"], f"queue: to top moves n3 first: {waiting()}")
        rowclick("n3", "down"); rowclick("n3", "down"); until(first("n1"))
        ok(waiting() == ["n1", "n2", "n3"], f"queue: two downs return n3 to last: {waiting()}")
        rowclick("n2", "edit")
        ok(until("!!document.querySelector('#queue-panel .qedit input[type=number]')"), "queue: edit opens inline fields")
        setv("document.querySelector('.qedit input[aria-label=\"edit note\"]')", "n2-edited")
        setv("document.querySelector('.qedit input[aria-label=\"edit time limit (min)\"]')", "45")
        click(BTN("save", "document.querySelector('.qedit')")); time.sleep(0.6)
        e = [i for i in items() if i.get("note") == "n2-edited"]
        ok(e and e[0]["time_limit_min"] == 45, f"queue: edit changes the note and time limit: {e}")
        rowclick("n3", "duplicate"); until(nrows(4))
        ok(waiting().count("n3") == 2 and len(waiting()) == 4, f"queue: duplicate adds a copy: {waiting()}")
        ev(f"(() => {{ const r = {QR}.filter((x) => x.innerText.includes('n3')); [...r[1].querySelectorAll('button')].find((b) => b.textContent === 'remove').click(); }})()")
        until(nrows(3))
        ok(waiting() == ["n1", "n2-edited", "n3"], f"queue: remove drops one: {waiting()}")
        # a hosted waiting item: the edit box never shows its --allow-remote, so a save needs the flag typed again
        hq = post("/api/control/queue/add", {"args": ["--models", "pubr", "--ctx", "4096", "--tests", "tools", "--allow-remote"], "note": "hosted1", "added_by": "user"})
        ok(until(nrows(4)) and "hosted1" in waiting(), f"queue: a hosted item with consent is waiting: {hq.get('error') if isinstance(hq, dict) else hq}")
        rowclick("hosted1", "edit")
        EA = "document.querySelector('.qedit input[aria-label=\"edit arguments\"]')"
        ok(until("!!" + EA) and "pubr" in ev(EA + ".value") and "--allow-remote" not in ev(EA + ".value"),
           f"queue: the edit box of a hosted item shows no --allow-remote: {ev('(' + EA + ' || {}).value')!r}")
        click(BTN("save", "document.querySelector('.qedit')")); time.sleep(0.6)
        hi = [i for i in items() if i.get("note") == "hosted1"]
        ok(hi and "--allow-remote" in hi[0]["args"] and ev("!!document.querySelector('.qedit')"),
           f"queue: saving the edit without typing the flag again is refused, the item keeps its args: {hi[:1]}")
        click(BTN("cancel", "document.querySelector('.qedit')")); time.sleep(0.3)
        post("/api/control/queue/remove", {"id": hi[0]["id"] if hi else ""})
        ok(until(nrows(3)) and waiting() == ["n1", "n2-edited", "n3"], f"queue: the hosted item removed again: {waiting()}")
        # start
        click(BTN("Resume"))
        ok(until("/\\[running\\]/.test(document.querySelector('#main').innerText) && !!document.querySelector('.qrun') && /slow/.test(document.querySelector('.qrun').innerText)"), "queue: Resume starts the first item, the running box shows its model")
        ok(until("/running \\d+:\\d\\d of a 30 min limit/.test(document.querySelector('#main').innerText)") and ev("!!document.querySelector('.qrun .k-bar i')"), f"queue: running box shows time against the limit: {[l for l in text().splitlines() if 'running ' in l][:2]}")
        ok([i for i in items() if i["state"] == "running"][0]["note"] == "n1", "queue: the running item is n1")
        click("[...document.querySelectorAll('.qrun button')].find((b) => b.textContent === 'Duplicate')")
        ok(until("!!" + CMD) and "--models slow" in ev(CMD + ".value") and "filled from queue item" in text() and ev("document.querySelector('#crumb').textContent").endswith("Launch"),
           f"queue: running Duplicate lands on Launch with the command filled from the item's args: {ev(CMD + '.value')}")
        ok(goto(base + "/#tab=queue", "!!document.querySelector('.qrun')"), "queue: back on the Queue page")
        # Cancel while the queue settles (30 s), so no child is running and Run now can be tried
        post("/api/control/queue/settings", {"settle_s": 30})
        click(BTN("Cancel running item"))
        ok(until("[...document.querySelectorAll('.k-row')].some((r) => /\\[--\\]/.test(r.innerText) && /stopped by you/.test(r.innerText))"), "queue: Cancel gives a [--] 'stopped by you' row in Finished")
        ok(goto(base + "/#tab=launch", launch_ready), "launch: loads with the queue active")
        setv(CMD, "--models okm --ctx 4096 --tests tools --suite baseline"); time.sleep(0.8)
        ok(until("!!" + BTN("Add to front of queue")), f"launch: the front button is always shown next to Add to queue: {launch_notes()[-250:]!r}")
        ok(until("/the run queue is active/.test(document.querySelector('#main').innerText)") and ev("[...document.querySelectorAll('button')].find((b) => b.textContent === 'Run now').disabled"),
           f"launch: with queued items Run now is disabled with the hint 'the run queue is active': {text()[-300:]!r}")
        ok(ev("(() => { const b = (l) => [...document.querySelectorAll('button')].find((x) => x.textContent === l).getBoundingClientRect(); const r = b('Run now'), q = b('Add to queue'), f = b('Add to front of queue'); return Math.abs(r.top - q.top) < 4 && f.top >= r.bottom - 1; })()"), "launch: Run now and Add to queue sit side by side, Add to front of queue underneath")
        click(BTN("Add to front of queue")); time.sleep(0.8)
        ws_ = [i for i in items() if i["state"] == "waiting"]
        ok(len(ws_) == 3 and "okm" in ws_[0]["args"] and ws_[0].get("note") in (None, ""), f"launch: Add to front of queue puts the item first: {[(i.get('note'), i['args']) for i in ws_]}")
        post("/api/control/queue/settings", {"settle_s": 0})
        ok(goto(base + "/#tab=queue", "!!document.getElementById('queue-panel')"), "queue: Queue page for the finished checks")
        t0 = time.time()
        while time.time() - t0 < 40 and any(i["state"] in ("waiting", "starting", "running") for i in items()):
            time.sleep(0.5)
        ok(sorted(i["state"] for i in items()) == ["cancelled", "ok", "ok", "ok"], f"queue: the next items run and end ok: {[(i.get('note'), i['state']) for i in items()]}")
        FR = "[...document.querySelectorAll('.qfin .k-row:not(.k-cols)')]"
        until(f"{FR}.length === 4", 40)
        gl = ev(f"{FR}.map((r) => r.children[0].innerText)")
        ok(sorted(gl) == ["[--]", "[ok]", "[ok]", "[ok]"], f"finished: four rows with terminal glyphs: {gl}")
        ok(ev("document.querySelectorAll('.qfin .k-day').length") == 1 and ev("document.querySelector('.qfin .k-day').textContent") == "TODAY", "finished: rows grouped under a TODAY label")
        ok(ev(f"{FR}.every((r) => /Replay|no replay/.test(r.innerText) && /Relaunch/.test(r.innerText) && /Detail|no detail/.test(r.innerText))"), f"finished: every row has Replay/Relaunch/Detail (or the dim text): {ev(FR + '.map((r) => r.children[7].innerText)')}")
        ok(ev(f"(() => {{ const r = {FR}.find((x) => x.children[0].innerText === '[ok]'); const c = (e) => getComputedStyle(e).color; return c(r.children[0]) === c(document.querySelector('.k-ok')) && !/PASS/i.test(document.querySelector('#main').innerText); }})()"), "finished: [ok] glyph is green and there are no PASS badges")
        ok(ev(f"(() => {{ const r = {FR}.find((x) => x.children[0].innerText === '[--]'); const c = (e) => getComputedStyle(e).color; return c(r.children[0]) === c(r.children[5].firstElementChild); }})()"), "finished: [--] glyph and 'stopped by you' result are both amber")
        # result rows: the fixtures write none, so /api/calls and /api/runs are stubbed in the page (the throttled reload picks them up)
        oks = [i for i in items() if i["state"] == "ok" and i.get("call_id")]; cx = [i for i in items() if i["state"] == "cancelled" and i.get("call_id")]
        ok(bool(oks) and bool(cx), f"result text: an ok item and a cancelled item have a call_id: {[(i['state'], i.get('call_id')) for i in items()]}")
        if oks and cx:
            RR = {"calls": [{"id": oks[0]["call_id"], "end": {"stamps": ["R1"]}}, {"id": cx[0]["call_id"], "end": {"stamps": ["R2"]}}],
                  "rows": [{"id": "R1-okm", "status": "ok", "modules": ["tools", "hard", "cap"], "tools_ok": 7, "tools_total": 10, "hard_score": 0, "hard_max": 10, "cap_score": 3, "cap_total": 5, "gen_tps": 12.5},
                           {"id": "R2-slow", "status": "cancelled", "modules": ["tools", "hard"], "tools_ok": 4, "tools_total": 10, "module_status": {"tools": "ok", "hard": "cancelled"}}]}
            ev("(() => { const of = window.__qfetch = window.fetch, R = " + json.dumps(RR) + "; window.fetch = (u, o) => { u = String(u); const j = (b) => Promise.resolve(new Response(JSON.stringify(b), { status: 200 }));"
               " if (u.includes('/api/calls')) return j({ calls: R.calls }); if (u.includes('/api/runs')) return j({ rows: R.rows }); return of(u, o); }; })()")
            ok(until(f"{FR}.some((r) => /cap 3.5/.test(r.innerText))", 40), f"result text: the cap test is in the headline: {ev(FR + '.map((r) => r.children[5].innerText)')}")
            okt = ev(f"{FR}.find((r) => /cap 3/.test(r.innerText)).children[5].innerText")
            ok(all(x in okt for x in ("tools 7/10", "hard 0/10", "cap 3/5", "12.5 tok/s")), f"result text: tools, hard, cap and speed parts: {okt!r}")
            cls = ev(f"[...{FR}.find((r) => /cap 3/.test(r.innerText)).children[5].querySelectorAll('span')].filter((s) => /^(tools|hard|cap) /.test(s.textContent)).map((s) => [s.textContent, s.className, getComputedStyle(s).color])")
            kc = {t: (c, col) for t, c, col in cls}
            ok(kc.get("hard 0/10", ("",))[0] == "k-zero" and kc.get("tools 7/10", ("",))[0] == "k-ok" and kc.get("cap 3/5", ("",))[0] == "k-ok" and kc["hard 0/10"][1] != kc["tools 7/10"][1], f"result text: a 0/10 part is red (k-zero), non-zero parts green (k-ok) with different colours: {cls}")
            ct = ev(f"{FR}.find((r) => r.children[0].innerText === '[--]').children[5].innerText")
            ok("stopped by you in hard" in ct and "tools 4/10" in ct, f"result text: a cancelled run names the module it was stopped in: {ct!r}")
            ev("window.fetch = window.__qfetch")
        ok(ev("getComputedStyle(document.querySelector('.qflist')).overflowY") == "visible", "finished: the list has no scroll box of its own")
        chips = ev("[...document.querySelectorAll('.k-chip')].map((c) => c.textContent)")
        ok(chips == ["all", "ok 3", "failed 0", "stopped 1"], f"finished: filter chips with counts: {chips}")
        click("[...document.querySelectorAll('.k-chip')].find((c) => c.textContent === 'ok 3')")
        ok(ev(f"{FR}.length") == 3 and ev(f"{FR}.every((r) => r.children[0].innerText === '[ok]')"), "finished: the ok chip shows only ok rows")
        click("[...document.querySelectorAll('.k-chip')].find((c) => c.textContent === 'stopped 1')")
        ok(ev(f"{FR}.length") == 1, "finished: the stopped chip shows one row")
        click("[...document.querySelectorAll('.k-chip')].find((c) => c.textContent === 'all')")
        ok(ev(f"{FR}.length") == 4, "finished: the all chip shows every row")
        print("INFO row actions:", ev(f"{FR}.map((r) => r.children[7].innerText.replace(/\\n/g, ' '))"))
        ok(ev(f"{FR}.every((r) => [...r.children[7].querySelectorAll('a,button')].some((x) => x.textContent === 'Relaunch'))"), "finished: Relaunch is a link or a button on every row")
        # in place: a row node, the window scroll and the day label survive two polls
        ev("window.scrollTo(0, Math.max(200, document.documentElement.scrollHeight / 3))"); time.sleep(0.3)
        ev(f"window.__row = {FR}[1]; window.__y = window.scrollY; window.__list = document.querySelector('.qflist'); window.__day = document.querySelector('.qfin .k-day')")
        time.sleep(4.6)
        ok(ev(f"window.__row === {FR}[1] && window.__list === document.querySelector('.qflist') && window.__day === document.querySelector('.qfin .k-day')"), "finished: row, day label and list keep their DOM node across two polls")
        ok(ev("window.scrollY") == ev("window.__y") and (ev("window.__y") > 0 or ev("document.documentElement.scrollHeight <= window.innerHeight")), f"finished: window scroll survives two polls ({ev('window.__y')} -> {ev('window.scrollY')})")
        # Show more and a second day: 24 finished items written straight into the queue file
        import datetime
        ymid = datetime.datetime.combine(datetime.date.today() - datetime.timedelta(days=1), datetime.time(1, 0)).timestamp()   # 01:00 yesterday, local: always YESTERDAY, at any time of day

        def fill_(d):
            for k in range(24):
                d["items"].append({"id": f"fin{k:02d}", "state": "ok" if k % 5 else "failed", "args": ["--models", f"m{k}", "--ctx", "4096", "--tests", "tools"], "added_t": ymid + k * 60,
                                   "started_t": ymid + k * 60 - 600, "ended_t": ymid + k * 60, "attempts": 1, "error": "model did not load" if k % 5 == 0 else None})
        ctl.queue._edit(fill_)
        post("/api/control/queue/settings", {"keep_finished": 100})
        until(f"{FR}.length === 20")
        ok(until(f"{FR}.length === 20", 40) and until("!!" + BTN("Show 20 more")), f"finished: first page is 20 rows with a Show 20 more button: {ev(FR + '.length')}")
        ev(f"window.__row = {FR}[2]")
        click(BTN("Show 20 more"))
        ok(until(f"{FR}.length === 28") and ev(f"window.__row === {FR}[2]") and not ev("[...document.querySelectorAll('button')].some((b) => /^Show \\d+ more$/.test(b.textContent) && !b.parentElement.hidden)"), f"finished: Show more adds the rest, earlier rows keep their node: {ev(FR + '.length')}")
        days = ev("[...document.querySelectorAll('.qfin .k-day')].map((d) => d.textContent)")
        ok(days[:2] == ["TODAY", "YESTERDAY"], f"finished: day labels TODAY then YESTERDAY: {days}")
        ok(ev(f"(() => {{ const c = (e) => getComputedStyle(e).color; const r = {FR}.find((x) => x.children[0].innerText === '[!!]'); return !!r && r.children[5].innerText.includes('model did not load') && c(r.children[0]) === c(r.children[5].firstElementChild); }})()"), "finished: failed rows show [!!] and the reason in red")
        # the queue action buttons that remain
        click(BTN("Pause"))
        ok(until("/\\[paused\\]/.test(document.querySelector('#main').innerText)") and get("/api/queue")["paused"], "queue: Pause shows [paused]")
        click(BTN("Clear finished"))
        ok(until("document.querySelector('#main').innerText.includes('nothing finished yet')") and not [i for i in items() if i["state"] not in ("waiting", "running")], "queue: Clear finished empties Finished")
        ev("document.querySelector('details.qset').open = true")
        setv("document.querySelector('input[aria-label=\"settle (s)\"]')", "7"); click(BTN("Save", "document.querySelector('details.qset')")); time.sleep(0.8)
        ok(get("/api/queue")["settings"]["settle_s"] == 7, f"queue: Settings save changes settle_s: {get('/api/queue')['settings']}")
        # held item: status sentence, next tag, no Cancel button, then skipped row; all while nothing runs
        post("/api/control/queue/settings", {"settle_s": 0, "precheck_wait_s": 600, "keep_finished": 50})
        ctl._real_pre = lambda it: ["held by uitest"]
        post("/api/control/queue/add", {"args": ["--models", "okm", "--ctx", "4096", "--tests", "tools"], "note": "held1", "added_by": "user"})
        post("/api/control/queue/resume", {})
        ok(until("/\\[waiting\\]/.test(document.querySelector('#main').innerText)", 40), "queue: held item shows [waiting]")
        t = text()
        ok("is held: held by uitest" in t and "Retrying every 15 s; skipped after 600 s" in t and "Next item (okm at 4096, baseline) is held" in t,
           f"queue: held item shows the WAITING sentence: {[l for l in t.splitlines() if 'held' in l][:2]} | {get('/api/queue').get('waiting_on')}")
        tags = ev("[...(document.querySelector('#queue-panel .qrow')?.querySelectorAll('.k-tag') || [])].map((e) => e.textContent)")
        ok(tags[:2] == ["baseline", "next"], f"queue: first waiting row is marked next: {tags}")
        ok(ev("![...document.querySelectorAll('button')].some((b) => b.textContent === 'Cancel running item')"), "queue: no Cancel button when nothing is running and no load retry waits")
        post("/api/control/queue/settings", {"precheck_wait_s": 1})
        ok(until(f"{FR}.some((r) => r.children[0].innerText === '[--]')", 75), f"queue: a held item that times out gets a [--] row: {[i['state'] for i in items()]}")
        ok(ev("[...document.querySelectorAll('.qfin .k-clamp')].every((e) => e.title === e.textContent)"), "queue: reason text carries the full text in title")
        post("/api/control/queue/pause", {})
        click(BTN("Clear finished")); until("document.querySelector('#main').innerText.includes('nothing finished yet')")
        ok(not ev("document.querySelector('#main').innerText.includes('stopped by you')"), "queue: cleared")
        # ---------------- two running items at once (#241): the queue answer and the cancel are stubbed in the page
        ok(goto(base + "/#tab=queue", "!!document.getElementById('queue-panel')"), "two running: Queue page")
        ev("""(() => { const t = Date.now() / 1000 - 60, run = (id, m) => ({ id, state: 'running', args: ['--models', m, '--ctx', '4096', '--tests', 'tools'], started_t: t, time_limit_min: 30, attempts: 1, call_id: 'c' + id, pid: null });
          const Q = { paused: false, current: 'a1', settings: {}, items: [run('a1', 'okm'), run('b2', 'slow'), { id: 'w3', state: 'waiting', args: ['--models', 'okm', '--ctx', '4096', '--tests', 'tools'], time_limit_min: 30, attempts: 0 }],
            running: [{ id: 'a1', adopted: false }, { id: 'b2', adopted: true }], waits: [{ id: 'w3', reasons: ['lane x is busy'] }], waiting_on: null };
          window.__Q = Q; window.__cancel = []; const of = window.fetch; window.fetch = (u, o) => { u = String(u); const j = () => Promise.resolve(new Response(JSON.stringify(Q), { status: 200 }));
            if (/\/api\/queue$/.test(u)) return j(); if (u.endsWith('/api/control/queue/cancel')) { window.__cancel.push(JSON.parse(o.body)); return j(); } return of(u, o); }; })()""")
        ok(until("document.querySelectorAll('.qrun').length === 2"), "two running: two running blocks")
        t = text()
        ok("2 running" in t and "about 1 h 30 m of limits" in t and "Next item (okm at 4096, baseline) is held: lane x is busy" in t, f"two running: header counts both and the held item is shown: {t[:300]!r}")
        ok(ev("[...document.querySelectorAll('.qrun')].map((e) => /adopted after restart/.test(e.innerText)).join()") == "false,true" and ev("document.querySelectorAll('#qmod').length === 1 && document.querySelectorAll('#qlive').length === 1"), "two running: adopted per item, ids on the first only")
        click(BTN("Cancel running item", "document.querySelectorAll('.qrun')[1]"))
        ok(until("window.__cancel.length === 1") and ev("window.__cancel[0].id") == "b2", f"two running: Cancel on the second posts its id: {ev('window.__cancel')}")
        ev("delete window.__Q.running; window.__Q.adopted = true")     # a dashboard not restarted yet: no `running` list
        ok(until("document.querySelectorAll('.qrun').length === 1 && /adopted after restart/.test(document.querySelector('.qrun').innerText)"), "queue: a reply without a running list still shows the current item")
        ok(goto(base + "/#tab=queue&x=1", "!!document.querySelector('details.qset')"), "max_parallel: Queue page again")
        ev("document.querySelector('details.qset').open = true")
        MPI = "document.querySelector('input[aria-label=\"runs at once (one per lane)\"]')"
        setv(MPI, "2"); click(BTN("Save", "document.querySelector('details.qset')")); time.sleep(0.8)
        ok(get("/api/queue")["settings"]["max_parallel"] == 2, f"queue: Settings save changes max_parallel: {get('/api/queue')['settings']}")
        # ---------------- the stage 2 settings, lanes, port block and wait texts
        SI = lambda label: f"document.querySelector('input[aria-label=\"{label}\"]')"
        setv(SI("scan runs at once"), "3"); setv(SI("min free RAM for a second scan (GB)"), "4"); click(BTN("Save", "document.querySelector('details.qset')")); time.sleep(0.8)
        s = get("/api/queue")["settings"]
        ok(s["scan_max"] == 3 and s["scan_min_free_ram_gb"] == 4, f"queue: Settings save changes scan_max and scan_min_free_ram_gb: {s}")
        setv(MPI, ""); click(BTN("Save", "document.querySelector('details.qset')")); time.sleep(0.8)
        ok(get("/api/queue")["settings"]["max_parallel"] == 0 and until(f"{MPI}.value === '' && {MPI}.placeholder === 'automatic'"), f"queue: max_parallel 0 reads automatic: {ev(MPI + '.value')!r}")
        ev("""(() => { const Q = { paused: false, current: 'a1', settings: { precheck_wait_s: 600 }, lanes: [{ lane: '127.0.0.1:8091', up: true }, { lane: '127.0.0.1:8092', up: false }],
            items: [{ id: 'a1', state: 'running', args: ['--models', 'okm', '--tests', 'scan'], started_t: Date.now() / 1000, attempts: 1 }, ...['w1', 'w2', 'w3'].map((id) => ({ id, state: 'waiting', args: ['--models', id], attempts: 0 }))],
            running: [{ id: 'a1', scan: true, scan_block: 2 }], waits: [{ id: 'w1', reasons: ['lane x is busy with another client'] }, { id: 'w2', reasons: ['free RAM 1.0 GB is below 2.5 GB, the least for one more scan beside a running one'] }, { id: 'w3', reasons: ['lane y is not answering'] }] };
          const of = window.fetch; window.fetch = (u, o) => /\\/api\\/queue$/.test(String(u)) ? Promise.resolve(new Response(JSON.stringify(Q), { status: 200 })) : of(u, o); })()""")
        ok(until("document.querySelector('.qlanes') && document.querySelectorAll('.qrun').length === 1"), "queue: lanes line shown")
        ok(ev("document.querySelector('.qlanes').textContent") == "lanes: 127.0.0.1:8091 up · 127.0.0.1:8092 down", f"queue: each lane up or down: {ev('document.querySelector(\".qlanes\").textContent')!r}")
        ok("port block 2" in ev("document.querySelector('.qrun').innerText"), "queue: a running scan item shows its port block")
        held = [l for l in text().splitlines() if "is held" in l]
        ok(len(held) == 3 and ["skipped after" in l for l in held] == [False, False, True], f"queue: only the lane-down wait names a skip: {held}")
        ok(goto(base + "/#tab=launch", launch_ready), "relaunch: Launch page")
        ev("""(() => { const of = window.fetch; window.fetch = (u, o) => /\\/api\\/calls$/.test(String(u)) ? Promise.resolve(new Response(JSON.stringify({ calls: [{ id: 'sb', status: 'ok', start: { t: 1, argv: ['--models', 'okm', '--scan-block', '2', '--tests', 'scan'] } }] }), { status: 200 })) : of(u, o); })()""")
        CODE = "[...document.querySelectorAll('.histrow code')].map((c) => c.textContent).join()"
        ok(until(CODE + ".includes('--tests scan')") and "--scan-block" not in ev(CODE) and " 2 " not in ev(CODE), f"relaunch: --scan-block 2 is dropped from a stored command: {ev(CODE)!r}")
        goto(base + "/#tab=launch&rerun=nope-1", launch_ready)
        ok(until("/run nope-1 not found/.test(document.querySelector('#main').innerText)"), "launch: rerun= with an unknown run says so")
        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
    except Exception as e:
        import traceback
        ok(False, f"test aborted by an exception: {e!r} :: {traceback.format_exc()[-600:]}")
    finally:
        edge.terminate()
        try:
            post("/api/control/queue/pause", {}); post("/api/control/queue/cancel", {})
        except Exception:
            pass
        srv.shutdown(); srv.server_close()
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nQUEUE UI TEST {'FAILED (%d)' % len(fails) if fails else 'OK'}  ({passes[0]} passed)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
