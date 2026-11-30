"""Queue page, Launch page (queue and hosted-endpoint parts), Tune and Configurations pages, in ONE headless Edge instance.
The server has an enabled control object with a temp queue file; the benchmark child is the self-test's fake (no real run can start).
Run: uv run --no-project python devtools/uitest/uitest_queue.py"""
import json, os, re, shutil, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dashboard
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
    edge = subprocess.Popen([EDGE, "--headless=new", f"--remote-debugging-port={DBG}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1500,1100",
                             "--no-first-run", "--disable-gpu", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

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
        setv(CMD, "--models okm --ctx 4096 --tests tools"); time.sleep(0.8)
        click(BTN("Add to queue"))
        ok(until("/Added to queue \\(position 1\\)/.test(document.querySelector('#main').innerText)") and any(i["state"] == "waiting" and "okm" in i["args"] for i in items()),
           f"launch: Add to queue adds the command and shows the position: {items()}")
        for i in items():
            post("/api/control/queue/remove", {"id": i["id"]})
        ok(items() == [], "launch: test item removed through the API")
        setv(CMD, "--models pubr --ctx 4096 --tests tools"); time.sleep(0.8)
        vis = lambda: ev("(() => { const l = [...document.querySelectorAll('label')].find((x) => x.textContent.includes('I confirm')); return !!l && !l.parentElement.hidden; })()")
        ok(vis() and "api.example.com" in text() and ev("document.querySelector('#allowremote').checked") is False, "launch: public remote model shows the notice and an unticked confirmation")
        click(BTN("Run")); time.sleep(1.0)
        calls = get("/api/calls")["calls"]
        msgtxt = ev("[...document.querySelectorAll('.panel.launch .note')].map((n) => n.textContent).join(' | ')")
        ok(not calls and "started" not in msgtxt.lower() and "confirm" in msgtxt.lower() or "allow-remote" in msgtxt.lower() or "hosted" in msgtxt.lower() and not calls,
           f"launch: Run is refused by the server until the box is ticked (calls {len(calls)}): {msgtxt[-250:]!r}")
        click("document.querySelector('#allowremote')")
        ok("--allow-remote" in ev(CMD + ".value"), f"launch: ticking adds --allow-remote: {ev(CMD + '.value')}")
        setv(CMD, "--models okm --ctx 4096 --tests tools --allow-remote"); time.sleep(0.8)
        ok("--allow-remote" not in ev(CMD + ".value") and not vis(), f"launch: changing the model unticks the confirmation: {ev(CMD + '.value')}")
        setv(CMD, "--models loopr --ctx 4096 --tests tools"); time.sleep(0.8)
        ok(not vis(), "launch: loopback remote model shows no confirmation")

        # ---------------- Tune and Configurations
        ok(goto(base + "/#tab=tune", "document.querySelectorAll('select option').length > 1"), "tune: loads")
        opts = ev("[...document.querySelectorAll('select option')].map((o) => [o.value, o.disabled])")
        ok(all(d for v, d in opts if v in ("pubr", "loopr")) and any(v == "pubr" for v, _ in opts) and not any(d for v, d in opts if v in ("okm", "slow")), f"tune: remote models are disabled in the select: {opts}")
        ok(goto(base + "/#tab=configs", "/pubr/.test(document.querySelector('#main').innerText)"), "configs: loads")
        t = text()
        click("[...document.querySelectorAll('summary')].find((s) => s.textContent.startsWith('pubr'))")
        t = text()
        ok("REMOTE" in t and f"key: {KEYVAR} set" in t, f"configs: opened pubr shows REMOTE badge and key line: {[l for l in t.splitlines() if 'key' in l or 'hosted' in l][:3]}")

        # ---------------- Queue page
        ok(goto(base + "/#tab=queue", "!!document.querySelector('input[aria-label=\"arguments\"]') && /PAUSED|RUNNING/.test(document.querySelector('#main').innerText)"), "queue: page renders")
        t = text()
        ok("PAUSED" in t and "Nothing queued. Add an item below or use Add to queue on the Launch page." in t and "nothing waiting" in t and "nothing running" in t and "nothing finished yet" in t, f"queue: empty queue shows PAUSED: {t[:120]!r}")
        ok(not re.search(r"null|undefined|NaN", t), f"queue: no stray null/undefined/NaN text on the empty page: {re.findall(r'.{0,20}(?:null|undefined|NaN).{0,10}', t)}")
        A, N, T = 'input[aria-label="arguments"]', 'input[aria-label="note"]', 'input[aria-label="time limit (minutes)"]'

        def add(args, note, mins=None):
            setv(f"document.querySelector('{A}')", args); setv(f"document.querySelector('{N}')", note)
            if mins is not None:
                setv(f"document.querySelector('{T}')", str(mins))
            click(BTN("Add to queue")); time.sleep(0.4)
        add("--bogus-flag 1", "bad")
        notes = lambda: ev("[...document.querySelectorAll('.panel .note')].map((n) => n.textContent).filter((x) => x)")
        ok(not items() and notes() and not any(n == "added" for n in notes()), f"queue: a bad argument shows the server's error under the form and adds nothing: {notes()}")
        add("--models slow --ctx 4096 --tests tools", "n1", 30)
        ok(until("!!" + ROW("n1")) and waiting() == ["n1"], "queue: an added item appears in Waiting")
        add("--models okm --ctx 4096 --tests tools", "n2", 30)
        add("--models okm --ctx 4096 --tests tools", "n3", 30)
        until(nrows(3))
        ok(waiting() == ["n1", "n2", "n3"], f"queue: three items in order: {waiting()}")
        rowclick("n1", "Down"); until(first("n2"))
        ok(waiting() == ["n2", "n1", "n3"], f"queue: Down moves n1 below n2: {waiting()}")
        rowclick("n1", "Up"); until(first("n1"))
        ok(waiting() == ["n1", "n2", "n3"], f"queue: Up moves n1 back: {waiting()}")
        rowclick("n3", "To top"); until(first("n3"))
        ok(waiting() == ["n3", "n1", "n2"], f"queue: To top moves n3 first: {waiting()}")
        rowclick("n3", "Down"); rowclick("n3", "Down"); until(first("n1"))
        ok(waiting() == ["n1", "n2", "n3"], f"queue: two Downs return n3 to last: {waiting()}")
        rowclick("n2", "Edit")
        ok(until("!!document.querySelector('table.queue tbody tr input[type=number]')"), "queue: Edit opens inline fields")
        er = "[...document.querySelectorAll('table.queue tbody tr')].find((r) => r.querySelector('input'))"
        setv(f"{er}.querySelectorAll('input')[1]", "n2-edited")
        setv(f"{er}.querySelectorAll('input')[2]", "45")
        click(BTN("Save", er)); time.sleep(0.6)
        e = [i for i in items() if i.get("note") == "n2-edited"]
        ok(e and e[0]["time_limit_min"] == 45, f"queue: Edit changes the note and time limit: {e}")
        rowclick("n3", "Duplicate"); until(nrows(4))
        ok(waiting().count("n3") == 2 and len(waiting()) == 4, f"queue: Duplicate adds a copy: {waiting()}")
        ev(f"(() => {{ const r = [...document.querySelectorAll('table.queue')[0].querySelectorAll('tbody tr')].filter((x) => x.innerText.includes('n3')); [...r[1].querySelectorAll('button')].find((b) => b.textContent === 'Remove').click(); }})()")
        until(nrows(3))
        ok(waiting() == ["n1", "n2-edited", "n3"], f"queue: Remove drops one: {waiting()}")
        # start
        click(BTN("Resume"))
        ok(until("/RUNNING/.test(document.querySelector('#main').innerText) && /models slow/.test(document.querySelector('#main').innerText)"), "queue: Resume starts the first item, the Running card shows its models")
        ok(until("/elapsed\\s*\\d+:\\d\\d/.test(document.querySelector('#main').innerText)"), f"queue: Running card shows an elapsed time: {[l for l in text().splitlines() if 'elapsed' in l][:1]}")
        ok([i for i in items() if i["state"] == "running"][0]["note"] == "n1", "queue: the running item is n1")
        # Cancel while the queue settles (30 s), so no child is running and the Launch page can try Run
        post("/api/control/queue/settings", {"settle_s": 30})
        click(BTN("Cancel running item"))
        ok(until("[...document.querySelectorAll('table.queue')].some((t) => /CANCELLED/.test(t.innerText))"), "queue: Cancel gives a cancelled item in Finished")
        goto(base + "/#tab=launch", launch_ready)
        setv(CMD, "--models okm --ctx 4096 --tests tools"); time.sleep(0.8)
        print("INFO info while settling:", {k: v for k, v in get("/api/control/info").items() if k in ("active", "port_busy", "queue")}, "| run disabled:", ev("[...document.querySelectorAll('button')].find((b) => b.textContent === 'Run').disabled"))
        ev("(() => { const b = [...document.querySelectorAll('button')].find((b) => b.textContent === 'Run'); if (!b.disabled) b.click(); })()")
        ok(until("!!" + BTN("Add to front of queue")), f"launch: the front button is always shown next to Add to queue: {launch_notes()[-250:]!r}")
        ok(until("/the run queue is active/.test(document.querySelector('#main').innerText)") and ev("[...document.querySelectorAll('button')].find((b) => b.textContent === 'Run').disabled"),
           f"launch: with queued items Run is disabled with the hint 'the run queue is active': {text()[-300:]!r}")
        click(BTN("Add to front of queue")); time.sleep(0.8)
        ws_ = [i for i in items() if i["state"] == "waiting"]
        ok(len(ws_) == 3 and "okm" in ws_[0]["args"] and ws_[0].get("note") in (None, ""), f"launch: Add to front of queue puts the item first: {[(i.get('note'), i['args']) for i in ws_]}")
        post("/api/control/queue/settings", {"settle_s": 0})
        goto(base + "/#tab=queue", "!!document.querySelector('table.queue')")
        t0 = time.time()
        while time.time() - t0 < 40 and any(i["state"] in ("waiting", "starting", "running") for i in items()):
            time.sleep(0.5)
        ok(sorted(i["state"] for i in items()) == ["cancelled", "ok", "ok", "ok"], f"queue: the next items run and end ok: {[(i.get('note'), i['state']) for i in items()]}")
        until("/4 finished/.test(document.querySelector('#main').innerText)")
        fin = ev("[...document.querySelectorAll('table.queue tbody tr')].map((r) => r.cells[0].innerText.trim())")
        ok(sorted(fin) == ["CANCELLED", "OK", "OK", "OK"] and ev("!!document.querySelector('.badge.ok')"), f"queue: Finished has three ok and one cancelled badge: {fin}")
        # (d) the Finished 'open' link
        cid = [i for i in items() if i["state"] == "ok"][0].get("call_id")
        print("INFO (d): link goes to", ev("location.hash"), "| call_id", cid, "| live files:", [f.get("id") for f in get("/api/live").get("files", [])],
              "| picker:", ev("[...document.querySelectorAll('select[aria-label=\"run file\"] option')].map((o) => o.value + '|' + o.textContent)"), "| page:", text()[:300].replace("\n", " / "))
        goto(base + "/#tab=queue", "!!document.querySelector('table.queue')")
        ok(ev("[...document.querySelectorAll('table.queue tbody tr button')].filter((b) => b.textContent === 'open').every((b) => b.disabled === (b.title === 'no recording for this run'))"), "queue: the open button is disabled with its title when no recording matches")
        until("[...document.querySelectorAll('td.qres')].some((c) => /run detail|no result/.test(c.innerText))")
        res_ = ev("[...document.querySelectorAll('td.qres')].map((c) => c.innerText.trim())")
        print("INFO Result cells:", res_)
        ok(len(res_) >= 3 and all(x in ("run detail", "no result") or x == "-" or x for x in res_) and any(x in ("run detail", "no result") for x in res_), f"queue: Finished rows have a Result cell, a run detail link or no result: {res_}")
        ok("cancelled by request" in text(), "queue: a cancelled item without a reason says 'cancelled by request'")
        th_ = ev("document.querySelector('table.queue thead').innerText").lower()
        ok("ended" in th_ and "attempts" in th_ and "IDLE" in text(), f"queue: Finished table has Ended and Attempts columns and the idle queue says IDLE: {th_!r}")
        click(BTN("Pause"))
        ok(until("/PAUSED/.test(document.querySelector('#main').innerText)") and get("/api/queue")["paused"], "queue: Pause shows PAUSED")
        click(BTN("Clear finished"))
        ok(until("document.querySelector('#main').innerText.includes('nothing finished yet')") and not [i for i in items() if i["state"] not in ("waiting", "running")], "queue: Clear finished empties the Finished table")
        ev("document.querySelector('details').open = true")
        setv("document.querySelector('input[aria-label=\"settle (s)\"]')", "7"); click(BTN("Save", "document.querySelector('details')")); time.sleep(0.8)
        ok(get("/api/queue")["settings"]["settle_s"] == 7, f"queue: Settings save changes settle_s: {get('/api/queue')['settings']}")
        # held item: status sentence, next tag, Cancel disabled, then skipped badge; all while nothing runs
        post("/api/control/queue/settings", {"settle_s": 0, "precheck_wait_s": 600, "keep_finished": 50})
        ctl._real_pre = lambda it: ["held by uitest"]
        post("/api/control/queue/add", {"args": ["--models", "okm", "--ctx", "4096", "--tests", "tools"], "note": "held1", "added_by": "user"})
        post("/api/control/queue/resume", {})
        goto(base + "/#tab=queue", "/WAITING/.test(document.querySelector('#main').innerText)")
        t = text()
        ok("is held: held by uitest" in t and "Retrying every 15 s; skipped after 600 s" in t and "Next item (okm at 4096)" in t and "{" not in t.split("finished")[0],
           f"queue: held item shows the WAITING sentence: {[l for l in t.splitlines() if 'held' in l][:2]} | {get('/api/queue').get('waiting_on')}")
        ok(ev("!!document.querySelector('table.queue tbody tr .tag') && document.querySelector('table.queue tbody tr .tag').textContent === 'next'"), "queue: first waiting row is marked next")
        ok(ev("[...document.querySelectorAll('button')].find((b) => b.textContent === 'Cancel running item').disabled"), "queue: Cancel is disabled when nothing is running and no load retry waits")
        post("/api/control/queue/settings", {"precheck_wait_s": 1})
        ok(until("!!document.querySelector('.badge.skipped')", 30) and "SKIPPED" in text(), f"queue: a held item that times out gets the skipped badge: {[i['state'] for i in items()]}")
        ok(ev("document.querySelector('.qcap') ? document.querySelector('.qcap').textContent : ''") == "showing the last 50; older items are dropped", "queue: Finished caption names keep_finished")
        ok(ev("[...document.querySelectorAll('.clamp2')].every((e) => e.title === e.textContent)") and ev("document.querySelectorAll('.clamp2').length") > 0, "queue: reason text is clamped with the full text in title")
        post("/api/control/queue/pause", {})
        click(BTN("Clear finished")); until("document.querySelector('#main').innerText.includes('nothing finished yet')")
        ok("cancelled by request" not in text(), "queue: cleared")
        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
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
