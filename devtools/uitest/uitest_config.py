"""Config editor page, in ONE headless Edge instance against a TEMP models configuration (never a real models.json).
Run: uv run --no-project python devtools/uitest/uitest_config.py"""
import copy, json, os, shutil, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request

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
KEYVAR = "UITEST_CONFIG_KEY"


def main():
    hard = threading.Timer(380, lambda: (print("HARD TIMEOUT 380 s"), os._exit(2))); hard.daemon = True; hard.start()
    os.environ[KEYVAR] = "not-a-real-key"
    tmp = tempfile.mkdtemp(prefix="dash-config-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(res)
    gguf = os.path.join(tmp, "m1.gguf"); open(gguf, "wb").write(b"x" * 2048)
    cfg_path = os.path.join(tmp, "models.json")
    BASE = {"llama_server": "llama-server", "base_args": ["--flash-attn", "on", "--cache-ram", "512", "-ngl", "99"]}
    MODELS = {
        "qa": {"path": gguf, "ctx": [8192, 32768], "args": ["--cache-ram", "1024", "--no-mmap"], "sampling": {"temperature": 0.7}},
        "qb": {"path": gguf, "ctx": [16384]},
        "gone": {"path": os.path.join(tmp, "missing.gguf"), "ctx": [4096]},
        "hosted": {"endpoint": "https://api.example.com/v1", "api_model": "big-1", "api_key_env": KEYVAR, "max_tokens_field": "max_completion_tokens", "drop_fields": ["top_k", "min_p"], "ctx": [8192]},
    }
    write_cfg = lambda models: json.dump(dict(BASE, models=models), open(cfg_path, "w"), indent=2)
    read_models = lambda: json.load(open(cfg_path))["models"]
    write_cfg(MODELS)
    ctl = dashboard.Control(res, True, cfg_path, queue_path=os.path.join(tmp, "q.json"))
    ctl.port_busy = lambda port=dashboard.BENCH_PORT: False
    srv = dashboard.make_server(res, 0, ctl=ctl)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = subprocess.Popen([EDGE, *uihelp.browser_args(), "--headless=new", f"--remote-debugging-port={DBG}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1500,1100",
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
                ws.call("Page.navigate", url="about:blank"); time.sleep(0.5); ws.call("Page.navigate", url=url); r = until(wait, 25)
            time.sleep(0.4)
            ev("window.confirm = () => true")
            return r

        J = json.dumps
        Q = lambda label: f"document.querySelector('[aria-label={J(label)}]')"
        BTN = lambda label: f"[...document.querySelectorAll('button')].find((b) => b.textContent === {J(label)} && !b.disabled)"
        click = lambda js: (ev("(() => { const e = " + js + "; if (!e) throw new Error('no element: ' + " + J(js[:80]) + "); e.click(); })()"), time.sleep(0.5))
        setv = lambda sel, v: (ev(f"(() => {{ const e = {sel}; const P = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement : HTMLInputElement; Object.getOwnPropertyDescriptor(P.prototype, 'value').set.call(e, {J(v)}); e.dispatchEvent(new Event('input', {{bubbles: true}})); }})()"), time.sleep(0.15))
        item = lambda n: f"document.querySelector('.ce-item[data-name={J(n)}]')"
        pick = lambda n: click(item(n))
        val = lambda label: ev(Q(label) + ".value")
        main_text = lambda: ev("document.querySelector('#main').innerText")
        save_enabled = lambda: ev("![...document.querySelectorAll('.ce-barbtns button')].find((b) => b.textContent === 'Save').disabled")
        chg_sum = lambda: ev("document.querySelector('.ce-chg summary').textContent")
        chips = lambda: ev("[...document.querySelectorAll('.ce-chips .ce-chip')].map((c) => c.firstChild.textContent)")
        nrows = lambda: ev("document.querySelectorAll('.ce-row').length")
        preview = lambda: ev("document.querySelector('[data-role=preview]').textContent")
        msg = lambda: ev("document.querySelector('.ce-msg').textContent")
        sel_name = lambda: ev("(document.querySelector('.ce-item.sel') || {dataset: {}}).dataset.name")
        wait_file = lambda fn, secs=10: next((True for _ in range(int(secs * 4)) if fn(read_models()) or time.sleep(0.25)), False)
        ready = "document.querySelectorAll('.ce-item').length > 3"
        filt = "document.querySelector('input[aria-label=\"filter entries\"]')"

        # ---------------- list
        ok(goto(base + "/#tab=configedit", ready), "list: page loads with entries")
        t = main_text()
        titles = ev("[...document.querySelectorAll('.ce-gtitle')].map((g) => g.firstChild.textContent)")
        ok(titles == ["m1.gguf", "missing.gguf", "Hosted endpoints"], f"list: groups by model file, hosted last: {titles}")
        ok("models.json" in t and "4 models" in t, "header: file name and model count")
        ok(ev(f"{item('qa')}.parentElement === {item('qb')}.parentElement"), "list: two entries sharing a file sit in one group")
        ok("file missing" in t and "REMOTE" in t, "list: file-missing mark and REMOTE mark")
        ok("profile" in ev(item("qa") + ".innerText") and "profile" not in ev(item("qb") + ".innerText"), "list: profile mark only on the entry with sampling")
        ok("8192" in ev(item("qa") + ".innerText") and "32768" in ev(item("qa") + ".innerText"), "list: context chips")
        ok("in use" not in t, "list: nothing marked in use")
        setv(filt, "no-mmap")
        ok(ev("[...document.querySelectorAll('.ce-item')].map((i) => i.dataset.name).join()") == "qa", "list: filter matches arguments")
        setv(filt, "")

        # ---------------- selecting fills every section
        pick("gone")
        ok("not found: it can still be saved" in ev("document.querySelector('[data-role=pathstatus]').textContent"), "editor: missing file status says it can still be saved")
        pick("hosted")
        ok(val("endpoint") == "https://api.example.com/v1" and val("api_model") == "big-1" and val("api_key_env") == KEYVAR and val("max_tokens_field") == "max_completion_tokens" and val("drop_fields") == "top_k, min_p", "editor: hosted fields filled")
        ok("set in the dashboard's environment" in ev("document.querySelector('[data-role=envstatus]').textContent") and "never stored" in main_text(), "editor: key variable status and the never-stored line")
        pick("qa")
        ok(val("name") == "qa" and val("path") == gguf and chips() == ["8192", "32768"] and val("temperature") == "0.7", f"editor: local entry filled: {chips()}")
        ok("File found" in ev("document.querySelector('[data-role=pathstatus]').textContent"), "editor: file status from loaded data")
        ok(nrows() == 2 and "overrides base: 512" in ev("document.querySelector('.ce-rows').innerText"), "args: two rows, the base flag override is marked")
        bt = ev("document.querySelector('.ce-base').innerText")
        ok("--cache-ram 512" in bt and "overridden" in bt, "args: base arguments shown, overridden one marked")
        ok(preview() == "llama-server --flash-attn on --cache-ram 512 -ngl 99 --cache-ram 1024 --no-mmap" and ev("document.querySelectorAll('[data-role=preview] .struck').length") == 1, f"preview: text and one struck base flag: {preview()}")
        ok(chg_sum() == "0 changes" and not save_enabled(), "editor: no changes, Save disabled")

        # ---------------- edit, raw toggle, save
        click("document.querySelector('[data-quick=\"65536\"]')")
        setv(Q("new argument flag"), "--threads"); setv(Q("new argument value"), "6"); click(BTN("Add argument"))
        click(BTN("Raw"))
        raw = ev(Q("arguments, one per line") + ".value")
        ok(raw == "--cache-ram\n1024\n--no-mmap\n--threads\n6", f"raw: one token per line: {raw!r}")
        click(BTN("Rows"))
        ok(nrows() == 3 and preview().endswith("--cache-ram 1024 --no-mmap --threads 6"), "raw: back to rows keeps every token")
        ok(chips() == ["8192", "32768", "65536"], "ctx: quick add")
        ok(chg_sum() == "2 changes" and save_enabled(), f"changes: counted, Save enabled: {chg_sum()}")
        click("document.querySelector('.ce-chg summary')")
        ct = ev("document.querySelector('.ce-chglist').innerText")
        ok("ctx: 8192, 32768 -> 8192, 32768, 65536" in ct and "args: added --threads 6" in ct, f"changes: plain words: {ct!r}")
        ok(ev(item("qa") + ".querySelector('.ce-dot.edit') !== null"), "list: unsaved dot on the edited entry")
        before = copy.deepcopy(read_models())
        click(BTN("Save"))
        want = copy.deepcopy(before["qa"]); want["ctx"] = [8192, 32768, 65536]; want["args"] += ["--threads", "6"]
        ok(wait_file(lambda m: m["qa"] == want), f"save: wrote the entry: {read_models()['qa']}")
        after = read_models()
        ok(all(after[k] == before[k] for k in before if k != "qa") and set(after) == set(before), "save: nothing else changed")
        ok(until("document.querySelector('.ce-chg summary').textContent === '0 changes'") and sel_name() == "qa" and "Saved" in msg(), "save: entry stays selected, marked saved")
        ok("final_reask" not in read_models()["qa"], "re-ask: default leaves the key out of the file")
        for rv in ("2", "0", "1"):       # EXPECTED-AFTER-MERGE if dashboard.py does not yet allow the key final_reask
            ev(f"(() => {{ const e = document.querySelector('[aria-label=\"re-ask forced final\"]'); e.value = {J(rv)}; e.dispatchEvent(new Event('change', {{bubbles: true}})); }})()")
            click(BTN("Save"))
            ok(wait_file(lambda m, rv=rv: (m["qa"].get("final_reask") == int(rv)) if rv != "1" else ("final_reask" not in m["qa"])), f"re-ask: choice {rv} saved as {'the key final_reask' if rv != '1' else 'no key'}: {read_models()['qa']}")
            until("document.querySelector('.ce-chg summary').textContent === '0 changes'")
        ok("reasoning_budget_pin" not in read_models()["qa"], "pin: unticked leaves the key out of the file")
        for tick in (True, False):
            ev(f"(() => {{ const e = document.querySelector('[aria-label=\"keep own thinking budget\"]'); e.checked = {J(tick)}; e.dispatchEvent(new Event('change', {{bubbles: true}})); }})()")
            click(BTN("Save"))
            ok(wait_file(lambda m, tick=tick: (m["qa"].get("reasoning_budget_pin") is True) if tick else ("reasoning_budget_pin" not in m["qa"])), f"pin: {'ticked saves true' if tick else 'unticked omits the key'}: {read_models()['qa']}")
            until("document.querySelector('.ce-chg summary').textContent === '0 changes'")
        click(BTN("Backups"))
        ok(ev("document.querySelectorAll('.ce-backup').length") >= 1 and "Restore" in ev("document.querySelector('.ce-backups').innerText"), "backups: panel lists a backup with Restore")
        nb1 = ev("document.querySelectorAll('.ce-backup').length")
        click(BTN("Backups"))

        # ---------------- unsaved-changes guard, leaving and coming back
        setv(Q("top_p"), "0.9")
        ev("window.__asked = 0; window.confirm = () => { window.__asked++; return false; }")
        pick("qb")
        ok(ev("window.__asked") == 1 and val("name") == "qa", "guard: switching asks and stays when refused")
        ev("window.confirm = () => true")
        pick("qb")
        ok(val("name") == "qb" and val("top_p") == "", "guard: switching after accepting discards the edit")
        setv(Q("top_k"), "40")
        ev("location.hash = '#tab=queue'"); until("!document.querySelector('.ce')")
        ev("location.hash = '#tab=configedit'")
        ok(until(ready) and val("top_k") == "40" and "unsaved edits" in main_text(), "guard: unsaved edits are kept when leaving the page and coming back")
        click(BTN("Revert"))
        ok(val("top_k") == "" and chg_sum() == "0 changes", "revert: restores the saved entry")

        # ---------------- bad ctx, server 400
        setv(Q("add context size"), "100"); click(BTN("Add"))
        ok("whole numbers from 512" in main_text() and not save_enabled(), "validation: bad ctx shows the page's message, Save stays disabled")
        click("document.querySelector('[aria-label=\"remove context size 100\"]')")
        ok(save_enabled() is False and chg_sum() == "0 changes" and "whole numbers from 512" not in main_text(), "validation: removing it clears the message")
        probe = None
        for k, v in (("temperature", 99999), ("top_k", -5), ("min_p", 7), ("repeat_penalty", -3)):
            e = copy.deepcopy(read_models()["qb"]); e["sampling"] = {k: v}
            r = post("/api/control/config/save-entry", {"etag": get("/api/config-editor")["etag"], "name": "qb", "entry": e})
            if r.get("error"):
                probe = (k, v, r["error"]); break
        ok(probe is not None, "server 400: found a value the server rejects")
        if probe:
            setv(Q(probe[0]), str(probe[1])); click(BTN("Save"))
            ok(until("document.querySelector('.ce-msg').classList.contains('bad')") and msg() == probe[2] and read_models()["qb"] == before["qb"],
               f"server 400: the server's text is shown as is: {msg()!r} vs {probe[2]!r}")
            click(BTN("Revert"))

        # ---------------- rename, duplicate, delete
        setv(Q("name"), "qb2"); click(BTN("Save"))
        ok(wait_file(lambda m: "qb2" in m and "qb" not in m), "rename: file has the new name only")
        ok(until("!!" + item("qb2")) and sel_name() == "qb2", "rename: list shows and selects the new name")
        ev("window.prompt = () => 'qb2-copy'")
        click(BTN("Duplicate"))
        ok(wait_file(lambda m: m.get("qb2-copy") == m["qb2"]), "duplicate: copy written")
        ok(until("!!" + item("qb2-copy")) and sel_name() == "qb2-copy", "duplicate: copy selected")
        click(BTN("Delete"))
        ok(wait_file(lambda m: "qb2-copy" not in m and "qb2" in m), "delete: entry removed after confirm")
        click(BTN("Backups"))
        ok(ev("document.querySelectorAll('.ce-backup').length") > nb1, "backups: new backups from rename, duplicate and delete")
        click(BTN("Backups"))

        # ---------------- mmproj survives; credentials in the endpoint
        etag = get("/api/config-editor")["etag"]
        probe = post("/api/control/config/save-entry", {"etag": etag, "name": "qm", "entry": {"path": gguf, "mmproj": "proj-a.gguf", "ctx": [4096]}})
        if "unknown entry key" in json.dumps(probe):
            print("SKIP mmproj: server does not accept it yet")
        else:
            goto(base + "/#tab=configedit", "!!" + item("qm")); pick("qm")
            ok(val("mmproj") == "proj-a.gguf", "mmproj: field shows the stored value")
            click("document.querySelector('[data-quick=\"65536\"]')")
            ok("mmproj" not in ev("document.querySelector('.ce-chglist').innerText"), "mmproj: untouched key not listed as a change")
            click(BTN("Save"))
            ok(wait_file(lambda m: 65536 in m["qm"]["ctx"] and m["qm"].get("mmproj") == "proj-a.gguf"), f"mmproj: kept after changing only ctx: {read_models().get('qm')}")
            setv(Q("mmproj"), "proj-b.gguf"); click(BTN("Save"))
            ok(wait_file(lambda m: m["qm"].get("mmproj") == "proj-b.gguf"), "mmproj: editing the projector field changes it")
        pick("hosted"); setv(Q("endpoint"), "https://u:p@host/v1")
        ok("Do not put a user name, password or key in the URL" in main_text() and not save_enabled(), "endpoint: credentials in the URL show the message and disable Save")
        setv(Q("endpoint"), "https://api.example.com/v1")

        # ---------------- "server" (#195) belongs to an endpoint entry: kept there, dropped when the entry becomes a local file
        post("/api/control/config/save-entry", {"etag": get("/api/config-editor")["etag"], "name": "rig", "entry": {"endpoint": "http://127.0.0.1:9/v1", "api_model": "m", "server": "llama", "ctx": [4096]}})
        goto(base + "/#tab=configedit", "!!" + item("rig")); pick("rig")
        setv(Q("top_k"), "20"); click(BTN("Save"))
        ok(wait_file(lambda m: m["rig"].get("sampling") == {"top_k": 20} and m["rig"].get("server") == "llama"), f"server: kept for an endpoint entry: {read_models().get('rig')}")
        until("document.querySelector('.ce-chg summary').textContent === '0 changes'")
        click("document.querySelector('[data-kind=\"local\"]')"); setv(Q("path"), gguf); click(BTN("Save"))
        ok(wait_file(lambda m: m["rig"].get("path") == gguf and "server" not in m["rig"]), f"server: dropped with the endpoint: {read_models().get('rig')} {msg()!r}")
        click(BTN("Revert")) if ev("!!" + BTN("Revert")) else None

        # ---------------- new entry
        click(BTN("New entry"))
        setv(Q("name"), "fresh"); setv(Q("path"), "fresh.gguf")
        ok(save_enabled(), "new entry: valid blank entry can be saved")
        click(BTN("Save"))
        ok(wait_file(lambda m: m.get("fresh") == {"path": "fresh.gguf", "ctx": [32768]}), f"new entry: written: {read_models().get('fresh')}")

        # ---------------- 409: the file changes behind the page
        pick("qa"); setv(Q("temperature"), "0.5")
        m = read_models(); m["outside"] = {"path": gguf, "ctx": [4096]}; write_cfg(m)
        click(BTN("Save"))
        ok(until("document.querySelector('.ce-conflict') !== null") and "changed outside this page" in main_text() and read_models()["qa"]["sampling"]["temperature"] == 0.7, "409: banner shown, the file is untouched")
        click(BTN("Reload (keeps your edits to this entry)"))
        ok(until("document.querySelector('.ce-conflict') === null && !!" + item("outside")) and val("temperature") == "0.5" and save_enabled(), "409: reload shows the outside entry and keeps the edit")
        click(BTN("Save"))
        ok(wait_file(lambda m: m["qa"]["sampling"]["temperature"] == 0.5 and "outside" in m), "409: save after reload keeps the outside change")

        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
    finally:
        edge.terminate()
        srv.shutdown(); srv.server_close()
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nCONFIG UI TEST {'FAILED (%d)' % len(fails) if fails else 'OK'}  ({passes[0]} passed)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
