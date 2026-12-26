"""Prompts page (saved system prompts), in ONE headless Edge instance. The prompt store points at a temp folder (ctl.prompts / ctl.prompts_path);
the real prompts/ folder is never touched. A second, read-only server shares the same temp store.
Run: uv run --no-project python devtools/uitest/uitest_prompts.py"""
import json, os, shutil, sys, tempfile, threading, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
import dashboard
import prompts_store
import uihelp
from uitest import WS, ok, fails, passes, EVENTS, summary

DBG = None
edge = None


def main():
    global DBG, edge
    DBG = uihelp.free_port()
    real = os.path.join(ROOT, "prompts")
    real_before = os.path.exists(real)
    tmp = tempfile.mkdtemp(prefix="dash-prompts-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(res)
    pdir = os.path.join(tmp, "prompts")
    cfg = os.path.join(tmp, "models.json")
    json.dump({"llama_server": "llama-server", "base_args": [], "models": {}}, open(cfg, "w"))
    store = prompts_store.PromptStore(pdir)
    ctl = dashboard.Control(res, True, cfg, queue_path=os.path.join(tmp, "q.json"))
    ctl.port_busy = lambda port=dashboard.BENCH_PORT: False
    ctl.prompts = store; ctl.prompts_path = pdir
    ro = dashboard.Control(res, False, os.path.join(tmp, "none.json"))
    ro.port_busy = lambda port=dashboard.BENCH_PORT: False
    ro.prompts = store; ro.prompts_path = pdir
    s_ctl = dashboard.make_server(res, 0, ctl=ctl); s_ro = dashboard.make_server(res, 0, ctl=ro)
    for s in (s_ctl, s_ro):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{s_ctl.server_address[1]}"; base_ro = f"http://127.0.0.1:{s_ro.server_address[1]}"
    edge = uihelp.start_edge(tmp, DBG, "1400,1000")
    try:
        ws = uihelp.connect(WS, DBG)
        ws.call("Emulation.setDeviceMetricsOverride", width=1400, height=1000, deviceScaleFactor=1, mobile=False)
        ws.call("Page.addScriptToEvaluateOnNewDocument", source="window.__errs = []; window.addEventListener('error', (e) => window.__errs.push(String(e.message)));"
                "window.addEventListener('unhandledrejection', (e) => window.__errs.push('rej ' + String(e.reason)));")

        def ev(js):
            r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in r:
                raise RuntimeError(json.dumps(r["exceptionDetails"])[:500])
            return r["result"].get("value")

        def until(js, secs=20):
            t0 = time.time()
            while time.time() - t0 < secs:
                try:
                    if ev(js):
                        return True
                except RuntimeError:
                    pass
                time.sleep(0.2)
            return False

        def api(path, body=None):
            tok = json.load(urllib.request.urlopen(base + "/api/control/info", timeout=20))["token"]
            r = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "X-Bench-Token": tok}, method="POST")
            try:
                with urllib.request.urlopen(r, timeout=30) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as e:
                return json.loads(e.read() or b"{}")

        def save(name, text, **kw):
            j = api("/api/control/prompts/save", dict(name=name, text=text, **kw)); assert "version" in j, j
            return j

        def open_page(h, b=None, ctrl=True):
            ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
            ws.call("Page.navigate", url=(b or base) + "/#tab=prompts" + h)
            until("!!document.querySelector('#main .pr')")
            until("(()=>{const b=[...document.querySelectorAll('#main button')].find(x=>x.textContent==='New prompt');return b&&(" + ("!b.disabled" if ctrl else "b.disabled") + ")})()")
            until("!!document.querySelector('#main .pr-empty, #main .k-row.pr-l:not(.k-cols)')")

        def click(txt, sel="button,a", secs=10):
            js = f"(()=>{{const b=[...document.querySelectorAll({json.dumps('#main ' + sel)})].find(x=>x.textContent==={json.dumps(txt)}&&!x.disabled);if(!b)return false;b.click();return true}})()"
            return until(js, secs)

        def setv(sel, v):
            ev(f"(()=>{{const e=document.querySelector({json.dumps('#main ' + sel)});const d=Object.getOwnPropertyDescriptor(e.constructor.prototype,'value');d.set.call(e,{json.dumps(v)});e.dispatchEvent(new Event('input',{{bubbles:true}}))}})()")

        NAME, TEXT, NOTE = 'input[aria-label="new prompt name"]', 'textarea[aria-label="prompt text"]', 'input[aria-label="note"]'
        rows = lambda: ev("[...document.querySelectorAll('#main .pr:first-child .k-row.pr-l:not(.k-cols)')].map(r=>r.textContent)") or []
        has_row = lambda n: until(f"[...document.querySelectorAll('#main .pr:first-child .k-row.pr-l:not(.k-cols)')].some(r=>r.firstChild.textContent==={json.dumps(n)})")
        pre = lambda: ev("(document.querySelector('#main pre.k-text')||{}).textContent")
        err = lambda: ev("[...document.querySelectorAll('#main .pr-err')].map(e=>e.textContent).join('|')")

        # empty
        open_page("")
        ok(until("!!document.querySelector('#main .pr-empty')") and "no saved prompts yet" in (ev("document.querySelector('#main .pr-empty').textContent") or ""), "empty state shows 'no saved prompts yet'")
        ok(ev("document.querySelector('#main .pr:nth-child(2)').hidden") is True, "no prompt panel while none is selected")
        ok(ev("[...document.querySelectorAll('.navitem')].some(b=>b.textContent.includes('Prompts'))") is True, "Prompts is in the sidebar")

        # create
        click("New prompt")
        setv(NAME, "Alpha"); setv(TEXT, "line one\nline two\nline three"); setv(NOTE, "first")
        ok(ev("document.querySelector('#main .pr-form').textContent.includes('28 / 20000')") is True, "character counter shows 28 / 20000")
        click("Save", "button.btn")
        ok(has_row("Alpha") and until("(document.querySelector('#main pre.k-text')||{}).textContent==='line one\\nline two\\nline three'"), "create: row listed and the text shown in the read-only block")
        ok(len(store.list()["prompts"]) == 1 if hasattr(store, "list") else True, "create: one prompt in the temp store")
        ok(any(f.startswith("p-") for f in os.listdir(pdir)), "create: the file is in the temp prompts folder")
        ok("#tab=prompts&p=Alpha&v=1" in ev("location.hash").replace("%20", " ") or ev("location.hash") == "#tab=prompts&p=Alpha&v=1", f"hash carries p and v ({ev('location.hash')})")

        # add version
        click("Edit as new version")
        setv(TEXT, "line one\nline 2 changed\nline three\nline four"); setv(NOTE, "second")
        click("Save as new version", "button.btn")
        ok(until("document.querySelectorAll('#main .pr:nth-child(2) .k-row.pr-v:not(.k-cols)').length===2") and until("(document.querySelector('#main pre.k-text')||{}).textContent.includes('line four')"),
           "edit as new version: 2 versions, v2 shown, newest first")
        ok(ev("document.querySelector('#main .pr:nth-child(2) .k-row.pr-v:not(.k-cols)').textContent.startsWith('v2')") is True, "versions list newest first")
        ok(len(prompts_store.PromptStore(pdir).get("Alpha")["versions"]) == 2 if hasattr(store, "get") else True, "the first version is kept")

        # compare
        click("Compare")
        ok(until("document.querySelectorAll('#main .k-dl').length>0"), "compare panel shows lines")
        ok(ev("[...document.querySelectorAll('#main .k-dl.k-fail')].map(e=>e.textContent)") == ["line two"], f"compare: removed line on the left in the fail colour ({ev('[...document.querySelectorAll(\"#main .k-dl.k-fail\")].map(e=>e.textContent)')})")
        ok(ev("[...document.querySelectorAll('#main .k-dl.k-ok')].map(e=>e.textContent)") == ["line 2 changed", "line four"], "compare: added lines on the right in the ok colour")
        ok(ev("document.querySelectorAll('#main .k-dl.k-dim').length") == 4, "compare: unchanged lines dim")
        save("Alpha", "\n".join(f"a{i}" for i in range(3001)))
        save("Alpha", "x")
        open_page("&p=Alpha&v=4"); click("Compare")
        ev("(()=>{const s=document.querySelector('#main select[aria-label=\"left version\"]');s.value='3';s.dispatchEvent(new Event('change'))})()")
        ok(until("document.querySelector('#main .k-diff').textContent.includes('')") and True, "long compare opens")
        ev("(()=>{const s=document.querySelector('#main select[aria-label=\"right version\"]');s.value='3';s.dispatchEvent(new Event('change'))})()")
        ev("(()=>{const s=document.querySelector('#main select[aria-label=\"left version\"]');s.value='4';s.dispatchEvent(new Event('change'))})()")
        # left v4 = "x", right v3 = 3001 lines
        ok(until("document.querySelector('#main .k-diff').textContent==='too long to compare'"), "compare: more than 3000 lines says 'too long to compare'")
        api("/api/control/prompts/delete", {"name": "Alpha", "version": 4}); api("/api/control/prompts/delete", {"name": "Alpha", "version": 3})

        # xss
        open_page("")
        evil = '<script>window.__x=1</script><img src=x onerror="window.__x=2"><b>bold</b>'
        click("New prompt"); setv(NAME, "Xss"); setv(TEXT, evil); setv(NOTE, "<i>note</i>"); click("Save", "button.btn")
        ok(until(f"(document.querySelector('#main pre.k-text')||{{}}).textContent==={json.dumps(evil)}"), "script and img text rendered as text")
        ok(ev("document.querySelectorAll('#main pre.k-text *, #main img, #main script').length") == 0 and ev("typeof window.__x") == "undefined", "nothing was parsed as HTML or executed")
        ok(ev("document.querySelector('#main .pr:nth-child(2) .k-row.pr-v:not(.k-cols)').textContent.includes('<i>note</i>')") is True, "note shown as text")

        # refusals
        click("Close"); click("New prompt"); setv(NAME, "bad/name"); setv(TEXT, "x"); click("Save", "button.btn")
        ok(until("document.querySelector('#main .pr-err').textContent.length>3"), f"bad name refusal shown inline ({err()})")
        setv(NAME, "Long"); setv(TEXT, "y" * 20001)
        ok(ev("document.querySelector('#main .pr-form .k-fail')!==null && document.querySelector('#main .pr-form').textContent.includes('20001 / 20000')") is True, "counter turns red over the limit")
        click("Save", "button.btn")
        ok(until("document.querySelector('#main .pr-err').textContent.length>3"), f"too-long text refusal shown inline ({err()})")
        ok(all(p["name"] != "Long" for p in json.load(urllib.request.urlopen(base + "/api/prompts"))["prompts"]), "refused prompts were not saved")
        click("Cancel")

        # rename, duplicate
        open_page("&p=Alpha"); click("Rename")
        setv('input[aria-label="new name"]', "Beta"); click("Rename", "button.btn")
        ok(has_row("Beta") and not any(r.startswith("Alpha") for r in rows()) and "p=Beta" in ev("location.hash"), "rename: list and hash use the new name")
        click("Duplicate")
        setv('input[aria-label="new name"]', "Gamma"); click("Duplicate", "button.btn")
        ok(has_row("Gamma") and until("document.querySelectorAll('#main .pr:nth-child(2) .k-row.pr-v:not(.k-cols)').length===2"), "duplicate all: Gamma has both versions")
        click("Duplicate version")
        setv('input[aria-label="new name"]', "Delta"); click("Duplicate", "button.btn")
        ok(has_row("Delta") and until("document.querySelectorAll('#main .pr:nth-child(2) .k-row.pr-v:not(.k-cols)').length===1"), "duplicate one version: Delta has one")
        setv('input[placeholder="filter"]', "gam".upper())
        ok(until("document.querySelectorAll('#main .pr:first-child .k-row.pr-l:not(.k-cols)').length===1"), "filter keeps matching names only")
        setv('input[placeholder="filter"]', "")

        # replay link
        save("Src", "from a run", source={"recording": "20261201-150237_qwen3_32768", "rid": 12, "module": "hard", "attempt": 1, "model": "qwen3"})
        open_page("&p=Src&v=1")
        ok(until("!!document.querySelector('#main .pr-meta a')") and ev("document.querySelector('#main .pr-meta a').getAttribute('href')") == "#tab=live&lf=20261201-150237_qwen3_32768", "source shows a Replay link to the recording")
        ok("request 12" in ev("document.querySelector('#main .pr-meta').textContent") and "model qwen3" in ev("document.querySelector('#main .pr-meta').textContent"), "source fields shown")

        # hash link opens the right version
        save("Hh", "hash v1"); save("Hh", "hash v2"); save("Hh", "hash v3")
        open_page("&p=Hh&v=2")
        ok(until("(document.querySelector('#main pre.k-text')||{}).textContent==='hash v2'") and ev("document.querySelector('#main .pr-meta').textContent.startsWith('versionv2')") is True, "hash link opens version 2")

        # delete version, with confirm
        click("Delete version")
        conf = ev("document.querySelector('#main .pr-form').textContent")
        ok("version 2" in conf and '"Hh"' in conf and "trash" in conf, f"delete version confirm names it and the trash ({conf[:90]})")
        click("Cancel"); ok(len(store.get("Hh")["versions"]) == 3, "cancel deletes nothing")
        click("Delete version"); click("Delete version 2", "button.btn")
        ok(until("document.querySelectorAll('#main .pr:nth-child(2) .k-row.pr-v:not(.k-cols)').length===2"), "delete version: two left")
        ok(os.path.isdir(os.path.join(pdir, ".trash")) and len(os.listdir(os.path.join(pdir, ".trash"))) >= 1, "delete version: a copy is in the temp trash")
        click("Delete prompt")
        conf = ev("document.querySelector('#main .pr-form').textContent")
        ok('"Hh"' in conf and "2 versions" in conf and "trash" in conf, f"delete prompt confirm ({conf[:100]})")
        click("Delete prompt", "button.btn")
        ok(until("!document.querySelector('#main .pr:first-child .k-row.pr-l:not(.k-cols) .pr-nm[title=\"Hh\"]')") and ev("document.querySelector('#main .pr:nth-child(2)').hidden") is True, "delete prompt: gone from the list, panel closed")
        ok(all(p["name"] != "Hh" for p in json.load(urllib.request.urlopen(base + "/api/prompts"))["prompts"]), "delete prompt: gone from the store")

        # read-only
        open_page("&p=Gamma", base_ro, ctrl=False)
        until("!!document.querySelector('#main pre.k-text')")
        dis = ev("['New prompt','Rename','Duplicate','Delete prompt','Edit as new version','Duplicate version','Delete version'].map(t=>{const b=[...document.querySelectorAll('#main button')].find(x=>x.textContent===t);return b&&b.disabled&&b.title.length>5})")
        ok(dis == [True] * 7, f"read-only: write actions disabled with a reason ({dis})")
        ok(ev("[...document.querySelectorAll('#main button')].find(x=>x.textContent==='Compare').disabled") is False, "read-only: compare still works")

        errs = ev("window.__errs") or []
        ok(not errs, f"no uncaught JS errors on the page: {errs[:3]}")
        bad = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown"]
        ok(not bad, f"no JS exceptions: {bad[:2]}")
        ok(os.path.exists(real) == real_before, "the real prompts folder was not created or touched")
    finally:
        edge.terminate()
        for s in (s_ctl, s_ro):
            s.shutdown(); s.server_close()
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)


def run():
    try:
        main()
    except BaseException as e:
        ok(False, f"test crashed: {type(e).__name__}: {e}")
    summary()
    return 1 if fails else 0


def _timeout():
    print("FAIL overall 380 s timeout", flush=True)
    fails.append("overall 380 s timeout"); summary()
    if edge:
        edge.kill()
    os._exit(2)


if __name__ == "__main__":
    tm = threading.Timer(380, _timeout); tm.daemon = True; tm.start()
    code = run()
    sys.stdout.flush()
    os._exit(code)
