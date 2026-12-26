"""Headless Edge test of the experimental Runs [test] page (grouped test columns, column picker) on synthetic temp results.
Prints one PASS/FAIL line per check, exits non-zero on any failure.  One Edge instance, hard 300 s limit."""
import json, os, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dashboard
import uihelp
from uitest_columns import WS

DBG = None
fails = []
npass = [0]
edge = None


def ok(c, m):
    print(("PASS " if c else "FAIL ") + m, flush=True)
    npass[0] += bool(c)
    if not c:
        fails.append(m)


def synthetic(res):
    os.makedirs(os.path.join(res, "live"))
    pf = [{"frac": 0.25, "pp_tps": 900.0, "recall": True}]

    def row(t, model, fp, **kw):
        r = {"time": t, "model": model, "ctx": 8192, "repeat": 1, "seed": 42, "temperature": 0.0, "top_p": None, "top_k": None, "min_p": None, "repeat_penalty": None,
             "profile": False, "system_prefix": "", "tests": "gen,prefill,tools", "error": "", "config_fp": fp, "module_status": {m: "ok" for m in ("gen", "prefill", "tools")},
             "module_fps": {m: m + "-v1" for m in ("gen", "prefill", "tools")}, "gen_tps": 20.0, "prefill": pf, "tools_ok": 8, "tools_total": 10}
        r.update(kw)
        return r
    rows = [row("2026-01-01T10:00:00", "alpha", "aaaa1111aaaa"), row("2026-01-02T10:00:00", "beta", "bbbb2222bbbb", tools_ok=6),
            row("2026-01-03T10:00:00", "gamma", "cccc3333cccc", tools_ok=5, agent_score=3, hard_score=7, cap_score=3, cap_total=4, sast_f1=0.4, sqli_f1=0.6, xss_f1=0.8,
                scan_found=3, scan_total=7, scanplus_found=11, scanplus_total=17, juice_solved=1, juice_total=5, reasonloop_score=2, reasonloop_total=3, socmal_score=33.3, socmal_correct=1, socmal_n=3, socmal_partial=True,
                prefill=[{"frac": 0.25, "pp_tps": 900.0}, {"frac": 0.5, "pp_tps": 700.0}])]
    json.dump({"meta": {}, "rows": rows}, open(os.path.join(res, "20260101-100000.json"), "w"))


def main():
    global edge, DBG
    DBG = uihelp.free_port()
    tmp = tempfile.mkdtemp(prefix="dash-rt-ui-")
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

    def goto(url, wait):
        ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
        ws.call("Page.navigate", url=url); ws.call("Page.bringToFront")
        r = until(wait)
        time.sleep(0.6)
        return r

    LOADED = "document.querySelectorAll('#main table tbody tr').length >= 3"
    HEAD = "[...document.querySelector('#main table').tHead.rows[0].cells]"
    heads = lambda: ev(f"{HEAD}.map((c) => c.firstChild.textContent.replace(/[\\u25B2\\u25BC]/g, '').trim())")
    click_js = lambda sel: ev(f"(() => {{ const e = document.querySelector({json.dumps(sel)}); if (!e) return false; e.click(); return true; }})()")
    click_text = lambda text, scope="#main": ev(f"(() => {{ const e = [...document.querySelectorAll('{scope} button')].find((b) => b.textContent.trim().startsWith({json.dumps(text)})); if (!e) return false; e.click(); return true; }})()")
    pause = lambda: time.sleep(0.6)
    cell = lambda model, col: ev(f"(() => {{ const i = {HEAD}.findIndex((c) => c.firstChild.textContent.replace(/[\\u25B2\\u25BC]/g, '').trim() === {json.dumps(col)});"
                                 f"const tr = [...document.querySelectorAll('#main table tbody tr')].find((r) => r.textContent.includes({json.dumps(model)})); return tr && i >= 0 ? tr.cells[i].textContent.trim() : null; }})()")
    first_model = lambda: ev("document.querySelector('#main table tbody tr').textContent.match(/alpha|beta|gamma/)[0]")
    toggle_txt = lambda g: ev(f"(() => {{ const b = document.querySelector('button[name=\"tog-{g}\"]'); return b ? b.textContent : null; }})()")

    SENT = "tbl:runs|runs|status"
    RT = base + "/#tab=runs-test"
    ok(goto(base + "/", "!!document.querySelector('#main')"), "dashboard loads")
    ev("localStorage.clear(); localStorage.setItem(" + json.dumps(SENT) + ", '{\"order\":null,\"widths\":{}}')")
    ok(goto(RT, LOADED), "runs-test page loads: " + str(ev("window.__errs.concat([document.querySelector('#main').innerText.slice(0, 160)])")))
    ok(ev("window.__errs.length") == 0, "no JS exception on load")
    h0 = heads()
    print("headers:", h0)
    ok(all(x in h0 for x in ("Agentic", "Code F1", "Scan", "Prefill", "Reason loop")) and "sast F1" not in h0, "grouped by default: three summaries, plain Prefill and Reason loop, no members")
    ok(toggle_txt("code") == "[+]", "Code summary has [+]")
    ok(cell("gamma", "Prefill") == "800.0", f"Prefill cell shows the mean of the depths ({cell('gamma', 'Prefill')})")
    ok(cell("alpha", "Prefill") == "900.0", f"Prefill cell, one depth ({cell('alpha', 'Prefill')})")
    ok(cell("gamma", "Reason loop") == "2/3" and cell("alpha", "Reason loop") == "–", f"Reason loop cells ({cell('gamma', 'Reason loop')}, {cell('alpha', 'Reason loop')})")
    ok(cell("gamma", "Agentic") not in (None, "–"), f"Agentic summary shown ({cell('gamma', 'Agentic')})")
    ok(cell("gamma", "SOC malware") == "33.3 part" and "SOC intel" not in h0, f"a question set's column only when a run has its score ({cell('gamma', 'SOC malware')})")
    # expand and collapse a group
    click_js('button[name="tog-code"]'); pause()
    h1 = heads(); i = h1.index("Code F1")
    ok(h1[i + 1:i + 4] == ["sast F1", "sqli F1", "xss F1"] and toggle_txt("code") == "[-]", f"[+] on Code shows three members right of the summary, button reads [-] ({h1[i:i + 5]})")
    ok(cell("gamma", "sqli F1") == "0.60", f"member cell value ({cell('gamma', 'sqli F1')})")
    # a member column sorts by its own value
    ev(f"{HEAD}[{h1.index('sast F1')}].click()"); pause()
    ok(first_model() == "gamma", "sorting by sast F1 puts the run with a value first")
    ev(f"{HEAD}[{heads().index('Started')}].click()"); pause()
    click_js('button[name="tog-code"]'); pause()
    h2 = heads()
    ok("sast F1" not in h2 and toggle_txt("code") == "[+]", "[-] hides the members again")
    # the real page's saved layout key is not touched, ours is separate
    keys = ev("Object.keys(localStorage).sort()")
    ok(not [k for k in keys if k.startswith("tbl:runs|") and k != SENT] and ev(f"localStorage.getItem({json.dumps(SENT)})") == '{"order":null,"widths":{}}', f"Runs page layout key untouched ({keys})")
    # group tests off
    click_text("Group tests"); pause()
    h3 = heads()
    mem = ["Tools", "Agent", "Hard", "Cap", "sast F1", "sqli F1", "xss F1", "Web scan", "Scan+", "OWASP scan"]
    ok(all(m in h3 for m in mem) and not any(x in h3 for x in ("Agentic", "Code F1", "Scan")) and toggle_txt("code") is None, f"Group tests off: all members, no summaries ({h3})")
    ok(click_text("Group tests: off") and toggle_txt("code") == "[+]" and "Agentic" in heads(), "Group tests on again brings the summaries back")
    pause()
    # picker
    click_text("Columns"); pause()
    npick = ev("document.querySelectorAll('.k-pop input[type=checkbox]').length")
    ok(npick == 23, f"picker lists every column, of the question sets only the one with a score ({npick})")
    click_js('.k-pop input[name="pick-ctx"]'); pause()
    ok("Ctx" not in heads() and ev("!!document.querySelector('.k-pop-back')"), "unticking Ctx hides the column")
    goto(RT, LOADED)
    ok("Ctx" not in heads(), "the hidden column stays hidden after a reload")
    click_js('button[name="tog-code"]'); pause()
    click_text("Columns"); pause()
    click_js('.k-pop input[name="pick-m_sqli"]'); pause()
    h4 = heads()
    ok("sast F1" in h4 and "sqli F1" not in h4, "a hidden member stays hidden while its group is expanded")
    click_js('.k-pop input[name="pick-f1"]'); pause()
    ok("Code F1" not in heads() and toggle_txt("code") is None and "sast F1" not in heads(), "hiding a summary hides its [+] and members")
    click_text("Show all", ".k-pop"); pause()
    h5 = heads()
    ok("Ctx" in h5 and "Code F1" in h5 and "sqli F1" in h5, "Show all restores every column")
    click_text("Reset", ".k-pop"); pause()
    ok(heads() == h0 and ev("!!document.querySelector('.k-pop-back')"), "Reset returns to the default columns")
    ev("document.querySelector('.k-pop').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))"); pause()
    ok(not ev("!!document.querySelector('.k-pop-back')"), "Escape closes the picker")
    ok(ev("window.__errs.length") == 0, "no JS exception after the interactions: " + str(ev("window.__errs")))
    # the real Runs page still renders
    ok(goto(base + "/#tab=runs", LOADED), "real Runs page loads")
    hr = heads()
    ok("Scan" in hr and "Tools" in hr and "Prefill" not in hr and "Agentic" not in hr, f"real Runs page columns unchanged ({hr})")
    ok(ev("[...document.querySelectorAll('#main table tbody tr')].filter((r) => r.textContent.includes('PARTIAL')).map((r) => r.textContent.match(/alpha|beta|gamma/)[0]).join()") == "gamma", "a partial question set gets the PARTIAL badge")
    ok(ev(f"localStorage.getItem({json.dumps(SENT)})") == '{"order":null,"widths":{}}', "real Runs page layout key still untouched")
    ok(ev("window.__errs.length") == 0, "no JS exception on the Runs page")


def summary():
    print("\nUI RUNS-TEST %s  (%d passed, %d failed)" % ("FAILED" if fails else "OK", npass[0], len(fails)) + "".join("\n  failed: " + m[:160] for m in fails), flush=True)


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
    print("FAIL overall 300 s timeout", flush=True)
    fails.append("overall 300 s timeout"); summary()
    if edge:
        edge.kill()
    os._exit(2)


if __name__ == "__main__":
    tm = threading.Timer(300, _timeout); tm.daemon = True; tm.start()
    code = run()
    sys.stdout.flush()
    os._exit(code)
