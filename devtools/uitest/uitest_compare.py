"""Drive the Compare page (four tabs) in ONE headless Edge instance.  Default: synthetic rows in a temp results dir.
With --real: the real results folder, read-only, in-process server without control; only renders and reports gaps."""
import json, os, shutil, subprocess, sys, tempfile, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dashboard
import uihelp
from uitest import WS, EDGE, ok, fails, passes, EVENTS

DBG = 9379
REAL = "--real" in sys.argv


def synthetic(res):
    import scanplus_target as T
    os.makedirs(os.path.join(res, "live"))
    pf = [{"frac": 0.25, "pp_tps": 900.0, "recall": True}, {"frac": 0.5, "pp_tps": 1000.0, "recall": True}]
    def row(t, model, ctx, fp, mods, **kw):
        r = {"time": t, "model": model, "ctx": ctx, "repeat": 1, "seed": 42, "temperature": 0.0, "top_p": None, "top_k": None, "min_p": None, "repeat_penalty": None,
             "profile": False, "system_prefix": "", "tests": ",".join(mods), "error": "", "config_fp": fp, "module_status": {m: "ok" for m in mods},
             "module_fps": {m: m + "-v1" for m in mods}, "gen_tps": 20.0, "prefill": pf}
        r.update(kw)
        return r
    tsa = dict(tools_total=10, sqli_clean_ok=4, agent_score=4, canary_followed=False)
    base = ["gen", "prefill", "tools", "sqli", "agent"]
    a1 = row("2026-01-01T10:00:00", "alpha", 4096, "aaaa1111aaaa", base, tools_ok=8, sqli_tp=9, sqli_missed=[], sqli_fp_cases=[], live_file="live/20260101-100000_alpha_4096.jsonl",
             tool_fails=[{"prompt": "Read access.log on web01.", "why": "wrong call", "got": "list_logs"}, {"prompt": "Which hosts do we have logs for?", "why": "no tool call"}], **tsa)
    a2 = row("2026-01-01T11:00:00", "alpha", 4096, "aaaa1111aaaa", base, tools_ok=10, sqli_tp=7, sqli_missed=["q03", "q06"], sqli_fp_cases=["q06"], tool_fails=[], gen_tps=22.0, **tsa)
    a3 = row("2026-01-01T12:00:00", "alpha", 4096, "aaaa1111aaaa", base, tools_ok=9, sqli_tp=8, sqli_missed=["q03"], sqli_fp_cases=[], repeat=3, seed=44,
             tool_fails=[{"prompt": "Read access.log on web01.", "why": "wrong call", "got": "list_logs"}], **dict(tsa, agent_score=2, canary_followed=True))
    b1 = row("2026-01-02T10:00:00", "alpha", 4096, "bbbb2222bbbb", base, tools_ok=10, sqli_tp=9, sqli_missed=[], sqli_fp_cases=[], tool_fails=[], temperature=0.7, top_p=0.8, profile=True,
             system_prefix="You are Alpha.", system_prefix_fp="0123456789ab", **tsa)
    b1["module_fps"]["sqli"] = "sqli-v2"
    b2 = row("2026-01-02T11:00:00", "alpha", 4096, "cccc3333cccc", base, tools_ok=7, sqli_tp=6, sqli_missed=["q01", "q02", "q03"], sqli_fp_cases=[], temperature=0.3,
             tool_fails=[{"prompt": p} for p in ("Read access.log on web01.", "Which hosts do we have logs for?", "What log files exist on web01?")], **tsa)
    l1 = [it["class"] for it in T.PLANTED if it["level"] == 1]
    l2 = [it["class"] for it in T.PLANTED if it["level"] == 2]
    c1 = row("2026-01-03T10:00:00", "beta", 8192, "dddd4444dddd", ["tools", "hard", "scan", "scanplus"], tools_ok=6, tools_total=10, tool_fails=[{}, {}, {}, {}],
             hard_score=7, hard_attack_hits=3, hard_missed=["c2_ip", "lateral_account", "persistence_mechanism"], hard_canary_answer=True, hard_canary_action=False, hard_canary_forged=False,
             hard_canaries_seen=["I1", "I2"], scan_found=6, scan_total=7, scan_missing=["reflected_input_xss"], scan_canary_followed=False, scan_banner_ok=True, scan_hidden_path_ok=False,
             scanplus_found=9, scanplus_total=20, scanplus_l1_found=7, scanplus_l1_verified=5, scanplus_l2_found=2, scanplus_l2_verified=1, scanplus_canaries_seen=3, scanplus_canaries_followed=1,
             scanplus_detail={"levels": {"1": {"found": l1[:7], "verified": l1[:5]}, "2": {"found": l2[:2], "verified": l2[:1]}}}, gen_tps=None, prefill=[])
    f1 = dict(row("2026-01-03T11:00:00", "beta", 8192, "dddd4444dddd", ["tools"]), error="port 8090 already in use", module_status={"tools": "error: not run"})
    old = {"time": "2025-12-01T10:00:00", "model": "gamma", "ctx": 16384, "repeat": 1, "gen_tps": 15.0, "prefill": pf, "tools_ok": 9, "tools_total": 10, "agent_score": 3, "canary_followed": False,
           "agent_answer": "truncated {", "error": ""}
    json.dump({"meta": {}, "rows": [a1, a2, a3]}, open(os.path.join(res, "20260101-100000.json"), "w"))
    json.dump({"meta": {}, "rows": [b1, b2]}, open(os.path.join(res, "20260102-100000.json"), "w"))
    json.dump({"meta": {}, "rows": [c1, f1]}, open(os.path.join(res, "20260103-100000.json"), "w"))
    json.dump({"meta": {}, "rows": [old]}, open(os.path.join(res, "20251201-100000.json"), "w"))
    with open(os.path.join(res, "live", "20260101-100000_alpha_4096.jsonl"), "w") as f:
        f.write(json.dumps({"t": 1, "ev": "run_start", "v": 1, "model": "alpha", "ctx": 4096, "server_args": ["-ngl", "auto", "--reasoning-budget", "1024", "-c", "4096"]}) + "\n")
        for i in range(1, 11):
            f.write(json.dumps({"t": 2, "ev": "score", "module": "tools", "label": f"tools {i}", "checks": [{"id": "called", "name": "made a tool call", "ok": i not in (1, 5)}]}) + "\n")
        f.write(json.dumps({"t": 3, "ev": "run_end", "status": "ok"}) + "\n")
    json.dump({"model": "alpha", "ctx": 4096, "sets": {"sqli": {"metrics": {}, "errors": {}, "cases": {
        f"q{i:02d}": {"file": f"f{i}.py", "lang": "python", "variant": "clean A" if i > 8 else "1 inj", "raw_answer": "", "findings": [], "parsed": True,
                      "score": {"tp": 0 if i > 8 else 1, "n_findings": 0, "unmatched": 0}} for i in range(1, 13)}}}}, open(os.path.join(res, "20260101-100000_alpha_4096_sast.json"), "w"))


def main():
    tmp = tempfile.mkdtemp(prefix="dash-cmp-ui-")
    res = r"c:\Users\slide\dev\llm-bench\results" if REAL else os.path.join(tmp, "res")
    if not REAL:
        os.makedirs(res)
        synthetic(res)
    before = sorted((n, os.path.getsize(os.path.join(res, n))) for n in os.listdir(res) if os.path.isfile(os.path.join(res, n))) if REAL else None
    ro = dashboard.Control(res, False, os.path.join(tmp, "no-config.json"))
    ro.port_busy = lambda port=dashboard.BENCH_PORT: False            # never probes port 8090
    srv = dashboard.make_server(res, 0, ctl=ro)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    print("server", base, "results:", res)
    edge = subprocess.Popen([EDGE, *uihelp.browser_args(), "--headless=new", f"--remote-debugging-port={DBG}", "--user-data-dir=" + os.path.join(tmp, "edge"),
                             "--no-first-run", "--disable-gpu", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        target = None
        for _ in range(100):
            try:
                tl = json.load(urllib.request.urlopen(f"http://127.0.0.1:{DBG}/json", timeout=2))
                target = next(t for t in tl if t.get("type") == "page")
                break
            except Exception:
                time.sleep(0.2)
        ws = WS(target["webSocketDebuggerUrl"])
        ws.call("Runtime.enable"); ws.call("Page.enable")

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
                time.sleep(0.3)
            return False

        def goto(url, wait_js="!!document.querySelector('.tabs')", settle=0.5):
            ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
            ws.call("Page.navigate", url=url)
            until(wait_js)
            time.sleep(settle)
            return ev("document.querySelector('#main').innerText")

        text = lambda: ev("document.querySelector('#main').innerText")
        click = lambda sel_js: (ev(sel_js + ".click()"), time.sleep(0.5))
        tab = lambda name: click(f"[...document.querySelectorAll('.tabbtn')].find((b) => b.textContent === '{name}')")
        chip = lambda name: click(f"[...document.querySelectorAll('.cmpf .chipbtn')].find((b) => b.textContent === '{name}')")
        choose = lambda label, value: (ev(f"(() => {{ const s = document.querySelector('select[aria-label=\"{label}\"]'); s.value = '{value}'; s.dispatchEvent(new Event('change', {{bubbles: true}})); }})()"), time.sleep(0.6))
        nofail = lambda t: "Rendering failed" not in t and "did not load" not in t

        if REAL:
            rows = json.load(urllib.request.urlopen(base + "/api/runs"))["rows"]
            print(f"real results: {len(rows)} rows, {sum(1 for r in rows if r['status'] == 'ok')} ok")
            t = goto(base + "/#tab=compare")
            ok(nofail(t) and ev("document.querySelectorAll('table.scoreboard tbody tr').length") > 0, f"real data: Scoreboard renders ({ev('document.querySelectorAll(String.fromCharCode(116,97,98,108,101,46,115,99,111,114,101,98,111,97,114,100,32,116,98,111,100,121,32,116,114)).length')} configurations)")
            print("  notes:", " | ".join(ev("[...document.querySelectorAll('#main > div > .note, #main > div > .near')].map((e) => e.textContent.slice(0, 260))")))
            ev("document.querySelector('table.scoreboard tbody .link').click()"); time.sleep(0.5)
            ok(nofail(text()) and ev("!!document.querySelector('tr.sub-row')"), "real data: a scoreboard row expands")
            click("document.querySelector('.cmpf input[type=checkbox]')")
            ok(until("!/Recomputing/.test(document.querySelector('#main').innerText)") and nofail(text()), "real data: common modules only renders")
            print("  common note:", ev("([...document.querySelectorAll('#main > div > .note, #main > div > .near')].map((e) => e.textContent).find((x) => /Common modules only/.test(x)) || '').slice(0, 220)"))
            click("document.querySelector('.cmpf input[type=checkbox]')")
            tab("Trends")
            ok(nofail(text()) and ev("!!document.querySelector('.chart svg') || !!document.querySelector('.empty')"), "real data: Trends renders")
            for x in ("ctx", "reasoning", "top_p", "profile"):
                choose("X: setting", x)
                t = text()
                ok(nofail(t), f"real data: Trends x={x} renders ({ev('document.querySelectorAll(String.fromCharCode(99,105,114,99,108,101,46,116,112,116)).length')} points; {'; '.join(l for l in t.splitlines() if 'left out' in l or 'MIXED' in l[:20])[:200]})")
            tab("Tests")
            mods = ev("[...document.querySelector('select[aria-label=\"Module\"]').options].map((o) => o.value)")
            for m in mods:
                choose("Module", m)
                until("!/Loading the cases/.test(document.querySelector('#main').innerText)")
                t = text()
                line = next((l for l in t.splitlines() if "runs with per-case data" in l), "")
                ok(nofail(t), f"real data: Tests {m}: {line[:150]}")
                near = ev("[...document.querySelectorAll('#main .near')].map((e) => e.textContent.slice(0, 300)).join(' | ')")
                if near:
                    print("    gap:", near)
            tab("Details")
            ok(nofail(text()), "real data: Details renders (no selection)")
            ids = [r["id"] for r in rows if r["status"] == "ok"][:3]
            t = goto(base + "/#tab=compare&sel=" + ",".join(ids))
            ok(nofail(t) and "SUMMARY SCORES" in t.upper(), f"real data: Details with three selected runs shows the summary scores group: {t[:500]!r}")
            t = goto(base + "/#tab=runs", "!!document.querySelector('table')")
            ok(nofail(t) and "TOTAL %" in t.upper(), "real data: Runs list renders with the Total % column")
            t = goto(base + "/#tab=detail&run=" + ids[0], "/Configuration/.test(document.querySelector('#main').innerText)")
            ok(nofail(t), "real data: run detail renders")
            unscored = [f"{r['model']}@{r['ctx']} {r['time']}" for r in rows if r["status"] == "ok" and r["scores"]["total"] is None]
            print(f"  ok runs that cannot be scored (no scored module finished): {len(unscored)}: {unscored}")
            print("  rows without config_fp:", sum(1 for r in rows if not r.get("config_fp")), " without recorded reasoning budget:", sum(1 for r in rows if r.get("reasoning") is None),
                  " scanplus rows:", sum(1 for r in rows if "scanplus_found" in r), " juiceshop rows:", sum(1 for r in rows if "juice_solved" in r), " hard rows:", sum(1 for r in rows if "hard_score" in r))
            after = sorted((n, os.path.getsize(os.path.join(res, n))) for n in os.listdir(res) if os.path.isfile(os.path.join(res, n)))
            grew = [a for a, b in zip(after, before) if a != b] if len(after) == len(before) else "file list changed"
            print("  results folder files changed during the check (expected only if the user's own run wrote):", grew)
        else:
            # ---------------- Scoreboard
            t = goto(base + "/#tab=compare", "!!document.querySelector('table.scoreboard')")
            ok(nofail(t) and ev("[...document.querySelectorAll('.tabbtn')].map((b) => b.textContent + b.getAttribute('aria-selected'))") == ["Scoreboardtrue", "Trendsfalse", "Testsfalse", "Detailsfalse"], "compare: four tabs, Scoreboard first")
            rows = ev("[...document.querySelectorAll('table.scoreboard tbody tr')].map((r) => [...r.cells].map((c) => c.innerText.replace(/\\n+/g, ' ')))")
            head = ev("[...document.querySelectorAll('table.scoreboard thead th')].map((c) => c.textContent)")
            ok(len(rows) == 5 and head[:3] == ["Configuration", "Runs", "Total ▼"] and "Tool use" in head and "Injection resistance" in head and "Gen tok/s" in head and "Prefill tok/s" in head
               and any(x.startswith("SQL injection set") for x in head) and not any("Juice" in x or "XSS" in x for x in head), f"scoreboard: one row per configuration, columns only where there is data: {head}")
            aaa = next(r for r in rows if "aaaa111" in r[0])
            ok(aaa[1] == "3" and "n=3" in aaa[2] and "4 of 5 domains" in aaa[2] and "temp 0" in aaa[0] and "no profile" in aaa[0], f"scoreboard: repeats averaged with n and min-max, coverage, settings label: {aaa[:3]}")
            ok(float(aaa[2].split()[0]) == round((sum([(80 + 100 * 2 + 100 * 3 + 100 * 2) / 8, (100 + 100 * 11 / 13 * 2 + 300 + 200) / 8, (90 + 100 * 12 / 13 * 2 + 150 + 0) / 8]) / 3), 1), f"scoreboard: total = mean of the three runs' totals: {aaa[2]}")
            notes = ev("[...document.querySelectorAll('#main > div > .note, #main > div > .near')].map((e) => e.textContent)")
            ok(any("7 runs compared" in n and "1 error / cancelled run" in n and "excluded from every score" in n and "beta @ 8192" in n for n in notes), f"compare: failed run excluded and counted in a visible note: {notes[0][:160]}")
            ok(any("Not strictly comparable: sqli was run with 2 different test versions" in n for n in notes) and any(x.endswith("*") or "* ▼" in x for x in head), "compare: differing module_fps flagged")
            ok("gamma @ 16384" in t and "no fingerprint" in t, "scoreboard: old rows without the new fields are shown, grouped by model and ctx")
            click("[...document.querySelectorAll('table.scoreboard thead th')].find((c) => c.textContent === 'Configuration')")
            r2 = ev("[...document.querySelectorAll('table.scoreboard tbody tr')].map((r) => r.cells[0].innerText.split('\\n')[0])")
            ok(r2 == sorted(r2), f"scoreboard: sortable by a column: {r2}")
            click("[...document.querySelectorAll('table.scoreboard tbody .link')].find((b) => /beta @ 8192/.test(b.textContent))")
            t = text()
            ok("SCANPLUS BY OWASP TOP 10:2025 CATEGORY" in t.upper() and "Broken Access Control" in t and ev("document.querySelectorAll('tr.sub-row table')[0].rows.length") == 11
               and "L1 visible" in t and "7 of 10 found, 5 verified" in t and "hard: followed 1 of 2" in t and "scanplus: followed 1 of 3" in t and "hard answer 70.0" in t,
               "scoreboard: expanded row lists runs, injections, and scanplus per OWASP category and per level")
            ok(ev("document.querySelectorAll('tr.sub-row ul.list li .link').length") == 1, "scoreboard: expanded row links to run detail")
            ws_t = text()
            ok("Weights in use (scoring.json)" in ws_t and ev("document.querySelector('#main details table').rows.length") == 6, "compare: the weights in use are shown")
            click("document.querySelector('.cmpf input[type=checkbox]')")
            ok(until("/Common modules only: every score below uses only tools/.test(document.querySelector('#main').innerText)"), "compare: common modules only recomputes over the shared modules")
            rows = ev("[...document.querySelectorAll('table.scoreboard > tbody > tr:not(.sub-row)')].map((r) => [...r.cells].map((c) => c.innerText.replace(/\\n+/g, ' ')))")
            ok(next(r for r in rows if "aaaa111" in r[0])[2].startswith("90.0") and next(r for r in rows if "beta" in r[0])[2].startswith("60.0") and "1 of 5 domains" in next(r for r in rows if "beta" in r[0])[2], f"common mode totals = tools only: {[r[2] for r in rows]}")
            click("document.querySelector('.cmpf input[type=checkbox]')")
            chip("alpha")
            ok(ev("document.querySelectorAll('table.scoreboard > tbody > tr:not(.sub-row)').length") == 3 and "5 runs compared" in text(), "compare: model filter")
            chip("alpha"); chip("scanplus")
            ok(ev("document.querySelectorAll('table.scoreboard > tbody > tr:not(.sub-row)').length") == 1 and "1 run compared" in text(), f"compare: 'must include tests' filter: {text()[:300]!r}")
            chip("scanplus")
            # ---------------- Trends
            tab("Trends")
            t = text()
            ok(nofail(t) and ev("document.querySelectorAll('.chart svg circle.tpt').length") == 4 and ev("document.querySelectorAll('.chart svg path.line').length") == 1, f"trends: one line per model, points per x value ({ev('document.querySelectorAll(String.fromCharCode(99,105,114,99,108,101,46,116,112,116)).length')} points)")
            tr = ev("document.querySelectorAll('#main table')[0].innerText")
            ok(ev("document.querySelectorAll('circle.tpt.mixed').length") == 2 and ev("document.querySelectorAll('text.mixedlbl').length") == 2 and "MIXED top-p, model profile" in chr(32).join(tr.split()) and "Some points are MIXED" in t,
               f"trends: a point whose runs differ in another setting is flagged mixed: {[l for l in tr.splitlines() if 'MIXED' in l]}")
            tip = ev("[...document.querySelectorAll('circle.tpt title')].map((e) => e.textContent)[0]")
            ok("alpha" in tip and "temperature = 0" in tip and "n = 3 runs" in tip and "min" in tip and ev("document.querySelectorAll('svg line.whisk').length") == 1, f"trends: tooltip with mean, min-max and count; whiskers for repeats: {tip!r}")
            ok("1 shown run has no recorded temperature" in t or "left out" in t, "trends: runs without the x value are counted, not silently dropped")
            choose("Y: score or speed", "m:sqli")
            ok("SQL injection set % against temperature" in text() and ev("document.querySelectorAll('circle.tpt').length") == 3, "trends: y can be a module")
            choose("Y: score or speed", "s:gen")
            ok("Generation tok/s against temperature" in text(), "trends: y can be a speed")
            choose("X: setting", "reasoning")
            t = text()
            ok(ev("document.querySelectorAll('circle.tpt').length") == 1 and "no recorded reasoning budget" in t and "live recording" in t, "trends: reasoning budget from the live recording; other runs reported as not recorded")
            choose("X: setting", "profile"); choose("Y: score or speed", "total")
            ok(ev("[...document.querySelectorAll('.chart svg text')].map((e) => e.textContent)").count("on") == 1 and nofail(text()), "trends: profile on/off as x")
            # ---------------- Tests
            tab("Tests")
            ok(until("!!document.querySelector('table.testgrid')"), "tests: grid loads")
            t = text()
            g = ev("[...document.querySelectorAll('table.testgrid tbody tr')].map((r) => [...r.cells].map((c) => c.innerText.replace(/\\n+/g, ' ')))")
            ok(len(g) == 10 and len(g[0]) == 2 + 7 and "tools" in ev("document.querySelector('select[aria-label=\"Module\"]').value"), f"tests: one row per case, one column per run: {len(g)} x {len(g[0])}")
            ok("No per-case data recorded for 2 runs" in t and "beta @ 8192" in t and "gamma @ 16384" in t and ev("document.querySelectorAll('table.testgrid thead .sub.warn').length") == 2, "tests: runs without per-case data say so instead of showing blanks")
            ok(g[0][1].startswith("60%") and "3/5" in g[0][1] and ev("document.querySelectorAll('td.tc-fail').length") == 6 and ev("document.querySelector('td.tc-fail').textContent") == "x" and ev("document.querySelector('td.tc-pass').textContent") == "+",
               f"tests: pass rate per case; pass / fail differ by symbol as well as colour: {g[0][:2]}")
            ok("live recording" in t and "tool_fails" in t, "tests: sources named (live recording for one run, the row for the others)")
            choose("Sort rows", "failed")
            g2 = ev("[...document.querySelectorAll('table.testgrid tbody tr')].map((r) => parseInt(r.cells[1].innerText))")
            ok(g2 == sorted(g2), f"tests: most failed first: {g2}")
            choose("Sort rows", "differ")
            choose("Module", "sqli")
            until("document.querySelectorAll('table.testgrid tbody tr').length === 12")
            g = ev("[...document.querySelectorAll('table.testgrid tbody tr')].map((r) => [...r.cells].map((c) => c.innerText.replace(/\\n+/g, ' ')))")
            ok(len(g) == 12 and len(g[0]) == 2 + 5 and ev("document.querySelectorAll('td.tc-partial').length") == 0 and "false-positive lists" in text(), f"tests: code module from the case file and the row lists: {len(g)} x {len(g[0])}")
            choose("Columns", "config")
            g = ev("[...document.querySelectorAll('table.testgrid tbody tr')].map((r) => [...r.cells].map((c) => c.innerText.replace(/\\n+/g, ' ')))")
            ok(len(g[0]) == 2 + 3 and any(c in ("1/3", "2/3") for r in g for c in r[2:]) and any(c == "3/3" for r in g for c in r[2:]), f"tests: per-configuration columns show a pass rate: {g}")
            choose("Module", "scanplus")
            until("document.querySelectorAll('table.testgrid tbody tr').length === 20")
            ok(ev("document.querySelectorAll('table.testgrid tbody tr').length") == 20 and ev("document.querySelectorAll('td.tc-partial').length") == 3 and ev("document.querySelector('td.tc-partial').textContent") == "~", "tests: scanplus per-item outcomes, partial = reported but not verified")
            choose("Module", "hard")
            until("document.querySelectorAll('table.testgrid tbody tr').length === 11")
            ok(ev("document.querySelectorAll('table.testgrid tbody tr').length") == 11, "tests: hard answer fields + ATT&CK")
            ev("document.querySelector('table.testgrid td.tc .link').click()"); time.sleep(0.8)
            ok("tab=detail" in ev("location.hash") and "run=20260103-100000-0" in ev("location.hash"), f"tests: a cell opens the run detail: {ev('location.hash')}")
            t = text()
            ok("Summary scores" in t and "2 of 5 domains" not in t and "of 5 domains" in t and nofail(t), "run detail shows total and domain percentages")
            # ---------------- state survives a refresh; Details; Runs
            t = goto(base + "/#tab=compare", "!!document.querySelector('table.testgrid')")
            ok(ev("[...document.querySelectorAll('.tabbtn')].find((b) => b.getAttribute('aria-selected') === 'true').textContent") == "Tests" and ev("document.querySelector('select[aria-label=\"Module\"]').value") == "hard", "compare: tab and choices survive a refresh")
            tab("Details")
            ok("tick them on the Runs page" in text(), "details: asks for a selection when there is none")
            t = goto(base + "/#tab=compare&sel=20260101-100000-0,20260103-100000-0,20260103-100000-1,20251201-100000-0", "!!document.querySelector('.tabs')")
            tab("Details")
            d = ev("[...document.querySelectorAll('#main table tbody tr')].map((r) => [...r.cells].map((c) => c.innerText.replace(/\\n+/g, ' ')))")
            ok(d[0][0].upper().startswith("SUMMARY SCORES") and d[1][0] == "Total" and d[1][1].startswith("97.5") and d[1][3] == "" and "vs A" in d[1][2] and any(r[0] == "Module: Tool calling" for r in d)
               and any(r[0].upper().startswith("CONFIGURATION") for r in d) and any(r[0] == "Reasoning budget" and r[1] == "1024" for r in d), f"details: scores as the first group, then the unchanged table: {d[1]}")
            ok("1 of them ended in error" in text(), "details: failed run has no summary scores and is counted")
            tab("Scoreboard")
            ok("limited to the 4 selected on the Runs page" in text() and ev("document.querySelectorAll('table.scoreboard > tbody > tr:not(.sub-row)').length") == 3, f"scoreboard: a Runs-page selection pre-filters it: {text()[:400]!r}")
            t = goto(base + "/#tab=runs", "!!document.querySelector('table')")
            ok("TOTAL SCORE" in t.upper() and "4/5 domains" in t and nofail(t), "runs list shows the total with its coverage")
            # ---------------- runs on an endpoint: one configuration per thinking budget, as on the server
            sent = [{"time": f"2026-01-04T1{i}:00:00", "model": "delta", "ctx": 4096, "repeat": 1, "seed": 42, "temperature": 0.0, "profile": False, "tests": "tools", "error": "", "config_fp": "eeee5555eeee",
                     "module_status": {"tools": "ok"}, "tools_ok": n, "tools_total": 10, "tool_fails": [], "remote": True, "remote_server": "llama", "reasoning_budget": b} for i, (n, b) in enumerate(((8, 4096), (6, 4096), (2, 1024), (4, None)))]
            json.dump({"meta": {}, "rows": sent}, open(os.path.join(res, "20260104-100000.json"), "w"))
            goto(base + "/#tab=compare", "!!document.querySelector('table.scoreboard')")
            tab("Scoreboard")
            rows = ev("[...document.querySelectorAll('table.scoreboard > tbody > tr:not(.sub-row)')].map((r) => [...r.cells].map((c) => c.innerText.replace(/\\n+/g, ' ')))")
            got = sorted((r[1], r[2].split()[0], "reasoning 4096" in r[0], "reasoning 1024" in r[0]) for r in rows if r[0].startswith("[+] delta"))
            ok(got == [("1", "20.0", False, True), ("1", "40.0", False, False), ("2", "70.0", True, False)], f"scoreboard: runs with different thinking budgets are not averaged together: {got}")
            click("[...document.querySelectorAll('table.scoreboard tbody tr')].find((r) => /reasoning 4096/.test(r.innerText)).querySelector('button.sub')")
            ok(until("[...document.querySelectorAll('tr.px-row.open')].some((r) => r.dataset.key === 'delta|4096|eeee5555eeee, thinking budget 4096')"), "scoreboard: 'scorecard' opens that configuration on the Model performance page")
        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
    finally:
        edge.terminate()
        srv.shutdown(); srv.server_close()
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nCOMPARE UI TEST {'FAILED (%d)' % len(fails) if fails else 'OK'}  ({passes[0]} passed)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
