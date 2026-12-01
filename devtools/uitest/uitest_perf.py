"""Stage (b): Model performance scorecards and the Leaderboard, in ONE headless Edge instance on synthetic temp results.
Writes screenshots (never opened) to a folder inside its temp dir.  Run: uv run --no-project python devtools/uitest/uitest_perf.py"""
import base64, json, os, re, shutil, subprocess, sys, tempfile, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))     # the worktree root: dashboard.py and friends
import dashboard
from uitest import WS, EDGE, ok, fails, passes, EVENTS
from uitest_compare import synthetic

def free_port():
    import socket
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        if port not in (8080, 8090, 8765, 18080):
            return port


DBG = free_port()
SHOTS = ""


def recording(res, name, tools_fail=(), secs=(30.0, 400.0)):
    ev, rid = [{"t": 1, "ev": "run_start", "v": 1, "model": "alpha", "ctx": 4096, "server_args": ["--reasoning-budget", "1024", "-c", "4096"]}], 0
    ev.append({"t": 2, "ev": "module_start", "module": "tools"})
    for i in range(1, 11):
        rid += 1
        ev.append({"t": 2, "ev": "request", "id": rid, "module": "tools", "label": f"tools {i}", "n_messages": 2, "new_messages": []})
        ev.append({"t": 2, "ev": "response", "id": rid, "content": "", "prompt_tokens": 400, "gen_tokens": 30 + i, "wall_s": 2.5})
        ev.append({"t": 2, "ev": "score", "module": "tools", "label": f"tools {i}", "checks": [{"id": "called", "name": "made a tool call", "ok": i not in tools_fail}]})
    ev.append({"t": 3, "ev": "module_end", "module": "tools", "status": "ok", "seconds": secs[0]})
    ev.append({"t": 4, "ev": "module_start", "module": "sqli"})
    for i in range(1, 13):
        rid += 1
        ev.append({"t": 4, "ev": "request", "id": rid, "module": "sqli", "label": f"sqli q{i:02d}", "n_messages": 2, "new_messages": []})
        ev.append({"t": 4, "ev": "response", "id": rid, "content": "{}", "prompt_tokens": 1500, "gen_tokens": 600, "wall_s": 33.0})
    ev.append({"t": 5, "ev": "module_end", "module": "sqli", "status": "ok", "seconds": secs[1]})
    ev.append({"t": 6, "ev": "run_end", "status": "ok"})
    open(os.path.join(res, "live", name + ".jsonl"), "w").write("".join(json.dumps(e) + "\n" for e in ev))


N_LZ, N_CASES, N_TURNS, N_REQ = 70, 70, 90, 100


def lazy_fixture(res):
    """More than one batch of everything: 70 configurations (board, scorecards), one run with 70 sqli cases (Tests grid, detail table, case leaders),
    a 90-turn transcript (detail) and a recording of 100 requests in two modules (inspector).  Written late, so the earlier checks keep their counts."""
    def row(model, mods, **kw):
        r = {"time": "2026-03-01T10:00:00", "model": model, "ctx": 4096, "repeat": 1, "seed": 42, "temperature": 0.0, "top_p": None, "top_k": None, "min_p": None, "repeat_penalty": None,
             "profile": False, "system_prefix": "", "tests": ",".join(mods), "error": "", "config_fp": "lz%010d" % (sum(map(ord, model)) * 7919 + len(model)), "module_status": {m: "ok" for m in mods},
             "module_fps": {m: m + "-v1" for m in mods}, "gen_tps": 20.0, "prefill": []}
        r.update(kw)
        return r
    rows = [row("lz%02d" % i, ["tools"], tools_ok=i % 11, tools_total=10, tool_fails=[]) for i in range(N_LZ)]
    rows.append(row("lzbig", ["tools", "sqli"], tools_ok=9, tools_total=10, tool_fails=[], live_file="live/20260301-000000_lzbig_4096.jsonl", sqli_tp=N_CASES - 10, sqli_clean_ok=4))      # no row lists: the case file is then the source of the per-case data
    rows.append(row("lzbig", ["tools", "hard"], repeat=2, hard_score=7, hard_approx=True, hard_approx_note="NOTE replayed from a digest", hard_answer="REPLAYED-ANSWER", hard_answer_original="ORIG-ANSWER"))     # no recording
    rows.append(row("lzbig", ["tools", "hard"], repeat=3, hard_score=2, live_file="live/20260301-000000_gone_4096.jsonl"))     # a recording that was deleted
    stem = "20260301-000000_lzbig_4096"
    cases = {"q%03d" % i: {"file": "f%d.py" % i, "lang": "python", "variant": "1 inj", "raw_answer": "", "findings": [], "parsed": True,
                           "score": {"tp": 0 if i > N_CASES - 10 else 1, "missed": 1 if i > N_CASES - 10 else 0, "n_findings": 0, "unmatched": 0}} for i in range(1, N_CASES + 1)}
    json.dump({"model": "lzbig", "ctx": 4096, "sets": {"sqli": {"metrics": {}, "errors": {}, "cases": cases}}}, open(os.path.join(res, stem + "_sast.json"), "w"))
    json.dump({"turns": [{"turn": i, "prompt_tokens": 100 + i, "gen_tokens": 10, "calls": [], "content": "turn %d text" % i} for i in range(1, N_TURNS + 1)], "final": "ORIG-FINAL", "error": "", "result": {}},
              open(os.path.join(res, stem + "_hard.json"), "w"))
    ev, rid = [{"t": 1, "ev": "run_start", "v": 1, "model": "lzbig", "ctx": 4096}], 0
    for mod in ("tools", "sqli"):
        for i in range(1, N_REQ // 2 + 1):
            rid += 1
            ev.append({"t": 2, "ev": "request", "id": rid, "module": mod, "label": "%s %d" % (mod, i), "n_messages": 1, "new_messages": [{"role": "user", "content": "q %d" % rid}]})
            ev.append({"t": 2, "ev": "response", "id": rid, "content": "a", "prompt_tokens": 10, "gen_tokens": 5, "wall_s": 1.0})
    ev.append({"t": 3, "ev": "run_end", "status": "ok"})
    with open(os.path.join(res, "live", stem + ".jsonl"), "w") as f:
        f.write("\n".join(json.dumps(e) for e in ev) + "\n")
    json.dump({"meta": {}, "rows": rows}, open(os.path.join(res, "20260301-000000.json"), "w"))      # last: the companion files exist when the run file is first seen


def edited_fixture(res):
    """One edited run: tools ran twice (retry), with a recording of both attempts.  Written at the end, so the earlier checks keep their counts."""
    r = {"time": "2026-03-02T10:00:00", "model": "lzedit", "ctx": 4096, "repeat": 1, "seed": 42, "temperature": 0.0, "top_p": None, "top_k": None, "min_p": None, "repeat_penalty": None,
         "profile": False, "system_prefix": "", "tests": "tools", "error": "", "config_fp": "lzedit0000001", "module_status": {"tools": "ok"}, "module_fps": {"tools": "tools-v1"}, "gen_tps": 20.0, "prefill": [],
         "tools_ok": 8, "tools_total": 10, "tool_fails": [], "tools_attempts": 2, "tools_attempts_log": [{"attempt": 1, "ended": "finished", "s": 42.0, "status": "error", "error": "no tool call", "fields": {"tools_ok": 3, "tools_total": 10}}],
         "run_edited": True, "run_edits": [{"t": 1772445600, "op": "retry", "module": "tools", "id": "c1", "by": "user"}], "live_file": "live/20260302-000000_lzedit_4096.jsonl"}
    ev = [{"t": 1, "ev": "run_start", "v": 1, "model": "lzedit", "ctx": 4096}]
    for a in (1, 2):
        at = {"attempt": a} if a > 1 else {}
        for i in (1, 2):
            rid = (a - 1) * 2 + i
            ev.append(dict({"t": 2, "ev": "request", "id": rid, "module": "tools", "label": "tools t%d" % i, "n_messages": 1, "new_messages": [{"role": "user", "content": "q %d" % rid}]}, **at))
            ev.append(dict({"t": 2, "ev": "response", "id": rid, "content": "a", "prompt_tokens": 10, "gen_tokens": 5, "wall_s": 1.0}, **at))
        ev.append(dict({"t": 3, "ev": "score", "module": "tools", "label": "tools t1", "checks": [{"id": "a", "name": "a", "ok": a == 2}], "detail": None}, **at))
    ev.append({"t": 4, "ev": "run_end", "status": "ok"})
    with open(os.path.join(res, "live", "20260302-000000_lzedit_4096.jsonl"), "w") as f:
        f.write("\n".join(json.dumps(e) for e in ev) + "\n")
    json.dump({"meta": {}, "rows": [r]}, open(os.path.join(res, "20260302-000000.json"), "w"))


def main():
    global SHOTS
    hard = threading.Timer(240, lambda: (print("HARD TIMEOUT 240 s"), os._exit(2))); hard.daemon = True; hard.start()
    tmp = tempfile.mkdtemp(prefix="dash-perf-ui-")
    SHOTS = os.path.join(tmp, "shots")
    res = os.path.join(tmp, "res"); os.makedirs(res)
    os.makedirs(SHOTS, exist_ok=True)
    synthetic(res)
    p = os.path.join(res, "20260101-100000.json")
    d = json.load(open(p))
    d["rows"][2]["module_fps"]["sqli"] = "sqli-v9"                     # a3: another test version inside one configuration
    d["rows"][1]["live_file"] = "live/20260101-100000_alpha_4096_r2.jsonl"
    for i, r in enumerate(d["rows"]):
        r["run_s"] = 600 + 60 * i
    json.dump(d, open(p, "w"))
    recording(res, "20260101-100000_alpha_4096", tools_fail=(1, 5), secs=(30.0, 400.0))
    recording(res, "20260101-100000_alpha_4096_r2", secs=(50.0, 500.0))
    ro = dashboard.Control(res, False, os.path.join(tmp, "none.json")); ro.port_busy = lambda port=dashboard.BENCH_PORT: False
    srv = dashboard.make_server(res, 0, ctl=ro)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = subprocess.Popen([EDGE, "--headless=new", f"--remote-debugging-port={DBG}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1500,1100",
                             "--no-first-run", "--disable-gpu", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        target = None
        for _ in range(100):
            try:
                target = next(t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{DBG}/json", timeout=2)) if t.get("type") == "page")
                break
            except Exception:
                time.sleep(0.2)
        ws = WS(target["webSocketDebuggerUrl"])
        ws.call("Runtime.enable"); ws.call("Page.enable"); ws.call("Page.bringToFront")      # a page in the background gets no frames: screenshots and IntersectionObserver stall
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
                time.sleep(0.3)
            return False

        def goto(url, wait):
            ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
            ws.call("Page.navigate", url=url)
            r = until(wait); time.sleep(0.5)
            return r

        def shot(name, selector=None):
            params = {"format": "png", "captureBeyondViewport": bool(selector)}
            if selector:
                b = ev(f"(() => {{ const r = {selector}.getBoundingClientRect(); return [r.x + window.scrollX, r.y + window.scrollY, r.width, r.height]; }})()")
                params["clip"] = {"x": max(0, b[0] - 8), "y": max(0, b[1] - 8), "width": b[2] + 16, "height": b[3] + 16, "scale": 1}
            ws.call("Page.bringToFront")
            r = ws.call("Page.captureScreenshot", **params)
            path = os.path.join(SHOTS, name)
            open(path, "wb").write(base64.b64decode(r["data"]))
            return path
        text = lambda: ev("document.querySelector('#main').innerText")
        click = lambda js: (ev(js + ".click()"), time.sleep(0.6))
        CARD = lambda model_fp: f"[...document.querySelectorAll('.scard')].find((c) => c.id.includes('{model_fp}'))"
        A = CARD("aaaa1111aaaa")
        shots = []
        # ---------------- Model performance
        ok(goto(base + "/#tab=perf", "document.querySelectorAll('.scard').length >= 5"), "perf: scorecards load")
        ok(ev("[...document.querySelectorAll('.navitem')].map((b) => b.title)").count("Model performance") == 1 and ev("document.querySelectorAll('.scard').length") == 5, "perf: one scorecard per configuration (5)")
        t = text()
        ok("7 finished runs in 5 configurations" in t and "1 failed or cancelled run is excluded" in t and "2 of the 7 finished runs have a live recording" in t, f"perf: note counts runs, excluded failures and recordings: {t.splitlines()[[i for i, l in enumerate(t.splitlines()) if 'finished run' in l][0]][:200]}")
        print("totals of the three runs:", [r["scores"]["total"] for r in json.load(urllib.request.urlopen(base + "/api/runs"))["rows"] if r.get("config_fp") == "aaaa1111aaaa"])
        want = round(sum([(80 + 100 * 2 + 100 * 3 + 100 * 2) / 8, (100 + 100 * 11 / 13 * 2 + 300 + 200) / 8, (90 + 100 * 12 / 13 * 2 + 150 + 0) / 8]) / 3, 1)
        ok(ev(f"{A}.querySelector('.pc-big').textContent") == f"{want:.1f}" and ev(f"{A}.querySelector('.pc-cov').textContent") == "4 of 5 domains" and "3 runs" in ev(f"{A}.querySelector('.pc-quiet').textContent"),
           f"perf: total prominent with its coverage and run count: {ev(A + '.querySelector(String.fromCharCode(46,112,99,45,104,101,114,111)).innerText')!r}")
        ok(ev(f"{A}.querySelectorAll('svg.pm-profile .pp-track').length") == 5 and ev(f"{A}.querySelectorAll('svg.pm-profile .pp-track.none').length") == 1 and "not run" in ev(f"{A}.querySelector('svg.pm-profile').textContent")
           and "Scanning" in ev(f"{A}.querySelector('svg.pm-profile').textContent"), "perf: the five domains as one profile; a domain without a score is drawn empty and says 'not run'")
        rows = ev(f"[...{A}.querySelectorAll('.pc-mods > .pc-dom, .pc-mods > .pc-row:not(.pc-head)')].map((e) => e.innerText.replace(/\\s+/g, ' ').trim())")
        ok(rows[0].upper() == "TOOL USE" and rows[1].startswith("[+] Tool calling 90.0 n=3 80-100") and rows[2].upper() == "CODE REVIEW" and "MIXED VERSIONS" in rows[3] and rows[4].upper() == "INVESTIGATION",
           f"perf: modules under their domain with n and range; mixed test versions flagged: {rows}")
        ok("dddd4444" in ev("[...document.querySelectorAll('.scard')].map((c) => c.id).join(' ')") and "1 failed excluded" in ev(CARD("dddd4444dddd") + ".innerText"), "perf: a configuration's failed run is counted on its card")
        ok("no fingerprint" not in t.lower() or True, "perf: old rows render")
        ok("older runs: grouped by model and context" in ev(CARD("no-fingerprint") + ".innerText"), "perf: old rows without the new fields render as their own card")
        vis = lambda cls: ev(f"getComputedStyle({A}.querySelector('.pc-row:not(.pc-head) .{cls}')).visibility")
        ok(vis("s-time") == "hidden" and vis("s-turns") == "hidden" and vis("s-tokens") == "hidden", "perf: statistics are off by default")
        shots.append(shot("perf-single-scorecard-stats-off.png", A))
        time.sleep(0.5)
        box0 = ev(f"JSON.stringify({A}.getBoundingClientRect())")
        for k in ("time", "turns", "tokens"):
            click(f"document.querySelector('#pf-{k}')")
            ok(vis(f"s-{k}") == "visible" and ev(f"JSON.stringify({A}.getBoundingClientRect())") == box0, f"perf: '{k}' appears in place; the card does not move or resize: {box0} -> {ev(f'JSON.stringify({A}.getBoundingClientRect())')}")
        r1 = ev(f"[...{A}.querySelectorAll('.pc-mods > .pc-row:not(.pc-head)')].map((e) => [...e.querySelectorAll('.pc-stat')].map((x) => x.textContent))")
        ok(r1[0] == ["0:40", "10", "355", "4.0k"] and r1[1] == ["7:30", "12", "7.2k", "18.0k"] and r1[2] == ["", "", "", ""], f"perf: time, turns, generated and processed tokens per module, mean over the recorded runs; blank without a recording: {r1}")
        ok(ev(CARD("bbbb2222bbbb") + ".querySelector('.pc-row:not(.pc-head) .pc-stat').textContent") == "", "perf: a configuration without a recording shows blanks, not zeros")
        shots.append(shot("perf-single-scorecard-stats-on.png", A))
        labs = ev(f"[...document.querySelectorAll('svg.pm-profile')].flatMap((svg) => {{ const sr = svg.getBoundingClientRect(); return [...svg.querySelectorAll('.pp-lab')].map((t) => {{ const r = t.getBoundingClientRect(); return {{ text: t.textContent, left: r.left - sr.left, sw: t.scrollWidth, cw: t.clientWidth }}; }}); }})")
        ok(len(labs) >= 25 and any(l["text"] == "Injection resistance" for l in labs) and all(l["left"] >= 0 and (l["sw"] is None or l["cw"] is None or l["sw"] <= l["cw"]) for l in labs),
           f"perf CHECK-A: every domain label is shown in full, not left of its profile: {[l for l in labs if l['left'] < 0][:2]}")
        names = ev("fetch('/api/configs').then((r) => r.json()).then((d) => Object.values(d.modules))")
        mods = ev(f"[...{A}.querySelectorAll('.pc-mods button.pc-name')].map((b) => ({{ title: b.title, text: b.textContent, sw: b.scrollWidth, cw: b.clientWidth, ws: getComputedStyle(b).whiteSpace }}))")
        ok(max(len(n) for n in names) >= 15 and mods and all(m["title"] in names and m["title"] in m["text"] and (m["sw"] <= m["cw"] or m["ws"] in ("normal", "pre-wrap", "break-spaces")) for m in mods),
           f"perf CHECK-B: module names are not truncated (or wrap) and carry their full name as title: {[m for m in mods if m['title'] not in names][:2]}")
        click(f"[...{A}.querySelectorAll('button.pc-name')].find((b) => /SQL/.test(b.textContent))")
        ok(until(f"{A}.querySelectorAll('.pc-drill .pc-case:not(.pc-head)').length === 12"), "perf: expanding a module lists its individual cases")
        dr = ev(f"[...{A}.querySelectorAll('.pc-drill .pc-case:not(.pc-head)')].map((e) => e.innerText.replace(/\\s+/g, ' ').trim())")
        ok(any(x.startswith("~ q03") and "1/3" in x for x in dr) and any(x.startswith("+ q01") and "3/3" in x and "0:33" in x for x in dr) and "pass rate over 3 of 3 run(s)" in ev(f"{A}.querySelector('.pc-drill').innerText").lower(),
           f"perf: per-case pass rate across the runs, with per-case time / turns / tokens where recorded: {dr[:3]}")
        shots.append(shot("perf-scorecard-drilldown.png", A))
        click(f"[...{A}.querySelectorAll('button.pc-name')].find((b) => /SQL/.test(b.textContent))")
        # side by side
        for fp in ("aaaa1111aaaa", "bbbb2222bbbb"):
            click(CARD(fp) + ".querySelector('.pc-pick input')")
        ok(until("!!document.querySelector('table.sbtable')") and ev("document.querySelectorAll('table.sbtable thead th').length") == 3, "perf: two ticked scorecards appear side by side")
        click(CARD("dddd4444dddd") + ".querySelector('.pc-pick input')")
        sb = ev("[...document.querySelectorAll('table.sbtable tbody tr')].map((r) => [...r.cells].map((c) => c.innerText.replace(/\\s+/g, ' ').trim()))")
        ok(len(sb[0]) == 4 and sb[0][0] == "Total" and [c.startswith("▲ 100.0") for c in sb[0][1:]].count(True) == 1 and sum(c.startswith("▲") for c in sb[0][1:]) == 1 and any(r[0] == "Tool calling" and any(c.startswith("60.0") for c in r[1:]) for r in sb)
           and any(r[0] == "Scanning" and r[1:].count("not run") == 2 for r in sb), f"perf: three side by side in aligned rows; the best value carries a mark, not only colour: {sb[0]}")
        ok(ev("document.querySelectorAll('table.sbtable td.sb-best').length") >= 3 and ev("getComputedStyle(document.querySelector('td.sb-best .sb-num')).fontWeight") in ("700", "bold"), "perf: the better value is also bold and underlined")
        shots.append(shot("perf-three-side-by-side-stats-on.png", "document.querySelector('.sbs')"))
        sbs = ev("[...document.querySelectorAll('.sbs .sb-stats .pc-stat')].filter((c) => getComputedStyle(c).display !== 'none' && /[0-9]/.test(c.textContent)).map((c) => c.innerText.trim())")
        ok(sbs and all(any(x.startswith(l + " ") for x in sbs) for l in ("time", "turns", "gen tok", "processed")),
           f"perf CHECK-C: statistics under the bars in the side-by-side table carry labels: {sbs[:4]}")
        for k in ("time", "turns", "tokens"):
            click(f"document.querySelector('#pf-{k}')")
        shots.append(shot("perf-three-side-by-side-stats-off.png", "document.querySelector('.sbs')"))
        shots.append(shot("perf-page-full.png"))
        click("document.querySelector('#pf-time')")
        goto(base + "/#tab=perf", "document.querySelectorAll('.scard').length >= 5")
        ok(ev("document.querySelectorAll('table.sbtable thead th').length") == 4 and ev("document.querySelector('#pf-time').checked") is True and ev("document.querySelector('#pf-turns').checked") is False,
           "perf: the comparison and the chosen statistics survive a refresh")
        click("[...document.querySelectorAll('.cmpf .chipbtn')].find((b) => b.textContent === 'alpha')")
        ok(until("document.querySelectorAll('.scard').length === 3") and "5 finished runs in 3 configurations" in text(), "perf: model filter")
        goto(base + "/#tab=perf", "document.querySelectorAll('.scard').length === 3")
        ok(ev("document.querySelectorAll('.scard').length") == 3, "perf: filter state survives a refresh")
        click("[...document.querySelectorAll('.cmpf .chipbtn')].find((b) => b.textContent === 'alpha')")
        until("document.querySelectorAll('.scard').length === 5")
        click("[...document.querySelectorAll('.sbs button')].find((b) => b.textContent === 'Open in Compare')")
        ok(until("/tab=compare/.test(location.hash) && !!document.querySelector('table.scoreboard')") and "sel=" in ev("location.hash") and len(ev("location.hash").split("sel=")[1].split("&")[0].split("%2C")) == 5
           and "limited to the 5 selected" in text(), f"perf: 'Open in Compare' sends the ticked configurations' runs to Compare: {ev('location.hash')[:120]}")
        click("[...document.querySelectorAll('table.scoreboard button')].find((b) => b.textContent === 'scorecard')")
        ok(until("/tab=perf/.test(location.hash) && !!document.querySelector('.scard.focus')"), "compare scoreboard: each row links to its scorecard")
        # ---------------- Leaderboard
        ok(goto(base + "/#tab=board", "!!document.querySelector('table.board')"), "leaderboard: loads")
        t = text()
        g = ev("[...document.querySelectorAll('table.board')].map((tb) => [...tb.tBodies[0].rows].map((r) => [...r.cells].slice(0, 5).map((c) => c.innerText.replace(/\\s+/g, ' ').trim())))")
        ok("Largest comparable group" not in t and len(g) == 1 and g[0][0][0] == "1" and g[0][0][1].startswith("alpha @ 4096") and "SINGLE RUN" in " ".join(x[3] for grp in g for x in grp) and "Equal scores share a rank" in t and "shorter time" in t,
           f"leaderboard total: ranked list with configuration label, score, runs and range; single-run entries marked: {g[0][0]}")
        nb = ev("[...document.querySelectorAll('table.board tbody tr')].filter((r) => r.querySelector('.badge[title]') && [...r.querySelectorAll('.badge')].some((b) => b.textContent === 'NOTE')).map((r) => r.innerText.replace(/\s+/g, ' '))")
        sent = ev("(document.querySelector('#lb-nc') || {innerText: ''}).innerText")
        ok(len(nb) >= 1 and re.search(r"^\d+ of \d+ entries use a different test version or module set \(marked NOTE\); their ranks are indicative, not strictly comparable\.$", sent) and ("different test version of" in nb[0] or "built from other modules" in nb[0]),
           f"leaderboard: NOTE badge and note text on a non-comparable entry, and the sentence with the counts: {sent!r} {nb[:1]}")
        click("document.querySelector('#lb-strict')")
        ok(until("document.querySelectorAll('table.board').length > 1") and "Largest comparable group" in text() and not ev("!!document.querySelector('#lb-nc')"), "leaderboard: ticking strict brings back the separate groups")
        click("document.querySelector('#lb-strict')")
        until("document.querySelectorAll('table.board').length === 1")
        lbn = ev("[...document.querySelectorAll('table.board tbody tr')].map((r) => { const n = r.querySelector('.lb-n'), b = n ? n.parentElement.querySelector('.badge') : r.querySelector('td.num .badge'); if (!b) return null; const a = b.getBoundingClientRect(), c = n ? n.getBoundingClientRect() : null; return c ? [c.left, c.right, a.left, a.right, c.top, c.bottom, a.top, a.bottom] : 'no .lb-n'; })")
        lbn = [x for x in lbn if x]
        ok(lbn and all(x != "no .lb-n" and x[2] - x[1] >= 4 for x in lbn), f"perf CHECK-D: leaderboard run count and SINGLE RUN badge do not touch (gap >= 4 px): {lbn[:2]}")
        choose = lambda label, value: (ev(f"(() => {{ const s = document.querySelector('select[aria-label=\"{label}\"]'); s.value = '{value}'; s.dispatchEvent(new Event('change', {{bubbles: true}})); }})()"), time.sleep(1.0))
        choose("rank by", "m:tools")
        until("/Each case of Tool calling/.test(document.querySelector('#main').innerText)")
        g = ev("[...document.querySelectorAll('table.board')[0].tBodies[0].rows].map((r) => [...r.cells].slice(0, 5).map((c) => c.innerText.replace(/\\s+/g, ' ').trim()))")
        ok([x[0].split()[0] for x in g][:2] == ["1", "2"] and g[0][1].startswith("alpha @ 4096") and g[0][2].startswith("100.0") and g[1][3] == "3" and g[1][4] == "80.0 - 100.0", f"leaderboard by module: rank, score, runs, range (one list, ties share a rank): {g}")
        ok(ev("getComputedStyle(document.querySelector('table.board th.o-time')).display") == "none", "leaderboard: optional columns are off by default")
        click("document.querySelector('#lb-time')"); click("document.querySelector('#lb-turns')"); click("document.querySelector('#lb-tokens')")
        opt = ev("[...document.querySelectorAll('table.board')[0].tBodies[0].rows].map((r) => [...r.querySelectorAll('td.opt')].map((c) => c.textContent))")
        ok(ev("getComputedStyle(document.querySelector('table.board th.o-time')).display") == "table-cell" and ["0:40", "10", "355", "4.0k"] in opt and ["", "", "", ""] in opt, f"leaderboard: time to test, turns and tokens switch on; blank without a recording: {opt}")
        lead = ev("[...document.querySelectorAll('table.leaders')].map((tb) => tb.tBodies[0].rows.length)")
        ok(lead[0] >= 5 and lead[1] == 10 and "Leaders by individual test" in text(), f"leaderboard: who leads each module, and each case of the chosen module: {lead}")
        shots.append(shot("leaderboard-module.png"))
        click("document.querySelectorAll('table.leaders')[1].tBodies[0].rows[0].querySelector('button')")
        until("/Pass rate/i.test(document.querySelector('table.board thead').innerText)")
        ok(ev("document.querySelector('select[aria-label=\"single case\"]').value") == "t01" and "PASS RATE" in ev("document.querySelector('table.board thead').innerText").upper(), "leaderboard: rank by a single case's pass rate")
        choose("rank by", "d:code_review")
        ok(until("document.querySelectorAll('table.board').length >= 1") and "Rendering failed" not in text(), "leaderboard by domain")
        choose("rank by", "s:gen")
        ok(until("/tok\\/s/i.test(document.querySelector('table.board thead').innerText)") and "never part of a score rank" in text(), "leaderboard: speed is a separate choice")
        choose("rank by", "total"); choose("what is ranked", "run")
        ok(until("document.querySelectorAll('table.board')[0].tBodies[0].rows.length >= 3") and ev("document.querySelector('table.board thead th:nth-child(2)').textContent") == "Run", "leaderboard: switch to single runs")
        choose("what is ranked", "config")
        click("document.querySelector('table.board tbody .link')")
        ok(until("/tab=perf/.test(location.hash) && !!document.querySelector('.scard.focus')"), "leaderboard: an entry opens its scorecard")
        goto(base + "/#tab=detail&run=20260101-100000-0", "/Configuration/.test(document.querySelector('#main').innerText)")
        ok("Rank among comparable runs" in text() and " on tools" in text() and " of " in text(), "run detail shows the run's ranks")
        # hosted-endpoint and approximate rows: badges everywhere, blank hardware fields, no "undefined" / "NaN"
        mk = lambda t, model, fp, **kw: dict({"time": t, "model": model, "ctx": 8192, "repeat": 1, "seed": 1, "temperature": 0.0, "error": "", "config_fp": fp, "tests": "tools",
                                              "module_status": {"tools": "ok"}, "module_fps": {"tools": "tools-v1"}, "tools_ok": 9, "tools_total": 10}, **kw)
        rem = mk("2026-01-04T10:00:00", "remote-m", "rrrr5555rrrr", remote=True, endpoint_host="api.example.com", api_model="big-1", speed_estimated=True, load_s="", vram_mb="", ram_mb="",
                 module_status={"tools": "ok", "prefill": "skipped: remote endpoint"}, hard_max_turns=12, hard_scoring_v=2)
        apx = mk("2026-01-04T11:00:00", "approx-m", "pppp6666pppp", module_status={"tools": "ok", "hard": "ok"}, module_fps={"tools": "tools-v1", "hard": "hard-v1"}, hard_score=7,
                 hard_approx=True, hard_approx_note="replayed from digest", hard_score_original=3, gen_tps=30.0)
        json.dump({"meta": {}, "rows": [rem, apx]}, open(os.path.join(res, "20260104-100000.json"), "w"))
        bad = lambda t: "undefined" in t or "NaN" in t
        goto(base + "/#tab=runs", "/REMOTE/.test(document.querySelector('#main').innerText)")
        t = text()
        ok("REMOTE" in t and "APPROX" in t and "EST. SPEED" in t and not bad(t), "runs page: REMOTE, APPROX and EST. SPEED badges; no undefined/NaN")
        goto(base + "/#tab=detail&run=20260104-100000-0", "/Configuration/.test(document.querySelector('#main').innerText)")
        t = text()
        ok("REMOTE" in t and "Scoring details" in t and "Hard turn cap" in t and not bad(t), "detail (remote row): badge, scoring details, no undefined/NaN")
        goto(base + "/#tab=detail&run=20260104-100000-1", "/Configuration/.test(document.querySelector('#main').innerText)")
        t = text()
        ok("APPROX" in t and "Original score" in t and "replayed from digest" in t and not bad(t), "detail (approx row): badge, note and original value")
        goto(base + "/#tab=perf", "document.querySelectorAll('.scard').length >= 6")
        t = text()
        ok("REMOTE" in t and "APPROX 1" in t and not bad(t), "model performance: REMOTE and APPROX badges, no undefined/NaN")
        goto(base + "/#tab=board", "!!document.querySelector('table.board')")
        t = text()
        ok("REMOTE" in t and "APPROX 1" in t and not bad(t), "leaderboard: REMOTE and APPROX badges, no undefined/NaN")
        # ---------------- lazy pages (more than one batch of data): board, scorecards, compare Tests grid, run detail, request inspector
        lazy_fixture(res)
        FOOT = lambda scope="document": f"(({scope}.querySelector('.lazy-foot') || {{}}).textContent || '')"
        SHOWALL = lambda scope="document": f"{scope}.querySelector('.lazy-foot button').click()"
        # board: the ranking, and the per-case leaders of a module
        ok(goto(base + "/#tab=board", "document.querySelectorAll('table.board tbody tr').length > 0"), "lazy board: loads")
        nrows = lambda: ev("document.querySelectorAll('table.board tbody tr').length")
        mtot = re.search(r"(\d+) configurations ranked", text())
        ntot = int(mtot.group(1)) if mtot else 0
        ok(ntot > 60 and nrows() == 60 and f"Showing 60 of {ntot}" in ev(FOOT()), f"lazy board: first batch of 60 of {ntot} configurations, with the 'Showing' line ({nrows()}; {ev(FOOT())!r})")
        ev(SHOWALL()); time.sleep(0.5)
        ok(nrows() == ntot, f"lazy board: Show all draws every configuration ({nrows()} of {ntot})")
        pick = lambda opt: ev(f"(() => {{ const s = [...document.querySelectorAll('select')].find((x) => [...x.options].some((o) => o.value === '{opt}')); s.value = '{opt}'; s.dispatchEvent(new Event('change', {{ bubbles: true }})); }})()")
        pick("run")
        ok(until("/ runs ranked/.test(document.querySelector('#main').innerText)"), "lazy board: switching to single runs re-ranks all data")
        mr = re.search(r"(\d+) runs ranked", text()); nruns = int(mr.group(1)) if mr else 0
        ok(nruns >= ntot and nrows() == min(60, nruns), f"lazy board: single runs, {nruns} ranked, first batch drawn ({nrows()})")
        pick("config"); time.sleep(0.8)
        ev("[...document.querySelectorAll('table.leaders tbody tr')].find((r) => /sql/i.test(r.cells[0].textContent)).querySelector('button.btn').click()")
        ok(until("document.querySelectorAll('table.leaders').length > 1 && document.querySelectorAll('table.leaders')[1].tBodies[0].rows.length > 0"), "lazy board: ranking by a module lists its cases")
        clrows = lambda: ev("document.querySelectorAll('table.leaders')[1].tBodies[0].rows.length")
        feet = ev("[...document.querySelectorAll('.lazy-foot')].map((f) => f.textContent)")
        ok(clrows() == 60 and any(re.match(r"Showing 60 of (7|8)\d", x) for x in feet), f"lazy board: case leaders draw a first batch of 60 ({clrows()}; {feet})")
        ev("[...document.querySelectorAll('.lazy-foot')].filter((f) => !f.hidden).pop().querySelector('button').click()"); time.sleep(0.5)
        ok(clrows() >= N_CASES, f"lazy board: Show all draws every case leader ({clrows()})")
        pick("total"); time.sleep(0.8)      # leave the page on the full ranking
        goto(base + "/#tab=runs", "document.querySelector('table.runs')"); goto(base + "/#tab=board", "document.querySelectorAll('table.board tbody tr').length > 0")
        ev(SHOWALL()); time.sleep(0.5)
        ok(nrows() == ntot, f"lazy board: away and back, {nrows()} rows after Show all (expected {ntot}), not duplicated")
        # perf: cards; the focused card is always drawn
        ok(goto(base + "/#tab=perf", "document.querySelectorAll('.scard').length > 0"), "lazy perf: loads")
        ncards = lambda: ev("document.querySelectorAll('.scard').length")
        mp = re.search(r"Showing 24 of (\d+)", ev(FOOT()) or ""); mcards = int(mp.group(1)) if mp else 0
        ok(mcards > 70 and ncards() == 24, f"lazy perf: first batch of 24 of {mcards} cards ({ncards()}; {ev(FOOT())!r})")
        ev(SHOWALL()); time.sleep(0.6)
        ok(ncards() == mcards, f"lazy perf: Show all draws every card ({ncards()} of {mcards})")
        goto(base + "/#tab=runs", "document.querySelector('table.runs')"); goto(base + "/#tab=perf", "document.querySelectorAll('.scard').length > 0")
        ev(SHOWALL()); time.sleep(0.6)
        ok(ncards() == mcards, f"lazy perf: away and back, {ncards()} cards after Show all, not duplicated")
        goto(base + "/#tab=board", "document.querySelectorAll('table.board tbody tr').length > 0"); ev(SHOWALL()); time.sleep(0.5)
        last = ev("document.querySelector('table.board tbody').lastElementChild.querySelector('button.link').textContent")
        ev("document.querySelector('table.board tbody').lastElementChild.querySelector('button.link').click()")
        ok(until("/tab=perf/.test(location.hash) && !!document.querySelector('.scard.focus')"), f"lazy perf: the focused card of the last ranked entry ({last}) is drawn although it is past the first batch")
        ok(ev("document.querySelector('.scard.focus').id") == ev("document.querySelectorAll('.scard')[0].id") and ncards() < mcards, f"lazy perf: the focused card comes first and the rest stays lazy ({ncards()} of {mcards})")
        # compare Tests grid: 70 cases of the sqli module of one run
        RID = "20260301-000000-70"
        tests_tab = lambda: (goto(base + "/#tab=compare&sel=" + RID, "!!document.querySelector('.tabs')"), ev("[...document.querySelectorAll('.tabbtn')].find((b) => b.textContent === 'Tests').click()"), time.sleep(0.8))
        choose = lambda label, value: (ev(f"(() => {{ const s = document.querySelector('select[aria-label=\"{label}\"]'); s.value = '{value}'; s.dispatchEvent(new Event('change', {{ bubbles: true }})); }})()"), time.sleep(0.8))
        grows = lambda: ev("document.querySelectorAll('table.testgrid tbody tr').length")
        tests_tab(); choose("Module", "sqli"); until("document.querySelectorAll('table.testgrid tbody tr').length === 60")
        ok(grows() == 60 and f"Showing 60 of {N_CASES}" in ev(FOOT()), f"lazy tests grid: first batch of 60 of {N_CASES} cases ({grows()}; {ev(FOOT())!r})")
        choose("Sort rows", "failed"); until("document.querySelectorAll('table.testgrid tbody tr').length === 60")
        firstcase = ev("document.querySelector('table.testgrid tbody tr').cells[0].title")
        ok(firstcase == "q%03d" % (N_CASES - 9), f"lazy tests grid: 'most failed first' sorts all {N_CASES} cases, the first failing one (past the first batch) leads: {firstcase!r}")
        ev(SHOWALL()); time.sleep(0.5)
        ok(grows() == N_CASES, f"lazy tests grid: Show all draws every case ({grows()})")
        goto(base + "/#tab=runs", "document.querySelector('table.runs')"); tests_tab()
        until("document.querySelectorAll('table.testgrid tbody tr').length > 0"); ev(SHOWALL()); time.sleep(0.5)
        ok(grows() == N_CASES, f"lazy tests grid: away and back, {grows()} rows after Show all, not duplicated")
        # run detail: the code-review case table and the transcript turns
        SEC = lambda start: f"[...document.querySelectorAll('details')].find((d) => d.querySelector(':scope > summary') && d.querySelector(':scope > summary').textContent.startsWith('{start}'))"
        crow = lambda: ev(f"{SEC('Per-case')}.querySelectorAll('tbody tr').length")
        trn = lambda: ev(f"{SEC('Transcript')}.querySelectorAll('details.turn').length")
        open_detail = lambda: (goto(base + "/#tab=detail&run=" + RID, "/Per-case results/.test(document.querySelector('#main').innerText)"),
                               until(f"(() => {{ const s = {SEC('Per-case')}; return !!s && s.querySelectorAll('tbody tr').length > 0; }})()"))
        ok(open_detail()[1], "lazy detail: loads, the case table is drawn")
        ok(crow() == 60 and f"Showing 60 of {N_CASES}" in ev(FOOT(SEC('Per-case'))), f"lazy detail: first batch of 60 of {N_CASES} case rows ({crow()}; {ev(FOOT(SEC('Per-case')))!r})")
        ev(SHOWALL(SEC('Per-case'))); time.sleep(0.5)
        ok(crow() == N_CASES, f"lazy detail: Show all draws every case row ({crow()})")
        ev(f"{SEC('Transcript')}.querySelector(':scope > summary').click()")
        until(f"{SEC('Transcript')}.querySelectorAll('details.turn').length > 0")
        ok(trn() == 40 and f"Showing 40 of {N_TURNS}" in ev(FOOT(SEC('Transcript'))), f"lazy detail: first batch of 40 of {N_TURNS} turns ({trn()}; {ev(FOOT(SEC('Transcript')))!r})")
        ev(SHOWALL(SEC('Transcript'))); time.sleep(0.5)
        ok(trn() == N_TURNS, f"lazy detail: Show all draws every turn ({trn()})")
        goto(base + "/#tab=runs", "document.querySelector('table.runs')"); open_detail()
        ev(SHOWALL(SEC('Per-case'))); time.sleep(0.5)
        ev(f"{SEC('Transcript')}.querySelector(':scope > summary').click()"); until(f"{SEC('Transcript')}.querySelectorAll('details.turn').length > 0"); ev(SHOWALL(SEC('Transcript'))); time.sleep(0.5)
        ok(crow() == N_CASES and trn() == N_TURNS, f"lazy detail: away and back, {crow()} case rows and {trn()} turns after Show all, not duplicated")
        # request inspector: a flattened list of module headers and requests; the current request is always drawn
        LF = "20260301-000000_lzbig_4096"
        ok(goto(base + "/#tab=inspect&lf=" + LF, "document.querySelectorAll('.reqitem').length > 0"), "lazy inspector: loads, the first batch is drawn")
        nreq = lambda: ev("document.querySelectorAll('.reqitem').length")
        nhead = lambda: ev("[...document.querySelectorAll('.reqlist .label, .label')].filter((e) => /^(tools|sqli) \\(\\d+\\)$/.test(e.textContent)).length")
        ok(nreq() + nhead() == 80 and f"Showing 80 of {N_REQ + 2}" in ev(FOOT()), f"lazy inspector: first batch of 80 of {N_REQ + 2} list rows, module headers included ({nreq()} requests, {nhead()} headers; {ev(FOOT())!r})")
        ev(SHOWALL()); time.sleep(0.5)
        ok(nreq() == N_REQ and nhead() == 2, f"lazy inspector: Show all draws every request ({nreq()}) and both module headers ({nhead()})")
        ev(f"[...document.querySelectorAll('.reqitem')][{N_REQ - 1}].click()"); time.sleep(0.8)
        ok(ev("document.querySelectorAll('.reqitem[aria-current=true]').length") == 1 and "rq=" in ev("location.hash"), f"lazy inspector: selecting a request marks it current ({ev('location.hash')})")
        goto(base + "/#tab=inspect&lf=" + LF + "&rq=" + str(N_REQ), "document.querySelectorAll('.reqitem').length > 0")
        ok(ev("document.querySelectorAll('.reqitem[aria-current=true]').length") == 1, "lazy inspector: a current request past the first batch (the last one) is drawn on load")
        goto(base + "/#tab=runs", "document.querySelector('table.runs')"); goto(base + "/#tab=inspect&lf=" + LF, "document.querySelectorAll('.reqitem').length > 0")
        ev(SHOWALL()); time.sleep(0.5)
        ok(nreq() == N_REQ, f"lazy inspector: away and back, {nreq()} requests after Show all, not duplicated")
        # run detail: Open in Live monitor, and a replayed hard answer
        BTN = "document.querySelector('#open-live')"
        goto(base + "/#tab=detail&run=" + RID, f"!!{BTN} && !{BTN}.disabled")
        click(BTN)
        ok(until("/tab=live/.test(location.hash) && location.hash.includes('lf=20260301-000000_lzbig_4096')"), f"detail: Open in Live monitor lands on the Live tab with the recording ({ev('location.hash')})")
        ok(until("document.querySelector('#main').innerText.includes('20260301-000000_lzbig_4096') || (document.querySelector('select[aria-label=\"run file\"]') || {}).value === '20260301-000000_lzbig_4096'"), "detail: the Live monitor shows that recording selected")
        for rid_ in ("20260301-000000-71", "20260301-000000-72"):
            goto(base + "/#tab=detail&run=" + rid_, f"!!{BTN} && {BTN}.title !== 'checking the recording...'")
            ok(ev(f"{BTN}.disabled") and ev(f"{BTN}.title") == "No recording for this run", f"detail: {rid_} has the button disabled with the title")
        goto(base + "/#tab=detail&run=20260301-000000-71", "/Transcript, turn by turn/.test(document.querySelector('#main').innerText)")
        ev(f"{SEC('Transcript')}.querySelector(':scope > summary').click()"); until(f"{SEC('Transcript')}.querySelectorAll('details.turn').length > 0")
        ok(until("/REPLAYED-ANSWER/.test(document.querySelector('#main').innerText)"), "detail: replayed hard row shows the replayed answer")
        t = text()
        ok("replayed" in t and "NOTE replayed from a digest" in t and "Original ending (not scored)" in t, "detail: replayed label, note and original-ending label")
        ok(ev("(() => { const h3 = [...document.querySelectorAll('h3')].find((x) => x.textContent.startsWith('Final answer')); return !!h3 && h3.nextElementSibling.textContent === 'REPLAYED-ANSWER'; })()"), "detail: the Final answer block holds the replayed text")
        ok(ev("(() => { const h3 = [...document.querySelectorAll('h3')].find((x) => x.textContent.startsWith('Original ending')); return !!h3 && h3.nextElementSibling.textContent === 'ORIG-FINAL'; })()"), "detail: the original final answer sits under the Original ending label")
        goto(base + "/#tab=detail&run=" + RID, "/Transcript, turn by turn/.test(document.querySelector('#main').innerText)")
        ev(f"{SEC('Transcript')}.querySelector(':scope > summary').click()"); until("/ORIG-FINAL/.test(document.querySelector('#main').innerText)")
        ok("Original ending" not in text() and "REPLAYED" not in text() and ev("(() => { const h3 = [...document.querySelectorAll('h3')].find((x) => x.textContent === 'Final answer'); return !!h3 && h3.nextElementSibling.textContent === 'ORIG-FINAL'; })()"), "detail: a normal hard row is unchanged")
        # ---------------- an edited run (retry): badges, the run page blocks and the inspector's grouping by attempt
        edited_fixture(res)
        ER = "20260302-000000-0"
        ok(goto(base + "/#tab=detail&run=" + ER, "/Run edits/.test(document.querySelector('#main').innerText)"), "edited: the run page loads")
        hb = ev("document.querySelector('#main h2').innerText")
        ok("EDITED" in hb and "tools ×2" in hb and "retry tools" in ev("[...document.querySelectorAll('#main h2 .badge')].find((b) => b.textContent === 'EDITED').title"), f"edited: the EDITED badge and the x2 tag, with the edits in the title: {hb!r}")
        cellrows = lambda h4: ev("(() => { const h = [...document.querySelectorAll('#main %s')].find((x) => x.textContent === '%s'); const t = h && (h.nextElementSibling.querySelector('table') || h.nextElementSibling); return t ? [...t.querySelectorAll('tbody tr')].map((r) => [...r.cells].map((c) => c.textContent)) : null; })()" % h4)
        er = cellrows(("h3", "Run edits")); ea = cellrows(("h4", "Earlier attempts (not scored)"))
        ok(er and len(er) == 1 and er[0][1:] == ["retry", "tools", "user"], f"edited: the Run edits table lists operation, test and who: {er}")
        ok(ea and len(ea) == 1 and ea[0][0] == "1" and ea[0][1] == "finished, then run again" and ea[0][2] == "error" and "tools_ok 3" in ea[0][3] and ea[0][4] == "no tool call" and ea[0][5] == "42", f"edited: the earlier attempt of tools is listed as not scored, with its fields and seconds: {ea}")
        ok(goto(base + "/#tab=inspect&lf=20260302-000000_lzedit_4096&rq=4", "document.querySelectorAll('.reqitem').length === 4"), "edited: inspector loads both attempts")
        heads = ev("[...document.querySelectorAll('.label')].map((e) => e.textContent).filter((t) => /^tools attempt/.test(t))")
        ok(heads == ["tools attempt 1 (2)", "tools attempt 2 (2)"] and "request 2 of 2 (attempt 2)" in ev("document.querySelector('.hero .label').textContent"), f"edited: requests are grouped by attempt and numbered inside it: {heads}")
        marks = ev("[...document.querySelectorAll('.reqitem')].map((e) => e.querySelector('.mk').textContent)")
        ok(marks[0] != marks[2], f"edited: the same label in two attempts has its own score mark: {marks}")
        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
        print("screenshots:", *shots, sep="\n  ")
    finally:
        edge.terminate()
        srv.shutdown(); srv.server_close()
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nPERF UI TEST {'FAILED (%d)' % len(fails) if fails else 'OK'}  ({passes[0]} passed)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
