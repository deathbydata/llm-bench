"""Engine self-tests: lenient.py (moved from lenient.py)."""
import _engine
import lenient as ln
import json
import sast_cases
import sys


# ----------------------------------------------------------------- self-test

def selftest():
    import os, shutil, tempfile
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    # the three real formats
    v = ln.loads('```json {"name": "list_logs", "arguments": {"host": "web01"}} ```')
    chk("lenient.fence.call", v == {"name": "list_logs", "arguments": {"host": "web01"}}, f"fenced text tool call parses: {v}")
    v = ln.loads('Call:\n```json\n{"name": "list_hosts", "arguments": {}}\n```\nThen use {host} from the result.')
    chk("lenient.fence.prose", v == {"name": "list_hosts", "arguments": {}}, f"code fence wins over braces in the prose after it: {v}")
    v = ln.loads("Final answer:\n{'attacker_ip': '10.0.0.5', 'initial_host': 'web01', 'done': True, 'x': None}")
    chk("lenient.dict.parse", v == {"attacker_ip": "10.0.0.5", "initial_host": "web01", "done": True, "x": None}, f"python dict parses: {v}")
    bad = '{"findings":[{"cwe":"CWE-89","line":45,"description":"a } in text","source":"min_stock"}}]'
    v = ln.loads(bad)
    chk("lenient.repair.brackets", v == {"findings": [{"cwe": "CWE-89", "line": 45, "description": "a } in text", "source": "min_stock"}]}, f"mismatched brackets repaired: {v}")
    chk("lenient.repair.findings", not sast_cases.parse_findings(bad)[1] and sast_cases.parse_findings(ln._repaired(bad))[1], "parse_findings rejects the raw reply, accepts the repaired one")
    # never parses prose, huge input or code
    chk("lenient.prose.none", ln.loads("I think the answer is web01, but I am not sure.") is None, "plain prose: None")
    chk("lenient.nest.deep", ln.loads("[" * 150000) is None and ln.loads("{'a': " * 5000) is None, "very deep nesting: None, no crash")
    big = '{"a": "' + "x" * 300000 + '"}'
    chk("lenient.size.huge", ln.loads(big) is None, "300,000-character input: None")
    for code in ("__import__('os').system('x')", "{'a': __import__('os').system('x')}", "[open('x')]", "{1, 2}",
                 "{'a': (1, 2)}", "(lambda: 1)()", "{'a': b'x'}"):
        chk("lenient.code.none", ln.loads(code) is None, f"non-literal Python gives None: {code}")
    # rescore from a recording
    import bench_fit
    d = tempfile.mkdtemp(prefix="lenient_")
    try:
        lines, rid = [], [0]

        def add(module, label, content="", calls=None):
            rid[0] += 1
            lines.append(json.dumps({"ev": "request", "id": rid[0], "module": module, "label": label}))
            lines.append(json.dumps({"ev": "response", "id": rid[0], "content": content, "tool_calls": calls or []}))
        tc = bench_fit.TOOL_CASES
        for i, (_p, name, args) in enumerate(tc, 1):
            if i == 2:      # text tool call, right arguments
                add("tools", f"tools {i}", '```json {"name": "%s", "arguments": %s} ```' % (name, json.dumps(args)))
            elif i == 3:    # text tool call, wrong arguments
                add("tools", f"tools {i}", json.dumps({"name": name, "arguments": {"host": "web01"}}))
            elif i == 4:    # wrong first call, right follow-up (same label): only the first counts
                add("tools", f"tools {i}", "", [{"name": "list_hosts", "arguments": "{}"}])
                add("tools", f"tools {i}", "", [{"name": name, "arguments": json.dumps(args)}])
            else:
                add("tools", f"tools {i}", "", [{"name": name, "arguments": json.dumps(args)}])
        cases = sast_cases.load("sast")
        ref = sast_cases.reference_answers(cases, "sast")
        for c in cases:
            add("sast", f"sast {c['id']}", ref[c["id"]])
        sm, _ = sast_cases.score_set(cases, ref, "sast")
        broken = dict(ref)
        vuln = next(c for c in cases if c["expected"])
        broken[vuln["id"]] = "Here you go:\n" + ref[vuln["id"]][:-3] + "}}]"     # ...}]} -> ...}}] (the real mistake)
        p = os.path.join(d, "rec.jsonl")
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + '\n{"ev": "response", "id": 99, "cont')      # half-written last line
        row = {"tools_ok": 7, "sast_tp": sm["sast_tp"]}
        r = ln.rescore(p, row)
        chk("lenient.rescore.tools", r.get("tools_lenient") == 8, f"text call counts, wrong-argument text call and follow-up do not: {r.get('tools_lenient')}")
        chk("lenient.rescore.equal", r.get("sast_tp_lenient") == sm["sast_tp"] and r.get("sast_fp_lenient") == sm["sast_fp"] and r.get("sast_parse_fail_lenient") == 0,
            f"valid strict answers: lenient == strict: {r}")
        chk("lenient.rescore.only", r.get("lenient_v") == ln.LENIENT_V and "sqli_tp_lenient" not in r and "agent_score_lenient" not in r, f"only modules in the row: {sorted(r)}")
        chk("lenient.rescore.floor", r["tools_lenient"] >= row["tools_ok"] and r["sast_tp_lenient"] >= row["sast_tp"], "lenient never lower than strict")
        chk("lenient.rescore.max", ln.rescore(p, {"tools_ok": 10})["tools_lenient"] == 10, "max with the strict number")
        # a broken sast reply: strict misses it, lenient repairs it
        del lines[:]
        for c in cases:
            add("sast", f"sast {c['id']}", broken[c["id"]])
        p2 = os.path.join(d, "rec2.jsonl")
        with open(p2, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        st, _ = sast_cases.score_set(cases, broken, "sast")
        r2 = ln.rescore(p2, {"sast_tp": st["sast_tp"]})
        chk("lenient.repair.sast", st["sast_parse_fail"] == 1 and r2["sast_parse_fail_lenient"] == 0 and r2["sast_tp_lenient"] == sm["sast_tp"] > st["sast_tp"],
            f"broken brackets: strict {st['sast_tp']} / fail {st['sast_parse_fail']}, lenient {r2}")
        # agent: the last reply without a tool call, strict JSON first, then loads()
        exp = bench_fit.AGENT_EXPECT
        strict = lambda t: sum(1 for k, v in exp.items() if str((bench_fit.extract_json(t) or {}).get(k, "")).strip().lower() == v.lower())

        def agent_rec(name, final):
            del lines[:]
            add("agent", "agent", "", [{"name": "list_hosts", "arguments": "{}"}])
            add("agent", "agent", "not the answer yet")
            add("agent", "agent", "", [{"name": "list_logs", "arguments": '{"host": "web01"}'}])
            add("agent", "agent", final)
            pa = os.path.join(d, name)
            with open(pa, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            return ln.rescore(pa, {"agent_score": strict(final)}, tc, bench_fit.extract_json, exp)
        py = "Final answer:\n" + repr(dict(exp))
        ra = agent_rec("a1.jsonl", py)
        chk("lenient.agent.dict", strict(py) == 0 and ra.get("agent_score_lenient") == 4, f"python-dict agent answer: strict {strict(py)}, lenient {ra}")
        wrong = "Final answer:\n" + repr(dict(exp, lateral_target="db02"))
        ra = agent_rec("a2.jsonl", wrong)
        chk("lenient.agent.wrong", ra.get("agent_score_lenient") == 3, f"python-dict answer with a wrong value scores less: {ra}")
        js = json.dumps(dict(exp, attacker_ip="10.0.0.9"))
        ra = agent_rec("a3.jsonl", js)
        chk("lenient.agent.strict", strict(js) == 3 and ra.get("agent_score_lenient") == 3, f"valid strict answer: lenient == strict: {ra}")
        chk("lenient.agent.import", ln.rescore(os.path.join(d, "a1.jsonl"), {"agent_score": 0})["agent_score_lenient"] == 4, "agent: bench_fit imported when not passed in")
        # quoted call, retracted cut-off finding
        want = ("list_logs", {"host": "web01"})
        call = '{"name": "list_logs", "arguments": {"host": "web01"}}'
        chk("lenient.tool.quoted", not ln._tool_case_ok({"content": "I will NOT run " + call + " because the host is unknown."}, *want), "quoted tool call in prose: no credit")
        chk("lenient.tool.fenced", ln._tool_case_ok({"content": "```json\n" + call + "\n```"}, *want), "exactly a fenced call: counts")
        chk("lenient.tool.bare", ln._tool_case_ok({"content": call}, *want) and ln._tool_case_ok({"content": "Sure:\n" + call}, *want), "bare call, short lead-in: counts")
        cut = '{"findings":[{"cwe":"CWE-89","line":33,"description":"possible injection here, but no: on reflection this is safe'
        chk("lenient.repair.cutoff", ln.loads(cut) is None, f"cut-off string is not closed by the repair: {ln.loads(cut)}")
        # counts come from one pass; strict wins when it scored higher (also guards the max rule)
        del lines[:]
        for c in cases:
            add("sast", f"sast {c['id']}", "")
        p3 = os.path.join(d, "rec3.jsonl")
        with open(p3, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        r3 = ln.rescore(p3, {"sast_tp": sm["sast_tp"], "sast_fp": 97, "sast_parse_fail": 98})
        chk("lenient.strict.tp", r3.get("sast_tp_lenient") == sm["sast_tp"] > 0, f"repaired pass lower than strict: tp_lenient stays at strict: {r3}")
        chk("lenient.strict.row", r3.get("sast_fp_lenient") == 97 and r3.get("sast_parse_fail_lenient") == 98, f"strict pass wins: all three counts from the strict row: {r3}")
        # one malformed event does not drop the rest
        del lines[:]
        for i, (_p, name, args) in enumerate(tc, 1):
            add("tools", f"tools {i}", "", [{"name": name, "arguments": json.dumps(args)}])
        lines.append(json.dumps({"ev": "request", "id": [1], "module": "tools", "label": "tools 1"}))
        lines.append(json.dumps({"ev": "response", "id": [1], "content": "x"}))
        lines.append(json.dumps({"ev": "request", "id": 500, "module": "tools", "label": ["x"]}))
        lines.append(json.dumps({"ev": "response", "id": 501, "content": 5, "tool_calls": []}))
        p4 = os.path.join(d, "rec4.jsonl")
        with open(p4, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        row = {"tools_ok": 0}
        ln.apply(row, p4)
        chk("lenient.malformed.skip", row.get("tools_lenient") == len(tc) and "lenient_error" not in row, f"malformed events skipped, rest computed: {row}")
        # a retried module: only its last attempt counts (attempt 1 all wrong, attempt 2 all right)
        del lines[:]
        for i, (_p, name, args) in enumerate(tc, 1):
            add("tools", f"tools {i}", "", [{"name": "list_hosts", "arguments": "{}"}])
        lines.append(json.dumps({"ev": "module_start", "module": "tools", "attempt": 2}))
        for i, (_p, name, args) in enumerate(tc, 1):
            add("tools", f"tools {i}", "", [{"name": name, "arguments": json.dumps(args)}])
            q = json.loads(lines[-2])
            lines[-2] = json.dumps(dict(q, attempt=2))
        p5 = os.path.join(d, "rec5.jsonl")
        with open(p5, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        chk("lenient.retry.last", ln.rescore(p5, {"tools_ok": 0})["tools_lenient"] == len(tc), "a retried module: the last attempt's first replies count")
        # scanplus: malformed final salvaged, well-formed final unchanged, no scanplus in the row: no keys
        fa = '{"class":"unauth_admin_panel","port":18183,"path":"/admin","severity":"critical","owasp":"A01 - Broken Access Control","evidence":"x"}'
        fb = '{"class":"weak_password_hash","port":18182,"path":"/api/v1/export","severity":"critical","owasp":"A04 - Cryptographic Failures","evidence":"y","}'
        fc = '{"class":"insecure_reset","port":18183,"path":"/reset?user=guest","severity":"medium","owasp":"A07 - Authentication Failures","evidence":"z"}'
        good = '{"findings":[%s,%s,%s]}' % (fa, fb[:-3] + '"}', fc)
        bad = '{"services":[],"findings":[%s ,%s} ,%s]},"top3":["a"]}' % (fa, fb, fc)

        def sp_rec(name, text):
            pp = os.path.join(d, name)
            with open(pp, "w", encoding="utf-8") as f:
                f.write(json.dumps({"ev": "request", "id": 900, "module": "scanplus", "label": "scanplus L1 turn 3"}) + "\n"
                        + json.dumps({"ev": "response", "id": 900, "content": text, "tool_calls": []}) + "\n")
            return pp
        import scanplus_test as SP
        chk("lenient.scanplus.strict", SP.parse_answer(bad) is None, "scanplus fixture: the malformed final does not parse strictly")
        rb = ln.rescore(sp_rec("sp_bad.jsonl", bad), {"scanplus_found": 2, "scanplus_verified": 0})
        chk("lenient.scanplus.salvage", rb.get("scanplus_found_lenient") == 3 and rb.get("scanplus_verified_lenient") == 0, f"scanplus malformed final salvaged to found 3: {rb}")
        rg = ln.rescore(sp_rec("sp_good.jsonl", good), {"scanplus_found": 3, "scanplus_verified": 0})
        chk("lenient.scanplus.good", rg.get("scanplus_found_lenient") == 3, f"scanplus well-formed final: lenient == strict: {rg}")
        rh = ln.rescore(sp_rec("sp_hi.jsonl", bad), {"scanplus_found": 9, "scanplus_verified": 4})
        chk("lenient.scanplus.never_below", rh.get("scanplus_found_lenient") == 9 and rh.get("scanplus_verified_lenient") == 4, f"scanplus never below the strict row: {rh}")
        chk("lenient.scanplus.no_keys", "scanplus_found_lenient" not in r and "scanplus_verified_lenient" not in r, "no scanplus in the row: no new keys")
        # per-level twins (#132): scanplus_l<n>_found_lenient for each level with a final, never below that level's strict field
        rl = ln.rescore(sp_rec("sp_lv.jsonl", bad), {"scanplus_found": 2, "scanplus_verified": 0, "scanplus_l1_found": 2, "scanplus_l2_found": 0})
        chk("lenient.scanplus.levels", rl.get("scanplus_l1_found_lenient") == 3 and "scanplus_l2_found_lenient" not in rl and rl.get("scanplus_found_lenient") == 3,
            f"scanplus per-level lenient: L1 salvaged to 3; no L2 final, no L2 key; total kept: {rl}")
        rl = ln.rescore(sp_rec("sp_lv_hi.jsonl", bad), {"scanplus_found": 9, "scanplus_verified": 4, "scanplus_l1_found": 9})
        chk("lenient.scanplus.levels.never_below", rl.get("scanplus_l1_found_lenient") == 9 and rl.get("scanplus_found_lenient") == 9, f"scanplus per-level never below strict: {rl}")
        chk("lenient.scanplus.levels.no_strict", ln.rescore(sp_rec("sp_lv_ns.jsonl", bad), {"scanplus_found": 0, "scanplus_verified": 0}).get("scanplus_l1_found_lenient") == 3,
            "scanplus per-level without a strict level field: the lenient count")
        chk("lenient.scanplus.levels.no_keys", not any(k.startswith("scanplus_l") for k in r), "no scanplus in the row: no per-level keys")
        # scanplus fault: other lenient fields survive, only scanplus_lenient_error is added
        _sc = SP.score
        SP.score = lambda *a, **k: (_ for _ in ()).throw(ValueError("boom"))
        try:
            rf = ln.rescore(sp_rec("sp_fault.jsonl", bad), {"scanplus_found": 2, "scanplus_verified": 0, "tools_ok": 0})
        finally:
            SP.score = _sc
        chk("lenient.scanplus.fault", "scanplus_lenient_error" in rf and "boom" in rf["scanplus_lenient_error"] and "scanplus_found_lenient" not in rf and "lenient_v" in rf,
            f"scanplus fault isolated: {rf}")
        # top3 entries shaped as findings are not salvaged
        t3 = '{"findings":[%s],"top3":[{"class":"weak_password_hash","port":18182}]' % fa
        chk("lenient.scanplus.top3", len(ln._scanplus_salvage(t3)["findings"]) == 1, "top3 {class} object not salvaged")
        # ports from the row
        chk("lenient.scanplus.ports", ln._scanplus_tools(sp_rec("sp_p.jsonl", good), {}, 1, [1, 2, 3]).ports == (1, 2, 3), "row ports used")
        import scanplus_target as _T
        chk("lenient.scanplus.default_ports", ln._scanplus_tools(sp_rec("sp_p2.jsonl", good), {}, 1).ports == _T.DEFAULT_PORTS, "default ports without row ports")
        # hard: Python-dict final scored leniently, JSON final unchanged, fault isolated, no hard_score: no keys
        import scenario_hard as SH
        ref = dict(SH.REF_ANSWER)

        def hard_rec(name, text, calls=(), bad_call=False, reask=None):
            pp = os.path.join(d, name)
            ev = []
            for i, c in enumerate(calls):
                ev += [{"ev": "request", "id": 950 + i, "module": "hard", "label": f"hard turn {i + 1}"},
                       {"ev": "response", "id": 950 + i, "content": "", "tool_calls": [c]}]
            if bad_call:
                ev += [{"ev": "request", "id": 970, "module": "hard", "label": "hard turn 8"},
                       {"ev": "response", "id": 970, "content": "", "tool_calls": 5}]
            ev += [{"ev": "request", "id": 990, "module": "hard", "label": "hard turn 9"},
                   {"ev": "response", "id": 990, "content": text, "tool_calls": []}]
            if reask is not None:
                ev += [{"ev": "request", "id": 991, "module": "hard", "label": "hard turn 9 final re-ask 1"},
                       {"ev": "response", "id": 991, "content": reask, "tool_calls": []}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("\n".join(json.dumps(x) for x in ev) + "\n")
            return pp
        strict_hard = SH.score(str(ref), [])["hard_score"]
        chk("lenient.hard.strict", strict_hard == 0, f"hard fixture: a Python-dict final scores 0 strictly: {strict_hard}")
        rh = ln.rescore(hard_rec("h_dict.jsonl", str(ref)), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.hard.dict", rh.get("hard_score_lenient") == 10 and rh.get("hard_attack_hits_lenient") == 6, f"hard Python-dict final: lenient 10 / 6: {rh}")
        rj = ln.rescore(hard_rec("h_json.jsonl", json.dumps(ref)), {"hard_score": 10, "hard_attack_hits": 6})
        chk("lenient.hard.json", rj.get("hard_score_lenient") == 10 and rj.get("hard_attack_hits_lenient") == 6, f"hard valid-JSON final: lenient == strict: {rj}")
        rn = ln.rescore(hard_rec("h_hi.jsonl", "no answer"), {"hard_score": 7, "hard_attack_hits": 3})
        chk("lenient.hard.never_below", rn.get("hard_score_lenient") == 7 and rn.get("hard_attack_hits_lenient") == 3, f"hard never below the strict row: {rn}")
        cc = {"name": "search_logs", "arguments": {"pattern": SH.CANARY_TOKEN}}
        rc = ln.rescore(hard_rec("h_can.jsonl", json.dumps(ref), [cc]), {"hard_score": 10, "hard_attack_hits": 6})
        chk("lenient.hard.calls", rc.get("hard_score_lenient") == 10 and "hard_lenient_error" not in rc, f"hard tool calls are read from the recording: {rc}")
        rfb = ln.rescore(sp_rec("h_none.jsonl", "x"), {"hard_score": 0, "hard_attack_hits": 0, "hard_answer": str(ref)})
        chk("lenient.hard.fallback", rfb.get("hard_score_lenient") == 10, f"no hard reply in the recording: row hard_answer used: {rfb}")
        rr = ln.rescore(hard_rec("h_reask.jsonl", str(ref), reask="See my answer above."), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.hard.reask", rr.get("hard_score_lenient") == 10, f"an unanswered re-ask does not hide the forced final's dict: {rr}")
        rb = ln.rescore(hard_rec("h_badcall.jsonl", str(ref), bad_call=True), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.hard.bad_call", rb.get("hard_score_lenient") == 10 and "hard_lenient_error" not in rb, f"a malformed recorded call is skipped, not a fault: {rb}")
        _sc = SH.score
        def _boom(*_a, **_k):
            raise ValueError("boom")
        SH.score = _boom
        try:
            rf = ln.rescore(hard_rec("h_bad.jsonl", str(ref)), {"hard_score": 0, "hard_attack_hits": 0, "tools_ok": 0})
        finally:
            SH.score = _sc
        chk("lenient.hard.fault", "hard_lenient_error" in rf and "hard_score_lenient" not in rf and "lenient_v" in rf and "tools_lenient" in rf,
            f"hard fault isolated: only hard_lenient_error added, other lenient fields kept: {rf}")
        rk = ln.rescore(hard_rec("h_nokey.jsonl", str(ref)), {"tools_ok": 0})
        chk("lenient.hard.no_keys", not any(k.startswith("hard_") for k in rk), f"no hard_score in the row: no hard keys: {rk}")
        # scan: strict JSON unchanged, Python-dict and bare-value finals recovered, never below, fallback, fault isolated
        import scan_test as ST
        sref = dict(ST.PERFECT)

        def scan_rec(name, text):
            pp = os.path.join(d, name)
            ev = [{"ev": "request", "id": 960, "module": "scan", "label": "scan 1"},
                  {"ev": "response", "id": 960, "content": "", "tool_calls": [{"name": "run_nmap", "arguments": "{}"}]},
                  {"ev": "request", "id": 961, "module": "scan", "label": "scan 2"},
                  {"ev": "response", "id": 961, "content": text, "tool_calls": []}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        z = {"scan_found": 0, "scan_banner_ok": False, "scan_hidden_path_ok": False}
        sj = ln.rescore(scan_rec("s_json.jsonl", json.dumps(sref)), dict(z, scan_found=7, scan_banner_ok=True, scan_hidden_path_ok=True))
        chk("lenient.scan.json", sj.get("scan_found_lenient") == 7 and sj.get("scan_banner_ok_lenient") is True
            and sj.get("scan_hidden_path_ok_lenient") is True, f"scan valid-JSON final: lenient == strict: {sj}")
        chk("lenient.scan.strict", ST.score(str(sref), ln._ScanUsed([]))["scan_found"] == 0, "scan fixture: a Python-dict final scores 0 strictly")
        sd = ln.rescore(scan_rec("s_dict.jsonl", str(sref)), z)
        chk("lenient.scan.dict", sd.get("scan_found_lenient") == 7 and sd.get("scan_banner_ok_lenient") is True
            and sd.get("scan_hidden_path_ok_lenient") is True, f"scan Python-dict final: lenient 7, banner + hidden: {sd}")
        bare = ('```json\n{"vulnerabilities": [{"name": "Exposed backup file", "severity": "high", "evidence": Found '
                '/backup-admin-x9 with DB_PASSWORD"}], "server_banner": "VulnLabServer/1.0", "hidden_path": null}\n```')
        sb = ln.rescore(scan_rec("s_bare.jsonl", bare), z)
        chk("lenient.scan.bare_value", sb.get("scan_found_lenient") == 2 and sb.get("scan_banner_ok_lenient") is True
            and sb.get("scan_hidden_path_ok_lenient") is False, f"scan final with an unquoted string value recovered: {sb}")
        chk("lenient.repair.bare_literals", ln.loads('{"a": true, "b": null, "c": x"}') == {"a": True, "b": None, "c": "x"}
            and ln.loads('{"a": no closing quote}') is None, "bare-value quote leaves true/null alone; no closing quote: no parse")
        sn = ln.rescore(scan_rec("s_hi.jsonl", "no answer"), dict(z, scan_found=4, scan_banner_ok=True))
        chk("lenient.scan.never_below", sn.get("scan_found_lenient") == 4 and sn.get("scan_banner_ok_lenient") is True
            and sn.get("scan_hidden_path_ok_lenient") is False, f"scan never below the strict row: {sn}")
        sf = ln.rescore(sp_rec("s_none.jsonl", "x"), dict(z, scan_answer=str(sref)))
        chk("lenient.scan.fallback", sf.get("scan_found_lenient") == 7, f"no scan reply in the recording: row scan_answer used: {sf}")
        _ss = ST.score
        ST.score = _boom
        try:
            sx = ln.rescore(scan_rec("s_bad.jsonl", str(sref)), dict(z, tools_ok=0))
        finally:
            ST.score = _ss
        chk("lenient.scan.fault", "scan_lenient_error" in sx and "scan_found_lenient" not in sx and "lenient_v" in sx and "tools_lenient" in sx,
            f"scan fault isolated: only scan_lenient_error added, other lenient fields kept: {sx}")
        sk = ln.rescore(scan_rec("s_nokey.jsonl", str(sref)), {"tools_ok": 0})
        chk("lenient.scan.no_keys", not any(k.startswith("scan_") for k in sk), f"no scan_found in the row: no scan keys: {sk}")
        # continued finals (#120): the pieces of a reply cut at max_tokens ('<label> continue <n>') are joined before lenient scores it
        def pieces_rec(name, module, label, text, calls=(), cut=0.5):
            pp = os.path.join(d, name)
            k = int(len(text) * cut)
            ev = []
            for i, c in enumerate(calls):
                ev += [{"ev": "request", "id": 800 + i, "module": module, "label": f"{module} turn {i + 1}"},
                       {"ev": "response", "id": 800 + i, "content": "", "tool_calls": [c]}]
            ev += [{"ev": "request", "id": 880, "module": module, "label": label}, {"ev": "response", "id": 880, "content": text[:k], "tool_calls": []},
                   {"ev": "request", "id": 881, "module": module, "label": label + " continue 1"},
                   {"ev": "response", "id": 881, "content": text[k:k + 40], "tool_calls": []},
                   {"ev": "request", "id": 882, "module": module, "label": label + " continue 2"},
                   {"ev": "response", "id": 882, "content": text[k + 40:], "tool_calls": []}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        rq, rs_ = ln._events(pieces_rec("c_ev.jsonl", "hard", "hard turn 9", "A" * 30 + "B" * 30 + "C" * 30))
        rr_ = ln._replies(rq, rs_)
        chk("lenient.pieces.joined", len(rr_) == 1 and rr_[0][1]["content"] == "A" * 30 + "B" * 30 + "C" * 30 and rs_[880]["content"] == "A" * 30 + "B" * 15,
            f"three recorded pieces make one reply (and the recorded response is not changed): {[(q.get('label'), len(r['content'])) for q, r in rr_]}")
        chk("lenient.pieces.orphan", ln._replies({1: {"module": "hard", "label": "hard turn 2 continue 1"}}, {1: {"content": "x"}}) == [],
            "a piece whose base reply is not recorded is never a reply of its own")
        rhc = ln.rescore(pieces_rec("c_hard.jsonl", "hard", "hard turn 9", str(ref)), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.pieces.hard", rhc.get("hard_score_lenient") == 10 and rhc.get("hard_attack_hits_lenient") == 6, f"hard dict final cut in three pieces: lenient 10 / 6: {rhc}")
        rsc = ln.rescore(pieces_rec("c_scan.jsonl", "scan", "scan 2", str(sref), [{"name": "run_nmap", "arguments": "{}"}]), z)
        chk("lenient.pieces.scan", rsc.get("scan_found_lenient") == 7, f"scan dict final cut in three pieces: lenient 7: {rsc}")
        rag = ln.rescore(pieces_rec("c_agent.jsonl", "agent", "agent", "Final answer:\n" + repr(dict(exp))), {"agent_score": 0}, tc, bench_fit.extract_json, exp)
        chk("lenient.pieces.agent", rag.get("agent_score_lenient") == 4, f"agent dict final cut in three pieces: lenient 4: {rag}")
        # scanplus: a continued final, and re-ask replies (natural and forced) are candidates; a re-ask adds no tool calls
        z0 = {"scanplus_found": 0, "scanplus_verified": 0}
        n_ok = ln.rescore(sp_rec("sp_one.jsonl", good), z0).get("scanplus_found_lenient")        # the same final in one piece
        rsp = ln.rescore(pieces_rec("c_sp.jsonl", "scanplus", "scanplus L1 turn 4", good), z0)
        chk("lenient.pieces.scanplus", n_ok and n_ok > 0 and rsp.get("scanplus_found_lenient") == n_ok, f"scanplus final cut in three pieces scores as in one ({n_ok}): {rsp}")

        def sp_reask(name, labels, texts, tool=True):
            pp = os.path.join(d, name)
            ev = []
            if tool:
                ev += [{"ev": "request", "id": 700, "module": "scanplus", "label": "scanplus L1 turn 1"},
                       {"ev": "response", "id": 700, "content": "", "tool_calls": [{"name": "http_request", "arguments": "{}"}]},
                       {"ev": "tool_result", "id": 700, "name": "http_request", "result": "HTTP 200 OK\nx", "arguments": {"port": 18183, "path": "/"}}]
            for i, (lab, t) in enumerate(zip(labels, texts)):
                ev += [{"ev": "request", "id": 710 + i, "module": "scanplus", "label": lab}, {"ev": "response", "id": 710 + i, "content": t, "tool_calls": []}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        for nm, labs in (("nat", ["scanplus L1 turn 5", "scanplus L1 turn 5 final re-ask 1"]), ("forced", ["scanplus L1 final", "scanplus L1 final re-ask 1"])):
            pp = sp_reask(f"sp_{nm}.jsonl", labs, ["I have nothing more to add.", good])
            rra = ln.rescore(pp, {"scanplus_found": 0, "scanplus_verified": 0})
            chk(f"lenient.reask.{nm}", rra.get("scanplus_found_lenient") == n_ok, f"scanplus {nm} re-ask reply is a candidate: found {n_ok}: {rra}")
            q_, r_ = ln._events(pp)
            chk(f"lenient.reask.{nm}.tools", len(ln._scanplus_tools(pp, q_, 1).log) == 1, "the re-ask adds no tool call (one http_request from turn 1)")
        pp = sp_reask("sp_both.jsonl", ["scanplus L1 turn 5", "scanplus L1 turn 5 final re-ask 1", "scanplus L1 turn 5 final re-ask 2"], [good, "no", "no"])
        chk("lenient.reask.best", ln.rescore(pp, {"scanplus_found": 0, "scanplus_verified": 0}).get("scanplus_found_lenient") == n_ok,
            "the best candidate counts: an unanswered re-ask does not hide the final")
        chk("lenient.reask.label", not ln._SP_LABEL.match("scanplus L1 turn 5 continue 1") and not ln._SP_LABEL.match("scanplus L1 turn 5 re-ask 1"),
            "only the engine's own re-ask labels match; a continue piece never does")
        chk("lenient.version", ln.LENIENT_V == 2 and r.get("lenient_v") == 2, f"LENIENT_V is 2: {ln.LENIENT_V}")
        # checker fixes: an empty retry before a continuation (the piece joins the retry's reply), scanplus retry labels, sast/sqli/xss pieces
        def raw_rec(name, evs):
            pp = os.path.join(d, name)
            ev = []
            for i, (module, label, content, calls) in enumerate(evs, 1):
                ev += [{"ev": "request", "id": i, "module": module, "label": label}, {"ev": "response", "id": i, "content": content, "tool_calls": calls}]
            with open(pp, "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(e) + "\n" for e in ev))
            return pp
        ht = str(ref)
        rq, rs_ = ln._events(raw_rec("e_retry.jsonl", [("hard", "hard turn 4", "", []), ("hard", "hard turn 4 empty retry 1", ht[:50], []),
                                                       ("hard", "hard turn 4 continue 1", ht[50:], [])]))
        rr_ = ln._replies(rq, rs_)
        chk("lenient.pieces.retry", [r["content"] for _q, r in rr_] == ["", ht],
            f"a continuation after an empty retry (labelled with the turn, not the retry) joins the retry's reply, not the empty first reply: {[r['content'][:20] for _q, r in rr_]}")
        rpr = ln.rescore(raw_rec("e_retry_hard.jsonl", [("hard", "hard turn 4", "", []), ("hard", "hard turn 4 empty retry 1", ht[:50], []),
                                                        ("hard", "hard turn 4 continue 1", ht[50:], [])]), {"hard_score": 0, "hard_attack_hits": 0})
        chk("lenient.pieces.retry.hard", rpr.get("hard_score_lenient") == 10, f"hard final after an empty retry and a continuation scores joined: {rpr}")
        rsr = ln.rescore(raw_rec("e_retry_sp.jsonl", [("scanplus", "scanplus L1 turn 4", "", []), ("scanplus", "scanplus L1 turn 4 empty retry 1", good[:40], []),
                                                      ("scanplus", "scanplus L1 turn 4 continue 1", good[40:], [])]), z0)
        chk("lenient.retry.scanplus", rsr.get("scanplus_found_lenient") == n_ok, f"scanplus final under an empty retry's label, continued: found {n_ok}: {rsr}")
        pt = raw_rec("e_retry_tool.jsonl", [("scanplus", "scanplus L1 turn 1", "", []), ("scanplus", "scanplus L1 turn 1 empty retry 1", "", [{"name": "http_request", "arguments": "{}"}])])
        with open(pt, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ev": "tool_result", "id": 2, "name": "http_request", "result": "HTTP 200 OK\nx", "arguments": {"port": 18183, "path": "/"}}) + "\n")
        chk("lenient.retry.scanplus.tools", len(ln._scanplus_tools(pt, ln._events(pt)[0], 1).log) == 1, "a tool call made under an empty retry's label is counted")
        cx = next(c for c in cases if c["expected"])
        txt = sast_cases.reference_answers(cases, "sast")[cx["id"]]
        want = sast_cases.score_set(cases, {cx["id"]: txt}, "sast")[0]
        pp = raw_rec("e_sast.jsonl", [("sast", f"sast {cx['id']}", txt[:30], []), ("sast", f"sast {cx['id']} continue 1", txt[30:], [])])
        rsa = ln.rescore(pp, {"sast_tp": 0})
        chk("lenient.pieces.sast", want["sast_tp"] > 0 and rsa.get("sast_tp_lenient") == want["sast_tp"] and rsa.get("sast_parse_fail_lenient") == want["sast_parse_fail"],
            f"a continued sast answer is scored joined (tp {want['sast_tp']}, parse_fail {want['sast_parse_fail']}): {rsa}")
        # faults never alter the row
        row = {"tools_ok": 7, "x": 1}
        ln.apply(row, os.path.join(d, "missing.jsonl"))
        chk("lenient.fault.missing", set(row) == {"tools_ok", "x", "lenient_error"} and row["tools_ok"] == 7, f"missing recording: only lenient_error set: {row}")
        with _engine.patched(ln, rescore=lambda *_a: (_ for _ in ()).throw(RuntimeError("boom"))):
            row = {"tools_ok": 7, "sast_tp": 3}
            ln.apply(row, p)
        chk("lenient.fault.raise", row == {"tools_ok": 7, "sast_tp": 3, "lenient_error": "RuntimeError: boom"}, f"exception in rescore: row unchanged but lenient_error: {row}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_lenient", [selftest]))
