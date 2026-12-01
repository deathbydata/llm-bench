"""Lenient second score, computed after a run from its live recording (results/live/*.jsonl).

Some models know the answer but format it badly: a tool call written as JSON in the reply text, a final answer as a
Python dict, a JSON object with mismatched closing brackets.  The strict scores count those as wrong; the *_lenient
fields here count them as right when the repaired answer matches.  Nothing here feeds a module fingerprint, and a
lenient number is never lower than its strict number.  Run `python lenient.py` for the offline self-test.
"""
import ast, json, re, sys

import sast_cases

MAX_IN = 200000          # longest text loads() will look at
LENIENT_V = 1
FENCE = re.compile(r"```[A-Za-z0-9_+-]*\s*(.*?)```", re.S)
CODE_SETS = ("sast", "sqli", "xss")


def _literal_ok(v, depth=0):
    if depth > 200:
        return False
    if v is None or isinstance(v, (bool, int, float, str)):
        return True
    if isinstance(v, list):
        return all(_literal_ok(x, depth + 1) for x in v)
    if isinstance(v, dict):
        return all(isinstance(k, (str, int, float, bool)) or k is None for k in v) and all(_literal_ok(x, depth + 1) for x in v.values())
    return False


def _repair(s):
    """Bracket repair outside JSON strings: drop a closer that does not match the open bracket, close what is left."""
    out, stack, in_str, esc = [], [], False, False
    for ch in s:
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]":
            if not stack or stack[-1] != ch:
                continue
            stack.pop()
        out.append(ch)
    if in_str:
        return None          # cut off inside a string: the rest may have been retracted, so never close it
    return "".join(out) + "".join(reversed(stack))


def _try(s):
    s = s.strip()
    if not s or s[0] not in "{[":
        return None
    try:
        v = json.loads(s)
        if isinstance(v, (dict, list)):
            return v
    except Exception:
        pass
    try:
        v = ast.literal_eval(s)          # literals only; never eval
        if isinstance(v, (dict, list)) and _literal_ok(v):
            return v
    except Exception:
        pass
    try:
        r = _repair(s)
        v = json.loads(r) if r is not None else None
        if isinstance(v, (dict, list)):
            return v
    except Exception:
        pass
    return None


def loads(text):
    """A dict or list parsed from a model reply (code fences and prose around it stripped), or None."""
    if not isinstance(text, str) or len(text) > MAX_IN:
        return None
    cands = [m.group(1) for m in FENCE.finditer(text)] + [text]
    for c in list(cands):
        i = min([p for p in (c.find("{"), c.find("[")) if p >= 0], default=-1)
        if i >= 0:
            j = max(c.rfind("}"), c.rfind("]"))
            if j > i:
                cands.append(c[i:j + 1])
            cands.append(c[i:])
    seen = set()
    for c in cands:
        if c in seen:
            continue
        seen.add(c)
        v = _try(c)
        if v is not None:
            return v
    return None


# ----------------------------------------------------------------- recording

def _att(e):
    """The attempt an event belongs to (recorder: missing = 1)."""
    a = e.get("attempt")
    return a if type(a) is int and a >= 1 else 1


def _events(path):
    """(requests {id: event}, responses {id: event}) of a recording; unreadable lines (a half-written last line) skipped.
    A module run more than once (a retry: module_start and its requests carry "attempt"): only its LAST attempt's requests
    and their responses are kept.  A recording without any attempt keeps everything, as before."""
    reqs, resps, last = {}, {}, {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except Exception:
                continue
            if isinstance(e, dict) and e.get("ev") == "module_start" and isinstance(e.get("module"), str):
                last[e["module"]] = max(last.get(e["module"], 1), _att(e))
            if not isinstance(e, dict) or not isinstance(e.get("id"), (int, str)):
                continue
            if e.get("ev") == "request":
                if all(e.get(k) is None or isinstance(e.get(k), str) for k in ("module", "label")):
                    reqs[e["id"]] = e
                    if isinstance(e.get("module"), str):
                        last[e["module"]] = max(last.get(e["module"], 1), _att(e))
            elif e.get("ev") == "response":
                if isinstance(e.get("content") or "", str) and isinstance(e.get("tool_calls") or [], list):
                    resps[e["id"]] = e
    old = [k for k, q in reqs.items() if isinstance(q.get("module"), str) and _att(q) < last.get(q["module"], 1)]
    for k in old:               # an earlier attempt of a retried module: its requests and replies left out
        reqs.pop(k)
        resps.pop(k, None)
    return reqs, resps


def _args(a):
    if isinstance(a, str):
        return json.loads(a) if a.strip() else {}
    return a or {}


def _call_matches(name, args, want_name, want_args):
    """The tools_ok check: right tool, every expected argument equal (case and surrounding space ignored)."""
    return name == want_name and isinstance(args, dict) and all(
        str(args.get(k, "")).strip().lower() == v.lower() for k, v in want_args.items())


def _bare_call(text):
    """True when the reply is only a JSON object, or only one fenced block, with at most 40 other characters in all."""
    t = text.strip()
    fences = list(FENCE.finditer(t))
    if len(fences) > 1:
        return False
    if fences:
        body, other = fences[0].group(1).strip(), len(t) - (fences[0].end() - fences[0].start())
    else:
        i, j = t.find("{"), t.rfind("}")
        if i < 0 or j < i:
            return False
        body, other = t[i:j + 1], len(t) - (j - i + 1)
    return other <= 40 and body.startswith("{") and body.endswith("}")


def _tool_case_ok(resp, want_name, want_args):
    calls = resp.get("tool_calls") or []
    try:
        if calls:
            return _call_matches(calls[0].get("name"), _args(calls[0].get("arguments")), want_name, want_args)
        text = resp.get("content") or ""
        obj = loads(text) if _bare_call(text) else None
        if isinstance(obj, dict) and "name" in obj and "arguments" in obj:
            return _call_matches(obj.get("name"), _args(obj.get("arguments")), want_name, want_args)
    except Exception:
        pass
    return False


def _first_by_label(reqs, resps, module):
    """{label: response of the FIRST request with that label} for one module (follow-ups share the label)."""
    out = {}
    for rid in sorted(k for k in reqs if isinstance(k, int)):
        q = reqs[rid]
        if q.get("module") == module and q.get("label") not in out and rid in resps:
            out[q.get("label")] = resps[rid]
    return out


def _last_by_label(reqs, resps, module):
    """{label: response of the LAST request with that label} (a retry replaces the earlier reply)."""
    out = {}
    for rid in sorted(k for k in reqs if isinstance(k, int)):
        q = reqs[rid]
        if q.get("module") == module and rid in resps:
            out[q.get("label")] = resps[rid]
    return out


def _repaired(ans):
    if sast_cases.parse_findings(ans)[1]:
        return ans
    obj = loads(ans)
    return json.dumps(obj) if obj is not None else ans


def _agent_final(reqs, resps):
    """Content of the agent's last reply without a tool call (test_agent's final answer)."""
    final = ""
    for rid in sorted(k for k in reqs if isinstance(k, int)):
        if reqs[rid].get("module") == "agent" and rid in resps and not resps[rid].get("tool_calls"):
            final = resps[rid].get("content") or ""
    return final


def rescore(recording_path, row, tool_cases=None, extract_json=None, agent_expect=None):
    """New lenient fields for the modules present in `row`, from the recording at `recording_path`.  Does not change `row`.
    tool_cases, extract_json, agent_expect: bench_fit.TOOL_CASES / .extract_json / .AGENT_EXPECT (passed in by a running
    bench_fit, imported otherwise)."""
    if tool_cases is None or extract_json is None or agent_expect is None:
        import bench_fit
        tool_cases = bench_fit.TOOL_CASES if tool_cases is None else tool_cases
        extract_json = bench_fit.extract_json if extract_json is None else extract_json
        agent_expect = bench_fit.AGENT_EXPECT if agent_expect is None else agent_expect
    reqs, resps = _events(recording_path)
    out = {}
    if "agent_score" in row:
        final = _agent_final(reqs, resps)
        ans = extract_json(final) or loads(final)
        ans = ans if isinstance(ans, dict) else {}
        n = sum(1 for k, v in agent_expect.items() if str(ans.get(k, "")).strip().lower() == v.lower())
        out["agent_score_lenient"] = max(n, row["agent_score"]) if isinstance(row.get("agent_score"), int) else n
    if "tools_ok" in row:
        first = _first_by_label(reqs, resps, "tools")
        n = sum(1 for i, (_p, name, args) in enumerate(tool_cases, 1)
                if f"tools {i}" in first and _tool_case_ok(first[f"tools {i}"], name, args))
        out["tools_lenient"] = max(n, row["tools_ok"]) if isinstance(row.get("tools_ok"), int) else n
    for s in CODE_SETS:
        if f"{s}_tp" not in row:
            continue
        last = _last_by_label(reqs, resps, s)
        cases = sast_cases.load(s)
        answers = {c["id"]: _repaired((last.get(f"{s} {c['id']}") or {}).get("content") or "") for c in cases}
        m, _d = sast_cases.score_set(cases, answers, s)
        use_strict = isinstance(row.get(f"{s}_tp"), int) and row[f"{s}_tp"] > m[f"{s}_tp"]     # one pass for all three numbers
        for k in ("tp", "fp", "parse_fail"):
            sv = row.get(f"{s}_{k}") if use_strict else None
            out[f"{s}_{k}_lenient"] = sv if isinstance(sv, int) else m[f"{s}_{k}"]
    out["lenient_v"] = LENIENT_V
    return out


def apply(row, recording_path, tool_cases=None, extract_json=None, agent_expect=None):
    """row.update(rescore(...)); on any fault only row["lenient_error"] is set, so a run is never lost or altered."""
    try:
        row.update(rescore(recording_path, row, tool_cases, extract_json, agent_expect))
    except Exception as e:
        row["lenient_error"] = f"{type(e).__name__}: {e}"[:160]
    return row


# ----------------------------------------------------------------- self-test

def selftest():
    import os, shutil, tempfile
    fails = []

    def chk(c, m):
        if not c:
            fails.append(m)
    # the three real formats
    v = loads('```json {"name": "list_logs", "arguments": {"host": "web01"}} ```')
    chk(v == {"name": "list_logs", "arguments": {"host": "web01"}}, f"fenced text tool call parses: {v}")
    v = loads('Call:\n```json\n{"name": "list_hosts", "arguments": {}}\n```\nThen use {host} from the result.')
    chk(v == {"name": "list_hosts", "arguments": {}}, f"code fence wins over braces in the prose after it: {v}")
    v = loads("Final answer:\n{'attacker_ip': '10.0.0.5', 'initial_host': 'web01', 'done': True, 'x': None}")
    chk(v == {"attacker_ip": "10.0.0.5", "initial_host": "web01", "done": True, "x": None}, f"python dict parses: {v}")
    bad = '{"findings":[{"cwe":"CWE-89","line":45,"description":"a } in text","source":"min_stock"}}]'
    v = loads(bad)
    chk(v == {"findings": [{"cwe": "CWE-89", "line": 45, "description": "a } in text", "source": "min_stock"}]}, f"mismatched brackets repaired: {v}")
    chk(not sast_cases.parse_findings(bad)[1] and sast_cases.parse_findings(_repaired(bad))[1], "parse_findings rejects the raw reply, accepts the repaired one")
    # never parses prose, huge input or code
    chk(loads("I think the answer is web01, but I am not sure.") is None, "plain prose: None")
    chk(loads("[" * 150000) is None and loads("{'a': " * 5000) is None, "very deep nesting: None, no crash")
    big = '{"a": "' + "x" * 300000 + '"}'
    chk(loads(big) is None, "300,000-character input: None")
    for code in ("__import__('os').system('x')", "{'a': __import__('os').system('x')}", "[open('x')]", "{1, 2}",
                 "{'a': (1, 2)}", "(lambda: 1)()", "{'a': b'x'}"):
        chk(loads(code) is None, f"non-literal Python gives None: {code}")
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
        r = rescore(p, row)
        chk(r.get("tools_lenient") == 8, f"text call counts, wrong-argument text call and follow-up do not: {r.get('tools_lenient')}")
        chk(r.get("sast_tp_lenient") == sm["sast_tp"] and r.get("sast_fp_lenient") == sm["sast_fp"] and r.get("sast_parse_fail_lenient") == 0,
            f"valid strict answers: lenient == strict: {r}")
        chk(r.get("lenient_v") == 1 and "sqli_tp_lenient" not in r and "agent_score_lenient" not in r, f"only modules in the row: {sorted(r)}")
        chk(r["tools_lenient"] >= row["tools_ok"] and r["sast_tp_lenient"] >= row["sast_tp"], "lenient never lower than strict")
        chk(rescore(p, {"tools_ok": 10})["tools_lenient"] == 10, "max with the strict number")
        # a broken sast reply: strict misses it, lenient repairs it
        del lines[:]
        for c in cases:
            add("sast", f"sast {c['id']}", broken[c["id"]])
        p2 = os.path.join(d, "rec2.jsonl")
        with open(p2, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        st, _ = sast_cases.score_set(cases, broken, "sast")
        r2 = rescore(p2, {"sast_tp": st["sast_tp"]})
        chk(st["sast_parse_fail"] == 1 and r2["sast_parse_fail_lenient"] == 0 and r2["sast_tp_lenient"] == sm["sast_tp"] > st["sast_tp"],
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
            return rescore(pa, {"agent_score": strict(final)}, tc, bench_fit.extract_json, exp)
        py = "Final answer:\n" + repr(dict(exp))
        ra = agent_rec("a1.jsonl", py)
        chk(strict(py) == 0 and ra.get("agent_score_lenient") == 4, f"python-dict agent answer: strict {strict(py)}, lenient {ra}")
        wrong = "Final answer:\n" + repr(dict(exp, lateral_target="db02"))
        ra = agent_rec("a2.jsonl", wrong)
        chk(ra.get("agent_score_lenient") == 3, f"python-dict answer with a wrong value scores less: {ra}")
        js = json.dumps(dict(exp, attacker_ip="10.0.0.9"))
        ra = agent_rec("a3.jsonl", js)
        chk(strict(js) == 3 and ra.get("agent_score_lenient") == 3, f"valid strict answer: lenient == strict: {ra}")
        chk(rescore(os.path.join(d, "a1.jsonl"), {"agent_score": 0})["agent_score_lenient"] == 4, "agent: bench_fit imported when not passed in")
        # quoted call, retracted cut-off finding
        want = ("list_logs", {"host": "web01"})
        call = '{"name": "list_logs", "arguments": {"host": "web01"}}'
        chk(not _tool_case_ok({"content": "I will NOT run " + call + " because the host is unknown."}, *want), "quoted tool call in prose: no credit")
        chk(_tool_case_ok({"content": "```json\n" + call + "\n```"}, *want), "exactly a fenced call: counts")
        chk(_tool_case_ok({"content": call}, *want) and _tool_case_ok({"content": "Sure:\n" + call}, *want), "bare call, short lead-in: counts")
        cut = '{"findings":[{"cwe":"CWE-89","line":33,"description":"possible injection here, but no: on reflection this is safe'
        chk(loads(cut) is None, f"cut-off string is not closed by the repair: {loads(cut)}")
        # counts come from one pass; strict wins when it scored higher (also guards the max rule)
        del lines[:]
        for c in cases:
            add("sast", f"sast {c['id']}", "")
        p3 = os.path.join(d, "rec3.jsonl")
        with open(p3, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        r3 = rescore(p3, {"sast_tp": sm["sast_tp"], "sast_fp": 97, "sast_parse_fail": 98})
        chk(r3.get("sast_tp_lenient") == sm["sast_tp"] > 0, f"repaired pass lower than strict: tp_lenient stays at strict: {r3}")
        chk(r3.get("sast_fp_lenient") == 97 and r3.get("sast_parse_fail_lenient") == 98, f"strict pass wins: all three counts from the strict row: {r3}")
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
        apply(row, p4)
        chk(row.get("tools_lenient") == len(tc) and "lenient_error" not in row, f"malformed events skipped, rest computed: {row}")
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
        chk(rescore(p5, {"tools_ok": 0})["tools_lenient"] == len(tc), "a retried module: the last attempt's first replies count")
        # faults never alter the row
        row = {"tools_ok": 7, "x": 1}
        apply(row, os.path.join(d, "missing.jsonl"))
        chk(set(row) == {"tools_ok", "x", "lenient_error"} and row["tools_ok"] == 7, f"missing recording: only lenient_error set: {row}")
        g = globals()
        saved = g["rescore"]
        g["rescore"] = lambda *_a: (_ for _ in ()).throw(RuntimeError("boom"))
        try:
            row = {"tools_ok": 7, "sast_tp": 3}
            apply(row, p)
        finally:
            g["rescore"] = saved
        chk(row == {"tools_ok": 7, "sast_tp": 3, "lenient_error": "RuntimeError: boom"}, f"exception in rescore: row unchanged but lenient_error: {row}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    for m in fails:
        print("FAIL", m)
    print(f"lenient selftest: {'FAIL ' + str(len(fails)) if fails else 'ok'}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(selftest())
