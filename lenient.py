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


def selftest():
    """Run the self-tests in tests/engine_lenient.py (imported here, so the script does not load them otherwise)."""
    import os, sys
    tests_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests")
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    from engine_lenient import selftest as _t
    return _t()


def _run_selftest():
    fails = selftest()
    for m in fails:
        print("FAIL", m)
    print(f"lenient selftest: {'FAIL ' + str(len(fails)) if fails else 'ok'}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(_run_selftest())
