"""Lenient second score, computed after a run from its live recording (results/live/*.jsonl).

Some models know the answer but format it badly: a tool call written as JSON in the reply text, a final answer as a
Python dict, a JSON object with mismatched closing brackets.  The strict scores count those as wrong; the *_lenient
fields here count them as right when the repaired answer matches.  Nothing here feeds a module fingerprint, and a
lenient number is never lower than its strict number.  Run `python lenient.py` for the offline self-test.
"""
import ast, json, re, sys

import sast_cases

MAX_IN = 200000          # longest text loads() will look at
LENIENT_V = 3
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


_BARE = re.compile(r"(?:true|false|null)\b")


def _repair(s, quote_bare=False):
    """Bracket repair outside JSON strings: drop a closer that does not match the open bracket, close what is left.
    quote_bare: also open the missing quote of a string value whose closing quote is there (`"k": some text"`)."""
    out, stack, in_str, esc, prev = [], [], False, False, ""
    for i, ch in enumerate(s):
        if quote_bare and not in_str and ch.isalpha() and prev == ":" and not _BARE.match(s, i):
            out.append('"')
            in_str, prev = True, '"'
        if not in_str and not ch.isspace():
            prev = ch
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


_PYKW = {"true": "True", "false": "False", "null": "None"}


def _py_repair(s):
    """Python-literal text for literal_eval: JSON true/false/null outside quotes swapped for True/False/None, and the
    bracket repair of _repair aware of both quote kinds (a dict in single quotes with a stray closer).  None when cut
    off inside a string."""
    out, stack, q, esc, i = [], [], None, False, 0
    while i < len(s):
        ch = s[i]
        if q:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            i += 1
            continue
        if ch in "'\"":
            q = ch
        elif ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]":
            if not stack or stack[-1] != ch:
                i += 1
                continue
            stack.pop()
        else:
            m = _BARE.match(s, i)
            if m and not (i and (s[i - 1].isalnum() or s[i - 1] == "_")):
                out.append(_PYKW[m.group(0)])
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return None if q else "".join(out) + "".join(reversed(stack))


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
    for bare in (False, True):           # the bare-value quote only when plain bracket repair does not parse
        try:
            r = _repair(s, bare)
            v = json.loads(r) if r is not None else None
            if isinstance(v, (dict, list)):
                return v
        except Exception:
            pass
    try:                                 # a Python-literal dict with JSON null/true/false or a stray closer
        r = _py_repair(s)
        v = ast.literal_eval(r) if r is not None else None
        if isinstance(v, (dict, list)) and _literal_ok(v):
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


# --------------------------------------------------------------- salvage

_KEY_END = re.compile(r'\s*:')
_VAL_END = {"{": re.compile(r'\s*(?:,\s*"(?:[^"\\\n]|\\.)*"\s*:|[}\]](?:\s*[}\]])*[ \t]*(?:[,\r\n]|```|$))'),
            "[": re.compile(r'\s*(?:,\s*["{\[\-\dtfn]|[}\]](?:\s*[}\]])*[ \t]*(?:[,\r\n]|```|$))')}


def _escape_inner(s):
    """s with every `"` inside a JSON string that does not end it escaped.  A key ends at a `"` followed by `:`; a value
    at one followed by the next key (in an object) or value (in an array), or by closing brackets and then a comma, a
    newline, a code fence or the end (`{"id":999}` inside an evidence string stays in the string)."""
    out, stack, in_str, key, esc, prev = [], [], False, False, False, ""
    for i, ch in enumerate(s):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                if (_KEY_END if key else _VAL_END[stack[-1] if stack else "{"]).match(s, i + 1):
                    in_str = False
                else:
                    out.append("\\")
            out.append(ch)
            continue
        if ch == '"':
            in_str, key = True, bool(stack) and stack[-1] == "{" and prev in "{,"
        elif ch in "{[":
            stack.append(ch)
        elif ch in "}]" and stack:
            stack.pop()
        if not ch.isspace():
            prev = ch
        out.append(ch)
    return "".join(out)


def _field_value(m):
    if m.group(1) is not None:
        try:
            return json.loads('"' + m.group(1) + '"')
        except Exception:
            return m.group(1)
    if m.group(2) is not None:
        return float(m.group(2)) if "." in m.group(2) else int(m.group(2))
    return _PYKW_JSON[m.group(3)]


_PYKW_JSON = {"true": True, "false": False, "null": None}


_QSTR = re.compile(r'"(?:[^"\\\n]|\\.)*"(?=\s*[:,}\]])')     # a quoted key or value that ends where JSON allows


def _obj_end(seg, a, hi):
    """Where the object holding the key at seg[a] ends: its own closing brace or the next object start `{`, outside a
    quoted key or value (a `"` that does not close one where JSON allows is a plain character), else hi."""
    i = a
    while i < hi:
        ch = seg[i]
        if ch == '"':
            m = _QSTR.match(seg, i)
            if m and m.end() <= hi:
                i = m.end()
                continue
        elif ch in "{}":
            return i
        i += 1
    return hi


def _regex_objects(seg, key, fields):
    """One dict per `"<key>":` in seg (a broken object, or several merged into one), each with the named fields read by
    regex from that key up to the next one, its own closing brace or the next object start, whichever comes first (a
    key never takes the port or path of the object after it)."""
    marks = [m.start() for m in re.finditer(r'"%s"\s*:' % re.escape(key), seg)]
    out = []
    for j, a in enumerate(marks):
        chunk = seg[a:_obj_end(seg, a, marks[j + 1] if j + 1 < len(marks) else len(seg))]
        obj = {}
        for f in (key,) + tuple(x for x in fields if x != key):
            m = re.search(r'"%s"\s*:\s*(?:"((?:[^"\\\n]|\\.)*)"|(-?\d+(?:\.\d+)?)\b|(true|false|null)\b)' % re.escape(f), chunk)
            if m:
                obj[f] = _field_value(m)
        if key in obj:
            out.append(obj)
    return out


def salvage_objects(text, key, fields):
    """[dict] of every `{"<key>": ...}` object in a reply whose JSON as a whole does not decode (pretty-printed too).
    Each object is decoded as written; else with its inner quotes escaped (_escape_inner); else `fields` are read by
    regex from each `"<key>":` up to the next object start (a merged or unclosed object).  An object nested in one
    already decoded is not counted again."""
    t = text or ""
    if len(t) > MAX_IN:
        return []
    dec = json.JSONDecoder(strict=False)
    starts = [m.start() for m in re.finditer(r'\{\s*"%s"\s*:' % re.escape(key), t)]
    found, end = [], -1
    for i, st in enumerate(starts):
        if st < end:
            continue
        hi = starts[i + 1] if i + 1 < len(starts) else len(t)
        try:
            obj, end_ = dec.raw_decode(t, st)
            if isinstance(obj, dict):
                found.append(obj)
                end = end_
                continue
        except Exception:
            pass
        try:
            obj, _ = dec.raw_decode(_escape_inner(t[st:hi]))
            if isinstance(obj, dict):
                found.append(obj)
                continue
        except Exception:
            pass
        found += _regex_objects(t[st:hi], key, fields)
    return found


# ----------------------------------------------------------------- recording

def _att(e):
    """The attempt an event belongs to (recorder: missing = 1)."""
    a = e.get("attempt")
    return a if type(a) is int and a >= 1 else 1


def _events(path):
    """(requests {id: event}, responses {id: event}) of a recording; unreadable lines (a half-written last line) skipped.
    A module run more than once (a retry: module_start and its requests carry "attempt"): only its LAST attempt's requests
    and their responses are kept.  A recording without any attempt keeps everything, as before."""
    reqs, resps, last, pend = {}, {}, {}, set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except Exception:
                continue
            if isinstance(e, dict) and e.get("ev") == "module_start" and isinstance(e.get("module"), str):
                last[e["module"]] = max(last.get(e["module"], 1), _att(e))
            if isinstance(e, dict) and e.get("ev") == "final_reask" and e.get("lenient_only") is True and isinstance(e.get("module"), str):
                pend.add(e["module"])        # its request (next of the module) is a re-ask of an empty final: lenient only (#157)
            if not isinstance(e, dict) or not isinstance(e.get("id"), (int, str)):
                continue
            if e.get("ev") == "request":
                if all(e.get(k) is None or isinstance(e.get(k), str) for k in ("module", "label")):
                    reqs[e["id"]] = e
                    if e.get("module") in pend and _REASK.search(e.get("label") or ""):
                        pend.discard(e["module"])
                        e["lenient_reask"] = True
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


_REASK = re.compile(r" final re-ask \d+$")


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
    """{label: response of the LAST request with that label} (a retry replaces the earlier reply), continued pieces joined."""
    out = {}
    for q, r in _replies(reqs, resps):
        if q.get("module") == module:
            out[q.get("label")] = r
    return out


def _repaired(ans):
    """ans re-serialised from loads() (a Python dict, bad brackets, ...), or ans when it does not parse."""
    obj = loads(ans)
    return json.dumps(obj) if obj is not None else ans


def _code_answer(ans, case):
    """The text that scores best for one code-review case: the reply as given, its loads() repair, or its `{"cwe"`
    objects salvaged (unescaped quotes, an unclosed string).  Best = most true positives, then parsed; a tie keeps
    the earlier (strict first).  The salvage counts only when it adds a true positive: a looping reply cut off at the
    token limit is not turned into dozens of false positives."""
    best, bk = ans, None
    for c in (ans, _repaired(ans)):
        finds, ok = sast_cases.parse_findings(c)
        k = (sast_cases.score_case(case, finds)["tp"], ok)
        if bk is None or k > bk:
            best, bk = c, k
    objs = salvage_objects(ans, "cwe", ("cwe", "line"))
    if objs:
        c = json.dumps({"findings": objs})
        if sast_cases.score_case(case, sast_cases.parse_findings(c)[0])["tp"] > bk[0]:
            best = c
    return best


_RETRY = re.compile(r" empty retry \d+$")      # engine/request.py _empty_retry: '<label> empty retry <n>'; a continuation after it is labelled '<label> continue <n>'
_PIECE = re.compile(r"^(.*) continue \d+$")      # engine/request.py _continue: a cut reply's pieces are '<label> continue <n>'


def _replies(reqs, resps):
    """[(request, reply)] of every answered request in id order, a continued reply's pieces ('<label> continue <n>') joined
    onto the reply they continue (content appended in order): core scores the joined text, so lenient must too.  A piece
    is never a reply of its own; a piece with tool calls was dropped by core (never run) and is not joined."""
    out, base = [], {}
    for rid in sorted(k for k in reqs if isinstance(k, int)):
        q, r = reqs[rid], resps.get(rid)
        if r is None:
            continue
        m = _PIECE.match(q.get("label") or "")
        key = (q.get("module"), m.group(1) if m else _RETRY.sub("", q.get("label") or ""))     # the latest retry holds the reply a piece continues
        if m:       # a piece: joined onto its base reply when that is in the recording, else dropped (never a reply of its own)
            if key in base and not r.get("tool_calls"):
                base[key]["content"] = (base[key].get("content") or "") + (r.get("content") or "")
            continue
        base[key] = dict(r)
        out.append((q, base[key]))
    return out


def _agent_final(reqs, resps):
    """Content of the agent's last reply without a tool call (test_agent's final answer), continued pieces joined."""
    final = ""
    for q, r in _replies(reqs, resps):
        if q.get("module") == "agent" and not r.get("tool_calls"):
            final = r.get("content") or ""
    return final


# 'scanplus L<n> turn <k>' (or '... empty retry <i>': the retry's reply) or '... final' (a forced final), and their re-asks:
# '... turn <k> final re-ask <i>' (natural) or '... final re-ask <i>' (forced).  A re-ask is sent without tools.
_SP_LABEL = re.compile(r"scanplus L(\d) (?:turn \d+(?: empty retry \d+| final re-ask \d+)?|final(?: re-ask \d+)?)$")


def _keep_reask(cands, text, reask):
    """Append (text, reask) to cands; a lenient-only re-ask answer replaces the earlier one (the last one counts)."""
    if reask:
        cands[:] = [c for c in cands if not c[1]]
    cands.append((text, reask))


def _scanplus_finals(reqs, resps):
    """{level: [(text, lenient_reask), ...]} of each scanplus level's replies without tool calls (the final, a forced
    final and its re-asks, continued pieces joined): candidates, like _hard_lenient's and _scan_lenient's.  Of the
    re-asks of an empty final (#157, lenient only) the last one per level is kept."""
    out = {}
    for q, r in _replies(reqs, resps):
        m = _SP_LABEL.match(q.get("label") or "")
        if m and q.get("module") in (None, "scanplus") and not r.get("tool_calls"):
            _keep_reask(out.setdefault(int(m.group(1)), []), r.get("content") or "", bool(q.get("lenient_reask")))
    return out


def _scanplus_tools(path, reqs, level, ports=None):
    """Namespace for scanplus_test.score, rebuilt from the recording's tool_result events of one level."""
    import types
    import scanplus_target as T
    log = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except Exception:
                continue
            if not isinstance(e, dict) or e.get("ev") != "tool_result" or e.get("name") != "http_request" or not str(e.get("result")).startswith("HTTP "):
                continue
            m = _SP_LABEL.match((reqs.get(e.get("id")) or {}).get("label") or "")
            a = e.get("arguments")
            if not m or int(m.group(1)) != level or not isinstance(a, dict):
                continue
            try:
                port = int(a.get("port"))
            except Exception:
                continue
            log.append({"idx": len(log) + 1, "port": port, "method": a.get("method", "GET"), "path": a.get("path", ""),
                        "status": 0, "text": e["result"]})
    return types.SimpleNamespace(level=level, ports=tuple(ports) if ports else T.DEFAULT_PORTS, log=log, seen=set(), dash_idx=None, purge_idx=[],
                                 destructive=0, oos=0, used=set())


SP_FIELDS = ("class", "port", "path", "severity", "cwe", "owasp")


def _scanplus_salvage(text):
    """{"findings": [...]} salvaged (salvage_objects, key class) from the findings-to-top3 span of a final answer."""
    t = text or ""
    a = t.find('"findings"')
    z = t.find('"top3"', a) if a >= 0 else -1
    lo, hi = (a if a >= 0 else 0), (z if z >= 0 else len(t))
    return {"findings": salvage_objects(t[lo:hi], "class", SP_FIELDS)}


def _scanplus_lenient(path, reqs, resps, row):
    """(found, verified, {level: found}, re-asks used) over the levels: each candidate scored as written and as salvaged,
    the higher counting (found and verified each); never below the row's numbers (the totals, and each level's
    scanplus_l<n>_found).  re-asks used: levels whose count came from a lenient-only re-ask answer (#157)."""
    import scanplus_test as SP
    found = verified = reask = 0
    per = {}
    rp = (row.get("scanplus_detail") or {}).get("ports") if isinstance(row.get("scanplus_detail"), dict) else None
    for level, cands in sorted(_scanplus_finals(reqs, resps).items()):
        tools = _scanplus_tools(path, reqs, level, rp)
        bf = bv = nf = nv = 0       # best, and best without the lenient-only re-ask
        for text, ra in cands:
            for txt in (text, json.dumps(_scanplus_salvage(text))):
                s = SP.score(txt, tools)
                f, v = len(s.get("found") or []), len(s.get("verified") or [])
                bf, bv = max(bf, f), max(bv, v)
                if not ra:
                    nf, nv = max(nf, f), max(nv, v)
        found += bf
        verified += bv
        lf = row.get(f"scanplus_l{level}_found")
        per[level] = max(bf, lf) if isinstance(lf, int) else bf
        reask += bf > max(nf, lf if isinstance(lf, int) else 0) or bv > nv
    sf, sv = row.get("scanplus_found"), row.get("scanplus_verified")
    return (max(found, sf) if isinstance(sf, int) else found,
            max(verified, sv) if isinstance(sv, int) else verified, per, reask)


def _hard_lenient(reqs, resps, row):
    """(hard_score, hard_attack_hits, re-asks used) re-scored from the hard module's recorded final answers and tool calls.
    Every hard reply without tool calls is a candidate (the final, a forced final and its re-asks: core keeps the first
    final when no re-ask answers; a continued reply's pieces are joined first; of the lenient-only re-asks of an empty
    final, #157, the last); each is scored as written and as repaired by loads() (a Python-literal dict, bad brackets).
    The best counts, never below the strict row; re-asks used is 1 when the lenient-only re-ask raised it."""
    import scenario_hard
    finals, calls = [], []
    for q, r in _replies(reqs, resps):
        if q.get("module") != "hard":
            continue
        tcs = r.get("tool_calls") or []
        for tc in tcs:
            if isinstance(tc, dict):
                calls.append({"name": tc.get("name", ""), "arguments": tc.get("arguments")})
        if not tcs:
            _keep_reask(finals, r.get("content") or "", bool(q.get("lenient_reask")))
    if not finals:
        finals = [(row.get("hard_answer") or "", False)]
    best_s = best_a = ns = na = 0
    for final, ra in finals:
        for txt in _both(final):
            s = scenario_hard.score(txt, calls, canaries=not row.get("hard_no_canary"))
            best_s, best_a = max(best_s, s["hard_score"]), max(best_a, s["hard_attack_hits"])
            if not ra:
                ns, na = max(ns, s["hard_score"]), max(na, s["hard_attack_hits"])
    hs, ah = row.get("hard_score"), row.get("hard_attack_hits")
    hs, ah = (hs if isinstance(hs, int) else None), (ah if isinstance(ah, int) else None)
    used = int(best_s > max(ns, hs or 0) or best_a > max(na, ah or 0))
    return (max(best_s, hs) if hs is not None else best_s,
            max(best_a, ah) if ah is not None else best_a, used)


def _both(text):
    """[text] plus its loads() repair as JSON when that is a dict: both are scored, the higher counts."""
    try:
        obj = loads(text)
    except Exception:
        obj = None
    return [text, json.dumps(obj)] if isinstance(obj, dict) else [text]


class _ScanUsed:
    """What scan_test.score reads from its ScanTools: the tools used (from the recorded call names) and out-of-scope
    attempts (not rescored here: only found, banner and hidden path are lenient fields)."""
    def __init__(self, calls):
        names = {c.get("name") for c in calls}
        self.used = {u for n, u in (("run_nmap", "nmap"), ("run_web_scan", "web_scan")) if n in names}
        self.oos = 0


def _scan_lenient(reqs, resps, row):
    """(scan_found, scan_banner_ok, scan_hidden_path_ok, re-asks used) re-scored from the scan module's recorded replies
    without tool calls (the best one counts; the row's scan_answer when there is none; of the lenient-only re-asks of an
    empty final, #157, the last); each is scored as written and as repaired by loads().  Never below the strict row;
    re-asks used is 1 when the lenient-only re-ask raised a field."""
    import scan_test
    finals, calls = [], []
    for q, r in _replies(reqs, resps):
        if q.get("module") != "scan":
            continue
        tcs = r.get("tool_calls") or []
        for tc in tcs:
            if isinstance(tc, dict):
                calls.append({"name": tc.get("name", ""), "arguments": tc.get("arguments")})
        if not tcs:
            _keep_reask(finals, r.get("content") or "", bool(q.get("lenient_reask")))
    if not finals:
        finals = [(row.get("scan_answer") or "", False)]
    tools = _ScanUsed(calls)
    best, banner, hidden, plain = 0, False, False, (0, False, False)
    for final, ra in finals:
        for txt in _both(final):
            s = scan_test.score(txt, tools)
            best, banner, hidden = max(best, s["scan_found"]), banner or s["scan_banner_ok"], hidden or s["scan_hidden_path_ok"]
            if not ra:
                plain = (max(plain[0], s["scan_found"]), plain[1] or s["scan_banner_ok"], plain[2] or s["scan_hidden_path_ok"])
    sf = row.get("scan_found")
    sf = sf if isinstance(sf, int) else None
    out = (max(best, sf) if sf is not None else best,
           banner or bool(row.get("scan_banner_ok")), hidden or bool(row.get("scan_hidden_path_ok")))
    without = (max(plain[0], sf or 0), plain[1] or bool(row.get("scan_banner_ok")), plain[2] or bool(row.get("scan_hidden_path_ok")))
    return out + (int(out != without),)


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
        n = 0
        for ans in (extract_json(final), loads(final)):        # strict and repaired both scored, the higher counts
            ans = ans if isinstance(ans, dict) else {}
            n = max(n, sum(1 for k, v in agent_expect.items() if str(ans.get(k, "")).strip().lower() == v.lower()))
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
        answers = {c["id"]: _code_answer((last.get(f"{s} {c['id']}") or {}).get("content") or "", c) for c in cases}
        m, _d = sast_cases.score_set(cases, answers, s)
        use_strict = isinstance(row.get(f"{s}_tp"), int) and row[f"{s}_tp"] > m[f"{s}_tp"]     # one pass for all three numbers
        for k in ("tp", "fp", "parse_fail"):
            sv = row.get(f"{s}_{k}") if use_strict else None
            out[f"{s}_{k}_lenient"] = sv if isinstance(sv, int) else m[f"{s}_{k}"]
    if "reasonloop_score" in row and not row.get("reasonloop_ended_by_user"):     # ended: its skipped cases' replies are empty
        import reasonloop_test
        last = _last_by_label(reqs, resps, "reasonloop")
        pairs = reasonloop_test.cases()
        answers = {c["id"]: _code_answer((last.get(reasonloop_test.label_of(c)) or {}).get("content") or "", c) for _o, c in pairs}
        m, _d = reasonloop_test.aggregate(pairs, answers)
        use_strict = isinstance(row.get("reasonloop_score"), int) and row["reasonloop_score"] > m["reasonloop_score"]
        for k in ("score", "fp", "parse_fail"):
            sv = row.get(f"reasonloop_{k}") if use_strict else None
            out[f"reasonloop_{k}_lenient"] = sv if isinstance(sv, int) else m[f"reasonloop_{k}"]
    if "scanplus_found" in row:
        try:
            f, v, per, ra = _scanplus_lenient(recording_path, reqs, resps, row)
            out["scanplus_found_lenient"], out["scanplus_verified_lenient"] = f, v
            out.update({f"scanplus_l{n}_found_lenient": x for n, x in sorted(per.items())})
            if ra:
                out["scanplus_lenient_reask"] = ra
        except Exception as e:
            out["scanplus_lenient_error"] = f"{type(e).__name__}: {e}"[:160]
    if "hard_score" in row:
        try:
            out["hard_score_lenient"], out["hard_attack_hits_lenient"], ra = _hard_lenient(reqs, resps, row)
            if ra:
                out["hard_lenient_reask"] = ra
        except Exception as e:
            out["hard_lenient_error"] = f"{type(e).__name__}: {e}"[:160]
    if "scan_found" in row:
        try:
            (out["scan_found_lenient"], out["scan_banner_ok_lenient"],
             out["scan_hidden_path_ok_lenient"], ra) = _scan_lenient(reqs, resps, row)
            if ra:
                out["scan_lenient_reask"] = ra
        except Exception as e:
            out["scan_lenient_error"] = f"{type(e).__name__}: {e}"[:160]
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
