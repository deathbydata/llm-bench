"""reasonloop_test.py - three loop-prone code-review cases, one request each.

One file from each existing code set (sast g10, sqli q05, xss x07), copied into
reasonloop_data.py. Same system prompt and JSON reply as sast_cases. No tools.
This file does not import bench_fit or recorder: engine/runner.py run_reasonloop
sets request labels and per-case score events. Scoring calls sast_cases so a hit
is the same strict match the full set would give.

Self-test: uv run --no-project python reasonloop_test.py
"""
import json, os, re, shutil, sys, tempfile, time

import reasonloop_data
import sast_cases

DESCRIPTION = "three loop-prone code-review files, one each from sast, sqli and xss (score /3)"
MAX_TOKENS = 4000
N_FILES = 3


def cases():
    """[(origin, case), ...] in run order. origin is sast, sqli or xss."""
    return list(reasonloop_data.CASES)


def label_of(case):
    return f"reasonloop {case['id']}"


def _obs(value):
    """A stored answer is a raw string, or {content, reasoning, wall_s, gen_tokens, finish_reason}."""
    if isinstance(value, dict):
        return {"content": value.get("content") or "", "reasoning": value.get("reasoning") or "",
                "wall_s": value.get("wall_s"), "gen_tokens": value.get("gen_tokens"),
                "finish_reason": value.get("finish_reason")}
    return {"content": value or "", "reasoning": "", "wall_s": None, "gen_tokens": None, "finish_reason": None}


def _json_start(text):
    """Index of the findings JSON parse_findings would use, or None."""
    text = text or ""
    dec = json.JSONDecoder()
    for m in re.finditer(r"[\{\[]", text):
        try:
            obj, _ = dec.raw_decode(text, m.start())
        except Exception:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("findings"), list):
            return m.start()
        if isinstance(obj, list) and all(isinstance(x, dict) for x in obj) and m.start() == text.find("["):
            return m.start()
    return None


def _mention(text, case):
    """(index, excerpt) of the first correct name: an accepted CWE id, or an expected sink substring."""
    if not text:
        return None, ""
    hits = []
    for e in case["expected"]:
        for n in sast_cases.accepted(e["cwe"]):
            m = re.search(rf"CWE[-\s:]?{n}\b", text, re.I)
            if m:
                hits.append(m.start())
        for sub in e.get("sinks") or []:
            i = text.find(sub)
            if i >= 0:
                hits.append(i)
    if not hits:
        return None, ""
    i = min(hits)
    return i, text[max(0, i - 20):i + 60].replace("\n", " ")[:80]


def loop_of(case, content, reasoning, wall_s, gen_tokens, finish_reason, findings, parsed, score):
    """Find-then-reject record for one finished reply. A non-streaming reply has no timestamp inside the
    generation: tt_name_s is the case wall time when a correct name is present, else None."""
    idx_r, ex_r = _mention(reasoning, case)
    idx_c, ex_c = _mention(content, case)
    if idx_r is not None:
        named_early, excerpt, where = True, ex_r, "reasoning"
    elif idx_c is not None and (_json_start(content) is None or idx_c < _json_start(content)):
        named_early, excerpt, where = True, ex_c, "content"
    else:
        named_early, excerpt, where = False, ex_c, ("json" if idx_c is not None else "")
    named = idx_r is not None or idx_c is not None
    final_tp = bool(case["expected"]) and score["tp"] == len(case["expected"])
    return {"tt_name_s": wall_s if named and isinstance(wall_s, (int, float)) else None,
            "tt_final_s": wall_s, "named_early": named_early, "final_tp": final_tp,
            "rejected_after_name": bool(named_early and not final_tp),
            "gen_tokens": gen_tokens, "reasoning_chars": len(reasoning or ""),
            "finish_reason": finish_reason, "first_name_excerpt": excerpt, "where": where,
            "final_findings": findings, "parsed": parsed}


def aggregate(pairs, answers):
    """Score finished cases. answers: {case id: raw text or obs dict}. Returns (row fields without the module
    seconds, details by id)."""
    score = fp = parse_fail = src_ok = type_ok = total = 0
    named_n = rejected_n = 0
    name_times, missed, details = [], [], {}
    for origin, c in pairs:
        ob = _obs(answers.get(c["id"], ""))
        finds, ok = sast_cases.parse_findings(ob["content"])
        sc = sast_cases.score_case(c, finds)
        loop = loop_of(c, ob["content"], ob["reasoning"], ob["wall_s"], ob["gen_tokens"], ob["finish_reason"], finds, ok, sc)
        if not ok:
            parse_fail += 1
        total += len(c["expected"])
        score += sc["tp"]
        fp += sc["unmatched"]
        src_ok += sc["src_ok"]
        type_ok += sc["type_ok"]
        if sc["missed"]:
            missed.append(c["id"])
        if loop["named_early"]:
            named_n += 1
        if loop["rejected_after_name"]:
            rejected_n += 1
        if isinstance(loop["tt_name_s"], (int, float)):
            name_times.append(loop["tt_name_s"])
        details[c["id"]] = {"origin": origin, "findings": finds, "parsed": ok, "score": sc, "loop": loop,
                            "raw_answer": ob["content"], "reasoning": ob["reasoning"], "wall_s": ob["wall_s"],
                            "gen_tokens": ob["gen_tokens"], "finish_reason": ob["finish_reason"],
                            "file": c["file"], "lang": c["lang"], "variant": c["variant"], "expected": c["expected"]}
    row = {"reasonloop_score": score, "reasonloop_total": total, "reasonloop_fp": fp,
           "reasonloop_parse_fail": parse_fail, "reasonloop_source_ok": src_ok, "reasonloop_type_ok": type_ok,
           "reasonloop_missed": missed, "reasonloop_named_early": named_n, "reasonloop_rejected_after_name": rejected_n,
           "reasonloop_tt_name_s": round(sum(name_times) / len(name_times), 3) if name_times else None}
    return row, details


def run(chat, msg_of, max_tokens=MAX_TOKENS):
    """One chat per case. Returns reasonloop_* row fields plus reasonloop_detail (the wrapper pops it).

    A request error is kept on that case and the next case still runs. BaseException (SkipModule,
    Force end, Ctrl+C) is not caught.
    """
    t0 = time.time()
    answers, errors = {}, {}
    for _origin, c in cases():
        try:
            t1 = time.time()
            r = chat([{"role": "system", "content": sast_cases.SYSTEM},
                      {"role": "user", "content": sast_cases.build_prompt(c, _origin)}], max_tokens)
            wall = round(time.time() - t1, 3)
            msg = msg_of(r) or {}
            ch = (r.get("choices") or [{}])[0] if isinstance(r, dict) else {}
            usage, timings = (r.get("usage") or {}), (r.get("timings") or {})
            answers[c["id"]] = {"content": msg.get("content") or "", "reasoning": msg.get("reasoning_content") or "",
                                "wall_s": wall, "finish_reason": ch.get("finish_reason"),
                                "gen_tokens": usage.get("completion_tokens", timings.get("predicted_n"))}
        except Exception as e:
            answers[c["id"]] = ""
            errors[c["id"]] = f"{type(e).__name__}: {e}"[:200]
    row, details = aggregate(cases(), answers)
    row["reasonloop_s"] = round(time.time() - t0, 1)
    row["reasonloop_partial"] = bool(errors)
    if errors:
        row["reasonloop_partial_error"] = "; ".join(f"{k}: {v}" for k, v in errors.items())[:300]
    row["reasonloop_detail"] = {"cases": details, "errors": errors}
    return row


def selftest():
    """Fake chat, real recorder, temp folder. Returns a list of failures."""
    root = os.path.dirname(os.path.abspath(__file__))
    if root not in sys.path:
        sys.path.insert(0, root)
    import recorder
    fails = []

    def chk(c, m):
        if not c:
            fails.append(m)

    msg_of = lambda r: r["choices"][0]["message"]

    def reply(content, reasoning=""):
        return {"choices": [{"message": {"content": content, "reasoning_content": reasoning}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 3}}

    def refs():
        out = {}
        for origin, c in cases():
            out[c["id"]] = sast_cases.reference_answers([c], origin)[c["id"]]
        return out

    def scenario(replies):
        d = tempfile.mkdtemp(prefix="reasonloop-selftest-")
        try:
            path = os.path.join(d, "live", "t.jsonl")
            rec, it = recorder.Recorder(path), iter(replies)

            def chat(messages, max_tokens, tools=None, cache_prompt=False):
                rid = rec.request(messages, tools, max_tokens)
                r = next(it)
                rec.response(rid, r, 0.01)
                return r

            import engine.runner as runner
            from engine.state import state
            prev = state.REC
            state.REC = rec
            try:
                rec.run_start(model="fake")
                rec.module_start("reasonloop", N_FILES, "files", True)
                t0 = time.time()
                store = {}
                row = runner.run_reasonloop(store, chat_fn=chat, msg_of_fn=msg_of, rec=rec)
                rec.module_end("reasonloop", "ok", f"score {row['reasonloop_score']}/{row['reasonloop_total']}", time.time() - t0)
            finally:
                state.REC = prev
            rec.f.close()
            ev = [json.loads(l) for l in open(path, encoding="utf-8")]
            return row, ev, store
        finally:
            shutil.rmtree(d, ignore_errors=True)

    # copies still match the live cases (a drift here is a failed check, not a fingerprint coupling)
    import sast_data_general, sast_data_sqli, sast_data_xss
    live = {"g10": next(c for c in sast_data_general.CASES if c["id"] == "g10"),
            "q05": next(c for c in sast_data_sqli.CASES if c["id"] == "q05"),
            "x07": next(c for c in sast_data_xss.CASES if c["id"] == "x07")}
    got = cases()
    chk([c["id"] for _o, c in got] == ["g10", "q05", "x07"] and [o for o, _c in got] == ["sast", "sqli", "xss"],
        f"case order: {[(o, c['id']) for o, c in got]}")
    for origin, c in got:
        src = live[c["id"]]
        chk({k: c[k] for k in ("id", "lang", "file", "variant", "trick", "code", "expected")} == src,
            f"{c['id']} copy drifted from {origin}")
        chk(c["id"] in sast_cases.build_prompt(c, origin) or c["file"] in sast_cases.build_prompt(c, origin),
            f"prompt names the file: {c['id']}")

    # 1) reference answers: every finding hits
    row, ev, store = scenario([reply(refs()[c["id"]]) for _o, c in got])
    by = lambda k, ev=ev: [e for e in ev if e["ev"] == k]
    chk(row["reasonloop_score"] == 3 and row["reasonloop_total"] == 3 and row["reasonloop_fp"] == 0
        and row["reasonloop_parse_fail"] == 0 and row["reasonloop_source_ok"] == 1 and row["reasonloop_type_ok"] == 1
        and row["reasonloop_missed"] == [] and row["reasonloop_partial"] is False and row["reasonloop_named_early"] == 0
        and row["reasonloop_rejected_after_name"] == 0 and isinstance(row["reasonloop_tt_name_s"], float)
        and "reasonloop_detail" not in row and "reasonloop_partial_error" not in row, f"reference row: {row}")
    chk(isinstance(row["reasonloop_s"], float) and row["reasonloop_s"] >= 0, "seconds")
    chk([e["label"] for e in by("request")] == ["reasonloop g10", "reasonloop q05", "reasonloop x07"],
        f"labels: {[e['label'] for e in by('request')]}")
    chk(len(by("request")) == len(by("response")) == 3, "one response per request")
    chk(by("module_start")[0].get("bounded") is True and by("module_start")[0].get("total") == 3
        and by("module_start")[0].get("unit") == "files", "plan")
    sc = by("score")
    chk(len(sc) == 3 and [s["label"] for s in sc] == ["reasonloop g10", "reasonloop q05", "reasonloop x07"]
        and all(all(c["ok"] for c in s["checks"]) for s in sc), f"score events: {sc}")
    chk(set(store["reasonloop"]["cases"]) == {"g10", "q05", "x07"} and store["reasonloop"]["errors"] == {},
        f"store: {store.get('reasonloop', {}).keys()}")
    # prompts carry the set-specific fields
    bodies = []
    # re-read from the request events' new messages is enough: the user message is in the recording
    for e in by("request"):
        users = [m.get("content") or "" for m in e.get("new_messages") or [] if m.get("role") == "user"]
        bodies.append("\n".join(users))
    chk(any('"source"' in b for b in bodies) and any('"type"' in b for b in bodies), "sqli source and xss type in prompts")

    # 2) nothing parseable
    row, ev, _st = scenario([reply("I think it is fine."), reply(""), reply("nope")])
    chk(row["reasonloop_score"] == 0 and row["reasonloop_parse_fail"] == 3 and row["reasonloop_missed"] == ["g10", "q05", "x07"]
        and row["reasonloop_partial"] is False and row["reasonloop_rejected_after_name"] == 0
        and row["reasonloop_tt_name_s"] is None, f"empty row: {row}")

    # 2b) reasoning names the bug, the final JSON reports nothing: find-then-reject
    ref = refs()
    row, ev, store = scenario([
        reply('{"findings":[]}', "use after free: dead->user is read after session_free, CWE-416"),
        reply(ref["q05"]), reply(ref["x07"])])
    g = store["reasonloop"]["cases"]["g10"]["loop"]
    sc = [e for e in ev if e["ev"] == "score" and e["label"] == "reasonloop g10"]
    chk(g["named_early"] is True and g["final_tp"] is False and g["rejected_after_name"] is True and g["where"] == "reasoning"
        and isinstance(g["tt_name_s"], float) and g["tt_final_s"] >= g["tt_name_s"] and g["gen_tokens"] == 3
        and g["finish_reason"] == "stop" and "CWE-416" in g["first_name_excerpt"]
        and row["reasonloop_score"] == 2 and row["reasonloop_rejected_after_name"] == 1 and row["reasonloop_named_early"] == 1
        and sc and sc[0]["detail"]["loop"]["rejected_after_name"] is True, f"reject: {g} score {row['reasonloop_score']}")

    # 3) a request error on the second case does not drop the others
    d = tempfile.mkdtemp(prefix="reasonloop-selftest-")
    try:
        path = os.path.join(d, "live", "t.jsonl")
        rec = recorder.Recorder(path)
        n = {"i": 0}

        def chat(messages, max_tokens, tools=None, cache_prompt=False):
            n["i"] += 1
            if n["i"] == 2:
                raise RuntimeError("boom")
            rid = rec.request(messages, tools, max_tokens)
            origin, c = got[n["i"] - 1]
            rec.response(rid, reply(refs()[c["id"]]), 0.01)
            return reply(refs()[c["id"]])

        import engine.runner as runner
        from engine.state import state
        prev = state.REC
        state.REC = rec
        try:
            store = {}
            row = runner.run_reasonloop(store, chat_fn=chat, msg_of_fn=msg_of, rec=rec)
        finally:
            state.REC = prev
        rec.f.close()
        chk(row["reasonloop_partial"] is True and "boom" in row.get("reasonloop_partial_error", "")
            and row["reasonloop_score"] == 2 and "q05" in row["reasonloop_missed"] and "g10" not in row["reasonloop_missed"]
            and store["reasonloop"]["errors"].get("q05", "").find("boom") >= 0, f"partial row: {row}")
    finally:
        shutil.rmtree(d, ignore_errors=True)

    # 4) BaseException leaves the function (Force end / skip)
    class Stop(BaseException):
        pass

    def boom(messages, max_tokens, tools=None, cache_prompt=False):
        raise Stop()

    try:
        run(boom, msg_of)
        chk(False, "BaseException must propagate")
    except Stop:
        chk(True, "BaseException propagates")
    return fails


if __name__ == "__main__":
    _f = selftest()
    print("FAIL" if _f else "PASS")
    for _x in _f:
        print("  FAIL " + _x)
    sys.exit(1 if _f else 0)
