"""Skeleton of a harness test module (docs/test-template.md).  Not registered anywhere, never run by the harness.

Copy it to <name>_test.py and rename tmpl / TMPL.  Rules shown here:
  - the module never imports bench_fit or recorder: bench_fit hands in chat(), msg_of(), parse_args() and an on_tool hook;
  - the module has no recording calls, so the file can be fingerprinted (FP_FILES) without recorder edits changing the hash;
  - bench_fit's wrapper (run_tmpl below) sets the request labels, records every tool result and one score per case.
Self-test: uv run --no-project python devtools/test_template.py   (no model, no ports, temp folder only)
"""
import json, os, shutil, sys, tempfile, time

DESCRIPTION = "template: ask for 6*7 with an echo tool, score 1 if the final answer is 42"
MAX_TURNS = 4
SYSTEM = "You are a calculator. Use the echo tool to check your work, then answer with just the number."
USER = "What is 6*7? You have at most {n} turns."
FORCE = "Turn limit reached. Answer now with just the number; do not call a tool."
TOOLS = [{"type": "function", "function": {"name": "echo", "description": "Return the text it is given.",
          "parameters": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}}}]


def call_tool(name, args):
    """-> (result text, valid).  An unknown tool or bad arguments is valid=False with an ERROR text, never an exception."""
    if name == "echo" and isinstance(args, dict) and isinstance(args.get("text"), str):
        return args["text"], True
    return f"ERROR: unknown tool or bad arguments: {name}", False


def run(chat, msg_of, parse_args, max_turns=MAX_TURNS, on_tool=None):
    """Returns the row fields (all prefixed tmpl_) plus tmpl_cases: [{id, checks, detail}] for one score event per case."""
    t0 = time.time()
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": USER.format(n=max_turns)}]
    calls = invalid = turns = 0
    final = err = ""
    for turns in range(1, max_turns + 1):
        try:
            m = msg_of(chat(msgs, 1000, tools=TOOLS))
        except RuntimeError as e:                      # a request error: keep what was done, mark the run partial
            err = f"chat failed: {e}"[:200]
            break
        tcs = m.get("tool_calls") or []
        msgs.append({"role": "assistant", "content": m.get("content") or "", **({"tool_calls": tcs} if tcs else {})})
        if not tcs:
            final = m.get("content") or ""
            break
        for tc in tcs:
            calls += 1
            fn, pargs = tc.get("function", {}), None
            try:
                pargs = parse_args(fn)
                res, valid = call_tool(fn.get("name", ""), pargs)
            except Exception:
                res, valid = "ERROR: arguments are not valid JSON", False
            invalid += 0 if valid else 1
            if on_tool:                                # the wrapper records it (REC.tool_result)
                on_tool(fn.get("name", ""), pargs, res, valid)
            msgs.append({"role": "tool", "tool_call_id": tc.get("id", ""), "content": res})
    forced = False
    if not final and not (err and turns <= 1):         # turn cap hit while still calling tools: one last call, no tools offered
        forced = True
        msgs.append({"role": "user", "content": FORCE})
        try:
            final = msg_of(chat(msgs, 1000)).get("content") or ""
        except Exception:
            final = ""
    ok = final.strip() == "42"
    row = {"tmpl_score": int(ok), "tmpl_total": 1, "tmpl_turns": turns - 1 if err else turns, "tmpl_calls": calls,
           "tmpl_invalid": invalid, "tmpl_max_turns": max_turns, "tmpl_forced_final": bool(forced and final),
           "tmpl_finished": bool(final), "tmpl_s": round(time.time() - t0, 1), "tmpl_answer": final.strip()[:300],
           "tmpl_partial": bool(err)}
    if err:
        row["tmpl_partial_error"] = err
    row["tmpl_cases"] = [{"id": "answer", "checks": [{"id": "finished", "name": "gave a final answer", "ok": bool(final)},
                                                      {"id": "correct", "name": "answer is 42", "ok": ok}],
                          "detail": {"answer": final.strip()[:300], "forced": bool(forced)}}]
    return row


def run_tmpl(REC, chat, msg_of, parse_args, max_turns=MAX_TURNS):
    """What bench_fit's _module_table lambda calls (cf. run_scanplus): labels, tool results and per-case scores."""
    st = {"turn": 0}

    def lchat(messages, max_tokens, tools=None, cache_prompt=False):
        st["turn"] += 1
        REC.set_label(f"tmpl turn {st['turn']}" if tools else "tmpl final")      # the forced final offers no tools
        return chat(messages, max_tokens, tools=tools, cache_prompt=cache_prompt)
    row = run(lchat, msg_of, parse_args, max_turns, on_tool=lambda n, a, r, v: REC.tool_result(n, a, r, v))
    for c in row.pop("tmpl_cases"):
        REC.score("tmpl", f"tmpl {c['id']}", checks=c["checks"], detail=c["detail"])
    return row


# ------------------------------------------------------------------ self-test: fake chat, real recorder in a temp folder
def selftest():
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import recorder
    fails = []
    chk = lambda c, m: None if c else fails.append(m)
    msg_of = lambda r: r["choices"][0]["message"]
    parse_args = lambda fn: json.loads(fn.get("arguments") or "{}")

    def reply(content="", calls=None):
        tcs = [{"id": f"c{i}", "type": "function", "function": {"name": n, "arguments": a}} for i, (n, a) in enumerate(calls or [])]
        return {"choices": [{"message": {"content": content, **({"tool_calls": tcs} if tcs else {})}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 3}}

    def scenario(replies, max_turns):
        d = tempfile.mkdtemp(prefix="tmpl-selftest-")
        try:
            path = os.path.join(d, "live", "t.jsonl")
            rec, it = recorder.Recorder(path), iter(replies)

            def chat(messages, max_tokens, tools=None, cache_prompt=False):      # same two calls as bench_fit.chat
                rid = rec.request(messages, tools, max_tokens)
                r = next(it)
                rec.response(rid, r, 0.01)
                return r
            rec.run_start(model="fake")
            rec.module_start("tmpl", max_turns, "turns", False)                  # run_modules does these two in a real run
            t0 = time.time()
            row = run_tmpl(rec, chat, msg_of, parse_args, max_turns)
            rec.module_end("tmpl", "ok", f"score {row['tmpl_score']}/{row['tmpl_total']}", time.time() - t0)
            rec.f.close()
            return row, [json.loads(l) for l in open(path, encoding="utf-8")]
        finally:
            shutil.rmtree(d, ignore_errors=True)

    # 1) a bad tool call, a good one, then the answer
    row, ev = scenario([reply(calls=[("nope", "{}")]), reply(calls=[("echo", '{"text": "42"}')]), reply("42")], MAX_TURNS)
    by = lambda k: [e for e in ev if e["ev"] == k]
    chk(row["tmpl_score"] == 1 and row["tmpl_turns"] == 3 and row["tmpl_calls"] == 2 and row["tmpl_invalid"] == 1
        and row["tmpl_finished"] and not row["tmpl_forced_final"], f"row: {row}")
    chk(all(k in row for k in ("tmpl_score", "tmpl_total", "tmpl_turns", "tmpl_s", "tmpl_answer")) and "tmpl_cases" not in row, "row fields")
    chk([by("module_start")[0].get(k) for k in ("module", "total", "unit", "bounded")] == ["tmpl", 4, "turns", False], "module_start with a plan")
    chk(by("module_end")[0]["status"] == "ok" and by("module_end")[0]["headline"], "module_end with status and headline")
    chk(len(by("request")) == len(by("response")) == 3, "one response per request")
    chk([e["label"] for e in by("request")] == ["tmpl turn 1", "tmpl turn 2", "tmpl turn 3"], f"labels: {[e['label'] for e in by('request')]}")
    tr = by("tool_result")
    chk([(t["name"], t["valid"]) for t in tr] == [("nope", False), ("echo", True)], f"every tool result recorded: {tr}")
    chk([t["id"] for t in tr] == [1, 2] and set(t["id"] for t in tr) <= {e["id"] for e in by("request")}, "each tool result ties to the request that made the call")
    chk([p["kind"] for p in by("problem")] == ["invalid_tool_call"], f"an invalid call is a problem: {by('problem')}")
    sc = by("score")
    chk(len(sc) == 1 and sc[0]["label"] == "tmpl answer" and [c["ok"] for c in sc[0]["checks"]] == [True, True], f"score event: {sc}")
    # 2) never stops calling tools: one forced final without tools, not counted as a turn
    row, ev = scenario([reply(calls=[("echo", '{"text": "x"}')])] * 2 + [reply("42")], 2)
    rq = [e for e in ev if e["ev"] == "request"]
    chk(row["tmpl_forced_final"] and row["tmpl_turns"] == 2 and row["tmpl_score"] == 1, f"forced final row: {row}")
    chk(len(rq) == 3 and rq[-1]["tools"] == [] and rq[-1]["label"] == "tmpl final" and rq[0]["tools"] == ["echo"], f"forced final is a request without tools: {rq[-1]}")
    return fails


if __name__ == "__main__":
    _f = selftest()
    print("FAIL" if _f else "PASS")
    for _x in _f:
        print("  FAIL " + _x)
    sys.exit(1 if _f else 0)
