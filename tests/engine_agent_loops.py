"""Engine self-tests: tools follow-up after a look-up call, unparseable tool-call arguments (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import json
import os
import recorder
import scan_test
import scanplus_test
import scenario_hard
import sys

def selftest_tools_discovery():
    """test_tools: strict first-call score unchanged; a look-up call (list_hosts / list_logs) earns up to two follow-up
    requests, and the right call after it counts as tools_reached.  The first request of every case is unchanged."""
    import shutil, tempfile
    fails = []
    def chk(c, m):
        if not c:
            fails.append(m)
    saved = (state.REC, bf.http, state.SYSTEM_PREFIX, state.SEND_REASONING)
    def rep(name, args):
        return {"choices": [{"message": {"content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {
                "name": name, "arguments": json.dumps(args)}}]}, "finish_reason": "tool_calls"}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 7}}
    def run(plan):          # plan: {case number: [reply after 0, 1, 2 earlier turns]}; others answer right first time
        sent = []
        def fake(method, p, body=None, timeout=None):
            sent.append(json.loads(json.dumps(body)))
            ti = [c[0] for c in bf.TOOL_CASES].index(body["messages"][1]["content"]) + 1
            step = (len(body["messages"]) - 2) // 2
            seq = plan.get(ti) or [(bf.TOOL_CASES[ti - 1][1], bf.TOOL_CASES[ti - 1][2])]
            return rep(*seq[min(step, len(seq) - 1)])
        vars(bf)["http"] = fake
        return bf.test_tools(), sent
    def first_ok(sent):     # (f): the first request of each case, byte for byte as sent before the follow-up change
        want = [json.dumps({"messages": [{"role": "system", "content": "You are a log analysis assistant. Use the provided tools."},
                {"role": "user", "content": c[0]}], "temperature": state.TEMPERATURE, "seed": state.SAMPLING_SEED, "stream": False,
                "max_tokens": 2048, "cache_prompt": False, "tools": bf.TOOLS, "tool_choice": "auto"}) for c in bf.TOOL_CASES]
        return [json.dumps(b) for b in sent if len(b["messages"]) == 2] == want
    d = tempfile.mkdtemp(prefix="tools-disc-selftest-")
    try:
        state.SYSTEM_PREFIX, state.SEND_REASONING = "", False
        state.REC = recorder.NullRecorder()
        r, sent = run({})                                                                   # (a)
        chk((r.get("tools_ok"), r.get("tools_reached"), r.get("tools_discovery"), len(sent)) == (10, 10, 0, 10),
            f"(a) all right first: {r.get('tools_ok')}/{r.get('tools_reached')}/{r.get('tools_discovery')}, {len(sent)} requests")
        chk(first_ok(sent), "(f) first request bodies unchanged (all right)")
        state.REC = recorder.Recorder(os.path.join(d, "x.jsonl"))
        state.REC.run_start(stamp="s", model="m", ctx=1, tests=["tools"])
        state.REC.module_start("tools", len(bf.TOOL_CASES), "cases", True)
        lh = ("list_hosts", {})
        r, sent = run({8: [lh, bf.TOOL_CASES[7][1:]], 9: [lh, bf.TOOL_CASES[8][1:]]})            # (b)
        state.REC.f.close()
        chk((r.get("tools_ok"), r.get("tools_reached"), r.get("tools_discovery"), len(sent)) == (8, 10, 2, 12),
            f"(b) discovery then right: {r.get('tools_ok')}/{r.get('tools_reached')}/{r.get('tools_discovery')}, {len(sent)} requests")
        chk(first_ok(sent), "(f) first request bodies unchanged (discovery run)")
        fu = [b["messages"] for b in sent if len(b["messages"]) == 4]
        chk(len(fu) == 2 and fu[0][2].get("role") == "assistant" and fu[0][2]["tool_calls"][0]["function"]["name"] == "list_hosts"
            and fu[0][3].get("role") == "tool" and fu[0][3].get("tool_call_id") == "c1" and "ws-fin-03" in fu[0][3]["content"],
            "(b) follow-up carries the assistant tool call and the mock tool result")
        evs = [json.loads(l) for l in open(os.path.join(d, "x.jsonl"), encoding="utf-8")]
        rq = [e["label"] for e in evs if e["ev"] == "request"]
        chk(rq.count("tools 8") == 2 and rq.count("tools 9") == 2 and rq.count("tools 10") == 1, f"(b) follow-ups labelled with their case: {rq}")
        sc = {e["label"]: [c["id"] for c in e["checks"]] for e in evs if e["ev"] == "score"}
        chk(len(sc) == 10 and "reached" in sc.get("tools 8", []) and "reached" in sc.get("tools 9", [])
            and all("reached" not in v for k, v in sc.items() if k not in ("tools 8", "tools 9")), f"(b) 'reached' check only on follow-up cases: {sc}")
        state.REC = recorder.NullRecorder()
        r, sent = run({7: [lh, ("search_logs", {"host": "web01", "pattern": "nope"})]})      # (c)
        chk((r.get("tools_ok"), r.get("tools_reached"), r.get("tools_discovery"), len(sent)) == (9, 9, 1, 11),
            f"(c) discovery then wrong: {r.get('tools_ok')}/{r.get('tools_reached')}/{r.get('tools_discovery')}, {len(sent)} requests")
        r, sent = run({7: [("read_log", {"host": "web01", "name": "access.log"}), bf.TOOL_CASES[6][1:]]})   # (d)
        chk((r.get("tools_ok"), r.get("tools_reached"), r.get("tools_discovery"), len(sent)) == (9, 9, 0, 10),
            f"(d) wrong non-discovery first call: {r.get('tools_ok')}/{r.get('tools_reached')}/{r.get('tools_discovery')}, {len(sent)} requests")
        r, sent = run({7: [lh, lh, lh, bf.TOOL_CASES[6][1:]]})                                   # (e)
        chk((r.get("tools_ok"), r.get("tools_reached"), r.get("tools_discovery"), len(sent)) == (9, 9, 1, 11),
            f"(e) a repeated list_hosts ends the case: {r.get('tools_ok')}/{r.get('tools_reached')}/{r.get('tools_discovery')}, {len(sent)} requests")
        r, sent = run({7: [lh, ("list_logs", {"host": "web01"}), bf.TOOL_CASES[6][1:]]})
        chk((r.get("tools_ok"), r.get("tools_reached"), len(sent)) == (9, 10, 12), f"(e) list_hosts, list_logs, then right: {r.get('tools_reached')}, {len(sent)}")
        # (g) only a look-up made BEFORE the expected call earns a follow-up: guessing sprays no longer count as reached
        for case, seq, want, what in (
                (1, [("list_logs", {"host": "zzz"}), lh], (9, 9, 0, 10), "case 1: list_logs zzz, then list_hosts"),
                (2, [("list_logs", {"host": "db01"}), ("list_logs", {"host": "web01"})], (9, 9, 0, 10), "case 2: list_logs db01, then web01"),
                (3, [lh, ("list_logs", {"host": "web01"}), ("list_logs", {"host": "db01"})], (9, 9, 1, 11), "case 3: list_hosts, web01, db01"),
                (4, [("list_logs", {"host": "web01"}), bf.TOOL_CASES[3][1:]], (9, 9, 0, 10), "case 4: list_logs on the wrong host, then right"),
                (4, [lh, ("list_logs", {"host": "db01"}), bf.TOOL_CASES[3][1:]], (9, 10, 1, 12), "case 4: list_hosts, list_logs db01, right read_log")):
            r, sent = run({case: seq})
            got = (r.get("tools_ok"), r.get("tools_reached"), r.get("tools_discovery"), len(sent))
            chk(got == want, f"(g) {what}: {got}, want {want}")
        fu = [b["messages"] for b in sent if len(b["messages"]) == 6]
        chk(len(fu) == 1 and fu[0][4].get("role") == "assistant" and fu[0][4]["tool_calls"][0]["function"]["name"] == "list_logs"
            and "db01" in fu[0][4]["tool_calls"][0]["function"]["arguments"] and fu[0][2]["tool_calls"][0]["function"]["name"] == "list_hosts",
            "(g) the second follow-up's history carries the call the model just made, not the first again")
        chk(all(h in bf.MockTools().data for h in ("web01", "db01", "ws-fin-03")), "mock scenario has every tools-case host")
    finally:
        state.REC, bf.http, state.SYSTEM_PREFIX, state.SEND_REASONING = saved
        shutil.rmtree(d, ignore_errors=True)
    return fails

def _drive_bad_args(loop, raw):
    """Self-test driver: run one agent loop ('agent', 'hard', 'scan', 'scanplus') against a fake model whose first reply
    is one tool call with arguments `raw` (None: valid arguments), the second a valid call, the third a final answer.
    No port and no target (scan/scanplus get a fake Target and tools).  Returns (requests sent, loop result, replies)."""
    import contextlib, io, shutil, tempfile
    saved = (state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once)
    name, good = {"agent": ("list_hosts", {}), "hard": ("list_hosts", {}), "scan": ("http_get", {"path": "/"}),
                  "scanplus": ("http_request", {"path": "/"})}[loop]
    sent, given = [], []
    def reply(body):
        sent.append(json.loads(json.dumps(body)))
        k = sum(1 for mm in body["messages"] if mm["role"] == "assistant")
        if not body.get("tools") or k >= 2:
            msg = {"content": json.dumps(scenario_hard.REF_ANSWER) if loop == "hard" else '{"answer": "done"}'}
        else:
            msg = {"content": f"step {k}", "tool_calls": [{"id": f"c{k}", "type": "function", "function": {
                "name": name, "arguments": raw if (k == 0 and raw is not None) else json.dumps(good)}}]}
        given.append(json.loads(json.dumps(msg)))
        return msg
    def stub(method, path, body, timeout, box=None):
        if path == "/tokenize":
            return {"tokens": [0] * (len(body["content"]) // 4)}
        return {"choices": [{"message": reply(body), "finish_reason": "stop"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
    def fchat(msgs, max_tokens, tools=None):
        return {"choices": [{"message": reply({"messages": msgs, "max_tokens": max_tokens, "tools": tools}), "finish_reason": "stop"}]}
    class FakeTarget:
        url = "http://127.0.0.1:1"
        def __init__(self, *a):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    class FakeTools:       # the real ScanTools/ScanPlusTools.call answer a non-dict the same way
        used, oos = set(), 0
        def __init__(self, *a):
            pass
        def call(self, n, args):
            return ("ERROR: arguments must be a JSON object", False) if not isinstance(args, dict) else ("ok " + n, True)
    mod = {"scan": scan_test, "scanplus": scanplus_test}.get(loop)
    fakes = {"Target": FakeTarget, "ScanTools" if loop == "scan" else "ScanPlusTools": FakeTools, "score": lambda final, tools: {}}
    msaved = {k: getattr(mod, k) for k in fakes} if mod else {}
    d = tempfile.mkdtemp(prefix="badargs-selftest-")
    try:
        state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING = 0.0, {}, "", 42, recorder.NullRecorder(), d, False
        bf._http_once = stub
        for k in msaved:
            setattr(mod, k, fakes[k])
        with contextlib.redirect_stdout(io.StringIO()):
            if loop == "agent":
                out = bf.test_agent()
            elif loop == "hard":
                out = bf.test_hard(16384, False, "20260101-000000", "m", 1, max_turns=8)
            elif loop == "scan":
                out = scan_test.run({"scan": {}}, 16384, fchat, bf.msg_of, bf.parse_args, max_turns=8)
            else:
                out = scanplus_test._one_pass({}, 16384, 1, fchat, bf.msg_of, bf.parse_args, 8, None, True)[0]
    finally:
        state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once = saved
        for k, v in msaved.items():
            setattr(mod, k, v)
        shutil.rmtree(d, ignore_errors=True)
    return sent, out, given

def selftest_bad_tool_args():
    """Agent loops: a call whose arguments do not parse as a JSON object gets the loop's error reply and counts as
    invalid, but the history sent back carries "{}" for it (llama-server --jinja rejects broken earlier arguments);
    with only valid calls every request carries the calls exactly as the model sent them."""
    fails = []
    def chk(c, m):
        if not c:
            fails.append(m)
    def parsed(a):
        try:
            return isinstance(json.loads(a) if isinstance(a, str) else a, dict)
        except Exception:
            return False
    BAD = '{"path": "/api/v1/users/9999'
    helpers = {"bench_fit": bf.history_tool_calls, "scan": lambda t: scan_test.history_tool_calls(t, bf.parse_args),
               "scanplus": lambda t: scanplus_test.history_tool_calls(t, bf.parse_args)}
    good = [{"id": "a", "function": {"name": "x", "arguments": '{"k": 1}'}}, {"id": "b", "function": {"name": "y", "arguments": ""}},
            {"id": "c", "function": {"name": "z", "arguments": {"k": 2}}}, {"id": "d", "function": {"name": "w"}}]
    for hn, h in helpers.items():
        chk(h(good) is good, f"helper {hn}: calls that parse come back as the same list")
        for raw in (BAD, "[1,2]", '"x"', "null"):
            tcs = [{"id": "a", "type": "function", "function": {"name": "x", "arguments": raw}}, good[0]]
            out = h(tcs)
            chk(out == [{"id": "a", "type": "function", "function": {"name": "x", "arguments": "{}"}}, good[0]]
                and tcs[0]["function"]["arguments"] == raw and out[1] is good[0], f"helper {hn}: {raw!r} -> '{{}}' in a copy: {out}")
    inv = {"agent": "agent_invalid", "hard": "hard_invalid", "scan": "scan_invalid", "scanplus": "invalid"}
    for loop in ("agent", "hard", "scan", "scanplus"):
        try:
            sent, out, given = _drive_bad_args(loop, None)
            chk(len(sent) == 3 and out.get(inv[loop]) == 0, f"{loop} valid: 3 requests, 0 invalid ({len(sent)}, {out.get(inv[loop])})")
            for i, b in enumerate(sent):
                am = [mm for mm in b["messages"] if mm["role"] == "assistant"]
                chk(am == [{"role": "assistant", "content": g["content"], "tool_calls": g["tool_calls"]} for g in given[:i]],
                    f"{loop} valid: request {i + 1} carries the calls exactly as sent")
            for raw in (BAD, "[1,2]", '"x"', "null"):
                sent, out, given = _drive_bad_args(loop, raw)
                want = "ERROR: arguments are not valid JSON" if raw == BAD else "ERROR: arguments must be a JSON object"
                chk(all(parsed(tc["function"].get("arguments")) for b in sent for mm in b["messages"] for tc in mm.get("tool_calls") or []),
                    f"{loop} {raw!r}: every later request carries arguments that parse to an object")
                tm = [mm["content"] for mm in sent[1]["messages"] if mm["role"] == "tool"] if len(sent) > 1 else []
                chk(tm[:1] == [want], f"{loop} {raw!r}: tool reply {tm[:1]}")
                chk(len(sent) == 3 and out.get(inv[loop]) == 1 and '"answer"' in (out.get("agent_answer") or out.get("scan_answer") or out.get("answer") or "")
                    or loop == "hard" and len(sent) == 3 and out.get(inv[loop]) == 1 and out.get("hard_finished"),
                    f"{loop} {raw!r}: one invalid call, then on to a final answer ({len(sent)} requests, invalid {out.get(inv[loop])})")
        except Exception as e:
            fails.append(f"{loop}: {type(e).__name__}: {e}")
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_agent_loops", [selftest_tools_discovery, selftest_bad_tool_args]))
