"""Engine self-tests: live recorder, lenient second score, call log (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import json
import os
import recorder
import sys
from _engine_helpers import _RBUDGET_STATE

def selftest_recorder():
    """Recorder writes valid JSONL for a stubbed module run through the real chat()/test_tools(), and survives I/O errors."""
    import shutil, tempfile
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="rec-selftest-")
    try:
        path = os.path.join(d, "live", "x.jsonl")
        with _engine.patched(state, REC=recorder.Recorder(path)):
            state.REC.run_start(stamp="s", model="m", ctx=1, tests=["tools"])
            state.REC.module_start("tools", len(bf.TOOL_CASES), "cases", True)
            reply = {"choices": [{"message": {"content": "", "reasoning_content": "thinking", "tool_calls": [
                         {"id": "c1", "function": {"name": "count_matches", "arguments": "{\"pattern\": \"x\"}"}}]}, "finish_reason": "tool_calls"}],
                     "usage": {"prompt_tokens": 50, "completion_tokens": 7}, "timings": {"prompt_per_second": 900.0, "predicted_per_second": 20.0}}
            with _engine.patched(bf, http=lambda method, p, body=None, timeout=None: reply):
                bf.test_tools()
                state.REC.tool_result("t", {"a": 1}, "x" * 5000, valid=False)
                state.REC.module_end("tools", "ok", "h", 1.0)
                state.REC.run_end("ok")
                state.REC.f.close()
                evs = [json.loads(l) for l in open(path, encoding="utf-8")]
                kinds = [e["ev"] for e in evs]
                chk("recorder.version", evs[0].get("v") == 1 and evs[0]["ev"] == "run_start", "first line carries v=1")
                chk("recorder.time", all("t" in e for e in evs), "every line has t")
                ms = [e for e in evs if e["ev"] == "module_start"][0]
                chk("recorder.module.start", (ms.get("total"), ms.get("unit"), ms.get("bounded")) == (len(bf.TOOL_CASES), "cases", True), "module_start carries total/unit/bounded")
                chk("recorder.module.plan", bf.module_plan("agent", {}) == (16, "turns", False) and bf.module_plan("gen", {}) == (len(bf.GEN_PROMPTS), "prompts", True), "module_plan reads real constants")
                chk("recorder.pairs", kinds.count("request") == len(bf.TOOL_CASES) == kinds.count("response"), f"one request+response per case: {kinds.count('request')}")
                chk("recorder.scores", kinds.count("score") == len(bf.TOOL_CASES), "one score per tools case")
                rq = [e for e in evs if e["ev"] == "request"]
                chk("recorder.ids", [e["id"] for e in rq] == list(range(1, len(bf.TOOL_CASES) + 1)) and rq[2]["label"] == "tools 3", "ids increment, label 'tools 3'")
                chk("recorder.request", rq[0]["new_messages"] and rq[0]["tools"], "request carries messages and tool names")
                tr = [e for e in evs if e["ev"] == "tool_result"][0]
                chk("recorder.tool.clip", len(tr["result"]) == 4000 and tr["result_len"] == 5000 and "invalid_tool_call" in [e.get("kind") for e in evs], "tool result clipped, invalid flagged")
                # an unwritable path and a failing write must not raise, and warn once
                warns = []
                r2 = recorder.Recorder(os.path.join(path, "sub", "y.jsonl"), warn=warns.append)    # parent is a file
                r2.ev("run_start"); r2.request([], None, 1)
                r3 = recorder.Recorder(os.path.join(d, "z.jsonl"), warn=warns.append)
                r3.f.close(); r3.ev("a"); r3.ev("b")
                chk("recorder.warn.once", len(warns) == 2, f"each failure warns once: {warns}")
                state.REC = recorder.NullRecorder()
                chk("recorder.null", state.REC.request([], None, 1) == 0 and state.REC.problem("x") == 0, "null recorder is a no-op")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails

def selftest_lenient():
    """_add_lenient: adds the lenient fields from the recording, sets only lenient_error on a fault, and changes no
    module fingerprint (agent, sast, sqli, xss)."""
    import shutil, tempfile
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="bench_lenient_")
    cfg = {}
    mods = ("agent", "sast", "sqli", "xss")
    try:
        before = {m: bf.module_fp(m, cfg) for m in mods}
        with _engine.patched(bf, RESULTS=d):
            os.makedirs(os.path.join(d, "live"))
            with open(os.path.join(d, "live", "r.jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"ev": "request", "id": 1, "module": "tools", "label": "tools 2"}) + "\n")
                f.write(json.dumps({"ev": "response", "id": 1, "content": '{"name": "list_logs", "arguments": {"host": "web01"}}', "tool_calls": []}) + "\n")
            row = {"live_file": "live/r.jsonl", "tools_ok": 0}
            bf._add_lenient(row)
            chk("recorder.lenient.added", row.get("tools_lenient") == 1 and row.get("lenient_v") == 2 and "lenient_error" not in row, f"lenient fields added: {row}")
            row = {"live_file": "live/missing.jsonl", "tools_ok": 3}
            bf._add_lenient(row)
            chk("recorder.lenient.fault", set(row) == {"live_file", "tools_ok", "lenient_error"} and row["tools_ok"] == 3, f"fault: only lenient_error set: {row}")
            row = {"tools_ok": 3}
            bf._add_lenient(row)
            chk("recorder.lenient.none", row == {"tools_ok": 3}, "no recording: row untouched")
            chk("recorder.lenient.fp", {m: bf.module_fp(m, cfg) for m in mods} == before and not any("lenient.py" in v for v in bf.FP_FILES.values()),
                "agent/sast/sqli/xss fingerprints unchanged; lenient.py is in no FP_FILES list")
            chk("recorder.lenient.cols", {"tools_lenient", "sast_tp_lenient", "xss_parse_fail_lenient", "lenient_v", "lenient_error"} <= set(bf.HIST_COLS), "history.csv has the lenient columns")
            with open(os.path.join(d, "live", "a.jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"ev": "request", "id": 1, "module": "agent", "label": "agent"}) + "\n")
                f.write(json.dumps({"ev": "response", "id": 1, "content": repr(dict(bf.AGENT_EXPECT)), "tool_calls": []}) + "\n")
            row = {"live_file": "live/a.jsonl", "agent_score": 0}
            bf._add_lenient(row)
            chk("recorder.lenient.agent", row.get("agent_score_lenient") == 4 and "lenient_error" not in row and "agent_score_lenient" in bf.HIST_COLS,
                f"python-dict agent answer: agent_score_lenient 4, in history.csv: {row}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails

def selftest_calls():
    """call log: start/end lines with env vars, ok/error/cancelled status, never raises."""
    import shutil, tempfile
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    # main() sets the thinking budget's globals and _RBUDGET_SLOT; restore both with patched()
    rb = {n: getattr(state, n) for n in _RBUDGET_STATE}
    d = tempfile.mkdtemp(prefix="calls-selftest-")
    try:
        with _engine.patched(state, **rb):
            with _engine.patched(bf, _RBUDGET_SLOT={"key": None, "val": None}):
                with _engine.patched(os, environ=os.environ.copy()):
                    with _engine.patched(bf, RESULTS=d, CALLS_ON=True, _main=bf._main):
                        with _engine.patched(sys, argv=list(sys.argv)):
                            def run(fn, env=None, argv=("--models", "x")):
                                for k in ("LLMBENCH_CALL_ID", "LLMBENCH_CALL_SOURCE", "LLMBENCH_CALL_TEXT"):
                                    os.environ.pop(k, None)
                                os.environ.update(env or {})
                                bf._main = fn
                                sys.argv = ["bench_fit.py", *argv]
                                try:
                                    bf.main()
                                except (SystemExit, KeyboardInterrupt):
                                    pass
                            def cancel(a): raise KeyboardInterrupt
                            def ex(a): sys.exit(2)
                            def good(a): bf.RUN_STAMPS.append("20260101-000000")
                            run(good, {"LLMBENCH_CALL_ID": "abc", "LLMBENCH_CALL_SOURCE": "dashboard", "LLMBENCH_CALL_TEXT": "hard on qwen"})
                            run(cancel); run(ex)
                            run(good, argv=("--list-tests",))       # --list-* is not logged
                            ev = [json.loads(l) for l in open(os.path.join(d, "calls.jsonl"), encoding="utf-8")]
                            chk("recorder.calls.events", [e["ev"] for e in ev] == ["call_start", "call_end"] * 3, f"3 calls, start+end each: {[e['ev'] for e in ev]}")
                            s0, e0 = ev[0], ev[1]
                            chk("recorder.calls.env", s0["id"] == "abc" and s0["source"] == "dashboard" and s0["text"] == "hard on qwen" and s0["argv"] == ["--models", "x"], f"env vars used: {s0}")
                            chk("recorder.calls.ok", e0["id"] == "abc" and e0["status"] == "ok" and e0["exit_code"] == 0 and e0["stamps"] == ["20260101-000000"] and "seconds" in e0, f"end ok: {e0}")
                            chk("recorder.calls.defaults", ev[2]["source"] == "cli" and ev[2]["text"] is None and len(ev[2]["id"]) >= 8, "defaults: cli, generated id")
                            chk("recorder.calls.status", ev[3]["status"] == "cancelled" and ev[3]["exit_code"] == 130 and ev[5]["status"] == "error" and ev[5]["exit_code"] == 2, "cancelled / error status")
                            chk("recorder.calls.stamps", ev[3]["stamps"] == [], "stamps reset per call")
                            open(os.path.join(d, "blocker"), "w").close()
                            bf.RESULTS = os.path.join(d, "blocker")     # a file where the folder should be: writing fails, the run must not
                            run(good)
                            chk("recorder.calls.unwritable", True, "unwritable results folder does not break the call")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_recorder", [selftest_recorder, selftest_lenient, selftest_calls]))
