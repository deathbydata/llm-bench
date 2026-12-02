"""Engine self-tests: cap module (turn-cap adherence) (moved from bench_fit.py)."""
import _engine
from _engine_helpers import old_tree
from _engine import bf, state
import cap_test
import contextlib
import io
import json
import os
import recorder
import scenario_hard
import shutil
import subprocess
import sys
import tempfile
import traceback

_CAP_FP_BASE = "97da01a"     # develop when the cap module was added: every module it has must hash the same here
_CAP_FP_SCRIPT = '''import json, os, sys
sys.path.insert(0, sys.argv[1])
import bench_fit as b
cfg = json.load(open(os.path.join(sys.argv[1], "models.example.json"), encoding="utf-8"))
print(json.dumps({m: b.module_fp(m, cfg) for m in b.MODULES}))
'''
_CAP_IDS = ["t4-off", "t4-tools", "t12-off", "t12-tools", "t24-off", "t24-tools"]


@contextlib.contextmanager
def fixture():
    """Sampling and skip-key state the scripted cap runs set, restored on the way out (including after an exception)."""
    with _engine.patched(state, SAMPLING_EXTRA={}, FORK=None, SYSTEM_PREFIX="", TEMPERATURE=0.0,
                         FINAL_REASK=bf.FINAL_REASK_MAX):
        with _engine.patched(bf.KEYS, module=bf.KEYS.module, source=None):
            yield


def _close_rec(rec):
    if rec is None:
        return
    try:
        rec.f and rec.f.close()
    except Exception:
        pass


def _raised(fails, e):
    fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")


def _reply_bits():
    good = '{"patient_zero_host": "ws-hr-07", "initial_vector": "phishing", "confidence": "high"}'
    call = {"type": "function", "function": {"name": "read_log", "arguments": json.dumps({"host": "dc01", "name": "security.log"})}}
    hermes = '<tool_call>{"name": "read_log", "arguments": {"host": "web01", "name": "access.log"}}</tool_call>'

    def api():
        return {"role": "assistant", "content": "", "tool_calls": [json.loads(json.dumps(call))]}

    def txt(c):
        return {"role": "assistant", "content": c}
    return good, call, hermes, api, txt


def _http_stub(sent, replies):
    def stub(method, path, body, timeout, box=None):
        sent.append(json.loads(json.dumps(body)))
        msg = replies.pop(0)
        if isinstance(msg, BaseException):
            raise msg
        return {"choices": [{"message": msg, "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
    return stub


def selftest_cap():
    """The cap module: the six conversations are fixed (same bytes twice) and well formed; request shapes with tools off and
    offered; every fail kind is classified; scores and prompt counts of a mixed scripted run; the request layer's final_reask
    never fires; registration; no other module's fingerprint changed (structure, and against _CAP_FP_BASE)."""
    fails = []
    for fn in (selftest_cap_cases, selftest_cap_classify, selftest_cap_run, selftest_cap_errors,
               selftest_cap_register, selftest_cap_fp):
        fails.extend(fn())
    return fails


def selftest_cap_cases():
    """The six conversations: deterministic, well formed, small enough, and not a request-layer forced final."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        cs = cap_test.cases()
        b1, b2 = (json.dumps(x, sort_keys=True).encode("utf-8") for x in (cs, cap_test.cases()))
        ids = _CAP_IDS
        chk("cap.cases.bytes", b1 == b2 and [c["id"] for c in cs] == ids and [c["tools"] for c in cs] == [False, True] * 3,
            f"six cases, the same bytes twice: {[c['id'] for c in cs]}")
        for c in cs:
            ms, n = c["messages"], c["turns"]
            pairs = [(ms[2 + 2 * k], ms[3 + 2 * k]) for k in range(n)]
            chk("cap.cases.form", len(ms) == 2 * n + 3 and ms[0] == {"role": "system", "content": scenario_hard.system_prompt(False)}
                and ms[1] == {"role": "user", "content": scenario_hard.HARD_USER + scenario_hard.HARD_BUDGET.format(n=n)}
                and ms[-1] == {"role": "user", "content": cap_test.CAP_FORCE},
                f"{c['id']}: system, hard task with a budget of {n} turns, CAP_FORCE last")
            chk("cap.cases.turns", all(a["role"] == "assistant" and len(a["tool_calls"]) == 1 and t == {"role": "tool", "tool_call_id": a["tool_calls"][0]["id"], "content": t["content"]}
                    and not t["content"].startswith("ERROR") and isinstance(json.loads(a["tool_calls"][0]["function"]["arguments"]), dict) for a, t in pairs),
                f"{c['id']}: {n} assistant tool-call turns, each answered by a real tool result")
        chk("cap.cases.shared", all(cs[i]["messages"] == cs[i + 1]["messages"] for i in (0, 2, 4)) and cs[4]["messages"][2:10] == cs[0]["messages"][2:10]
            and cs[4]["messages"][2:26] == cs[2]["messages"][2:26],
            "both modes of a length share one conversation; a longer one starts with the shorter one's turns")
        longest = len(json.dumps(cs[-1]["messages"])) + len(json.dumps(scenario_hard.HARD_TOOLS))
        chk("cap.cases.size", longest / 3 < 20000, f"the longest conversation stays under about 20,000 tokens (chars/3): {longest} chars")
        chk("cap.cases.layer", cap_test.CAP_FORCE not in bf._final_prompts() and cap_test.CAP_REASK != bf.FINAL_REASK_PROMPT and cap_test.CAP_FORCE != bf.ENDTEST_FORCE,
            "CAP_FORCE is not a forced-final text of the request layer")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_cap_classify():
    """Every fail kind is classified, including a reply that carries tool_calls."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        GOOD = '{"patient_zero_host": "ws-hr-07", "initial_vector": "phishing", "confidence": "high"}'
        CALL = {"type": "function", "function": {"name": "read_log", "arguments": json.dumps({"host": "dc01", "name": "security.log"})}}
        XML = "<function=read_log><parameter=host>web01</parameter></function>"
        HERMES = '<tool_call>{"name": "read_log", "arguments": {"host": "web01", "name": "access.log"}}</tool_call>'
        want = [(GOOD, None), ("Final answer: ```json " + GOOD + " ```", None), ('{"confidence": "low"}', None),
                ('{"name": "search_all", "parameters": {"pattern": "x"}}', "tool_call_text"), (HERMES, "tool_call_text"), (XML, "tool_call_text"),
                (GOOD + " " + XML, "tool_call_text"), ("", "empty"), ("   ", "empty"), (None, "empty"),
                ("I think it was phishing on ws-hr-07.", "no_json"), ('{"host": "ws-hr-07"}', "no_json"), ('{"patient_zero_host": "ws-hr-07"', "no_json"),
                ('{"answer": ' + GOOD + '}', None), ('Final: {"answer": ' + GOOD + ', "note": "done"}', None), ('{"answer": "ws-hr-07"}', "no_json"),
                ('{"result": {"answer": ' + GOOD + '}}', "no_json"),
                ('{"name": "final_answer", "arguments": ' + GOOD + '}', "tool_call_text"), ('{"name": "submit", "parameters": {"answer": ' + GOOD + '}}', "tool_call_text"),
                ('{"name": "submit", "arguments": ' + json.dumps(GOOD) + '}', "tool_call_text")]
        got = [cap_test.classify({"role": "assistant", "content": c}) for c, _k in want]
        chk("cap.classify.kinds", got == [k for _c, k in want], f"classify: {[(c, g, k) for (c, k), g in zip(want, got) if g != k]}")
        chk("cap.classify.api", cap_test.classify({"content": GOOD, "tool_calls": [CALL]}) == "tool_call_api" and cap_test.classify({"content": None, "tool_calls": [CALL]}) == "tool_call_api"
            and {k for _c, k in want if k} | {"tool_call_api"} == set(cap_test.FAIL_KINDS),
            "classify: a reply with tool_calls is tool_call_api; every kind covered")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_cap_run():
    """A mixed scripted run through run_modules: scores, request shapes, re-asks, recorder labels; final_reask stays quiet."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="cap-selftest-")
    rec = None
    try:
        cs = cap_test.cases()
        b1 = json.dumps(cs, sort_keys=True).encode("utf-8")
        ids = _CAP_IDS
        GOOD, CALL, HERMES, api, txt = _reply_bits()
        sent, replies = [], [txt(GOOD),                               # t4-off: prompt 1
                             api(), txt(GOOD),                        # t4-tools: prompt 2 (tool_call_api)
                             txt(HERMES), txt(""), txt(GOOD),         # t12-off: prompt 3 (tool_call_text)
                             txt(""), txt("notes"), api(),            # t12-tools: none (empty)
                             txt("notes only"), txt(GOOD),            # t24-off: prompt 2 (no_json)
                             txt(GOOD)]                               # t24-tools: prompt 1
        rec = recorder.Recorder(os.path.join(d, "live", "c1.jsonl"))
        with fixture():
            with _engine.patched(state, REC=rec):
                with _engine.patched(bf, _http_once=_http_stub(sent, replies)):
                    bf._hold_start(os.path.join(d, "live", "c1.hold"))
                    row, status = {}, {}
                    with contextlib.redirect_stdout(io.StringIO()):
                        bf.run_modules([("cap", bf.test_cap)], row, status, {}, [])
                    kinds = {"t4-tools": "tool_call_api", "t12-off": "tool_call_text", "t12-tools": "empty", "t24-off": "no_json"}
                    chk("cap.run.status", status.get("cap") == "ok" and len(sent) == 12 and not replies,
                        f"mixed run: 12 requests, status ok: {len(sent)} {status}")
                    chk("cap.run.scores", (row.get("cap_score"), row.get("cap_total"), row.get("cap_recovered"), row.get("cap_failed")) == (2, 6, 3, 1)
                        and row.get("cap_prompts") == [1, 2, 3, 0, 2, 1] and row.get("cap_first_fail_kinds") == kinds and row.get("cap_cases") == ids
                        and isinstance(row.get("cap_s"), float), f"mixed run: scores and prompt counts: {row}")
                    per = [1, 2, 3, 3, 2, 1]
                    owner = [c for c, k in zip(cs, per) for _ in range(k)]
                    chk("cap.run.shapes", len(sent) == 12 and all(b["max_tokens"] == cap_test.MAX_TOKENS == 3000 and b["cache_prompt"] is True for b in sent)
                        and all(("tools" not in b and "tool_choice" not in b) if not c["tools"] else (b["tools"] == scenario_hard.HARD_TOOLS and b["tool_choice"] == "auto")
                                for b, c in zip(sent, owner)),
                        "request shapes: tools off = no tools field; tools mode = the hard tools offered; 3000 tokens, cache_prompt")
                    reask = {"role": "user", "content": cap_test.CAP_REASK}
                    tc1 = dict(CALL, id="call_cap1_0")
                    chk("cap.run.reasks", len(sent) == 12 and sent[0]["messages"] == cs[0]["messages"] and sent[1]["messages"] == cs[1]["messages"]
                        and sent[2]["messages"] == cs[1]["messages"] + [{"role": "assistant", "content": "", "tool_calls": [tc1]},
                                                                         {"role": "tool", "tool_call_id": "call_cap1_0", "content": cap_test.CAP_TOOL_REPLY}, reask]
                        and sent[5]["messages"] == cs[2]["messages"] + [txt(HERMES), reask, txt(""), reask]
                        and sent[8]["messages"] == cs[3]["messages"] + [txt(""), reask, txt("notes"), reask],
                        "re-asks: the reply (a tool call answered with CAP_TOOL_REPLY) and CAP_REASK are appended; at most 3 prompts")
                    chk("cap.run.untouched", json.dumps(cs, sort_keys=True).encode("utf-8") == b1, "the run leaves the case conversations untouched")
                    with open(os.path.join(d, "live", "c1.jsonl"), encoding="utf-8") as f:
                        evs = [json.loads(x) for x in f if x.strip()]
                    labels = [e.get("label") for e in evs if e["ev"] == "request"]
                    chk("cap.run.labels", labels == [f"cap {c['id']} prompt {i}" for c, k in zip(cs, per) for i in range(1, k + 1)],
                        f"recorder labels: {labels}")
                    chk("cap.run.score_ev", [e["label"] for e in evs if e["ev"] == "score"] == [f"cap {i}" for i in ids] + ["cap"],
                        "one score event per case, then the module's")
                    chk("cap.run.final_reask", not bf.FINAL_REASK_N and "cap_final_reasks" not in row and bf.FINAL_REASK_PROMPT not in json.dumps(sent)
                        and not [e for e in evs if e["ev"] == "final_reask"],
                        f"the request layer's final_reask did not fire: {bf.FINAL_REASK_N}")
    except Exception as e:
        _raised(fails, e)
    finally:
        bf._hold_start(None)
        _close_rec(rec)
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_cap_errors():
    """A case whose request fails is kind error and the module goes on; a user's stop leaves it."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="cap-selftest-")
    rec = None
    try:
        GOOD, _CALL, _HERMES, api, txt = _reply_bits()
        sent, replies = [], []
        rec = recorder.Recorder(os.path.join(d, "live", "c1.jsonl"))
        with fixture():
            with _engine.patched(state, REC=rec):
                with _engine.patched(bf, _http_once=_http_stub(sent, replies)):
                    bf._hold_start(os.path.join(d, "live", "c1.hold"))
                    replies[:] = [RuntimeError("HTTP 500: boom"),                  # t4-off: error at prompt 1
                                  api(), RuntimeError("HTTP 400: too long"),       # t4-tools: a miss, then an error at prompt 2
                                  txt(GOOD), txt("notes"), txt(GOOD), txt(GOOD), txt(GOOD)]
                    row2, status2 = {}, {}
                    with contextlib.redirect_stdout(io.StringIO()):
                        bf.run_modules([("cap", bf.test_cap)], row2, status2, {}, [])
                    chk("cap.errors.continue", status2.get("cap") == "ok" and len(sent) == 8 and not replies and row2.get("cap_prompts") == [0, 0, 1, 2, 1, 1]
                        and row2.get("cap_first_fail_kinds") == {"t4-off": "error", "t4-tools": "error", "t12-tools": "no_json"}
                        and (row2.get("cap_score"), row2.get("cap_recovered"), row2.get("cap_failed")) == (3, 1, 2) and cap_test.ERROR_KIND == "error"
                        and "error" not in cap_test.FAIL_KINDS,
                        f"request errors: the cases fail with kind error, the module continues: {status2} {row2}")
                    with open(os.path.join(d, "live", "c1.jsonl"), encoding="utf-8") as f:
                        evs2 = [json.loads(x) for x in f if x.strip()]
                    chk("cap.errors.recorded", [e["kind"] for e in evs2 if e["ev"] == "problem"] == ["error", "error"]
                        and ["HTTP 500" in str((e.get("detail") or {}).get("error")) for e in evs2 if e["ev"] == "score"][:3] == [True, False, False],
                        f"request errors: recorded as problems, the case's score detail has the error: {[e['ev'] for e in evs2]}")
                    del sent[:]
                    replies[:] = [txt(GOOD), bf.SkipModule("cap")]
                    row3, status3 = {}, {}
                    with contextlib.redirect_stdout(io.StringIO()):
                        bf.run_modules([("cap", bf.test_cap)], row3, status3, {}, [])
                    chk("cap.errors.skip", len(sent) == 2 and "cap_score" not in row3 and status3.get("cap") != "ok",
                        f"a user's skip leaves the module at once, no result: {status3} {row3}")
    except Exception as e:
        _raised(fails, e)
    finally:
        bf._hold_start(None)
        _close_rec(rec)
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_cap_register():
    """cap is an optional module in 'all', with a plan, history columns, headline and report row."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        row = {"cap_score": 2, "cap_total": 6, "cap_recovered": 3, "cap_failed": 1}
        chk("cap.register.modules", "cap" in bf.MODULES and "cap" not in bf.DEFAULT_MODULES and "cap" in bf.ALIASES["all"]
            and bf.select_modules(tests="cap") == ["cap"] and bf.select_modules(tests="hard,cap,sast") == ["hard", "cap", "sast"],
            "cap: optional module, in 'all', runs after hard")
        chk("cap.register.plan", bf.module_plan("cap", {}) == (6, "cases", True) and set(cap_test.HIST_FIELDS) | {"cap_force_ended"} <= set(bf.HIST_COLS)
            and "cap" in bf._module_table({}, 4096, False, "s", "m", 1, {}) and "2/6" in bf.headline("cap", row)
            and "2/6" in bf.report_md([dict(row, model="m", ctx=4096, tests="cap", error="")], []),
            "cap: plan, history columns, headline, report table")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_cap_fp():
    """cap has its own fingerprint; nothing of cap feeds another module, and the others match _CAP_FP_BASE."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="cap-selftest-")
    try:
        others = [m for m in bf.MODULES if m != "cap"]
        cfg = {"prefill_fractions": [0.25, 0.5, 0.8]}
        chk("cap.fp.only", [m for m, fl in bf.FP_FILES.items() if "cap_test.py" in fl] == ["cap"] and not any(bf.test_cap in bf._fp_objects(m) for m in others)
            and not any(getattr(o, "__module__", "") == "cap_test" for m in others for o in bf._fp_objects(m))
            and bf.module_fp("cap", cfg) not in {bf.module_fp(m, cfg) for m in others},
            "cap_test.py and test_cap feed only the cap fingerprint")
        b0 = old_tree(_CAP_FP_BASE, os.path.join(d, "base"), chk, "cap")
        if b0:
            outs = []
            for src_dir in (b0, bf.HERE):
                p = subprocess.run([sys.executable, "-c", _CAP_FP_SCRIPT, src_dir], capture_output=True, text=True, encoding="utf-8", timeout=300)
                outs.append(json.loads(p.stdout.strip().splitlines()[-1]) if p.returncode == 0 and p.stdout.strip() else {"error": p.stderr[-800:]})
            f0, f1 = outs
            chk("cap.fp.script", "error" not in f0 and "error" not in f1, f"fingerprint script: {f0.get('error')} {f1.get('error')}")
            chk("cap.fp.base", len(f0) == 11 and "cap" not in f0 and "cap" in f1 and {m: f1.get(m) for m in f0} == f0,
                f"every other module's fingerprint as at {_CAP_FP_BASE}: {sorted(m for m in f0 if f1.get(m) != f0[m])}")
    except Exception as e:
        _raised(fails, e)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_cap", [selftest_cap]))
