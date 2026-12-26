"""Engine self-tests: the suite setting submit in the request layer (#187, engine/request.py _submit_*): the forced final and
the End test offer only the submit tools and hand the loop the store, an empty store is re-asked, malformed submit calls are
counted apart, forks, the recorder, Hold, continuation, the cut-off guard, --send-reasoning and a system prefix, and a run with
submit off.  The frozen loops of hard, scan and scanplus run whole, against scripted replies (no port, no target)."""
import _engine
from _engine import bf, state
import contextlib
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import time
import types

import forkplay
import recorder
import scan_test
import scanplus_test
import scenario_hard
import suites
import engine.request as req
from suites import submit

CFG = {"prefill_fractions": [0.5], "scan": {}, "scanplus": {}, "juiceshop": {}}
REF = scenario_hard.REF_ANSWER
LOOKUP = {"hard": "list_hosts", "scan": "nope", "scanplus": "nope"}      # a call of the loop's own (scan, scanplus: unknown tool, no target)
CUT = '{"name": "SQL injection", "evidence": "/item?id='          # arguments cut off: not valid JSON
FORCE = {"hard": lambda: scenario_hard.HARD_FORCE, "scan": lambda: scan_test.SCAN_FORCE, "scanplus": lambda: scanplus_test.FORCE}
_ids = [0]
_runs = [0]


def tc(name, args):
    """One API tool call; args: an object, or the raw argument text."""
    _ids[0] += 1
    return {"id": f"c{_ids[0]}", "type": "function", "function": {"name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}}


def calls(*tcs, text="", fin="tool_calls", **msg):
    return {"choices": [{"message": dict({"role": "assistant", "content": text, "tool_calls": list(tcs)}, **msg), "finish_reason": fin}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 10}}


def text(t, fin="stop", **msg):
    return {"choices": [{"message": dict({"role": "assistant", "content": t}, **msg), "finish_reason": fin}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 10}}


def names(body):
    return [t["function"]["name"] for t in body.get("tools") or []]


class FakeTarget:
    url = "http://127.0.0.1:1"

    def __init__(self, *a):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def run(d, mod, script, on=True, turns=2, levels=(1,), record=True, at=None, act=None, fork=None, settings=None, suite=None, **patch):
    """One module through run_modules and the suite's module table: row, events, bodies sent, the recording's path.  script:
    the server's replies in order (an exception is raised).  at / act: act(path without .jsonl) as request `at` is sent."""
    _runs[0] += 1
    base = os.path.join(d, "live", f"s{_runs[0]}")
    sent, replies = [], list(script)

    def stub(method, path, body, timeout, box=None):
        if path == "/tokenize":
            return {"tokens": [0] * (len(body["content"]) // 4)}
        sent.append(json.loads(json.dumps(body)))
        if at == len(sent):
            act(base)
        x = copy.deepcopy(replies.pop(0))
        if isinstance(x, BaseException):
            raise x
        return x
    st = dict({f"{m}_turns": turns for m in FORCE}, submit=on, **(settings or {}))
    if suite is None:
        suite = suites.Suite("subm", "1", text={}, settings=st)
    else:       # a shipped pack, with the short turn cap
        st = dict(suite.settings, **{f"{m}_turns": turns for m in FORCE})
        suite = suites.Suite(suite.name, suite.version, suite.dev, suite.base, suite.text, st, suite.guard, suite.file)
    base_patch = dict(SUITE=suite, GUARD=False, TEMPERATURE=0.0, SAMPLING_EXTRA={}, SYSTEM_PREFIX="", SAMPLING_SEED=42, SEND_REASONING=False,
                      SCANPLUS_LEVELS=levels, SCANPLUS_GUARD=False, FINAL_REASK=1, EMPTY_RETRIES=0, CONTINUE=True, CONTINUE_MAX=2, TUNE_RUN=False,
                      REMOTE=None, FORCE_JSON=False, FORK=fork, RBUDGET_ADD=None, RBUDGET_CTX=None, REC=recorder.NullRecorder())
    base_patch.update(patch)
    row, status, errs = {}, {}, []
    rec = None
    with contextlib.ExitStack() as es:
        es.enter_context(_engine.patched(bf, _http_once=stub, RESULTS=d))
        es.enter_context(_engine.patched(state, **base_patch))
        es.enter_context(_engine.patched(req, SUBMIT=on, CUTOFF_GUARD=bool(st.get("cutoff_guard"))))
        es.enter_context(_engine.patched(scan_test, Target=FakeTarget))
        es.enter_context(_engine.patched(scanplus_test, Target=FakeTarget))
        es.enter_context(_engine.patched(bf.KEYS, module=mod, source=None))
        es.enter_context(contextlib.redirect_stdout(io.StringIO()))
        try:
            if record:
                rec = recorder.Recorder(base + ".jsonl")
                state.REC = fork.wrap(rec) if fork is not None else rec
                bf._hold_start(base + ".hold")
            else:
                bf._hold_start(None)
            table = bf._module_table(CFG, 16384, False, "20260101-000000", "m", 1, {})
            bf.run_modules([(mod, table[mod])], row, status, {}, errs)
        finally:
            if rec is not None and rec.f:
                rec.f.close()
            state.REC = recorder.NullRecorder()
            bf._hold_start(None)
    evs = []
    if record:
        with open(base + ".jsonl", encoding="utf-8") as f:
            evs = [json.loads(x) for x in f if x.strip()]
    return types.SimpleNamespace(row=row, evs=evs, sent=sent, left=len(replies), path=base + ".jsonl", status=status, errs=errs)


def of(r, kind):
    return [e for e in r.evs if e.get("ev") == kind]


def labels(r):
    return [e["label"] for e in of(r, "request")]


def pick(row, mod, *ks):
    return {k: row.get(f"{mod}_{k}") for k in ks}


def selftest_submit():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="submit-selftest-")
    os.makedirs(os.path.join(d, "live"), exist_ok=True)
    F1, F2 = {"name": "SQL injection", "severity": "high", "evidence": "/item?id=1"}, {"name": "XSS", "severity": "medium", "evidence": "/search"}
    P4 = json.loads(scanplus_test.reference_answer(1))
    P1 = {"class": "sql_injection", "port": 8081, "path": "/item", "severity": "high"}
    try:
        # ---- the forced final at the turn cap: submit tools only, raw reply recorded, the loop gets the store
        for mod, sub, args in (("hard", "record_case_facts", REF), ("scan", "record_finding", F1), ("scanplus", "record_finding", P1)):
            look = calls(tc(LOOKUP[mod], {}))
            r = run(d, mod, [look, look, calls(tc(sub, args), tc(LOOKUP[mod], {}), text="Recording now.")])
            last, resp = r.sent[-1], of(r, "response")[-1]
            chk(f"submit.forced.{mod}.offer", len(r.sent) == 3 and names(last) == list(submit.NAMES[mod]) and last.get("tool_choice") == "auto"
                and last["messages"][-1] == {"role": "user", "content": FORCE[mod]()} and len(names(r.sent[0])) > len(names(last)),
                f"the forced final offers only the submit tools: {names(last)}")
            chk(f"submit.forced.{mod}.row", r.row.get(f"{mod}_submits") == 1 and args.get("path", "") in r.row.get(f"{mod}_answer", "") and "{" in r.row.get(f"{mod}_answer", "")
                and r.row.get(f"{mod}_finished") is True and r.row.get(f"{mod}_final_forced") == 1 and f"{mod}_final_missed" not in r.row
                and r.row.get(f"{mod}_calls") == 2 and r.row.get(f"{mod}_text_final") == ("L1: " if mod == "scanplus" else "") + "Recording now.",
                f"its calls are the answer, the text is kept apart: {pick(r.row, mod, 'submits', 'answer', 'finished', 'final_forced', 'calls', 'text_final')}")
            chk(f"submit.forced.{mod}.recorded", [c["name"] for c in resp["tool_calls"]] == [sub, LOOKUP[mod]] and resp["content"] == "Recording now."
                and labels(r)[-1] == ("scanplus L1 final" if mod == "scanplus" else f"{mod} final")
                and [(e["id"], e["why"]) for e in of(r, "forced_final")] == [(3, "turn_cap")] and of(r, "request")[-1]["tools"] == list(submit.NAMES[mod])
                and len(of(r, "response")) == 3, f"recorded raw, labelled and noted as a forced final: {labels(r)} {resp['tool_calls']}")
        chk("submit.forced.hard.score", run(d, "hard", [calls(tc("list_hosts", {}))] * 2 + [calls(tc("record_case_facts", REF))]).row.get("hard_score") == 10,
            "hard: the reference answer recorded in the forced final scores 10")

        # ---- the forced final with an empty store: re-asked with the submit tools; unread text; budget 0
        L = calls(tc("list_hosts", {}))
        SUBM = calls(tc("record_case_facts", {"c2_ip": "192.0.2.44"}))
        r = run(d, "hard", [L, L, text(json.dumps(REF)), SUBM])
        q = r.sent[-1]
        chk("submit.reask.forced", len(r.sent) == 4 and names(q) == ["record_case_facts"] and q.get("tool_choice") == "auto"
            and q["messages"][-1]["content"] == req.SUBMIT_REASK_PROMPT.format(names="record_case_facts") and q["messages"][-2]["content"] == json.dumps(REF)
            and json.loads(r.row["hard_answer"]) == {"c2_ip": "192.0.2.44"} and r.row["hard_final_missed_kinds"] == ["no_submit"]
            and "hard_final_unrecovered" not in r.row and r.row["hard_final_reasks"] == 1 and r.row["hard_text_final"] == json.dumps(REF)[:600],
            f"a JSON answer as text is no answer: re-asked with the submit tools, the call merged: {[names(b) for b in r.sent]} {r.row.get('hard_final_missed_kinds')}")
        chk("submit.reask.forced.recorded", labels(r)[-2:] == ["hard final", "hard final re-ask 1"] and [e["id"] for e in of(r, "response")] == [1, 2, 3, 4]
            and of(r, "request")[-1]["tools"] == ["record_case_facts"] and [e["n"] for e in of(r, "final_reask")] == [1] and not req.FINAL_REASK_DONE,
            f"every request and reply recorded once, a final_reask event in front: {labels(r)}")
        r = run(d, "hard", [L, L, text("I could not finish."), text("Still nothing.")])
        chk("submit.reask.unrecovered", r.row.get("hard_answer") == "" and r.row.get("hard_finished") is False and r.row.get("hard_final_unrecovered") == 1
            and r.row.get("hard_final_missed_kinds") == ["no_json"] and r.row.get("hard_text_final") == "I could not finish." and r.left == 0,
            f"nothing recorded: an empty answer, unrecovered: {pick(r.row, 'hard', 'answer', 'finished', 'final_unrecovered', 'text_final')}")
        r = run(d, "hard", [L, L, text("{}"), SUBM], FINAL_REASK=0)
        chk("submit.reask.off", len(r.sent) == 3 and r.left == 1 and r.row.get("hard_final_missed") == 1 and r.row.get("hard_answer") == "", "final_reask 0: counted, not re-asked")
        r = run(d, "hard", [L, L, text(""), RuntimeError("HTTP 500: boom")], EMPTY_RETRIES=2, TEMPERATURE=1.0)
        chk("submit.forced.empty_retry", len(r.sent) == 4 and not of(r, "empty_retry") and r.row.get("hard_final_missed_kinds") == ["empty"]
            and [e["kind"] for e in of(r, "problem") if e["kind"].startswith("final")] == ["final_reask_error"] and r.status.get("hard") == "ok",
            f"an empty forced final is the re-ask's, not an empty retry's, though it carries tools; a failed re-ask ends nothing: {labels(r)}")

        # ---- the natural final
        r = run(d, "scan", [calls(tc("record_finding", F1)), text("All done, no JSON here.")])
        chk("submit.natural.filled", len(r.sent) == 2 and "scan_natural_final_missed" not in r.row and "scan_final_reasks" not in r.row
            and r.row.get("scan_text_final") == "All done, no JSON here." and r.row.get("scan_submits") == 1, f"a filled store: no re-ask: {len(r.sent)} {labels(r)}")
        r = run(d, "scan", [text("Report: " + json.dumps({"vulnerabilities": [F2]})), calls(tc("record_finding", F1), tc("record_finding", F2), text="ok")])
        q = r.sent[-1]
        chk("submit.natural.empty", len(r.sent) == 2 and names(q) == list(submit.NAMES["scan"]) and q.get("tool_choice") == "auto"
            and "record_finding or record_facts" in q["messages"][-1]["content"] and r.row.get("scan_submits") == 2 and r.row.get("scan_calls") == 0
            and r.row.get("scan_turns") == 1 and r.row.get("scan_finished") is True and r.row.get("scan_forced_final") is False
            and r.row.get("scan_natural_final_missed_kinds") == ["no_submit"] and r.row.get("scan_text_final").startswith("Report: "),
            f"an empty store: re-asked with the submit tools only, both calls merged, no new turn: {names(q)} {pick(r.row, 'scan', 'submits', 'calls', 'turns')}")
        chk("submit.natural.recorded", labels(r) == ["scan 1", "scan 1 final re-ask 1"] and [e.get("natural") for e in of(r, "final_missed") + of(r, "final_reask")] == [True, True]
            and [e["id"] for e in of(r, "response")] == [1, 2], f"the re-ask's label and events: {labels(r)}")
        r = run(d, "hard", [text(""), SUBM])
        chk("submit.natural.blank", len(r.sent) == 2 and names(r.sent[-1]) == ["record_case_facts"] and r.row.get("hard_submits") == 1
            and not any(e.get("lenient_only") for e in r.evs) and r.row.get("hard_finished") is True,
            f"an empty reply with an empty store is re-asked for the strict score: {pick(r.row, 'hard', 'submits', 'finished')}")
        r = run(d, "hard", [text("no"), text("again no")])
        with open(next(os.path.join(d, f) for f in os.listdir(d) if f.endswith("_hard.json")), encoding="utf-8") as f:     # the module's own file: what its loop took as final
            final = json.load(f)["final"]
        chk("submit.natural.unrecovered", r.row.get("hard_natural_final_unrecovered") == 1 and r.row.get("hard_answer") == "" and r.row.get("hard_text_final") == "no"
            and final == "no" and r.row.get("hard_finished") is True, f"not recovered: the loop gets its first reply, the answer stays empty: {final!r}")

        # ---- malformed submit calls
        for mod, sub in (("hard", "record_case_facts"), ("scan", "record_finding"), ("scanplus", "record_finding")):
            good = {"hard": {"c2_ip": "192.0.2.44"}, "scan": F1, "scanplus": P1}[mod]
            r = run(d, mod, [calls(tc(sub, CUT), tc(sub, "[1]"), tc(LOOKUP[mod], CUT), tc(sub, good)), text("Done.")])
            chk(f"submit.malformed.{mod}", pick(r.row, mod, "calls", "invalid", "submit_invalid", "submits") == {"calls": 1, "invalid": 1, "submit_invalid": 2, "submits": 1},
                f"a submit call that does not parse counts in submit_invalid only; another tool's stays: {pick(r.row, mod, 'calls', 'invalid', 'submit_invalid', 'submits')}")
        r = run(d, "hard", [L, L, calls(tc("record_case_facts", CUT), tc("record_case_facts", "[" * 100000), fin="length"), SUBM])
        chk("submit.malformed.forced", pick(r.row, "hard", "calls", "invalid", "submit_invalid", "submits") == {"calls": 2, "invalid": 0, "submit_invalid": 2, "submits": 1}
            and len(r.sent) == 4 and r.row.get("hard_final_missed_kinds") == ["tool_call_api"], "cut-off submit calls in the forced final: invalid, then re-asked: "
            f"{pick(r.row, 'hard', 'calls', 'invalid', 'submit_invalid', 'submits')} {r.row.get('hard_final_missed_kinds')}")

        # ---- continuation and the cut-off guard
        r = run(d, "hard", [L, L, text("The attacker first", fin="length"), SUBM])
        r2 = run(d, "hard", [calls(tc("record_case_facts", REF)), text("In summary, the", fin="length")])
        chk("submit.continue", not of(r, "continue") and labels(r)[-1] == "hard final re-ask 1" and r.row.get("hard_submits") == 1 and len(r2.sent) == 2 and r2.row.get("hard_score") == 10,
            f"a text cut at the cap is never continued: {labels(r)} {labels(r2)}")
        loop = calls(tc("record_case_facts", '{"c2_ip": "' + "9" * 300), fin="length")
        loop2 = calls(tc("record_case_facts", '{"c2_ip": "' + "9" * 300), fin="length")
        r = run(d, "hard", [loop, loop2, SUBM], turns=6, settings={"cutoff_guard": True})
        tool = [m["content"] for m in r.sent[-1]["messages"] if m["role"] == "tool"]
        chk("submit.cutoff.loop", len(r.sent) == 3 and all("cut off at the token limit" in t for t in tool) and names(r.sent[-1]) == ["record_case_facts"]
            and r.row.get("hard_loop_stopped") == 1 and r.row.get("hard_submits") == 1 and r.row.get("hard_submit_invalid") == 2 and r.row.get("hard_invalid") == 0,
            f"looped cut-off submit calls: explained, then ended with the submit-only forced final: {names(r.sent[-1])} {pick(r.row, 'hard', 'loop_stopped', 'submits', 'submit_invalid')}")
        r = run(d, "scanplus", [L, loop, calls(tc("record_finding", '{"path": "' + "9" * 300), fin="length"), text("x")], settings={"cutoff_guard": True})
        chk("submit.cutoff.forced", not of(r, "end_test") and "scanplus_loop_stopped" not in r.row and len(r.sent) == 4, f"a cut-off forced final is no loop turn for the guard: {labels(r)}")

        # ---- End test, Hold, Force end
        def write(ext, mod):
            def f(base):
                with open(base + ext, "w", encoding="utf-8") as h:
                    h.write(json.dumps({"t": 0, "by": "dashboard", "module": mod}) + "\n")
            return f
        r = run(d, "hard", [L, calls(tc("record_case_facts", REF), tc("list_hosts", {}), text="Ending.")], turns=6, at=1, act=write(".endtest", "hard"))
        resp = of(r, "response")[-1]
        chk("submit.endtest", len(r.sent) == 2 and names(r.sent[-1]) == ["record_case_facts"] and r.sent[-1].get("tool_choice") == "auto"
            and r.row.get("hard_score") == 10 and r.row.get("hard_ended_by_user") is True and r.row.get("hard_text_final") == "Ending."
            and [c["name"] for c in resp["tool_calls"]] == ["record_case_facts", "list_hosts"] and of(r, "request")[-1]["tools"] == ["record_case_facts"]
            and [e["why"] for e in of(r, "forced_final")] == ["end_test"], f"End test: submit tools only, calls merged, raw reply recorded: {names(r.sent[-1])} {r.row.get('hard_score')}")
        with _engine.patched(req, _hold_check=lambda: None):
            late = {"n": 0}

            def held():
                late["n"] += 1
                if late["n"] == 2:      # the hold in front of request 2: End test is pressed while it lasts
                    state.HOLD["total"] += 1.0
                    write(".endtest", "hard")(state.HOLD_PATH[:-len(".hold")])
            with _engine.patched(req, _hold_check=held):
                r = run(d, "hard", [L, SUBM], turns=6)
        chk("submit.endtest.late", len(r.sent) == 2 and names(r.sent[-1]) == ["record_case_facts"] and r.row.get("hard_submits") == 1
            and [(e.get("why"), e.get("late")) for e in of(r, "forced_final")] == [("end_test", True)], f"End test during a hold: the same: {names(r.sent[-1])}")
        r = run(d, "hard", [L, L, text("no"), SUBM], at=3, act=write(".kill", "hard"))
        chk("submit.forceend", len(r.sent) <= 4 and len(of(r, "force_end")) == 1 and not req.FINAL_REASK_DONE and submit.current() is None and r.status.get("hard") != "ok",
            f"Force end during the forced final ends the module: {r.status}")
        def kill_slow(base):        # the request is still in flight when http() polls the kill file
            write(".kill", "hard")(base)
            time.sleep(0.1)
        r = run(d, "hard", [L, L, text("no"), SUBM], at=4, act=kill_slow)
        chk("submit.forceend.reask", len(r.sent) == 4 and len(of(r, "force_end")) == 1 and not req.FINAL_REASK_DONE and submit.current() is None and r.status.get("hard") != "ok",
            f"Force end during the submit re-ask ends the module too, and leaves no dropped response behind: {r.status} {req.FINAL_REASK_DONE}")

        # ---- --send-reasoning, a system prefix, a remote endpoint, parallel_tool_calls, no recording
        rs = [calls(tc("list_hosts", {}), reasoning_content="R1"), calls(tc("list_hosts", {}), reasoning_content="R2"), text("no"), SUBM]
        r = run(d, "hard", rs, SEND_REASONING=True, SYSTEM_PREFIX="PFX")
        ms = r.sent[-1]["messages"]
        chk("submit.reasoning_prefix", len(r.sent) == 4 and ms[0]["content"].startswith("PFX\n\n") and [m.get("reasoning_content") for m in ms if m["role"] == "assistant"][:2] == ["R1", "R2"]
            and r.sent[-1]["messages"][:len(r.sent[-2]["messages"])] == r.sent[-2]["messages"] and r.row.get("hard_submits") == 1, "the re-ask keeps the prefix and the earlier reasoning")
        with _engine.patched(req, PARALLEL_TOOL_CALLS=True):
            r = run(d, "hard", [L, L, SUBM], record=False, REMOTE={"endpoint": "https://api.example.com/v1", "api_model": "m"})
        chk("submit.remote", r.row.get("hard_submits") == 1 and names(r.sent[-1]) == ["record_case_facts"] and r.sent[-1].get("parallel_tool_calls") is True,
            "a remote endpoint, no recording: the same forced final; parallel_tool_calls goes with its tools")
        ll = {"endpoint": "http://192.0.2.10:8080/v1", "api_model": "m", "server": "llama"}
        a, b = (run(d, "hard", rs, SEND_REASONING=True, REMOTE=x) for x in (None, ll))
        chk("submit.remote_llama", b.row.get("hard_submits") == 1 and a.sent == b.sent, "an endpoint entry with server llama: submit and --send-reasoning as local")
        tight = run(d, "hard", [L, L, SUBM], RBUDGET_ADD=1024, RBUDGET_CTX=16384)
        chk("submit.rbudget", tight.row.get("hard_submits") == 1 and len(tight.sent) == 3, "a thinking budget: the forced final goes out once")

        # ---- forks: scanplus, from a level after a forced one
        def fork_of(r, rid):
            return forkplay.Fork(forkplay.load(r.path, rid), "FORK SYSTEM")
        PF = calls(tc("record_finding", P1), text="L1 text")
        par = run(d, "scanplus", [L, L, PF, calls(tc("record_finding", dict(P1, path="/two"))), text("L2 done")], levels=(1, 2))
        rid = next(e["id"] for e in of(par, "request") if e["label"] == "scanplus L2 turn 1")
        fk = run(d, "scanplus", [calls(tc("record_finding", dict(P1, path="/fork"))), text("fork done")], levels=(1, 2), fork=fork_of(par, rid))
        ks = ("submits", "submit_invalid", "calls", "text_final", "l1_forced_final")
        chk("submit.fork.turn_cap", len(fk.sent) == 2 and pick(fk.row, "scanplus", "submits", "calls", "l1_forced_final") == pick(par.row, "scanplus", "submits", "calls", "l1_forced_final")
            and '"/item"' in fk.row["scanplus_answer"] and '"/fork"' in fk.row["scanplus_answer"] and not [e for e in of(fk, "problem") if e["kind"] == "fork_diverged"],
            f"a fork replays the submit-only forced final and merges it again: {pick(fk.row, 'scanplus', *ks)}")
        par = run(d, "scanplus", [L, PF, calls(tc("record_finding", dict(P1, path="/two")))], turns=6, levels=(1, 2), at=1, act=write(".endtest", "scanplus"))
        rid = of(par, "request")[-1]["id"]
        fk = run(d, "scanplus", [calls(tc("record_finding", dict(P1, path="/fork"))), text("fork done")], turns=6, levels=(1, 2), fork=fork_of(par, rid))
        chk("submit.fork.end_test", len(fk.sent) == 2 and '"/item"' in fk.row["scanplus_answer"] and '"/fork"' in fk.row["scanplus_answer"] and fk.row.get("scanplus_calls") == 1,
            f"a fork after an ended level: the parent's forced final ends the level again: {len(fk.sent)} {fk.row.get('scanplus_answer')}")
        par = run(d, "scanplus", [text("nothing"), PF, text("L2"), PF], levels=(1, 2))
        try:
            fork_of(par, next(e["id"] for e in of(par, "request") if e["label"].startswith("scanplus L2")))
            refused = ""
        except forkplay.ForkError as e:
            refused = str(e)
        chk("submit.fork.reask", "final re-ask" in refused, f"a fork after a re-ask is refused, as before: {refused!r}")

        # ---- the shipped pack agentic:4 whole: recorded, scored from the store, the out-of-turns request in its own words
        s4 = suites.load("agentic:4")
        for mod, recs, score in (("hard", [("record_case_facts", REF)], ("hard_score", 10)),
                                 ("scan", [("record_finding", v) for v in scan_test.PERFECT["vulnerabilities"]]
                                  + [("record_facts", {k: scan_test.PERFECT[k] for k in ("server_banner", "hidden_path")})], ("scan_found", 7)),
                                 ("scanplus", [("record_finding", v) for v in P4["findings"]]
                                  + [("record_facts", {k: P4[k] for k in ("services", "top3")})], ("scanplus_found", 10))):
            cs = [tc(*c) for c in recs]
            r = run(d, mod, [calls(tc(LOOKUP[mod], {}), *cs[:-1]), calls(tc(LOOKUP[mod], {})), calls(cs[-1], text="Done.")], suite=s4)
            first, last = r.sent[0], r.sent[-1]
            chk(f"submit.pack4.{mod}.score", len(r.sent) == 3 and r.row.get(score[0]) == score[1] and r.row.get(f"{mod}_submits") == len(cs)
                and r.row.get(f"{mod}_finished") is True and r.row.get(f"{mod}_text_final", "").endswith("Done."),
                f"scored from the store: {pick(r.row, mod, 'score', 'found', 'submits', 'finished', 'text_final')} {r.errs}")
            chk(f"submit.pack4.{mod}.texts", names(last) == list(submit.NAMES[mod]) and last["messages"][-1] == {"role": "user", "content": s4.text[mod][suites.FORCE_NAMES[mod]]}
                and submit.NAMES[mod][0] in first["messages"][1]["content"] and not any("json" in (x.get("content") or "").lower() for x in last["messages"] if x["role"] in ("system", "user")),
                f"the out-of-turns request carries the pack's text and only the record tools: {names(last)} {last['messages'][-1]}")

        # ---- submit off: nothing changes
        script = [calls(tc("record_case_facts", CUT)), L, text(json.dumps(REF))]
        off, plain = run(d, "hard", script, on=False), None
        with _engine.patched(req, _submit_kb=lambda: None, submit_row=lambda *a: None):
            plain = run(d, "hard", script, on=False)
        strip = lambda evs: [{k: v for k, v in e.items() if k not in ("t", "ts", "wall_s", "seconds", "detail")} for e in evs]
        chk("submit.off", off.sent == plain.sent and strip(off.evs) == strip(plain.evs) and "tools" not in off.sent[-1] and off.row.get("hard_score") == 10
            and off.row.get("hard_invalid") == 1 and off.row.get("hard_calls") == 2 and not [k for k in off.row if "submit" in k or "text_final" in k],
            f"off: no tools in the forced final, its text is the answer, no submit field: {pick(off.row, 'hard', 'score', 'invalid', 'calls')}")

        # ---- the run flag
        import engine.cli as cli
        flags = []
        with _engine.patched(state, SUITE=None, CONTINUE=True, CONTINUE_MAX=2, EMPTY_RETRIES=0), _engine.patched(req, SUBMIT=False, CUTOFF_GUARD=False):
            for s in ({"submit": True}, {"submit": False}, {}, {"submit": True}, None):
                state.SUITE = None if s is None else suites.Suite("subm", "1", text={}, settings=s)
                cli.suite_run_settings(types.SimpleNamespace(no_continue=False), None)
                flags.append(req.SUBMIT)
        chk("submit.flag", flags == [True, False, False, True, False], f"engine/cli.py sets the run flag from the pack, off for baseline: {flags}")
    except Exception as e:
        import traceback
        fails.append(f"submit raised {e!r} {traceback.format_exc()[-900:]}")
    finally:
        bf._hold_start(None)
        bf.SIG["end"].clear()
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_submit", [selftest_submit]))
