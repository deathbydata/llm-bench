"""Engine self-tests: the cut-off guard (suite setting cutoff_guard, packs agentic:3a and 3.1a, #141; engine/request.py
_cutoff_seen / _cutoff_rewrite): a tool call cut off at the token cap is explained in the tool message sent, and two looped
cut-off replies in a row end the module as End test does (not marked ended by the user; scanplus: only the level)."""
import _engine
from _engine import bf, state
import contextlib
import copy
import io
import json
import os
import sys

import recorder
import scanplus_test
import scenario_hard
import engine.request as req
from engine_empty_retry import fixture, _close_rec

ERR = "ERROR: arguments are not valid JSON"     # what the frozen tool loops answer a call whose arguments do not parse
LOOP_ARGS = '{"path": "/api/v1/users/' + "9" * 300
PLAIN_ARGS = '{"path": "/api/v1/users/12'
_nchecks = [0]
_nruns = [0]          # one recording file per _run


def _call(cid, args):
    return [{"id": cid, "type": "function", "function": {"name": "read_log", "arguments": args}}]


def _loop(fx, turns=6):
    """A tool loop as the frozen ones build it: history arguments '{}' when they do not parse, the tool message ERR."""
    msgs = [dict(x) for x in fx.MSGS]
    for _ in range(turns):
        m = bf.msg_of(bf.chat(msgs, 100, tools=fx.TOOLS))
        tcs = m.get("tool_calls") or []
        if not tcs:
            return msgs, m.get("content")
        hist, res = [], []
        for tc in tcs:
            try:
                bf.parse_args(tc["function"])
                hist.append(tc)
                res.append((tc["id"], "tool ok"))
            except Exception:
                hist.append(dict(tc, function=dict(tc["function"], arguments="{}")))
                res.append((tc["id"], ERR))
        msgs.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": hist})
        msgs += [{"role": "tool", "tool_call_id": i, "content": c} for i, c in res]
    return msgs, None


class _Fork:
    """A fork stub: the first replies are replayed (http() returns them without the server), the rest go live."""
    system = None

    def __init__(self, resps):
        self.resps = [copy.deepcopy(r) for r in resps]

    def route(self, body, rec):
        return body, (self.resps.pop(0) if self.resps else None)

    def replays_next(self, module):
        return {"resp": self.resps[0]} if self.resps else None


def _run(fx, script, guard=True, record=True, mod="hard", levels=1, endtest_at=None, **patch):
    """One module through run_modules with scripted replies: (row, events, bodies sent, the test's own messages).  levels > 1:
    that many tool loops one after the other, each from the two first messages (scanplus's levels); endtest_at: the user's
    End test file is written as request n is sent."""
    patch.setdefault("FINAL_REASK", 0)     # a natural final without an answer is not re-asked here (engine_final_reask's)
    _nruns[0] += 1
    path = os.path.join(fx.d, "live", f"cg{_nruns[0]}.jsonl")
    rec = None
    if record:
        rec = state.REC = recorder.Recorder(path)
        bf._hold_start(path[:-len(".jsonl")] + ".hold")
    del fx.sent[:]
    fx.replies[:] = script
    out = {}
    fx.hook.clear()
    if endtest_at:
        def _endtest():
            with open(path[:-len(".jsonl")] + ".endtest", "w", encoding="utf-8") as f:
                f.write(json.dumps({"t": 0, "by": "dashboard", "module": mod}) + "\n")
        fx.hook.update(at=endtest_at, fn=_endtest)

    def fn():
        bf.KEYS.module = mod
        finals = []
        for _ in range(levels):
            out["msgs"], final = _loop(fx)
            finals.append(final)
        return {mod + "_x": finals[0] if levels == 1 else finals}
    row, status = {}, {}
    try:
        with _engine.patched(req, CUTOFF_GUARD=guard), _engine.patched(state, **patch), contextlib.redirect_stdout(io.StringIO()):
            bf.run_modules([(mod, fn)], row, status, {}, [])
    finally:
        _close_rec(rec)
        state.REC = recorder.NullRecorder()
        bf._hold_start(None)
    evs = []
    if record:
        with open(path, encoding="utf-8") as f:
            evs = [json.loads(x) for x in f if x.strip()]
    return row, evs, [copy.deepcopy(b) for b in fx.sent], out.get("msgs") or []


def _tool(body, cid):
    return next((m.get("content") for m in body.get("messages") or [] if m.get("role") == "tool" and m.get("tool_call_id") == cid), None)


def _problems(evs, kind):
    return [e for e in evs if e.get("ev") == "problem" and e.get("kind") == kind]


def selftest_cutoff_guard():
    """Off: bodies as before; on: cut-off (plain / looped) tool messages rewritten in the body and recording, not in the
    test's list; two looped in a row end the module (forced final, <m>_loop_stopped, loop_stopped problem); looped then
    good does not; an invalid call not at the cap is untouched; a fork's replayed replies, a tune trial and --no-record
    never stop the module."""
    fails = []
    _nchecks[0] = 0

    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    R = None
    try:
        with fixture() as fx:
            R = fx.reply
            LOOP = lambda cid: R("", "length", _call(cid, LOOP_ARGS))
            PLAIN = lambda cid: R("", "length", _call(cid, PLAIN_ARGS))
            GOOD = lambda cid: R("", "tool_calls", _call(cid, "{}"))
            FINAL = R("done", "stop")
            plain_txt = req.CUTOFF_TEXT.format(n=len(PLAIN_ARGS))
            loop_txt = req.CUTOFF_TEXT.format(n=len(LOOP_ARGS)) + " The arguments end in '9' repeated many times."

            # guard off: the same bodies as with the guard's code taken out (today's behaviour), nothing recorded
            script = [LOOP("a"), LOOP("b"), PLAIN("c"), FINAL]
            r0, e0, s0, _ = _run(fx, list(script), guard=False)
            with _engine.patched(req, _cutoff_rewrite=lambda m: m, _cutoff_seen=lambda *a, **k: None):
                r1, e1, s1, _ = _run(fx, list(script), guard=False)
            chk("cutoff.off.same", len(s0) == 4 and s0 == s1 and json.dumps(s0) == json.dumps(s1) and _tool(s0[3], "a") == ERR,
                f"guard off: bodies byte-identical to the code without the guard: {len(s0)} {len(s1)}")
            chk("cutoff.off.quiet", "hard_loop_stopped" not in r0 and not _problems(e0, "cutoff") and not _problems(e0, "loop_stopped")
                and "hard_ended_by_user" not in r0, f"guard off: no problem, no field, no end: {r0}")

            # a plain cut-off call: its tool message is explained, in the body and the recording, not in the test's own list
            row, evs, sent, msgs = _run(fx, [PLAIN("a"), FINAL])
            chk("cutoff.plain.body", len(sent) == 2 and _tool(sent[1], "a") == plain_txt, f"plain: the tool message sent: {_tool(sent[1], 'a') if len(sent) > 1 else sent}")
            chk("cutoff.plain.list", any(m.get("content") == ERR for m in msgs) and not any("cut off" in str(m.get("content")) for m in msgs),
                "the test's own message list keeps its own tool message")
            chk("cutoff.plain.record", len(_problems(evs, "cutoff")) == 1 and any(e.get("ev") == "request" and plain_txt in json.dumps(e) for e in evs)
                and "hard_loop_stopped" not in row, f"plain: one cutoff problem, the recording shows the body as sent: {_problems(evs, 'cutoff')}")

            # looped, then a good reply, then looped: rewritten with the loop sentence, never ended
            row, evs, sent, _ = _run(fx, [LOOP("a"), GOOD("g"), LOOP("c"), FINAL])
            chk("cutoff.loop.text", len(sent) == 4 and _tool(sent[1], "a") == loop_txt and _tool(sent[3], "a") == loop_txt and _tool(sent[3], "c") == loop_txt,
                f"looped: the loop sentence, kept in later requests: {[_tool(s, 'a') for s in sent]}")
            chk("cutoff.loop.notend", all(s.get("tools") for s in sent) and "hard_loop_stopped" not in row and not _problems(evs, "loop_stopped")
                and len(_problems(evs, "cutoff")) == 2, f"looped, good, looped: not ended: {row}")

            # two looped in a row: ended as End test does
            row, evs, sent, _ = _run(fx, [LOOP("a"), LOOP("b"), FINAL, FINAL])
            last = sent[-1] if sent else {}
            chk("cutoff.stop.forced", len(sent) == 3 and not last.get("tools") and last["messages"][-1].get("content") == scenario_hard.HARD_FORCE
                and _tool(last, "b") == loop_txt, f"two looped in a row: the next request is the forced final: {len(sent)} {last.get('messages', [{}])[-1:]}")
            chk("cutoff.stop.row", row.get("hard_loop_stopped") == 1 and "hard_ended_by_user" not in row and "hard_ended_at" not in row
                and row.get("hard_x") == "done", f"row: hard_loop_stopped 1, not marked ended by the user, the final answer kept: {row}")
            chk("cutoff.stop.record", len(_problems(evs, "loop_stopped")) == 1 and any(e.get("ev") == "end_test" for e in evs),
                f"recording: a loop_stopped problem and the end_test event: {[e.get('ev') for e in evs]}")

            # the user's own End test with the guard on: still marked ended by the user (alone, and after a loop stop)
            row, evs, sent, _ = _run(fx, [GOOD("a"), GOOD("b"), FINAL], endtest_at=2)
            chk("cutoff.user.end", len(sent) == 3 and not sent[2].get("tools") and row.get("hard_ended_by_user") is True
                and row.get("hard_ended_at") == 3 and "hard_loop_stopped" not in row, f"a user End test: ended by the user: {len(sent)} {row}")
            row, evs, sent, _ = _run(fx, [LOOP("a"), LOOP("b"), FINAL], endtest_at=3)
            chk("cutoff.user.after", len(sent) == 3 and row.get("hard_loop_stopped") == 1 and row.get("hard_ended_by_user") is True,
                f"a user End test during the guard's forced final: both marked: {row}")

            # scanplus: a loop stop ends only its level; the next levels run as usual with the guard's counts reset
            SPF = scanplus_test.FORCE
            forced = lambda b: not b.get("tools") and b["messages"][-1].get("content") == SPF
            row, evs, sent, _ = _run(fx, [LOOP("a"), LOOP("b"), FINAL, GOOD("g"), FINAL, GOOD("h"), FINAL], mod="scanplus", levels=3)
            chk("cutoff.level.one", len(sent) == 7 and forced(sent[2]) and [i for i, b in enumerate(sent) if not b.get("tools")] == [2]
                and len(sent[3]["messages"]) == 2 and len(sent[5]["messages"]) == 2 and row.get("scanplus_x") == ["done"] * 3,
                f"level 1 forced final, levels 2 and 3 as usual: {[bool(b.get('tools')) for b in sent]} {row.get('scanplus_x')}")
            chk("cutoff.level.row", row.get("scanplus_loop_stopped") == 1 and "scanplus_ended_by_user" not in row
                and len(_problems(evs, "loop_stopped")) == 1, f"row: scanplus_loop_stopped 1, not ended by the user: {row}")
            script = [LOOP("a"), LOOP("b"), FINAL, LOOP("c"), LOOP("d"), FINAL, GOOD("g"), FINAL]
            row, evs, sent, _ = _run(fx, list(script), mod="scanplus", levels=3)
            chk("cutoff.level.two", len(sent) == 8 and [i for i, b in enumerate(sent) if not b.get("tools")] == [2, 5] and forced(sent[5])
                and row.get("scanplus_loop_stopped") == 2 and "scanplus_ended_by_user" not in row and len(_problems(evs, "loop_stopped")) == 2,
                f"a loop in two levels: two levels stopped, level 3 as usual: {[bool(b.get('tools')) for b in sent]} {row}")
            row, evs, sent, _ = _run(fx, [GOOD("g")] * 5 + [LOOP("a"), LOOP("c"), FINAL, GOOD("h"), FINAL], mod="scanplus", levels=3)
            chk("cutoff.level.reset", len(sent) == 10 and all(b.get("tools") for b in sent) and "scanplus_loop_stopped" not in row,
                f"a looped reply ending a level at its turn cap and one starting the next: no stop (the count is per level): {len(sent)} {row}")
            r0, e0, s0, _ = _run(fx, list(script), guard=False, mod="scanplus", levels=3)
            with _engine.patched(req, _cutoff_rewrite=lambda m: m, _cutoff_seen=lambda *a, **k: None):
                r1, e1, s1, _ = _run(fx, list(script), guard=False, mod="scanplus", levels=3)
            chk("cutoff.level.off", len(s0) == 8 and json.dumps(s0) == json.dumps(s1) and all(b.get("tools") for b in s0)
                and "scanplus_loop_stopped" not in r0 and "scanplus_ended_by_user" not in r0, f"guard off: scanplus unchanged: {len(s0)} {r0}")
            row, evs, sent, _ = _run(fx, [LOOP("a"), LOOP("b"), FINAL, GOOD("g"), FINAL, FINAL], mod="scanplus", levels=3, endtest_at=4)
            chk("cutoff.level.user", len(sent) == 6 and [i for i, b in enumerate(sent) if not b.get("tools")] == [2, 4, 5]
                and forced(sent[4]) and forced(sent[5]) and row.get("scanplus_loop_stopped") == 1 and row.get("scanplus_ended_by_user") is True,
                f"a user End test after a level's loop stop ends the whole module: {[bool(b.get('tools')) for b in sent]} {row}")

            # an invalid call not cut at the cap: untouched
            row, evs, sent, _ = _run(fx, [R("", "tool_calls", _call("a", PLAIN_ARGS)), R("", "tool_calls", _call("b", LOOP_ARGS)), FINAL])
            chk("cutoff.nocap", len(sent) == 3 and _tool(sent[2], "a") == ERR and _tool(sent[2], "b") == ERR and not _problems(evs, "cutoff")
                and "hard_loop_stopped" not in row, "an invalid call not cut at the cap keeps the plain error")

            # a fork's replayed replies: rewritten as the parent sent them, never counted toward a stop
            with _engine.patched(state, FORK=_Fork([LOOP("a"), LOOP("b")])):
                row, evs, sent, _ = _run(fx, [LOOP("c"), FINAL])
            chk("cutoff.fork", len(sent) == 2 and _tool(sent[0], "a") == loop_txt and _tool(sent[0], "b") == loop_txt and all(s.get("tools") for s in sent)
                and "hard_loop_stopped" not in row and not _problems(evs, "loop_stopped"), f"fork: replays never stop the module: {len(sent)} {row}")

            # a tune trial: nothing; --no-record: rewritten, never ended (End test needs a recording)
            row, evs, sent, _ = _run(fx, [LOOP("a"), LOOP("b"), LOOP("c"), FINAL], TUNE_RUN=True)
            chk("cutoff.tune", len(sent) == 4 and _tool(sent[3], "a") == ERR and "hard_loop_stopped" not in row and not _problems(evs, "cutoff"),
                "a tune trial: no rewrite, no stop")
            row, evs, sent, _ = _run(fx, [LOOP("a"), LOOP("b"), LOOP("c"), FINAL], record=False)
            chk("cutoff.norecord", len(sent) == 4 and _tool(sent[3], "a") == loop_txt and all(s.get("tools") for s in sent) and "hard_loop_stopped" not in row,
                "--no-record: rewritten, not ended")
    except Exception as e:
        import traceback
        fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")
    selftest_cutoff_guard.checks = _nchecks[0]
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_cutoff_guard", [selftest_cutoff_guard]))
