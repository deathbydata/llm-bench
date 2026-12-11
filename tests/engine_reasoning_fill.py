"""Engine self-tests: --send-reasoning must not fill the context (#178; engine/request.py _fit_reasoning, _ctx_full_retry):
the reasoning sent back is left off the oldest assistant turns first when the prompt would not leave max_tokens free, and a
context-full empty reply is sent again once with only the newest turn's reasoning.  Next to engine_profile.py's
send-reasoning tests; uses engine_empty_retry's scripted http() stub and engine_cutoff_guard's tool loop."""
import _engine
from _engine import bf, state
import contextlib
import copy
import io
import json
import os
import sys

import forkplay
import recorder
import engine.request as req
from engine_empty_retry import fixture, _close_rec
from engine_cutoff_guard import _loop, _Fork

_REAL_EMPTY_FINAL = req._empty_final      # engine_empty_retry's fixture patches it off; the default-settings checks need the real one
_nchecks = [0]
_nruns = [0]


def _call(cid):
    return [{"id": cid, "type": "function", "function": {"name": "read_log", "arguments": "{}"}}]


def _full(content="", reasoning="x", ctx=1000, fin="length"):
    """A reply that stopped because the context was full: prompt + generated tokens = ctx."""
    msg = dict({"role": "assistant", "content": content}, **({"reasoning_content": reasoning} if reasoning else {}))
    return {"choices": [{"message": msg, "finish_reason": fin}], "usage": {"prompt_tokens": ctx - 10, "completion_tokens": 10}}


def _run(fx, script, record=True, mod="hard", **patch):
    """One module through run_modules with --send-reasoning on (unless patched) and scripted replies:
    (row, events, bodies sent, /tokenize calls)."""
    patch.setdefault("FINAL_REASK", 0)
    patch.setdefault("SEND_REASONING", True)
    _nruns[0] += 1
    path = os.path.join(fx.d, "live", f"rf{_nruns[0]}.jsonl")
    rec = None
    if record:
        rec = state.REC = recorder.Recorder(path)
        bf._hold_start(path[:-len(".jsonl")] + ".hold")
    del fx.sent[:]
    fx.replies[:] = [copy.deepcopy(x) for x in script]
    toks = []
    stub = bf._http_once

    def counted(method, path_, body, timeout, box=None):
        if path_ == "/tokenize":
            toks.append(1)
        return stub(method, path_, body, timeout, box)

    def fn():
        bf.KEYS.module = mod
        _msgs, final = _loop(fx)
        return {mod + "_x": final}
    row = {}
    try:
        with _engine.patched(state, **patch), _engine.patched(bf, _http_once=counted), contextlib.redirect_stdout(io.StringIO()):
            bf.run_modules([(mod, fn)], row, {}, {}, [])
    finally:
        _close_rec(rec)
        state.REC = recorder.NullRecorder()
        bf._hold_start(None)
    evs = []
    if record:
        with open(path, encoding="utf-8") as f:
            evs = [json.loads(x) for x in f if x.strip()]
    return row, evs, [copy.deepcopy(b) for b in fx.sent], len(toks)


def _reasons(body):
    return [m.get("reasoning_content") for m in body.get("messages") or [] if m.get("role") == "assistant"]


def selftest_reasoning_fill():
    """Trim: oldest reasoning off first, newest kept, the estimate fits, counted; fits or flag off: bodies byte-identical,
    no /tokenize, no field; context-full empty reply: one resend with only the newest reasoning, the second reply handed
    back, no third request, recorded as a retry forkplay replays; not context-full / not applicable: no resend from it."""
    fails = []
    _nchecks[0] = 0

    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            R = fx.reply
            A, B, C = "A" * 600, "B" * 600, "C" * 600
            three = [R("", "tool_calls", _call("c1"), A), R("", "tool_calls", _call("c2"), B), R("", "tool_calls", _call("c3"), C), R("done", "stop")]

            # (b) today's bodies: the context unknown, as before the change
            r0, e0, s0, t0 = _run(fx, three, RBUDGET_CTX=None)
            chk("fill.base", len(s0) == 4 and _reasons(s0[3]) == [A, B, C] and t0 == 0, f"base: every reasoning sent back: {[len(s) for s in s0]}")
            # (a) a small context: the oldest reasoning left off until the estimate fits, the newest kept
            r1, e1, s1, t1 = _run(fx, three, RBUDGET_CTX=1000)
            limit = 1000 - 100 - bf.RBUDGET_MARGIN
            est = bf._rbudget_prompt(dict(messages=s1[3]["messages"], tools=s1[3]["tools"]))
            chk("fill.trim.oldest", _reasons(s1[3]) == [None, None, C] and est <= limit and t1 >= 1,
                f"trim: oldest first, newest kept, fits ({est} <= {limit}): {[(r or '')[:1] for r in _reasons(s1[3])]}")
            strip = lambda b: dict(b, messages=[{k: v for k, v in m.items() if k != "reasoning_content"} for m in b["messages"]])
            chk("fill.trim.only", len(s1) == 4 and [strip(b) for b in s1] == [strip(b) for b in s0],
                "trim: only reasoning_content differs from today's bodies")
            ntrim = sum(1 for a, b in zip(s0, s1) if a != b)
            chk("fill.trim.row", ntrim >= 2 and r1.get("hard_reasoning_trimmed") == ntrim and "hard_ctx_full_retries" not in r1
                and r1.get("hard_x") == "done", f"row: hard_reasoning_trimmed counts the trimmed requests ({ntrim}): {r1}")
            # (b) a context it fits in: byte-identical bodies, no /tokenize, no row field, the same events
            r2, e2, s2, t2 = _run(fx, three, RBUDGET_CTX=100000)
            chk("fill.fits.same", json.dumps(s2) == json.dumps(s0) and t2 == 0 and "hard_reasoning_trimmed" not in r2 and "hard_ctx_full_retries" not in r2
                and [e["ev"] for e in e2] == [e["ev"] for e in e0], f"fits: bodies byte-identical, no /tokenize, no field: {t2} {r2}")
            r3, e3, s3, t3 = _run(fx, three, RBUDGET_CTX=1000, SEND_REASONING=False)
            r4, _e4, s4, _t4 = _run(fx, three, RBUDGET_CTX=None, SEND_REASONING=False)
            chk("fill.off.same", json.dumps(s3) == json.dumps(s4) and "reasoning_content" not in json.dumps(s3) and t3 == 0
                and "hard_reasoning_trimmed" not in r3, "flag off: a small context changes nothing")
            # a system prefix: positions are the caller's; the prefix counts in the estimate
            r5, _e5, s5, _t5 = _run(fx, three, RBUDGET_CTX=1000, SYSTEM_PREFIX="P" * 40)
            chk("fill.prefix", s5[3]["messages"][0]["content"].startswith("P" * 40) and _reasons(s5[3])[-1] == C and _reasons(s5[3])[0] is None,
                f"prefix: oldest off, newest kept: {[(r or '')[:1] for r in _reasons(s5[3])]}")
            # a remote endpoint: characters / 3.5, never /tokenize
            with _engine.patched(state, RBUDGET_CTX=1000, REMOTE={"url": "http://192.0.2.1"}, SEND_REASONING=True):
                toks = []
                with _engine.patched(bf, _http_once=lambda *a, **k: toks.append(1) or {"tokens": []}), _engine.patched(bf.KEYS, module="hard"):
                    plain = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}, {"role": "assistant", "content": "a"}, {"role": "user", "content": "v"}]
                    withr = list(plain)
                    withr[2] = dict(plain[2], reasoning_content="R" * 3000)
                    out = bf._fit_reasoning(withr, plain, 100, None)
            chk("fill.remote", toks == [] and out[2] is plain[2], "remote: trimmed on the characters/3.5 estimate, no /tokenize sent")

            # (c) a context-full empty reply: one resend with the older reasoning off; the second (empty) reply goes back
            full_script = [R("", "tool_calls", _call("c1"), A), R("", "tool_calls", _call("c2"), B), _full(ctx=100000), _full(ctx=100000)]
            row, evs, sent, _ = _run(fx, full_script, RBUDGET_CTX=100000, EMPTY_RETRIES=2)
            chk("fill.full.once", len(sent) == 4 and _reasons(sent[2]) == [A, B] and _reasons(sent[3]) == [None, B]
                and strip(sent[3]) == strip(sent[2]), f"context full: one resend, only the newest reasoning kept, no third request: {len(sent)}")
            reqs = [e for e in evs if e.get("ev") == "request"]
            ev = [e for e in evs if e.get("ev") == "ctx_full_retry"]
            chk("fill.full.record", len(reqs) == 4 and str(reqs[3].get("label")).endswith(" empty retry 1") and forkplay._RETRY.search(reqs[3]["label"])
                and len(ev) == 1 and ev[0].get("module") == "hard" and ev[0].get("n") == 1 and not any(e.get("ev") == "empty_retry" for e in evs)
                and len([e for e in evs if e.get("ev") == "response"]) == 4 and str(reqs[2].get("label")) == reqs[3]["label"][:-len(" empty retry 1")],
                f"recording: a ctx_full_retry event, the retry labelled as forkplay's retries, every reply once: {[e.get('label') for e in reqs]}")
            chk("fill.full.row", row.get("hard_ctx_full_retries") == 1 and "hard_empty_retries" not in row and row.get("hard_x") == "",
                f"row: hard_ctx_full_retries 1, no empty retries, the second reply handed back: {row}")
            row, _evs, sent, _ = _run(fx, full_script[:3] + [R("answer", "stop")], RBUDGET_CTX=100000, record=False)
            chk("fill.full.second", len(sent) == 4 and row.get("hard_x") == "answer" and row.get("hard_ctx_full_retries") == 1,
                f"context full, --no-record: the second reply is the test's: {row}")

            # (c2) F1b: under the default settings (FINAL_REASK_DEFAULT, CONTINUE_DEFAULT) the later stages still run after the resend
            dflt = dict(FINAL_REASK=bf.FINAL_REASK_DEFAULT, CONTINUE=bf.CONTINUE_DEFAULT, EMPTY_RETRIES=bf.EMPTY_RETRIES_DEFAULT)
            two = full_script[:2]
            fin = '{"result": "ok"}'
            with _engine.patched(bf, _empty_final=_REAL_EMPTY_FINAL):       # #157's empty-final re-ask is on, as in a run
                rowp, evp, sentp, _ = _run(fx, two + [R(fin, "stop")], RBUDGET_CTX=100000, **dflt)    # the same flow without the context-full step
                row, evs, sent, _ = _run(fx, two + [_full(ctx=100000), _full(ctx=100000), R("", "stop")], RBUDGET_CTX=100000, **dflt)
                row2, evs2, sent2, _ = _run(fx, two + [_full(ctx=100000), R(fin, "stop")], RBUDGET_CTX=100000, **dflt)
            reqs = [e for e in evs if e.get("ev") == "request"]
            chk("fill.dflt.empty", len(sent) == 5 and _reasons(sent[3]) == [None, B] and "tools" not in sent[4] and len(reqs) == 5
                and row.get("hard_ctx_full_retries") == 1 and len([e for e in evs if e.get("ev") == "ctx_full_retry"]) == 1
                and len([e for e in evs if e.get("ev") == "final_reask"]) == 1 and not any(e.get("ev") == "empty_retry" for e in evs),
                f"defaults, resend also empty: one resend, then one final re-ask without tools (2 tool turns + 3 requests), no fourth: {len(sent)} {[e.get('label') for e in reqs]} {row}")
            chk("fill.dflt.text", len(sent2) == 4 and row2.get("hard_x") == fin and row2.get("hard_ctx_full_retries") == 1
                and not any(e.get("ev") in ("continue", "final_reask", "final_missed") for e in evs2),
                f"defaults, resend answers with stop: 2 requests after the tool turns, no re-ask, no continue: {len(sent2)} {row2} {[e.get('ev') for e in evs2]}")
            chk("fill.dflt.counts", row.get("hard_ctx_full_retries") == row2.get("hard_ctx_full_retries") == 1
                and row.get("hard_empty_retries") == row2.get("hard_empty_retries") == rowp.get("hard_empty_retries")
                and not any(e.get("ev") == "empty_retry" for e in evs + evs2),
                f"counts: ctx_full_retries 1 in both, empty retries as without the context-full step: {row} {row2} {rowp}")

            # (d) an empty reply that is not context-full: this code sends nothing (the empty retries are as before)
            short = full_script[:2] + [R("", "length", None, "x")]
            row, _evs, sent, _ = _run(fx, short, RBUDGET_CTX=100000, EMPTY_RETRIES=0)
            chk("fill.short.none", len(sent) == 3 and "hard_ctx_full_retries" not in row, f"short prompt: no resend: {len(sent)} {row}")
            row, _evs, sent, _ = _run(fx, full_script[:2] + [_full(ctx=100000, fin="stop")] + [R("", "stop")] * 2, RBUDGET_CTX=100000, EMPTY_RETRIES=2)
            chk("fill.stop.retries", len(sent) == 5 and row.get("hard_empty_retries") == 2 and "hard_ctx_full_retries" not in row,
                f"finish stop at the full context: the plain empty retries, no context-full resend: {len(sent)} {row}")
            row, _evs, sent, _ = _run(fx, full_script, RBUDGET_CTX=100000, EMPTY_RETRIES=0, SEND_REASONING=False)
            chk("fill.off.full", len(sent) == 3 and "hard_ctx_full_retries" not in row, "flag off: no reasoning to leave off, no resend")
            # a fork's replayed replies never trigger it
            with _engine.patched(state, FORK=_Fork(full_script[:3])):
                row, _evs, sent, _ = _run(fx, [], RBUDGET_CTX=100000, EMPTY_RETRIES=0)
            chk("fill.fork", sent == [] and "hard_ctx_full_retries" not in row, f"fork: a replayed context-full reply is not sent again: {len(sent)} {row}")

            # http() directly: the guards the neighbouring stages have
            msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "task"},
                    {"role": "assistant", "content": "", "tool_calls": _call("c1"), "reasoning_content": "OLD"}, {"role": "tool", "tool_call_id": "c1", "content": "ok"},
                    {"role": "assistant", "content": "", "tool_calls": _call("c2"), "reasoning_content": "NEW"}, {"role": "tool", "tool_call_id": "c2", "content": "ok"}]

            def direct(module="hard", ms=msgs, **kw):
                bf.KEYS.module = module
                del fx.sent[:]
                fx.replies[:] = [_full(), _full("second", fin="stop")]      # (a "length" reply with content would be continued)
                req.CTXFULL_N.clear()
                with _engine.patched(state, RBUDGET_CTX=1000, EMPTY_RETRIES=0, FINAL_REASK=0):
                    r = bf.http("POST", "/v1/chat/completions", dict({"messages": ms, "max_tokens": 100, "tools": fx.TOOLS}, **kw))
                return len(fx.sent), bf.msg_of(r).get("content"), req.CTXFULL_N.get(module, 0)
            n, c, k = direct()
            chk("fill.direct.on", (n, c, k) == (2, "second", 1) and _reasons(fx.sent[1]) == [None, "NEW"], f"http(): one resend, the second reply returned: {(n, c, k)}")
            with _engine.patched(state, TUNE_RUN=True):
                chk("fill.direct.tune", direct()[0] == 1, "a tune trial: no resend")
            req.SIG["end"]["hard"] = {"by": "dashboard"}
            try:
                chk("fill.direct.end", direct()[0] == 1, "a module ended by the user: no resend")
            finally:
                req.SIG["end"].pop("hard", None)
            chk("fill.direct.json", direct(response_format={"type": "json_object"})[0] == 1, "response_format: no resend")
            chk("fill.direct.module", direct(module="sast")[0] == 1, "a one-shot module: no resend")
            chk("fill.direct.newest", direct(ms=msgs[:2] + msgs[4:])[0] == 1, "only the newest turn carries reasoning: nothing to leave off, no resend")
            req.CTXFULL_N.clear()
    except Exception as e:
        import traceback
        fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")
    selftest_reasoning_fill.checks = _nchecks[0]
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_reasoning_fill", [selftest_reasoning_fill]))
