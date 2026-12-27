"""Engine self-tests: empty-reply retries (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import contextlib
import inspect
import io
import json
import os
import recorder
import shutil
import subprocess
import sys
import tempfile
import traceback
import types
import forkplay
from _engine_helpers import old_tree, _overlay_deliberate, _pf_strip, _rbudget_restore, _rbudget_save, main_setup_parents
from engine_continue import _CONT_FP_SCRIPT
from engine_rbudget import _RBUDGET_DEV_SCRIPT

_EMPTY_BASE = "bcfe33a"     # develop before empty-reply retries: fingerprints, config_fp and a run without an empty reply match it

_nchecks = [0]


def _raised(fails, e):
    fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")


def _close_rec(rec):
    if rec is None or rec is recorder.NullRecorder:
        return
    try:
        rec.f and rec.f.close()
    except Exception:
        pass


@contextlib.contextmanager
def fixture():
    """The scripted http() stub and the per-run fields every empty-retry scenario starts from, restored on the way out."""
    d = tempfile.mkdtemp(prefix="emptyretry-selftest-")
    sent, replies, hook = [], [], {}
    CALLS = [{"id": "c1", "type": "function", "function": {"name": "read_log", "arguments": "{}"}}]
    TOOLS = [{"type": "function", "function": {"name": "read_log", "parameters": {"type": "object", "properties": {}}}}]

    def reply(x, fin="stop", calls=None, reasoning=None):
        msg = {"role": "assistant", "content": x}
        if calls:
            msg["tool_calls"] = calls
        if reasoning:
            msg["reasoning_content"] = reasoning
        return {"choices": [{"message": msg, "finish_reason": fin}], "usage": {"prompt_tokens": 50, "completion_tokens": 10}}

    def stub(method, path, body, timeout, box=None):
        if path == "/tokenize":
            return {"tokens": [0] * (len(body["content"]) // 4)}
        sent.append({k: v for k, v in json.loads(json.dumps(body)).items() if k != "cache_prompt"})    # old trees sent False
        if hook.get("at") == len(sent):
            hook.pop("fn")()
        x = replies.pop(0)
        if isinstance(x, BaseException):
            raise x
        if isinstance(x, dict):
            return x
        return reply(*x) if isinstance(x, tuple) else reply(x)

    MSGS = [{"role": "system", "content": "s"}, {"role": "user", "content": "task"}]

    def ask(rs, module="hard", tools=True, **kw):
        bf.KEYS.module = module
        del sent[:]
        replies[:] = rs
        bf.EMPTY_N.clear()
        bf.CONTINUE_N.clear()
        r = bf.http("POST", "/v1/chat/completions", dict({"messages": MSGS, "max_tokens": 100}, **({"tools": TOOLS} if tools else {}), **kw))
        return r, bf.msg_of(r)

    def same():
        return all(s == sent[0] for s in sent)

    box = types.SimpleNamespace(d=d, sent=sent, replies=replies, hook=hook, CALLS=CALLS, TOOLS=TOOLS, MSGS=MSGS,
                                reply=reply, ask=ask, same=same)
    saved_rb = _rbudget_save()
    try:
        with _engine.patched(state, EMPTY_RETRIES=bf.EMPTY_RETRIES_DEFAULT, EMPTY_RETRY_RESEED=False, CONTINUE=True,
                             CONTINUE_MAX=bf.CONTINUE_MAX_DEFAULT, FINAL_REASK=1, TUNE_RUN=False, REMOTE=None,
                             FORCE_JSON=False, SAMPLING_EXTRA={"top_p": 0.9}, SYSTEM_PREFIX="", TEMPERATURE=1.0,
                             FORK=None, RBUDGET_ADD=None, RBUDGET_CTX=None, REC=recorder.NullRecorder()):
            with _engine.patched(bf, _http_once=stub, _empty_final=lambda r, body, m: False):    # retries only: the empty-final re-ask
                                                                                                 # after them is engine_final_reask's (#157)
                with _engine.patched(bf.KEYS, module="hard", source=None):
                    bf._hold_start(None)
                    bf.EMPTY_N.clear()
                    bf.REFUSED_N.clear()
                    bf.CONTINUE_N.clear()
                    bf.EMPTY_REDIRECT.clear()
                    bf.SIG["end"].clear()
                    yield box
    finally:
        _rbudget_restore(saved_rb)
        bf._hold_start(None)
        bf.SIG["end"].clear()
        bf.EMPTY_N.clear()
        bf.REFUSED_N.clear()
        bf.EMPTY_REDIRECT.clear()
        shutil.rmtree(d, ignore_errors=True)


def selftest_empty_retry():
    """Empty-reply retries (settings.json "empty_retries"): http() sends a request with tools again when its reply has no
    tool calls and blank content (reasoning alone counts), up to EMPTY_RETRIES times; never without tools, in a one-shot
    module, with the setting 0, for a fork's replayed reply, in a tune trial, after an end test, with response_format, for
    an error reply; a failing retry keeps the empty reply, a user's stop propagates; then continuation; the recording
    (labels, events, counter, every reply once), Force end, row fields, settings, run_settings, forks, config_fp, and
    every module fingerprint, config_fp and a whole run without an empty reply as at _EMPTY_BASE."""
    fails = []
    _nchecks[0] = 0
    for fn in (selftest_empty_retry_then, selftest_empty_retry_three, selftest_empty_retry_reasoning,
               selftest_empty_retry_never, selftest_empty_retry_stop, selftest_empty_retry_budget, selftest_empty_retry_seed,
               selftest_empty_retry_settings, selftest_empty_retry_fork, selftest_empty_retry_row,
               selftest_empty_retry_record, selftest_empty_retry_refused, selftest_empty_retry_force, selftest_empty_retry_base,
               selftest_empty_retry_greedy):
        fails.extend(fn())
    selftest_empty_retry.checks = _nchecks[0]
    return fails


def selftest_empty_retry_then():
    """Empty, then a reply with tool calls: one retry of the same body; empty, then a final answer."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 1) empty, then a reply with tool calls: one retry, the same body, the test gets the tool calls (its loop goes on)
            for e in ("", "  \n", None):
                r, m = fx.ask([e, ("", "tool_calls", fx.CALLS), "never"])
                chk("empty_retry.then.calls", len(fx.sent) == 2 and fx.same() and m.get("tool_calls") == fx.CALLS and bf.EMPTY_N == {"hard": 1} and fx.sent[0]["top_p"] == 0.9,
                    f"empty {e!r} then tool calls: one retry of the same body: {len(fx.sent)} {bf.EMPTY_N}")
            r, m = fx.ask(["", '{"done": true}', "never"])
            chk("empty_retry.then.final", len(fx.sent) == 2 and m.get("content") == '{"done": true}' and bf.EMPTY_N == {"hard": 1}, "empty then a final answer: the answer")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_greedy():
    """#157: at temperature 0 a retry of the same body gets the same reply (with or without reseed): no retry, one
    empty_retry_skipped event; temperature 1 retries as before; a body without temperature, and a remote endpoint that is
    sent no temperature, are not greedy."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    class Ev(recorder.NullRecorder):
        def __init__(self):
            super().__init__()
            self.evs = []
        def ev(self, name, **kw):
            self.evs.append(dict(kw, ev=name))
    try:
        with fixture() as fx:
            for reseed in (False, True):
                state.EMPTY_RETRY_RESEED = reseed
                state.REC = rec = Ev()
                r, m = fx.ask(["", "never", "never"], module="agent", temperature=0, seed=42)
                chk("empty_retry.greedy.skip", len(fx.sent) == 1 and m.get("content") == "" and not bf.EMPTY_N
                    and [e for e in rec.evs if e["ev"].startswith("empty_retry")] == [{"ev": "empty_retry_skipped", "module": "agent", "why": "temperature 0"}],
                    f"temperature 0 (reseed {reseed}): no retry, one empty_retry_skipped event: {len(fx.sent)} {rec.evs}")
                state.REC = rec = Ev()
                r, m = fx.ask(["", "", "ok"], module="agent", temperature=1.0, seed=42)
                chk("empty_retry.greedy.t1", len(fx.sent) == 3 and m.get("content") == "ok" and bf.EMPTY_N == {"agent": 2}
                    and not any(e["ev"] == "empty_retry_skipped" for e in rec.evs),
                    f"temperature 1 (reseed {reseed}): the retries as before: {len(fx.sent)} {rec.evs}")
            state.EMPTY_RETRY_RESEED = False
            state.REC = rec = Ev()
            r, m = fx.ask(["", "ok"], module="agent")
            chk("empty_retry.greedy.unset", len(fx.sent) == 2 and m.get("content") == "ok" and not any(e["ev"] == "empty_retry_skipped" for e in rec.evs),
                "no temperature in the body (the server's default): retried as before")
            r, m = fx.ask([{"choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}], module="agent", temperature=0)
            chk("empty_retry.greedy.notempty", len(fx.sent) == 1 and not any(e["ev"] == "empty_retry_skipped" for e in rec.evs),
                "a reply that is not empty: no skip event")
            r, m = fx.ask(["", "never"], module="agent", tools=False, temperature=0)
            chk("empty_retry.greedy.notools", len(fx.sent) == 1 and not any(e["ev"] == "empty_retry_skipped" for e in rec.evs),
                "a request without tools (never retried): no skip event")
            state.EMPTY_RETRIES = 0
            r, m = fx.ask(["", "never"], module="agent", temperature=0)
            chk("empty_retry.greedy.off", len(fx.sent) == 1 and not any(e["ev"] == "empty_retry_skipped" for e in rec.evs),
                "empty_retries 0: no skip event")
            state.EMPTY_RETRIES = bf.EMPTY_RETRIES_DEFAULT
            bf.SIG["end"]["agent"] = 2
            r, m = fx.ask(["", "never"], module="agent", temperature=0)
            bf.SIG["end"].clear()
            chk("empty_retry.greedy.ended", len(fx.sent) == 1 and not any(e["ev"] == "empty_retry_skipped" for e in rec.evs),
                "a module ended by the user: no skip event")
            body0, body1 = {"temperature": 0, "tools": fx.TOOLS}, {"temperature": 0.7}
            with _engine.patched(state, REMOTE={"endpoint": "https://api.example.com/v1"}, TEMP_SET=False):
                rem_unset = (bf._greedy(body0), bf._greedy(body1))
            with _engine.patched(state, REMOTE={"endpoint": "https://api.example.com/v1"}, TEMP_SET=True):
                rem_set = (bf._greedy(body0), bf._greedy(body1))
            with _engine.patched(state, REMOTE=None, TEMP_SET=False):
                loc = (bf._greedy(body0), bf._greedy(body1), bf._greedy({"temperature": 0.0}), bf._greedy({}), bf._greedy({"temperature": False}))
            chk("empty_retry.greedy.remote", rem_unset == (False, False) and rem_set == (True, False) and loc == (True, False, True, False, False),
                f"greedy = the temperature actually sent is 0: remote without temperature no, remote with it and local by the body: {rem_unset} {rem_set} {loc}")
            with _engine.patched(state, REMOTE={"endpoint": "https://api.example.com/v1", "drop_fields": ("temperature",)}, TEMP_SET=True):
                rem_drop = (bf._greedy(body0), bf._greedy(body1))
            with _engine.patched(state, REMOTE={"endpoint": "https://api.example.com/v1", "drop_fields": ("top_p",)}, TEMP_SET=True):
                rem_other = bf._greedy(body0)
            chk("empty_retry.greedy.remote_drop", rem_drop == (False, False) and rem_other is True,
                f"a remote entry whose drop_fields has temperature is sent none: not greedy, so it retries; other drop_fields still skip: {rem_drop} {rem_other}")
    except Exception as e:
        _raised(fails, e)
    return fails

def selftest_empty_retry_three():
    """Three empty replies in a row: two retries, the last empty reply to the test."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 2) three empty replies in a row: two retries, the last empty reply to the test (its loop ends as today)
            r, m = fx.ask(["", None, "  ", "never"])
            chk("empty_retry.three.last", len(fx.sent) == 3 and fx.same() and m.get("content") == "  " and not m.get("tool_calls") and bf.EMPTY_N == {"hard": 2},
                f"empty x3: two retries, the last empty reply returned: {len(fx.sent)} {m}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_reasoning():
    """Reasoning only counts as empty; tool calls, content and an error reply do not."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 3) reasoning only is empty
            r, m = fx.ask([("", "stop", None, "I should call read_log"), ("", "tool_calls", fx.CALLS), "never"])
            chk("empty_retry.reasoning.only", len(fx.sent) == 2 and m.get("tool_calls") == fx.CALLS and bf._empty_reply(fx.reply(None, "stop", None, "think"))
                and not bf._empty_reply(fx.reply("x")) and not bf._empty_reply(fx.reply("", "stop", fx.CALLS)) and not bf._empty_reply({"error": {"message": "x"}, "choices": [{"message": {}}]})
                and not bf._empty_reply({}) and not bf._empty_reply(None), "reasoning only counts as empty; tool calls, content, an error reply do not")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_never():
    """No retry without tools, in a one-shot module, at setting 0, in a tune trial, after an end, with response_format, for an error, or for a fork's replay."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 4) never: no tools, one-shot modules and cap, setting 0, a tune trial, an end test, response_format, an error reply, a fork's replay
            r, m = fx.ask(["", "never"], tools=False)
            chk("empty_retry.never.notools", len(fx.sent) == 1 and not bf.EMPTY_N, "a request without tools (a forced final) is not retried")
            for mod in ("gen", "prefill", "tools", "sast", "sqli", "xss", "cap"):
                r, m = fx.ask(["", "never"], module=mod)
                chk("empty_retry.never.oneshot", len(fx.sent) == 1 and not bf.EMPTY_N, f"one-shot module {mod}: not retried")
            chk("empty_retry.never.modules", bf.EMPTY_MODULES == bf.HOLD_MODULES == ("agent", "hard", "scan", "scanplus", "juiceshop"), "the modules retried: the multi-turn loops")
            for mod in ("agent", "scan", "scanplus", "juiceshop"):
                r, m = fx.ask(["", ("", "tool_calls", fx.CALLS)], module=mod)
                chk("empty_retry.never.multi", len(fx.sent) == 2 and bf.EMPTY_N == {mod: 1}, f"module {mod}: retried")
            state.EMPTY_RETRIES = 0
            r, m = fx.ask(["", "never"])
            chk("empty_retry.never.zero", len(fx.sent) == 1 and not bf.EMPTY_N, "empty_retries 0: not retried (today's behaviour)")
            state.EMPTY_RETRIES = 5
            r, m = fx.ask(["", "", "", "", "", "", "never"])
            chk("empty_retry.never.five", len(fx.sent) == 6 and bf.EMPTY_N == {"hard": 5}, f"empty_retries 5: five retries: {len(fx.sent)}")
            state.EMPTY_RETRIES = 1
            r, m = fx.ask(["", "", "never"])
            chk("empty_retry.never.one", len(fx.sent) == 2 and bf.EMPTY_N == {"hard": 1}, "empty_retries 1: one retry")
            state.EMPTY_RETRIES = bf.EMPTY_RETRIES_DEFAULT
            state.TUNE_RUN = True
            r, m = fx.ask(["", "never"])
            state.TUNE_RUN = False
            chk("empty_retry.never.tune", len(fx.sent) == 1, "a tune trial is not retried")
            bf.SIG["end"]["hard"] = 3
            r, m = fx.ask(["", "never"])
            bf.SIG["end"].clear()
            chk("empty_retry.never.ended", len(fx.sent) == 1, "a module ended by the user is not retried")
            r, m = fx.ask(["", "never"], response_format={"type": "json_object"})
            chk("empty_retry.never.format", len(fx.sent) == 1, "a request with response_format is not retried (as continuation)")
            r, m = fx.ask([{"error": {"message": "x"}, "choices": [{"message": {"content": ""}}]}, "never"])
            chk("empty_retry.never.error", len(fx.sent) == 1, "an error reply is not retried")
            class _Fork:
                def __init__(self, rep):
                    self.rep = rep
                def route(self, body, rec):
                    return body, self.rep
            state.FORK = _Fork(fx.reply(""))
            r, m = fx.ask(["never"])
            chk("empty_retry.never.replay", len(fx.sent) == 0 and not bf.EMPTY_N and m.get("content") == "", "a fork's replayed empty reply is not retried")
            state.FORK = _Fork(None)
            r, m = fx.ask(["", ("", "tool_calls", fx.CALLS)])
            state.FORK = None
            chk("empty_retry.never.live", len(fx.sent) == 2 and bf.EMPTY_N == {"hard": 1}, "a fork's live request is retried")
            state.REMOTE = {"endpoint": "https://api.example.com/v1"}
            r, m = fx.ask(["", ("", "tool_calls", fx.CALLS)])
            state.REMOTE = None
            chk("empty_retry.never.remote", len(fx.sent) == 2 and bf.EMPTY_N == {"hard": 1}, "a remote endpoint: retried too")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_stop():
    """A failing retry keeps the empty reply; a user's stop propagates; continuation then acts on the reply returned."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 5) a failing retry keeps the empty reply; a user's stop propagates; then continuation acts on the reply returned
            with contextlib.redirect_stdout(io.StringIO()):
                r, m = fx.ask(["", RuntimeError("HTTP 500: boom")])
            chk("empty_retry.stop.kept", len(fx.sent) == 2 and m.get("content") == "" and bf.EMPTY_N == {"hard": 1}, "a failing retry: the empty reply kept, never raised")
            for stop in (bf.SkipModule("hard"), bf.ForceEnd("hard"), KeyboardInterrupt()):
                try:
                    fx.ask(["", stop])
                    chk("empty_retry.stop.raised", False, f"a retry ended by {type(stop).__name__} must raise it")
                except BaseException as e:
                    chk("empty_retry.stop.propagates", e is stop and not bf.EMPTY_REDIRECT and not bf.FINAL_REASK_DONE, f"a user's stop during a retry propagates: {e!r}")
            r, m = fx.ask(["", ('{"done"', "length"), (': true}', "stop"), "never"])     # (an answer: no final re-ask)
            chk("empty_retry.stop.continue", len(fx.sent) == 3 and m.get("content") == '{"done": true}' and bf.EMPTY_N == {"hard": 1} and bf.CONTINUE_N == {"hard": 1} and fx.sent[1] == fx.sent[0]
                and fx.sent[2]["messages"] == fx.MSGS + [{"role": "assistant", "content": '{"done"'}, {"role": "user", "content": bf.CONTINUE_PROMPT}],
                f"retry first, then continuation of the reply returned: {len(fx.sent)} {m}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_budget():
    """The retry is the test request as sent: a system prefix once, and the same per-request thinking limit."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 6) system prefix, thinking budget: the retry is the test request as sent (the prefix once, the same per-request limit)
            state.SYSTEM_PREFIX = "PFX"
            bf.KEYS.module, fx.sent[:], fx.replies[:] = "hard", [], ["", ("", "tool_calls", fx.CALLS), "never"]
            bf.msg_of(bf.chat(fx.MSGS, 100, tools=fx.TOOLS))
            state.SYSTEM_PREFIX = ""
            chk("empty_retry.budget.prefix", len(fx.sent) == 2 and _unseeded(fx.sent[1]) == _unseeded(fx.sent[0]) and fx.sent[0]["messages"][0] == {"role": "system", "content": "PFX\n\ns"}, "a system prefix: sent once on the retry too")
            state.RBUDGET_ADD, state.RBUDGET_CTX = 4096, None
            r, m = fx.ask(["", "", ("", "tool_calls", fx.CALLS)])
            state.RBUDGET_ADD = None
            chk("empty_retry.budget.limit", len(fx.sent) == 3 and fx.same() and fx.sent[0].get("reasoning_budget_tokens") == 1024 and fx.sent[0]["max_tokens"] == 100,
                f"the thinking budget: every retry carries the per-request limit: {[s.get('reasoning_budget_tokens') for s in fx.sent]}")
    except Exception as e:
        _raised(fails, e)
    return fails


def _unseeded(b):
    return {k: v for k, v in b.items() if k != "seed"}


def selftest_empty_retry_seed():
    """Issue #58: off (settings.json empty_retry_reseed, the default) every retry is the same body, seed or not.  On: with an
    integer seed in the body, retry i sends seed + i on a shallow copy (the test's body and messages untouched), wrapped
    to stay in 0..2^32-2; without one, with a bool, -1 (random) or 2^32-1, every retry is the same body; an End test stops
    the retries; chat()'s own seed with a system prefix and --send-reasoning: only the seed differs."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            state.SAMPLING_EXTRA = {}       # http() passes the body itself on: _empty_retry must not change it
            r, m = fx.ask(["", "", ("", "tool_calls", fx.CALLS)], seed=42)
            chk("empty_retry.seed.off", len(fx.sent) == 3 and fx.same() and fx.sent[0]["seed"] == 42 and m.get("tool_calls") == fx.CALLS,
                f"off (the default): every retry the same body, seed 42 each time: {[b.get('seed') for b in fx.sent]}")
            state.EMPTY_RETRY_RESEED = True
            msgs = json.loads(json.dumps(fx.MSGS))
            body = {"messages": msgs, "max_tokens": 100, "tools": fx.TOOLS, "seed": 42}
            snap = json.dumps(body, sort_keys=True)
            bf.KEYS.module, fx.sent[:], fx.replies[:] = "hard", [], ["", "", ("", "tool_calls", fx.CALLS), "never"]
            bf.EMPTY_N.clear()
            m = bf.msg_of(bf.http("POST", "/v1/chat/completions", body))
            chk("empty_retry.seed.varied", [b.get("seed") for b in fx.sent] == [42, 43, 44] and m.get("tool_calls") == fx.CALLS
                and all(_unseeded(b) == _unseeded(fx.sent[0]) for b in fx.sent), f"retries send seed + 1, seed + 2, the rest the same: {[b.get('seed') for b in fx.sent]}")
            chk("empty_retry.seed.untouched", json.dumps(body, sort_keys=True) == snap and body["messages"] is msgs and msgs == fx.MSGS,
                "the test's body and messages are not changed")
            r, m = fx.ask(["", "", ("", "tool_calls", fx.CALLS)])
            chk("empty_retry.seed.none", len(fx.sent) == 3 and fx.same() and "seed" not in fx.sent[0], "no seed: every retry the same body")
            r, m = fx.ask(["", ("", "tool_calls", fx.CALLS)], seed=True)
            chk("empty_retry.seed.bool", len(fx.sent) == 2 and fx.same() and fx.sent[1]["seed"] is True, "a bool seed is not varied")
            r, m = fx.ask(["", "", ("", "tool_calls", fx.CALLS)], seed=-1)
            chk("empty_retry.seed.negative", len(fx.sent) == 3 and fx.same() and fx.sent[2]["seed"] == -1, "-1 (random) is not varied")
            r, m = fx.ask(["", "", ("", "tool_calls", fx.CALLS)], seed=2 ** 32 - 3)
            chk("empty_retry.seed.wrap", [b.get("seed") for b in fx.sent] == [2 ** 32 - 3, 2 ** 32 - 2, 0],
                f"seed + i wraps modulo 2^32-1, so it stays in 0..2^32-2: {[b.get('seed') for b in fx.sent]}")
            r, m = fx.ask(["", ("", "tool_calls", fx.CALLS)], seed=2 ** 32 - 1)
            chk("empty_retry.seed.random", len(fx.sent) == 2 and fx.same(), "2^32-1 (llama.cpp's random seed) is not varied")
            r, m = fx.ask(["", "never"], seed=7, response_format={"type": "json_object"})
            chk("empty_retry.seed.format", len(fx.sent) == 1, "--force-json (response_format): not retried, seed or not")
            fx.hook.update(at=2, fn=lambda: bf.SIG["end"].__setitem__("hard", 1))
            r, m = fx.ask(["", "", "never"], seed=7)
            bf.SIG["end"].clear()
            fx.hook.clear()
            chk("empty_retry.seed.endtest", [b.get("seed") for b in fx.sent] == [7, 8] and bf.EMPTY_N == {"hard": 1}, "an End test during retry 1: no retry 2")
            state.SYSTEM_PREFIX, state.SEND_REASONING = "PFX", True
            conv = fx.MSGS + [{"role": "assistant", "content": "", "reasoning_content": "think", "tool_calls": fx.CALLS},
                              {"role": "tool", "tool_call_id": "c1", "content": "log"}]
            bf.KEYS.module, fx.sent[:], fx.replies[:] = "hard", [], ["", "", ("", "tool_calls", fx.CALLS), "never"]
            bf.EMPTY_N.clear()
            bf.msg_of(bf.chat(conv, 100, tools=fx.TOOLS))
            state.SYSTEM_PREFIX, state.SEND_REASONING = "", False
            s0 = fx.sent[0].get("seed") if fx.sent else None
            chk("empty_retry.seed.chat", isinstance(s0, int) and [b.get("seed") for b in fx.sent] == [s0, s0 + 1, s0 + 2]
                and all(_unseeded(b) == _unseeded(fx.sent[0]) for b in fx.sent) and fx.sent[0]["messages"][0]["content"].startswith("PFX"),
                f"chat()'s seed with a system prefix and --send-reasoning: only the seed differs: {[b.get('seed') for b in fx.sent]}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_settings():
    """settings.json, empty_setup, run_settings and config_fp for empty_retries."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 7) settings.json, empty_setup, run_settings, config_fp
            sp = os.path.join(fx.d, "settings.json")
            def load(text):
                with open(sp, "w", encoding="utf-8") as f:
                    f.write(text)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    got = bf.load_settings(sp)["empty_retries"]
                return got, [x for x in out.getvalue().splitlines() if x.strip()]
            chk("empty_retry.settings.load", load("{}") == (2, []) and load('{"empty_retries": 0}') == (0, []) and load('{"empty_retries": 5}') == (5, [])
                and bf.load_settings(os.path.join(fx.d, "none.json"))["empty_retries"] == 2 == bf.EMPTY_RETRIES_DEFAULT and bf.EMPTY_RETRIES_LIMIT == 5,
                "settings.json empty_retries: default 2, 0 and 5 valid")
            for text in ('{"empty_retries": 6}', '{"empty_retries": -1}', '{"empty_retries": true}', '{"empty_retries": "2"}', '{"empty_retries": 2.0}', '{"empty_retries": null}'):
                got, lines = load(text)
                chk("empty_retry.settings.bad", got == 2 and len(lines) == 1 and "empty_retries" in lines[0], f"bad {text}: the default, one warning: {got} {lines}")
            with open(sp, "w", encoding="utf-8") as f:
                f.write('{"empty_retries": 4}')
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    g = [bf.empty_setup(sp), bf.empty_setup(sp, parent={"empty_retries": 0}), bf.empty_setup(sp, parent={}), bf.empty_setup(sp, parent=None),
                         bf.empty_setup(sp, parent={"empty_retries": 9}), bf.empty_setup(sp, parent={"empty_retries": True})]
                    after = state.EMPTY_RETRIES
            finally:
                state.EMPTY_RETRIES, state.EMPTY_RETRY_RESEED = bf.EMPTY_RETRIES_DEFAULT, bf.EMPTY_RETRY_RESEED_DEFAULT
            em_parent = {"empty_retries": 0}
            wired = main_setup_parents(fork_empty=em_parent)
            chk("empty_retry.settings.setup", g == [4, 0, 2, 4, 2, 2] and after == 2 and wired["empty"] is em_parent,
                f"empty_setup: settings.json when not a fork; a fork's recorded parent value beats it; a fork parent with none (or a bad one) ran with the default: {g}")
            st = []
            for v in (bf.EMPTY_RETRIES_DEFAULT, 0, 3):
                state.EMPTY_RETRIES = v
                st.append(bf.run_settings(False, 1).get("empty_retries", "absent"))
            state.EMPTY_RETRIES = bf.EMPTY_RETRIES_DEFAULT
            chk("empty_retry.settings.run", st == ["absent", 0, 3], f"run_settings: empty_retries only when not the default: {st}")
            cfg = {"llama_server": os.path.join(fx.d, "srv.exe"), "base_args": [], "models": {}}
            ents = ({"path": os.path.join(fx.d, "m.gguf"), "ctx": [4096]}, {"endpoint": "https://api.example.com/v1", "api_model": "m", "ctx": [4096]})
            fps = {}
            for v in (bf.EMPTY_RETRIES_DEFAULT, 1, 5, 0):
                state.EMPTY_RETRIES = v
                fps[v] = [bf.config_fp(cfg, e, 4096) for e in ents]
            state.EMPTY_RETRIES = bf.EMPTY_RETRIES_DEFAULT
            chk("empty_retry.settings.fp", fps[2] == fps[1] == fps[5] and fps[0][0] != fps[2][0] and fps[0][1] != fps[2][1], "config_fp: a key only with empty_retries 0")
            # empty_retry_reseed: settings.json (default off), empty_setup (a fork's recorded value beats it), run_settings, config_fp
            def rload(text):
                with open(sp, "w", encoding="utf-8") as f:
                    f.write(text)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    got = bf.load_settings(sp)["empty_retry_reseed"]
                return got, [x for x in out.getvalue().splitlines() if x.strip()]
            chk("empty_retry.reseed.load", rload("{}") == (False, []) and rload('{"empty_retry_reseed": true}') == (True, []) and rload('{"empty_retry_reseed": false}') == (False, [])
                and bf.load_settings(os.path.join(fx.d, "none.json"))["empty_retry_reseed"] is False is bf.EMPTY_RETRY_RESEED_DEFAULT is state.EMPTY_RETRY_RESEED,
                "settings.json empty_retry_reseed: default off, true and false valid")
            bads = [rload(t) for t in ('{"empty_retry_reseed": 1}', '{"empty_retry_reseed": "true"}', '{"empty_retry_reseed": null}')]
            chk("empty_retry.reseed.bad", all(g is False and len(ls) == 1 and "empty_retry_reseed" in ls[0] for g, ls in bads), f"bad values: off, one warning: {bads}")
            with open(sp, "w", encoding="utf-8") as f:
                f.write('{"empty_retry_reseed": true}')
            g = []
            with contextlib.redirect_stdout(io.StringIO()):
                for par in (None, {}, {"empty_retry_reseed": False}, {"empty_retry_reseed": 1}, {"empty_retries": 0}):
                    bf.empty_setup(sp, parent=par)
                    g.append((state.EMPTY_RETRY_RESEED, state.EMPTY_RETRIES))
                bf.empty_setup(os.path.join(fx.d, "none.json"), parent={"empty_retry_reseed": True})
                g.append((state.EMPTY_RETRY_RESEED, state.EMPTY_RETRIES))
            chk("empty_retry.reseed.setup", g == [(True, 2), (True, 2), (False, 2), (True, 2), (True, 0), (True, 2)],
                f"empty_setup: settings.json's reseed; a fork parent's recorded value beats it, a bad one is ignored: {g}")
            st = []
            for v in (False, True):
                state.EMPTY_RETRIES, state.EMPTY_RETRY_RESEED = bf.EMPTY_RETRIES_DEFAULT, v
                st.append(bf.run_settings(False, 1).get("empty_retry_reseed", "absent"))
            chk("empty_retry.reseed.run", st == ["absent", True], f"run_settings: empty_retry_reseed only when on: {st}")
            rf = {}
            for rv, ev in ((False, 2), (True, 2), (True, 0), (False, 0)):
                state.EMPTY_RETRY_RESEED, state.EMPTY_RETRIES = rv, ev
                rf[(rv, ev)] = [bf.config_fp(cfg, e, 4096) for e in ents]
            state.EMPTY_RETRY_RESEED, state.EMPTY_RETRIES = False, bf.EMPTY_RETRIES_DEFAULT
            chk("empty_retry.reseed.fp", rf[(False, 2)] == fps[2] and rf[(True, 2)][0] != fps[2][0] and rf[(True, 2)][1] != fps[2][1]
                and rf[(True, 0)] == rf[(False, 0)] == fps[0], "config_fp: unchanged off; a key on; with no retries it hashes as off")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_fork():
    """Forks take the parent's recorded empty_retries (forkplay.take_settings -> a.fork_empty)."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 8) forks take the parent's recorded value (forkplay.take_settings -> a.fork_empty)
            dflt = bf.build_parser().parse_args([])
            fa, fb = bf.build_parser().parse_args([]), bf.build_parser().parse_args([])
            forkplay.take_settings(fa, {"seed_offset": 0, "repeat": 1}, "hard", dflt)
            forkplay.take_settings(fb, {"empty_retries": 0}, "scan", dflt)
            fc = bf.build_parser().parse_args([])
            forkplay.take_settings(fc, {"empty_retry_reseed": True, "seed_offset": 0, "repeat": 1}, "hard", dflt)
            chk("empty_retry.fork.parent", fa.fork_empty == {"empty_retry_reseed": False} and fb.fork_empty == {"empty_retries": 0, "empty_retry_reseed": False}
                and "empty_retries" in forkplay.SETTINGS
                and forkplay.EMPTY_DEFAULTS == {"empty_retries": bf.EMPTY_RETRIES_DEFAULT, "empty_retry_reseed": False} and "fork_after_empty_retry" in forkplay.CAPS,
                f"fork: the parent's empty_retries taken when recorded (absent = the default); reseed absent = off: {vars(fa).get('fork_empty')} {vars(fb).get('fork_empty')}")
            chk("empty_retry.fork.reseed", fc.fork_empty == {"empty_retry_reseed": True} and "empty_retry_reseed" in forkplay.SETTINGS,
                f"fork: the parent's recorded empty_retry_reseed is taken: {vars(fc).get('fork_empty')}")
            # E1d: settings.json on; a parent whose settings lack the key ran with it off -> off; a parent with it on -> on;
            # a parent with no settings dict (take_settings not called, no a.fork_empty; engine.cli main passes {}) -> settings.json's (on)
            sp = os.path.join(fx.d, "settings.json")
            with open(sp, "w", encoding="utf-8") as f:
                f.write('{"empty_retry_reseed": true}')
            fd = bf.build_parser().parse_args([])
            got = []
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    for a_ in (fa, fc, fd):
                        bf.empty_setup(sp, parent=getattr(a_, "fork_empty", None) or {})
                        got.append((state.EMPTY_RETRY_RESEED, state.EMPTY_RETRIES))
            finally:
                state.EMPTY_RETRY_RESEED, state.EMPTY_RETRIES = bf.EMPTY_RETRY_RESEED_DEFAULT, bf.EMPTY_RETRIES_DEFAULT
            chk("empty_retry.fork.reseed_absent", got == [(False, 2), (True, 2), (True, 2)],
                f"fork reseed with settings.json on: parent settings without the key = off, parent on = on, no parent settings = settings.json: {got}")
            # #61/#62: a fork never takes today's settings.json empty_retries; a parent that recorded none ran with the default
            with open(sp, "w", encoding="utf-8") as f:
                f.write('{"empty_retries": 0}')
            fe = bf.build_parser().parse_args([])
            forkplay.take_settings(fe, {"empty_retries": 5, "seed_offset": 0, "repeat": 1}, "hard", dflt)
            try:
                w_fork, w_plain = main_setup_parents()["empty"], main_setup_parents(fork=False)["empty"]
                with contextlib.redirect_stdout(io.StringIO()):
                    ga, gb, gc, gd = (bf.empty_setup(sp, parent=fa.fork_empty), bf.empty_setup(sp, parent=w_fork),
                                      bf.empty_setup(sp, parent=w_plain), bf.empty_setup(sp, parent=fe.fork_empty))
            finally:
                state.EMPTY_RETRY_RESEED, state.EMPTY_RETRIES = bf.EMPTY_RETRY_RESEED_DEFAULT, bf.EMPTY_RETRIES_DEFAULT
            chk("empty_retry.fork.default_unrecorded", ga == bf.EMPTY_RETRIES_DEFAULT,
                f"fork, parent settings without empty_retries, settings.json 0: the default, not settings.json: {ga} {fa.fork_empty}")
            chk("empty_retry.fork.default_nosettings", w_fork == {} and gb == bf.EMPTY_RETRIES_DEFAULT,
                f"fork, parent with no settings dict, settings.json 0: main passes {{}}, the default: {w_fork!r} {gb}")
            chk("empty_retry.fork.default_notfork", w_plain is None and gc == 0, f"not a fork: settings.json's 0: {w_plain!r} {gc}")
            chk("empty_retry.fork.default_recorded", gd == 5, f"fork, parent recorded 5, settings.json 0: the recorded value: {gd} {fe.fork_empty}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_row():
    """Row fields through run_modules: per-module empty retries and the run total, and no field when nothing retried."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 9) row fields through run_modules
            def step(mod, rs):
                def fn():
                    bf.KEYS.module = mod
                    fx.replies[:] = rs
                    return {mod + "_x": bf.msg_of(bf.http("POST", "/v1/chat/completions", {"messages": fx.MSGS, "max_tokens": 100, "tools": fx.TOOLS})).get("content")}
                return (mod, fn)
            row, status = {}, {}
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules([step("hard", ["", "ok"]), step("scan", ["", "", "", "never"]), step("agent", ["fine"])], row, status, {}, [])
            chk("empty_retry.row.fields", row.get("hard_x") == "ok" and row.get("scan_x") == "" and row.get("hard_empty_retries") == 1 and row.get("scan_empty_retries") == 2
                and "agent_empty_retries" not in row and row.get("empty_retries") == 3, f"row: <module>_empty_retries and the run total: {row}")
            row, status = {}, {}
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules([step("hard", ["ok"])], row, status, {}, [])
            chk("empty_retry.row.none", not any("empty_retr" in k for k in row), f"no retry: no row field at all: {row}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_refused():
    """A provider refusal (finish_reason content_filter or refusal, #144): never retried, nor re-asked as an empty final
    (#157: hard and scanplus send one request only), one 'refused' problem (no 'empty'), the row field <module>_refused; an
    ordinary empty reply still retries."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    rec = None
    try:
        with fixture() as fx:
            for fin in ("content_filter", "refusal"):
                bf.REFUSED_N.clear()
                r, m = fx.ask([("", fin)])
                chk("empty_retry.refused.noretry", len(fx.sent) == 1 and not bf.EMPTY_N and bf.REFUSED_N == {"hard": 1} and m.get("content") == "",
                    f"a {fin} reply is not retried and is counted: {len(fx.sent)} {bf.EMPTY_N} {bf.REFUSED_N}")
            bf.REFUSED_N.clear()
            r, m = fx.ask(["", ("", "content_filter"), "never"])
            chk("empty_retry.refused.inretry", len(fx.sent) == 2 and bf.EMPTY_N == {"hard": 1} and bf.REFUSED_N == {"hard": 1},
                f"an empty reply retried, the retry refused: no further retry: {len(fx.sent)} {bf.EMPTY_N} {bf.REFUSED_N}")
            bf.REFUSED_N.clear()
            r, m = fx.ask(["", "", ("ok", "tool_calls", fx.CALLS)])
            chk("empty_retry.refused.ordinary", len(fx.sent) == 3 and bf.EMPTY_N == {"hard": 2} and not bf.REFUSED_N and m.get("content") == "ok",
                f"an ordinary empty reply still retries as before: {len(fx.sent)} {bf.EMPTY_N} {bf.REFUSED_N}")
            state.REC = recorder.Recorder(os.path.join(fx.d, "live", "rf.jsonl"))
            rec = state.REC
            def step(mod, rs):
                def fn():
                    bf.KEYS.module = mod
                    fx.replies[:] = rs
                    return {mod + "_x": bf.msg_of(bf.chat(fx.MSGS, 100, tools=fx.TOOLS)).get("content")}
                return (mod, fn)
            bf.REFUSED_N.clear()
            del fx.sent[:]
            row, status = {}, {}
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules([step("scanplus", [("", "content_filter")]), step("hard", ["", ("ok", "tool_calls", fx.CALLS)])], row, status, {}, [])
            _close_rec(rec)
            rec = None
            state.REC = recorder.NullRecorder()
            with open(os.path.join(fx.d, "live", "rf.jsonl"), encoding="utf-8") as f:
                evs = [json.loads(x) for x in f if x.strip()]
            pr = [(e["kind"], e["module"], e.get("text")) for e in evs if e["ev"] == "problem"]
            chk("empty_retry.refused.record", pr.count(("refused", "scanplus", "content_filter")) == 1 and not any(k == "empty" and mo == "scanplus" for k, mo, _ in pr)
                and not any(k == "refused" and mo == "hard" for k, mo, _ in pr), f"recording: one refused problem for the refusal, no empty: {pr}")
            chk("empty_retry.refused.row", len(fx.sent) == 3 and row.get("scanplus_refused") == 1 and "hard_refused" not in row and row.get("hard_empty_retries") == 1
                and "scanplus_empty_retries" not in row, f"row: <module>_refused only for the refused module: {row}")
    except Exception as e:
        _raised(fails, e)
    finally:
        _close_rec(rec)
    return fails


def selftest_empty_retry_record():
    """A recording of retries, then forks of that recording (scenario 11 reads the file scenario 10 wrote)."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    rec = None
    try:
        with fixture() as fx:
            try:
                # 10) a recording: each retry its own request '<label> empty retry <n>' (nothing new recorded), an empty_retry event before
                #     each, the counter not advanced, every reply recorded once, the reply returned under the last retry, then continuation
                #     (empty_retry_reseed on: each event carries its retry's seed); turn 4's joined reply holds no answer: a natural final,
                #     re-asked once without tools ('hard turn 4 final re-ask 1', no "empty retry" in it), its answer to the test
                state.EMPTY_RETRY_RESEED = True
                state.REC = recorder.Recorder(os.path.join(fx.d, "live", "r1.jsonl"))
                rec = state.REC
                bf._hold_start(os.path.join(fx.d, "live", "r1.hold"))
                state.RBUDGET_ADD, state.RBUDGET_CTX = 4096, None
                del fx.sent[:]
                fx.replies[:] = ["", ("", "tool_calls", fx.CALLS), "", None, "  ", ("ok", "tool_calls", fx.CALLS), "", ("half", "length"), (" done", "stop"),
                                 '{"done": true}', "", RuntimeError("HTTP 500: boom")]
                out = []
                def conv(t):
                    return fx.MSGS + [{"role": "user", "content": f"u{i}"} for i in range(1, t)]
                def rec_step():
                    bf.KEYS.module = "hard"
                    for t in range(1, 6):
                        mm = bf.msg_of(bf.chat(conv(t), 100, tools=fx.TOOLS))
                        out.append((mm.get("content"), bool(mm.get("tool_calls"))))
                    return {"hard_x": 1}
                row, status = {}, {}
                with contextlib.redirect_stdout(io.StringIO()):
                    bf.run_modules([("hard", rec_step)], row, status, {}, [])
                state.RBUDGET_ADD = None
                with open(os.path.join(fx.d, "live", "r1.jsonl"), encoding="utf-8") as f:
                    evs = [json.loads(x) for x in f if x.strip()]
                rq, rs = [e for e in evs if e["ev"] == "request"], [e for e in evs if e["ev"] == "response"]
                lab = {e["id"]: e["label"] for e in rq}
                chk("empty_retry.record.got", out == [("", True), ("  ", False), ("ok", True), ('{"done": true}', False), ("", False)] and len(fx.sent) == 12 and status.get("hard") == "ok"
                    and row.get("hard_empty_retries") == 5 and row.get("empty_retries") == 5, f"recorded run: what the test got: {out} {row}")
                chk("empty_retry.record.labels", lab == {1: "hard turn 1", 2: "hard turn 1 empty retry 1", 3: "hard turn 2", 4: "hard turn 2 empty retry 1", 5: "hard turn 2 empty retry 2",
                            6: "hard turn 3", 7: "hard turn 4", 8: "hard turn 4 empty retry 1", 9: "hard turn 4 continue 1", 10: "hard turn 4 final re-ask 1",
                            11: "hard turn 6", 12: "hard turn 6 empty retry 1"}, f"recorded run: labels, the counter not advanced by a retry (a re-ask keeps its bump): {lab}")
                chk("empty_retry.record.replies", [(e["id"], e["content"], bool(e.get("tool_calls"))) for e in rs] == [(1, "", False), (2, "", True), (3, "", False), (4, "", False),
                    (5, "  ", False), (6, "ok", True), (7, "", False), (8, "half", False), (9, " done", False), (10, '{"done": true}', False), (11, "", False)],
                    f"recorded run: every reply once, under its own request: {[(e['id'], e['content']) for e in rs]}")
                chk("empty_retry.record.same", all(rq[i]["new_messages"] == [] and rq[i]["n_messages"] == rq[i - 1]["n_messages"] for i in (1, 3, 4, 7, 11))
                    and all(e.get("reasoning_budget_sent") == 1024 and e.get("tools") == ["read_log"] for e in rq if "empty retry" in e["label"]),
                    "recorded run: a retry records nothing new, offers the same tools and carries the thinking limit")
                ers = [(e["module"], e["n"]) for e in evs if e["ev"] == "empty_retry"]
                idx = {id(e): i for i, e in enumerate(evs)}
                before = all(evs[idx[id(e)] + 1].get("ev") == "request" and "empty retry" in evs[idx[id(e)] + 1].get("label", "") for e in evs if e["ev"] == "empty_retry")
                chk("empty_retry.record.event", ers == [("hard", n) for n in range(1, 6)] and before, f"recorded run: an empty_retry {{module, n}} event right before each retry: {ers}")
                s0 = fx.sent[0].get("seed")
                eseeds = [e.get("seed") for e in evs if e["ev"] == "empty_retry"]
                chk("empty_retry.record.seed", isinstance(s0, int) and eseeds == [s0 + 1, s0 + 1, s0 + 2, s0 + 1, s0 + 1] == [fx.sent[i]["seed"] for i in (1, 3, 4, 7, 11)]
                    and fx.sent[8]["seed"] == s0, f"recorded run: each empty_retry event carries the seed its retry sent; continuation sends the test's: {eseeds}")
                pr = [e for e in evs if e["ev"] == "problem" and e["kind"] == "empty_retry_error"]
                chk("empty_retry.record.problem", len(pr) == 1 and "HTTP 500" in pr[0]["text"] and pr[0]["request"] == 12, f"recorded run: a failed retry is an empty_retry_error problem: {pr}")
                rids = [e["id"] for e in rs]
                fr = [e for e in evs if e["ev"] == "final_reask"]
                chk("empty_retry.record.reask", rids == sorted(set(rids)) == list(range(1, 12)) and len(fr) == 1 and fr[0].get("natural") is True
                    and "tools" not in fx.sent[9] and fx.sent[9]["messages"][-2] == {"role": "assistant", "content": "half done"},
                    f"recorded run: empty retry, continuation, then the natural re-ask (no tools, the joined reply): one response per request: {rids} {fr}")
                chk("empty_retry.record.clean", not bf.FINAL_REASK_DONE and not bf.EMPTY_REDIRECT and not [e for e in evs if e["ev"] == "forced_final"], "recorded run: nothing left to drop or redirect")
                # 11) forks of that recording: after a retry (the last retry's reply replayed, continuation pieces joined onto it), at the
                #     retried request (live), at a retry (refused), after the final re-ask (refused)
                rp = os.path.join(fx.d, "live", "r1.jsonl")
                p = forkplay.load(rp, 7)
                got = [(x["resp"] or {}).get("choices", [{}])[0].get("message", {}).get("content") if x["resp"] else None for x in p.reqs]
                chk("empty_retry.record.fork", p.k == 4 and got[:4] == ["", "  ", "ok", None]
                    and p.reqs[0]["resp"]["choices"][0]["message"].get("tool_calls") and not p.reqs[1]["resp"]["choices"][0]["message"].get("tool_calls"),
                    f"fork after retries: test requests only, the last retry's reply (a replacement): {(p.k, len(p.reqs))} {got}")
                try:
                    forkplay.load(rp, 11)
                    chk("empty_retry.record.after_reask", False, "a fork after the natural re-ask should fail")
                except forkplay.ForkError as e:
                    chk("empty_retry.record.after_reask", "final re-ask" in str(e), f"a fork after the natural re-ask refused: {e}")
                p3 = forkplay.load(rp, 3)
                chk("empty_retry.record.live", (p3.k, p3.reqs[1]["resp"], p3.reqs[0]["resp"]["choices"][0]["message"]["tool_calls"][0]["function"]["name"]) == (2, None, "read_log"),
                    "fork at the retried request: it goes live (its retries then run live)")
                for bad, of in ((4, 3), (5, 3), (12, 11)):
                    try:
                        forkplay.load(rp, bad)
                        chk("empty_retry.record.refused", False, f"a fork at retry {bad} should fail")
                    except forkplay.ForkError as e:
                        chk("empty_retry.record.refused", "empty-reply retry" in str(e) and f"(request {of})" in str(e), f"a fork at a retry refused, naming the request it retried: {e}")
            finally:
                _close_rec(rec)
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_force():
    """Force end while a retry is in flight: the empty reply and the retry recorded, the module force-ended."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    rec = None
    try:
        with fixture() as fx:
            try:
                # 12) Force end while a retry is in flight (polled as for any request): the empty reply and the retry recorded, the module force-ended
                state.REC = recorder.Recorder(os.path.join(fx.d, "live", "r2.jsonl"))
                rec = state.REC
                hp = os.path.join(fx.d, "live", "r2.hold")
                bf._hold_start(hp)
                def kill():
                    with open(hp[:-len(".hold")] + ".kill", "w", encoding="utf-8") as f:
                        json.dump({"module": "agent"}, f)
                del fx.sent[:]
                fx.replies[:] = ["", "", "never"]
                fx.hook.update(at=2, fn=kill)
                row, status = {}, {}
                with contextlib.redirect_stdout(io.StringIO()):     # (agent: a force-ended hard looks for its per-run file in RESULTS)
                    bf.run_modules([("agent", lambda: {"x": bf.msg_of(bf.chat(fx.MSGS, 100, tools=fx.TOOLS))})], row, status, {}, [])
                with open(os.path.join(fx.d, "live", "r2.jsonl"), encoding="utf-8") as f:
                    evs = [json.loads(x) for x in f if x.strip()]
                chk("empty_retry.force.during", len(fx.sent) == 2 and status.get("agent") == "force-ended by user" and row.get("agent_force_ended") is True
                    and [e["ev"] for e in evs if e["ev"] in ("request", "response", "force_end", "empty_retry")] == ["request", "response", "empty_retry", "request", "force_end"]
                    and not bf.EMPTY_REDIRECT and not bf.FINAL_REASK_DONE, f"Force end during a retry: the module force-ended: {status} {[e['ev'] for e in evs]}")
                chk("empty_retry.force.seed", len(fx.sent) == 2 and isinstance(fx.sent[0].get("seed"), int) and fx.sent[1] == fx.sent[0]
                    and all("seed" not in e for e in evs if e["ev"] == "empty_retry") and len([e for e in evs if e["ev"] == "empty_retry"]) == 1,
                    "off (the default), a recording: the retry sends the same body and its empty_retry event has no seed key")
                bf._hold_start(None)
                state.REC = recorder.NullRecorder()
            finally:
                _close_rec(rec)
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_empty_retry_base():
    """Every module fingerprint, the example entries' config_fp and a whole run without an empty reply as at _EMPTY_BASE."""
    fails = []
    def chk(a, b, c=None):
        _nchecks[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as fx:
            # 13) every module fingerprint, the example entries' config_fp and a whole run without an empty reply as at _EMPTY_BASE
            b0 = os.path.join(fx.d, "base")
            b0 = old_tree(_EMPTY_BASE, b0, chk, "empty retry")
            if b0:
                outs = []
                for src_dir in (b0, bf.HERE):
                    p_ = subprocess.run([sys.executable, "-c", _CONT_FP_SCRIPT, src_dir], capture_output=True, text=True, encoding="utf-8", timeout=300)
                    outs.append(json.loads(p_.stdout.strip().splitlines()[-1]) if p_.returncode == 0 and p_.stdout.strip() else {"error": p_.stderr[-800:]})
                f0, f1 = outs
                chk("empty_retry.base.modules", "error" not in f0 and "error" not in f1 and len(f0.get("modules") or {}) == len(bf.MODULES) - 1 - len(bf.qset_test.SETS)
                    and set(f1.get("modules") or {}) == set(f0.get("modules") or {}) | {"reasonloop", *bf.qset_test.SETS}
                    and all(f1["modules"][m] == f0["modules"][m] for m in f0.get("modules") or {}) and len(f1.get("modules") or {}) == len(bf.MODULES)
                    and f0.get("config") and f0.get("config") == f1.get("config"), f"every module fingerprint and config_fp as at {_EMPTY_BASE}: {f0.get('error')} {f1.get('error')}")
                def untime(v):
                    if isinstance(v, dict):
                        return {k: untime(x) for k, x in v.items() if k not in ("t", "time", "seconds") and not k.endswith("_s")}
                    if isinstance(v, list):
                        return [untime(x) for x in v]
                    return v
                runs, tdir = [], os.path.join(fx.d, "cmp")
                for src_dir in (b0, bf.HERE):
                    shutil.rmtree(tdir, ignore_errors=True)
                    p_ = subprocess.run([sys.executable, "-c", _RBUDGET_DEV_SCRIPT, src_dir, tdir, "off"], capture_output=True, text=True, encoding="utf-8", timeout=300)
                    runs.append(_pf_strip(untime(json.loads(p_.stdout.strip().splitlines()[-1]))) if p_.returncode == 0 and p_.stdout.strip() else {"error": p_.stderr[-800:]})
                o0, o1 = runs
                chk("empty_retry.base.script", "error" not in o0 and "error" not in o1, f"develop run script: {o0.get('error')} {o1.get('error')}")
                chk("empty_retry.base.sent", o0.get("sent") and o0.get("sent") == o1.get("sent"), "no empty reply: request bodies identical to develop")
                chk("empty_retry.base.row", o0.get("row") and o0.get("row") == o1.get("row"),
                    f"no empty reply: row identical to develop: {sorted(k for k in set(o0.get('row') or {}) | set(o1.get('row') or {}) if (o0.get('row') or {}).get(k) != (o1.get('row') or {}).get(k))}")
                e1 = [e for e in o1.get("events") or [] if not (e.get("ev") == "plan" and e.get("reason") == "start" and "id" not in e)]    # (run-plan-edits.md's addition)
                chk("empty_retry.base.events", o0.get("events") and o0.get("events") == e1,
                    f"no empty reply: recording identical to develop: {[(x, y) for x, y in zip(o0.get('events') or [], e1) if x != y][:1]}")
    except Exception as e:
        _raised(fails, e)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_empty_retry", [selftest_empty_retry]))
