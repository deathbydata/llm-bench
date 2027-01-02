"""Engine self-tests: continuation of a reply cut at max_tokens (moved from bench_fit.py)."""
import _engine
from _engine_helpers import old_tree, _overlay_deliberate, main_setup_parents
from _engine import bf, state
import inspect
import json
import os
import recorder
import scenario_hard
import sys
import time

_CONT_FP_BASE = "dbcf33d"    # develop when continuation was added: every module fingerprint and an entry's config_fp hash the same here
_CONT_FP_SCRIPT = '''import json, os, sys
sys.path.insert(0, sys.argv[1])
import bench_fit as b
cfg = json.load(open(os.path.join(sys.argv[1], "models.example.json"), encoding="utf-8"))
def cf(e):
    c = e.get("ctx")
    try:
        return b.config_fp(cfg, e, c[0] if isinstance(c, list) and c else c if isinstance(c, int) else 4096)
    except Exception as x:
        return "error " + type(x).__name__
print(json.dumps({"modules": {m: b.module_fp(m, cfg) for m in b.MODULES},
                  "config": {n: cf(e) for n, e in sorted((cfg.get("models") or {}).items()) if isinstance(e, dict)
                             and not (e.get("endpoint") and "temperature" not in (e.get("sampling") or {}))}}))    # a remote entry with no temperature set: its config_fp changed on purpose (temperature no longer sent)
'''

def selftest_continue():
    """Continuation (settings.json "continue"/"continue_max", --no-continue): http() continues a chat reply cut at max_tokens
    and joins the pieces (summed completion_tokens, the last piece's finish_reason), up to CONTINUE_MAX; never a loop tail, a
    complete JSON answer, a tool-call or empty reply, gen/prefill/cap, a fork's replayed reply or a tune trial; a failing,
    tool-call, empty or looping piece ends it; then the forced-final re-ask; recording, row fields, report line, settings
    file, config_fp, and every module fingerprint (and an entry's config_fp) as at _CONT_FP_BASE."""
    import contextlib, io, shutil, subprocess, tarfile, tempfile
    fails, count = [], [0]
    def chk(c, m):
        count[0] += 1
        if not c:
            fails.append(m)
    import builtins, forkplay
    saved = (state.CONTINUE, state.CONTINUE_MAX, state.FINAL_REASK, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.REC, bf._http_once, state.FORK, state.TUNE_RUN,
             bf.KEYS.module, bf.KEYS.source, state.FORCE_JSON, bf.HOLD_MAX_S, bf.HOLD_POLL_S)
    d = tempfile.mkdtemp(prefix="continue-selftest-")
    recs = []
    try:
        state.CONTINUE, state.CONTINUE_MAX, state.FINAL_REASK, state.TUNE_RUN = True, bf.CONTINUE_MAX_DEFAULT, 1, False
        state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.TEMPERATURE, state.FORK = {"top_p": 0.9}, "", 0.0, None
        bf.KEYS.source, bf.KEYS.module, state.REC = None, "hard", recorder.NullRecorder()
        bf._hold_start(None)
        sent, replies = [], []
        CALLS = [{"id": "c1", "type": "function", "function": {"name": "read_log", "arguments": "{}"}}]
        def reply(x, fin="stop", calls=None):
            msg = {"role": "assistant", "content": x}
            if calls:
                msg["tool_calls"] = calls
            return {"choices": [{"message": msg, "finish_reason": fin}], "usage": {"prompt_tokens": 50, "completion_tokens": 10}}
        def stub(method, path, body, timeout, box=None):
            sent.append(json.loads(json.dumps(body)))
            x = replies.pop(0)
            if isinstance(x, dict):         # {"sleep": seconds, "r": reply}: a reply that takes that long
                time.sleep(x["sleep"])
                x = x["r"]
            if isinstance(x, BaseException):
                raise x
            return reply(*x) if isinstance(x, tuple) else reply(x)
        bf._http_once = stub
        MSGS = [{"role": "system", "content": "s"}, {"role": "user", "content": "task"}]
        def ask(rs, module="hard", last=None, **kw):
            bf.KEYS.module = module
            del sent[:]
            replies[:] = rs
            bf.CONTINUE_N.clear()
            bf.FINAL_REASK_N.clear()
            bf.FINAL_STATS.clear()
            msgs = MSGS + ([{"role": "user", "content": last}] if last else [])
            r = bf.http("POST", "/v1/chat/completions", dict({"messages": msgs, "max_tokens": 100}, **kw))
            return r, bf.msg_of(r).get("content")
        def tail(c):
            return [{"role": "assistant", "content": c}, {"role": "user", "content": bf.CONTINUE_PROMPT}]
        fin = lambda r: r["choices"][0]["finish_reason"]
        toks = lambda r: r["usage"]["completion_tokens"]
        # 1) a cut answer is continued until a piece ends: joined by concatenation, tokens summed, the last finish_reason
        CUT = '{"findings": [{"cwe": "CWE-89", "line": 12, "description": "user input reaches the qu'
        P2, P3 = 'ery string"}, {"cwe": "CWE-79", "line": 30, "desc', 'ription": "echoed"}]}'
        r, got = ask([(CUT, "length"), (P2, "length"), (P3, "stop"), "never"])
        chk(got == CUT + P2 + P3 and len(sent) == 3 and fin(r) == "stop" and toks(r) == 30 and r["usage"]["prompt_tokens"] == 50
            and bf.CONTINUE_N == {"hard": 2} and json.loads(got)["findings"][1]["cwe"] == "CWE-79",
            f"cut answer: continued twice, joined, 30 tokens, finish stop: {len(sent)} {got!r} {r.get('usage')} {bf.CONTINUE_N}")
        chk(len(sent) == 3 and sent[1]["messages"] == MSGS + tail(CUT) and sent[2]["messages"] == MSGS + tail(CUT + P2)
            and all({k: v for k, v in s.items() if k != "messages"} == {k: v for k, v in sent[0].items() if k != "messages"} for s in sent)
            and sent[0]["top_p"] == 0.9, "a continuation is the same body plus the reply so far and CONTINUE_PROMPT")
        # 1b) a system prefix: the continuation carries the prefixed system message as sent, the prefix once
        state.SYSTEM_PREFIX = "PFX"
        bf.KEYS.module, sent[:], replies[:] = "hard", [], [("half", "length"), (" done", "stop"), "never"]
        got = bf.msg_of(bf.chat(MSGS, 100)).get("content")
        state.SYSTEM_PREFIX = ""
        sm = [{"role": "system", "content": "PFX\n\ns"}, MSGS[1]]
        chk(got == "half done" and len(sent) == 2 and sent[0]["messages"] == sm and sent[1]["messages"] == sm + tail("half"),
            f"a system prefix: sent once on the continuation too: {[s['messages'][0] for s in sent]}")
        # 2) at most CONTINUE_MAX continuations of one reply (default 6); 0 = none
        state.CONTINUE_MAX = 2
        r, got = ask([("a", "length"), ("b", "length"), ("c", "length"), "never"])
        chk(got == "abc" and len(sent) == 3 and fin(r) == "length" and toks(r) == 30 and bf.CONTINUE_N == {"hard": 2},
            f"continue_max 2: three requests, still cut: {len(sent)} {got!r}")
        state.CONTINUE_MAX = 0
        r, got = ask([("a", "length"), "never"])
        chk(got == "a" and len(sent) == 1 and not bf.CONTINUE_N, "continue_max 0: not continued")
        state.CONTINUE_MAX = bf.CONTINUE_MAX_DEFAULT
        parts = [f"part {i}. " for i in range(10)]
        r, got = ask([(p, "length") for p in parts] + ["never"])
        chk(len(sent) == 7 and got == "".join(parts[:7]) and toks(r) == 70 and bf.CONTINUE_N == {"hard": 6}, f"the default: six continuations: {len(sent)}")
        # 3) a repetition loop is not continued; _looks_looped
        FIND = ('{"findings": [' + ", ".join(f'{{"cwe": "CWE-{79 + i}", "line": {i * 7}, "description": "input reaches sink {i}"}}' for i in range(20))
                + ', {"cwe": "CWE-22", "line": 99, "description": "a path built from the requ')
        chk(bf._looks_looped("64" * 300) and bf._looks_looped("Answer: " + "64" * 300) and bf._looks_looped("x" * 50 + "<|channel>" * 60)
            and bf._looks_looped("<|channel>" * 8) and not bf._looks_looped(FIND) and not bf._looks_looped(CUT) and not bf._looks_looped("")
            and not bf._looks_looped(None) and not bf._looks_looped("ab" * 3) and not bf._looks_looped("".join(parts)),
            "_looks_looped: 6464... and <|channel>... tails; not a findings list cut mid-string")
        L55 = f"{'Reading the auth log on web01 again to be sure.':<54}\n"
        U300 = "".join(f"step {i:03d}: check web{i % 7:02d} and note it; " for i in range(9))[:299] + "\n"
        chk(len(L55) == 55 and len(U300) == 300 and bf._looks_looped(FIND + L55 * 4) and bf._looks_looped("Answer: " + L55 * 30) and not bf._looks_looped(FIND + L55 * 3)
            and bf._looks_looped("x" * 3000 + U300 * 4) and not bf._looks_looped(FIND + U300 * 3) and bf._looks_looped(FIND + "ab" * 32) and not bf._looks_looped(FIND + "-" * 8) and not bf._looks_looped(FIND + "A" * 40)
            and not bf._looks_looped(FIND + "ab" * 7) and bf._looks_looped(FIND + "<|channel>" * 8) and not bf._looks_looped(FIND + "<|channel>" * 7)
            and bf._looks_looped(FIND + L55 * 4 + L55[:20]),
            "_looks_looped: a 55-character line 4 times, a 300-character unit 4 times, a short unit 8 times (a partial unit at the end too)")
        for c in ("Answer: " + "64" * 300, "<|channel>" * 80):
            r, got = ask([(c, "length"), "never"])
            chk(len(sent) == 1 and got == c and not bf.CONTINUE_N, f"a loop tail is not continued: {c[-20:]!r}")
        # 4) a complete answer (a parseable JSON object) is not continued; a findings list cut mid-way is
        for c in ('{"findings": []}', 'Final answer: {"c2_ip": "203.0.113.77"} and some notes that ran on and on'):
            r, got = ask([(c, "length"), "never"])
            chk(len(sent) == 1 and got == c and not bf.CONTINUE_N, f"a complete JSON answer is not continued: {c[:30]!r}")
        r, got = ask([(FIND, "length"), ('est"}]}', "stop"), "never"])
        chk(len(sent) == 2 and got == FIND + 'est"}]}' and len(json.loads(got)["findings"]) == 21, f"a findings list cut mid-string is continued: {len(sent)}")
        bf.KEYS.module = "agent"       # a module without answer keys: any whole object at the first '{'
        chk(bf._cont_complete('{"a": 1}') and bf._cont_complete('x {"a": {"b": 2}} y') and bf._cont_complete("opts = {} and more") and not bf._cont_complete('{"findings": [{"a": 1}, {"b": ')
            and not bf._cont_complete("no json") and not bf._cont_complete("[1, 2]") and not bf._cont_complete(None), "_cont_complete (agent): the JSON at the first '{' is a whole object")
        cut_list = '[{"cwe": "CWE-89", "line": 3, "description": "x"}, {"cw'
        got = []
        for mod in ("hard", "sast"):
            bf.KEYS.module = mod
            got.append((bf._cont_complete('{"c2_ip": "1"}'), bf._cont_complete('x {"findings": {"b": 2}} y'), bf._cont_complete('{"a": 1}'),
                        bf._cont_complete("opts = {} and then the answer"), bf._cont_complete(cut_list), bf._cont_complete('{"findings": [{"a": 1}, {"b": ')))
        chk(got == [(True, True, False, False, False, False)] * 2, f"_cont_complete (hard, sast): only an object with an answer key: {got}")
        for mod, c in (("hard", "I set opts = {} and then"), ("sast", cut_list)):
            r, got = ask([(c, "length"), ('"}]', "stop"), "never"], module=mod)
            chk(len(sent) == 2 and got == c + '"}]' and bf.CONTINUE_N == {mod: 1}, f"{mod}: {c[:20]!r} cut is continued: {len(sent)}")
        # 5) never: tool calls, empty content, another finish_reason, gen / prefill / cap, a fork's replayed reply, a tune trial
        r, got = ask([("I will call", "length", CALLS), "never"])
        chk(len(sent) == 1 and bf.msg_of(r).get("tool_calls") == CALLS and not bf.CONTINUE_N, "a reply with tool calls is not continued")
        for c in ("", "  \n", None):
            r, got = ask([(c, "length"), "never"])
            chk(len(sent) == 1 and got == c and not bf.CONTINUE_N, f"empty content is not continued: {c!r}")
        r, got = ask([("half", "stop"), "never"])
        chk(len(sent) == 1 and got == "half", "finish_reason stop: not continued")
        for m in bf.CONTINUE_SKIP:
            r, got = ask([("half", "length"), "never"], module=m)
            chk(len(sent) == 1 and got == "half" and not bf.CONTINUE_N, f"module {m}: not continued")
        chk(set(bf.CONTINUE_SKIP) == {"gen", "prefill", "cap", *bf.qset_test.SETS}, "the modules never continued: gen, prefill, cap and the question sets")
        # every other module: the same requests, byte for byte, as with the list from before the question sets
        def bodies(m, skip):
            with _engine.patched(bf, CONTINUE_SKIP=skip):
                r, got = ask([("half", "length"), (" done", "stop"), "never"], module=m)
            return json.dumps(sent), got
        others = [m for m in bf.MODULES if m not in bf.qset_test.SETS]
        old = {m: bodies(m, ("gen", "prefill", "cap")) for m in others}
        chk(len(others) == 13 and all(bodies(m, bf.CONTINUE_SKIP) == old[m] for m in others) and old["sast"][1] == "half done",
            "the question sets in the list: every other module sends the same bytes")
        r, got = ask([("half", "length"), (" done", "stop")], module="sast")
        chk(len(sent) == 2 and got == "half done" and bf.CONTINUE_N == {"sast": 1}, "another module (sast) is continued")
        class _Fork:
            def __init__(self, rep):
                self.rep = rep
            def route(self, body, rec):
                return body, self.rep
        state.FORK = _Fork(reply("half", "length"))
        r, got = ask(["never"])
        chk(len(sent) == 0 and got == "half" and not bf.CONTINUE_N, "a fork's replayed reply is not continued")
        state.FORK = _Fork(None)
        r, got = ask([("half", "length"), (" done", "stop")])
        chk(len(sent) == 2 and got == "half done", "a fork's live request is continued")
        state.FORK = None
        state.TUNE_RUN = True
        r, got = ask([("half", "length"), "never"])
        chk(len(sent) == 1 and got == "half" and not bf.CONTINUE_N, "a tune trial is not continued")
        state.TUNE_RUN = False
        bf.SIG["end"]["hard"] = 3
        r, got = ask([("half", "length"), "never"])
        chk(len(sent) == 1, "a module ended by the user is not continued")
        bf.SIG["end"].clear()
        r, got = ask([("half", "length"), "never"], response_format={"type": "json_object"})
        chk(len(sent) == 1 and got == "half" and not bf.CONTINUE_N, "a request with response_format is not continued")
        state.FORCE_JSON = True
        r, got = ask([('{"findings": [{"cwe": "CWE-89", "li', "length"), "never"], module="sast")
        state.FORCE_JSON = False
        chk(len(sent) == 1 and "response_format" in sent[0] and not bf.CONTINUE_N, "--force-json (sast): a cut reply is not continued")
        # 6) a continuation that fails keeps what was joined (never raises); a user's stop propagates
        with contextlib.redirect_stdout(io.StringIO()):
            r, got = ask([("one ", "length"), RuntimeError("HTTP 400: the request exceeds the available context size")])
        chk(got == "one " and len(sent) == 2 and fin(r) == "length" and toks(r) == 10 and bf.CONTINUE_N == {"hard": 1}, f"a failing continuation: the reply kept: {got!r}")
        with contextlib.redirect_stdout(io.StringIO()):
            r, got = ask([("one ", "length"), ("two ", "length"), RuntimeError("HTTP 500: boom")])
        chk(got == "one two " and len(sent) == 3 and toks(r) == 20, f"the second continuation fails: what was joined is kept: {got!r}")
        for stop in (bf.SkipModule("hard"), bf.ForceEnd("hard"), KeyboardInterrupt()):
            try:
                ask([("one ", "length"), stop])
                chk(False, f"a continuation ended by {type(stop).__name__} must raise it")
            except BaseException as e:
                chk(e is stop and not bf.FINAL_REASK_DONE, f"a user's stop during a continuation propagates: {e!r}")
        # 7) a piece with tool calls, empty or looping content is dropped and ends it
        class _EvRec(recorder.NullRecorder):
            def __init__(self):
                self.evs = []
            def ev(self, ev, **kw):
                self.evs.append(dict(kw, ev=ev))
        for bad, why in ((("x", "stop", CALLS), "tool_calls"), (("", "stop"), "empty"), (("  ", "length"), "empty"), ((None, "length"), "empty"),
                         (("64" * 300, "length"), "loop")):
            state.REC = _EvRec()
            r, got = ask([("one ", "length"), bad, "never"])
            chk(got == "one " and len(sent) == 2 and fin(r) == "length" and toks(r) == 10 and "tool_calls" not in bf.msg_of(r),
                f"a piece {str(bad[0])[:10]!r} {bad[1]} {'calls' if len(bad) > 2 else ''} is dropped: {got!r} {len(sent)}")
            chk([e for e in state.REC.evs if e["ev"] == "continue_dropped"] == [{"ev": "continue_dropped", "module": "hard", "n": 1, "why": why}],
                f"a dropped piece is a continue_dropped event ({why}): {state.REC.evs}")
        state.REC = _EvRec()
        ask([("one ", "length"), (" two", "stop")])
        chk(not [e for e in state.REC.evs if e["ev"] == "continue_dropped"], "a joined piece: no continue_dropped event")
        state.REC = recorder.NullRecorder()
        # 8) a continued forced final, then the re-ask; and a continued forced final that answers is not re-asked
        BAD = "I will read one more log before answering, then call read_log on web01 and"
        GOOD = 'Final answer: {"attacker_ip": "203.0.113.77"}'
        HF = [{"role": "user", "content": scenario_hard.HARD_FORCE}]
        r, got = ask([(BAD, "length"), (" look.", "stop"), GOOD, "never"], last=scenario_hard.HARD_FORCE)
        chk(got == GOOD and len(sent) == 3 and sent[1]["messages"] == MSGS + HF + tail(BAD)
            and sent[2]["messages"] == MSGS + HF + [{"role": "assistant", "content": BAD + " look."}, {"role": "user", "content": bf.FINAL_REASK_PROMPT}]
            and bf.CONTINUE_N == {"hard": 1} and bf.FINAL_REASK_N == {"hard": 1} and bf.FINAL_STATS["hard"]["missed"] == 1,
            f"continued, then re-asked with the joined reply: {len(sent)} {got!r} {bf.FINAL_STATS}")
        r, got = ask([('Final: {"attacker_ip": "203.0', "length"), ('.113.77"}', "stop"), "never"], last=scenario_hard.HARD_FORCE)
        chk(got == 'Final: {"attacker_ip": "203.0.113.77"}' and len(sent) == 2 and not bf.FINAL_REASK_N
            and bf.FINAL_STATS["hard"] == {"forced": 1, "missed": 0, "unrecovered": 0, "kinds": []}, f"a continued forced final with an answer: no re-ask: {bf.FINAL_STATS}")
        # 9) --no-continue, settings.json (continue_setup / load_settings)
        state.CONTINUE = False
        r, got = ask([("half", "length"), "never"])
        chk(len(sent) == 1 and got == "half" and not bf.CONTINUE_N, "continuation off: not continued")
        chk(bf.build_parser().parse_args(["--no-continue"]).no_continue is True and bf.build_parser().parse_args([]).no_continue is False, "--no-continue flag")
        sp = os.path.join(d, "settings.json")
        def load(text=None, no=False):
            if text is None:
                if os.path.exists(sp):
                    os.remove(sp)
            else:
                with open(sp, "wb") as f:
                    f.write(text if isinstance(text, bytes) else text.encode("utf-8"))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                got = bf.continue_setup(no, sp)
            chk(got == (state.CONTINUE, state.CONTINUE_MAX), "continue_setup sets the globals")
            return got, [x for x in out.getvalue().splitlines() if x.strip()]
        chk(load(None) == ((True, 6), []) and load(None, True) == ((False, 6), []), "no settings.json: on, 6, silent; --no-continue: off")
        chk(load('{"continue": false}') == ((False, 6), []), "settings.json continue false: off")
        chk(load('{"continue": true, "continue_max": 3, "theme": "dark", "x": [1]}') == ((True, 3), []), "settings.json: continue_max 3, unknown keys ignored")
        chk(load('{"continue": true}', True) == ((False, 6), []), "--no-continue beats settings.json")
        chk(load('{"continue_max": 0}')[0] == (True, 0) and load('{"continue_max": 12}')[0] == (True, 12), "continue_max 0 and 12 are valid")
        for text in ('{"continue": fal', "", "[1, 2]", '"x"', "NaN", '{"continue": "no", "continue_max": 3.0}', '{"continue": 0, "continue_max": true}',
                     '{"continue_max": 13}', '{"continue_max": -1}', '{"continue_max": NaN}', '{"continue": NaN}', b'{"continue": "\xff\xfe"}',
                     json.dumps({"continue": False, "pad": "x" * 70000})):
            got, lines = load(text)
            chk(got == (True, 6) and len(lines) == 1 and lines[0].startswith("warning: settings.json"), f"bad settings.json {str(text)[:30]!r}: defaults, one warning: {got} {lines}")
        got, lines = load(json.dumps({"continue": False, "pad": "x" * 70000}))
        chk("64 KB" in lines[0], f"over 64 KB: said so: {lines}")
        exact = '{"continue": false, "pad": "' + "x" * (bf.SETTINGS_MAX_BYTES - 30) + '"}'
        chk(len(exact) == bf.SETTINGS_MAX_BYTES and load(exact) == ((False, 6), []), "a settings.json of exactly 64 KB is read")
        got, lines = load('{"continue": false, "continue_max": 99}')
        chk(got == (False, 6) and len(lines) == 1, f"one bad key: its default, the other kept, one warning: {got} {lines}")
        os.remove(sp)
        os.mkdir(sp)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            got = bf.load_settings(sp)
        got = {k: got[k] for k in ("continue", "continue_max")}     # (the thinking budget's keys: selftest_rbudget)
        chk(got == {"continue": True, "continue_max": 6} and len(out.getvalue().strip().splitlines()) == 1, f"an unreadable settings.json (a folder): defaults, one warning: {got}")
        os.rmdir(sp)
        chk(load(b'\xef\xbb\xbf{"continue": false, "continue_max": 2}') == ((False, 2), []), "a settings.json with a UTF-8 BOM is read")
        opened = []
        def flaky(fails_n):
            def fake_open(p, *a, **k):
                opened.append(p)
                if len(opened) <= fails_n:
                    raise PermissionError(13, "the file is being replaced")
                return builtins.open(p, *a, **k)
            return fake_open
        for fails_n, want, nwarn in ((1, {"continue": False, "continue_max": 2}, 0), (5, {"continue": True, "continue_max": 6}, 1)):
            del opened[:]
            out = io.StringIO()
            vars(_engine.home_of("load_settings"))["open"] = flaky(fails_n)      # load_settings's open (the module global shadows the builtin)
            t1 = time.time()
            try:
                with contextlib.redirect_stdout(out):
                    got = bf.load_settings(sp)
            finally:
                vars(_engine.home_of("load_settings")).pop("open", None)
            el = time.time() - t1
            lines = [x for x in out.getvalue().splitlines() if x.strip()]
            got = {k: got[k] for k in want}
            chk(got == want and len(opened) == 2 and 0.15 <= el < 2 and len(lines) == nwarn,
                f"settings.json PermissionError x{fails_n}: tried twice, 0.2 s apart: {got} {len(opened)} {el:.2f} {lines}")
        # a fork runs with its parent's continuation settings (forkplay.take_settings -> continue_setup's parent)
        dflt = bf.build_parser().parse_args([])
        fa, fb, fc = (bf.build_parser().parse_args(x) for x in ([], [], ["--no-continue"]))
        forkplay.take_settings(fa, {"seed_offset": 0, "repeat": 1}, "hard", dflt)
        forkplay.take_settings(fb, {"continue": False, "continue_max": 3}, "hard", dflt)
        forkplay.take_settings(fc, {"continue": False}, "hard", dflt)
        try:
            forkplay.take_settings(bf.build_parser().parse_args(["--no-continue"]), {}, "hard", dflt)
            fd = "no error"
        except forkplay.ForkError as e:
            fd = str(e)
        chk(getattr(fa, "fork_continue", None) is None and fb.fork_continue == {"continue": False, "continue_max": 3}
            and fc.fork_continue == {"continue": False} and fd == "no error"
            and forkplay.CONTINUE_DEFAULTS == {"continue": bf.CONTINUE_DEFAULT, "continue_max": bf.CONTINUE_MAX_DEFAULT}
            and {"continue", "continue_max"} <= set(forkplay.SETTINGS), f"fork: the parent's continue/continue_max taken when recorded; absent = the flag and settings.json decide: {fd!r}")
        with contextlib.redirect_stdout(io.StringIO()):
            g1 = bf.continue_setup(False, sp, parent=getattr(fa, "fork_continue", None))
            g4 = [bf.continue_setup(False, sp, parent={"continue": True, "continue_max": x}) for x in ("6", 99, True, -1, 12)]
            g2 = bf.continue_setup(False, sp, parent=fb.fork_continue)
            g3 = bf.continue_setup(True, sp, parent=None)
        fc_parent = {"continue": False, "continue_max": 3}
        wired = main_setup_parents(fork_continue=fc_parent)
        chk(g1 == (False, 2) and g2 == (False, 3) and g3 == (False, 2) and g4 == [(True, 2)] * 4 + [(True, 12)] and wired["continue"] is fc_parent,
            f"continue_setup: a fork's parent values beat settings.json and --no-continue: {g1} {g2} {g3}")
        chk(bf.SETTINGS_PATH == os.path.join(bf.HERE, "settings.json") and bf.SETTINGS_MAX_BYTES == 65536 and (bf.CONTINUE_DEFAULT, bf.CONTINUE_MAX_DEFAULT, bf.CONTINUE_MAX_LIMIT) == (True, 6, 12),
            "settings.json in the repo root, 64 KB, defaults on and 6, limit 12")
        state.CONTINUE, state.CONTINUE_MAX = True, bf.CONTINUE_MAX_DEFAULT
        # 10) row fields through run_modules, the report line, history.csv columns
        def step(mod):
            def fn():
                bf.KEYS.module = mod
                return {mod + "_x": bf.msg_of(bf.http("POST", "/v1/chat/completions", {"messages": MSGS, "max_tokens": 100}))["content"]}
            return (mod, fn)
        del sent[:]
        replies[:] = [("h", "length"), (" done", "stop"), ("s", "length"), ("1", "length"), ("2", "stop")]
        row, status = {"continue": True, "continuations": 0}, {}
        with contextlib.redirect_stdout(io.StringIO()):
            bf.run_modules([step("hard"), step("scan")], row, status, {}, [])
        chk(row.get("hard_x") == "h done" and row.get("scan_x") == "s12" and row.get("hard_continuations") == 1 and row.get("scan_continuations") == 2
            and row.get("continuations") == 3 and len(sent) == 5, f"row: per-module continuations and the run total: {row}")
        line = bf.continued_line(dict(row, model="m", ctx=4096))
        chk(line == "m ctx=4096: continued replies: hard 1, scan 2"
            and line in bf.report_md([dict(row, model="m", ctx=4096, tests="hard,scan", error="")], []).split("\n"), f"report line: {line!r}")
        replies[:] = [("h", "stop")]
        row, status = {"continue": True, "continuations": 0}, {}
        with contextlib.redirect_stdout(io.StringIO()):
            bf.run_modules([step("hard")], row, status, {}, [])
        chk(row.get("continuations") == 0 and not any(k.endswith("_continuations") for k in row)
            and "continued replies" not in bf.report_md([dict(row, model="m", ctx=4096, tests="hard", error="")], []),
            f"nothing continued: continuations 0, no module field, no report line: {row}")
        # a whole run through run_one (server start and the module table stubbed: no port) that continues nothing
        g = _engine.bf_globals()
        sk = ("port_in_use", "vram_used_mib", "free_ram_gb", "total_ram_gb", "top_ram_procs", "vm_ram_mb", "start_server", "wait_ready", "stop_server", "_module_table")
        g0 = {k: g[k] for k in sk}
        snap = (bf.RESULTS, state.RECORD, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.TEMP_SET, state.FINAL_REASK,
                state.RBUDGET_ADD, state.RBUDGET_CTX, state.RBUDGET_RUN, state.REC, state.FORK, bf.KEYS.module)
        mpath = os.path.join(d, "m-none.gguf")
        open(mpath, "w").close()
        ccfg = {"llama_server": os.path.join(d, "srv.exe"), "base_args": [], "models": {}, "prefill_fractions": [0.25]}
        class _P:
            def poll(self):
                return None
        def table_of(cfg_, ctx, guard, stamp_, name, rep, store):
            return {m: (lambda: {}) for m in bf.MODULES}
        g.update(port_in_use=lambda: False, vram_used_mib=lambda: 1000, free_ram_gb=lambda: 10.0, total_ram_gb=lambda: 32.0,
                 top_ram_procs=lambda n=5: [], vm_ram_mb=lambda: None, start_server=lambda cfg_, mcfg, ctx, logpath: (_P(), None),
                 wait_ready=lambda proc, timeout_s, logpath: (1.0, None), stop_server=lambda proc, log: None, _module_table=table_of, RECORD=True)
        bf.RESULTS = d
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                crow = bf.run_one(ccfg, "m", {"path": mpath, "args": []}, 4096, "20260101-000010", ["gen"], 1)
        finally:
            g.update(g0)
            (bf.RESULTS, state.RECORD, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.TEMP_SET, state.FINAL_REASK,
             state.RBUDGET_ADD, state.RBUDGET_CTX, state.RBUDGET_RUN, state.REC, state.FORK, bf.KEYS.module) = snap
        chk(crow.get("continue") is True and crow.get("continuations") == 0 and {"continue", "continuations"} <= set(bf.HIST_COLS),
            "run_one: every row has continue and continuations; history.csv has both columns")
        # 11) a recording: every piece its own request/response, labels '<label> continue <n>', a continue event per
        #     continuation, the next request records the joined reply, then the re-ask, a continue_error problem
        state.REC = recorder.Recorder(os.path.join(d, "live", "r1.jsonl"))
        recs.append(state.REC)
        bf._hold_start(os.path.join(d, "live", "r1.hold"))
        del sent[:]
        J1 = "first half," + " second half."
        replies[:] = [("first half,", "length"), (" second half.", "stop"), ("ok", "stop"),
                      (BAD, "length"), (" look.", "stop"), GOOD,
                      ("one ", "length"), RuntimeError("HTTP 500: boom")]
        out = {}
        def rec_step():
            out["a"] = bf.msg_of(bf.chat(MSGS, 100))["content"]
            out["b"] = bf.msg_of(bf.chat(MSGS + [{"role": "assistant", "content": J1}, {"role": "user", "content": "next"}, {"role": "user", "content": "more"}], 100))["content"]
            out["c"] = bf.msg_of(bf.chat(MSGS + HF, 100))["content"]
            out["d"] = bf.msg_of(bf.chat([{"role": "user", "content": "other"}], 100))["content"]
            return {"hard_x": 1}
        row, status = {"continue": True, "continuations": 0}, {}
        with contextlib.redirect_stdout(io.StringIO()):
            bf.run_modules([("hard", rec_step)], row, status, {}, [])
        with open(os.path.join(d, "live", "r1.jsonl"), encoding="utf-8") as f:
            evs = [json.loads(x) for x in f if x.strip()]
        rq, rs = [e for e in evs if e["ev"] == "request"], [e for e in evs if e["ev"] == "response"]
        chk(out == {"a": J1, "b": "ok", "c": GOOD, "d": "one "} and len(sent) == 8 and status.get("hard") == "ok"
            and row.get("hard_continuations") == 3 and row.get("continuations") == 3, f"recorded run: the test gets the joined replies: {out} {row}")
        chk([e["id"] for e in rq] == list(range(1, 9)) and [(e["id"], e["content"]) for e in rs] == [
            (1, "first half,"), (2, " second half."), (3, "ok"), (4, BAD), (5, " look."), (6, GOOD), (7, "one ")],
            f"recorded run: one request per piece, every reply recorded once: {[(e['id'], e['content']) for e in rs]}")
        lab = {e["id"]: e["label"] for e in rq}
        chk(lab[2] == f"{lab[1]} continue 1" and lab[5] == f"{lab[4]} continue 1" and lab[6] == f"{lab[4]} re-ask 1" and lab[8] == f"{lab[7]} continue 1",
            f"recorded run: labels '<label> continue <n>' and the re-ask's: {lab}")
        chk((lab[1], lab[3], lab[4], lab[5], lab[6]) == ("hard turn 1", "hard turn 2", "hard final", "hard final continue 1", "hard final re-ask 1"),
            f"recorded run: a continuation does not count as a turn: the next request is 'hard turn 2'; the forced final is 'hard final': {lab}")
        chk([(e["id"], e["why"]) for e in evs if e["ev"] == "forced_final"] == [(4, "turn_cap")],
            f"recorded run: one forced_final event, for the forced final itself (not its continuation or re-ask): {[e for e in evs if e['ev'] == 'forced_final']}")
        chk(rq[1]["new_messages"] == tail("first half,") and rq[2]["new_messages"][0] == {"role": "assistant", "content": J1}
            and len(rq[2]["new_messages"]) == 3 and rq[5]["new_messages"] == [{"role": "assistant", "content": BAD + " look."}, {"role": "user", "content": bf.FINAL_REASK_PROMPT}],
            f"recorded run: the next request and the re-ask record the joined reply: {rq[2]['new_messages']} {rq[5]['new_messages']}")
        chk([(e["module"], e["n"]) for e in evs if e["ev"] == "continue"] == [("hard", 1), ("hard", 2), ("hard", 3)]
            and [e["n"] for e in evs if e["ev"] == "final_reask"] == [1], "recorded run: a continue event {module, n} per continuation")
        order = [(e["ev"], e.get("id", e.get("n"))) for e in evs if e["ev"] in ("request", "response", "continue", "final_reask")]
        chk(order == [("request", 1), ("response", 1), ("continue", 1), ("request", 2), ("response", 2), ("request", 3), ("response", 3),
                      ("request", 4), ("response", 4), ("continue", 2), ("request", 5), ("response", 5), ("final_reask", 1), ("request", 6),
                      ("response", 6), ("request", 7), ("response", 7), ("continue", 3), ("request", 8)],
            f"recorded run: each continue event comes after the previous reply's response, right before its own request: {order}")
        pr = [e for e in evs if e["ev"] == "problem" and e["kind"] == "continue_error"]
        chk(len(pr) == 1 and "HTTP 500" in pr[0]["text"] and pr[0]["request"] == 8, f"recorded run: a failed continuation is a continue_error problem: {pr}")
        chk(not bf.FINAL_REASK_DONE, "recorded run: nothing left to drop")
        # 11b) a 1 s hold before a continued reply and before a re-asked forced final: the first reply (0.5 s) records its own time
        state.REC = recorder.Recorder(os.path.join(d, "live", "r2.jsonl"))
        recs.append(state.REC)
        hp = os.path.join(d, "live", "r2.hold")
        bf._hold_start(hp)
        bf.HOLD_MAX_S, bf.HOLD_POLL_S = 1.0, 0.1
        def held(rs, msgs):
            with open(hp, "w") as f:
                f.write("x")
            state.HOLD["stuck"] = None
            del sent[:]
            replies[:] = rs
            return bf.msg_of(bf.chat(msgs, 100))["content"]
        out = {}
        def hold_step():
            bf.KEYS.module = "hard"
            out["a"] = held([{"sleep": 0.5, "r": ("first,", "length")}, (" second.", "stop")], MSGS)
            out["b"] = held([{"sleep": 0.5, "r": BAD}, GOOD], MSGS + HF)
            os.remove(hp)
            return {"hard_x": 1}
        row, status = {"continue": True, "continuations": 0}, {}
        with contextlib.redirect_stdout(io.StringIO()):
            bf.run_modules([("hard", hold_step)], row, status, {}, [])
        bf.HOLD_MAX_S, bf.HOLD_POLL_S = saved[13], saved[14]
        with open(os.path.join(d, "live", "r2.jsonl"), encoding="utf-8") as f:
            evs = [json.loads(x) for x in f if x.strip()]
        walls = {e["id"]: e.get("wall_s") for e in evs if e["ev"] == "response"}
        held_s = [e.get("held_s") for e in evs if e["ev"] == "release"]
        chk(out == {"a": "first, second.", "b": GOOD} and len(held_s) == 2 and all(h >= 0.9 for h in held_s) and sorted(walls) == [1, 2, 3, 4]
            and all(0.35 <= walls[i] <= 0.9 for i in (1, 3)) and not bf.FINAL_REASK_DONE,
            f"a held request: the continued (1) and the re-asked (3) first reply record their own 0.5 s: {walls} held {held_s} {out}")
        bf._hold_start(None)
        state.REC = recorder.NullRecorder()
        # 12) config_fp: on (the default) hashes exactly as before the setting existed; off is a variant
        cfg = {"llama_server": os.path.join(d, "srv.exe"), "base_args": [], "models": {}}
        plain = {"path": os.path.join(d, "m.gguf"), "ctx": [4096]}
        remote = {"endpoint": "https://api.example.com/v1", "api_model": "m", "ctx": [4096]}
        src = inspect.getsource(bf.config_fp)
        a, b = src.index("    if not state.CONTINUE"), src.index("    return _fp(d)")
        ns = {}
        exec(src[:a] + src[b:], vars(_engine.home_of("config_fp")), ns)
        old_fp = ns["config_fp"]
        on = [bf.config_fp(cfg, e, 4096) for e in (plain, remote)]
        chk("CONTINUE" not in src[:a] + src[b:] and on == [old_fp(cfg, e, 4096) for e in (plain, remote)], "config_fp: continuation on adds no key")
        state.CONTINUE = False
        off = [bf.config_fp(cfg, e, 4096) for e in (plain, remote)]
        state.CONTINUE = True
        chk(off[0] != on[0] and off[1] != on[1] and [bf.config_fp(cfg, e, 4096) for e in (plain, remote)] == on, "config_fp: continuation off is a variant")
        state.CONTINUE_MAX = 0
        zero = [bf.config_fp(cfg, e, 4096) for e in (plain, remote)]
        state.CONTINUE_MAX = 3
        three = [bf.config_fp(cfg, e, 4096) for e in (plain, remote)]
        state.CONTINUE_MAX = bf.CONTINUE_MAX_DEFAULT
        chk(zero == off and three == on, "config_fp: continue_max 0 hashes as continuation off; another continue_max as on")
        # run_start settings: continue / continue_max only when not the default
        st0 = bf.run_settings(False, 1)
        state.CONTINUE = False
        st1 = bf.run_settings(False, 1)
        state.CONTINUE, state.CONTINUE_MAX = True, 3
        st2 = bf.run_settings(False, 1)
        state.CONTINUE, state.CONTINUE_MAX = True, bf.CONTINUE_MAX_DEFAULT
        chk(not {"continue", "continue_max"} & set(st0) and st1.get("continue") is False and "continue_max" not in st1
            and st2.get("continue_max") == 3 and "continue" not in st2, f"run_settings: continue / continue_max only when not the default: {st1} {st2}")
        # 13) every module fingerprint, and the example entries' config_fp, as at _CONT_FP_BASE (develop before continuation)
        b0 = os.path.join(d, "base")
        b0 = old_tree(_CONT_FP_BASE, b0, chk, "continuation")
        if b0:
            outs = []
            for src_dir in (b0, bf.HERE):
                p = subprocess.run([sys.executable, "-c", _CONT_FP_SCRIPT, src_dir], capture_output=True, text=True, encoding="utf-8", timeout=300)
                outs.append(json.loads(p.stdout.strip().splitlines()[-1]) if p.returncode == 0 and p.stdout.strip() else {"error": p.stderr[-800:]})
            f0, f1 = outs
            chk("error" not in f0 and "error" not in f1, f"fingerprint script: {f0.get('error')} {f1.get('error')}")
            chk(len(f0.get("modules") or {}) == len(bf.MODULES) - 1 - len(bf.qset_test.SETS) and set(f1.get("modules") or {}) == set(f0.get("modules") or {}) | {"reasonloop", *bf.qset_test.SETS}
                and all(f1["modules"][m] == f0["modules"][m] for m in f0.get("modules") or {}) and len(f1.get("modules") or {}) == len(bf.MODULES),
                f"every module fingerprint as at {_CONT_FP_BASE}: {sorted(m for m in (f0.get('modules') or {}) if (f1.get('modules') or {}).get(m) != f0['modules'][m])}")
            chk(f0.get("config") and f0.get("config") == f1.get("config"), f"the example entries' config_fp as at {_CONT_FP_BASE}")
    except Exception as e:
        import traceback
        fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")
    finally:
        (state.CONTINUE, state.CONTINUE_MAX, state.FINAL_REASK, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.REC, bf._http_once, state.FORK, state.TUNE_RUN,
         bf.KEYS.module, bf.KEYS.source, state.FORCE_JSON, bf.HOLD_MAX_S, bf.HOLD_POLL_S) = saved
        vars(_engine.home_of("load_settings")).pop("open", None)     # (9: load_settings's open replaced for the retry check)
        bf._hold_start(None)
        bf.SIG["end"].clear()
        for r in recs:
            try:
                r.f and r.f.close()
            except Exception:
                pass
        shutil.rmtree(d, ignore_errors=True)
    selftest_continue.checks = count[0]
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_continue", [selftest_continue]))
