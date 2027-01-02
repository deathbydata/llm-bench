"""Engine self-tests: thinking budget (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import contextlib
import inspect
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
import urllib
from _engine_helpers import old_tree, _overlay_deliberate, _logfix_strip, _pf_strip, _rbudget_restore, _rbudget_save, split_import, main_setup_parents

_RBUDGET_BASE = "beb6f94"    # develop before the global thinking budget: fingerprints, and a run with the global off, must match it
_RBUDGET_FP_SCRIPT = '''import json, os, sys
sys.path.insert(0, sys.argv[1])
import bench_fit as b
S = getattr(b, "state", b)     # the per-run state (engine/state.py); an older tree: its module globals
if hasattr(b, "rbudget_setup"):
    S.RBUDGET_GLOBAL, S.RBUDGET = sys.argv[2] == "on", int(sys.argv[3])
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
_RBUDGET_DEV_SCRIPT = r'''
import contextlib, io, json, os, sys
D, T, MODE = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, D)
os.chdir(D)
import bench_fit as b
S = getattr(b, "state", b)     # the per-run state (engine/state.py); an older tree: its module globals
sent, launched = [], []
def stub(method, path, body, timeout, box=None):
    if path == "/tokenize":
        return {"tokens": [0] * (len(body["content"]) // 4)}
    sent.append({k: v for k, v in json.loads(json.dumps(body)).items() if k != "cache_prompt"})    # old trees sent False
    t = 1 + sum(1 for m in body["messages"] if m.get("role") == "assistant")
    if not body.get("tools"):
        msg = {"content": json.dumps(b.scenario_hard.REF_ANSWER)}
    else:
        msg = {"content": f"Note {t}", "tool_calls": [{"id": f"t{t}", "type": "function", "function": {"name": "read_log",
               "arguments": json.dumps({"host": "proxy01", "name": "access.log", "start_line": 1 + 100 * ((t - 1) % 4)})}}]}
    return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
class P:
    def poll(self):
        return None
def popen(cmd, **kw):
    launched.append(list(cmd))
    return P()
def table(cfg, ctx, guard, stamp, name, rep, store):
    return {"hard": lambda: b.test_hard(ctx, guard, stamp, name, rep, max_turns=4), "tools": b.test_tools}
os.makedirs(T, exist_ok=True)
mp = os.path.join(T, "m.gguf")
open(mp, "w").close()
os.utime(mp, (1700000000, 1700000000))     # config_fp hashes the model file's mtime: the same in every process
b._http_once, b.RESULTS, S.RECORD, b.KEYS.source, b._module_table = stub, T, True, None, table
b.port_in_use, b.vram_used_mib, b.free_ram_gb, b.total_ram_gb = (lambda: False), (lambda: 1000), (lambda: 10.0), (lambda: 32.0)
b.top_ram_procs, b.vm_ram_mb = (lambda n=5: []), (lambda: None)
b.subprocess.Popen = popen                 # the real start_server builds the command; nothing is started
b.wait_ready, b.stop_server = (lambda proc, t, lp: (1.0, None)), (lambda proc, log: log and log.close())
if hasattr(b, "rbudget_setup"):
    sp = os.path.join(T, "settings.json")
    with open(sp, "w", encoding="utf-8") as f:
        json.dump({"reasoning_budget_global": MODE == "on"}, f)
    with contextlib.redirect_stdout(io.StringIO()):
        b.rbudget_setup(path=sp)
cfg = json.load(open(os.path.join(D, "models.example.json"), encoding="utf-8"))
name = next(iter(cfg["models"]))
mc = dict(cfg["models"][name], path=mp)
with contextlib.redirect_stdout(io.StringIO()):
    row = b.run_one(cfg, name, mc, 4096, "20260101-000000", ["hard", "tools"], 1)
evs = [json.loads(x) for x in open(os.path.join(T, row["live_file"]), encoding="utf-8") if x.strip()]
print(json.dumps({"sent": sent, "row": row, "events": evs, "launched": launched}, default=str))
'''
_RBUDGET_DEV_SCRIPT = split_import(_RBUDGET_DEV_SCRIPT)

_CHECKS = [0]


def _raised(fails, e):
    fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")


@contextlib.contextmanager
def fixture():
    """What the entry used to save once: patched names, a temp dir, the retry counter, and _rbudget_restore (clears _RBUDGET_SLOT)."""
    saved_rb = _rbudget_save()
    retries = bf.HTTP_STATS.get("retries")
    d = tempfile.mkdtemp(prefix="rbudget-selftest-")
    try:
        with _engine.patched(state, TUNE_RUN=False, REMOTE=None, FORK=None, CONTINUE=False,
                             CONTINUE_MAX=bf.CONTINUE_MAX_DEFAULT, FINAL_REASK=0,
                             RBUDGET_CTX=None, RBUDGET_FORK=None, SAMPLING_EXTRA={},
                             SYSTEM_PREFIX="", TEMPERATURE=0.0, FORCE_JSON=False,
                             REC=recorder.NullRecorder()):
            with _engine.patched(bf, HTTP_BACKOFF=(0.01, 0.01, 0.01), RESULTS=bf.RESULTS, _http_once=bf._http_once):
                with _engine.patched(bf.KEYS, module=bf.KEYS.module, source=None):
                    with _engine.patched(subprocess, Popen=subprocess.Popen):
                        bf._hold_start(None)
                        yield d
    finally:
        bf.HTTP_STATS["retries"] = retries if retries is not None else bf.HTTP_STATS.get("retries", 0)
        _rbudget_restore(saved_rb)
        bf._hold_start(None)
        bf.SIG["end"].clear()
        shutil.rmtree(d, ignore_errors=True)


def _models(d):
    """cfg and the model entries scenarios 2 and 5-7 share. Built per scenario so --only does not read an earlier one."""
    gguf = os.path.join(d, "m.gguf")
    cfg = {"llama_server": os.path.join(d, "srv.exe"), "base_args": ["--jinja"], "models": {}}
    e_has = {"path": gguf, "args": ["--reasoning-budget", "1024", "--reasoning-budget-message", "Done.", "--reasoning", "on"]}
    e_two = {"path": gguf, "args": ["--reasoning-budget", "512", "-ngl", "99", "--reasoning-budget", "1024"]}
    e_none = {"path": gguf, "args": ["-ngl", "99"]}
    e_pin = dict(e_has, reasoning_budget_pin=True)
    e_rem = {"endpoint": "https://api.example.com/v1", "api_model": "m", "max_tokens_field": "max_completion_tokens"}
    e_zero = {"path": gguf, "args": ["--reasoning-budget", "0", "-ngl", "99"]}
    e_zeq = {"path": gguf, "args": ["--reasoning-budget=0"]}
    e_eq = {"path": gguf, "args": ["--reasoning-budget=1024", "-ngl", "99"]}
    e_bare = {"path": gguf, "args": ["-ngl", "99", "--reasoning-budget"]}
    e_bare2 = {"path": gguf, "args": ["--reasoning-budget", "--jinja"]}
    return cfg, e_has, e_two, e_none, e_pin, e_rem, e_zero, e_zeq, e_eq, e_bare, e_bare2


def _chat_rig():
    """Scripted chat stub. Returns sent, replies, toks, tokfail, reply, stub, MSGS, HF, BAD, GOOD, BIG, rbt.
    Scenarios 3, 4 and 6 each build one: 3 reads HTTP_STATS as a difference, so a run alone must not share lists."""
    sent, replies, toks, tokfail = [], [], [], [False]

    def reply(x, fin="stop"):
        return {"choices": [{"message": {"role": "assistant", "content": x}, "finish_reason": fin}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 5}}

    def stub(method, path, body, timeout, box=None):
        if path == "/tokenize":         # the prompt estimate: one token per 3 characters; never a recorded or counted request
            toks.append(body["content"])
            if tokfail[0]:
                raise RuntimeError("HTTP 500: tokenize failed")
            return {"tokens": [0] * (len(body["content"]) // 3)}
        sent.append(json.loads(json.dumps(body)))
        x = replies.pop(0) if replies else "ok"
        if isinstance(x, BaseException):
            raise x
        return reply(*x) if isinstance(x, tuple) else reply(x)

    bf._http_once = stub
    MSGS = [{"role": "system", "content": "s"}, {"role": "user", "content": "task"}]
    HF = [{"role": "user", "content": scenario_hard.HARD_FORCE}]
    BAD = "I will read one more log before answering, then call read_log on web01 and"
    GOOD = 'Final answer: {"attacker_ip": "203.0.113.77"}'
    BIG = [{"role": "system", "content": "s"}, {"role": "user", "content": "x" * 30000}]     # 10,000 stub tokens

    def rbt():
        return [b.get("reasoning_budget_tokens") for b in sent]
    return sent, replies, toks, tokfail, reply, stub, MSGS, HF, BAD, GOOD, BIG, rbt


def _ask_body(sent, replies, toks, MSGS, module, mt, rs, msgs, kw):
    bf.KEYS.module = module
    del sent[:]
    replies[:] = list(rs)
    bf.CONTINUE_N.clear()
    bf.FINAL_REASK_N.clear()
    bf.FINAL_STATS.clear()
    body = dict({"messages": msgs or MSGS, "max_tokens": mt}, **kw)
    del toks[:]
    r = bf.http("POST", "/v1/chat/completions", body)
    return body, ([b.get("max_tokens") for b in sent], bf.msg_of(r).get("content"))


def selftest_rbudget():
    """The global thinking budget (settings.json "reasoning_budget_global"/"reasoning_budget"): settings parsing; launch args
    replaced (also the '=' form), appended (also after a bare flag), pinned, an entry's own 0, global off, tune; the
    per-request thinking limit shrunk to the context room (reasoning_budget_tokens, max_tokens raised by it) for chat
    requests (not gen, prefill, remote, tune, a fork's replay), computed once per request across a continuation, a
    forced-final re-ask and an HTTP retry; the real test_hard near a full context; budget 0 and -1; the recording
    (max_tokens_sent, reasoning_budget_sent, numbering, labels); row fields, HIST_COLS, run_settings; forks; config_fp and
    every module fingerprint as at _RBUDGET_BASE with the global on, off and at another value; a run with the global off
    identical to _RBUDGET_BASE, and with it on only max_tokens, launch args and the new fields differ."""
    _CHECKS[0] = 0
    fails = []
    for fn in (selftest_rbudget_settings, selftest_rbudget_launch, selftest_rbudget_tokens, selftest_rbudget_record,
               selftest_rbudget_hard, selftest_rbudget_rows, selftest_rbudget_forks, selftest_rbudget_fp):
        fails.extend(fn())
    selftest_rbudget.checks = _CHECKS[0]
    return fails


def selftest_rbudget_settings():
    """1) settings.json: defaults, valid budgets, one warning line for a bad value."""
    fails = []
    def chk(a, b, c=None):
        _CHECKS[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as d:
            sp = os.path.join(d, "settings.json")
            def load(text=None):
                if text is None:
                    if os.path.exists(sp):
                        os.remove(sp)
                else:
                    with open(sp, "w", encoding="utf-8") as f:
                        f.write(text)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    got = bf.rbudget_setup(sp)
                chk("rbudget.settings.setup", got == (state.RBUDGET_GLOBAL, state.RBUDGET), "rbudget_setup sets the globals")
                return got, [x for x in out.getvalue().splitlines() if x.strip()]
            chk("rbudget.settings.missing", load(None) == ((True, 8192), []) and (bf.RBUDGET_GLOBAL_DEFAULT, bf.RBUDGET_DEFAULT, bf.RBUDGET_LIMIT) == (True, 8192, 32768),
                "no settings.json: global on, 8192, silent")
            chk("rbudget.settings.off", load('{"reasoning_budget_global": false, "reasoning_budget": 1024, "continue": false}') == ((False, 1024), []), "settings.json: off, 1024")
            chk("rbudget.settings.valid", [load(json.dumps({"reasoning_budget": v}))[0] for v in (-1, 0, 32768)] == [(True, -1), (True, 0), (True, 32768)], "-1, 0 and 32768 are valid")
            for text in ('{"reasoning_budget": true}', '{"reasoning_budget": false}', '{"reasoning_budget": 32769}', '{"reasoning_budget": -2}',
                         '{"reasoning_budget": 1.5}', '{"reasoning_budget": "8192"}', '{"reasoning_budget": null}', '{"reasoning_budget_global": 1}',
                         '{"reasoning_budget_global": "yes"}', '{"reasoning_budget_global": null}'):
                got, lines = load(text)
                chk("rbudget.settings.bad", got == (True, 8192) and len(lines) == 1 and lines[0].startswith("warning: settings.json") and "reasoning_budget" in lines[0],
                    f"bad settings.json {text}: the default, one warning: {got} {lines}")
            got, lines = load('{"reasoning_budget_global": false, "reasoning_budget": true}')
            chk("rbudget.settings.onebad", got == (False, 8192) and len(lines) == 1, f"one bad key: its default, the other kept, one warning: {got} {lines}")
            got, lines = load('{"reasoning_budget_global": 0, "reasoning_budget": 99999, "continue_max": 99}')
            chk("rbudget.settings.several", got == (True, 8192) and len(lines) == 1 and "continue_max" in lines[0], f"several bad keys: one warning line: {lines}")
            chk("rbudget.settings.defaults", load('{"reasoning_budget": 2048}')[0] == (True, 2048) and bf.load_settings(os.path.join(d, "none.json")) ==
                {"continue": True, "continue_max": 6, "reasoning_budget_global": True, "reasoning_budget": 8192, "empty_retries": 2,
                 "empty_retry_reseed": False}, "load_settings: the new keys' defaults")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_rbudget_launch():
    """2) launch args, effective budget, the added tokens; start_server launches launch_args; check_entry."""
    fails = []
    def chk(a, b, c=None):
        _CHECKS[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as d:
            cfg, e_has, e_two, e_none, e_pin, e_rem, e_zero, e_zeq, e_eq, e_bare, e_bare2 = _models(d)
            sa = lambda e: bf.server_args(cfg, e, 4096)
            state.RBUDGET_GLOBAL, state.RBUDGET = True, 8192
            chk("rbudget.launch.replace", bf.launch_args(cfg, e_has, 4096) == ["--jinja", "--reasoning-budget", "8192", "--reasoning-budget-message", "Done.", "--reasoning", "on", "-c", "4096"]
                and sa(e_has)[2] == "1024", f"global on: the entry's budget replaced, the message and --reasoning kept: {bf.launch_args(cfg, e_has, 4096)}")
            chk("rbudget.launch.last", bf.launch_args(cfg, e_two, 4096) == ["--jinja", "--reasoning-budget", "512", "-ngl", "99", "--reasoning-budget", "8192", "-c", "4096"],
                f"global on: the value after the last --reasoning-budget replaced: {bf.launch_args(cfg, e_two, 4096)}")
            chk("rbudget.launch.append", bf.launch_args(cfg, e_none, 4096) == ["--jinja", "-ngl", "99", "--reasoning-budget", "8192", "-c", "4096"],
                f"global on, no budget in the entry: appended before -c: {bf.launch_args(cfg, e_none, 4096)}")
            chk("rbudget.launch.pin", bf.launch_args(cfg, e_pin, 4096) == sa(e_pin) and bf.effective_budget(cfg, e_pin) == (1024, "entry") and bf.budget_add(cfg, e_pin) == 1024,
                "a pinned entry keeps its own budget, and that is added to max_tokens")
            chk("rbudget.launch.effective", [bf.effective_budget(cfg, e) for e in (e_has, e_two, e_none, e_rem)] == [(8192, "global")] * 3 + [(None, "entry")]
                and [bf.budget_add(cfg, e) for e in (e_has, e_none, e_rem)] == [8192, 8192, None], "global on: effective budget and the per-request budget")
            chk("rbudget.launch.serverargs", bf.launch_args(cfg, e_has, 4096) is not sa(e_has) and sa(e_has) == ["--jinja"] + e_has["args"] + ["-c", "4096"], "server_args unchanged (the entry's own)")
            launched = []
            def popen(cmd, **kw):
                launched.append(list(cmd))
                return None
            popen0 = subprocess.Popen
            subprocess.Popen = popen
            try:
                proc, log = bf.start_server(cfg, e_has, 4096, os.path.join(d, "srv.log"))
                log.close()
            finally:
                subprocess.Popen = popen0
            chk("rbudget.launch.start", len(launched) == 1 and launched[0][3:-4] == bf.launch_args(cfg, e_has, 4096) and launched[0][:3] == [cfg["llama_server"], "-m", e_has["path"]],
                f"start_server launches launch_args (stub Popen): {launched}")
            state.RBUDGET = 0
            chk("rbudget.launch.zero", bf.launch_args(cfg, e_has, 4096)[2] == "0" and bf.budget_add(cfg, e_has) == 0, "budget 0: launched as 0, nothing added")
            state.RBUDGET = -1
            chk("rbudget.launch.unlimited", bf.launch_args(cfg, e_has, 4096)[2] == "-1" and bf.budget_add(cfg, e_has) == bf.RBUDGET_UNLIMITED_ADD == 8192, "budget -1: launched as -1, 8192 added")
            chk("rbudget.launch.pinneg", bf.budget_add(cfg, dict(e_pin, args=["--reasoning-budget", "-1"])) == 8192 and bf.budget_add(cfg, dict(e_none, reasoning_budget_pin=True)) is None,
                "a pinned -1 counts 8192; a pinned entry without a budget sends no per-request field")
            state.RBUDGET = 8192
            # b) an entry whose own budget is 0 stays off (pinned): launch args unchanged, effective 0, source entry
            chk("rbudget.launch.ownzero", bf.launch_args(cfg, e_zero, 4096) == sa(e_zero) and bf.effective_budget(cfg, e_zero) == (0, "entry") and bf.budget_add(cfg, e_zero) == 0
                and bf.launch_args(cfg, e_zeq, 4096) == sa(e_zeq) and bf.effective_budget(cfg, e_zeq) == (0, "entry"),
                f"an entry with its own budget 0 is pinned: {bf.launch_args(cfg, e_zero, 4096)} {bf.effective_budget(cfg, e_zero)}")
            # d) '--reasoning-budget=<n>' replaced in place and read; a bare '--reasoning-budget' last never overwrites -c
            chk("rbudget.launch.equals", bf.launch_args(cfg, e_eq, 4096) == ["--jinja", "--reasoning-budget=8192", "-ngl", "99", "-c", "4096"]
                and bf.effective_budget(cfg, e_eq) == (8192, "global") and bf.effective_budget(cfg, dict(e_eq, reasoning_budget_pin=True)) == (1024, "entry")
                and bf.launch_args(cfg, dict(e_eq, reasoning_budget_pin=True), 4096) == sa(e_eq), f"the '=' form: replaced in place, read when pinned: {bf.launch_args(cfg, e_eq, 4096)}")
            chk("rbudget.launch.bare", bf.launch_args(cfg, e_bare, 4096) == ["--jinja", "-ngl", "99", "--reasoning-budget", "--reasoning-budget", "8192", "-c", "4096"]
                and bf.launch_args(cfg, e_bare2, 4096)[-4:] == ["--reasoning-budget", "8192", "-c", "4096"] and bf.launch_args(cfg, e_bare2, 4096)[1:3] == ["--reasoning-budget", "--jinja"]
                and bf.effective_budget(cfg, dict(e_bare, reasoning_budget_pin=True)) == (None, "entry"),
                f"a bare --reasoning-budget: the entry's args left alone, the global appended before -c: {bf.launch_args(cfg, e_bare, 4096)}")
            state.RBUDGET = -1
            chk("rbudget.launch.eqneg", bf.launch_args(cfg, e_eq, 4096)[1] == "--reasoning-budget=-1" and bf._own_budget(cfg, {"args": ["--reasoning-budget", "-1"]}) == -1, "the '=' form at -1")
            state.RBUDGET = 8192
            state.TUNE_RUN = True
            chk("rbudget.launch.tune", bf.launch_args(cfg, e_has, 4096) == sa(e_has) and bf.launch_args(cfg, e_none, 4096) == sa(e_none) and bf.budget_add(cfg, e_has) is None
                and bf.effective_budget(cfg, e_has) == (1024, "entry"), "a tune run: launch args are its own, nothing added")
            state.TUNE_RUN = False
            state.RBUDGET_GLOBAL = False
            chk("rbudget.launch.off", all(bf.launch_args(cfg, e, 4096) == sa(e) for e in (e_has, e_two, e_none, e_pin, e_eq, e_bare)) and bf.budget_add(cfg, e_has) is None
                and [bf.effective_budget(cfg, e) for e in (e_has, e_none, e_eq)] == [(1024, "entry"), (None, "entry"), (1024, "entry")],
                "global off: the entry's own args, no per-request field")
            bad_pin = []
            for v in (True, False, "yes", 1):
                try:
                    bf.check_entry(dict(e_has, reasoning_budget_pin=v))
                    bad_pin.append(None)
                except ValueError as e:
                    bad_pin.append(str(e))
            chk("rbudget.launch.pinbool", bad_pin[:2] == [None, None] and all(x and "reasoning_budget_pin" in x for x in bad_pin[2:]), f"check_entry: reasoning_budget_pin bool only: {bad_pin}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_rbudget_tokens():
    """3) the max_tokens sent: + the budget for chat requests, once per request, including an HTTP retry and a connection reset."""
    fails = []
    def chk(a, b, c=None):
        _CHECKS[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as d:
            cfg, e_has, _e_two, _e_none, e_pin, _e_rem, _e_zero, _e_zeq, _e_eq, _e_bare, _e_bare2 = _models(d)
            state.RBUDGET_GLOBAL, state.RBUDGET = True, 8192
            state.RBUDGET_ADD = bf.budget_add(cfg, e_has)
            state.RBUDGET_CTX = 32768
            real_once = bf._http_once
            sent, replies, toks, tokfail, reply, stub, MSGS, HF, BAD, GOOD, BIG, rbt = _chat_rig()
            def ask(module, mt=100, rs=(), msgs=None, **kw):
                body, got = _ask_body(sent, replies, toks, MSGS, module, mt, rs, msgs, kw)
                chk("rbudget.tokens.body", body["max_tokens"] == mt and "reasoning_budget_tokens" not in body, f"{module}: the caller's body is not changed")
                return got
            chk("rbudget.tokens.modules", [ask(m)[0] for m in ("hard", "tools", "agent", "sast", "cap")] == [[8292]] * 5 and rbt() == [8192] and not toks,
                "hard, tools, agent, sast, cap: thinking limit 8192, max_tokens + 8192 (a short prompt: no /tokenize call)")
            chk("rbudget.tokens.tools", ask("tools", tools=bf.TOOLS, tool_choice="auto")[0] == [8292] and rbt() == [8192], "a request with tools: + 8192")
            chk("rbudget.tokens.speed", [ask(m, 300)[0] for m in ("gen", "prefill")] == [[300], [300]] and rbt() == [None], "gen and prefill: max_tokens as the test sends it, no limit")
            # a) the per-request limit shrinks to the room left: room = ctx - prompt estimate - max_tokens - 512
            state.RBUDGET_CTX = 16384
            del toks[:]
            est_big = bf._rbudget_prompt({"messages": BIG})
            room = 16384 - est_big - 100 - 512
            chk("rbudget.tokens.estimate", est_big == len("s\n" + "x" * 30000) // 3 + 17 and len(toks) == 1, f"the prompt estimate: /tokenize of the text + 8 a message + 1: {est_big}")
            got = ask("hard", msgs=BIG)
            chk("rbudget.tokens.shrink", got[0] == [100 + room] and rbt() == [room] and len(toks) == 1 and 1024 <= room < 8192,
                f"a long prompt: the limit shrinks to the room ({room}), one /tokenize: {got} {rbt()} {len(toks)}")
            chk("rbudget.tokens.margin", est_big + sent[0]["max_tokens"] == 16384 - 512, "a long prompt: prompt + max_tokens sent leave the margin free")
            got = ask("hard", 5000, msgs=BIG)
            chk("rbudget.tokens.floor", got[0] == [5000] and rbt() == [1024], f"room under 1024: limit min(budget, 1024), max_tokens the test's own: {got} {rbt()}")
            state.RBUDGET_CTX = None
            chk("rbudget.tokens.unknown", ask("hard", msgs=BIG)[0] == [100] and rbt() == [1024] and not toks, "context unknown: limit 1024, max_tokens the test's own, no /tokenize")
            state.RBUDGET_CTX, tokfail[0] = 16384, True
            got = ask("hard", msgs=BIG)
            fb = int(len("s\n" + "x" * 30000) / 3.5) + 1 + 17
            chk("rbudget.tokens.fallback", got[0] == [100 + 16384 - fb - 612] and len(toks) == 1, f"/tokenize fails: characters / 3.5: {got} (estimate {fb})")
            tokfail[0] = False
            state.CONTINUE = True
            got = ask("hard", msgs=BIG, rs=[(" ".join(f"w{i}" for i in range(150)), "length"), (" second", "length"), (" half.", "stop")])
            lims = rbt()
            chk("rbudget.tokens.contlong", len(sent) == 3 and len(toks) == 3 and lims[0] > lims[1] > lims[2] >= 1024 and all(b["max_tokens"] == 100 + x for b, x in zip(sent, lims)),
                f"a continued long reply: each piece computed once from its own body: {got[0]} {lims} {len(toks)}")
            state.CONTINUE, state.FINAL_REASK = False, 1
            got = ask("hard", 4000, msgs=BIG[:1] + [{"role": "user", "content": "x" * 24000}] + HF, rs=[BAD, GOOD])
            chk("rbudget.tokens.finallong", len(sent) == 2 and len(toks) == 2 and rbt()[0] > rbt()[1] and all(b["max_tokens"] == 4000 + x for b, x in zip(sent, rbt())),
                f"a long forced final's re-ask: computed once each from its own body: {got[0]} {rbt()} {len(toks)}")
            state.FINAL_REASK = 0
            with contextlib.redirect_stdout(io.StringIO()):
                got = ask("hard", msgs=BIG, rs=[urllib.error.URLError("refused"), "ok"])
            chk("rbudget.tokens.retrylong", got[0] == [100 + room] * 2 and rbt() == [room] * 2 and len(toks) == 1, f"a retried long request: one estimate, the same body: {got} {len(toks)}")
            state.RBUDGET_ADD = 200
            chk("rbudget.tokens.small", ask("hard", 5000, msgs=BIG)[0] == [5000] and rbt() == [200] and ask("hard", msgs=BIG)[0] == [300] and rbt() == [200],
                "a budget under 1024: the limit is the budget")
            state.RBUDGET_ADD, state.RBUDGET_CTX = bf.budget_add(cfg, e_has), 32768
            state.CONTINUE = True
            got = ask("hard", rs=[("first half,", "length"), (" second", "length"), (" half.", "stop")])
            chk("rbudget.tokens.continue", got == ([8292, 8292, 8292], "first half, second half.") and sent[1]["messages"][-1]["content"] == bf.CONTINUE_PROMPT,
                f"a continued reply: every piece + 8192 once: {got}")
            state.CONTINUE, state.FINAL_REASK = False, 1
            got = ask("hard", 4000, rs=[BAD, GOOD], msgs=MSGS + HF)
            chk("rbudget.tokens.final", got == ([12192, 12192], GOOD) and sent[1]["messages"][-1]["content"] == bf.FINAL_REASK_PROMPT, f"a forced-final re-ask: + 8192 once: {got}")
            state.CONTINUE = True
            got = ask("hard", 4000, rs=[(BAD, "length"), (" look.", "stop"), GOOD], msgs=MSGS + HF)
            chk("rbudget.tokens.contfinal", got == ([12192, 12192, 12192], GOOD), f"a continued forced final, then its re-ask: + 8192 once each: {got}")
            state.CONTINUE, state.FINAL_REASK = False, 0
            r0 = bf.HTTP_STATS.get("retries", 0)
            with contextlib.redirect_stdout(io.StringIO()):
                got = ask("hard", rs=[urllib.error.URLError("refused"), urllib.error.URLError("refused"), "ok"])
            chk("rbudget.tokens.retry", got == ([8292, 8292, 8292], "ok") and bf.HTTP_STATS.get("retries", 0) == r0 + 2, f"HTTP retries: + 8192 once: {got}")
            # a connection reset after the server took the request (WinError 10054), on a raw socket server: local, retried like a
            # connect failure but once only (the same body, a "connection reset" retry problem, a second reset raised naming the
            # retry); a reset then a refused connect: both retried; remote: not retried
            import re, socket, struct, threading
            plan, bodies, probs, ptexts = [], [], [], []
            lsn = socket.socket()
            lsn.bind(("127.0.0.1", 0))
            lsn.listen(8)
            def serve():
                while True:
                    try:
                        c, _ = lsn.accept()
                    except OSError:
                        return
                    try:
                        data = b""
                        while b"\r\n\r\n" not in data:
                            data += c.recv(65536) or b"\r\n\r\n"
                        head, rest = data.split(b"\r\n\r\n", 1)
                        m = re.search(rb"(?i)content-length:\s*(\d+)", head)
                        n = int(m.group(1)) if m else 0
                        while len(rest) < n:
                            rest += c.recv(65536)
                        bodies.append(rest)
                        how = plan.pop(0) if plan else "ok"
                        if how == "ok":
                            out = json.dumps(reply("after reset")).encode()
                            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(out) + out)
                        elif how == "mid":          # a partial reply, then a reset
                            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{"choi')
                        if how in ("mid", "rst"):
                            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if os.name == "nt" else "ii", 1, 0))    # the close is a reset (struct linger: two u_shorts on Windows, two ints elsewhere)
                    except OSError:
                        pass
                    finally:
                        c.close()                   # "eof": closed with no reply (http.client.RemoteDisconnected)
            threading.Thread(target=serve, daemon=True).start()
            class PRec(recorder.NullRecorder):
                def problem(self, kind, text=""):
                    probs.append(kind)
                    ptexts.append(text)
            base0, rec0, once0 = bf.BASE, state.REC, bf._http_once
            def go(p):
                plan[:], bodies[:], probs[:], ptexts[:] = p, [], [], []
                n0 = bf.HTTP_STATS.get("retries", 0)
                try:
                    with contextlib.redirect_stdout(io.StringIO()):
                        return bf.msg_of(bf.http("POST", "/v1/chat/completions", {"messages": MSGS, "max_tokens": 100})).get("content"), None, bf.HTTP_STATS["retries"] - n0
                except Exception as ex:
                    return None, ex, bf.HTTP_STATS.get("retries", 0) - n0
            try:
                bf.BASE, state.REC, bf._http_once, bf.KEYS.module = f"http://127.0.0.1:{lsn.getsockname()[1]}", PRec(), real_once, "hard"
                for how in ("mid", "rst", "eof"):
                    got = go([how])
                    chk("rbudget.tokens.reset", got[0] == "after reset" and got[2] == 1 and probs == ["retry"] and len(bodies) == 2 and bodies[0] == bodies[1],
                        f"a local connection reset ({how}): one retry, one retry problem, the same body, the reply: {got} {probs} {len(bodies)}")
                got = go(["mid"] * (bf.HTTP_RETRIES + 1))
                chk("rbudget.tokens.resetonce", isinstance(got[1], ConnectionResetError) and got[2] == 1 and probs == ["retry"] and len(bodies) == 2
                    and len(set(bodies)) == 1 and "connection reset" in ptexts[0]
                    and getattr(got[1], "bench_req", "") == "POST /v1/chat/completions (after 1 retries)",
                    f"a local reset every time: retried once, the second reset raised, .bench_req names it: {got} {probs} {len(bodies)}")
                calls = []
                def once_refuse(*a, **k):           # the second send is a refused connect
                    calls.append(1)
                    if len(calls) == 2:
                        raise urllib.error.URLError("refused")
                    return real_once(*a, **k)
                bf._http_once = once_refuse
                got = go(["mid"])
                bf._http_once = real_once
                chk("rbudget.tokens.resetrefuse", got[0] == "after reset" and got[2] == 2 and probs == ["retry", "retry"] and len(bodies) == 2 and len(calls) == 3
                    and "connection reset" in ptexts[0] and "connection reset" not in ptexts[1],
                    f"a local reset, then a refused connect, then the reply: two retries, the reset's problem names it: {got} {ptexts} {len(calls)}")
                state.REMOTE = {"endpoint": bf.BASE + "/v1", "api_model": "m", "api_key_env": None, "max_tokens_field": "max_tokens", "drop_fields": ()}
                got = go(["mid", "ok"])
                chk("rbudget.tokens.remotereset", isinstance(got[1], ConnectionResetError) and got[2] == 0 and not probs and len(bodies) == 1
                    and getattr(got[1], "bench_req", "") == "POST /v1/chat/completions", f"a remote endpoint's reset: not retried: {got} {probs} {len(bodies)}")
            finally:
                state.REMOTE, bf.BASE, state.REC, bf._http_once = None, base0, rec0, once0
                lsn.close()
            chk("rbudget.tokens.onlychat", bf._budget_body("POST", "/tokenize", {"content": "x", "max_tokens": 5}) == {"content": "x", "max_tokens": 5}
                and bf._budget_body("POST", "/v1/chat/completions", {"max_tokens": True}) == {"max_tokens": True}
                and bf._budget_body("POST", "/v1/chat/completions", {"messages": []}) == {"messages": []}, "only a chat body with an integer max_tokens")
            state.TUNE_RUN = True
            chk("rbudget.tokens.tune", ask("hard")[0] == [100], "a tune run: nothing added")
            state.TUNE_RUN = False
            class Replay:
                def route(self, body, rec):
                    return body, reply("replayed")
            state.FORK = Replay()
            chk("rbudget.tokens.fork", ask("hard") == ([], "replayed"), "a fork's replayed request: not sent, nothing added")
            state.FORK = None
            state.REMOTE = {"endpoint": "https://api.example.com/v1", "api_model": "m", "api_key_env": None, "max_tokens_field": "max_completion_tokens", "drop_fields": ()}
            def rstub(method, path, body, timeout, box=None):
                sent.append(bf._remote_request(body)[3])
                return reply("ok")
            bf._http_once = rstub
            got = ask("hard")
            chk("rbudget.tokens.remote", got[0] == [None] and sent[0].get("max_completion_tokens") == 100 and not any("reasoning_budget" in k for k in sent[0]) and not toks,
                f"a remote endpoint: max_tokens_field as the test's value, no thinking limit: {sent}")
            state.REMOTE, bf._http_once = None, stub
            for v, want, lim in ((0, 100, 0), (-1, 8292, 8192), (4096, 4196, 4096)):
                state.RBUDGET = v
                state.RBUDGET_ADD = bf.budget_add(cfg, e_has)
                chk("rbudget.tokens.values", ask("hard")[0] == [want] and rbt() == [lim], f"budget {v}: max_tokens {want}, limit {lim}: {rbt()}")
            state.RBUDGET_CTX = 16384
            state.RBUDGET, state.RBUDGET_ADD = 0, 0
            chk("rbudget.tokens.zerolong", ask("hard", msgs=BIG)[0] == [100] and rbt() == [0] and not toks, "budget 0 and a long prompt: limit 0, nothing added, no /tokenize")
            state.RBUDGET, state.RBUDGET_CTX = 8192, 32768
            state.RBUDGET_ADD = bf.budget_add(cfg, e_pin)
            chk("rbudget.tokens.pin", state.RBUDGET_ADD == 1024 and ask("hard")[0] == [1124] and rbt() == [1024], "a pinned entry: its own budget per request")
            state.RBUDGET_GLOBAL = False
            state.RBUDGET_ADD = bf.budget_add(cfg, e_has)
            chk("rbudget.tokens.off", state.RBUDGET_ADD is None and ask("hard")[0] == [100] and rbt() == [None] and ask("hard", msgs=BIG)[0] == [100] and not toks,
                "global off: nothing added, no limit, no /tokenize")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_rbudget_record():
    """4) the recording: max_tokens is the test's, max_tokens_sent the value sent; numbering and labels as with the global off."""
    fails = []
    def chk(a, b, c=None):
        _CHECKS[0] += 1
        _engine.record(fails, a, b, c)
    recs = []
    try:
        with fixture() as d:
            sent, replies, toks, _tokfail, _reply, _stub, MSGS, HF, BAD, GOOD, BIG, _rbt = _chat_rig()
            state.RBUDGET, state.RBUDGET_CTX = 8192, 32768
            bf.KEYS.module = "hard"
            def rec_run(add, tag, m0=MSGS):
                state.REC = recorder.Recorder(os.path.join(d, "live", tag + ".jsonl"))
                recs.append(state.REC)
                bf._hold_start(os.path.join(d, "live", tag + ".hold"))
                state.RBUDGET_ADD, state.CONTINUE, state.FINAL_REASK = add, True, 1
                del sent[:], toks[:]
                replies[:] = [("first half,", "length"), (" second half.", "stop"), BAD, GOOD, "fast"]
                def hard_step():
                    bf.msg_of(bf.chat(m0, 100))
                    bf.msg_of(bf.chat(m0 + [{"role": "assistant", "content": "x"}] + HF, 4000))
                    return {"hard_x": 1}
                def gen_step():
                    bf.msg_of(bf.chat([{"role": "user", "content": "count"}], 300))
                    return {"gen_x": 1}
                row, status = {"continue": True, "continuations": 0}, {}
                with contextlib.redirect_stdout(io.StringIO()):
                    bf.run_modules([("hard", hard_step), ("gen", gen_step)], row, status, {}, [])
                bf._hold_start(None)
                state.REC.f and state.REC.f.close()
                ev_ok = "ev" not in state.REC.__dict__
                state.REC = recorder.NullRecorder()
                with open(os.path.join(d, "live", tag + ".jsonl"), encoding="utf-8") as f:
                    evs = [json.loads(x) for x in f if x.strip()]
                return evs, [b["max_tokens"] for b in sent], ev_ok
            state.RBUDGET_GLOBAL = True
            evs_on, mts_on, ok_on = rec_run(8192, "on")
            tok_on = len(toks)
            evs_off, mts_off, ok_off = rec_run(None, "off")
            state.RBUDGET_CTX = 16384
            evs_big, mts_big, ok_big = rec_run(8192, "big", BIG)
            sent_big, tok_big = list(sent), len(toks)
            state.RBUDGET_GLOBAL, state.RBUDGET_CTX = False, 32768
            rq_on = [e for e in evs_on if e["ev"] == "request"]
            rq_off = [e for e in evs_off if e["ev"] == "request"]
            rq_big = [e for e in evs_big if e["ev"] == "request"]
            chk("rbudget.record.sent", mts_on == [8292, 8292, 12192, 12192, 300] and mts_off == [100, 100, 4000, 4000, 300], f"recorded run: sent {mts_on} / off {mts_off}")
            chk("rbudget.record.fields", [(e["max_tokens"], e.get("max_tokens_sent"), e.get("reasoning_budget_sent")) for e in rq_on]
                == [(100, 8292, 8192), (100, 8292, 8192), (4000, 12192, 8192), (4000, 12192, 8192), (300, None, None)] and tok_on == 0,
                f"recorded run: max_tokens the test's, max_tokens_sent when it differs, reasoning_budget_sent: {[(e['max_tokens'], e.get('max_tokens_sent')) for e in rq_on]}")
            chk("rbudget.record.off", not any("max_tokens_sent" in e or "reasoning_budget_sent" in e for e in evs_off) and ok_on and ok_off and ok_big,
                "global off: no max_tokens_sent or reasoning_budget_sent; the recorder's ev left as it was")
            chk("rbudget.record.long", len(rq_big) == 5 and tok_big == 4 and [(e.get("max_tokens_sent") or e["max_tokens"], e.get("reasoning_budget_sent")) for e in rq_big]
                == [(b["max_tokens"], b.get("reasoning_budget_tokens")) for b in sent_big] and all(isinstance(e.get("reasoning_budget_sent"), int) for e in rq_big[:4]),
                f"a recorded long run: one /tokenize a request ({tok_big} for 4), the recorded values are the ones sent: "
                f"{[(e.get('max_tokens_sent'), e.get('reasoning_budget_sent')) for e in rq_big]} {[(b['max_tokens'], b.get('reasoning_budget_tokens')) for b in sent_big]}")
            strip = lambda evs: [{k: v for k, v in e.items() if k not in ("t", "wall_s", "max_tokens_sent", "reasoning_budget_sent", "held_s", "seconds")} for e in evs]
            chk("rbudget.record.same", [e["id"] for e in rq_on] == list(range(1, 6)) and strip(evs_on) == strip(evs_off),
                f"recorded run: no extra request; ids, labels and every event as with the global off: {[e.get('label') for e in rq_on]}")
            for r in recs:
                try:
                    r.f and r.f.close()
                except Exception:
                    pass
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_rbudget_hard():
    """4b) the real test_hard near a full context: no request past the context, early turns get the whole 8192."""
    fails = []
    def chk(a, b, c=None):
        _CHECKS[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as d:
            # the monolith left CONTINUE and FINAL_REASK set by the recording run; test_hard saw that state
            state.RBUDGET = 8192
            state.CONTINUE, state.FINAL_REASK = True, 1
            hsent = []
            def own_est(body):
                keep, bf._http_once = bf._http_once, (lambda m, p, b, t, box=None: {"tokens": [0] * (len(b["content"]) // 3)})
                try:
                    return bf._rbudget_prompt(body)
                finally:
                    bf._http_once = keep
            def hstub(method, path, body, timeout, box=None):
                if path == "/tokenize":
                    return {"tokens": [0] * (len(body["content"]) // 3)}
                b = json.loads(json.dumps(body))
                hsent.append(b)
                t = 1 + sum(1 for m in b["messages"] if m.get("role") == "assistant")
                msg = ({"content": json.dumps(scenario_hard.REF_ANSWER)} if not b.get("tools") else
                       {"content": f"Note {t}", "tool_calls": [{"id": f"t{t}", "type": "function", "function": {"name": "read_log",
                        "arguments": json.dumps({"host": "proxy01", "name": "access.log", "start_line": 1 + 100 * ((t - 1) % 4)})}}]})
                return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": own_est(b), "completion_tokens": 20}}
            bf._http_once, bf.RESULTS, bf.KEYS.module = hstub, d, "hard"
            state.RBUDGET_GLOBAL, state.RBUDGET_ADD = True, 8192
            for hctx in (32768, 16384):
                del hsent[:]
                state.RBUDGET_CTX = hctx
                with contextlib.redirect_stdout(io.StringIO()):
                    hout = bf.test_hard(hctx, False, "20260101-000000", "m", 1)
                rows = [(own_est(b), b["max_tokens"], b.get("reasoning_budget_tokens")) for b in hsent]
                chk("rbudget.hard.compacts", len(rows) > 20 and hout.get("hard_compactions", 0) > 0 and not hout.get("hard_overflow"), f"hard at {hctx}: a long run that compacts: {len(rows)} requests")
                chk("rbudget.hard.fit", not [r for r in rows if r[0] + r[1] > hctx], f"hard at {hctx}: no request asks for prompt + max_tokens beyond the context: {[r for r in rows if r[0] + r[1] > hctx][:3]}")
                chk("rbudget.hard.limits", all(isinstance(r[2], int) and r[2] >= 1024 and r[1] in (3000 + r[2], 3000, bf.HARD_FORCE_TOKENS + r[2], bf.HARD_FORCE_TOKENS) for r in rows),
                    f"hard at {hctx}: every limit at least min(8192, 1024), max_tokens the test's + the limit or its own: {rows[-3:]}")
                chk("rbudget.hard.early", rows[0][2] == 8192 and rows[0][1] == 11192 and (hctx == 16384 or rows[3][2] == 8192), f"hard at {hctx}: the early turns get the whole 8192: {rows[:4]}")
                chk("rbudget.hard.shrink", hctx == 32768 or any(1024 < r[2] < 8192 for r in rows) and any(r[2] == 1024 and r[1] == 3000 for r in rows),
                    f"hard at {hctx}: the limit shrinks, and near a full context it is 1024 on max_tokens 3000: {sorted(set(r[2] for r in rows))[:6]}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_rbudget_rows():
    """5) row fields, HIST_COLS, run_settings: a local and a remote run through run_one."""
    fails = []
    def chk(a, b, c=None):
        _CHECKS[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as d:
            cfg, e_has, _e_two, _e_none, _e_pin, e_rem, _e_zero, _e_zeq, _e_eq, _e_bare, _e_bare2 = _models(d)
            # incoming state at this point in the monolith: global off, budget 8192, context 32768, nothing added
            state.RBUDGET, state.RBUDGET_GLOBAL, state.RBUDGET_CTX = 8192, False, 32768
            state.CONTINUE, state.FINAL_REASK = True, 1
            state.RBUDGET_ADD = bf.budget_add(cfg, e_has)
            bf.RESULTS = d
            _chat_rig()
            bf.KEYS.module = "hard"
            g = _engine.bf_globals()
            sk = ("port_in_use", "vram_used_mib", "free_ram_gb", "total_ram_gb", "top_ram_procs", "vm_ram_mb", "start_server", "wait_ready", "stop_server", "_module_table")
            g0 = {k: g[k] for k in sk}
            snap = (state.RECORD, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.TEMP_SET, state.FINAL_REASK,
                    state.RBUDGET_GLOBAL, state.RBUDGET, state.RBUDGET_ADD, state.RBUDGET_CTX, state.RBUDGET_RUN, state.RBUDGET_FORK,
                    state.REMOTE, state.REC, state.FORK, bf.KEYS.module)
            open(e_has["path"], "a").close()
            class _P:
                def poll(self):
                    return None
            def table_of(cfg_, ctx, guard, stamp_, name, rep, store):
                return {m: (lambda: {}) for m in bf.MODULES}
            want_args, want_b = bf.launch_args(cfg, e_has, 4096), bf.effective_budget(cfg, e_has)
            g.update(port_in_use=lambda: False, vram_used_mib=lambda: 1000, free_ram_gb=lambda: 10.0, total_ram_gb=lambda: 32.0,
                     top_ram_procs=lambda n=5: [], vm_ram_mb=lambda: None, start_server=lambda cfg_, mcfg, ctx, logpath: (_P(), None),
                     wait_ready=lambda proc, timeout_s, logpath: (1.0, None), stop_server=lambda proc, log: None, _module_table=table_of, RECORD=True)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    lrow = bf.run_one(cfg, "localm", e_has, 4096, "20260101-000012", ["tools"], 1)
                    rrow = bf.run_one(cfg, "remotem", e_rem, 4096, "20260101-000013", ["tools"], 1)
                with open(os.path.join(d, lrow["live_file"]), encoding="utf-8") as f:
                    lrs = json.loads(f.readline())
            finally:
                g.update(g0)
                (state.RECORD, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.TEMP_SET, state.FINAL_REASK,
                 state.RBUDGET_GLOBAL, state.RBUDGET, state.RBUDGET_ADD, state.RBUDGET_CTX, state.RBUDGET_RUN, state.RBUDGET_FORK,
                 state.REMOTE, state.REC, state.FORK, bf.KEYS.module) = snap
            chk("rbudget.rows.run", lrow.get("reasoning_budget") == want_b[0] and lrow.get("reasoning_budget_source") == want_b[1]
                and "reasoning_budget" not in rrow and "reasoning_budget_source" not in rrow
                and lrs.get("server_args") == want_args and {"reasoning_budget", "reasoning_budget_source"} <= set(bf.HIST_COLS),
                "run_one: the row fields for a local model only; HIST_COLS; run_start.server_args = launch_args")
            state.RBUDGET_RUN = {"reasoning_budget_global": True, "reasoning_budget": 8192, "reasoning_budget_source": "global"}
            st = bf.run_settings(False, 1)
            chk("rbudget.rows.settings", {k: st.get(k) for k in state.RBUDGET_RUN} == state.RBUDGET_RUN, f"run_settings carries the budget: {st}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_rbudget_forks():
    """6) forks: the parent's values; a parent without them runs with the entry's own budget and nothing added."""
    fails = []
    def chk(a, b, c=None):
        _CHECKS[0] += 1
        _engine.record(fails, a, b, c)
    try:
        import forkplay
        with fixture() as d:
            cfg, e_has, _e_two, _e_none, e_pin, _e_rem, e_zero, _e_zeq, _e_eq, _e_bare, _e_bare2 = _models(d)
            sent, replies, toks, _tokfail, _reply, _stub, MSGS, _HF, _BAD, _GOOD, BIG, rbt = _chat_rig()
            def ask(module, mt=100, rs=(), msgs=None, **kw):
                body, got = _ask_body(sent, replies, toks, MSGS, module, mt, rs, msgs, kw)
                chk("rbudget.forks.body", body["max_tokens"] == mt and "reasoning_budget_tokens" not in body, f"{module}: the caller's body is not changed")
                return got
            sp = os.path.join(d, "settings.json")
            dflt = bf.build_parser().parse_args([])
            fa, fb_, fc, fd = (bf.build_parser().parse_args([]) for _ in range(4))
            forkplay.take_settings(fa, {"reasoning_budget_global": True, "reasoning_budget": 4096, "reasoning_budget_source": "global", "repeat": 1}, "hard", dflt)
            forkplay.take_settings(fb_, {"reasoning_budget_global": True, "reasoning_budget": 1024, "reasoning_budget_source": "entry"}, "hard", dflt)
            forkplay.take_settings(fc, {"reasoning_budget_global": False, "reasoning_budget": None, "reasoning_budget_source": "entry"}, "hard", dflt)
            forkplay.take_settings(fd, {"seed_offset": 0, "repeat": 1}, "hard", dflt)
            chk("rbudget.forks.take", fa.fork_rbudget == {"reasoning_budget_global": True, "reasoning_budget": 4096, "reasoning_budget_source": "global"}
                and fc.fork_rbudget == {"reasoning_budget_global": False, "reasoning_budget_source": "entry"} and getattr(fd, "fork_rbudget", None) is None
                and set(forkplay.RBUDGET_KEYS) <= set(forkplay.SETTINGS), f"take_settings: a.fork_rbudget = the parent's recorded keys: {fa.fork_rbudget} {fc.fork_rbudget}")
            with open(sp, "w", encoding="utf-8") as f:
                f.write('{"reasoning_budget_global": true, "reasoning_budget": 2048}')
            res, effs, old = [], [], None
            with contextlib.redirect_stdout(io.StringIO()):
                for parent in (fa.fork_rbudget, fb_.fork_rbudget, fc.fork_rbudget, {}, {"reasoning_budget_global": True, "reasoning_budget": "x", "reasoning_budget_source": "global"}, None):
                    bf.rbudget_setup(sp, parent=parent)
                    res.append((state.RBUDGET_GLOBAL, state.RBUDGET, bf.launch_args(cfg, e_has, 4096)[2], bf.budget_add(cfg, e_has), bf.budget_add(cfg, e_pin)))
                    effs.append((bf.effective_budget(cfg, e_has), bf.effective_budget(cfg, e_pin), bf.launch_args(cfg, e_pin, 4096)[2], bf.launch_args(cfg, e_zero, 4096)[2]))
                    if parent == {}:        # c) a parent recorded before the global budget: no per-request field at all
                        state.RBUDGET_ADD = bf.budget_add(cfg, e_has)
                        old = (ask("hard")[0], rbt(), ask("hard", msgs=BIG)[0], rbt(), len(toks))
            chk("rbudget.forks.parent", res == [(True, 4096, "4096", 4096, 4096), (True, 2048, "1024", 1024, 1024), (False, 2048, "1024", None, None), (False, 2048, "1024", None, None),
                        (False, 2048, "1024", None, None), (True, 2048, "2048", 2048, 1024)],
                f"rbudget_setup: a fork's parent beats settings.json and the pin; a parent without the keys = the entry's own, no per-request field: {res}")
            chk("rbudget.forks.source", effs[:2] == [((4096, "global"), (4096, "global"), "4096", "4096"), ((1024, "entry"), (1024, "entry"), "1024", "1024")]
                and effs[5] == ((2048, "global"), (1024, "entry"), "1024", "0"),
                f"c) a fork uses its parent's recorded budget and source whatever the entry's pin (or own 0) is today: {effs}")
            chk("rbudget.forks.nokeys", old == ([100], [None], [100], [None], 0), f"c) a fork of a parent without the keys: max_tokens the test's own, no reasoning_budget_tokens: {old}")
            chk("rbudget.forks.clear", state.RBUDGET_FORK is None, "rbudget_setup without a parent clears the fork's budget")
            rb_parent = {"reasoning_budget_global": True, "reasoning_budget": 4096, "reasoning_budget_source": "global"}
            got_rb = main_setup_parents(fork_rbudget=rb_parent)
            recorded_none = main_setup_parents()
            no_fork = main_setup_parents(fork=False)
            chk("rbudget.forks.main", got_rb["rbudget"] is rb_parent and recorded_none["rbudget"] == {} and no_fork["rbudget"] is None,
                "main: a fork without recorded keys passes {}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_rbudget_fp():
    """7) config_fp unchanged by the budget, and the fingerprints and a whole run against _RBUDGET_BASE."""
    fails = []
    def chk(a, b, c=None):
        _CHECKS[0] += 1
        _engine.record(fails, a, b, c)
    try:
        with fixture() as d:
            cfg, e_has, _e_two, e_none, e_pin, e_rem, _e_zero, _e_zeq, _e_eq, _e_bare, _e_bare2 = _models(d)
            state.RBUDGET_GLOBAL, state.RBUDGET = False, bf.RBUDGET_DEFAULT
            # 7) config_fp: no key, no change (in process: on, off, another value, a pin; and the fingerprints against _RBUDGET_BASE)
            fps = []
            for g, v in ((True, 8192), (False, 8192), (True, 1024), (True, -1)):
                state.RBUDGET_GLOBAL, state.RBUDGET = g, v
                fps.append([bf.config_fp(cfg, e, 4096) for e in (e_has, e_none, e_rem)] + [bf.config_fp(cfg, e_pin, 4096)])
            state.RBUDGET_GLOBAL, state.RBUDGET = False, bf.RBUDGET_DEFAULT
            chk("rbudget.fp.same", all(x == fps[0] for x in fps) and fps[0][3] == fps[0][0] and "RBUDGET" not in inspect.getsource(bf.config_fp),
                "config_fp: the same with the global on, off, at 1024 and -1, and with a pin")
            b0 = os.path.join(d, "base")
            b0 = old_tree(_RBUDGET_BASE, b0, chk, "thinking budget")
            if b0:
                outs = []
                for src_dir, g, v in ((b0, "off", 8192), (bf.HERE, "on", 8192), (bf.HERE, "off", 8192), (bf.HERE, "on", 2048)):
                    p = subprocess.run([sys.executable, "-c", _RBUDGET_FP_SCRIPT, src_dir, g, str(v)], capture_output=True, text=True, encoding="utf-8", timeout=300)
                    outs.append(json.loads(p.stdout.strip().splitlines()[-1]) if p.returncode == 0 and p.stdout.strip() else {"error": p.stderr[-800:]})
                chk("rbudget.fp.script", not any("error" in o for o in outs), f"fingerprint script: {[o.get('error') for o in outs]}")
                base, cur = outs[0].get("modules") or {}, [o.get("modules") or {} for o in outs[1:]]
                chk("rbudget.fp.modules", len(base) == len(bf.MODULES) - 1 - len(bf.qset_test.SETS) and all(m == cur[0] for m in cur)
                    and set(cur[0]) == set(base) | {"reasonloop", *bf.qset_test.SETS} and all(cur[0][m] == base[m] for m in base)
                    and len(cur[0]) == len(bf.MODULES),
                    f"every module fingerprint as at {_RBUDGET_BASE} with the global on, off and at 2048")
                chk("rbudget.fp.config", outs[0].get("config") and all(o.get("config") == outs[0]["config"] for o in outs[1:]),
                    f"the example entries' config_fp as at {_RBUDGET_BASE} with the global on, off and at 2048")
                # 8) a whole run (run_one, stub server and http) with the global off is identical to develop; on, only the budget differs
                def untime(v, drop=()):
                    if isinstance(v, dict):
                        return {k: untime(x, drop) for k, x in v.items() if k not in ("t", "time", "seconds") and not k.endswith("_s") and k not in drop}
                    if isinstance(v, list):
                        return [untime(x, drop) for x in v]
                    return v
                runs, tdir = [], os.path.join(d, "cmp")
                for src_dir, mode in ((b0, "off"), (bf.HERE, "off"), (bf.HERE, "on")):
                    shutil.rmtree(tdir, ignore_errors=True)
                    p = subprocess.run([sys.executable, "-c", _RBUDGET_DEV_SCRIPT, src_dir, tdir, mode], capture_output=True, text=True, encoding="utf-8", timeout=300)
                    runs.append(_pf_strip(untime(json.loads(p.stdout.strip().splitlines()[-1]))) if p.returncode == 0 and p.stdout.strip() else {"error": p.stderr[-800:]})
                o0, o1, o2 = runs
                chk("rbudget.fp.run", not any("error" in o for o in runs), f"develop run script: {[o.get('error') for o in runs]}")
                new = tuple(state.RBUDGET_RUN)
                nb = lambda o: untime(o, new)
                chk("rbudget.fp.sentoff", o0.get("sent") and o0.get("sent") == o1.get("sent"), "global off: request bodies identical to develop")
                chk("rbudget.fp.launchoff", o0.get("launched") and o0.get("launched") == o1.get("launched") and "1024" in o1["launched"][0], f"global off: launch command identical to develop: {o1.get('launched')}")
                r0, r1 = nb(o0).get("row") or {}, nb(o1).get("row") or {}
                chk("rbudget.fp.rowoff", r0 and r0 == r1, f"global off: row identical to develop apart from the new fields: {sorted(k for k in set(r0) | set(r1) if r0.get(k) != r1.get(k))}")
                chk("rbudget.fp.rowfields", (o1.get("row") or {}).get("reasoning_budget") == 1024 and o1["row"].get("reasoning_budget_source") == "entry", f"global off: row fields 1024, entry: {o1.get('row', {}).get('reasoning_budget')}")
                e0, e1 = _logfix_strip(nb(o0).get("events") or [], nb(o1).get("events") or [])     # (and the recording-events contract's additions)
                chk("rbudget.fp.recoff", e0 and e0 == e1, f"global off: recording identical to develop apart from run_start settings' new keys: {[(x, y) for x, y in zip(e0, e1) if x != y][:1]}")
                row2 = o2.get("row") or {}
                l2 = (o2.get("launched") or [[]])[0]
                rs2 = next((e for e in o2.get("events") or [] if e.get("ev") == "run_start"), {})
                chk("rbudget.fp.rowon", row2.get("reasoning_budget") == 8192 and row2.get("reasoning_budget_source") == "global" and row2.get("config_fp") == (o0.get("row") or {}).get("config_fp")
                    and {k: (rs2.get("settings") or {}).get(k) for k in new} == {"reasoning_budget_global": True, "reasoning_budget": 8192, "reasoning_budget_source": "global"},
                    f"global on: row 8192 global, run_start settings, config_fp as at develop: {row2.get('reasoning_budget')} {rs2.get('settings')}")
                want = list(o0["launched"][0])
                want[max(i for i, x in enumerate(want) if x == "--reasoning-budget") + 1] = "8192"
                chk("rbudget.fp.launchon", l2 and l2 == want and rs2.get("server_args") == l2[3:-4],
                    f"global on: launched with 8192; run_start.server_args is what was launched: {l2}")
                s0, s2 = o0.get("sent") or [], o2.get("sent") or []
                chk("rbudget.fp.notokens", o1.get("sent") and not any("reasoning_budget_tokens" in b for b in o1["sent"]), "global off: no reasoning_budget_tokens in any body")
                def limit_ok(b0_, b2):      # the run is at ctx 4096: the limit shrinks to the room, or 1024 with max_tokens the test's own
                    lim, mt = b2.get("reasoning_budget_tokens"), b0_["max_tokens"]
                    return (isinstance(lim, int) and 1024 <= lim <= 8192 and b2["max_tokens"] in (mt + lim, mt) and (b2["max_tokens"] == mt + lim or lim == 1024)
                            and {k: v for k, v in b2.items() if k != "reasoning_budget_tokens"} == dict(b0_, max_tokens=b2["max_tokens"]))
                def est4(b):                # the prompt estimate with the run script's tokenizer (4 characters a token)
                    keep, bf._http_once = bf._http_once, (lambda m, p, body, t, box=None: {"tokens": [0] * (len(body["content"]) // 4)})
                    try:
                        return bf._rbudget_prompt(b)
                    finally:
                        bf._http_once = keep
                chk("rbudget.fp.limits", len(s2) == len(s0) and all(limit_ok(b0_, b2) for b0_, b2 in zip(s0, s2))
                    and all(est4(b) + b["max_tokens"] <= 4096 - 512 for b0_, b in zip(s0, s2) if b["max_tokens"] != b0_["max_tokens"]),
                    f"global on: every request as at develop with a thinking limit, max_tokens raised only by a limit that fits ctx 4096: "
                    f"{[(b['max_tokens'], b.get('reasoning_budget_tokens'), est4(b)) for b in s2]}")
                rq2 = [e for e in o2.get("events") or [] if e.get("ev") == "request"]
                chk("rbudget.fp.recon", rq2 and len(rq2) == len(s2) and all((e.get("max_tokens_sent") or e.get("max_tokens"), e.get("reasoning_budget_sent")) == (b["max_tokens"], b["reasoning_budget_tokens"])
                                                        and e.get("max_tokens_sent") != e.get("max_tokens") for e, b in zip(rq2, s2))
                    and _logfix_strip([], nb(dict(o2, events=[{k: v for k, v in e.items() if k not in ("max_tokens_sent", "reasoning_budget_sent", "server_args")}
                                                              for e in o2.get("events") or []]))["events"])[1]
                    == [{k: v for k, v in e.items() if k != "server_args"} for e in e0],
                    "global on: the recording as at develop apart from max_tokens_sent, reasoning_budget_sent, server_args and the settings keys")
                cp1, cp2 = ([e for e in o.get("events") or [] if e.get("ev") in ("compact", "forced_final")] for o in (o1, o2))
                chk("rbudget.fp.compact", cp1 and cp1 == cp2 and {e["ev"] for e in cp1} == {"compact", "forced_final"},
                    f"global on: compact and forced_final events as with the global off (the request wrapper passes them through): {len(cp1)} {len(cp2)}")
                chk("rbudget.fp.rowsame", nb(o2).get("row") == r0, f"global on: the row as at develop apart from the new fields: {sorted(k for k in set(r0) | set(nb(o2).get('row') or {}) if r0.get(k) != (nb(o2).get('row') or {}).get(k))}")
    except Exception as e:
        _raised(fails, e)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_rbudget", [selftest_rbudget]))
