"""Engine self-tests: model profile, remote endpoint request path and run flow, --send-reasoning (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import contextlib
import csv
import glob
import http.server
import inspect
import io
import json
import os
import recorder
import sast_cases
import scan_test
import shutil
import sys
import tempfile
import threading
import traceback
import viz
from _engine_helpers import _rbudget_restore, _rbudget_save

_REMOTE_ENV = "LLMBENCH_SELFTEST_REMOTE_KEY"
_REMOTE_KEY = "sk-selftest-NOT-A-REAL-KEY-91f3"
_RUN_KEY = "sk-selftest-NOT-A-REAL-KEY-run-7c2e"


@contextlib.contextmanager
def _patched_env(name, value):
    """Set one environment variable for the body and restore it, including after an exception."""
    saved = os.environ.get(name)
    try:
        os.environ[name] = value
        yield
    finally:
        if saved is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = saved


def _scrubbed(fails, key):
    return [f.replace(key, "<KEY>") for f in fails]


def _caught(fails, key, e, label):
    fails.append(f"{label}: {str(e).replace(key, '<KEY>')!r}")


def _profile_models(d):
    cfg = {"llama_server": os.path.join(d, "srv.exe"), "base_args": ["-ngl", "auto"], "prefill_fractions": [0.25],
           "models": {"plain": {"path": os.path.join(d, "m.gguf"), "args": ["--x", "1"], "ctx": [4096]},
                      "prof": {"path": os.path.join(d, "m.gguf"), "args": ["--x", "1"], "ctx": [4096],
                               "sampling": {"temperature": 0.7, "top_p": 0.8, "top_k": 20.0}, "system_prefix": "You are Q."}}}
    plain, prof = cfg["models"]["plain"], cfg["models"]["prof"]

    def old_fp(mc, temperature, seed, **more):      # the fingerprint exactly as it was computed before profiles existed (more: keys added after it)
        return bf._fp({"model": bf._file_sig(mc["path"]), "mmproj": bf._file_sig(mc.get("mmproj")), "args": bf.server_args(cfg, mc, 4096),
                    "server": (bf._file_sig(cfg.get("llama_server")) or [None])[1:], "temperature": float(temperature),
                    "seed": seed if temperature > 0 else None, **more})
    return cfg, plain, prof, old_fp


@contextlib.contextmanager
def profile_fixture():
    """Temp dir and the sampling globals selftest_profile saves, restored on the way out."""
    d = tempfile.mkdtemp(prefix="profile-selftest-")
    saved_rb = _rbudget_save()
    try:
        with _engine.patched(state, CLI_SAMPLING={}, NO_PROFILE=False, SAMPLING_EXTRA=state.SAMPLING_EXTRA,
                             SYSTEM_PREFIX=state.SYSTEM_PREFIX, TEMPERATURE=state.TEMPERATURE, SAMPLING_SEED=42,
                             REC=recorder.NullRecorder(), RECORD=state.RECORD):
            with _engine.patched(bf, RESULTS=bf.RESULTS, _http_once=bf._http_once):
                yield d
    finally:
        _rbudget_restore(saved_rb)
        shutil.rmtree(d, ignore_errors=True)


def _local_want(msgs):
    return {"messages": msgs, "temperature": 0.0, "seed": 42, "stream": False, "max_tokens": 50, "cache_prompt": False}


def _arm_remote(port, env):
    state.SAMPLING_EXTRA = {"top_p": 0.9, "top_k": 20, "min_p": 0.05, "repeat_penalty": 1.1, "presence_penalty": 0.5, "frequency_penalty": 0.0}
    bf.set_remote({"endpoint": f"http://127.0.0.1:{port}/api/v9/", "api_model": "m-test", "api_key_env": env,
                   "max_tokens_field": "max_completion_tokens", "drop_fields": ["seed"]})


@contextlib.contextmanager
def remote_fixture():
    """Stub server on an ephemeral 127.0.0.1 port, the fake key, and the request-path globals, restored on the way out."""
    env, key = _REMOTE_ENV, _REMOTE_KEY
    seen, queue, slept, probs = [], [], [], []
    ok = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, raw))
            status, hdrs, out = queue.pop(0) if queue else (200, {}, ok)
            data = json.dumps(out).encode() if not isinstance(out, str) else out.encode()
            self.send_response(status)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]

    class Rec(recorder.NullRecorder):
        def problem(self, kind, text=""):
            probs.append(f"{kind} {text}")
            return 0

    saved_remote = state.REMOTE
    try:
        with _engine.patched(bf, BASE=f"http://127.0.0.1:{port}", REMOTE_SLEEP=slept.append):
            with _engine.patched(state, TEMPERATURE=0.0, SAMPLING_EXTRA={}, SYSTEM_PREFIX="", SAMPLING_SEED=42,
                                 SEND_REASONING=False, REC=Rec(), REMOTE=saved_remote,
                                 CLI_SAMPLING=state.CLI_SAMPLING, NO_PROFILE=state.NO_PROFILE,
                                 TEMP_SET=state.TEMP_SET, FINAL_REASK=state.FINAL_REASK):
                with _patched_env(env, key):
                    yield {"seen": seen, "queue": queue, "slept": slept, "probs": probs, "ok": ok,
                           "port": port, "env": env, "key": key, "msgs": [{"role": "user", "content": "hi"}]}
    finally:
        bf.set_remote(None)
        state.REMOTE = saved_remote
        srv.shutdown()
        srv.server_close()


class _Reached(Exception):
    pass


def _reached(*a, **k):
    raise _Reached()


def _run_main(argv):
    sys.argv = ["bench_fit.py"] + argv
    buf, code = io.StringIO(), None
    try:
        with contextlib.redirect_stdout(buf):
            bf.main()
    except SystemExit as e:
        code = 0 if e.code is None else e.code
    except _Reached:
        code = "reached"
    return code, buf.getvalue()


def _spy(hw, nm, ret=None):
    def f(*a, **k):
        hw.append(nm)
        return ret
    return f


def _remote_world(d, port, env):
    model, exe = os.path.join(d, "m.gguf"), os.path.join(d, "srv.exe")
    for p in (model, exe):
        with open(p, "wb") as f:
            f.write(b"x" * 100)
    lcfg = {"llama_server": exe, "base_args": ["-ngl", "auto"], "prefill_fractions": [0.25]}
    lm = {"path": model, "args": ["--x", "1"], "ctx": [4096]}
    rm = {"endpoint": f"http://127.0.0.1:{port}/v1x", "api_model": "m-run", "api_key_env": env, "ctx": [4096],
          "max_tokens_field": "max_completion_tokens", "drop_fields": ["seed"]}
    cfg = dict(lcfg, models={"rm": rm, "pub": {"endpoint": "https://api.example.com/v1", "api_model": "m-pub", "api_key_env": env, "ctx": [4096]},
                             "both": dict(rm, path=model), "loc": lm})
    cfgp = os.path.join(d, "models.json")
    with open(cfgp, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    common = ["--config", cfgp, "--tests", "gen,tools", "--rerun", "always", "--viz", "off", "--no-keys"]
    return lcfg, lm, rm, cfg, cfgp, common


def _run_start_of(path):
    evs = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()] if os.path.isfile(path) else []
    return next((e for e in evs if e.get("ev") == "run_start"), {})


@contextlib.contextmanager
def remote_run_fixture():
    """Stub server, temp results dir, fake key, and the name set selftest_remote_run saves, restored on the way out."""
    env, key = _REMOTE_ENV, _RUN_KEY
    seen, hw = [], []
    reply = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 20}}

    class H(http.server.BaseHTTPRequestHandler):
        def _any(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.command, self.path, raw))
            data = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_GET = do_POST = _any

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    saved_stamps = list(bf.RUN_STAMPS)
    saved_remote = state.REMOTE
    tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    try:
        d = tmp.name
        spies = {nm: _spy(hw, nm) for nm in ("start_server", "wait_ready", "stop_server", "port_in_use", "vram_used_mib", "free_ram_gb", "total_ram_gb")}
        with _engine.patched(state, RECORD=state.RECORD, R=viz.NullReporter(), REC=state.REC, REMOTE=saved_remote,
                             TEMPERATURE=state.TEMPERATURE, SAMPLING_EXTRA={}, SYSTEM_PREFIX="",
                             SAMPLING_SEED=state.SAMPLING_SEED, SEND_REASONING=False, CLI_SAMPLING={}, NO_PROFILE=False,
                             TEMP_SET=state.TEMP_SET, SCANPLUS_LEVELS=state.SCANPLUS_LEVELS, SCANPLUS_GUARD=state.SCANPLUS_GUARD,
                             JUICE_TARGET=state.JUICE_TARGET, JUICE_TURNS=state.JUICE_TURNS, JUICE_ALLOW_PUBLIC=state.JUICE_ALLOW_PUBLIC,
                             CURRENT_ROW=state.CURRENT_ROW, RBUDGET_GLOBAL=state.RBUDGET_GLOBAL, RBUDGET=state.RBUDGET,
                             RBUDGET_FORK=state.RBUDGET_FORK, RBUDGET_ADD=state.RBUDGET_ADD, RBUDGET_CTX=state.RBUDGET_CTX,
                             RBUDGET_RUN=state.RBUDGET_RUN):
            with _engine.patched(bf, BASE=f"http://127.0.0.1:{port}", RESULTS=os.path.join(d, "results"), CALLS_ON=True,
                                 run_one=bf.run_one, **spies):
                with _engine.patched(bf.KEYS, source=bf.KEYS.source):
                    with _engine.patched(scan_test, POLL=scan_test.POLL):
                        with _engine.patched(sys, argv=list(sys.argv)):
                            with _patched_env(env, key):
                                yield {"d": d, "port": port, "seen": seen, "hw": hw, "key": key, "env": env}
    finally:
        bf.set_remote(None)
        state.REMOTE = saved_remote
        bf.RUN_STAMPS[:] = saved_stamps
        srv.shutdown()
        srv.server_close()
        tmp.cleanup()


def _reset_reasoning():
    bf._REASONING.update(module=None, n=0, first=None, turns={})


def _reason_bits(sent, replies):
    tc = lambda i, name="list_hosts", args="{}": {"id": i, "type": "function", "function": {"name": name, "arguments": args}}

    def rep(content="", reasoning=None, calls=None):
        return {"choices": [{"message": dict({"content": content}, **({"reasoning_content": reasoning} if reasoning is not None else {}),
                                           **({"tool_calls": calls} if calls else {})), "finish_reason": "stop"}]}

    def turn(msgs, reply):          # what test_agent / test_hard do with a response: content and tool calls only
        replies.append(reply)
        m = bf.msg_of(bf.chat(msgs, 100, tools=bf.TOOLS))
        am = {"role": "assistant", "content": m.get("content") or ""}
        if m.get("tool_calls"):
            am["tool_calls"] = m["tool_calls"]
        msgs.append(am)
        for c in m.get("tool_calls") or []:
            msgs.append({"role": "tool", "tool_call_id": c["id"], "content": "result"})

    def convo():
        msgs = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
        turn(msgs, rep("", "think-1", [tc("a1")]))
        turn(msgs, rep("", "think-2", [tc("a2", "list_logs", '{"host": "web01"}')]))
        turn(msgs, rep("partial", None, [tc("a3")]))            # a turn without reasoning
        turn(msgs, rep("", "think-4", [tc("a4"), tc("a5")]))
        turn(msgs, rep('{"done": true}', "think-5"))
        return msgs

    def asst(body):
        return [(m.get("reasoning_content"), m.get("content")) for m in body["messages"] if m["role"] == "assistant"]
    return tc, rep, turn, convo, asst


def _reasoning_cfg(d):
    cfg = {"llama_server": os.path.join(d, "srv.exe"), "base_args": ["-ngl", "auto"], "prefill_fractions": [0.25],
           "models": {"m": {"path": os.path.join(d, "m.gguf"), "args": [], "ctx": [4096]}}}
    mc = cfg["models"]["m"]
    old = bf._fp({"model": bf._file_sig(mc["path"]), "mmproj": None, "args": bf.server_args(cfg, mc, 4096),
                  "server": (bf._file_sig(cfg.get("llama_server")) or [None])[1:], "temperature": 0.0, "seed": None})
    return cfg, mc, old


@contextlib.contextmanager
def reasoning_fixture():
    """Temp dir, scripted chat stub, and the --send-reasoning globals, with _REASONING cleared on the way in and out."""
    d = tempfile.mkdtemp(prefix="reasoning-selftest-")
    saved_rb = _rbudget_save()
    sent, replies = [], []
    _reset_reasoning()
    try:
        with _engine.patched(state, SEND_REASONING=False, TEMPERATURE=0.0, SAMPLING_EXTRA={}, SYSTEM_PREFIX="",
                             SAMPLING_SEED=42, REC=recorder.NullRecorder(), RECORD=state.RECORD, CLI_SAMPLING={},
                             NO_PROFILE=False, FORCE_JSON=state.FORCE_JSON):
            with _engine.patched(bf, RESULTS=bf.RESULTS,
                                 _http_once=lambda method, path, body, timeout, box=None: sent.append(json.loads(json.dumps(body))) or replies.pop(0)):
                with _engine.patched(bf.KEYS, module=bf.KEYS.module):
                    yield d, sent, replies
    finally:
        _rbudget_restore(saved_rb)
        _reset_reasoning()
        shutil.rmtree(d, ignore_errors=True)


def selftest_profile():
    """Per-model profile: precedence, unchanged fingerprint and request body without one, prefix on a copy, row and run_start fields."""
    fails = []
    for fn in (selftest_profile_fingerprint, selftest_profile_validation, selftest_profile_request, selftest_profile_row, selftest_profile_parallel_tools):
        fails.extend(fn())
    return fails


def selftest_profile_fingerprint():
    """config_fp with and without a profile, flags, and --no-profile."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with profile_fixture() as d:
            cfg, plain, prof, old_fp = _profile_models(d)
            # fingerprint
            chk("profile.fingerprint.plain", bf.config_fp(cfg, plain, 4096) == old_fp(plain, 0.0, 42), "no profile, no flags: config_fp identical to the earlier formula")
            state.CLI_SAMPLING = {"temperature": 0.6}
            chk("profile.fingerprint.temp", bf.config_fp(cfg, plain, 4096) == old_fp(plain, 0.6, 42), "--temp only: config_fp identical to the earlier formula")
            chk("profile.fingerprint.flag", bf.profile_of(prof)[0]["temperature"] == 0.6 and bf.profile_of(prof)[0]["top_p"] == 0.8, "flag beats profile, per value")
            state.CLI_SAMPLING = {}
            fp_prof = bf.config_fp(cfg, prof, 4096)
            chk("profile.fingerprint.changes", fp_prof not in (old_fp(prof, 0.7, 42), old_fp(plain, 0.0, 42)), "profile changes config_fp")
            eff, prefix, used = bf.profile_of(prof)
            chk("profile.fingerprint.values", eff == {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": None, "repeat_penalty": None, "presence_penalty": None, "frequency_penalty": None}
                and isinstance(eff["top_k"], int) and prefix == "You are Q." and used, f"profile_of: profile values, others unset: {eff}")
            chk("profile.fingerprint.defaults", bf.profile_of(plain) == ({"temperature": 0.0, "top_p": None, "top_k": None, "min_p": None, "repeat_penalty": None,
                                                                          "presence_penalty": None, "frequency_penalty": None}, "", False),
                "profile_of: defaults without a profile")
            chk("profile.fingerprint.prefix", bf.config_fp(cfg, dict(prof, system_prefix="You are R."), 4096) != fp_prof, "prefix text is part of config_fp")
            chk("profile.fingerprint.sampling", bf.config_fp(cfg, dict(prof, sampling={"temperature": 0.7, "top_p": 0.9, "top_k": 20}), 4096) != fp_prof, "sampling value is part of config_fp")
            # presence_penalty / frequency_penalty (S1): config_fp only when set; 0.0 set = hashed
            pp = dict(plain, sampling={"presence_penalty": 1.5, "frequency_penalty": 0.0})
            chk("profile.fingerprint.penalties", bf.config_fp(cfg, pp, 4096) == old_fp(plain, 0.0, 42, sampling={"presence_penalty": 1.5, "frequency_penalty": 0.0}),
                "presence/frequency appear under config_fp sampling, like repeat_penalty")
            chk("profile.fingerprint.freqzero", bf.config_fp(cfg, dict(plain, sampling={"frequency_penalty": 0.0}), 4096) == old_fp(plain, 0.0, 42, sampling={"frequency_penalty": 0.0})
                != old_fp(plain, 0.0, 42), "frequency_penalty 0.0 set explicitly is hashed")
            chk("profile.fingerprint.plainkept", bf.config_fp(cfg, plain, 4096) == old_fp(plain, 0.0, 42), "a plain entry without them keeps the earlier config_fp")
            state.CLI_SAMPLING = {"presence_penalty": 0.5}
            e2 = bf.profile_of(pp)[0]
            chk("profile.fingerprint.penflag", (e2["presence_penalty"], e2["frequency_penalty"]) == (0.5, 0.0), f"--presence-penalty beats the profile, per value: {e2}")
            chk("profile.fingerprint.penflagfp", bf.config_fp(cfg, plain, 4096) == old_fp(plain, 0.0, 42, sampling={"presence_penalty": 0.5}) and bf.profile_of(plain)[2] is False,
                "--presence-penalty alone: in config_fp, profile stays False")
            state.CLI_SAMPLING, state.NO_PROFILE = {}, True
            chk("profile.fingerprint.pennoprofile", bf.profile_of(pp)[0]["presence_penalty"] is None and bf.config_fp(cfg, pp, 4096) == old_fp(plain, 0.0, 42), "--no-profile drops them")
            state.NO_PROFILE = False
            import engine.cli as cli
            pa, p0 = cli.build_parser().parse_args(["--presence-penalty", "1.5", "--frequency-penalty", "0"]), cli.build_parser().parse_args([])
            chk("profile.fingerprint.penparse", (pa.presence_penalty, pa.frequency_penalty, p0.presence_penalty, p0.frequency_penalty) == (1.5, 0.0, None, None),
                "--presence-penalty / --frequency-penalty parse as floats, default None")
            chk("profile.fingerprint.penmap", "zip(SAMPLING_KEYS, (a.temp, a.top_p, a.top_k, a.min_p, a.repeat_penalty, a.presence_penalty, a.frequency_penalty))" in inspect.getsource(cli._run_setup),
                "CLI_SAMPLING maps the flags in SAMPLING_KEYS order")
            state.CLI_SAMPLING = {"min_p": 0.05}
            chk("profile.fingerprint.flagfp", bf.config_fp(cfg, plain, 4096) != old_fp(plain, 0.0, 42) and bf.profile_of(plain)[2] is False, "a sampling flag changes config_fp; profile stays False")
            state.CLI_SAMPLING, state.NO_PROFILE = {}, True
            chk("profile.fingerprint.noprofile", bf.config_fp(cfg, prof, 4096) == old_fp(prof, 0.0, 42) and bf.profile_of(prof) == bf.profile_of(plain), "--no-profile: profile ignored, earlier fingerprint")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    return fails


def selftest_profile_validation():
    """check_sampling and check_prefix."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with profile_fixture():
            # validation
            chk("profile.validation.order", bf.check_sampling({"top_k": 40.0, "temperature": 1, "min_p": None}) == {"temperature": 1, "top_k": 40}, "check_sampling: order, nulls dropped, top_k int")
            # presence_penalty / frequency_penalty (S1): appended after repeat_penalty, range 0..2, 0.0 kept (off, but set)
            chk("profile.validation.keys", bf.SAMPLING_KEYS == ("temperature", "top_p", "top_k", "min_p", "repeat_penalty", "presence_penalty", "frequency_penalty")
                and bf.SAMPLING_RANGE["presence_penalty"] == bf.SAMPLING_RANGE["frequency_penalty"] == (0, 2), f"SAMPLING_KEYS order and ranges: {bf.SAMPLING_KEYS}")
            got = bf.check_sampling({"frequency_penalty": 0.0, "presence_penalty": 1.5, "repeat_penalty": 1.1})
            chk("profile.validation.penalties", got == {"repeat_penalty": 1.1, "presence_penalty": 1.5, "frequency_penalty": 0.0}
                and list(got) == ["repeat_penalty", "presence_penalty", "frequency_penalty"], f"check_sampling accepts presence/frequency, in key order: {got}")
            chk("profile.validation.penrange", bf.check_sampling({"presence_penalty": 0, "frequency_penalty": 2}) == {"presence_penalty": 0, "frequency_penalty": 2}, "check_sampling: 0 and 2 are inside the range")
            for bad in ({"temp": 1}, {"temperature": 2.1}, {"top_p": -0.1}, {"top_k": 1.5}, {"top_k": 1001}, {"min_p": 1.5}, {"repeat_penalty": 3.5},
                        {"presence_penalty": 2.1}, {"presence_penalty": -0.5}, {"frequency_penalty": 2.5}, {"frequency_penalty": -0.1},
                        {"frequency_penalty": "0.5"}, {"presence_penalty": True}, {"presence_pen": 1},
                        {"top_p": "0.9"}, {"top_p": True}, {"top_p": float("nan")}, [0.9]):
                try:
                    bf.check_sampling(bad); chk("profile.validation.reject", False, f"check_sampling must reject {bad}")
                except ValueError:
                    pass
            for bad in ("x" * (bf.PREFIX_MAX + 1), "a\0b", 5):
                try:
                    bf.check_prefix(bad); chk("profile.validation.prefix", False, "check_prefix must reject an over-long / NUL / non-string value")
                except ValueError:
                    pass
            chk("profile.validation.prefixok", bf.check_prefix("x" * bf.PREFIX_MAX) and bf.check_prefix("") == "", "check_prefix accepts up to PREFIX_MAX characters")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    return fails


def selftest_profile_request():
    """Request body and messages: sampling fields, prefix on a copy, recorder, chat() source."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with profile_fixture() as d:
            cfg, plain, prof, _old_fp = _profile_models(d)
            # request body and messages
            sent, logged = [], []
            reply = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
            bf._http_once = lambda method, path, body, timeout, box=None: sent.append((path, body)) or reply
            class Rec(recorder.NullRecorder):
                def request(self, messages, tools=None, max_tokens=None):
                    logged.append(messages); return 1
            state.REC = Rec()
            msgs = [{"role": "system", "content": "SYS"}, {"role": "user", "content": "hi"}]
            bf.activate_profile(plain)
            bf.chat(msgs, 50)
            want = {"messages": msgs, "temperature": 0.0, "seed": 42, "stream": False, "max_tokens": 50, "cache_prompt": False}
            chk("profile.request.body", json.dumps(sent[-1][1]) == json.dumps(want) and sent[-1][1]["messages"] is msgs, f"no profile: request body unchanged, byte for byte: {sent[-1][1]}")
            bf.activate_profile(prof)
            bf.chat(msgs, 50, tools=[{"type": "function", "function": {"name": "t"}}])
            b = sent[-1][1]
            chk("profile.request.params", (b["temperature"], b.get("top_p"), b.get("top_k")) == (0.7, 0.8, 20) and "min_p" not in b and "repeat_penalty" not in b and b["tool_choice"] == "auto",
                f"profile: only the set parameters are sent: { {k: v for k, v in b.items() if k != 'messages'} }")
            chk("profile.request.prefix", b["messages"][0] == {"role": "system", "content": "You are Q.\n\nSYS"} and b["messages"][1] is msgs[1] and len(b["messages"]) == 2,
                "prefix + blank line + module system prompt")
            chk("profile.request.unmutated", msgs == [{"role": "system", "content": "SYS"}, {"role": "user", "content": "hi"}], "the caller's message list is not mutated")
            chk("profile.request.logged", logged[-1] is b["messages"], "the recorder logs the messages actually sent")
            bf.chat([{"role": "user", "content": "hi"}], 50)
            chk("profile.request.insert", sent[-1][1]["messages"] == [{"role": "system", "content": "You are Q."}, {"role": "user", "content": "hi"}], "no system message: one is inserted")
            bf.http("POST", "/tokenize", {"content": "x"})
            chk("profile.request.tokenize", sent[-1] == ("/tokenize", {"content": "x"}), "sampling values are added to chat requests only")
            # presence_penalty / frequency_penalty (S1): chat body only when set; 0.0 set = sent
            pp = dict(plain, sampling={"presence_penalty": 1.5, "frequency_penalty": 0.0})
            bf.activate_profile(pp)
            bf.chat(msgs, 50)
            b = sent[-1][1]
            chk("profile.request.penalties", b.get("presence_penalty") == 1.5 and b.get("frequency_penalty") == 0.0 and set(b) == set(want) | {"presence_penalty", "frequency_penalty"}
                and state.SAMPLING_EXTRA == {"presence_penalty": 1.5, "frequency_penalty": 0.0}, f"profile presence/frequency reach the chat body: {sorted(b)}")
            src = inspect.getsource(bf.chat)
            chk("profile.request.chatsrc", src.startswith("def chat(messages, max_tokens, tools=None, cache_prompt=False):\n    body = {") and "with_prefix" not in src,
                "module fingerprints still hash the original chat() source")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    return fails


def selftest_profile_row():
    """Row and run_start carry the effective sampling, profile and prefix. The model file is absent, so run_one stops before any server start."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with profile_fixture() as d:
            cfg, plain, prof, old_fp = _profile_models(d)
            # row and run_start (the model file is absent, so run_one stops before any server start)
            bf.RESULTS, state.RECORD, state.REC = d, True, recorder.NullRecorder()
            state.CLI_SAMPLING = {"repeat_penalty": 1.1, "frequency_penalty": 0.0}
            with contextlib.redirect_stdout(io.StringIO()):
                row = bf.run_one(cfg, "prof", prof, 4096, "20260101-000000", ["gen"], 1)
            chk("profile.row.fields", row["error"] == "model file missing" and (row["temperature"], row["top_p"], row["top_k"], row["min_p"], row["repeat_penalty"]) == (0.7, 0.8, 20, None, 1.1)
                and (row["presence_penalty"], row["frequency_penalty"]) == (None, 0.0) and row["profile"] is True and row["system_prefix"] == "You are Q." and row["system_prefix_fp"] == bf._fp("You are Q.")
                and row["config_fp"] == bf.config_fp(cfg, prof, 4096), f"row carries the effective sampling values, profile and prefix: {row}")
            ev = json.loads(open(os.path.join(d, row["live_file"]), encoding="utf-8").readline())
            chk("profile.row.runstart", ev["ev"] == "run_start" and ev["sampling"] == {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": None, "repeat_penalty": 1.1,
                                                                                        "presence_penalty": None, "frequency_penalty": 0.0}
                and ev["system_prefix"] == "You are Q." and ev["profile"] is True and ev["temperature"] == 0.7, f"run_start carries them too: {ev}")
            state.CLI_SAMPLING = {}
            with contextlib.redirect_stdout(io.StringIO()):
                row = bf.run_one(cfg, "plain", plain, 4096, "20260101-000001", ["gen"], 1)
            chk("profile.row.unprofiled", (row["temperature"], row["top_p"], row["profile"], row["system_prefix"], row["system_prefix_fp"]) == (0.0, None, False, "", "")
                and row["config_fp"] == old_fp(plain, 0.0, 42) and state.SAMPLING_EXTRA == {} and state.SYSTEM_PREFIX == "", "unprofiled row: defaults, earlier fingerprint")
            chk("profile.row.penunset", row["presence_penalty"] is None and row["frequency_penalty"] is None, "unprofiled row: presence/frequency None (not sent)")
            chk("profile.row.columns", set(bf.SAMPLING_KEYS[1:]) | {"profile", "system_prefix_fp"} <= set(bf.HIST_COLS), "history.csv has the new columns")
            i = bf.HIST_COLS.index("repeat_penalty")
            chk("profile.row.pencols", bf.HIST_COLS[i:i + 3] == ["repeat_penalty", "presence_penalty", "frequency_penalty"], "history.csv: presence/frequency columns follow repeat_penalty")
            hd = os.path.join(d, "hist")
            os.makedirs(hd)
            oldcols = [c for c in bf.HIST_COLS if c not in ("presence_penalty", "frequency_penalty")]
            with open(os.path.join(hd, "history.csv"), "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(oldcols)
                w.writerow([f"v{j}" for j in range(len(oldcols))])
            bf.append_history({"model": "new", "repeat_penalty": 1.1, "presence_penalty": None, "frequency_penalty": None}, hd)
            with open(os.path.join(hd, "history.csv"), newline="", encoding="utf-8") as f:
                hdr, *hrows = list(csv.reader(f))
            r0, r1 = (dict(zip(hdr, r)) for r in hrows) if len(hrows) == 2 else ({}, {})
            chk("profile.row.migrate", hdr == bf.HIST_COLS and len(hrows) == 2 and all(r0.get(c) == f"v{j}" for j, c in enumerate(oldcols))
                and r0["presence_penalty"] == r0["frequency_penalty"] == "" and (r1["model"], r1["repeat_penalty"]) == ("new", "1.1")
                and r1["presence_penalty"] == r1["frequency_penalty"] == "", f"old history.csv migrated by name: new columns added, old values kept, unset = blank: {hdr[:3]}")
            lines = []
            cpath = os.path.join(d, "cfg.json")
            with open(cpath, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            bf.list_models(cpath, lines.append)
            chk("profile.row.listmodels", "sampling" not in lines[0] and "sampling: temperature=0.7 top_p=0.8 top_k=20.0" in lines[1] and "system prefix: 10 chars" in lines[1]
                and lines[1].endswith("MISSING"), f"--list-models shows the profile: {lines}")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    return fails


def selftest_profile_parallel_tools():
    """A model entry's "parallel_tool_calls" (#93): validation and the start-up refusal, config_fp only when set, the field on
    requests with tools only (none when unset), row and run_start settings; tmpl_parallel_tools from a stubbed /props."""
    import argparse
    import urllib.request
    import engine.cli as cli
    import engine.request as rq
    import engine.server as srv
    import subprocess
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    saved_ptc = rq.PARALLEL_TOOL_CALLS
    try:
        with profile_fixture() as d:
            cfg, plain, prof, old_fp = _profile_models(d)
            on, off = dict(plain, parallel_tool_calls=True), dict(plain, parallel_tool_calls=False)
            # validation, and main()'s refusal before the run
            chk("profile.ptc.valid", (rq.check_parallel_tool_calls(None), rq.check_parallel_tool_calls(True), rq.check_parallel_tool_calls(False)) == (None, True, False),
                "check_parallel_tool_calls: absent = None, true/false kept")
            for bad in ("true", 1, 0, "false", [True]):
                try:
                    rq.check_parallel_tool_calls(bad); chk("profile.ptc.reject", False, f"check_parallel_tool_calls must reject {bad!r}")
                except ValueError:
                    pass
            cpath = os.path.join(d, "ptc.json")
            with open(cpath, "w", encoding="utf-8") as f:
                json.dump(dict(cfg, models={"bad": dict(plain, parallel_tool_calls="yes")}), f)
            try:
                cli._load_models(argparse.Namespace(config=cpath, models="bad"), None, ["gen"]); msg = ""
            except SystemExit as e:
                msg = str(e.code)
            chk("profile.ptc.refused", "parallel_tool_calls must be true or false" in msg and "'bad'" in msg, f"a bad value is refused at start: {msg!r}")
            # config_fp: unchanged when absent, the key only when set
            chk("profile.ptc.fpabsent", bf.config_fp(cfg, plain, 4096) == old_fp(plain, 0.0, 42), "no parallel_tool_calls: config_fp as before")
            chk("profile.ptc.fpset", bf.config_fp(cfg, on, 4096) == old_fp(plain, 0.0, 42, parallel_tool_calls=True)
                and bf.config_fp(cfg, off, 4096) == old_fp(plain, 0.0, 42, parallel_tool_calls=False) != old_fp(plain, 0.0, 42), "true and false each change config_fp")
            # request bodies
            sent = []
            reply = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
            bf._http_once = lambda method, path, body, timeout, box=None: sent.append((path, json.loads(json.dumps(body)))) or reply
            msgs, tools = [{"role": "user", "content": "hi"}], [{"type": "function", "function": {"name": "t"}}]
            bf.activate_profile(plain)
            bf.chat(msgs, 50, tools=tools)
            bf.chat(msgs, 50)
            chk("profile.ptc.absent", rq.PARALLEL_TOOL_CALLS is None and not any("parallel_tool_calls" in b for _p, b in sent), f"unset: never sent: {sent}")
            for entry, want in ((on, True), (off, False)):
                del sent[:]
                bf.activate_profile(entry)
                bf.chat(msgs, 50, tools=tools)
                bf.chat(msgs, 50)
                bf.http("POST", "/tokenize", {"content": "x"})
                chk(f"profile.ptc.sent{want}", len(sent) == 3 and sent[0][1].get("parallel_tool_calls") is want and "parallel_tool_calls" not in sent[1][1]
                    and sent[2] == ("/tokenize", {"content": "x"}), f"{want}: on the request with tools only: {[(p, b.get('parallel_tool_calls', '-')) for p, b in sent]}")
            with _engine.patched(state, REMOTE={"endpoint": "http://127.0.0.1:1/v1", "api_model": "m", "api_key_env": None, "drop_fields": [], "max_tokens_field": "max_tokens"},
                                 TEMP_SET=True):
                rb = bf._remote_request({"messages": msgs, "tools": tools, "parallel_tool_calls": False})[3]
            chk("profile.ptc.remote", rb.get("parallel_tool_calls") is False, f"a remote request keeps the field: {rb}")
            # row and run_start settings (the model file is absent, so run_one stops before any server start)
            bf.RESULTS, state.RECORD, state.REC = d, True, recorder.NullRecorder()
            with contextlib.redirect_stdout(io.StringIO()):
                row = bf.run_one(cfg, "plain", off, 4096, "20260101-000010", ["gen"], 1)
            ev = json.loads(open(os.path.join(d, row["live_file"]), encoding="utf-8").readline())
            chk("profile.ptc.row", row.get("parallel_tool_calls") is False and ev["settings"].get("parallel_tool_calls") is False
                and row["config_fp"] == bf.config_fp(cfg, off, 4096), f"row and run_start settings record the value: {row.get('parallel_tool_calls')!r} {ev['settings']}")
            with contextlib.redirect_stdout(io.StringIO()):
                row = bf.run_one(cfg, "plain", plain, 4096, "20260101-000011", ["gen"], 1)
            ev = json.loads(open(os.path.join(d, row["live_file"]), encoding="utf-8").readline())
            chk("profile.ptc.rowabsent", "parallel_tool_calls" not in row and "parallel_tool_calls" not in ev["settings"], "unset: no row or settings key")
            chk("profile.ptc.cols", {"parallel_tool_calls", "tmpl_parallel_tools"} <= set(bf.HIST_COLS), "history.csv has both columns")
            # tmpl_parallel_tools: /props chat_template_caps.supports_parallel_tool_calls
            asked = []
            class _Pop(subprocess.Popen):       # passes the "server this harness launched" test without starting anything
                def __init__(self): pass
                def __del__(self): pass
            class _R:
                def __init__(self, data): self.data = data
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self): return self.data
            for props, want in (({"chat_template_caps": {"supports_parallel_tool_calls": True}}, True), ({"chat_template_caps": {"supports_parallel_tool_calls": False}}, False),
                                ({"chat_template_caps": {"supports_tool_calls": True}}, None), ({}, None), ({"chat_template_caps": {"supports_parallel_tool_calls": "yes"}}, None),
                                (None, None)):
                def fake(url, timeout=None, _p=props):
                    asked.append(url)
                    if _p is None:
                        raise OSError("refused")
                    return _R(json.dumps(_p).encode())
                with _engine.patched(urllib.request, urlopen=fake):
                    got = srv.template_parallel_tools(_Pop())
                chk("profile.ptc.props", got is want, f"/props {props} -> {got!r}, want {want!r}")
            chk("profile.ptc.propsurl", asked and all(u == srv.BASE + "/props" for u in asked), f"GET /props on the harness's server: {asked[:1]}")
            n = len(asked)
            with _engine.patched(urllib.request, urlopen=fake):
                got = srv.template_parallel_tools(object())
            chk("profile.ptc.stubproc", got is None and len(asked) == n, "a stubbed server start (no Popen): None, no /props request")
            # a local run records it after the load
            mpath = os.path.join(d, "m.gguf")
            open(mpath, "w").close()
            class _P:
                def poll(self):
                    return None
            for caps in (True, None):
                with _engine.patched(state, FINAL_REASK=state.FINAL_REASK, FORK=state.FORK, R=viz.NullReporter()):
                    with _engine.patched(bf, port_in_use=lambda: False, vram_used_mib=lambda: 1000, free_ram_gb=lambda: 10.0, total_ram_gb=lambda: 32.0,
                                         top_ram_procs=lambda n=5: [], vm_ram_mb=lambda: None, start_server=lambda cfg_, mcfg, ctx, logpath: (_P(), None),
                                         wait_ready=lambda proc, timeout_s, logpath: (1.0, None), stop_server=lambda proc, log: None,
                                         _module_table=lambda *a: {m: (lambda: {}) for m in bf.MODULES}, template_parallel_tools=lambda _p, _c=caps: _c):
                        with _engine.patched(bf.KEYS, module=bf.KEYS.module):
                            with contextlib.redirect_stdout(io.StringIO()):
                                row = bf.run_one(cfg, "plain", plain, 4096, f"20260101-00002{int(bool(caps))}", ["gen"], 1)
                chk("profile.ptc.localrow", "tmpl_parallel_tools" in row and row["tmpl_parallel_tools"] is caps and not row.get("error"),
                    f"local run: row tmpl_parallel_tools {caps!r}: {row.get('tmpl_parallel_tools', '-')!r} {row.get('error')!r}")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-400:]}")
    finally:
        rq.PARALLEL_TOOL_CALLS = saved_ptc
    return fails


def selftest_remote():
    """Remote endpoint, request path: URL, bearer header, body rewrite, 429/5xx retry, 401 text, missing key, local token
    count, and the local request unchanged.  A stub server on an ephemeral 127.0.0.1 port; BASE points at it too, so a
    request that wrongly goes local is seen instead of reaching a real llama-server.  The key is a fake."""
    fails = []
    for fn in (selftest_remote_local, selftest_remote_target, selftest_remote_429, selftest_remote_5xx, selftest_remote_401,
               selftest_remote_env, selftest_remote_keychars, selftest_remote_scrub, selftest_remote_tokens, selftest_remote_temperature):
        fails.extend(fn())
    return fails


def selftest_remote_local():
    """No remote target: the local request, byte for byte."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            seen, msgs = fx["seen"], fx["msgs"]
            state.SAMPLING_EXTRA = {}
            bf.set_remote(None)
            bf.chat(msgs, 50)
            want = _local_want(msgs)
            chk("profile.local.body", seen and seen[-1][0] == "/v1/chat/completions" and seen[-1][2] == json.dumps(want).encode()
                and "authorization" not in seen[-1][1], f"no remote target: local request body unchanged: {seen[-1:]}")
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_target():
    """Remote target: URL, bearer header, body rewrite."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            seen, msgs, ok, port, env = fx["seen"], fx["msgs"], fx["ok"], fx["port"], fx["env"]
            _arm_remote(port, env)
            n0 = len(seen)
            resp = bf.chat(msgs, 50)
            last = seen[-1] if len(seen) > n0 else ("", {}, b"{}")
            b = json.loads(last[2] or b"{}")
            chk("profile.target.path", last[0] == "/api/v9/chat/completions", f"remote: request goes to <endpoint>/chat/completions: {last[0]!r}")
            chk("profile.target.bearer", last[1].get("authorization") == "Bearer " + key, "remote: bearer header from the env var")
            chk("profile.target.model", b.get("model") == "m-test", f"remote: body model = api_model: {b.get('model')!r}")
            chk("profile.target.fields", not ({"cache_prompt", "top_k", "min_p", "repeat_penalty", "seed"} & set(b)) and b.get("top_p") == 0.9,
                f"remote: llama-only fields and drop_fields removed: {sorted(b)}")
            chk("profile.target.penalties", b.get("presence_penalty") == 0.5 and b.get("frequency_penalty") == 0.0 and not {"presence_penalty", "frequency_penalty"} & set(bf.REMOTE_DROP),
                f"remote: presence/frequency (OpenAI fields) are sent: {sorted(b)}")
            chk("profile.target.maxtokens", b.get("max_completion_tokens") == 50 and "max_tokens" not in b, f"remote: max_tokens renamed: {sorted(b)}")
            chk("profile.target.reply", resp == ok, "remote: reply returned")
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_429():
    """429 then 200: one retry, and the retry log does not contain the key."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            seen, queue, slept, probs, ok, msgs = fx["seen"], fx["queue"], fx["slept"], fx["probs"], fx["ok"], fx["msgs"]
            _arm_remote(fx["port"], fx["env"])
            n0, slept[:] = len(seen), []
            queue[:] = [(429, {"Retry-After": "7"}, {"error": "slow down " + key})]
            try:
                resp = bf.chat(msgs, 50)
            except Exception as e:
                resp = e
            chk("profile.429.ok", resp == ok and len(seen) - n0 == 2 and slept == [7.0], f"remote: 429 then 200 succeeds after one retry: {resp!r} {slept}")
            chk("profile.429.nokey", not any(key in p for p in probs), "remote: retry log lines do not contain the key")
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_5xx():
    """5xx: five retries, then the error."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            seen, queue, slept, msgs = fx["seen"], fx["queue"], fx["slept"], fx["msgs"]
            _arm_remote(fx["port"], fx["env"])
            n0, slept[:] = len(seen), []
            queue[:] = [(503, {}, {"error": "down"})] * 6
            try:
                bf.chat(msgs, 50); err = None
            except Exception as e:
                err = e
            chk("profile.5xx.raises", err is not None and len(seen) - n0 == 6 and len(slept) == 5 and max(slept or [0]) <= bf.REMOTE_WAIT_CAP,
                f"remote: 503 retried 5 times then raises: {err!r} {slept}")
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_401():
    """401: names the env var and the host, never the key."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            queue, msgs, env = fx["queue"], fx["msgs"], fx["env"]
            _arm_remote(fx["port"], env)
            queue[:] = [(401, {}, {"error": "invalid key " + key})]
            try:
                bf.chat(msgs, 50); err = None
            except Exception as e:
                err = e
            text = f"{err} {bf.req_label(err) if err else ''} {getattr(err, 'bench_req', '')}"
            chk("profile.401.text", err is not None and env in str(err) and "127.0.0.1" in str(err) and key not in text,
                f"remote: 401 names the env var and host, not the key: {str(err).replace(key, '<KEY>')!r}")
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_env():
    """Missing or empty env var: raises before any request."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            seen, msgs, env = fx["seen"], fx["msgs"], fx["env"]
            _arm_remote(fx["port"], env)
            for v in (None, ""):
                if v is None:
                    os.environ.pop(env, None)
                else:
                    os.environ[env] = v
                n0 = len(seen)
                try:
                    bf.chat(msgs, 50); err = None
                except Exception as e:
                    err = e
                chk("profile.env.missing", err is not None and env in str(err) and len(seen) == n0, f"remote: env var {'missing' if v is None else 'empty'}: raises before any request: {err!r}")
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_keychars():
    """A key with a trailing newline or an embedded CR: raises before any request, no part of the key in the error."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            seen, msgs, env = fx["seen"], fx["msgs"], fx["env"]
            _arm_remote(fx["port"], env)
            frags = [key[i:i + 8] for i in range(len(key) - 7)]
            for v in (key + "\n", key[:10] + "\r" + key[10:]):
                os.environ[env] = v
                n0 = len(seen)
                try:
                    bf.chat(msgs, 50); err = None
                except Exception as e:
                    err = e
                text = f"{err!r} {err} {bf.req_label(err) if err else ''}"
                chk("profile.keychars.rejected", err is not None and env in str(err) and len(seen) == n0 and not any(fr in text for fr in frags),
                    f"remote: key with control characters raises before any request, key not shown: {text.replace(key, '<KEY>')!r}")
            os.environ[env] = key
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_scrub():
    """An exception inside the connection call whose text holds the key comes out scrubbed."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            msgs, env = fx["msgs"], fx["env"]
            _arm_remote(fx["port"], env)
            frags = [key[i:i + 8] for i in range(len(key) - 7)]
            class BadConn:
                def __init__(self, *a, **k):
                    self.sock = None
                def connect(self):
                    raise ValueError(f"boom Bearer {key}")
                def close(self):
                    pass
            class BadHC:
                HTTPConnection = HTTPSConnection = BadConn
            saved_hc = bf.http_client
            bf.http_client = BadHC
            try:
                bf.chat(msgs, 50); err = None
            except Exception as e:
                err = e
            finally:
                bf.http_client = saved_hc
            text = f"{err!r} {err} {bf.req_label(err) if err else ''}"
            chk("profile.scrub.text", err is not None and "***" in str(err) and not any(fr in text for fr in frags),
                f"remote: exception text from the connection call is scrubbed: {text.replace(key, '<KEY>')!r}")
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_tokens():
    """Token count: no request."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            seen, env = fx["seen"], fx["env"]
            _arm_remote(fx["port"], env)
            n0 = len(seen)
            try:
                nt = bf.n_tokens("x" * 41)
            except Exception as e:
                nt = e
            chk("profile.tokens.estimate", nt == int(41 / 3.5) + 1 and len(seen) == n0, f"remote: n_tokens = int(len/3.5)+1 without a request: {nt!r}")
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_temperature():
    """Temperature is sent to a remote endpoint only when set. chat() source stays the original."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    try:
        with remote_fixture() as fx:
            seen, msgs, port, env = fx["seen"], fx["msgs"], fx["port"], fx["env"]
            want = _local_want(msgs)
            rem = {"endpoint": f"http://127.0.0.1:{port}/v1", "api_model": "m-temp", "api_key_env": env, "ctx": [4096]}
            loc = {"path": "x.gguf", "ctx": [4096]}
            def sent_body(mc, flags=None, no_profile=False):
                state.CLI_SAMPLING, state.NO_PROFILE = dict(flags or {}), no_profile
                bf.activate_profile(mc)
                bf.set_remote(mc if mc.get("endpoint") else None)
                n0 = len(seen)
                bf.chat(msgs, 50)
                return seen[-1][2] if len(seen) > n0 else b"{}"
            b = json.loads(sent_body(rem))
            chk("profile.temperature.unset", "temperature" not in b and b.get("model") == "m-temp", f"remote temperature: not set, not sent: {sorted(b)}")
            b = json.loads(sent_body(rem, {"temperature": 1.0}))
            chk("profile.temperature.flag", b.get("temperature") == 1.0 and isinstance(b.get("temperature"), float), f"remote temperature: --temp 1 sent as 1.0: {b.get('temperature')!r}")
            b = json.loads(sent_body(dict(rem, sampling={"temperature": 0.3})))
            chk("profile.temperature.entry", b.get("temperature") == 0.3, f"remote temperature: the entry's sampling temperature is sent: {b.get('temperature')!r}")
            b = json.loads(sent_body(dict(rem, sampling={"temperature": 0.3}), no_profile=True))
            chk("profile.temperature.noprofile", "temperature" not in b, f"remote temperature: entry sampling with --no-profile and no flag: not sent: {sorted(b)}")
            b = json.loads(sent_body(dict(rem, drop_fields=["temperature"]), {"temperature": 0.5}))
            chk("profile.temperature.drop", "temperature" not in b, f"remote temperature: drop_fields still removes a set temperature: {sorted(b)}")
            raw = sent_body(loc)
            chk("profile.temperature.local", raw == json.dumps(want).encode() and state.TEMP_SET is False, f"local: temperature 0.0 sent, body byte for byte as before: {raw[:120]!r}")
            cfg_t = {"llama_server": "srv.exe", "base_args": [], "models": {}}
            state.CLI_SAMPLING, state.NO_PROFILE = {}, False
            f_unset, f_zero = bf.config_fp(cfg_t, rem, 4096), bf.config_fp(cfg_t, rem, 4096, 0.0)
            state.CLI_SAMPLING = {"temperature": 0.0}
            f_flag0, f_loc_flag0 = bf.config_fp(cfg_t, rem, 4096), bf.config_fp(cfg_t, loc, 4096)
            state.CLI_SAMPLING = {}
            chk("profile.temperature.fpzero", f_unset != f_zero and f_flag0 == f_zero, "remote config_fp: temperature not sent differs from 0 sent; --temp 0 hashes as before")
            chk("profile.temperature.fplocal", bf.config_fp(cfg_t, loc, 4096) == bf.config_fp(cfg_t, loc, 4096, 0.0) == f_loc_flag0
                and bf.config_fp(cfg_t, dict(rem, drop_fields=["temperature"]), 4096) == bf.config_fp(cfg_t, dict(rem, drop_fields=["temperature"]), 4096, 0.0),
                "config_fp: local entry and a remote entry with drop_fields temperature hash as before")
            src = inspect.getsource(bf.chat)
            chk("profile.temperature.chatsrc", src.startswith("def chat(messages, max_tokens, tools=None, cache_prompt=False):\n    body = {"), "chat() source unchanged")
    except Exception as e:
        _caught(fails, key, e, "raised")
    return _scrubbed(fails, key)


def selftest_remote_run():
    """Remote endpoint, run flow: an endpoint model through main() against a 127.0.0.1 stub (no llama-server, blank
    hardware fields, remote row fields, estimated gen speed, no key in any written file), prefill skipped, the consent
    guard (the public host is never contacted: run_one is replaced first), entry validation, --list-models, local
    fingerprints unchanged, and the remote target cleared after an error.  The key is a fake."""
    fails = []
    for fn in (selftest_remote_run_consent, selftest_remote_run_entry, selftest_remote_run_localfp,
               selftest_remote_run_fingerprint, selftest_remote_run_flow):
        fails.extend(fn())
    return fails


def selftest_remote_run_consent():
    """Loopback, RFC1918, link-local and localhost need no consent; any other IP or any host name does (no DNS)."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _RUN_KEY
    try:
        with remote_run_fixture():
            for h, want in (("127.0.0.1", False), ("localhost", False), ("10.1.2.3", False), ("172.16.0.1", False), ("172.31.255.254", False),
                            ("192.168.1.10", False), ("169.254.0.5", False), ("[::1]", False), ("172.32.0.1", True), ("api.example.com", True), ("8.8.8.8", True),
                            ("localhost.", True), ("127.0.0.1.", True)):
                try:
                    got = bf.remote_needs_consent(f"https://{h}/v1")
                except Exception as e:
                    got = e
                chk("profile.consent.host", got is want, f"run flow: remote_needs_consent({h}) = {got!r}, want {want}")
    except Exception as e:
        _caught(fails, key, e, "run flow raised")
    return _scrubbed(fails, key)


def selftest_remote_run_entry():
    """Entry validation: path or endpoint, not both, not neither."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _RUN_KEY
    try:
        with remote_run_fixture():
            for mc, want in (({"path": "x.gguf", "ctx": [1]}, True), ({"endpoint": "http://127.0.0.1:1/v1", "api_model": "m", "ctx": [1]}, True),
                             ({"path": "x.gguf", "endpoint": "http://127.0.0.1:1/v1", "api_model": "m", "ctx": [1]}, False), ({"ctx": [1]}, False)):
                try:
                    bf.check_entry(mc); got = True
                except ValueError:
                    got = False
                except Exception as e:
                    got = e
                chk("profile.entry.shape", got is want, f"run flow: check_entry({sorted(mc)}) = {got!r}, want {want}")
    except Exception as e:
        _caught(fails, key, e, "run flow raised")
    return _scrubbed(fails, key)


def selftest_remote_run_localfp():
    """config_fp of a path model is the dict hashed before the remote change."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _RUN_KEY
    try:
        with remote_run_fixture() as fx:
            lcfg, lm, _rm, _cfg, _cfgp, _common = _remote_world(fx["d"], fx["port"], fx["env"])
            model = lm["path"]
            legacy = bf._fp({"model": bf._file_sig(model), "mmproj": bf._file_sig(None), "args": bf.server_args(lcfg, lm, 4096),
                          "server": (bf._file_sig(lcfg["llama_server"]) or [None])[1:], "temperature": 0.0, "seed": None})
            chk("profile.localfp.path", bf.config_fp(lcfg, lm, 4096, 0.0, 42) == legacy, "run flow: config_fp of a path model unchanged")
    except Exception as e:
        _caught(fails, key, e, "run flow raised")
    return _scrubbed(fails, key)


def selftest_remote_run_fingerprint():
    """Remote config_fp: endpoint and api_model count, the key env var does not. --list-models shows the remote line."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _RUN_KEY
    try:
        with remote_run_fixture() as fx:
            d, port, env = fx["d"], fx["port"], fx["env"]
            lcfg, _lm, rm, _cfg, cfgp, _common = _remote_world(d, port, env)
            try:
                fr = bf.config_fp(lcfg, rm, 4096, 0.0, 42)
                chk("profile.fingerprint.env", fr == bf.config_fp(lcfg, dict(rm, api_key_env="OTHER_ENV"), 4096, 0.0, 42) and fr != bf.config_fp(lcfg, dict(rm, api_model="m2"), 4096, 0.0, 42)
                    and fr != bf.config_fp(lcfg, dict(rm, endpoint=f"http://127.0.0.1:{port}/v2"), 4096, 0.0, 42), "run flow: remote config_fp: endpoint and api_model count, key env var does not")
                chk("profile.fingerprint.ctx", fr != bf.config_fp(lcfg, rm, 32768, 0.0, 42), "run flow: remote config_fp differs between ctx 4096 and 32768")
                chk("profile.fingerprint.scheme", fr != bf.config_fp(lcfg, dict(rm, endpoint=f"https://127.0.0.1:{port}/v1x"), 4096, 0.0, 42), "run flow: remote config_fp differs between http and https")
            except Exception as e:
                chk("profile.fingerprint.raised", False, f"run flow: remote config_fp raised {e!r}")
            lines = []
            bf.list_models(cfgp, out=lines.append)
            lr = [l for l in lines if l.strip().startswith("rm ")]
            chk("profile.fingerprint.list", lr and f"remote 127.0.0.1 model m-run" in lr[0] and "MISSING" not in lr[0] and "file:" not in lr[0], f"run flow: --list-models remote line: {lr}")
    except Exception as e:
        _caught(fails, key, e, "run flow raised")
    return _scrubbed(fails, key)


def selftest_remote_run_flow():
    """Consent guard, the stub run, prefill, error cleanup, temperature rows, and the key scan.

    Those blocks stay in one function: the error check compares module fingerprints taken before the guard and the run,
    and the final file walk reads every file those blocks wrote.
    """
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _RUN_KEY
    try:
        with remote_run_fixture() as fx:
            d, seen, hw, env = fx["d"], fx["seen"], fx["hw"], fx["env"]
            lcfg, _lm, rm, cfg, _cfgp, common = _remote_world(d, fx["port"], env)
            fmods = ("gen", "prefill", "tools", "agent", "hard")
            mf0 = {m: bf.module_fp(m, lcfg) for m in fmods}
            record_in = state.RECORD
            # consent guard: run_one is replaced first, so a missing guard is seen without contacting the public host
            with _engine.patched(bf, run_one=_reached):
                n0 = len(seen)
                code, out = _run_main(common + ["--models", "pub"])
                chk("profile.flow.guardpublic", isinstance(code, str) and code != "reached" and all(s in code for s in ("api.example.com", "m-pub", "gen,tools", "--allow-remote"))
                    and len(seen) == n0, f"run flow: public endpoint without --allow-remote exits before any request: {code!r}")
                code, out = _run_main(common + ["--models", "pub", "--allow-remote"])
                chk("profile.flow.guardallow", code == "reached" and out.count("may cost money") == 1, f"run flow: --allow-remote prints the notice once and continues: {code!r} {out[-300:]!r}")
                code, out = _run_main(common + ["--models", "both"])
                chk("profile.flow.guardboth", isinstance(code, str) and "both" in code and len(seen) == n0, f"run flow: entry with path and endpoint rejected: {code!r}")
            # the real run: gen,tools against the stub, through main()
            code, out = _run_main(common + ["--models", "rm"])
            chk("profile.flow.completes", code is None, f"run flow: remote run completes: {code!r} {out[-300:]!r}")
            chk("profile.flow.noserver", not hw, f"run flow: no llama-server start / health / VRAM / RAM call: {hw}")
            chk("profile.flow.paths", seen[n0:] and all(m == "POST" and p == "/v1x/chat/completions" for m, p, _b in seen[n0:]),
                f"run flow: every request went to <endpoint>/chat/completions: {sorted({(m, p) for m, p, _b in seen[n0:]})}")
            chk("profile.flow.cleared", state.REMOTE is None, "run flow: remote target cleared after the run")
            hist = os.path.join(bf.RESULTS, "history.csv")
            rows = list(csv.DictReader(open(hist, newline="", encoding="utf-8"))) if os.path.isfile(hist) else []
            h = rows[-1] if rows else {}
            chk("profile.flow.history", h.get("remote") == "True" and h.get("endpoint_host") == "127.0.0.1" and h.get("api_model") == "m-run",
                f"run flow: history row remote fields: {[h.get(k) for k in ('remote', 'endpoint_host', 'api_model')]}")
            chk("profile.flow.speed", h.get("speed_estimated") == "True" and h.get("gen_tps"), f"run flow: gen speed estimated: {h.get('gen_tps')!r} {h.get('speed_estimated')!r}")
            blank = ("load_s", "vram_baseline_mib", "vram_model_mib", "vram_peak_mib", "ram_baseline_gb", "ram_used_by_model_gb", "free_ram_after_load_gb", "free_ram_end_gb")
            chk("profile.flow.hardware", h and not any(h.get(k) for k in blank), f"run flow: hardware fields blank: {[(k, h.get(k)) for k in blank if h.get(k)]}")
            js = [p for p in glob.glob(os.path.join(bf.RESULTS, "*.json"))]
            jr = (json.load(open(js[0], encoding="utf-8")).get("rows") or [{}])[-1] if js else {}
            chk("profile.flow.row", jr.get("module_status") == {"gen": "ok", "tools": "ok"} and jr.get("remote") is True and not jr.get("error"),
                f"run flow: row JSON status and remote: {jr.get('module_status')} {jr.get('error')!r}")
            chk("profile.flow.notmplcaps", jr and "tmpl_parallel_tools" not in jr and "parallel_tool_calls" not in jr, "run flow: a remote row has no tmpl_parallel_tools (no /props) and no unset parallel_tool_calls")
            chk("profile.flow.live", glob.glob(os.path.join(bf.RESULTS, "live", "*.jsonl")) and os.path.isfile(os.path.join(bf.RESULTS, "calls.jsonl")), "run flow: live recording and call log written")
            lives = glob.glob(os.path.join(bf.RESULTS, "live", "*_rm_4096.jsonl"))
            ev0 = _run_start_of(lives[0]) if lives else {}
            chk("profile.flow.tempblank", h.get("temperature") == "" and "temperature" in jr and jr["temperature"] is None and "temperature" in ev0 and ev0["temperature"] is None
                and not any("temperature" in json.loads(b_ or b"{}") for _m, _p, b_ in seen[n0:]),
                f"run flow: temperature not set: none sent, history blank, row None, run_start null: {h.get('temperature')!r} {jr.get('temperature')!r} {ev0.get('temperature')!r}")
            # prefill needs llama-server timings: skipped with the reason, no request
            state.RECORD, n1 = False, len(seen)
            r2 = bf.run_one(cfg, "rm", rm, 4096, "st", ["prefill"], 1)
            chk("profile.flow.prefill", r2.get("module_status", {}).get("prefill") == "skipped: needs llama-server timings" and len(seen) == n1,
                f"run flow: prefill skipped with the reason: {r2.get('module_status')}")
            # an error inside the run: the remote target is cleared
            r3 = bf.run_one(cfg, "rm", rm, 4096, "st", ["bogus"], 1)
            chk("profile.flow.errclear", state.REMOTE is None and r3.get("error"), f"run flow: remote target cleared after an error: {state.REMOTE!r} {r3.get('error')!r}")
            chk("profile.flow.modfp", {m: bf.module_fp(m, lcfg) for m in fmods} == mf0, "run flow: module fingerprints unchanged by a remote run")
            # temperature in the row and run_start: the value when sent, blank / null when not (unset, or dropped by drop_fields)
            state.RECORD = True
            for tag, flags, ent, want in (("tsend", {"temperature": 1.0}, rm, 1.0), ("tdrop", {"temperature": 1.0}, dict(rm, drop_fields=["seed", "temperature"]), None),
                                          ("tunset", {}, rm, None)):
                state.CLI_SAMPLING = flags
                r4 = bf.run_one(cfg, "rm", ent, 4096, tag, ["prefill"], 1)
                ev4 = _run_start_of(os.path.join(bf.RESULTS, "live", f"{tag}_rm_4096.jsonl"))
                chk("profile.flow.temprow", "temperature" in r4 and r4["temperature"] == want and "temperature" in ev4 and ev4["temperature"] == want,
                    f"run flow: {tag}: row and run_start temperature {want!r}: {r4.get('temperature')!r} {ev4.get('temperature')!r}")
            state.CLI_SAMPLING = {}
            # a key with a trailing newline: the run fails before any request and no file gets any part of the key
            state.RECORD, n1 = record_in, len(seen)
            os.environ[env] = key + "\n"
            code, out = _run_main(common + ["--models", "rm"])
            os.environ[env] = key
            chk("profile.flow.newline", len(seen) == n1, f"run flow: key with a newline: no request sent: {len(seen) - n1}")
            frags = [key[i:i + 8] for i in range(len(key) - 7)]
            chk("profile.flow.console", not any(fr in out for fr in frags), "run flow: key with a newline: no part of the key on the console")
            # no written file holds the key (or, after the newline run, any part of it)
            for root, _ds, fs in os.walk(d):
                for fn in fs:
                    with open(os.path.join(root, fn), "rb") as f:
                        data = f.read()
                    chk("profile.flow.nofile", key.encode() not in data and not any(fr.encode() in data for fr in frags), f"run flow: key found in {fn}")
    except Exception as e:
        _caught(fails, key, e, "run flow raised")
    return _scrubbed(fails, key)


def selftest_reasoning():
    """--send-reasoning: off = requests and fingerprints exactly as before; on = earlier reasoning goes back in a copy."""
    fails = []
    for fn in (selftest_reasoning_off, selftest_reasoning_on, selftest_reasoning_agent, selftest_reasoning_across,
               selftest_reasoning_forget, selftest_reasoning_fp, selftest_reasoning_forcejson):
        fails.extend(fn())
    return fails


def selftest_reasoning_off():
    """Flag off: no reasoning_content is sent, and the request body is byte-identical."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with reasoning_fixture() as (_d, sent, replies):
            tc, rep, _turn, convo, _asst = _reason_bits(sent, replies)
            state.SEND_REASONING = False
            bf.KEYS.module = "agent"
            del sent[:]
            m0 = convo()
            off = json.dumps(sent)
            chk("profile.off.none", "reasoning_content" not in off and len(sent) == 5 and sent[2]["messages"] == m0[:6], "off: no reasoning_content is ever sent")
            probe = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}, {"role": "assistant", "content": "", "tool_calls": [tc("a1")]}, {"role": "tool", "tool_call_id": "a1", "content": "r"}]
            seen = []
            real_once, bf._http_once = bf._http_once, (lambda method, path, body, timeout, box=None: seen.append(body) or rep("x"))
            bf.chat(probe, 50, tools=bf.TOOLS)
            bf._http_once = real_once
            want = {"messages": probe, "temperature": 0.0, "seed": 42, "stream": False, "max_tokens": 50, "cache_prompt": False, "tools": bf.TOOLS, "tool_choice": "auto"}
            chk("profile.off.body", json.dumps(seen[0]) == json.dumps(want) and seen[0]["messages"] is probe, "off: the request body is byte-identical and the caller's list is passed through untouched")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


def selftest_reasoning_on():
    """Flag on: later requests carry earlier reasoning, and a new or edited conversation does not inherit it.

    The turns stay in one function: each check reads the reasoning memory the earlier turn in this block stored.
    The flag-off transcript is rebuilt here so the byte comparison does not read another scenario's locals.
    """
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with reasoning_fixture() as (_d, sent, replies):
            tc, rep, turn, convo, asst = _reason_bits(sent, replies)
            state.SEND_REASONING = False
            bf.KEYS.module = "agent"
            _reset_reasoning()
            del sent[:]
            m0 = convo()
            off = json.dumps(sent)
            state.SEND_REASONING = True
            _reset_reasoning()
            del sent[:]
            m1 = convo()
            chk("profile.on.carries", asst(sent[0]) == [] and asst(sent[1]) == [("think-1", "")] and asst(sent[2]) == [("think-1", ""), ("think-2", "")]
                and asst(sent[3]) == [("think-1", ""), ("think-2", ""), (None, "partial")] and asst(sent[4]) == [("think-1", ""), ("think-2", ""), (None, "partial"), ("think-4", "")],
                f"on: each later request carries the earlier turns' reasoning, also when content is empty and only tool calls exist: {asst(sent[4])}")
            chk("profile.on.unmutated", m1 == m0 and not any("reasoning_content" in m for m in m1), "on: the caller's message list is never mutated")
            strip = lambda bodies: json.dumps([dict(b, messages=[{k: v for k, v in m.items() if k != "reasoning_content"} for m in b["messages"]]) for b in bodies])
            chk("profile.on.same", strip(sent) == off, "on: apart from the added reasoning_content fields the requests are the same as with the flag off")
            chk("profile.on.field", [k for k in sent[4]["messages"][2]] == ["role", "content", "tool_calls", "reasoning_content"] and "reasoning_content" not in sent[4]["messages"][3], "on: only assistant messages get the field")
            # a new conversation must not inherit anything, even with identical turns at the same positions
            del sent[:]
            fresh = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}, {"role": "assistant", "content": "", "tool_calls": [tc("a1")]}, {"role": "tool", "tool_call_id": "a1", "content": "result"}]
            replies.append(rep("x", "think-new"))
            bf.chat(fresh, 100, tools=bf.TOOLS)
            chk("profile.on.fresh", "reasoning_content" not in json.dumps(sent[0]), "on: a new conversation (a list that does not extend the previous one) starts with an empty memory")
            m2 = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
            turn(m2, rep("", "A", [tc("a1")]))
            other = [{"role": "system", "content": "S"}, {"role": "user", "content": "DIFFERENT CASE"}, {"role": "assistant", "content": "", "tool_calls": [tc("a1")]}, {"role": "tool", "tool_call_id": "a1", "content": "result"},
                     {"role": "user", "content": "more"}]
            del sent[:]
            replies.append(rep("x"))
            bf.chat(other, 100, tools=bf.TOOLS)
            chk("profile.on.other", "reasoning_content" not in json.dumps(sent[0]), "on: a longer list from another case (different first user message) gets nothing")
            m3 = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
            turn(m3, rep("", "B", [tc("a1")]))
            bf.KEYS.module = "hard"                                       # next module, same-looking conversation
            del sent[:]
            replies.append(rep("x"))
            bf.chat(m3, 100, tools=bf.TOOLS)
            chk("profile.on.module", "reasoning_content" not in json.dumps(sent[0]), "on: the memory is reset at each module start")
            m4 = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
            turn(m4, rep("", "C", [tc("a1")]))
            m4[2] = {"role": "assistant", "content": "edited by the caller", "tool_calls": [tc("zz")]}      # not the turn that was answered
            del sent[:]
            replies.append(rep("x"))
            bf.chat(m4, 100, tools=bf.TOOLS)
            chk("profile.on.edited", "reasoning_content" not in json.dumps(sent[0]), "on: reasoning is attached only to the very turn it belongs to (content and tool-call ids must match)")
            m5 = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
            turn(m5, rep("", "D", [tc("a1")]))
            m5[3]["content"] = bf.ELIDED                                   # what test_hard does to old tool results when the context fills
            del sent[:]
            replies.append(rep("x"))
            bf.chat(m5, 100, tools=bf.TOOLS)
            chk("profile.on.elided", asst(sent[0]) == [("D", "")], "on: eliding an old tool result does not lose the reasoning of the turn before it")
            m7 = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
            replies.append(rep("", "think 0", [tc("a1", "list_logs", '{"host": "web')]))      # arguments cut off at max_tokens
            r7 = bf.msg_of(bf.chat(m7, 100, tools=bf.TOOLS))
            m7 += [{"role": "assistant", "content": "", "tool_calls": bf.history_tool_calls(r7["tool_calls"])}, {"role": "tool", "tool_call_id": "a1", "content": "ERROR"}]
            turn(m7, rep("", "think 1", [tc("a2")]))
            del sent[:]
            replies.append(rep("x"))
            bf.chat(m7, 100, tools=bf.TOOLS)
            chk("profile.on.history", m7[2]["tool_calls"][0]["function"]["arguments"] == "{}" and asst(sent[0]) == [("think 0", ""), ("think 1", "")],
                f"on: a turn whose arguments the history replaced with {{}} keeps its reasoning: {asst(sent[0])}")
            chk("profile.on.turnkey", bf._turn_key({"content": "c", "tool_calls": [tc("a1", "x", '{"a": 1}')]}) == json.dumps(["c", [["a1", "x", '{"a": 1}']]], sort_keys=True),
                "on: a turn with valid arguments keeps its exact key")
            state.SYSTEM_PREFIX = "PFX"
            m6 = [{"role": "user", "content": "no system message"}]
            turn(m6, rep("", "E", [tc("a1")]))
            del sent[:]
            replies.append(rep("x"))
            bf.chat(m6, 100, tools=bf.TOOLS)
            chk("profile.on.prefix", sent[0]["messages"][0] == {"role": "system", "content": "PFX"} and asst(sent[0]) == [("E", "")], "on: works together with an inserted system prefix (positions refer to the caller's list)")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


def selftest_reasoning_agent():
    """The real agent test, stubbed: off sends nothing back, on sends the first turn's reasoning with the second request."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with reasoning_fixture() as (_d, sent, replies):
            tc, rep, _turn, _convo, _asst = _reason_bits(sent, replies)
            for flag in (False, True):
                state.SEND_REASONING = flag
                _reset_reasoning()
                bf.KEYS.module = "agent"
                del sent[:]
                replies[:] = [rep("", "I should list the hosts first", [tc("c1")]), rep('{"attacker_ip": "203.0.113.77", "initial_host": "web01", "lateral_account": "svc_report", "lateral_target": "db01"}', "done")]
                with contextlib.redirect_stdout(io.StringIO()):
                    res = bf.test_agent()
                got = [m.get("reasoning_content") for m in sent[1]["messages"] if m["role"] == "assistant"]
                chk("profile.agent.flag", res["agent_score"] == 4 and len(sent) == 2 and got == (["I should list the hosts first"] if flag else [None]), f"test_agent (unchanged code) with the flag {'on' if flag else 'off'}: {got}")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


def selftest_reasoning_across():
    """Same module and first user message: a run start and a module attempt clear earlier reasoning."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with reasoning_fixture() as (_d, sent, replies):
            _tc, rep, _turn, _convo, _asst = _reason_bits(sent, replies)
            def across(between):
                bf.KEYS.module = "agent"
                _reset_reasoning()
                base = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
                del replies[:]
                replies.append(rep("C", "R1"))
                bf.chat(list(base), 100, tools=bf.TOOLS)
                between()
                bf.KEYS.module = "agent"
                del sent[:]
                four = base + [{"role": "assistant", "content": "C"}, {"role": "user", "content": "next"}]
                replies.append(rep("x"))
                bf.chat(four, 100, tools=bf.TOOLS)                                # assistant "C" at index 2; no 2-message request first, so only the reset can clear it
                return sent[0]
            state.SEND_REASONING = True
            a = across(lambda: bf._hold_start(None))                              # the run start run_one makes
            chk("profile.across.run", len(a["messages"]) == 4 and a["messages"][2].get("role") == "assistant" and a["messages"][2].get("content") == "C"
                and "reasoning_content" not in a["messages"][2],
                f"on: a later run with the same first message carries no earlier reasoning: {a['messages']}")
            b = across(lambda: bf._sig_module_end("agent"))
            chk("profile.across.attempt", len(b["messages"]) == 4 and b["messages"][2].get("role") == "assistant" and b["messages"][2].get("content") == "C"
                and "reasoning_content" not in b["messages"][2],
                f"on: a later attempt of the same module carries no earlier reasoning: {b['messages']}")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


def selftest_reasoning_forget():
    """No run start or module end: a reply with the same content and no reasoning drops the memory."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with reasoning_fixture() as (_d, sent, replies):
            _tc, rep, _turn, _convo, _asst = _reason_bits(sent, replies)
            bf.KEYS.module = "agent"
            _reset_reasoning()
            state.SEND_REASONING = True
            base = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
            del replies[:]
            replies.append(rep("C", "R1"))
            bf.chat(list(base), 100, tools=bf.TOOLS)
            replies.append(rep("C"))                                              # same content, no reasoning
            bf.chat(list(base), 100, tools=bf.TOOLS)
            del sent[:]
            replies.append(rep("x"))
            bf.chat(base + [{"role": "assistant", "content": "C"}, {"role": "user", "content": "next"}], 100, tools=bf.TOOLS)
            chk("profile.forget.same", len(sent[0]["messages"]) == 4 and sent[0]["messages"][2].get("content") == "C" and "reasoning_content" not in sent[0]["messages"][2],
                f"on: a reply with the same content and no reasoning makes the earlier reasoning forgotten: {sent[0]['messages']}")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


def selftest_reasoning_fp():
    """Fingerprints, row and run_start. chat() source stays the original. The model file is absent, so run_one does not start a server."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with reasoning_fixture() as (d, _sent, _replies):
            src = inspect.getsource(bf.chat)
            chk("profile.fp.chatsrc", src.startswith("def chat(messages, max_tokens, tools=None, cache_prompt=False):\n    body = {") and "reasoning" not in src, "module fingerprints still hash the original chat() source")
            cfg, mc, old = _reasoning_cfg(d)
            state.SEND_REASONING = False
            f_off, mf_off = bf.config_fp(cfg, mc, 4096), {m: bf.module_fp(m, cfg) for m in ("gen", "tools", "agent", "hard", "sqli")}
            state.SEND_REASONING = True
            f_on, mf_on = bf.config_fp(cfg, mc, 4096), {m: bf.module_fp(m, cfg) for m in ("gen", "tools", "agent", "hard", "sqli")}
            chk("profile.fp.config", f_off == old and f_on != old and mf_on == mf_off, "config_fp: unchanged without the flag, different with it; module fingerprints do not depend on it")
            bf.RESULTS, state.RECORD, state.REC = d, True, recorder.NullRecorder()
            with contextlib.redirect_stdout(io.StringIO()):
                row = bf.run_one(cfg, "m", mc, 4096, "20260101-000000", ["gen"], 1)
            ev = json.loads(open(os.path.join(d, row["live_file"]), encoding="utf-8").readline())
            chk("profile.fp.row", row["send_reasoning"] is True and row["config_fp"] == f_on and ev["send_reasoning"] is True, "row and run_start record send_reasoning")
            state.SEND_REASONING = False
            with contextlib.redirect_stdout(io.StringIO()):
                row = bf.run_one(cfg, "m", mc, 4096, "20260101-000001", ["gen"], 1)
            chk("profile.fp.off", row["send_reasoning"] is False and row["config_fp"] == old and "send_reasoning" in bf.HIST_COLS, "without the flag: send_reasoning false, earlier fingerprint")
            a = bf.build_parser().parse_args(["--send-reasoning"])
            chk("profile.fp.flag", a.send_reasoning is True and bf.build_parser().parse_args([]).send_reasoning is False, "--send-reasoning is off by default")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


def selftest_reasoning_forcejson():
    """--force-json: response_format only on sast/sqli/xss requests, and only with the flag."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with reasoning_fixture() as (d, _sent, _replies):
            state.SEND_REASONING = False
            cfg, mc, old = _reasoning_cfg(d)
            cap, plain = [], {"messages": [{"role": "user", "content": "x"}], "max_tokens": 8}
            bf._http_once = lambda method, path, body, timeout, box=None: cap.append(json.loads(json.dumps(body))) or {"choices": [{"message": {"content": "{}"}}]}
            def bodies():
                out = {}
                for m in ("gen", "tools", "agent", "hard", "scan", "sast", "sqli", "xss"):
                    bf.KEYS.module, cap[:] = m, []
                    bf.http("POST", "/v1/chat/completions", dict(plain))
                    out[m] = cap[0]
                return out
            allm = ("gen", "prefill", "tools", "agent", "hard", "sast", "sqli", "xss", "scan", "scanplus", "juiceshop")
            state.FORCE_JSON = False
            b_off, fj_off, mfj_off = bodies(), bf.config_fp(cfg, mc, 4096), {m: bf.module_fp(m, cfg) for m in allm}
            chk("profile.forcejson.off", all(b == plain for b in b_off.values()) and fj_off == old, f"--force-json off: no response_format anywhere, config_fp as before: {b_off['sast']}")
            def valid(v, s):         # the subset of JSON schema findings_schema uses
                t = s.get("type")
                if t == "object":
                    return isinstance(v, dict) and all(k in v for k in s.get("required", [])) and all(valid(v[k], p) for k, p in s.get("properties", {}).items() if k in v)
                if t == "array":
                    return isinstance(v, list) and all(valid(x, s["items"]) for x in v)
                return isinstance(v, str) if t == "string" else (isinstance(v, int) and not isinstance(v, bool)) if t == "integer" else False
            try:
                state.FORCE_JSON = True
                b_on, fj_on, mfj_on = bodies(), bf.config_fp(cfg, mc, 4096), {m: bf.module_fp(m, cfg) for m in allm}
                for s in ("sast", "sqli", "xss"):
                    rf = b_on[s].get("response_format") or {}
                    sch = (rf.get("json_schema") or {}).get("schema")
                    chk("profile.forcejson.schema", rf.get("type") == "json_schema" and sch == bf.findings_schema(s) and dict(b_on[s], response_format=None) == dict(plain, response_format=None),
                        f"--force-json on: {s} request carries the findings schema, nothing else changed: {rf}")
                    cases = sast_cases.load(s)
                    refs = [json.loads(v) for v in sast_cases.reference_answers(cases, s).values()]
                    chk("profile.forcejson.refs", refs and all(valid(r, sch) for r in refs) and valid({"findings": []}, sch), f"{s} schema accepts the reference answers and an empty list")
                    chk("profile.forcejson.shape", not valid({"findings": [{"cwe": 89}]}, sch) and not valid({}, sch), f"{s} schema validator rejects a wrong shape")
                    item = sch["properties"]["findings"]["items"]["properties"]
                    pr = sast_cases.build_prompt(cases[0], s)
                    chk("profile.forcejson.fields", all(f'"{k}":' in pr for k in item) and "enum" not in json.dumps(sch), f"{s} schema fields are the prompt's, values unconstrained: {sorted(item)}")
                chk("profile.forcejson.others", all(b_on[m] == plain for m in ("gen", "tools", "agent", "hard", "scan")), "--force-json on: gen/tools/agent/hard/scan requests unchanged")
                chk("profile.forcejson.fp", fj_on != fj_off and mfj_on == mfj_off, "--force-json: config_fp differs, module fingerprints do not")
                bf.RESULTS, state.RECORD = d, True
                with contextlib.redirect_stdout(io.StringIO()):
                    row = bf.run_one(cfg, "m", mc, 4096, "20260101-000002", ["gen"], 1)
                ev = json.loads(open(os.path.join(d, row["live_file"]), encoding="utf-8").readline())
                chk("profile.forcejson.row", row.get("force_json") is True and row["config_fp"] == fj_on and ev.get("force_json") is True and "force_json" in bf.HIST_COLS,
                    "row and run_start record force_json")
            finally:
                state.FORCE_JSON = False
            chk("profile.forcejson.flag", bf.build_parser().parse_args(["--force-json"]).force_json is True and bf.build_parser().parse_args([]).force_json is False, "--force-json is off by default")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_profile", [selftest_reasoning, selftest_profile, selftest_remote, selftest_remote_run]))
