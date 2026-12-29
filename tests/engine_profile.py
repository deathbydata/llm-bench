"""Engine self-tests: model profile, remote endpoint request path and run flow, --send-reasoning (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import engine.request as req
import contextlib
import csv
from datetime import datetime, timedelta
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
import time
import traceback
import types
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
    return {"messages": msgs, "temperature": 0.0, "seed": 42, "stream": False, "max_tokens": 50, "cache_prompt": True}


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
    seen, hw, hdrs, route = [], [], [], []       # route: [f(method, path) -> (status, object) or None], the stub's reply otherwise
    reply = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 20}}

    class H(http.server.BaseHTTPRequestHandler):
        def _any(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.command, self.path, raw))
            hdrs.append({k.lower(): v for k, v in self.headers.items()})
            status, out = (route[0](self.command, self.path) if route else None) or (200, reply)
            data = json.dumps(out).encode()
            self.send_response(status)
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
                                yield {"d": d, "port": port, "seen": seen, "hw": hw, "key": key, "env": env, "hdrs": hdrs, "route": route}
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
            want = {"messages": msgs, "temperature": 0.0, "seed": 42, "stream": False, "max_tokens": 50, "cache_prompt": True}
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
                    got = srv.parallel_tools_cap({"chat_template_caps": srv.template_caps(_Pop())})
                chk("profile.ptc.props", got is want, f"/props {props} -> {got!r}, want {want!r}")
            chk("profile.ptc.propsurl", asked and all(u == srv.BASE + "/props" for u in asked), f"GET /props on the harness's server: {asked[:1]}")
            n = len(asked)
            with _engine.patched(urllib.request, urlopen=fake):
                got = srv.template_caps(object())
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
                                         _module_table=lambda *a: {m: (lambda: {}) for m in bf.MODULES}, template_caps=lambda _p, _c=caps: _c if _c is None else {"supports_parallel_tool_calls": _c}):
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
               selftest_remote_env, selftest_remote_keychars, selftest_remote_scrub, selftest_remote_tokens, selftest_remote_temperature,
               selftest_remote_llama):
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
            got = []      # (send_reasoning, local body cache_prompt, hosted body has the field)
            for flag in (False, True):
                state.SEND_REASONING = flag
                bf.set_remote(None)
                bf.chat(msgs, 50)
                local = json.loads(seen[-1][2]).get("cache_prompt")
                _arm_remote(fx["port"], fx["env"])
                bf.chat(msgs, 50)
                got.append((flag, local, "cache_prompt" in json.loads(seen[-1][2])))
                state.SAMPLING_EXTRA = {}
            chk("profile.local.cacheprompt", got == [(False, True, False), (True, True, False)],
                f"every chat asks to reuse the prompt cache (caller left the default); hosted drops the field: {got}")
            flags = []    # (send_reasoning, module, caller's flag, what the inner chat got)
            def inner(messages, max_tokens, tools=None, cache_prompt=False):
                flags.append((state.SEND_REASONING, req.KEYS.module, asked, cache_prompt))
                return {"choices": [{"message": {"role": "assistant", "content": "ok"}}]}
            saved_module = req.KEYS.module
            try:
                for state.SEND_REASONING in (False, True):
                    for req.KEYS.module in ("gen", "prefill", "scan"):
                        for asked in (False, True):
                            req._profiled(inner)(msgs, 50, **({"cache_prompt": True} if asked else {}))
            finally:
                req.KEYS.module = saved_module
            chk("profile.local.cacheprompt.speed", len(flags) == 12 and all(f[3] is (f[2] or f[1] == "scan") for f in flags),
                f"speed tests keep the caller's cache flag, other modules always reuse: {flags}")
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


def selftest_remote_llama():
    """"server": "llama", request path: the four llama-server fields are sent, everything else as the hosted request;
    drop_fields still applies; /tokenize goes to the server root with the key; --force-json, a prefix, --send-reasoning."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _REMOTE_KEY
    four = {"cache_prompt": True, "top_k": 20, "min_p": 0.05, "repeat_penalty": 1.1}
    try:
        with remote_fixture() as fx:
            seen, queue, msgs = fx["seen"], fx["queue"], fx["msgs"]
            hosted = {"endpoint": f"http://127.0.0.1:{fx['port']}/v1/", "api_model": "m-ll", "api_key_env": fx["env"], "drop_fields": ["seed"]}
            state.SAMPLING_EXTRA = {"top_p": 0.9, "top_k": 20, "min_p": 0.05, "repeat_penalty": 1.1}
            def sent(mc):
                bf.set_remote(mc)
                bf.chat(msgs, 50)
                return seen[-1][0], seen[-1][1].get("authorization"), json.loads(seen[-1][2])
            _p, _a, hb = sent(hosted)
            path, auth, lb = sent(dict(hosted, server="llama"))
            chk("profile.llama.hosted", not set(four) & set(hb), f"no server key: the four fields are dropped: {sorted(hb)}")
            chk("profile.llama.fields", {k: lb.get(k, "absent") for k in four} == four, f"server llama: the four fields are sent: {lb}")
            chk("profile.llama.rest", path == "/v1/chat/completions" and auth == "Bearer " + key and {k: v for k, v in lb.items() if k not in four} == hb,
                f"server llama: URL, key and every other field as the hosted request: {path} {sorted(lb)}")
            _p, _a, b = sent(dict(hosted, server="llama", drop_fields=["seed", "top_k"], max_tokens_field="n_predict"))
            chk("profile.llama.drop", "top_k" not in b and "seed" not in b and b.get("min_p") == 0.05 and b.get("n_predict") == 50 and "max_tokens" not in b,
                f"server llama: drop_fields and max_tokens_field still apply: {sorted(b)}")
            bf.set_remote(dict(hosted, server="llama"))
            queue.append((200, {}, {"tokens": [1, 2, 3]}))
            n0 = len(seen)
            nt = bf.n_tokens("x" * 41)
            chk("profile.llama.tokenize", nt == 3 and len(seen) == n0 + 1 and seen[-1][0] == "/tokenize" and seen[-1][1].get("authorization") == "Bearer " + key
                and json.loads(seen[-1][2]) == {"content": "x" * 41}, f"server llama: /tokenize on the server root, with the key: {nt!r} {seen[-1][0]}")
            bf.set_remote(dict(hosted, server="llama", endpoint=hosted["endpoint"].replace("/v1/", "/box/v1")))
            queue.append((200, {}, {"tokens": [1]}))
            bf.n_tokens("x")
            chk("profile.llama.root", seen[-1][0] == "/box/tokenize", f"root = the endpoint without its trailing /v1: {seen[-1][0]}")
            bf.set_remote(dict(hosted, server="llama"))
            queue.append((401, {}, {"error": "bad key " + key}))
            try:
                bf.n_tokens("x"); err = ""
            except Exception as e:
                err = str(e)
            chk("profile.llama.refused", "401" in err and fx["env"] in err and key not in err, "a refused /tokenize names the variable, never the key")
            # --force-json and a system prefix
            with _engine.patched(state, FORCE_JSON=True, SYSTEM_PREFIX="PFX"):
                with _engine.patched(bf.KEYS, module="sast"):
                    _p, _a, b = sent(dict(hosted, server="llama"))
            chk("profile.llama.forcejson", b.get("response_format", {}).get("type") == "json_schema" and "PFX" in json.dumps(b["messages"]) and b.get("top_k") == 20,
                f"server llama: response_format and the prefix are sent: {sorted(b)}")
            # --send-reasoning: whether earlier reasoning fits is asked of the server's /tokenize, as for a local model
            plain = [{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"}, {"role": "user", "content": "q2"}]
            withr = [plain[0], dict(plain[1], reasoning_content="r" * 8000), plain[2]]
            with _engine.patched(state, RBUDGET_CTX=2048):
                n0 = len(seen)
                bf.set_remote(hosted)
                h = req._fit_reasoning(withr, plain, 100, None)
                nh = len(seen) - n0
                bf.set_remote(dict(hosted, server="llama"))
                queue.append((200, {}, {"tokens": [0] * 900}))
                l = req._fit_reasoning(withr, plain, 100, None)
            chk("profile.llama.reasoning", nh == 0 and h[1] is plain[1] and l is withr and seen[-1][0] == "/tokenize",
                "server llama: the reasoning is kept when the server's own count fits; hosted estimates and trims")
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
               selftest_remote_run_fingerprint, selftest_remote_run_flow, selftest_remote_run_llama_entry, selftest_remote_run_llama,
               selftest_remote_run_llama_fork, selftest_remote_run_llama_budget, selftest_remote_run_llama_budget_added,
               selftest_lane_rules, selftest_lane_runs):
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


_LL_PROPS = {"default_generation_settings": {"n_ctx": 8192}, "total_slots": 4, "model_path": "D:\\models\\Test-Q4.gguf", "model_alias": "alias-x",
             "build_info": "b9999-abc", "chat_template_caps": {"supports_parallel_tool_calls": True}}
_LL_REPLY = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 111, "completion_tokens": 22},
             "timings": {"prompt_n": 111, "prompt_per_second": 900.04, "predicted_n": 22, "predicted_per_second": 77.7}}
_LL_FIELDS = ("server_n_ctx", "server_model", "server_build", "server_slots", "tmpl_parallel_tools")


def _ll_route(props=(200, _LL_PROPS), chat=(200, _LL_REPLY)):
    return lambda method, path: props if path == "/props" else (200, {"tokens": [0] * 6000}) if path == "/tokenize" else chat


def _ll_entry(rm):
    return dict(rm, endpoint=rm["endpoint"].replace("/v1x", "/v1"), server="llama", args=["--x", "1"],
                sampling={"temperature": 0.6, "top_k": 20, "min_p": 0.05, "repeat_penalty": 1.1})


def selftest_remote_run_llama_entry():
    """"server": the accepted value, the fingerprint (pinned from before the key existed), --list-models."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _RUN_KEY
    try:
        with remote_run_fixture() as fx:
            ep = {"endpoint": "http://127.0.0.1:1/v1", "api_model": "m", "ctx": [1]}
            for mc, want in ((dict(ep, server="llama"), True), (dict(ep, server="vllm"), False), (dict(ep, server=""), False), (dict(ep, server=None), False),
                             (dict(ep, server=["llama"]), False), ({"path": "x.gguf", "ctx": [1], "server": "llama"}, False)):
                try:
                    bf.check_entry(mc); got, why = True, ""
                except ValueError as e:
                    got, why = False, str(e)
                chk("profile.llama.entry", got is want and (want or "server" in why), f"check_entry server={mc['server']!r} path={'path' in mc}: {got} {why!r}")
            state.SAMPLING_SEED = 42
            pin = {"endpoint": "https://api.example.com/v1", "api_model": "m-pin", "api_key_env": "X_KEY", "ctx": [4096], "drop_fields": ["seed"],
                   "sampling": {"temperature": 0.6, "top_p": 0.95, "top_k": 20, "min_p": 0.05, "repeat_penalty": 1.1}}
            bare = {k: v for k, v in pin.items() if k != "sampling"}
            cfg0 = {"models": {}}
            got = [bf.config_fp(cfg0, m, 4096) for m in (pin, bare)]
            chk("profile.llama.fppin", got == ["b67ff8beb9e1", "055ad02684e7"], f"config_fp of an entry without server is the value of develop 75710c6: {got}")
            f = bf.config_fp(cfg0, dict(pin, server="llama"), 4096)
            chk("profile.llama.fp", f not in got and f != bf.config_fp(cfg0, dict(pin, server="llama", sampling=dict(pin["sampling"], top_k=40)), 4096),
                "config_fp with server llama differs, and the sampling values count")
            _l, _lm, rm, cfg, cfgp, common = _remote_world(fx["d"], fx["port"], fx["env"])
            cfg["models"]["ll"] = _ll_entry(rm)
            cfg["models"]["bad"] = dict(rm, server="ollama")
            with open(cfgp, "w", encoding="utf-8") as fh:
                json.dump(cfg, fh)
            lines = []
            bf.list_models(cfgp, out=lines.append)
            chk("profile.llama.list", any("remote llama-server 127.0.0.1 model m-run" in l for l in lines if l.strip().startswith("ll "))
                and any("remote 127.0.0.1 model m-run" in l for l in lines if l.strip().startswith("rm ")), f"--list-models: {lines}")
            code, _out = _run_main(common + ["--models", "bad"])
            chk("profile.llama.badrun", isinstance(code, str) and "server" in code and not fx["seen"], f"a bad server value exits before any request: {code!r}")
            chk("profile.llama.cols", {"remote_server"} | set(_LL_FIELDS) <= set(bf.HIST_COLS), "history.csv has the columns")
    except Exception as e:
        _caught(fails, key, e, "run flow raised")
    return _scrubbed(fails, key)


def selftest_remote_run_llama():
    """A run with "server": "llama" against the stub: /props facts, real timings, prefill, a reply without timings, no
    /props, a server context that is too small, and the key in no file."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _RUN_KEY
    try:
        with remote_run_fixture() as fx:
            d, seen, hdrs, route = fx["d"], fx["seen"], fx["hdrs"], fx["route"]
            _l, _lm, rm, cfg, cfgp, common = _remote_world(d, fx["port"], fx["env"])
            ll = cfg["models"]["ll"] = _ll_entry(rm)
            with open(cfgp, "w", encoding="utf-8") as fh:
                json.dump(cfg, fh)
            out = io.StringIO()
            def one(tag, tests, ctx=4096, ent=ll):
                del seen[:], hdrs[:]
                out.seek(0); out.truncate()
                with contextlib.redirect_stdout(out):
                    row = bf.run_one(cfg, "ll", ent, ctx, tag, tests, 1)
                return row, _run_start_of(os.path.join(bf.RESULTS, "live", f"{tag}_ll_{ctx}.jsonl"))
            state.RECORD = True
            os.makedirs(bf.RESULTS, exist_ok=True)
            # through main(): notice for args, history.csv
            route[:] = [_ll_route()]
            code, text = _run_main(common + ["--models", "ll", "--tests", "gen"])
            hist = os.path.join(bf.RESULTS, "history.csv")
            h = (list(csv.DictReader(open(hist, newline="", encoding="utf-8"))) or [{}])[-1] if os.path.isfile(hist) else {}
            chk("profile.llama.history", code is None and h.get("remote_server") == "llama" and h.get("remote") == "True" and h.get("api_model") == "m-run"
                and [h.get(k) for k in _LL_FIELDS] == ["8192", "Test-Q4.gguf", "b9999-abc", "4", "True"], f"history.csv: {code!r} {[(k, h.get(k)) for k in _LL_FIELDS]}")
            chk("profile.llama.speed", h.get("gen_tps") == "77.7" and h.get("speed_estimated") == "False", f"real tok/s, not estimated: {h.get('gen_tps')} {h.get('speed_estimated')}")
            blank = ("load_s", "vram_baseline_mib", "vram_model_mib", "vram_peak_mib", "ram_baseline_gb", "ram_used_by_model_gb", "free_ram_after_load_gb", "free_ram_end_gb")
            chk("profile.llama.hardware", h and not fx["hw"] and not any(h.get(k) for k in blank), f"no server start, hardware fields blank: {fx['hw']}")
            chk("profile.llama.argsnote", text.count("args") == 1 and "ignored" in text, f"one notice that args are ignored: {text[:400]!r}")
            chk("profile.llama.props", seen and seen[0][:2] == ("GET", "/props") and hdrs[0].get("authorization") == "Bearer " + key
                and [p for _m, p, _b in seen].count("/props") == 1 and all(p == "/v1/chat/completions" for _m, p, _b in seen[1:]),
                f"/props once, first, with the key: {[(m, p) for m, p, _b in seen]}")
            chk("profile.llama.budget.history", h.get("reasoning_budget") == "8192" and h.get("reasoning_budget_source") == "global", f"history.csv: the default budget: {h.get('reasoning_budget')!r}")
            b = json.loads(seen[-1][2] or b"{}")
            chk("profile.llama.body", b.get("top_k") == 20 and b.get("min_p") == 0.05 and b.get("repeat_penalty") == 1.1 and "cache_prompt" in b
                and "reasoning_budget_tokens" not in b, f"the entry's profile is sent, no thinking-budget field (gen): {sorted(b)}")
            # prefill: sized with the server's /tokenize, timed by its timings
            row, ev = one("pre", ["prefill"])
            pf = (row.get("prefill") or [{}])[0]
            chk("profile.llama.prefill", row["module_status"] == {"prefill": "ok"} and pf.get("pp_tps") == 900.0 and pf.get("gen_tps") == 77.7 and pf.get("prompt_n") == 111
                and any(p == "/tokenize" for _m, p, _b in seen), f"prefill runs with real timings: {row['module_status']} {pf}")
            want = {"remote_server": "llama", "server_n_ctx": 8192, "server_model": "Test-Q4.gguf", "server_build": "b9999-abc", "server_slots": 4, "tmpl_parallel_tools": True}
            chk("profile.llama.facts", {k: row.get(k) for k in want} == want == {k: ev.get(k) for k in want}, f"facts on the row and in run_start: {[(k, row.get(k), ev.get(k)) for k in want]}")
            evs = [json.loads(l) for l in open(os.path.join(bf.RESULTS, "live", "pre_ll_4096.jsonl"), encoding="utf-8")]
            chk("profile.llama.recorder", sum(e["ev"] == "request" for e in evs) == sum(p.endswith("/chat/completions") for _m, p, _b in seen) == 1 and evs[0]["ev"] == "run_start",
                "the recording holds the chat requests only: /props and /tokenize are no request events")
            chk("profile.llama.settings", (ev.get("settings") or {}).get("remote_server") == "llama", "run_start settings name the mode")
            # a reply without timings: the estimate, flagged
            route[:] = [_ll_route(chat=(200, {k: v for k, v in _LL_REPLY.items() if k != "timings"}))]
            row, _ev = one("not", ["gen"])
            chk("profile.llama.fallback", row.get("speed_estimated") is True and row.get("gen_tps") and row["gen_tps"] != 77.7, f"no timings: estimated and flagged: {row.get('gen_tps')}")
            route[:] = [_ll_route(chat=(200, {"choices": _LL_REPLY["choices"]}))]
            row, _ev = one("nospeed", ["gen"])
            chk("profile.llama.nospeed", row.get("gen_tps") is None and "speed_estimated" not in row, f"no timings and no usage: no speed, so no flag that calls it measured: {row.get('speed_estimated')!r}")
            # one failed read of /props, then an answer
            n = []
            route[:] = [lambda m, p: (n.append(1) or ((503, {"error": "loading"}) if len(n) == 1 else (200, _LL_PROPS))) if p == "/props" else (200, _LL_REPLY)]
            with _engine.patched(bf, REMOTE_SLEEP=lambda s: None):
                row, _ev = one("retry", ["gen"])
                chk("profile.llama.retry", len(n) == 2 and row.get("server_n_ctx") == 8192, f"/props is retried once: {len(n)} {row.get('server_n_ctx')}")
                # no /props: blanks, one warning, the run goes on
                for tag, bad in (("np404", (404, {"error": key})), ("nplist", (200, [1])), ("npodd", (200, {"default_generation_settings": 5, "total_slots": True, "model_path": 7}))):
                    route[:] = [_ll_route(props=bad)]
                    row, ev = one(tag, ["gen"])
                    chk("profile.llama.noprops", row["module_status"] == {"gen": "ok"} and not row["error"] and all(k in row and row[k] is None for k in _LL_FIELDS)
                        and ev.get("remote_server") == "llama" and row.get("gen_tps") == 77.7, f"{tag}: facts blank, run completed: {row['module_status']} {[row.get(k) for k in _LL_FIELDS]}")
                    chk("profile.llama.warning", out.getvalue().count("/props") == 1 and key not in out.getvalue(), f"{tag}: one warning without the key")
            # a server context below the one asked for: stopped before any chat request; equal or larger goes on
            route[:] = [_ll_route()]
            row, _ev = one("small", ["gen", "tools"], ctx=16384)
            chk("profile.llama.small", [p for _m, p, _b in seen] == ["/props"] and "8192" in row["error"] and "16384" in row["error"]
                and all(v.startswith("error: not run") for v in row["module_status"].values()) and row.get("server_n_ctx") == 8192, f"smaller server context: {row['error']!r} {row['module_status']}")
            chk("profile.llama.cleared", state.REMOTE is None, "remote target cleared")
            row, _ev = one("equal", ["gen"], ctx=8192)
            chk("profile.llama.equal", row["module_status"] == {"gen": "ok"}, f"equal context runs: {row['error']!r}")
            # the hosted mode: no /props, no new field
            row, ev = one("host", ["gen", "prefill"], ent={k: v for k, v in ll.items() if k != "server"})
            chk("profile.llama.hostedrow", not any(k in row or k in ev for k in ("remote_server",) + _LL_FIELDS) and not any(p == "/props" for _m, p, _b in seen)
                and row["module_status"]["prefill"].startswith("skipped") and "speed_estimated" not in row, f"no server key: as before: {row['module_status']}")
            # a missing key variable: the run ends with its name, nothing is sent
            os.environ[fx["env"]] = ""
            with _engine.patched(bf, REMOTE_SLEEP=lambda s: None):
                row, _ev = one("nokey", ["gen"])
            os.environ[fx["env"]] = key
            chk("profile.llama.nokey", not seen and fx["env"] in json.dumps(row), f"no key: nothing sent: {row.get('error')!r}")
            for root, _ds, fs in os.walk(d):
                for fn in fs:
                    with open(os.path.join(root, fn), "rb") as f:
                        chk("profile.llama.nofile", key.encode() not in f.read(), f"key found in {fn}")
    except Exception as e:
        _caught(fails, key, e, "run flow raised")
    return _scrubbed(fails, key)


def selftest_remote_run_llama_fork():
    """A fork of a run made with "server": "llama" sends the same fields; an entry that gained or lost the key since is refused."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _RUN_KEY
    try:
        with remote_run_fixture() as fx:
            d, seen = fx["d"], fx["seen"]
            _l, _lm, rm, cfg, cfgp, common = _remote_world(d, fx["port"], fx["env"])
            ll = _ll_entry(rm)
            def write(ent):
                cfg["models"]["ll"] = ent
                with open(cfgp, "w", encoding="utf-8") as fh:
                    json.dump(cfg, fh)
            fx["route"][:] = [_ll_route()]
            state.RECORD = True
            os.makedirs(os.path.join(bf.RESULTS, "forks"), exist_ok=True)
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_one(cfg, "ll", ll, 4096, "par", ["tools"], 1)
            chats = lambda: [json.loads(b) for _m, p, b in seen if p.endswith("/chat/completions")]
            parent = chats()
            evs = [json.loads(l) for l in open(os.path.join(bf.RESULTS, "live", "par_ll_4096.jsonl"), encoding="utf-8")]
            rid = [e["id"] for e in evs if e["ev"] == "request"][4]
            sysf = os.path.join(bf.RESULTS, "forks", "s.txt")
            with open(sysf, "w", encoding="utf-8") as f:
                f.write("EDITED")
            argv = ["--config", cfgp, "--models", "ll", "--viz", "off", "--no-keys", "--fork-from", "par_ll_4096", "--fork-rid", str(rid), "--fork-system-file", sysf]
            write(ll)
            del seen[:]
            code, text = _run_main(argv)
            got = chats()
            cut = lambda b: {k: v for k, v in b.items() if k != "messages"}
            chk("profile.llama.fork", code is None and len(got) == 1 and cut(got[0]) == cut(parent[4]) and {"cache_prompt", "top_k", "min_p", "repeat_penalty"} <= set(got[0])
                and "EDITED" in json.dumps(got[0]["messages"]), f"the fork's live request carries the parent's fields: {code!r} {len(got)} {text[-200:]!r}")
            write({k: v for k, v in ll.items() if k != "server"})
            del seen[:]
            code, _t = _run_main(argv)
            chk("profile.llama.forklost", isinstance(code, str) and "server" in code and not seen, f"the entry lost its server key: refused before any request: {code!r}")
    except Exception as e:
        _caught(fails, key, e, "run flow raised")
    return _scrubbed(fails, key)


def selftest_lane_rules():
    """#254: the "lane" flag, "lane_sampling", and the served name taken from /props."""
    from engine import runner
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    def ok(fn, *a):
        try:
            fn(*a)
            return True
        except ValueError:
            return False
    ep = {"endpoint": "http://127.0.0.1:1/v1", "api_model": "m", "ctx": [1]}
    got = [ok(bf.check_entry, m) for m in (dict(ep, server="llama", lane=True), dict(ep, lane=False), {"path": "x", "lane": False}, dict(ep, lane=True), {"path": "x", "lane": True},
                                           dict(ep, server="llama", lane="yes"), dict(ep, server="llama", lane=None))]
    chk("profile.lane.entry", got == [True] * 3 + [False] * 4, f"lane: true or false, true only with server llama: {got}")
    good = {"match": "a", "sampling": {"top_k": 20}}
    got = [ok(runner.check_lane_sampling, c) for c in ({}, {"lane_sampling": [good]}, {"lane_sampling": good}, {"lane_sampling": [dict(good, match=" ")]},
                                                       {"lane_sampling": [{"match": "a"}]}, {"lane_sampling": [dict(good, sampling={"nope": 1})]})]
    chk("profile.lane.family.rules", got == [True] * 2 + [False] * 4, f"lane_sampling is checked: {got}")
    names = [runner.served_name({"model_path": p}) for p in ("D:\\m\\Test-Q4.gguf", "/m/Big-Q4-00001-of-00003.gguf", "/m/" + "d" * 250 + "/New.GGUF", "plain", "", None, 7)]
    chk("profile.lane.name", names == ["Test-Q4", "Big-Q4", "New", "plain", None, None, None] and runner.served_name({"model_alias": "x"}) is None,
        f"served name: no folder, .gguf or shard number; an alias is no model file: {names}")
    from engine.server import props_facts
    fam = {"lane_sampling": [{"match": "fam-", "sampling": {"top_k": 7}}]}
    pick = lambda p: runner.lane_entry(fam, {}, {**props_facts({"model_path": p}), "served_name": runner.served_name({"model_path": p})})[1]
    got = [pick("/m/fam-" + "d" * 250 + "/New.gguf"), pick("/m/fam-x/New.gguf"), pick("/m/Fam-New-00001-of-00002.gguf")]
    chk("profile.lane.family.file", got == ["entry", "entry", "family"], f"a match in the file name only, also when a long path cuts server_model to its folder: {got}")
    fp = lambda m: bf.config_fp({"models": {}}, m, 4096)
    chk("profile.lane.fp", fp(dict(ep, server="llama", lane=True)) == fp(dict(ep, server="llama")), "the flag is not in config_fp")
    return fails


def selftest_lane_runs():
    """#254: runs of a "lane" entry against the stub: named by the served file, sampling by family, the rerun lookup, two lanes,
    a model changed during the run, an unreadable second read, a cancelled run, no model file, and a fork."""
    import scores
    from engine import cli, runner
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key = _RUN_KEY
    try:
        with remote_run_fixture() as fx:
            seen, hist = fx["seen"], os.path.join(bf.RESULTS, "history.csv")
            _l, _lm, rm, cfg, cfgp, _c = _remote_world(fx["d"], fx["port"], fx["env"])
            lane = dict({k: v for k, v in _ll_entry(rm).items() if k != "args"}, lane=True)
            cfg["models"] = {"lane-a": lane, "lane-b": dict(lane, endpoint=lane["endpoint"].replace("/v1", "/b/v1"))}
            cfg["lane_sampling"] = [{"match": "FAM-", "sampling": {"temperature": 0.3, "top_k": 7}}, {"match": "fam-one", "sampling": {"temperature": 0.9}}]
            with open(cfgp, "w", encoding="utf-8") as fh:
                json.dump(cfg, fh)
            props = lambda f: (200, dict(_LL_PROPS, model_path="/models/" + f))
            ONE, TWO = props("Fam-One-Q4-00001-of-00002.gguf"), props("Other-Q5.gguf")
            def serve(*answers):        # the /props answers in order; the last one stays
                left = list(answers)
                fx["route"][:] = [lambda m, p: (left.pop(0) if len(left) > 1 else left[0]) if p.endswith("/props")
                                  else (200, {"tokens": [0] * 10}) if p.endswith("/tokenize") else (200, _LL_REPLY)]
            def run(*argv, name="lane-a", rerun="always", tests="gen"):
                del seen[:]
                had = set(glob.glob(os.path.join(bf.RESULTS, "2*.json")))
                code, text = _run_main(["--config", cfgp, "--viz", "off", "--no-keys", "--models", name, *(argv or ("--tests", tests, "--rerun", rerun))])
                new = [p for p in glob.glob(os.path.join(bf.RESULTS, "2*.json")) if p not in had]
                rows = [r for p in new for r in json.load(open(p, encoding="utf-8"))["rows"]]
                return code, text, rows[0] if rows else {}, [json.loads(b) for _m, p, b in seen if p.endswith("/chat/completions")]
            quick = types.SimpleNamespace(time=time.time, sleep=lambda s: None, strftime=time.strftime)
            with _engine.patched(cli, time=quick), _engine.patched(bf, REMOTE_SLEEP=lambda s: None):
                serve(ONE)
                code, text, a, sent = run(rerun="never")
                chk("profile.lane.row", code is None and a.get("model") == "lane-a" and a.get("served_name") == "Fam-One-Q4" == a.get("served_end") and "served_changed" not in a
                    and a["module_status"] == {"gen": "ok"} and not a["error"], f"the row keeps the entry name and is named by the served file: {code!r} {a}")
                chk("profile.lane.family", a.get("sampling_from") == "family" and {(b.get("temperature"), b.get("top_k"), b.get("min_p")) for b in sent} == {(0.3, 7, None)},
                    f"the first family match reaches the request: {a.get('sampling_from')} {sent[:1]}")
                h = list(csv.DictReader(open(hist, newline="", encoding="utf-8")))[-1]
                chk("profile.lane.history", h.get("served_name") == "Fam-One-Q4" and h.get("sampling_from") == "family" and "not in HIST_COLS" not in text, f"history.csv: {h.get('served_name')!r}")
                code, text, r, sent = run(rerun="never")
                chk("profile.lane.skip", not r and not sent and "Nothing to run" in text, f"the same model on the same lane is skipped: {text[-200:]!r}")
                serve(TWO)
                code, text, b, sent = run(rerun="never")
                chk("profile.lane.noskip", b.get("served_name") == "Other-Q5" and b["module_status"] == {"gen": "ok"} and sent, f"a second model on the lane is not skipped: {text[-200:]!r}")
                chk("profile.lane.fallback", b.get("sampling_from") == "entry" and {(x.get("temperature"), x.get("top_k")) for x in sent} == {(0.6, 20)}, f"no match: the entry's own sampling: {sent[:1]}")
                serve(ONE)
                _c, _t, a2, _s = run(name="lane-b")
                chk("profile.lane.group", a2["config_fp"] != a["config_fp"] and scores.config_key(a) == scores.config_key(a2) == "Fam-One-Q4|4096|temperature 0.3, top_k 7, thinking budget 8192"
                    and scores.config_key(b) != scores.config_key(a), f"one model on two lanes is one configuration: {scores.config_key(a2)}")
                serve(ONE, TWO)         # planned while ONE is served (gen is skipped), another model by the time it starts
                _c, text, r, _s = run(rerun="never", tests="gen,tools")
                chk("profile.lane.planned", r.get("served_name") == "Other-Q5" and set(r["module_status"].values()) == {"ok"}, f"a plan made for another model skips nothing: {r.get('module_status')}")
                serve(ONE, (503, {"error": "loading"}), (503, {"error": "loading"}), TWO)      # the lane is loading another model when the plan is checked again
                _c, text, r, _s = run(rerun="never", tests="gen,tools")
                chk("profile.lane.planned.unread", r.get("served_name") == "Other-Q5" and set(r["module_status"].values()) == {"ok"}, f"a lane that cannot be read before the start: no test is skipped: {r.get('module_status')}")
                serve(ONE, TWO)
                _c, text, sw, _s = run()
                chk("profile.lane.changed", sw.get("served_changed") is True and (sw["served_name"], sw["served_end"]) == ("Fam-One-Q4", "Other-Q5") and not sw["error"] and "changed during the run" in text
                    and not scores.rankable(sw) and sw["module_status"] == {"gen": "ok"}, f"a swap during the run is flagged and is no error: {sw}")
                real = runner.note
                def badnote(msg):
                    if "changed during the run" in msg:
                        raise UnicodeEncodeError("charmap", msg, 0, 1, "stub")
                    real(msg)
                serve(ONE, TWO)
                try:
                    with _engine.patched(runner, note=badnote):
                        _c, _t, r, _s = run()
                except UnicodeEncodeError as e:
                    r = {"raised": str(e)}
                chk("profile.lane.changed.print", r.get("served_changed") is True and r.get("error") == "", f"a warning that cannot be printed does not lose the run: {r}")
                want = {("Fam-One-Q4", "lane-a"), ("Other-Q5", "lane-a"), ("Fam-One-Q4", "lane-b")}
                prior = {(k[3], r["model"]) for k, r in bf.load_prior(bf.RESULTS).items() if k[1] == "gen"}
                chk("profile.lane.prior", prior == want and not any(r.get("served_changed") for r in bf.load_prior(bf.RESULTS).values()), f"the lookup leaves the changed run out: {prior}")
                serve(ONE, (404, {"error": "x"}))
                _c, _t, r, _s = run()
                chk("profile.lane.unread", "served_end" in r and r["served_end"] is None and "served_changed" not in r and not r["error"] and scores.rankable(r), f"an unreadable second read changes nothing else: {r}")
                serve(ONE, (404, {"error": "x"}))
                def stop(*a, **k):
                    raise KeyboardInterrupt()
                with _engine.patched(runner, run_modules=stop):
                    code, _t, r, _s = run()
                chk("profile.lane.cancel", code == 130 and r.get("error") == "cancelled" and r.get("served_name") == "Fam-One-Q4" and r["served_end"] is None and [p for _m, p, _b in seen] == ["/props"] * 2
                    and state.REMOTE is None, f"a cancelled run is saved, after one short second read: {code!r} {[p for _m, p, _b in seen]}")
                for tag, bad in (("alias", (200, {k: v for k, v in _LL_PROPS.items() if k != "model_path"})), ("down", (503, {"error": "x"}))):
                    serve(bad)
                    _c, _t, r, sent = run()
                    chk("profile.lane.nofile", not sent and "model file" in r["error"] and "could not be read" in r["error"] and r["module_status"]["gen"].startswith("error: not run"), f"{tag}: no model file, no test: {r.get('error')!r}")
                def at(n, name):        # a run with the thinking budget n, as settings.json would give it
                    with _engine.patched(bf, effective_budget=lambda c, m: (n, "global")):
                        return run(name=name, rerun="never")
                cfg["models"]["plain"] = {k: v for k, v in lane.items() if k != "lane"}
                with open(cfgp, "w", encoding="utf-8") as fh:
                    json.dump(cfg, fh)
                for name in ("lane-a", "plain"):
                    serve(props("Budget-Q4.gguf"))
                    ran = [(r.get("reasoning_budget"), bool(sent)) for _c, _t, r, sent in (at(n, name) for n in (4096, 4096, 1024, 1024, 4096, None, 512))]
                    chk("profile.lane.budget", ran == [(4096, True), (None, False), (1024, True), (None, False), (None, False), (None, True), (None, False)],
                        f"{name}: a test is skipped only at the same thinking budget, or when the earlier run records none: {ran}")
                # a fork runs with the family's sampling, so it is compared with that
                serve(ONE)
                _c, _t, r, _s = run(tests="tools")
                rec = os.path.join(bf.RESULTS, r["live_file"])
                rid = [e["id"] for e in map(json.loads, open(rec, encoding="utf-8")) if e["ev"] == "request"][4]
                os.makedirs(os.path.join(bf.RESULTS, "forks"), exist_ok=True)
                sysf = os.path.join(bf.RESULTS, "forks", "s.txt")
                with open(sysf, "w", encoding="utf-8") as f:
                    f.write("EDITED")
                code, text, _r, sent = run("--fork-from", os.path.basename(rec)[:-6], "--fork-rid", str(rid), "--fork-system-file", sysf)
                chk("profile.lane.fork", code is None and len(sent) == 1 and sent[0].get("top_k") == 7, f"a fork of a lane's run: {code!r} {len(sent)}")
                serve(props("Fam-One-Q5.gguf"))     # the same family, so the same sampling, but another model
                code, text, _r, sent = run("--fork-from", os.path.basename(rec)[:-6], "--fork-rid", str(rid), "--fork-system-file", sysf)
                chk("profile.lane.fork.model", isinstance(code, str) and "Fam-One-Q5" in code and not sent, f"a fork on a lane that serves another model is refused: {code!r} {len(sent)}")
    except Exception as e:
        _caught(fails, key, e, "lane runs raised")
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
            want = {"messages": probe, "temperature": 0.0, "seed": 42, "stream": False, "max_tokens": 50, "cache_prompt": True, "tools": bf.TOOLS, "tool_choice": "auto"}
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


_EF_CAPS = {"supports_parallel_tool_calls": True, "supports_reasoning_effort": True, "reasoning_effort_levels": ["low", "high", "xhigh"],
            "reasoning_effort_rejected": ["medium", "off"]}
_EF_LOW, _EF_OFF = {"reasoning_effort": "low"}, {"enable_thinking": False}


def selftest_remote_run_llama_budget():
    """The global thinking budget with "server": "llama" (#199): body, row, run_start and events as a local run; off, a pin,
    drop_fields and a hosted entry send nothing; config_fp ignores it; a fork carries it."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    key, two = _RUN_KEY, ("reasoning_budget", "reasoning_budget_source")
    try:
        with remote_run_fixture() as fx:
            d, seen = fx["d"], fx["seen"]
            _l, lm, rm, cfg, cfgp, common = _remote_world(d, fx["port"], fx["env"])
            ll = cfg["models"]["ll"] = _ll_entry(rm)
            with open(cfgp, "w", encoding="utf-8") as fh:
                json.dump(cfg, fh)
            fx["route"][:] = [_ll_route()]
            state.RECORD = True
            os.makedirs(os.path.join(bf.RESULTS, "forks"), exist_ok=True)
            chats = lambda: [json.loads(b) for _m, p, b in seen if p.endswith("/chat/completions")]
            def one(tag, ent, on=True, test="tools", name="ll"):
                del seen[:]
                state.RBUDGET_GLOBAL, state.RBUDGET, state.RBUDGET_FORK = on, 2048, None
                with contextlib.redirect_stdout(io.StringIO()):
                    row = bf.run_one(cfg, name, ent, 8192, tag, [test], 1)
                with open(os.path.join(bf.RESULTS, "live", f"{tag}_{name}_8192.jsonl"), encoding="utf-8") as f:
                    evs = [json.loads(l) for l in f]
                return row, evs, chats()
            limits = lambda bs, k="max_completion_tokens": [(b.get("reasoning_budget_tokens"), b.get(k)) for b in bs]
            with _engine.patched(bf, port_in_use=lambda: False, start_server=lambda *a: (types.SimpleNamespace(poll=lambda: None), None),
                                 wait_ready=lambda *a: (1.0, None), stop_server=lambda *a: None, vram_used_mib=lambda: 1000, free_ram_gb=lambda: 10.0,
                                 total_ram_gb=lambda: 32.0):
                lrow, levs, lsent = one("bloc", lm, name="loc")
            row, evs, sent = one("bon", ll)
            off_row, off_evs, off = one("boff", ll, on=False)
            own = [b["max_completion_tokens"] for b in off]
            chk("profile.llama.budget.sent", sent and limits(sent) == [(2048, n + 2048) for n in own] == limits(lsent, "max_tokens"),
                f"the limit and the padded max_tokens, as a local run: {limits(sent)[:2]} local {limits(lsent, 'max_tokens')[:2]} own {own[:2]}")
            start = lambda es: {k: es[0]["settings"].get(k) for k in ("reasoning_budget_global",) + two}
            reqs = lambda es: [(e["max_tokens"], e.get("max_tokens_sent"), e.get("reasoning_budget_sent")) for e in es if e["ev"] == "request"]
            chk("profile.llama.budget.record", [row.get(k) for k in two] == [2048, "global"] == [lrow.get(k) for k in two] and start(evs) == start(levs)
                and reqs(evs) == reqs(levs) == [(n, n + 2048, 2048) for n in own], f"row, run_start and request events as a local run: {[row.get(k) for k in two]} {start(evs)} {reqs(evs)[:2]}")
            chk("profile.llama.budget.off", off and not any("reasoning_budget_tokens" in b for b in off) and off_row.get("reasoning_budget", 0) is None
                and off_row.get("reasoning_budget_source") == "entry", f"global off: nothing sent or padded: {limits(off)[:2]} {[off_row.get(k) for k in two]}")
            chk("profile.llama.budget.fp", row["config_fp"] == off_row["config_fp"] and row["module_fps"] == off_row["module_fps"], "the budget is in no fingerprint, as for a local model")
            for tag, ent in (("bpin", dict(ll, reasoning_budget_pin=True)), ("bdrop", dict(ll, drop_fields=["seed", "reasoning_budget_tokens"])), ("bhost", {k: v for k, v in ll.items() if k != "server"})):
                r, es, got = one(tag, ent)
                chk(f"profile.llama.budget.{tag}", limits(got) == [(None, n) for n in own] and not r.get("reasoning_budget") and not any("reasoning_budget_sent" in e for e in es)
                    and (tag != "bhost" or not any(k in r for k in two)), f"nothing sent or padded: {limits(got)[:2]} {[r.get(k) for k in two]}")
            _r, _e, got = one("bgen", ll, test="gen")
            chk("profile.llama.budget.gen", got and not any("reasoning_budget_tokens" in b for b in got), f"gen is a speed test: no limit: {limits(got)}")
            # a fork: the parent's budget; a parent recorded before #199 (global on, no budget): nothing
            rid = [e["id"] for e in evs if e["ev"] == "request"][4]
            old = os.path.join(bf.RESULTS, "live", "bold_ll_8192.jsonl")
            with open(old, "w", encoding="utf-8") as f:
                for e in evs:
                    e = {k: v for k, v in e.items() if k not in ("max_tokens_sent", "reasoning_budget_sent")}
                    if e["ev"] == "run_start":
                        e["settings"] = dict(e["settings"], reasoning_budget=None, reasoning_budget_source="entry")
                    f.write(json.dumps(e) + "\n")
            sysf = os.path.join(bf.RESULTS, "forks", "s.txt")
            with open(sysf, "w", encoding="utf-8") as f:
                f.write("EDITED")
            for parent, want in (("bon_ll_8192", (2048, own[4] + 2048)), ("bold_ll_8192", (None, own[4]))):
                del seen[:]
                code, text = _run_main(["--config", cfgp, "--models", "ll", "--viz", "off", "--no-keys", "--fork-from", parent, "--fork-rid", str(rid), "--fork-system-file", sysf])
                chk("profile.llama.budget.fork", code is None and limits(chats()) == [want], f"a fork of {parent}: {code!r} {limits(chats())}, want {want} {text[-200:]!r}")
    except Exception as e:
        _caught(fails, key, e, "run flow raised")
    return _scrubbed(fails, key)


def selftest_remote_run_llama_budget_added():
    """#199: the hard test's requests to a "server": "llama" entry carry the limit, also the ones the harness adds (empty retry,
    forced final, re-ask, continuation), with the same bodies as a local run; a hosted entry's carry none."""
    from engine_submit import calls, labels, run, tc, text
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="llbudget-selftest-")
    try:
        os.makedirs(os.path.join(d, "live"), exist_ok=True)
        look = lambda: calls(tc("list_hosts", {}))
        target = {"endpoint": "http://192.0.2.10:8080/v1", "api_model": "m", "api_key_env": None, "max_tokens_field": "max_tokens", "drop_fields": ()}
        cases = (("final", [text(""), look(), look(), text("no answer"), text("{}")], dict(EMPTY_RETRIES=1, TEMPERATURE=1.0), ["empty retry 1", "hard final", "hard final re-ask 1"]),
                 ("continue", [text('{"a": ', fin="length"), text("1}")], {}, ["continu"]))
        for tag, script, kw, want in cases:
            go = lambda remote: run(d, "hard", script, on=False, RBUDGET_ADD=8192, RBUDGET_CTX=65536, REMOTE=remote, **kw)
            loc, llama, hosted = go(None), go(dict(target, server="llama")), go(dict(target, server=None))
            chk(f"profile.llama.budget.added.{tag}", len(llama.sent) == len(script) and llama.sent == loc.sent and all(any(w in l for l in labels(llama)) for w in want)
                and all(b.get("reasoning_budget_tokens") == 8192 for b in llama.sent) and llama.sent[0]["max_tokens"] == 3000 + 8192,
                f"every request, as a local run: {[(b.get('reasoning_budget_tokens'), b['max_tokens']) for b in llama.sent]} {labels(llama)} {llama.errs}")
            chk(f"profile.llama.budget.added.{tag}.hosted", len(hosted.sent) == len(script) and hosted.sent[0]["max_tokens"] == 3000 and not any("reasoning_budget_tokens" in b for b in hosted.sent),
                f"hosted: none: {[(b.get('reasoning_budget_tokens'), b['max_tokens']) for b in hosted.sent]}")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_effort():
    """--effort and the entry key "effort" (#197): what is sent, when it is refused, what is recorded, and nothing at all when unset."""
    fails = []
    for fn in (selftest_effort_rules, selftest_effort_requests, selftest_effort_added, selftest_effort_local, selftest_effort_main, selftest_effort_fork):
        fails.extend(fn())
    return fails


def selftest_effort_rules():
    """Values, precedence, the caps check, and config_fp (pinned from develop ad4589e)."""
    from engine import fingerprints, server
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        chk("effort.value", [bf.check_effort(v) for v in (None, "default", "off", "low", "xhigh")] == ["", "", "off", "low", "xhigh"], "check_effort: default and none = nothing")
        for bad in ("", "Low", "a", "low\n", "low high", "x" * 13, "low1", 1, True, ["low"]):
            try:
                bf.check_effort(bad); chk("effort.reject", False, f"check_effort must reject {bad!r}")
            except ValueError as e:
                chk("effort.reject", "effort must be" in str(e), f"{bad!r}: {e}")
        for flag, noprof, entry, want in ((None, False, {}, ""), (None, False, {"effort": "high"}, "high"), (None, True, {"effort": "high"}, ""), ("low", False, {"effort": "high"}, "low"),
                                          ("low", True, {}, "low"), ("", False, {"effort": "high"}, ""), ("off", False, {"effort": "high"}, "off"), (None, False, {"effort": "default"}, "")):
            with _engine.patched(state, CLI_EFFORT=flag, NO_PROFILE=noprof):
                got = bf.effort_of(entry)
            chk("effort.precedence", got == want, f"flag {flag!r}, no_profile {noprof}, entry {entry}: {got!r}, want {want!r}")
        for eff, caps, err, warn in (("low", _EF_CAPS, "", ""), ("", {"supports_reasoning_effort": False}, "", ""), ("off", {"supports_reasoning_effort": False}, "", ""), ("off", _EF_CAPS, "", ""),
                                     ("off", None, "", ""), ("medium", _EF_CAPS, "low, high, xhigh", ""), ("max", _EF_CAPS, "low, high, xhigh", ""),
                                     ("low", {"supports_reasoning_effort": False}, "only off and default", ""), ("low", None, "", "unchecked"), ("low", {}, "", "unchecked"),
                                     ("low", {"supports_parallel_tool_calls": True}, "", "unchecked"), ("low", {"supports_reasoning_effort": True}, "", ""),
                                     ("max", {"supports_reasoning_effort": True, "reasoning_effort_levels": []}, "", ""), ("max", {"reasoning_effort_rejected": ["max"]}, "not reported", "")):
            e, w = server.effort_check(eff, caps)
            chk("effort.caps", (err in e and bool(e) == bool(err)) and (warn in w and bool(w) == bool(warn)), f"{eff!r} with {caps}: {e!r} {w!r}")
        chk("effort.levels", [server.effort_levels(c) for c in (_EF_CAPS, {}, None, {"reasoning_effort_levels": []}, {"reasoning_effort_levels": "low"})] == ["low,high,xhigh", None, None, None, None],
            "server_effort_levels: comma-joined, None when unknown")
        cfg, smp = {"llama_server": "srv", "base_args": ["-ngl", "auto"], "models": {}}, {"temperature": 0.6, "top_k": 20}
        ents = [{"path": "m.gguf", "args": ["--x", "1"], "sampling": smp}, {"endpoint": "https://api.example.com/v1", "api_model": "m", "sampling": smp},
                {"endpoint": "http://192.0.2.10:8080/v1", "api_model": "m", "server": "llama", "sampling": smp}]
        pins = ["92357a8f9cd3", "eebc399de372", "8ce7cdcd848d"]
        with _engine.patched(fingerprints, _file_sig=lambda p: [p, 1, 1] if p else None), \
                _engine.patched(state, SAMPLING_SEED=42, CLI_SAMPLING={}, NO_PROFILE=False, SEND_REASONING=False, FORCE_JSON=False, CLI_EFFORT=None):
            fp = lambda **kw: [bf.config_fp(cfg, dict(m, **kw), 4096) for m in ents]
            chk("effort.fp.pin", fp() == pins, f"no effort: develop's config_fp for a local, a hosted and a server llama entry: {fp()}")
            state.CLI_EFFORT = ""
            chk("effort.fp.default", fp() == pins == fp(effort="high"), "--effort default: the same values, also over an entry key")
            state.CLI_EFFORT = None
            chk("effort.fp.entrydefault", fp(effort="default") == pins, "entry effort default: the same values")
            state.NO_PROFILE = True
            chk("effort.fp.noprofile", fp(effort="low") == fp(), "--no-profile: the entry key is not hashed")
            state.NO_PROFILE = False
            by = {v: fp(effort=v) for v in ("low", "high", "off")}
            chk("effort.fp.levels", all(len({pins[i]} | {b[i] for b in by.values()}) == 4 for i in (0, 2)), f"each level and off has its own: {by}")
            state.CLI_EFFORT = "low"
            chk("effort.fp.flag", fp() == by["low"] == fp(effort="high"), "flag and entry key hash alike; the flag wins")
        h = {"endpoint": "https://api.example.com/v1", "api_model": "m"}
        chk("effort.refusal", "server" in bf.effort_refusal(h, "low") and bf.effort_refusal(h, "off") and not bf.effort_refusal(h, "") and not bf.effort_refusal({"path": "x"}, "low")
            and not bf.effort_refusal(dict(h, server="llama"), "low") and "drop_fields" in bf.effort_refusal(dict(h, server="llama", drop_fields=["chat_template_kwargs"]), "low"),
            "a hosted entry, or one that drops the field, is refused; nothing to send is not")
        chk("effort.cols", {"effort", "server_effort_levels"} <= set(bf.HIST_COLS), "history.csv has both columns")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


def selftest_effort_requests():
    """The body field on one chat request: a level, off, absent, merged, next to response_format, reasoning and a prefix."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with reasoning_fixture() as (_d, sent, replies):
            tc, rep, _turn, convo, asst = _reason_bits(sent, replies)
            msgs = [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]
            def one(eff, extra=None, module="agent", tools=None):
                del sent[:]
                replies[:] = [rep("ok")]
                bf.KEYS.module = module
                with _engine.patched(state, EFFORT=eff, FORK=None):
                    if extra is None:
                        bf.chat(msgs, 50, tools=tools)
                    else:
                        bf.http("POST", "/v1/chat/completions", dict({"messages": msgs, "max_tokens": 50}, **extra))
                return sent[0]
            base = one("")
            chk("effort.body.absent", "chat_template_kwargs" not in base, f"nothing sent when unset: {sorted(base)}")
            for eff, want in (("low", _EF_LOW), ("off", _EF_OFF)):
                chk("effort.body.level", one(eff) == dict(base, chat_template_kwargs=want), f"{eff}: only the field is added: {sent[0].get('chat_template_kwargs')}")
            had = {"chat_template_kwargs": {"preserve_thinking": True, "reasoning_effort": "high"}}
            chk("effort.body.merge", one("low", had)["chat_template_kwargs"] == {"preserve_thinking": True, "reasoning_effort": "low"} and had["chat_template_kwargs"]["reasoning_effort"] == "high",
                f"merged with the request's own, effort wins, the caller's dict untouched: {sent[0]['chat_template_kwargs']}")
            with _engine.patched(state, FORCE_JSON=True, SYSTEM_PREFIX="PRE"):
                b = one("low", module="sqli")
            chk("effort.body.forcejson", b["chat_template_kwargs"] == _EF_LOW and "response_format" in b and b["messages"][0]["content"].startswith("PRE"), f"with --force-json and a system prefix: {sorted(b)} {b['messages'][0]}")
            for eff, want in (("low", _EF_LOW), ("off", _EF_OFF)):
                del sent[:]
                bf.KEYS.module = "agent"
                _reset_reasoning()
                with _engine.patched(state, EFFORT=eff, FORK=None, SEND_REASONING=True):
                    convo()
                chk("effort.body.sendreasoning", len(sent) == 5 and all(b.get("chat_template_kwargs") == want for b in sent) and asst(sent[-1])[0][0] == "think-1", f"{eff} with --send-reasoning: on every turn")
            del sent[:]
            replies[:] = [{"tokens": [1]}]
            with _engine.patched(state, EFFORT="low"):
                bf.http("POST", "/tokenize", {"content": "x"})
            chk("effort.body.tokenize", sent == [{"content": "x"}], "not on /tokenize")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


def selftest_effort_added():
    """Every request the harness adds carries it too, and each request event records it: forced final, re-ask, empty retry,
    continuation, End test, the submit-only final (the frozen loop of hard against scripted replies)."""
    from engine_submit import calls, labels, names, of, run, tc, text
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="effort-selftest-")
    try:
        os.makedirs(os.path.join(d, "live"), exist_ok=True)
        look = lambda: calls(tc("list_hosts", {}))
        def end(base):
            with open(base + ".endtest", "w", encoding="utf-8") as f:
                f.write(json.dumps({"t": 0, "by": "dashboard", "module": "hard"}) + "\n")
        cases = (("final", [text(""), look(), look(), text("no answer"), text("{}")], dict(on=False, EMPTY_RETRIES=1, TEMPERATURE=1.0), ["empty retry 1", "hard final", "hard final re-ask 1"]),
                 ("continue", [text('{"a": ', fin="length"), text("1}")], dict(on=False), ["continu"]),
                 ("guard", [look(), look(), text("{}")], dict(on=False, settings={"cutoff_guard": True}), ["hard final"]),
                 ("submit", [look(), look(), text("no"), calls(tc("record_case_facts", {"c2_ip": "192.0.2.44"}))], dict(on=True), ["hard final", "hard final re-ask 1"]),
                 ("endtest", [look(), text("{}")], dict(on=False, turns=6, at=1, act=end), ["final"]))
        for tag, script, kw, want in cases:
            for eff, kwargs in (("low", _EF_LOW), ("off", _EF_OFF), ("", None)):
                r = run(d, "hard", script, EFFORT=eff, **kw)
                reqs = of(r, "request")
                chk(f"effort.added.{tag}", len(r.sent) == len(script) == len(reqs) and all(b.get("chat_template_kwargs") == kwargs for b in r.sent) and all(any(w in l for l in labels(r)) for w in want),
                    f"{eff!r}: on every request: {[b.get('chat_template_kwargs') for b in r.sent]} {labels(r)} {r.errs}")
                chk(f"effort.added.{tag}.recorded", all(e.get("chat_template_kwargs") == kwargs for e in reqs) and (eff or not any("chat_template_kwargs" in e for e in reqs)),
                    f"{eff!r}: each request event says what was sent: {[e.get('chat_template_kwargs') for e in reqs]}")
                if tag == "submit":
                    chk("effort.added.submit.only", names(r.sent[2]) == names(r.sent[3]) == ["record_case_facts"], "the final and its re-ask offer the submit tools only")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_effort_local():
    """A local run (stubbed server start): the caps check after the load, row, run_start and settings."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with reasoning_fixture() as (d, sent, _replies):
            cfg, mc, _old = _reasoning_cfg(d)
            open(mc["path"], "w").close()
            bf.RESULTS, state.RECORD = d, True
            class _P:
                def poll(self):
                    return None
            def go(tag, caps, flag=None, **entry):
                del sent[:]
                out, stopped = io.StringIO(), []
                def ask():
                    bf.chat([{"role": "user", "content": "hi"}], 8)
                    return {}
                with _engine.patched(state, FORK=None, R=viz.NullReporter(), CLI_EFFORT=flag, EFFORT="", CURRENT_ROW=None), \
                        _engine.patched(bf, port_in_use=lambda: False, vram_used_mib=lambda: 1000, free_ram_gb=lambda: 10.0, total_ram_gb=lambda: 32.0, top_ram_procs=lambda n=5: [],
                                        vm_ram_mb=lambda: None, start_server=lambda *a: (_P(), None), wait_ready=lambda *a: (1.0, None), stop_server=lambda *a: stopped.append(1),
                                        _module_table=lambda *a: {m: ask for m in bf.MODULES}, template_caps=lambda _p: caps,
                                        _http_once=lambda method, path, body, timeout, box=None: sent.append(json.loads(json.dumps(body))) or {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}), \
                        contextlib.redirect_stdout(out):
                    row = bf.run_one(cfg, "m", dict(mc, **entry), 4096, tag, ["gen"], 1)
                chk("effort.local.stopped", stopped == [1], f"{tag}: the server is stopped once: {stopped}")
                return row, _run_start_of(os.path.join(d, "live", f"{tag}_m_4096.jsonl")), out.getvalue()
            for tag, flag, entry, want, kwargs in (("flag", "low", {}, "low", _EF_LOW), ("off", "off", {}, "off", _EF_OFF), ("entry", None, {"effort": "high"}, "high", {"reasoning_effort": "high"}),
                                                   ("wins", "low", {"effort": "high"}, "low", _EF_LOW)):
                row, ev, out = go(tag, _EF_CAPS, flag, **entry)
                chk("effort.local.sent", [b.get("chat_template_kwargs") for b in sent] == [kwargs] and row["module_status"] == {"gen": "ok"}, f"{tag}: {sent} {row.get('error')!r}")
                chk("effort.local.recorded", row.get("effort") == want == ev.get("effort") == ev["settings"].get("effort") and row.get("server_effort_levels") == "low,high,xhigh" and "warning" not in out,
                    f"{tag}: row, run_start, settings: {row.get('effort')!r} {ev.get('effort')!r} {ev['settings'].get('effort')!r} {row.get('server_effort_levels')!r}")
            for tag, flag, entry in (("unset", None, {}), ("default", "", {"effort": "high"})):
                row, ev, out = go(tag, _EF_CAPS, flag, **entry)
                chk("effort.local.unset", len(sent) == 1 and "chat_template_kwargs" not in sent[0] and "effort" not in row and "effort" not in ev and "effort" not in ev["settings"]
                    and row.get("server_effort_levels") == "low,high,xhigh", f"{tag}: nothing sent, no key in the row or run_start: {row.get('effort')!r} {sorted(ev)}")
            for tag, flag, caps, frag in (("rejected", "medium", _EF_CAPS, "low, high, xhigh"), ("unknown", "max", _EF_CAPS, "low, high, xhigh"),
                                          ("nosupport", "low", {"supports_reasoning_effort": False}, "only off and default")):
                row, _ev, _out = go(tag, caps, flag)
                chk("effort.local.refused", not sent and frag in row["error"] and row["module_status"]["gen"].startswith("error: not run"), f"{tag}: stopped before any test: {row['error']!r} {row['module_status']}")
            row, _ev, out = go("unread", None, "low")
            chk("effort.local.unread", len(sent) == 1 and sent[0].get("chat_template_kwargs") == _EF_LOW and out.count("warning") == 1 and not row["error"] and row["server_effort_levels"] is None,
                f"caps unreadable: one warning, the run goes on: {out!r}")
    except Exception as e:
        fails.append(f"raised: {e!r} {traceback.format_exc()[-500:]}")
    return fails


def _ef_world(fx):
    """The stub server's config with "ll" (server llama) and "rm" (hosted), a main() runner and the chat bodies it sent."""
    import engine.cli as cli
    ticks = [0]
    _l, _lm, rm, cfg, cfgp, common = _remote_world(fx["d"], fx["port"], fx["env"])
    def main(args, base=common, caps=_EF_CAPS, props=None, **entries):
        cfg["models"].update({"ll": _ll_entry(rm)}, **entries)
        with open(cfgp, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        fx["route"][:] = [_ll_route(props=props or (200, dict(_LL_PROPS, chat_template_caps=caps)))]
        del fx["seen"][:]
        ticks[0] += 1       # each run its own second, so its own stamp and recording
        day = types.SimpleNamespace(now=lambda: datetime(2026, 1, 1) + timedelta(seconds=ticks[0]))
        clock = types.SimpleNamespace(time=time.time, sleep=lambda s: None)      # no 5 s pause after each run
        with _engine.patched(cli, time=clock, datetime=day), _engine.patched(bf, REMOTE_SLEEP=lambda s: None), _engine.patched(state, CLI_EFFORT=None, EFFORT="", FORK=None):
            code, out = _run_main(base + args)
        return code, out, [json.loads(b) for _m, p, b in fx["seen"] if p.endswith("/chat/completions")]
    return rm, cfgp, main


def selftest_effort_main():
    """main() against a stub llama-server on another machine and a hosted entry: sent, refused, warned, history.csv."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with remote_run_fixture() as fx:
            rm, _cfgp, main = _ef_world(fx)
            ll = lambda **kw: dict(_ll_entry(rm), **kw)
            def hist():
                with open(os.path.join(bf.RESULTS, "history.csv"), newline="", encoding="utf-8") as f:
                    return list(csv.DictReader(f))[-1]
            L = ["--models", "ll", "--tests", "gen"]
            for args, ent, want, kwargs in ((["--effort", "low"], {}, "low", _EF_LOW), (["--effort", "off"], {}, "off", _EF_OFF), ([], {}, "", None), (["--effort", "default"], {}, "", None),
                                            ([], {"effort": "high"}, "high", {"reasoning_effort": "high"}), (["--effort", "low"], {"effort": "high"}, "low", _EF_LOW),
                                            (["--effort", "default"], {"effort": "high"}, "", None), (["--no-profile"], {"effort": "NOT VALID"}, "", None), (["--no-profile", "--effort", "low"], {"effort": "high"}, "low", _EF_LOW)):
                code, out, chats = main(L + args, ll=ll(**ent))
                h = hist()
                chk("effort.main.sent", code is None and chats and all(b.get("chat_template_kwargs") == kwargs and (kwargs or "chat_template_kwargs" not in b) for b in chats),
                    f"{args} {ent}: {code!r} {[b.get('chat_template_kwargs') for b in chats]}")
                chk("effort.main.history", h["effort"] == want and h["server_effort_levels"] == "low,high,xhigh" and h["error"] == "", f"{args} {ent}: {h['effort']!r} {h['server_effort_levels']!r} {h['error']!r}")
            for level, caps, frag in (("medium", _EF_CAPS, "low, high, xhigh"), ("max", _EF_CAPS, "low, high, xhigh"), ("low", {"supports_reasoning_effort": False}, "only off and default")):
                code, out, chats = main(L + ["--effort", level], caps=caps)
                chk("effort.main.refused", not chats and [p for _m, p, _b in fx["seen"]] == ["/props"] and frag in hist()["error"], f"{level}: stopped after /props: {hist()['error']!r}")
            for tag, kw in (("404", {"props": (404, {"error": "x"})}), ("old", {"caps": {"supports_parallel_tool_calls": True}})):
                code, out, chats = main(L + ["--effort", "low"], **kw)
                chk("effort.main.unread", chats and all(b["chat_template_kwargs"] == _EF_LOW for b in chats) and out.count("warning") == 1 and "unchecked" in out and hist()["error"] == ""
                    and hist()["server_effort_levels"] == "", f"{tag}: one warning, the run goes on: {out[:300]!r}")
            for args, ent, frag in ((["--effort", "low"], {}, "llama-server"), (["--effort", "off"], {}, "llama-server"), ([], {"effort": "low"}, "llama-server"), (["--effort", "LOW"], {}, "lower-case"),
                                    ([], {"effort": 3}, "lower-case")):
                code, out, chats = main(["--models", "rm", "--tests", "gen"] + args, rm=dict(rm, **ent))
                chk("effort.main.hosted", isinstance(code, str) and frag in code and not fx["seen"], f"hosted {args} {ent}: refused before any request: {code!r}")
            for args, ent in ((["--effort", "default"], {"effort": "low"}), (["--no-profile"], {"effort": "low"}), ([], {})):
                code, out, chats = main(["--models", "rm", "--tests", "gen"] + args, rm=dict(rm, **ent))
                chk("effort.main.hosteddefault", code is None and chats and not any("chat_template_kwargs" in b for b in chats), f"hosted {args} {ent}: runs, nothing sent: {code!r}")
            code, _out = _run_main(["--tune", "--model", "ll", "--effort", "low"])
            chk("effort.main.tune", isinstance(code, str) and "--tune" in code, f"refused with --tune: {code!r}")
            state.TUNE_RUN = False
    except Exception as e:
        _caught(fails, _RUN_KEY, e, "effort run raised")
    return _scrubbed(fails, _RUN_KEY)


def selftest_effort_fork():
    """A fork sends its parent's effort: whatever the entry says now, and nothing when the parent sent nothing."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with remote_run_fixture() as fx:
            rm, cfgp, main = _ef_world(fx)
            ll = lambda **kw: dict(_ll_entry(rm), **kw)
            os.makedirs(os.path.join(bf.RESULTS, "forks"), exist_ok=True)
            sysf = os.path.join(bf.RESULTS, "forks", "s.txt")
            with open(sysf, "w", encoding="utf-8") as f:
                f.write("EDITED")
            live = os.path.join(bf.RESULTS, "live")
            for eff, kwargs in (("low", _EF_LOW), ("off", _EF_OFF), ("default", None)):
                recs = lambda: max(glob.glob(os.path.join(live, "*_ll_*.jsonl")))
                with _engine.patched(state, RECORD=True):
                    main(["--models", "ll", "--tests", "tools", "--effort", eff])
                pid = f"par-{eff}"
                shutil.copyfile(recs(), os.path.join(live, pid + ".jsonl"))
                with open(os.path.join(live, pid + ".jsonl"), encoding="utf-8") as f:
                    evs = [json.loads(l) for l in f]
                rid = [e["id"] for e in evs if e["ev"] == "request"][8]
                fork = ["--config", cfgp, "--models", "ll", "--viz", "off", "--no-keys", "--fork-from", pid, "--fork-rid", str(rid), "--fork-system-file", sysf]
                code, out, chats = main([], base=fork, ll=ll(effort="high"))
                chk("effort.fork.replayed", code is None and len(chats) == 1 and all(b.get("chat_template_kwargs") == kwargs for b in chats) and "EDITED" in json.dumps(chats[0]["messages"]),
                    f"parent {eff}: the fork's live request: {code!r} {[b.get('chat_template_kwargs') for b in chats]} {out[-200:]!r}")
                start = _run_start_of(recs())
                chk("effort.fork.settings", start.get("fork") and start["settings"].get("effort") == (None if eff == "default" else eff), f"the fork's own settings: {start['settings'].get('effort')!r}")
                code, _out, chats = main(["--effort", "high"], base=fork)
                chk("effort.fork.contradiction", isinstance(code, str) and "--effort" in code and not fx["seen"], f"parent {eff}, --effort high: refused: {code!r}")
                code, _out, chats = main(["--effort", eff], base=fork)
                chk("effort.fork.match", code is None and len(chats) == 1, f"parent {eff}, the same flag: accepted: {code!r}")
    except Exception as e:
        _caught(fails, _RUN_KEY, e, "effort fork raised")
    return _scrubbed(fails, _RUN_KEY)


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_profile", [selftest_reasoning, selftest_profile, selftest_remote, selftest_remote_run, selftest_effort]))
