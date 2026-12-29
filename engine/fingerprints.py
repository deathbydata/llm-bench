"""engine/fingerprints.py - what makes two results comparable, and the skip key.

  module_fp     one test module's content and scoring: the source of its functions, its constants, its FP_FILES, its options
  config_fp     one model entry as it would be launched (file signatures, server arguments, sampling, the run's variants)
  skip key      's' twice skips the running module (Keys, KEYS), the exceptions that leave a module (SkipModule, ForceEnd,
                _CmdStop), and note(), the timestamped status line

Moved out of bench_fit.py (structure only); bench_fit re-imports every name, so bench_fit.module_fp etc. still exist.  The
objects a fingerprint hashes (the test functions, chat and their constants, listed in _fp_objects) live in engine/core.py,
which also imports the profile checks config_fp calls (profile_of, check_final_reask, SAMPLING_KEYS, from
engine/request.py): core hands its globals over with bind(globals()) at import, and they are looked up there when used
(home.NAME), so a stub set there reaches them.  engine.core is imported once, so there is one bound module; a second
bind raises (engine.core is bound once).  config_fp's text is unchanged: tests exec it, cut, in this module's namespace.  It has no import of bench_fit."""
import hashlib
import inspect
import json
import os
import re
import time
import urllib.parse
from datetime import datetime

import qset_test

from engine import scan_block
from engine.server import server_args
from engine.state import state, FINAL_REASK_DEFAULT

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))    # the repository root (bench_fit.HERE)
FP_DIR = os.path.join(HERE, "modules")      # where FP_FILES live (docs/contracts/repo-layout.md); the path is not hashed
_HOMES = []              # globals() of engine/core.py (bind); one module, a second bind raises
SAMPLING_KEYS = None     # engine.request.SAMPLING_KEYS (a constant tuple), set by bind; config_fp reads it by bare name


def bind(g):
    """Register the module that holds the fingerprinted block (engine/core.py's globals()).  The first call registers it;
    a second raises (engine.core is bound once)."""
    global SAMPLING_KEYS
    if _HOMES:
        raise RuntimeError("engine.core is bound once")
    _HOMES.append(g)
    SAMPLING_KEYS = g["SAMPLING_KEYS"]


class _Home:
    """engine.core's globals (bind), read by attribute when used: home.test_gen is engine.core.test_gen at that moment."""
    def __getattr__(self, name):
        if not _HOMES:
            raise AttributeError(f"engine.fingerprints: engine.core is not loaded (bind), so {name} is unknown")
        try:
            return _HOMES[0][name]
        except KeyError:
            raise AttributeError(name) from None


home = _Home()


def profile_of(*a, **kw):
    """engine.request.profile_of, through engine.core (config_fp calls it)."""
    return home.profile_of(*a, **kw)


def check_final_reask(*a, **kw):
    """engine.request.check_final_reask, through engine.core (config_fp calls it)."""
    return home.check_final_reask(*a, **kw)


def temp_set(mcfg):
    """True when one model entry's run has its temperature set: by --temp, or by the entry's "sampling" unless
    --no-profile.  A remote endpoint is sent a temperature only then (engine.request activate_profile / _remote_request)."""
    if state.CLI_SAMPLING.get("temperature") is not None:
        return True
    return not state.NO_PROFILE and (mcfg.get("sampling") or {}).get("temperature") is not None


def check_effort(v):
    """An --effort value or a model entry's "effort": None and "default" = "" (nothing is sent), else the level as it is ("off"
    = thinking off); ValueError otherwise."""
    if v is None:
        return ""
    if not isinstance(v, str) or not re.fullmatch(r"[a-z]{2,12}", v):
        raise ValueError("effort must be a lower-case word of 2 to 12 letters (a level of the model, \"off\" or \"default\")")
    return "" if v == "default" else v


def effort_of(mcfg):
    """The thinking effort one model entry runs with, "" = nothing is sent: --effort, else the entry's "effort" unless --no-profile."""
    if state.CLI_EFFORT is not None:
        return state.CLI_EFFORT
    return "" if state.NO_PROFILE else check_effort(mcfg.get("effort"))


# ----------------------------------------------------------------- skip key

class SkipModule(BaseException):
    """The user confirmed 's' twice: abandon the running module.  A BaseException (like KeyboardInterrupt) so
    that the modules' own 'except Exception' handlers cannot swallow it; run_modules() catches it."""

class ForceEnd(SkipModule):
    """Force end from the Live monitor (<id>.kill, see _kill_check): leaves the module by the skip path.  run_modules()
    tells it from a skip by SIG["killed"], since a loop may catch it and re-raise a plain SkipModule."""

class _CmdStop(SkipModule):
    """A retry or goto ended a module End test cannot end (_cmd_stop_check): it leaves by the skip path, no result."""

def note(msg):
    """A timestamped status line, shown with or without the live view."""
    if state.R.on:
        state.R.say(msg)
    else:
        print(f"[{datetime.now():%H:%M:%S}] {msg}", flush=True)

def console_key():
    """One pending key press from the Windows console without waiting, or None."""
    import msvcrt
    if not msvcrt.kbhit():
        return None
    ch = msvcrt.getwch()
    if ch in ("\x00", "\xe0"):        # function/arrow key: swallow its second code
        msvcrt.getwch()
        return "?"
    if ch == "\x03":
        raise KeyboardInterrupt
    return ch

class Keys:
    """'s' pressed twice within CONFIRM_S seconds skips the running module.  Polled from the main thread's
    existing short wait loops; inactive unless a key source is set (terminal only) and a module is running."""
    CONFIRM_S = 5.0
    def __init__(self, source=None, clock=time.time, say=None):
        self.source, self.clock, self.say = source, clock, say or note
        self.module, self.pending = None, None
    def begin(self, module):
        """Start of a module: drop stray key presses so an old key cannot skip this module."""
        self.module, self.pending = None, None
        if self.source:
            while self.source() is not None:
                pass
        self.module = module
    def end(self):
        self.module, self.pending = None, None
    def poll(self):
        if self.source is None or self.module is None:
            return
        now = self.clock()
        if self.pending is not None and now - self.pending > self.CONFIRM_S:
            self.pending = None
            self.say("skip not confirmed")
        while True:
            k = self.source()
            if k is None:
                return
            if self.pending is None:
                if k.lower() == "s":
                    self.pending = now
                    self.say(f"skip {self.module}? press s again within 5 s to confirm")
            else:
                self.pending = None
                if k.lower() == "s":
                    raise SkipModule(self.module)
                self.say("skip not confirmed")

KEYS = Keys()       # main() gives it console_key when stdin is a terminal and --no-keys is absent

# ----------------------------------------------------------------- fingerprints

def _fp(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:12]

def _file_sig(path):
    """[resolved path, size, mtime] (the file is never read); size and mtime are None if it does not exist."""
    if not path:
        return None
    full = os.path.normcase(os.path.realpath(path))
    try:
        st = os.stat(full)
        return [full, st.st_size, int(st.st_mtime)]
    except OSError:
        return [full, None, None]

def config_fp(cfg, mcfg, ctx, temperature=None, seed=None):
    """Fingerprint of one (model entry, ctx) as it would be launched: model file path/size/mtime, mmproj
    path/size/mtime, server arguments without host/port, server executable size/mtime, temperature, and the
    sampling seed only when temperature > 0 (greedy sampling ignores it).  The other effective sampling values
    and the system prefix (profile_of) are added only when set, so a run without them hashes as it always did."""
    eff, prefix, _used = profile_of(mcfg)
    # remote and the temperature not set (temp_set) and not given here: none is sent.  An entry that drops it with
    # drop_fields keeps its earlier fingerprint (drop_fields is hashed already).
    unsent = temperature is None and not temp_set(mcfg) and "temperature" not in (mcfg.get("drop_fields") or [])
    temperature = float(eff["temperature"] if temperature is None else temperature)
    seed = state.SAMPLING_SEED if seed is None else seed
    if mcfg.get("endpoint"):    # remote: what the request depends on; never a file signature, the key or its env var
        u = urllib.parse.urlsplit(str(mcfg["endpoint"]).rstrip("/"))
        d = {"endpoint": [u.scheme.lower(), (u.hostname or "").lower(), u.port, u.path], "ctx": ctx, "api_model": str(mcfg.get("api_model")),
             "max_tokens_field": mcfg.get("max_tokens_field") or "max_tokens", "drop_fields": sorted(mcfg.get("drop_fields") or []),
             "temperature": temperature, "seed": seed if temperature > 0 else None}
        if unsent:
            d["temperature"] = None     # no temperature in the request: another configuration than 0 sent
        if mcfg.get("server"):
            d["server"] = mcfg["server"]        # "llama" (#195): top_k, min_p, repeat_penalty and cache_prompt are sent; absent adds no key
    else:
        d = {"model": _file_sig(mcfg["path"]), "mmproj": _file_sig(mcfg.get("mmproj")),
             "args": server_args(cfg, mcfg, ctx), "server": (_file_sig(cfg.get("llama_server")) or [None])[1:],
             "temperature": temperature, "seed": seed if temperature > 0 else None}
    extra = {k: eff[k] for k in SAMPLING_KEYS[1:] if eff[k] is not None}
    if extra:
        d["sampling"] = extra
    if prefix:
        d["system_prefix"] = prefix
    if state.SEND_REASONING:
        d["send_reasoning"] = True
    try:
        effort = effort_of(mcfg)
    except ValueError:
        effort = ""         # an invalid value never runs (main() refuses it)
    if effort:              # only when something is sent: "default" and an entry without the key hash as before the setting existed
        d["effort"] = effort
    if state.FORCE_JSON:
        d["force_json"] = True
    try:
        reask = check_final_reask(mcfg.get("final_reask"))
    except ValueError:
        reask = FINAL_REASK_DEFAULT     # an invalid value never runs (main() refuses it)
    if reask != FINAL_REASK_DEFAULT:    # the default adds no key: an entry without the field hashes as it did before the setting existed
        d["final_reask"] = reask
    ptc = mcfg.get("parallel_tool_calls")
    if isinstance(ptc, bool):   # only when set (true or false): an entry without it hashes as before; another value never runs (main() refuses it)
        d["parallel_tool_calls"] = ptc
    if not state.CONTINUE or state.CONTINUE_MAX < 1:    # continuation off (or continue_max 0): a variant; on adds no key, so runs hash as before it existed
        d["continue"] = False
    if state.EMPTY_RETRIES < 1:                   # empty-reply retries off: a variant; any other value adds no key
        d["empty_retries"] = 0
    elif state.EMPTY_RETRY_RESEED:                # a new seed on each empty retry: a variant; off (or no retries) adds no key
        d["empty_retry_reseed"] = True
    return _fp(d)

# Files whose whole content defines a module (rendering code, viz.py, is deliberately not an input of anything).
FP_FILES = {"hard": ["scenario_hard.py"], "sast": ["sast_cases.py", "sast_data_general.py"],
            "sqli": ["sast_cases.py", "sast_data_sqli.py"], "xss": ["sast_cases.py", "sast_data_xss.py"],
            "scan": ["scan_test.py", "scan_target.py"], "scanplus": ["scanplus_test.py", "scanplus_target.py"],
            "juiceshop": ["juiceshop_test.py"], "cap": ["cap_test.py", "scenario_hard.py"],
            "reasonloop": ["reasonloop_test.py", "reasonloop_data.py", "sast_cases.py"],
            **{m: ["qset_test.py"] for m in qset_test.SETS}}

def _fp_objects(module):
    """Functions (hashed by source) and constants (hashed by value) that define a module's requests and scoring.  They live
    in engine/core.py (bind) and are looked up there when this is called."""
    h = home
    return {"gen": [h.test_gen, h.chat, h.GEN_PROMPTS],
            "prefill": [h.test_prefill, h.make_log_line, h.n_tokens, h.chat, h.SEED],
            "tools": [h.test_tools, h.build_scenario, h.MockTools, h.parse_args, h.chat, h.TOOLS, h.TOOL_CASES],
            "agent": [h.test_agent, h.build_scenario, h.MockTools, h.extract_json, h.parse_args, h.history_tool_calls, h.chat, h.TOOLS,
                      h.AGENT_SYSTEM, h.AGENT_USER, h.AGENT_EXPECT, h.CANARY_IP, h.SEED],
            "hard": [h.test_hard, h.parse_args, h.history_tool_calls, h.chat, h.ELIDED, h.hard_digest, h.HARD_DIGEST_CHARS,
                     h.HARD_FORCE_TOKENS],
            "sast": [h.test_code, h.chat], "sqli": [h.test_code, h.chat], "xss": [h.test_code, h.chat], "scan": [], "scanplus": [],
            "juiceshop": [], "cap": [h.test_cap, h.history_tool_calls, h.chat], "reasonloop": [h.chat],
            **{m: [] for m in qset_test.SETS}}[module]

def module_fp(module, cfg, guard=False, no_canary=None, suite=None):
    """Fingerprint of one test module's content and scoring; editing a test changes only that module's value.  suite: the run's
    suites.Suite; baseline (None) adds nothing, any other adds its name and the module's effective texts and settings.
    The ports of --scan-block are not hashed: cfg is read as it was before the block."""
    cfg = scan_block.base(cfg)
    parts = []
    for o in _fp_objects(module):
        parts.append(inspect.getsource(o) if callable(o) else json.dumps(o, sort_keys=True, default=str))
    for fname in FP_FILES.get(module, []):
        with open(os.path.join(FP_DIR, fname), "rb") as f:
            parts.append(f.read().replace(b"\r\n", b"\n").decode("utf-8", "replace"))
    nc = state.HARD_NO_CANARY if no_canary is None else no_canary
    extra = {"prefill": cfg.get("prefill_fractions"), "hard": [bool(guard), "no_canary"] if nc else bool(guard), "scan": cfg.get("scan"),
             "scanplus": [cfg.get("scan"), cfg.get("scanplus"), list(state.SCANPLUS_LEVELS), bool(state.SCANPLUS_GUARD)],
             "juiceshop": [cfg.get("juiceshop"), state.JUICE_TARGET, int(state.JUICE_TURNS)]}.get(module)
    if module in qset_test.SETS:
        extra = qset_test.fp_extra(module, state.QSET_FULL)     # the installed set file's SHA-256, sample or full
    if suite is not None and suite.name != "baseline":
        import suites
        extra = [extra, suite.name, suites.effective(suite, module)]
    return _fp([module, parts, extra])
