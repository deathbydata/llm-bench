"""engine/state.py - the engine's per-run state: one object, `state`, set per model or per run.

bench_fit.py, tune.py, the engine modules and the tests read and write these fields as state.X (from engine.state import
state; bench_fit also has it as bench_fit.state).  This module imports nothing from the engine: engine/core.py registers
itself (state.bind), so there is no import cycle.

Two kinds of field.

1. Held here, as plain attributes: every field no fingerprinted function reads.
     CLI_SAMPLING, NO_PROFILE, TEMP_SET, SAMPLING_EXTRA, SYSTEM_PREFIX, SEND_REASONING, FORCE_JSON, FINAL_REASK,
     CONTINUE, CONTINUE_MAX, EMPTY_RETRIES, EMPTY_RETRY_RESEED, TUNE_RUN,
     RBUDGET_GLOBAL, RBUDGET, RBUDGET_FORK, RBUDGET_ADD, RBUDGET_CTX, RBUDGET_RUN,
     RECORD, FORK, REMOTE, HOLD_PATH, HOLD, CURRENT_ROW, _CANCEL_ANNOUNCED, END_AFTER,
     SCANPLUS_LEVELS, SCANPLUS_GUARD, JUICE_TARGET, JUICE_TURNS, JUICE_ALLOW_PUBLIC, QSET_FULL, SUITE, GUARD

2. Kept as module globals of engine/core.py, behind properties (KEPT): the fields that fingerprinted functions read by
   bare name.  Their source is hashed (engine.fingerprints._fp_objects, inspect.getsource), so not one character of them
   may change, and TEMPERATURE cannot become state.TEMPERATURE there.
     TEMPERATURE      chat
     SAMPLING_SEED    chat
     REC              chat, test_tools, test_agent, test_hard, test_cap, test_code
     R                test_gen, test_prefill, test_tools, test_agent, test_hard, test_cap, test_code
     HARD_NO_CANARY   test_hard
   engine/core.py keeps their definitions and calls state.bind(globals()) at import.  The property reads and writes that
   one module's global: that is the one sync point.  No code outside the
   fingerprinted functions names them bare any more; it reads and writes state.X.

One object in every case.  engine.core is imported once whether bench_fit.py runs as __main__ or is imported (bench_fit
only re-imports its names), so there is one bound module; a second bind raises (engine.core is bound once).
"""
import os
import sys

# Defaults of the settings held here (bench_fit imports these names, so bench_fit.CONTINUE_DEFAULT etc. still exist).
FINAL_REASK_DEFAULT = 1  # what a model entry without "final_reask" runs with (config_fp names the value only when it is another)
CONTINUE_DEFAULT = True  # continuation (settings.json "continue"): a chat reply cut off at max_tokens is asked to go on and joined
CONTINUE_MAX_DEFAULT = 6 # settings.json "continue_max" (0..CONTINUE_MAX_LIMIT): most continuations of one reply
EMPTY_RETRIES_DEFAULT = 2    # settings.json "empty_retries" (0..EMPTY_RETRIES_LIMIT): an empty reply to a request with tools is sent again up to this many times
EMPTY_RETRY_RESEED_DEFAULT = False   # settings.json "empty_retry_reseed": retry i of an empty reply sends seed + i (a leniency option, off by default)
RBUDGET_DEFAULT = 8192          # settings.json "reasoning_budget": -1 = no limit, 0 = thinking off, else 1..RBUDGET_LIMIT tokens

HELD = ("CLI_SAMPLING", "NO_PROFILE", "TEMP_SET", "SAMPLING_EXTRA", "SYSTEM_PREFIX", "SEND_REASONING", "CLI_EFFORT", "EFFORT", "FORCE_JSON", "FINAL_REASK",
        "CONTINUE", "CONTINUE_MAX", "EMPTY_RETRIES", "EMPTY_RETRY_RESEED", "TUNE_RUN",
        "RBUDGET_GLOBAL", "RBUDGET", "RBUDGET_FORK", "RBUDGET_ADD", "RBUDGET_CTX", "RBUDGET_RUN",
        "RECORD", "FORK", "REMOTE", "HOLD_PATH", "HOLD", "CURRENT_ROW", "_CANCEL_ANNOUNCED", "END_AFTER",
        "SCANPLUS_LEVELS", "SCANPLUS_GUARD", "JUICE_TARGET", "JUICE_TURNS", "JUICE_ALLOW_PUBLIC", "QSET_FULL", "SUITE", "GUARD")
KEPT = ("TEMPERATURE", "SAMPLING_SEED", "REC", "R", "HARD_NO_CANARY")
FIELDS = HELD + KEPT


def _kept(name):
    def get(self):
        homes = self._homes
        if homes:
            return homes[0][name]
        try:
            return self._pending[name]
        except KeyError:
            raise AttributeError(f"state.{name}: engine.core is not loaded yet (it holds this field)") from None

    def set_(self, value):
        if not self._homes:
            self._pending[name] = value
        for g in self._homes:
            g[name] = value
    return property(get, set_, doc=f"engine.core's module global {name} (read by a fingerprinted function)")


class State:
    """The per-run state.  Fields: HELD (attributes of this object) and KEPT (engine.core module globals, see above)."""
    HELD, KEPT, FIELDS = HELD, KEPT, FIELDS
    TEMPERATURE = _kept("TEMPERATURE")
    SAMPLING_SEED = _kept("SAMPLING_SEED")
    REC = _kept("REC")
    R = _kept("R")
    HARD_NO_CANARY = _kept("HARD_NO_CANARY")

    def __init__(self):
        object.__setattr__(self, "_homes", [])      # globals() of engine/core.py (state.bind)
        object.__setattr__(self, "_pending", {})    # KEPT values set before engine.core was loaded
        # sampling and the model profile
        self.CLI_SAMPLING = {}        # values given as flags (--temp, --top-p, --top-k, --min-p, --repeat-penalty); they beat the profile
        self.NO_PROFILE = False       # --no-profile: ignore the model entry's "sampling" and "system_prefix"
        self.TEMP_SET = True          # activate_profile(): the temperature was set (--temp, or the entry's "sampling" unless --no-profile); False = a remote endpoint is sent none
        self.SAMPLING_EXTRA = {}      # the run's effective top_p/top_k/min_p/repeat_penalty/presence_penalty/frequency_penalty; http() adds them to chat requests (empty = unsent)
        self.SYSTEM_PREFIX = ""       # the run's effective system prefix; chat() puts it in front of the system message ("" = none)
        self.SEND_REASONING = False   # --send-reasoning: give each assistant turn's reasoning_content back to the server in later requests
        self.CLI_EFFORT = None        # --effort as check_effort returns it: None = flag absent, "" = "default" (nothing sent, whatever the entry says)
        self.EFFORT = ""              # the run's effective thinking effort (activate_profile): a level, "off", or "" = nothing sent; _http_send adds it to chat requests
        self.FORCE_JSON = False       # --force-json: sast/sqli/xss requests carry response_format with the findings schema (server-constrained reply)
        # a model entry's "final_reask" (0..FINAL_REASK_MAX), set per model by run_one(): http() re-asks a forced final (tools
        # off, at a test's turn cap) whose reply holds no answer, up to this many times; 0 = never
        self.FINAL_REASK = FINAL_REASK_DEFAULT
        # continuation and empty-reply retries
        self.CONTINUE = CONTINUE_DEFAULT          # main() sets both from settings.json (load_settings) and --no-continue
        self.CONTINUE_MAX = CONTINUE_MAX_DEFAULT
        self.EMPTY_RETRIES = EMPTY_RETRIES_DEFAULT    # main() sets it from settings.json (empty_setup); 0 = an empty reply ends the tool loop at once
        self.EMPTY_RETRY_RESEED = EMPTY_RETRY_RESEED_DEFAULT  # main() sets it from settings.json (empty_setup); on: retry i sends seed + i
        # tune trials: never continued (main() sets it for --tune)
        self.TUNE_RUN = os.path.basename(str(getattr(sys.modules.get("__main__"), "__file__", "") or "")).lower() == "tune.py"
        # the thinking budget
        self.RBUDGET_GLOBAL = False          # main() sets both from settings.json (rbudget_setup); off until then, so tune and other importers run as before
        self.RBUDGET = RBUDGET_DEFAULT
        self.RBUDGET_FORK = None             # rbudget_setup(): a fork's parent's recorded (budget, source) with its global on; used whatever the entry's pin is today
        self.RBUDGET_ADD = None              # run_one(): this model's thinking budget for the per-request limit (_budget_body; -1 counted as 8192); None = no per-request fields
        self.RBUDGET_CTX = None              # run_one(): the run's context size for the per-request limit; None = unknown (the small limit, max_tokens unchanged)
        self.RBUDGET_RUN = {"reasoning_budget_global": False, "reasoning_budget": None, "reasoning_budget_source": "entry"}   # run_one(): for run_settings
        # recording, fork, remote target, hold
        self.RECORD = True            # --no-record sets this False
        self.FORK = None              # --fork-from: a forkplay.Fork; chat requests replayed from the parent recording or sent live
        self.REMOTE = None            # set_remote(): a hosted endpoint instead of the harness's own llama-server; None = local
        self.HOLD_PATH = None                   # the current recording's hold file; None = no recording, never held
        self.HOLD = {"n": {}, "held": {}, "parts": {}, "total": 0.0, "stuck": None}
        # the run in progress
        self.CURRENT_ROW = None       # row of the run in progress (None between runs)
        self._CANCEL_ANNOUNCED = False
        # run edits' end_after (docs/contracts/run-plan-edits.md): True once the mark took effect in the run just ended;
        # reset at each run start (engine/request.py _cmd_reset); the --repeat loop in _main starts no further run
        self.END_AFTER = False
        # target options (part of the scanplus / juiceshop fingerprints through module_fp)
        self.SCANPLUS_LEVELS = (1, 2, 3)      # --scanplus-levels (part of the scanplus fingerprint)
        self.SCANPLUS_GUARD = True            # False with --scanplus-no-guard (also part of the fingerprint)
        self.JUICE_TARGET = None              # --target / --target-allow-public URL (part of the juiceshop fingerprint)
        self.JUICE_TURNS = 40                 # --juice-turns (also part of the fingerprint)
        self.JUICE_ALLOW_PUBLIC = False       # set by --target-allow-public
        self.QSET_FULL = False                # --qset-full: every question of a question set, not its fixed sample (part of those fingerprints)
        # the test suite (docs/contracts/suites.md): --suite NAME:VERSION, a suites.Suite; None = baseline (nothing replaced)
        self.SUITE = None
        self.GUARD = False            # the suite-wide guard (--guard / --no-guard, else the pack's default); unused for baseline

    def __setattr__(self, name, value):
        if name not in FIELDS:
            raise AttributeError(f"state has no field {name!r}")
        object.__setattr__(self, name, value)

    def bind(self, home):
        """Register the module that holds the KEPT fields (engine/core.py's globals()).  The first call puts pending
        values into that module and registers it; a second raises (engine.core is bound once)."""
        if self._homes:
            raise RuntimeError("engine.core is bound once")
        home.update(self._pending)
        self._pending.clear()
        self._homes.append(home)

    def snapshot(self, *names):
        """{name: value} of the named fields (all fields when none are named), for restore()."""
        return {n: getattr(self, n) for n in (names or FIELDS)}

    def restore(self, saved):
        """Set the fields of a snapshot() back."""
        for n, v in saved.items():
            setattr(self, n, v)


state = State()
