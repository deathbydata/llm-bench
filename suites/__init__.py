"""suites - named, versioned prompt packs run over the same scenarios, tools and scorers (docs/contracts/suites.md).

A pack is a data-only file suites/<suite>_v<version, . as _>.py:

    SUITE, VERSION, DEV = "agentic", "1.1", True
    BASE = "agentic:1"            # optional: the base's TEXT, SETTINGS and GUARD first, then this pack's
    GUARD = "..."                 # optional: the pack's guard sentence, added to a module's system text when the guard is on
    SETTINGS = {"guard": False}   # defaults; an explicit run flag wins
    TEXT = {"hard": {"scenario_hard.HARD_USER": "...", ...}, ...}

load() resolves a pack (and its BASE chain) into a Suite; effective() is what one module runs with (the replacement texts with
{half} / {n} / {guard} filled in, plus the module's settings), which is also what module_fp hashes; applied() sets those
module attributes for the length of one module and restores them in `finally` (the remote_gen pattern, engine/runner.py).
The fingerprinted files and functions are never edited.  Baseline is the empty suite: it replaces nothing.  This package
imports no engine module at import time (engine.fingerprints imports it lazily)."""
import contextlib
import copy
import glob
import importlib
import importlib.util
import inspect
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
SELFTEST = "selftest"           # the self-test packs' suite name: never listed by available()

# Per module, the names a pack may replace.  "scenario_hard.system_prompt" is text (base sentence + {guard}); the frozen
# function is replaced by one that returns it.  "scenario_hard.HARD_TOOLS.search_all" is that tool's description (the list
# is deep-copied, never mutated).  "scanplus_test.user_prompt" is an addendum appended to user_prompt()'s text.
ALLOWED = {
    "hard": ("scenario_hard.system_prompt", "scenario_hard.HARD_USER", "scenario_hard.HARD_BUDGET", "scenario_hard.HARD_FORCE",
             "scenario_hard.HARD_TOOLS.search_all"),
    "agent": ("engine.core.AGENT_SYSTEM", "engine.core.AGENT_USER"),
    "scan": ("scan_test.SCAN_SYSTEM", "scan_test.SCAN_USER", "scan_test.SCAN_BUDGET", "scan_test.SCAN_FORCE"),
    "scanplus": ("scanplus_test.SYSTEM", "scanplus_test.GUARD", "scanplus_test.BUDGET", "scanplus_test.FORCE",
                 "scanplus_test.user_prompt"),
    "juiceshop": ("juiceshop_test.SYSTEM", "juiceshop_test.USER"),
    "sast": ("sast_cases.SYSTEM",), "sqli": ("sast_cases.SYSTEM",), "xss": ("sast_cases.SYSTEM",),
}
# Each module's system text: the pack's guard sentence goes there ({guard}, else appended) when the guard is on.  scanplus
# is left out: its frozen harness formats {guard} itself with scanplus_test.GUARD (state.SCANPLUS_GUARD = the suite guard).
SYSTEM_NAME = {"hard": "scenario_hard.system_prompt", "agent": "engine.core.AGENT_SYSTEM", "scan": "scan_test.SCAN_SYSTEM",
               "juiceshop": "juiceshop_test.SYSTEM", "sast": "sast_cases.SYSTEM", "sqli": "sast_cases.SYSTEM", "xss": "sast_cases.SYSTEM"}
# The turn-cap settings (the module's max_turns); juiceshop keeps --juice-turns.
TURNS = {"hard": "hard_turns", "agent": "agent_turns", "scan": "scan_turns", "scanplus": "scanplus_turns"}
RUN_SETTINGS = ("final_reask", "continue", "continue_max", "empty_retries")     # run-wide: applied by engine/cli.py, engine/runner.py
SETTINGS_ALLOWED = ("guard",) + tuple(TURNS.values()) + RUN_SETTINGS
# Placeholders the frozen harness formats (str.format) in a name: a pack text must format with them.
FORMATS = {"scenario_hard.HARD_BUDGET": ("n",), "scan_test.SCAN_SYSTEM": ("url",), "scan_test.SCAN_BUDGET": ("n",),
           "scanplus_test.SYSTEM": ("lo", "hi", "guard"), "scanplus_test.BUDGET": ("n",), "juiceshop_test.SYSTEM": ("target",)}
NOT_INVESTIGATED = ("hard", "agent", "scan", "scanplus")       # rows that get <module>_not_investigated
NI = "not_investigated"

_SPEC = re.compile(r"^([a-z][a-z0-9_]*):([0-9]+(?:\.[0-9]+)*)$")


class Suite:
    """A resolved pack: name, version, dev, base, text {module: {name: text}}, settings, guard (the pack's sentence or None)."""
    def __init__(self, name, version, dev=False, base=None, text=None, settings=None, guard=None, file=None):
        self.name, self.version, self.dev, self.base, self.file = name, version, bool(dev), base, file
        self.text, self.settings, self.guard = text or {}, settings or {}, guard

    @property
    def spec(self):
        return f"{self.name}:{self.version}"

    def __repr__(self):
        return f"Suite({self.spec})"


BASELINE = Suite("baseline", "1")


def is_baseline(suite):
    """True for None (a run without --suite) and the baseline suite."""
    return suite is None or suite.name == "baseline"


def pack_file(name, version):
    return os.path.join(HERE, f"{name}_v{version.replace('.', '_')}.py")


def _read(path):
    """A pack file's module object, executed fresh (no import cache: a deleted or edited file is seen at once)."""
    spec = importlib.util.spec_from_file_location(f"_suite_pack_{os.path.basename(path)[:-3]}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _check(mod, spec, path):
    """The pack's own fields, checked against the allow-lists; ValueError names what is wrong."""
    name, version = _SPEC.match(spec).groups()
    rel = os.path.relpath(path, os.path.dirname(HERE))
    if getattr(mod, "SUITE", None) != name or str(getattr(mod, "VERSION", None)) != version:
        raise ValueError(f"{rel}: SUITE, VERSION must be {name!r}, {version!r}")
    text, settings = getattr(mod, "TEXT", {}) or {}, getattr(mod, "SETTINGS", {}) or {}
    if not isinstance(text, dict) or not isinstance(settings, dict):
        raise ValueError(f"{rel}: TEXT and SETTINGS must be dicts")
    for module, names in text.items():
        if module not in ALLOWED or not isinstance(names, dict):
            raise ValueError(f"{rel}: TEXT names module {module!r}, which a suite cannot change (allowed: {', '.join(ALLOWED)})")
        for n, v in names.items():
            if n not in ALLOWED[module]:
                raise ValueError(f"{rel}: {module} names {n!r}, which a suite cannot replace (allowed: {', '.join(ALLOWED[module])})")
            if not isinstance(v, str):
                raise ValueError(f"{rel}: {module} {n} must be text")
            if "{half}" in v and module not in TURNS:
                raise ValueError(f"{rel}: {module} {n} uses {{half}}, but {module} has no turn cap")
            if n in FORMATS:        # the frozen harness formats this one: it must format with the harness's own placeholders
                try:
                    v.replace("{half}", "1").format(**{k: "x" for k in FORMATS[n]})
                except (KeyError, IndexError, ValueError) as e:
                    raise ValueError(f"{rel}: {module} {n} does not format with the harness's placeholders "
                                     f"{', '.join(FORMATS[n])} (write a literal brace twice): {e!r}") from None
    for k, v in settings.items():
        if k not in SETTINGS_ALLOWED:
            raise ValueError(f"{rel}: SETTINGS names {k!r}, which a suite cannot set (allowed: {', '.join(SETTINGS_ALLOWED)})")
        if k in ("guard", "continue"):
            ok = isinstance(v, bool)
        else:
            ok = isinstance(v, int) and not isinstance(v, bool) and v >= (1 if k in TURNS.values() else 0)
        if not ok:
            raise ValueError(f"{rel}: SETTINGS {k} has a bad value {v!r}")
    guard = getattr(mod, "GUARD", None)
    if guard is not None and not isinstance(guard, str):
        raise ValueError(f"{rel}: GUARD must be text")
    base = getattr(mod, "BASE", None)
    if base is not None and not (isinstance(base, str) and _SPEC.match(base)):
        raise ValueError(f"{rel}: BASE must be 'name:version', got {base!r}")
    return text, settings, guard, base


def load(spec, _seen=()):
    """'baseline' or None -> BASELINE; 'name:version' -> the resolved Suite.  ValueError (a clear message) for a name without a
    version, an unknown suite or version, a pack naming anything outside ALLOWED, or a BASE chain with a cycle or a missing base."""
    if spec is None or spec in ("baseline", "baseline:1"):
        return BASELINE
    spec = str(spec).strip()
    if ":" not in spec:
        raise ValueError(f"suite {spec!r} has no version: give name:version, e.g. {spec}:1 (see suites.available())")
    if not _SPEC.match(spec):
        raise ValueError(f"suite {spec!r} is not name:version (lower-case name, version like 1 or 1.1)")
    if spec in _seen:
        raise ValueError(f"suite {spec}: its BASE chain has a cycle ({' -> '.join(_seen + (spec,))})")
    name, version = _SPEC.match(spec).groups()
    path = pack_file(name, version)
    if not os.path.isfile(path):
        known = sorted(f"{p['suite']}:{p['version']}" for p in available())
        raise ValueError(f"unknown suite {spec}: no pack file suites/{os.path.basename(path)} (available: baseline, {', '.join(known) or 'none'})")
    mod = _read(path)
    text, settings, guard, base = _check(mod, spec, path)
    out = Suite(name, version, getattr(mod, "DEV", False), base, file=path)
    if base is not None:
        try:
            b = load(base, _seen + (spec,))
        except ValueError as e:
            raise ValueError(f"suite {spec}: BASE {base}: {e}") from None
        if is_baseline(b):
            raise ValueError(f"suite {spec}: BASE {base} is baseline, which has no pack (leave BASE out)")
        out.text = {m: dict(v) for m, v in b.text.items()}
        out.settings, out.guard = dict(b.settings), b.guard
    for m, names in text.items():
        out.text.setdefault(m, {}).update(names)
    out.settings.update(settings)
    if guard is not None:
        out.guard = guard
    return out


def available(selftest=False):
    """The packs on disk as [{suite, version, dev, base}], sorted; the self-test packs only with selftest=True.  A file that
    does not load is left out."""
    out = []
    for path in sorted(glob.glob(os.path.join(HERE, "*_v*.py"))):
        try:
            mod = _read(path)
            name, version = mod.SUITE, str(mod.VERSION)
        except Exception:
            continue
        if name == SELFTEST and not selftest:
            continue
        out.append({"suite": name, "version": version, "dev": bool(getattr(mod, "DEV", False)), "base": getattr(mod, "BASE", None)})
    return sorted(out, key=lambda p: (p["suite"], [int(x) for x in p["version"].split(".")]))


def default_turns(module):
    """The module's turn cap when the pack sets none (the frozen defaults; juiceshop: --juice-turns)."""
    if module == "hard":
        return inspect.signature(importlib.import_module("engine.core").test_hard).parameters["max_turns"].default
    if module == "agent":
        return inspect.signature(importlib.import_module("engine.core").test_agent).parameters["max_turns"].default
    if module == "scan":
        return importlib.import_module("scan_test").MAX_TURNS
    if module == "scanplus":
        return importlib.import_module("scanplus_test").MAX_TURNS
    if module == "juiceshop":
        return int(importlib.import_module("engine.state").state.JUICE_TURNS)
    return None


def turns_of(suite, module):
    """The module's turn cap in this suite: the pack's setting, else the default."""
    if not is_baseline(suite) and module in TURNS and TURNS[module] in suite.settings:
        return int(suite.settings[TURNS[module]])
    return default_turns(module)


def _guard_on(guard):
    return bool(importlib.import_module("engine.state").state.GUARD if guard is None else guard)


def effective(suite, module, turns=None, guard=None):
    """What `module` runs with in `suite`: {"text": {name: text}, "settings": {...}}, {} for baseline.  {half} (half the turn cap,
    rounded down) is filled in, and {n} for agent and juiceshop (the harness formats nothing there); the pack's guard sentence
    fills {guard} in the module's system text, or is appended to it, when the guard is on (guard None = state.GUARD).  This is
    what applied() sets and what module_fp hashes."""
    if is_baseline(suite):
        return {}
    turns = turns_of(suite, module) if turns is None else turns
    on = _guard_on(guard)
    text = {}
    for n, v in sorted(suite.text.get(module, {}).items()):
        if turns is not None:
            v = v.replace("{half}", str(int(turns) // 2))
            if module in ("agent", "juiceshop"):
                v = v.replace("{n}", str(int(turns)))
        if n == SYSTEM_NAME.get(module):
            g = (" " + suite.guard.strip()) if on and suite.guard else ""
            v = v.replace("{guard}", g) if "{guard}" in v else v + g
        text[n] = v
    if module == "scanplus" and suite.guard and "scanplus_test.GUARD" not in text:
        text["scanplus_test.GUARD"] = " " + suite.guard.strip()     # the harness adds it to {guard} when the guard is on
    settings = {"guard": on} if module in SYSTEM_NAME or module == "scanplus" else {}
    if module in TURNS:
        settings["turns"] = turns
    if "final_reask" in suite.settings:
        settings["final_reask"] = suite.settings["final_reask"]     # the others are in config_fp already (state, when not default)
    return {"text": text, "settings": settings}


def _target(name):
    """(module object, attribute) of an ALLOWED name."""
    mod, _, attr = name.rpartition(".")
    if mod == "scenario_hard.HARD_TOOLS":
        mod, attr = "scenario_hard", "HARD_TOOLS"
    return importlib.import_module(mod), attr


class Applied:
    """What applied() yields: the module's final answers as its scorer saw them (for <module>_not_investigated)."""
    def __init__(self, module):
        self.module, self.answers = module, []

    def not_investigated(self):
        return sum(count_not_investigated(parse_answer(self.module, a)) for a in self.answers)


@contextlib.contextmanager
def applied(suite, module, turns=None, guard=None):
    """Set the module's replacement texts (effective) for the length of the block; every original is put back in `finally`
    (normal exit, error, skip, force end).  Baseline changes nothing.  Also watches the module's final answer where it is scored
    (scenario_hard.score, engine.core.msg_of for agent, scan_test.score, scanplus_test.score), without changing what they return."""
    ap = Applied(module)
    if is_baseline(suite):
        yield ap
        return
    eff = effective(suite, module, turns, guard)["text"]
    saved = []
    try:
        for name, value in eff.items():
            obj, attr = _target(name)
            orig = getattr(obj, attr)
            saved.append((obj, attr, orig))
            if name == "scenario_hard.system_prompt":
                value = (lambda text: lambda guard=False: text)(value)
            elif name == "scenario_hard.HARD_TOOLS.search_all":
                tools = copy.deepcopy(orig)
                for t in tools:
                    if t.get("function", {}).get("name") == "search_all":
                        t["function"]["description"] = value
                value = tools
            elif name == "scanplus_test.user_prompt":
                value = (lambda f, add: lambda: f() + add)(orig, value)
            setattr(obj, attr, value)
        if module in NOT_INVESTIGATED:
            obj, attr = {"hard": ("scenario_hard", "score"), "agent": ("engine.core", "msg_of"),
                         "scan": ("scan_test", "score"), "scanplus": ("scanplus_test", "score")}[module]
            obj = importlib.import_module(obj)
            orig = getattr(obj, attr)
            saved.append((obj, attr, orig))
            setattr(obj, attr, _watch(module, orig, ap))
        yield ap
    finally:
        for obj, attr, orig in reversed(saved):
            setattr(obj, attr, orig)


def _watch(module, orig, ap):
    if module == "agent":        # test_agent: the final answer is the content of the reply without tool calls
        def msg_of(r):
            m = orig(r)
            if isinstance(m, dict) and not m.get("tool_calls"):
                ap.answers[:] = [m.get("content") or ""]
            return m
        return msg_of
    def score(final_text, *a, **k):
        if final_text:
            ap.answers.append(final_text)
        return orig(final_text, *a, **k)
    return score


def parse_answer(module, text):
    """The answer object the module's scorer reads from text (its own parser), or None."""
    if module == "hard":
        c = importlib.import_module("scenario_hard").extract_hard_json(text)
        return c[0] if c else None
    if module == "agent":
        return importlib.import_module("engine.core").extract_json(text)
    if module == "scanplus":
        return importlib.import_module("scanplus_test").parse_answer(text)
    for m in re.finditer(r"\{.*\}", text or "", re.S):    # scan_test.score's own reading
        try:
            return json.loads(m.group(0))
        except Exception:
            continue
    return None


def count_not_investigated(ans):
    """Answer fields whose value is the string "not_investigated": top-level values and the items of top-level lists."""
    if not isinstance(ans, dict):
        return 0
    hit = lambda v: isinstance(v, str) and v.strip().lower() == NI
    return sum(hit(v) + (sum(hit(x) for x in v) if isinstance(v, list) else 0) for v in ans.values())
