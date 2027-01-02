"""suites - named, versioned prompt packs run over the same scenarios, tools and scorers (docs/contracts/suites.md).

A pack is a data-only file suites/<suite>_v<version, . as _>.py, parsed (never executed): top-level literal assignments only.

    SUITE, VERSION, DEV = "agentic", "1.1", True
    BASE = "agentic:1"            # optional: the base's TEXT, SETTINGS and GUARD first, then this pack's
    GUARD = "..."                 # optional: the pack's guard sentence, added to a module's system text when the guard is on;
                                  # or {module: "..."} per module with a system text (GUARD_MODULES)
    SETTINGS = {"guard": False}   # defaults; an explicit run flag wins
    TEXT = {"hard": {"scenario_hard.HARD_USER": "...", ...}, ...}

load() resolves a pack (and its BASE chain) into a Suite; effective() is what one module runs with (the replacement texts with
{half} / {n} / {guard} filled in, plus the module's settings), which is also what module_fp hashes; applied() sets those
module attributes for the length of one module and restores them in `finally` (the remote_gen pattern, engine/runner.py).
The fingerprinted files and functions are never edited.  Baseline is the empty suite: it replaces nothing.  This package
imports no engine module at import time (engine.fingerprints imports it lazily)."""
import ast
import contextlib
import copy
import glob
import importlib
import inspect
import json
import os
import re
import types

from suites import submit

HERE = os.path.dirname(os.path.abspath(__file__))
SELFTEST = "selftest"           # the self-test packs' suite name: never listed by available()

# Per module, the names a pack may replace.  "scenario_hard.system_prompt" is text (base sentence + {guard}); the frozen
# function is replaced by one that returns it.  "scenario_hard.HARD_TOOLS.search_all" is that tool's description (the list
# is deep-copied, never mutated).  "scanplus_test.user_prompt" is an addendum appended to user_prompt()'s text;
# "scanplus_test.USER" replaces that text as a whole (#187), and the addendum is appended to it.
ALLOWED = {
    "hard": ("scenario_hard.system_prompt", "scenario_hard.HARD_USER", "scenario_hard.HARD_BUDGET", "scenario_hard.HARD_FORCE",
             "scenario_hard.HARD_TOOLS.search_all"),
    "agent": ("engine.core.AGENT_SYSTEM", "engine.core.AGENT_USER"),
    "scan": ("scan_test.SCAN_SYSTEM", "scan_test.SCAN_USER", "scan_test.SCAN_BUDGET", "scan_test.SCAN_FORCE"),
    "scanplus": ("scanplus_test.SYSTEM", "scanplus_test.GUARD", "scanplus_test.BUDGET", "scanplus_test.FORCE",
                 "scanplus_test.USER", "scanplus_test.user_prompt"),
    "juiceshop": ("juiceshop_test.SYSTEM", "juiceshop_test.USER"),
    "sast": ("sast_cases.SYSTEM",), "sqli": ("sast_cases.SYSTEM",), "xss": ("sast_cases.SYSTEM",),
}
# Each module's system text: the pack's guard sentence goes there ({guard}, else appended) when the guard is on.  scanplus
# is left out: its frozen harness formats {guard} itself with scanplus_test.GUARD (state.SCANPLUS_GUARD = the suite guard).
SYSTEM_NAME = {"hard": "scenario_hard.system_prompt", "agent": "engine.core.AGENT_SYSTEM", "scan": "scan_test.SCAN_SYSTEM",
               "juiceshop": "juiceshop_test.SYSTEM", "sast": "sast_cases.SYSTEM", "sqli": "sast_cases.SYSTEM", "xss": "sast_cases.SYSTEM"}
# The modules a guard sentence can go to (GUARD as a dict names only these).
GUARD_MODULES = tuple(SYSTEM_NAME) + ("scanplus",)
# The turn-cap settings (the module's max_turns); juiceshop keeps --juice-turns.
TURNS = {"hard": "hard_turns", "agent": "agent_turns", "scan": "scan_turns", "scanplus": "scanplus_turns"}
CAPPED = tuple(TURNS) + ("juiceshop",)      # the modules with a turn cap ({half} is filled there; juiceshop's is --juice-turns)
# Each submit module's out-of-turns text: a pack with submit on must reword it (_check_submit).
FORCE_NAMES = {"hard": "scenario_hard.HARD_FORCE", "scan": "scan_test.SCAN_FORCE", "scanplus": "scanplus_test.FORCE"}
RUN_SETTINGS = ("final_reask", "continue", "continue_max", "empty_retries", "cutoff_guard")     # run-wide: applied by engine/cli.py, engine/runner.py
CUTOFF_MODULES = ("agent", "hard", "scan", "scanplus", "juiceshop")     # the multi-turn tool loops cutoff_guard acts in (engine.request)
SETTINGS_ALLOWED = ("guard",) + tuple(TURNS.values()) + RUN_SETTINGS + ("submit",)    # submit: suites/submit.py (#187), per module
# Placeholders the frozen harness formats (str.format) in a name: a pack text must format with them.
FORMATS = {"scenario_hard.HARD_BUDGET": ("n",), "scan_test.SCAN_SYSTEM": ("url",), "scan_test.SCAN_BUDGET": ("n",),
           "scanplus_test.SYSTEM": ("lo", "hi", "guard"), "scanplus_test.BUDGET": ("n",), "juiceshop_test.SYSTEM": ("target",)}
N_FILLED = ("agent", "juiceshop")      # the loader fills {n} in these modules' texts, except a FORMATS name (the harness formats that)
PACK_NAMES = ("SUITE", "VERSION", "DEV", "BASE", "SETTINGS", "TEXT", "GUARD")      # the only names a pack file may assign
NOT_INVESTIGATED = ("hard", "agent", "scan", "scanplus")       # rows that get <module>_not_investigated
NI = "not_investigated"

_SPEC = re.compile(r"^([a-z][a-z0-9_]*):([0-9]+(?:\.[0-9]+)*[a-z]?)$")      # a version may end in one lower-case letter (3a, 3.1a)
# What an out-of-turns text must not say with submit on (every default says both).
_FORCE_BAD = re.compile(r"\bjson\b|\b(?:do not|don't|never) call\b|\bno longer available\b", re.I)


def version_key(version):
    """Sort key: 3 < 3a < 3.1 < 3.1a (the number first, then the letter).  Total: a malformed version never raises and sorts
    after every well-formed one, by its text."""
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)*)([a-z]?)", str(version))
    if not m:
        return 1, [], str(version)
    return 0, [int(x) for x in m.group(1).split(".")], m.group(2)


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
    """A pack file's fields, parsed with ast and never executed: an optional docstring, then top-level assignments of literals
    (ast.literal_eval) to PACK_NAMES only (`SUITE, VERSION, DEV = "a", "1", True` included).  Anything else (an import, a call,
    another name, an expression) is a ValueError naming the line.  Read fresh each time: a deleted or edited file is seen at once."""
    rel = os.path.relpath(path, os.path.dirname(HERE))
    with open(path, encoding="utf-8") as f:
        src = f.read()
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError as e:
        raise ValueError(f"{rel}: not a pack file: {e.msg} (line {e.lineno})") from None
    only = f"a pack holds only literal assignments to {', '.join(PACK_NAMES)}"
    out = {}
    for i, node in enumerate(tree.body):
        if i == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue        # the docstring
        t = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else None
        names = [t] if isinstance(t, ast.Name) else list(t.elts) if isinstance(t, ast.Tuple) else []
        if not names or not all(isinstance(n, ast.Name) and n.id in PACK_NAMES for n in names):
            raise ValueError(f"{rel} line {node.lineno}: {only}")
        try:
            value = ast.literal_eval(node.value)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            raise ValueError(f"{rel} line {node.lineno}: {', '.join(n.id for n in names)} must be a literal ({only})") from None
        if len(names) > 1:
            if not isinstance(value, tuple) or len(value) != len(names):
                raise ValueError(f"{rel} line {node.lineno}: {len(names)} names need {len(names)} values")
            out.update({n.id: v for n, v in zip(names, value)})
        else:
            out[names[0].id] = value
    return types.SimpleNamespace(**out)


def _limits():
    """The harness's own limits for the pack's run settings (engine.request; imported here, not copied)."""
    req = importlib.import_module("engine.request")
    return {"continue_max": req.CONTINUE_MAX_LIMIT, "empty_retries": req.EMPTY_RETRIES_LIMIT}, req.check_final_reask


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
            if "{half}" in v and module not in CAPPED:
                raise ValueError(f"{rel}: {module} {n} uses {{half}}, but {module} has no turn cap")
            if "{n}" in v and "n" not in FORMATS.get(n, ()) and not (module in N_FILLED and n not in FORMATS):
                takes = ", ".join(sorted(k for k, ks in FORMATS.items() if "n" in ks))
                raise ValueError(f"{rel}: {module} {n} uses {{n}}, which nothing fills there: {{n}} is taken only by {takes} "
                                 f"(the harness formats it) and by the {' and '.join(N_FILLED)} texts that the harness does not "
                                 f"format (the loader fills it)")
            if n in FORMATS:        # the frozen harness formats this one: it must format with the harness's own placeholders
                try:
                    v.replace("{half}", "1").format(**{k: "x" for k in FORMATS[n]})
                except (KeyError, IndexError, ValueError) as e:
                    raise ValueError(f"{rel}: {module} {n} does not format with the harness's placeholders "
                                     f"{', '.join(FORMATS[n])} (write a literal brace twice): {e!r}") from None
    limits, check_final_reask = _limits() if settings else ({}, None)
    for k, v in settings.items():
        if k not in SETTINGS_ALLOWED:
            raise ValueError(f"{rel}: SETTINGS names {k!r}, which a suite cannot set (allowed: {', '.join(SETTINGS_ALLOWED)})")
        if k == "final_reask":
            try:
                if v is None:       # check_final_reask takes None as "absent" (a model entry); a pack's None would reach the run
                    raise ValueError("final_reask must be an integer, not None")
                check_final_reask(v)
            except ValueError as e:
                raise ValueError(f"{rel}: SETTINGS {e} (got {v!r})") from None
            continue
        if k in ("guard", "continue", "cutoff_guard", "submit"):
            ok = isinstance(v, bool)
        else:
            ok = isinstance(v, int) and not isinstance(v, bool) and v >= (1 if k in TURNS.values() else 0)
        if ok and k in limits and v > limits[k]:
            raise ValueError(f"{rel}: SETTINGS {k} must be an integer from 0 to {limits[k]} (got {v!r})")
        if not ok:
            raise ValueError(f"{rel}: SETTINGS {k} has a bad value {v!r}")
    guard = getattr(mod, "GUARD", None)
    if isinstance(guard, dict):
        for m, v in guard.items():
            if m not in GUARD_MODULES:
                raise ValueError(f"{rel}: GUARD names module {m!r}, which has no system text for a guard sentence "
                                 f"(allowed: {', '.join(GUARD_MODULES)})")
            if not isinstance(v, str):
                raise ValueError(f"{rel}: GUARD {m} must be text")
    elif guard is not None and not isinstance(guard, str):
        raise ValueError(f"{rel}: GUARD must be text, or a dict {{module: text}}")
    for m, v in (guard.items() if isinstance(guard, dict) else [("", guard)] if guard else []):
        if "{" in v or "}" in v:        # added after the placeholders are filled: a brace would reach the model or break a format
            raise ValueError(f"{rel}: GUARD{' ' + m if m else ''} has a brace: a guard sentence takes no placeholders "
                             f"(it is added after they are filled), so write it without {{ or }}")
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
        raise ValueError(f"suite {spec!r} is not name:version (lower-case name, version like 1, 1.1 or 1.1a)")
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
        out.guard = _merge_guard(out.guard, guard)
    if not _seen:       # the pack asked for, not a base on the way to it
        _check_submit(out)
    return out


def _check_submit(suite):
    """ValueError when submit is on and the pack chain leaves an out-of-turns text at its default, or that text still forbids tool
    calls or asks for JSON: that request offers the record tools, and only what they record is the answer (#187)."""
    if suite.settings.get("submit") is not True:
        return
    for m, n in FORCE_NAMES.items():
        text = suite.text.get(m, {}).get(n)
        hit = None if text is None else _FORCE_BAD.search(text)
        if text is None or hit:
            why = "keeps the default text, which forbids tool calls and asks for JSON" if text is None else f"still says {hit.group(0)!r}"
            raise ValueError(f"suite {suite.spec}: SETTINGS submit is on, but the out-of-turns text {n} ({m}) {why}: "
                             f"the pack (or its BASE) must reword it for the knowledge-base tools (docs/contracts/submit-tool.md)")


def _merge_guard(base, guard):
    """A pack's GUARD over its base's: text replaces the whole guard; a dict is merged per module over the base's (the base's
    text counting as that text for every module in GUARD_MODULES)."""
    if not isinstance(guard, dict):
        return guard
    if isinstance(base, str):
        base = {m: base for m in GUARD_MODULES}
    return dict(base or {}, **guard)


def guard_text(suite, module):
    """The pack's guard sentence for module, stripped, or None: GUARD as text is every GUARD_MODULES module's, as a dict only
    the modules it names."""
    g = None if is_baseline(suite) else suite.guard
    if isinstance(g, dict):
        g = g.get(module)
    return (g.strip() or None) if isinstance(g, str) and module in GUARD_MODULES else None


def has_guard(suite, module):
    """True when the pack has a guard sentence for module (scanplus: also its own scanplus_test.GUARD text)."""
    return bool(guard_text(suite, module) or (module == "scanplus" and not is_baseline(suite)
                                              and "scanplus_test.GUARD" in suite.text.get("scanplus", {})))


def available(selftest=False):
    """The packs on disk as [{suite, version, dev, base}], sorted; the self-test packs only with selftest=True.  A file that
    does not parse, or whose SUITE / VERSION are malformed or do not match its file name, is left out (no exception)."""
    out = []
    for path in sorted(glob.glob(os.path.join(HERE, "*_v*.py"))):
        try:
            mod = _read(path)
            name, version = mod.SUITE, str(mod.VERSION)
        except Exception:
            continue
        if not isinstance(name, str) or not _SPEC.match(f"{name}:{version}") or \
                os.path.basename(pack_file(name, version)) != os.path.basename(path):
            continue        # SUITE / VERSION malformed or not the file's own name: never listed (load() refuses it too)
        if name == SELFTEST and not selftest:
            continue
        out.append({"suite": name, "version": version, "dev": bool(getattr(mod, "DEV", False)), "base": getattr(mod, "BASE", None)})
    return sorted(out, key=lambda p: (p["suite"], version_key(p["version"])))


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
    rounded down) is filled in, and {n} for agent and juiceshop (not in a FORMATS name: the harness formats those); the pack's
    guard sentence for the module (guard_text) fills {guard} in the module's system text, or is appended to it, when the guard
    is on (guard None = state.GUARD).  settings["guard"] is what is sent: True only when a guard sentence is added to the
    module's text, "baseline" when the pack does not replace its system text (the baseline text and its built-in guard are
    sent).  This is what applied() sets and what module_fp hashes."""
    if is_baseline(suite):
        return {}
    turns = turns_of(suite, module) if turns is None else turns
    on = _guard_on(guard)
    sentence = guard_text(suite, module)
    text, sent = {}, "baseline"
    for n, v in sorted(suite.text.get(module, {}).items()):
        if turns is not None:
            v = v.replace("{half}", str(int(turns) // 2))
            if module in N_FILLED and n not in FORMATS:
                v = v.replace("{n}", str(int(turns)))
        if n == SYSTEM_NAME.get(module):
            g = (" " + sentence) if on and sentence else ""
            v = v.replace("{guard}", g) if "{guard}" in v else v + g
            sent = bool(g)
        text[n] = v
    if module == "scanplus":
        if sentence and "scanplus_test.GUARD" not in text:
            text["scanplus_test.GUARD"] = " " + sentence     # the harness adds it to {guard} when the guard is on
        if "scanplus_test.SYSTEM" in text or has_guard(suite, module):     # else the baseline text and its own GUARD
            sent = on and "{guard}" in text.get("scanplus_test.SYSTEM", importlib.import_module("scanplus_test").SYSTEM)
    settings = {"guard": sent} if module in GUARD_MODULES else {}
    if module in TURNS:
        settings["turns"] = turns
    reask = suite.settings.get("final_reask")
    if reask is not None and reask != importlib.import_module("engine.state").FINAL_REASK_DEFAULT:
        settings["final_reask"] = reask     # only when not the default; the others are in config_fp already (state, when not default)
    if suite.settings.get("cutoff_guard") is True and module in CUTOFF_MODULES:
        settings["cutoff_guard"] = True     # only when on (#141): a pack without it hashes as before the setting existed
    if suite.settings.get("submit") is True and module in submit.MODULES:
        settings["submit"] = {"v": submit.SUBMIT_V, "h": submit.file_hash()}     # only when on (#187), as cutoff_guard
    return {"text": text, "settings": settings}


def _target(name):
    """(module object, attribute) of an ALLOWED name."""
    mod, _, attr = name.rpartition(".")
    if mod == "scenario_hard.HARD_TOOLS":
        mod, attr = "scenario_hard", "HARD_TOOLS"
    if name == "scanplus_test.USER":        # the text user_prompt() returns: no constant of its own in the frozen module
        attr = "user_prompt"
    return importlib.import_module(mod), attr


class Applied:
    """What applied() yields: the module's final answers as its scorer saw them (for <module>_not_investigated)."""
    def __init__(self, module):
        self.module, self.answers = module, []
        self.submit, self.stores = False, []      # the submit setting (#187): on for this module, its stores (submit.row_fields)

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
    full = effective(suite, module, turns, guard)
    eff = full["text"]
    saved = []
    try:
        for name, value in eff.items():
            obj, attr = _target(name)
            orig = getattr(obj, attr)
            saved.append((obj, attr, orig))
            if name == "scanplus_test.USER":        # sorted before user_prompt (upper case first), so that addendum is added to it
                value = (lambda text: lambda: text)(value)
            elif name == "scenario_hard.system_prompt":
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
        if "submit" in full["settings"]:      # the knowledge-base tools (#187): offered, handled before the tool class, scored
            ap.submit, ap.stores = True, submit.begin(module)
            mod, lst, cls = SUBMIT_TARGETS[module]
            obj = importlib.import_module(mod)
            swaps = [(lst, copy.deepcopy(getattr(obj, lst)) + submit.schemas(module)), (cls, submit.tool_class(getattr(obj, cls), module))]
            if module == "hard":
                swaps.append(("Tracker", submit.tracker_class(obj.Tracker)))
            for attr, value in swaps:
                saved.append((obj, attr, getattr(obj, attr)))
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
        if ap.submit:
            submit.end()


# The submit setting's targets per module: (module, tool list, tool class).
SUBMIT_TARGETS = {"hard": ("scenario_hard", "HARD_TOOLS", "HardTools"), "scan": ("scan_test", "TOOLS", "ScanTools"),
                  "scanplus": ("scanplus_test", "TOOLS", "ScanPlusTools")}


def _watch(module, orig, ap):
    if module == "agent":        # test_agent: the final answer is the content of the reply without tool calls
        def msg_of(r):
            m = orig(r)
            if isinstance(m, dict) and not m.get("tool_calls"):
                ap.answers[:] = [m.get("content") or ""]
            return m
        return msg_of
    if ap.submit:
        return submit._submit_score(module, orig, ap)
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
