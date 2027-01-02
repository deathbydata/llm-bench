"""Plugin loader (docs/contracts/agent-monitor-plugin.md): one folder per agent framework."""
import copy
import importlib.util
import json
import os
import re
import sys
import traceback

CONTRACT = 1
FALLBACK = "stream"
KEYS = {"contract", "name", "title", "callers", "runs_setting", "capabilities", "views", "default_view"}
VIEWS = ("graph", "target", "panels", "feed")
RENAMED = {"orbit": "target"}       # a view's old name, still read
LOOKS = ("theme.css", "view.js")
# capability -> what a missing source or a failing adapter gives
EMPTY = {
    "tree": {"agents": [], "flags": []},
    "notes": [],
    "plan": {"todos": [], "extras": []},
    "findings": [],
    "surface": {"points": [], "links": []},
    "usage": {},
    "sequence": {"steps": [], "current": None},
}
LEVELS = ("critical", "error", "warning", "note")       # of a finding, the worst first
_ALWAYS = {"runs": [], "match": None}
_HERE = os.path.dirname(os.path.abspath(__file__))
_cache = {}             # plugins folder -> {name: record}


def _strings(v):
    return isinstance(v, list) and all(isinstance(s, str) and s for s in v)


def validate(m, folder):
    """What is wrong with a manifest, or None."""
    if not isinstance(m, dict):
        return "plugin.json is not an object"
    if set(m) - KEYS:
        return "unknown key: " + ", ".join(sorted(set(m) - KEYS))
    c = m.get("contract")
    if type(c) is not int or not 1 <= c <= CONTRACT:
        return f"contract must be from 1 to {CONTRACT}"
    name = m.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9-]+", name) or name != folder:
        return "name must be the folder name: lower-case letters, digits and -"
    if not isinstance(m.get("title"), str) or not m["title"]:
        return "title is missing"
    for key in ("callers", "capabilities", "views"):
        if not _strings(m.get(key)):
            return f"{key} must be a list of strings"
    if set(m["capabilities"]) - set(EMPTY):
        return "unknown capability"
    views = [RENAMED.get(v, v) for v in m["views"]]
    if set(views) - set(VIEWS):
        return "unknown view"
    if "default_view" in m and m["default_view"] not in (*m["views"], *views):
        return "default_view is not one of views"
    setting = m.get("runs_setting")
    if (setting is not None or m["capabilities"]) and not (isinstance(setting, str) and re.fullmatch(r"[a-z0-9_]+", setting)):
        return "runs_setting must be a settings key, not a path"
    return None


def _where(e):
    """An exception as type and source line only: its message may quote run content."""
    frames = traceback.extract_tb(e.__traceback__)
    at = f" at {os.path.basename(frames[-1].filename)}:{frames[-1].lineno}" if frames else ""
    return type(e).__name__ + at


def _import(path, name):
    modname = f"_am_plugin_{name}_{abs(hash(path))}"
    spec = importlib.util.spec_from_file_location(modname, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[modname] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(modname, None)
        raise
    return module


def _load(folder, name):
    record = {"name": name, "manifest": None, "module": None, "error": None, "errors": {}, "looks": []}
    try:
        with open(os.path.join(folder, name, "plugin.json"), encoding="utf-8") as f:
            m = json.load(f)
        record["error"] = validate(m, name)
        if record["error"]:
            return record
        m["views"] = list(dict.fromkeys(RENAMED.get(v, v) for v in m["views"]))
        if "default_view" in m:
            m["default_view"] = RENAMED.get(m["default_view"], m["default_view"])
        record["manifest"] = m
        record["looks"] = [f for f in LOOKS if os.path.isfile(os.path.join(folder, name, f))]
        if m["capabilities"]:
            module = _import(os.path.join(folder, name, "adapter.py"), name)
            lacking = [f for f in [*_ALWAYS, *m["capabilities"]] if not callable(getattr(module, f, None))]
            if lacking:
                record["error"] = "adapter.py lacks: " + ", ".join(lacking)
            else:
                record["module"] = module
    except (Exception, SystemExit) as e:
        record["error"] = _where(e)
    return record


def _registry(folder=None):
    folder = os.path.abspath(folder or _HERE)
    if folder not in _cache:
        found, claimed = {}, set()
        for name in sorted(os.listdir(folder)):
            if not os.path.isfile(os.path.join(folder, name, "plugin.json")):
                continue
            record = found[name] = _load(folder, name)
            if not record["error"]:
                taken = claimed & set(record["manifest"]["callers"])
                if taken:
                    record["error"] = "caller already claimed: " + ", ".join(sorted(taken))
                else:
                    claimed |= set(record["manifest"]["callers"])
        _cache[folder] = found
    return _cache[folder]


def plugins(folder=None):
    """Every plugin folder: its manifest, which look files it has, its load error (then it is skipped) and its adapter's errors so far."""
    return [{**(r["manifest"] or {}), "name": r["name"], "looks": list(r["looks"]), "error": r["error"], "errors": dict(r["errors"])}
            for r in _registry(folder).values()]


def claimed(caller, names):
    """The one of `names` this caller belongs to: the caller itself, else the longest that it ends in after a `-`, else the longest it begins with before a `-`.  Else None."""
    if not isinstance(caller, str):
        return None
    if caller in names:
        return caller
    ends = [n for n in names if caller.endswith("-" + n)]
    return max(ends or [n for n in names if caller.startswith(n + "-")], key=len, default=None)


def for_caller(caller, folder=None):
    """The name of the plugin that claims this `lab.caller` value; `stream` when none does."""
    owner = {c: name for name, r in _registry(folder).items() if not r["error"] for c in r["manifest"]["callers"]}
    return owner.get(claimed(caller, owner), FALLBACK)


def hook(plugin, function, folder=None):
    """An optional function of the adapter (contract, section 3), or None when it has none.  It gives None when it fails."""
    r = _registry(folder).get(plugin)
    found = getattr(r["module"], function, None) if r and not r["error"] else None

    def safe(*args):
        try:
            return found(*args)
        except (Exception, SystemExit) as e:
            r["errors"][function] = _where(e)
    return safe if callable(found) else None


def _findings(rows):
    """An adapter's findings, the worst level first and else in its own order.  A level that is not one of LEVELS counts as
    `note`; the word stays in `raw`, unless the adapter gave one."""
    out = []
    for r in rows if isinstance(rows, (list, tuple)) else ():
        if not isinstance(r, dict):
            continue
        level = r.get("level")
        if level not in LEVELS:
            r = {**r, "level": "note", **({"raw": level} if isinstance(level, str) and level and not r.get("raw") else {})}
        out.append(r)
    return sorted(out, key=lambda r: LEVELS.index(r["level"]))


def call(plugin, capability, run, *args, folder=None):
    """One adapter function.  `run` is an item of the plugin's runs() (for "runs": the run folder;
    "match" also takes the conversation).  Gives the empty value when the plugin cannot."""
    empty = {**EMPTY, **_ALWAYS}
    if capability not in empty:
        raise ValueError(f"unknown capability: {capability}")
    r = _registry(folder).get(plugin)
    if r and r["module"] and not r["error"] and (capability in _ALWAYS or capability in r["manifest"]["capabilities"]):
        try:
            out = getattr(r["module"], capability)(run, *args)
            return _findings(out) if capability == "findings" else out
        except (Exception, SystemExit) as e:
            r["errors"][capability] = _where(e)
    return copy.deepcopy(empty[capability])
