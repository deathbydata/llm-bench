"""llmbench --rescan: find *.gguf files that the models config does not list yet and add them with default settings.

    run-bench.cmd --rescan [--dry-run] [--config FILE]

Folders come from the optional top-level config key "model_dirs" (a list); without it, from the folders of the models
already configured (see default_dirs).  Existing entries are never changed or removed; the config is copied to
<config>.bak before it is rewritten, and the rewrite is atomic.  Standard library only; no server, no model is loaded.
"""
import json, os, re, shutil, tempfile, time

SPLIT_RE = re.compile(r"-(\d{5})-of-(\d{5})$")
QUANT_RE = re.compile(r"[-.](?:(?:i1|ud)[-.])?(?:i?q\d+(?:-(?:k|0|1|nl|xs|xxs|s|m|l|xl))*|b?f16|f32)$")
MARKERS = (".part", ".crdownload", ".incomplete", ".aria2")
FRESH_S = 60                 # a file modified this recently is treated as still being written
DEFAULT_CTX = [32768]


def norm(path):
    """Resolved path for comparison: case-insensitive, forward slashes."""
    return os.path.normcase(os.path.realpath(path)).replace("\\", "/").lower()


def fwd(path):
    return path.replace("\\", "/")


def save_config(path, cfg):
    """Atomic rewrite (temp file in the same folder + os.replace): 2-space indent, key order as in cfg, and a final
    newline only if the file had one.  Also used by the dashboard's model-profile editor."""
    try:
        with open(path, "rb") as f:
            nl = f.read().endswith(b"\n")
    except OSError:
        nl = False
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(cfg, indent=2, ensure_ascii=False) + ("\n" if nl else ""))
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def default_dirs(models):
    """Folders to scan when "model_dirs" is absent: the parent folder of every configured model, replaced by its own
    parent when the model sits in a subfolder of its own (the folder above also holds models directly, or holds
    another model's folder).  Never climbs to a drive root; folders inside another chosen folder are dropped."""
    parents = []
    for m in models.values():
        p = fwd(os.path.dirname(str(m.get("path") or "")))
        if p and p not in parents:
            parents.append(p)
    keys = [norm(p) for p in parents]
    out = []
    for p in parents:
        up = fwd(os.path.dirname(p))
        # a bare drive ("D:" or "D:/") is a root on every platform: off Windows, dirname("D:/m1") is "D:", not "D:/"
        is_root = not up or re.fullmatch(r"[A-Za-z]:/?", up) or norm(up) == norm(os.path.dirname(up)) or norm(up) == norm(p)
        if not is_root and (norm(up) in keys or sum(1 for q in parents if norm(os.path.dirname(q)) == norm(up)) > 1):
            p = up
        if norm(p) not in [norm(x) for x in out]:
            out.append(p)
    return [p for p in out if not any(norm(p) != norm(q) and norm(p).startswith(norm(q).rstrip("/") + "/") for q in out)]


def slug(stem):
    return re.sub(r"[^a-z0-9.]+", "-", stem.lower()).strip("-.") or "model"


def default_args(models):
    """args of a new entry: only ["--reasoning-budget", V], V = the most common value of that flag across the existing
    entries (first seen wins a tie); [] when no entry has the flag.  Nothing else is carried over."""
    vals = []
    for m in models.values():
        a = m.get("args") if isinstance(m.get("args"), list) else []
        vals += [str(a[i + 1]) for i, x in enumerate(a[:-1]) if x == "--reasoning-budget"]
    return ["--reasoning-budget", max(dict.fromkeys(vals), key=vals.count)] if vals else []


def scan(cfg, dirs, now=None):
    """(new, downloading, missing_dirs): new = [(name, entry)] for every *.gguf under dirs that no entry references."""
    now = time.time() if now is None else now
    models = cfg.get("models", {})
    known = {norm(str(m[k])) for m in models.values() for k in ("path", "mmproj") if m.get(k)}
    cands, downloading, missing_dirs, seen = [], [], [], set()
    for d in dirs:
        if not os.path.isdir(d):
            missing_dirs.append(d)
            continue
        for root, subdirs, files in os.walk(d):
            subdirs.sort()
            ggufs = sorted(f for f in files if f.lower().endswith(".gguf"))
            mmproj = [f for f in ggufs if "mmproj" in f.lower()]
            for f in ggufs:
                full, stem = os.path.join(root, f), f[:-5]
                sp = SPLIT_RE.search(stem)
                if f in mmproj or (sp and sp.group(1) != "00001") or norm(full) in known or norm(full) in seen:
                    continue
                seen.add(norm(full))
                base = stem[:sp.start()] if sp else stem
                group = [g for g in ggufs if g[:-5].startswith(base + "-") and SPLIT_RE.search(g[:-5])] if sp else [f]
                marked = [x for x in files if x.lower().endswith(MARKERS) and x.lower().startswith(base.lower())]
                try:
                    fresh = any(now - os.stat(os.path.join(root, g)).st_mtime < FRESH_S for g in group)
                except OSError:
                    fresh = True
                if marked or fresh or (sp and len(group) < int(sp.group(2))):
                    downloading.append(fwd(full))
                    continue
                entry = {"path": fwd(full), "args": default_args(models), "ctx": list(DEFAULT_CTX)}
                if len(mmproj) == 1:
                    entry["mmproj"] = fwd(os.path.join(root, mmproj[0]))
                cands.append((slug(base), entry))
    # names: without the trailing quantisation tag where that is unique, else the full slug, else numbered
    short = [QUANT_RE.sub("", s) or s for s, _ in cands]
    taken, new = set(models), []
    for (full_slug, entry), sh in zip(cands, short):
        name = sh if short.count(sh) == 1 and sh not in taken else full_slug
        n, base = 2, name
        while name in taken:
            name, n = f"{base}-{n}", n + 1
        taken.add(name)
        new.append((name, entry))
    return new, downloading, missing_dirs


def rescan(config_path, dry_run=False, out=print, now=None):
    """Scan, report, and (unless dry_run) add the new entries to the config.  Returns the process exit code."""
    if not os.path.isfile(config_path):
        out(f"error: config file '{config_path}' not found. Copy models.example.json to models.json first.")
        return 1
    with open(config_path, encoding="utf-8") as f:
        cfg = json.load(f)
    models = cfg.setdefault("models", {}) if isinstance(cfg, dict) else None
    if not isinstance(models, dict):
        out(f"error: '{config_path}' has no \"models\" object")
        return 1
    dirs = cfg.get("model_dirs")
    if dirs is not None and not (isinstance(dirs, list) and all(isinstance(d, str) for d in dirs)):
        out('error: "model_dirs" must be a list of folder paths')
        return 1
    if dirs:
        out('scanning "model_dirs" from the config: ' + ", ".join(dirs))
    else:
        dirs = default_dirs(models)
        out('no "model_dirs" in the config; scanning the folders of the configured models: ' + (", ".join(dirs) or "(none)"))
    new, downloading, missing_dirs = scan(cfg, dirs, now)
    for d in missing_dirs:
        out(f"  folder not found, skipped: {d}")
    for name, e in new:
        out(f"  + {name}: {e['path']}" + (f"  (mmproj: {os.path.basename(e['mmproj'])})" if e.get("mmproj") else ""))
    for p in downloading:
        out(f"  still downloading, skipped: {p}")
    gone = [(n, m.get("path")) for n, m in models.items() if not m.get("endpoint") and not os.path.isfile(str(m.get("path") or ""))]
    for n, p in gone:
        out(f"  configured but file missing (entry kept): {n}: {p}")
    if not new:
        out("no new models found; config not changed")
        return 0
    da = default_args(models)
    out(f"{len(new)} new model(s). args {json.dumps(da)} (" + (f"reasoning budget {da[1]}: the most common value among the existing entries"
        if da else "no existing entry sets --reasoning-budget") + f") and ctx {DEFAULT_CTX} are defaults: review them in {config_path} "
        "(sampling and system prefix are set in the dashboard, Configurations page).")
    if dry_run:
        out("dry run: nothing written")
        return 0
    models.update(new)
    shutil.copy2(config_path, config_path + ".bak")
    save_config(config_path, cfg)
    out(f"wrote {config_path} (previous version: {config_path}.bak)")
    return 0


def selftest():
    """Run the self-tests in tests/engine_rescan.py (imported here, so the script does not load them otherwise)."""
    import os, sys
    tests_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests")     # scripts/ -> the root
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    from engine_rescan import selftest as _t
    return _t()
