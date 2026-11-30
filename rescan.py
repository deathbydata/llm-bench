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
        is_root = not up or norm(up) == norm(os.path.dirname(up)) or norm(up) == norm(p)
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


# ------------------------------------------------------------------ self test (offline; empty dummy files)
def selftest():
    fails = []

    def chk(c, m):
        if not c:
            fails.append(m)
    d = tempfile.mkdtemp(prefix="rescan-selftest-")
    try:
        root = fwd(os.path.join(d, "weights"))

        def touch(rel, age=3600):
            p = os.path.join(root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "wb").close()
            os.utime(p, (time.time() - age,) * 2)
            return fwd(p)
        known1 = touch("stag/Stag-26B-IQ4_NL.gguf")
        known2 = touch("Loose-9B.Q4_K_M.gguf")
        touch("stag/mmproj-stag-f16.gguf")
        touch("newone/New-Model-7B-Q4_K_M.gguf")
        touch("newone/mmproj-New-Model-7B-f16.gguf")
        touch("pair/Twin-8B-Q4_K_M.gguf"); touch("pair/Twin-8B-Q8_0.gguf")
        touch("pair/mmproj-a.gguf"); touch("pair/mmproj-b.gguf")
        for i in (1, 2, 3):
            touch(f"split/Big-70B-Q4_K_M-0000{i}-of-00003.gguf")
        touch("half/Half-70B-Q4_K_M-00001-of-00002.gguf")
        touch("fresh/Fresh-3B-Q4_K_M.gguf", age=5)
        touch("dl/Part-3B-Q4_K_M.gguf"); touch("dl/Part-3B-Q4_K_M.gguf.aria2")
        touch("dl2/Chrome-3B-Q4_K_M.gguf"); touch("dl2/Chrome-3B-Q4_K_M.gguf.crdownload")
        touch("deep/a/b/stag.gguf")              # slug equals an existing entry name
        touch("notes.txt")
        cpath = os.path.join(d, "models.json")
        cfg0 = {"llama_server": "x", "base_args": ["-ngl", "auto"],
                "models": {"stag": {"path": known1.replace("/weights/", "/WEIGHTS/") if os.name == "nt" else known1, "args": ["--a"], "ctx": [16384], "sampling": {"top_p": 0.9}},
                           "loose": {"path": known2.replace("/", "\\") if os.name == "nt" else known2, "ctx": [4096]},
                           "gone": {"path": root + "/absent/Gone.gguf", "ctx": [2048]}}}
        text0 = json.dumps(cfg0, indent=2)
        with open(cpath, "w", encoding="utf-8", newline="\n") as f:
            f.write(text0)
        chk(default_dirs(cfg0["models"]) and norm(default_dirs(cfg0["models"])[0]) == norm(root) and len(default_dirs(cfg0["models"])) == 1,
            f"default dirs: one level up from a model's own subfolder: {default_dirs(cfg0['models'])}")
        chk(default_dirs({"a": {"path": "D:/m1/x.gguf"}, "b": {"path": "D:/m2/y.gguf"}}) == ["D:/m1", "D:/m2"], "default dirs never climb to a drive root")
        chk(default_dirs({"a": {"path": "D:/w/m1/x.gguf"}, "b": {"path": "D:/w/m2/y.gguf"}}) == ["D:/w"], "default dirs: shared folder above two model folders")
        chk(default_dirs({"a": {"path": "D:/w/m1/x.gguf"}}) == ["D:/w/m1"], "default dirs: a single model keeps its own folder")
        lines = []
        chk(rescan(cpath, dry_run=True, out=lines.append) == 0, "dry run exit code 0")
        txt = "\n".join(lines)
        chk(open(cpath, encoding="utf-8").read() == text0 and not os.path.exists(cpath + ".bak"), "dry run writes nothing")
        chk("dry run: nothing written" in txt and "scanning the folders of the configured models" in txt and root in txt, f"dry run output names the folders: {lines[:1]}")
        lines2 = []
        chk(rescan(cpath, out=lines2.append) == 0, "rescan exit code 0")
        chk(lines2[:-1] == lines[:-1], "dry run prints the same lines as the real run (except the last)")
        cfg = json.load(open(cpath, encoding="utf-8"))
        m = cfg["models"]
        chk(list(cfg) == list(cfg0) and list(m)[:3] == ["stag", "loose", "gone"] and all(m[k] == cfg0["models"][k] for k in cfg0["models"]),
            "existing entries and key order untouched (missing-file entry kept)")
        chk(json.load(open(cpath + ".bak", encoding="utf-8")) == cfg0 and open(cpath + ".bak", encoding="utf-8").read() == text0, "backup is the previous config")
        text1 = open(cpath, encoding="utf-8").read()
        chk(text1.startswith(text0[:text0.index('"gone"')]) and '\n  "models": {\n    "stag": {' in text1 and not text1.endswith("\n"), "2-space indent, earlier text kept")
        added = sorted(list(m)[3:])
        chk(added == ["big-70b", "new-model-7b", "stag-2", "twin-8b-q4-k-m", "twin-8b-q8-0"], f"added names: {added}")
        e = m.get("new-model-7b", {})
        chk(norm(e.get("path", "")) == norm(root + "/newone/New-Model-7B-Q4_K_M.gguf") and e.get("args") == [] and e.get("ctx") == [32768]
            and norm(e.get("mmproj", "")) == norm(root + "/newone/mmproj-New-Model-7B-f16.gguf") and list(e) == ["path", "args", "ctx", "mmproj"]
            and "\\" not in e["path"], f"new entry shape: {e}")
        chk("mmproj" not in m.get("twin-8b-q4-k-m", {"mmproj": 1}) and "mmproj" not in m.get("stag-2", {"mmproj": 1}), "mmproj only when exactly one sits in the folder")
        chk(m.get("big-70b", {}).get("path", "").endswith("-00001-of-00003.gguf"), "split model: first part only")
        chk(not any("sampling" in v or "system_prefix" in v for k, v in m.items() if k in added), "new entries carry no profile")
        chk(not any("mmproj" in os.path.basename(v["path"]).lower() for v in m.values()), "mmproj files are never added as models")
        for frag in ("Half-70B", "Fresh-3B", "Part-3B", "Chrome-3B"):
            chk(any("still downloading" in l and frag in l for l in lines2) and not any(frag in v["path"] for v in m.values()), f"{frag}: reported as still downloading, not added")
        chk(sum("still downloading" in l for l in lines2) == 4, "exactly four files still downloading")
        chk(any("file missing" in l and "gone" in l for l in lines2) and sum("file missing" in l for l in lines2) == 1, "missing file listed, entry kept")
        chk(sum(l.startswith("  + ") for l in lines2) == 5 and any("defaults: review" in l for l in lines2), "one line per added model and the reminder")
        chk(any("args [] (no existing entry sets --reasoning-budget)" in l for l in lines2), "no existing --reasoning-budget: args [] and the output says so")
        lines3 = []
        chk(rescan(cpath, out=lines3.append) == 0 and any("no new models" in l for l in lines3) and open(cpath, encoding="utf-8").read() == text1,
            "second rescan adds nothing (already referenced, compared case-insensitively)")
        # explicit model_dirs, a missing folder, and a config ending in a newline
        rb = lambda v, *more: ["--reasoning-budget", v, *more]
        cfg2 = dict(cfg0, model_dirs=[root + "/pair", root + "/nope"], models={
            "stag": dict(cfg0["models"]["stag"], args=rb("1024", "-b", "4096", "-ub", "4096")), "loose": dict(cfg0["models"]["loose"], args=rb("0")),
            "gone": dict(cfg0["models"]["gone"], args=["--x", "1"] + rb("1024"))})
        chk(default_args(cfg2["models"]) == rb("1024") and default_args(cfg0["models"]) == [] and default_args({"a": {"args": rb("0")}, "b": {}}) == rb("0")
            and default_args({"a": {"args": rb("0")}, "b": {"args": rb("512")}}) == rb("0") and default_args({"a": {"args": ["--reasoning-budget"]}}) == [],
            "default args: majority reasoning budget, first seen on a tie, [] without the flag")
        with open(cpath, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(cfg2, indent=2) + "\n")
        lines4 = []
        rescan(cpath, out=lines4.append)
        c4 = json.load(open(cpath, encoding="utf-8"))
        chk(list(c4["models"])[3:] == ["twin-8b-q4-k-m", "twin-8b-q8-0"] and c4["model_dirs"] == cfg2["model_dirs"] and "model_dirs" in lines4[0]
            and any("folder not found" in l and "nope" in l for l in lines4) and open(cpath, encoding="utf-8").read().endswith("}\n"),
            f"model_dirs honoured, missing folder reported, final newline kept: {lines4}")
        chk(all(c4["models"][n]["args"] == ["--reasoning-budget", "1024"] for n in list(c4["models"])[3:]) and c4["models"]["stag"]["args"] == cfg2["models"]["stag"]["args"]
            and any('args ["--reasoning-budget", "1024"] (reasoning budget 1024: the most common value' in l for l in lines4),
            f"new entries carry only the majority --reasoning-budget, and the output names it: {lines4}")
        chk(rescan(os.path.join(d, "absent.json"), out=lines4.append) == 1, "missing config -> exit code 1")
        rpath = os.path.join(d, "remote.json")
        with open(rpath, "w", encoding="utf-8") as f:
            json.dump({"model_dirs": [root + "/nope"], "models": {"hosted": {"endpoint": "http://example.invalid/v1", "api_model": "x"}}}, f)
        lines5 = []
        chk(rescan(rpath, out=lines5.append) == 0 and not any("file missing" in l for l in lines5), f"remote endpoint entry is not 'file missing': {lines5}")
        chk(not [n for n in os.listdir(d) if n.endswith(".tmp")], "no temp file left behind")
        chk(slug("Qwen3.6-35B-A3B-UD-IQ4_XS") == "qwen3.6-35b-a3b-ud-iq4-xs" and QUANT_RE.sub("", "qwen3.6-35b-a3b-ud-iq4-xs") == "qwen3.6-35b-a3b"
            and QUANT_RE.sub("", "cyber-ornith-1.5-9b-obliterated.i1-q4-k-m") == "cyber-ornith-1.5-9b-obliterated"
            and QUANT_RE.sub("", "model-f16") == "model" and QUANT_RE.sub("", "phi-4") == "phi-4", "slug and quantisation tag")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails
