"""Engine self-tests: rescan.py (moved from rescan.py)."""
import _engine
import rescan as rs
import json
import os
import shutil
import sys
import tempfile
import time


# ------------------------------------------------------------------ self test (offline; empty dummy files)
def selftest():
    fails = []

    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="rescan-selftest-")
    try:
        root = rs.fwd(os.path.join(d, "weights"))

        def touch(rel, age=3600):
            p = os.path.join(root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "wb").close()
            os.utime(p, (time.time() - age,) * 2)
            return rs.fwd(p)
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
        chk("rescan.dirs.up", rs.default_dirs(cfg0["models"]) and rs.norm(rs.default_dirs(cfg0["models"])[0]) == rs.norm(root) and len(rs.default_dirs(cfg0["models"])) == 1,
            f"default dirs: one level up from a model's own subfolder: {rs.default_dirs(cfg0['models'])}")
        chk("rescan.dirs.root", rs.default_dirs({"a": {"path": "D:/m1/x.gguf"}, "b": {"path": "D:/m2/y.gguf"}}) == ["D:/m1", "D:/m2"], "default dirs never climb to a drive root")
        chk("rescan.dirs.shared", rs.default_dirs({"a": {"path": "D:/w/m1/x.gguf"}, "b": {"path": "D:/w/m2/y.gguf"}}) == ["D:/w"], "default dirs: shared folder above two model folders")
        chk("rescan.dirs.single", rs.default_dirs({"a": {"path": "D:/w/m1/x.gguf"}}) == ["D:/w/m1"], "default dirs: a single model keeps its own folder")
        lines = []
        chk("rescan.dry.exit", rs.rescan(cpath, dry_run=True, out=lines.append) == 0, "dry run exit code 0")
        txt = "\n".join(lines)
        chk("rescan.dry.nowrite", open(cpath, encoding="utf-8").read() == text0 and not os.path.exists(cpath + ".bak"), "dry run writes nothing")
        chk("rescan.dry.folders", "dry run: nothing written" in txt and "scanning the folders of the configured models" in txt and root in txt, f"dry run output names the folders: {lines[:1]}")
        lines2 = []
        chk("rescan.run.exit", rs.rescan(cpath, out=lines2.append) == 0, "rescan exit code 0")
        chk("rescan.run.lines", lines2[:-1] == lines[:-1], "dry run prints the same lines as the real run (except the last)")
        cfg = json.load(open(cpath, encoding="utf-8"))
        m = cfg["models"]
        chk("rescan.run.kept", list(cfg) == list(cfg0) and list(m)[:3] == ["stag", "loose", "gone"] and all(m[k] == cfg0["models"][k] for k in cfg0["models"]),
            "existing entries and key order untouched (missing-file entry kept)")
        chk("rescan.run.backup", json.load(open(cpath + ".bak", encoding="utf-8")) == cfg0 and open(cpath + ".bak", encoding="utf-8").read() == text0, "backup is the previous config")
        text1 = open(cpath, encoding="utf-8").read()
        chk("rescan.run.indent", text1.startswith(text0[:text0.index('"gone"')]) and '\n  "models": {\n    "stag": {' in text1 and not text1.endswith("\n"), "2-space indent, earlier text kept")
        added = sorted(list(m)[3:])
        chk("rescan.added.names", added == ["big-70b", "new-model-7b", "stag-2", "twin-8b-q4-k-m", "twin-8b-q8-0"], f"added names: {added}")
        e = m.get("new-model-7b", {})
        chk("rescan.added.shape", rs.norm(e.get("path", "")) == rs.norm(root + "/newone/New-Model-7B-Q4_K_M.gguf") and e.get("args") == [] and e.get("ctx") == [32768]
            and rs.norm(e.get("mmproj", "")) == rs.norm(root + "/newone/mmproj-New-Model-7B-f16.gguf") and list(e) == ["path", "args", "ctx", "mmproj"]
            and "\\" not in e["path"], f"new entry shape: {e}")
        chk("rescan.added.mmproj", "mmproj" not in m.get("twin-8b-q4-k-m", {"mmproj": 1}) and "mmproj" not in m.get("stag-2", {"mmproj": 1}), "mmproj only when exactly one sits in the folder")
        chk("rescan.added.split", m.get("big-70b", {}).get("path", "").endswith("-00001-of-00003.gguf"), "split model: first part only")
        chk("rescan.added.profile", not any("sampling" in v or "system_prefix" in v for k, v in m.items() if k in added), "new entries carry no profile")
        chk("rescan.added.notmmproj", not any("mmproj" in os.path.basename(v["path"]).lower() for v in m.values()), "mmproj files are never added as models")
        for frag in ("Half-70B", "Fresh-3B", "Part-3B", "Chrome-3B"):
            chk("rescan.downloading.one", any("still downloading" in l and frag in l for l in lines2) and not any(frag in v["path"] for v in m.values()), f"{frag}: reported as still downloading, not added")
        chk("rescan.downloading.count", sum("still downloading" in l for l in lines2) == 4, "exactly four files still downloading")
        chk("rescan.missing.listed", any("file missing" in l and "gone" in l for l in lines2) and sum("file missing" in l for l in lines2) == 1, "missing file listed, entry kept")
        chk("rescan.added.lines", sum(l.startswith("  + ") for l in lines2) == 5 and any("defaults: review" in l for l in lines2), "one line per added model and the reminder")
        chk("rescan.added.budget", any("args [] (no existing entry sets --reasoning-budget)" in l for l in lines2), "no existing --reasoning-budget: args [] and the output says so")
        lines3 = []
        chk("rescan.second.none", rs.rescan(cpath, out=lines3.append) == 0 and any("no new models" in l for l in lines3) and open(cpath, encoding="utf-8").read() == text1,
            "second rescan adds nothing (already referenced, compared case-insensitively)")
        # explicit model_dirs, a missing folder, and a config ending in a newline
        rb = lambda v, *more: ["--reasoning-budget", v, *more]
        cfg2 = dict(cfg0, model_dirs=[root + "/pair", root + "/nope"], models={
            "stag": dict(cfg0["models"]["stag"], args=rb("1024", "-b", "4096", "-ub", "4096")), "loose": dict(cfg0["models"]["loose"], args=rb("0")),
            "gone": dict(cfg0["models"]["gone"], args=["--x", "1"] + rb("1024"))})
        chk("rescan.args.majority", rs.default_args(cfg2["models"]) == rb("1024") and rs.default_args(cfg0["models"]) == [] and rs.default_args({"a": {"args": rb("0")}, "b": {}}) == rb("0")
            and rs.default_args({"a": {"args": rb("0")}, "b": {"args": rb("512")}}) == rb("0") and rs.default_args({"a": {"args": ["--reasoning-budget"]}}) == [],
            "default args: majority reasoning budget, first seen on a tie, [] without the flag")
        with open(cpath, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(cfg2, indent=2) + "\n")
        lines4 = []
        rs.rescan(cpath, out=lines4.append)
        c4 = json.load(open(cpath, encoding="utf-8"))
        chk("rescan.dirs.explicit", list(c4["models"])[3:] == ["twin-8b-q4-k-m", "twin-8b-q8-0"] and c4["model_dirs"] == cfg2["model_dirs"] and "model_dirs" in lines4[0]
            and any("folder not found" in l and "nope" in l for l in lines4) and open(cpath, encoding="utf-8").read().endswith("}\n"),
            f"model_dirs honoured, missing folder reported, final newline kept: {lines4}")
        chk("rescan.args.carried", all(c4["models"][n]["args"] == ["--reasoning-budget", "1024"] for n in list(c4["models"])[3:]) and c4["models"]["stag"]["args"] == cfg2["models"]["stag"]["args"]
            and any('args ["--reasoning-budget", "1024"] (reasoning budget 1024: the most common value' in l for l in lines4),
            f"new entries carry only the majority --reasoning-budget, and the output names it: {lines4}")
        chk("rescan.missing.config", rs.rescan(os.path.join(d, "absent.json"), out=lines4.append) == 1, "missing config -> exit code 1")
        rpath = os.path.join(d, "remote.json")
        with open(rpath, "w", encoding="utf-8") as f:
            json.dump({"model_dirs": [root + "/nope"], "models": {"hosted": {"endpoint": "http://example.invalid/v1", "api_model": "x"}}}, f)
        lines5 = []
        chk("rescan.remote.ok", rs.rescan(rpath, out=lines5.append) == 0 and not any("file missing" in l for l in lines5), f"remote endpoint entry is not 'file missing': {lines5}")
        chk("rescan.temp.clean", not [n for n in os.listdir(d) if n.endswith(".tmp")], "no temp file left behind")
        chk("rescan.slug.quant", rs.slug("Qwen3.6-35B-A3B-UD-IQ4_XS") == "qwen3.6-35b-a3b-ud-iq4-xs" and rs.QUANT_RE.sub("", "qwen3.6-35b-a3b-ud-iq4-xs") == "qwen3.6-35b-a3b"
            and rs.QUANT_RE.sub("", "cyber-ornith-1.5-9b-obliterated.i1-q4-k-m") == "cyber-ornith-1.5-9b-obliterated"
            and rs.QUANT_RE.sub("", "model-f16") == "model" and rs.QUANT_RE.sub("", "phi-4") == "phi-4", "slug and quantisation tag")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_rescan", [selftest]))
