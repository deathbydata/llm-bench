#!/usr/bin/env python3
"""Fingerprint dump: every module's module_fp, the per-object hashes that feed it, and config_fp of three synthetic entries.

  uv run --no-project python devtools/fpdump.py            print sorted JSON
  uv run --no-project python devtools/fpdump.py --check    compare with tests/baseline/fingerprints.json (exit 1 on a difference)

Uses bench_fit's own module_fp, _fp_objects, FP_FILES and config_fp.  No model, no network, no ports.  The stub model
file lives under the process temp folder with a pinned mtime; while hashing, its resolved path is replaced with a
fixed token so config_fp plain/profile are the same on every machine (real runs still hash the real model path)."""
import hashlib
import inspect
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE = os.path.join(ROOT, "tests", "baseline", "fingerprints.json")
STUB_TOKEN = "<fpdump-stub>/m.gguf"     # stands in for the stub's realpath inside config_fp only


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def dump():
    sys.path.insert(0, ROOT)
    import bench_fit as b
    import engine.fingerprints as fingerprints
    import qset_test
    qset_test.QSET_DIR = os.path.join(ROOT, "tests", "baseline", "no-qsets")     # hashed as not installed, whatever this machine has
    cfg = json.load(open(os.path.join(ROOT, "models.example.json"), encoding="utf-8"))
    out = {"module_fp": {}, "module_fp_guard": {}, "module_fp_no_canary": {}, "objects": {}, "fp_files": {}, "config_fp": {}}
    for m in b.MODULES:
        out["module_fp"][m] = b.module_fp(m, cfg)
        out["module_fp_guard"][m] = b.module_fp(m, cfg, guard=True)
        out["module_fp_no_canary"][m] = b.module_fp(m, cfg, no_canary=True)
        objs = []
        for i, o in enumerate(b._fp_objects(m)):
            if callable(o):
                objs.append([getattr(o, "__qualname__", str(i)), _sha(inspect.getsource(o))])
            else:
                objs.append([f"const{i}", _sha(json.dumps(o, sort_keys=True, default=str))])
        out["objects"][m] = objs
        files = []
        for fname in b.FP_FILES.get(m, []):
            with open(os.path.join(b.FP_DIR, fname), "rb") as f:
                files.append([fname, hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()[:16]])
        out["fp_files"][m] = files
    d = os.path.join(tempfile.gettempdir(), "llmbench-fpdump")
    os.makedirs(d, exist_ok=True)
    mp = os.path.join(d, "m.gguf")
    open(mp, "w").close()
    os.utime(mp, (1700000000, 1700000000))     # config_fp hashes the model file's mtime
    stub_full = os.path.normcase(os.path.realpath(mp))
    real_sig = fingerprints._file_sig

    def _stub_sig(path):
        """Same as _file_sig, but the fpdump stub hashes as STUB_TOKEN so the baseline is machine-portable."""
        if not path:
            return None
        full = os.path.normcase(os.path.realpath(path))
        if full == stub_full:
            try:
                st = os.stat(path)
                return [STUB_TOKEN, st.st_size, int(st.st_mtime)]
            except OSError:
                return [STUB_TOKEN, None, None]
        return real_sig(path)

    fingerprints._file_sig = _stub_sig
    try:
        entries = {
            "plain": {"path": mp, "ctx": [4096], "args": ["-ngl", "99"]},
            "profile": {"path": mp, "ctx": [8192], "args": [], "sampling": {"temperature": 0.7, "top_p": 0.9, "top_k": 40},
                        "system_prefix": "You are a careful assistant."},
            "remote": {"endpoint": "https://api.example.com/v1", "api_model": "example-model", "ctx": [16384]},
        }
        for n, e in entries.items():
            out["config_fp"][n] = b.config_fp(cfg, e, e["ctx"][0])
    finally:
        fingerprints._file_sig = real_sig
    return json.dumps(out, sort_keys=True, indent=1)


def main():
    text = dump()
    if "--check" in sys.argv[1:]:
        with open(BASELINE, encoding="utf-8") as f:
            same = f.read().rstrip("\n") == text
        print("fingerprints: " + ("same as the baseline" if same else "DIFFERENT from the baseline"))
        return 0 if same else 1
    sys.stdout.buffer.write((text + "\n").encode("utf-8"))     # LF on every platform: compared byte for byte
    return 0


if __name__ == "__main__":
    sys.exit(main())
