#!/usr/bin/env python3
"""Self-test check counts: for bench_fit.py --selftest and each offline --selftest-<area> flag, the checks run and failed per
self-test function.

  uv run --no-project python devtools/checkdump.py            print sorted JSON (one child process per flag)
  uv run --no-project python devtools/checkdump.py --check    compare with tests/baseline/checks.json (exit 1 on a difference)
  uv run --no-project python devtools/checkdump.py --one FLAG one flag, in this process (used by the above)

A check is one call of a self-test's nested check helper (chk, eq or check); it is counted with sys.monitoring, so the code
under test is not touched.  A check id (the three-argument chk) is that same call, so a converted file counts the same.
Failed = the length of the list a self-test function returned.  --selftest-scan and
--selftest-scanplus are left out: they bind ports and run real tools.  Each flag's stdout goes to the --out folder if given."""
import contextlib
import io
import json
import os
import re
import runpy
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE = os.path.join(ROOT, "tests", "baseline", "checks.json")
FLAGS = ["--selftest", "--selftest-hard", "--selftest-sast", "--selftest-viz", "--selftest-juiceshop"]
CHECK_NAMES = {"chk", "eq", "check"}
OWN = ("bench_fit.py",)          # self-tests from this file are keyed by function name alone; all others by <file>:<function>


def _owner(code):
    """'selftest_x' for bench_fit's self-tests, '<file>:selftest_x' for any other file's (tests/ files included); None if not one."""
    top = code.co_qualname.split(".", 1)[0]
    if not top.startswith("selftest"):
        return None
    fn = code.co_filename
    base = os.path.basename(fn)
    if base in OWN:
        return top
    return f"{base}:{top}"


def is_counted(code):
    """One check: a nested chk, eq or check inside a top-level function whose name starts with selftest.

    The one counting rule: tests/_engine.py run_tests imports this function. A scenario function that an entry function
    calls is counted when it too is a top-level selftest* function (keyed under its own name). The two-argument form
    and the three-argument id form are the same call, so both count as one. A helper with any other name counts in
    neither counter."""
    if code.co_name not in CHECK_NAMES or "<locals>" not in code.co_qualname:
        return False
    return _owner(code) is not None


def one(flag):
    mon = sys.monitoring
    tool = mon.PROFILER_ID
    mon.use_tool_id(tool, "checkdump")
    funcs = {}

    def rec(key):
        return funcs.setdefault(key, {"checks": 0, "failed": 0, "runs": 0})

    def on_start(code, offset):
        if is_counted(code):
            rec(_owner(code))["checks"] += 1
            return None
        return mon.DISABLE

    def on_return(code, offset, retval):
        if "<locals>" not in code.co_qualname and code.co_name.startswith("selftest"):
            key = _owner(code)
            if key:
                r = rec(key)
                r["runs"] += 1
                v = retval[0] if isinstance(retval, tuple) and retval else retval
                if isinstance(v, (list, tuple)):
                    r["failed"] += len(v)
                elif isinstance(v, bool):
                    r["failed"] += int(not v)
                elif isinstance(v, int):
                    r["failed"] += int(v != 0)
                return None
        return mon.DISABLE

    mon.register_callback(tool, mon.events.PY_START, on_start)
    mon.register_callback(tool, mon.events.PY_RETURN, on_return)
    mon.set_events(tool, mon.events.PY_START | mon.events.PY_RETURN)
    sys.argv = [os.path.join(ROOT, "bench_fit.py"), flag]
    sys.path[0] = ROOT
    os.chdir(ROOT)
    buf = io.StringIO()
    code = 0
    try:
        with contextlib.redirect_stdout(buf):
            runpy.run_path(os.path.join(ROOT, "bench_fit.py"), run_name="__main__")
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    finally:
        mon.set_events(tool, 0)
        mon.free_tool_id(tool)
    text = buf.getvalue()
    reported = [int(x) for x in re.findall(r"\((\d+) checks\)", text)]
    return {"exit": code, "functions": funcs, "total_checks": sum(f["checks"] for f in funcs.values()),
            "total_failed": sum(f["failed"] for f in funcs.values()), "reported_counts": reported,
            "last_line": text.strip().splitlines()[-1] if text.strip() else ""}, text


def count_checks(fn):
    """Run fn() and return how many checks `one` would count during that call. Same rule as --check."""
    mon = sys.monitoring
    tool = mon.PROFILER_ID
    mon.use_tool_id(tool, "checkdump")
    n = {"n": 0}

    def on_start(code, offset):
        if is_counted(code):
            n["n"] += 1
            return None
        return mon.DISABLE

    mon.register_callback(tool, mon.events.PY_START, on_start)
    mon.set_events(tool, mon.events.PY_START)
    try:
        fn()
    finally:
        mon.set_events(tool, 0)
        mon.free_tool_id(tool)
    return n["n"]


def main():
    args = sys.argv[1:]
    if args[:1] == ["--one"]:
        res, text = one(args[1])
        out_dir = args[3] if len(args) > 3 and args[2] == "--out" else None
        if out_dir:
            with open(os.path.join(out_dir, args[1].lstrip("-") + ".txt"), "w", encoding="utf-8") as f:
                f.write(text)
        sys.stdout.write(json.dumps(res) + "\n")
        return 0
    out_dir = args[args.index("--out") + 1] if "--out" in args else None
    res = {}
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    for flag in FLAGS:
        cmd = [sys.executable, os.path.abspath(__file__), "--one", flag] + (["--out", out_dir] if out_dir else [])
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=env, cwd=ROOT)
        try:
            res[flag] = json.loads(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            res[flag] = {"error": (p.stderr or p.stdout)[-2000:]}
        print(f"{flag}: exit {res[flag].get('exit')}, {res[flag].get('total_checks')} checks, "
              f"{res[flag].get('total_failed')} failed", file=sys.stderr, flush=True)
    text = json.dumps(res, sort_keys=True, indent=1)
    if "--check" in args:
        with open(BASELINE, encoding="utf-8") as f:
            base = json.load(f)
        same = base == res
        zero = [f for f in FLAGS if res.get(f, {}).get("total_checks") == 0]
        print("checks: " + ("same as the baseline" if same else "DIFFERENT from the baseline"))
        if not same:
            for flag in FLAGS:
                b, r = base.get(flag, {}), res.get(flag, {})
                for k in sorted(set(b.get("functions", {})) | set(r.get("functions", {}))):
                    if b.get("functions", {}).get(k) != r.get("functions", {}).get(k):
                        print(f"  {flag} {k}: baseline {b.get('functions', {}).get(k)}, now {r.get('functions', {}).get(k)}")
                for k in ("exit", "total_checks", "total_failed", "reported_counts", "last_line"):
                    if b.get(k) != r.get(k):
                        print(f"  {flag} {k}: baseline {b.get(k)!r}, now {r.get(k)!r}")
        for f in zero:
            print(f"  {f}: 0 checks counted (counter not working, or no checks run)")
        return 0 if same and not zero else 1
    sys.stdout.buffer.write((text + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
