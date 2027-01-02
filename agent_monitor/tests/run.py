"""The one test runner.  Files are found by listing this folder.
python -m agent_monitor.tests.run                  every selftest_*.py
python -m agent_monitor.tests.run --ui [name ...]  the uitest_*.py files, one at a time"""
import importlib
import os
import re
import subprocess
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OPTIONAL = {"uitest_target.py"}          # may be asked for before the file exists
COUNTS = (r"passed (\d+), failed (\d+)", r"(\d+) passed, (\d+) failed")


def files(prefix):
    return sorted(f for f in os.listdir(HERE) if f.startswith(prefix) and f.endswith(".py"))


def _total(results):
    passed, failed = sum(p for p, _ in results), sum(f for _, f in results)
    print(f"passed {passed}, failed {failed}")
    return passed, failed


def run_selftests():
    results = []
    for name in files("selftest_"):
        try:
            p, f = importlib.import_module(f"{__package__}.{name[:-3]}").run()
        except Exception:
            traceback.print_exc()
            p, f = 0, 1
        print(f"{name}: passed {p}, failed {f}", flush=True)
        results.append((p, f))
    return _total(results)


def run_uitests(names=()):
    wanted = ["uitest_" + n.removeprefix("uitest_").removesuffix(".py") + ".py" for n in names]
    found = files("uitest_")
    results = []
    for name in wanted or found:
        if name not in found:
            optional = name in OPTIONAL
            print(f"{name}: not present" + (", skipped" if optional else ""))
            results.append((0, 0 if optional else 1))
            continue
        done = subprocess.run([sys.executable, os.path.join(HERE, name)], cwd=ROOT, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, env=dict(os.environ, PYTHONIOENCODING="utf-8"))
        out = done.stdout.decode("utf-8", "replace")
        print(out, end="")
        hits = [m for line in out.splitlines() for pat in COUNTS for m in [re.search(pat, line)] if m]
        p, f = (int(hits[-1][1]), int(hits[-1][2])) if hits else (0, 0)
        if done.returncode and not f:
            f = 1
        print(f"{name}: passed {p}, failed {f}", flush=True)
        results.append((p, f))
    return _total(results)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] != "--ui":
        print("usage: python -m agent_monitor.tests.run [--ui [name ...]]")
        return 2
    _, failed = run_uitests(argv[1:]) if argv else run_selftests()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
