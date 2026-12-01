"""Shared by the engine self-test files (tests/engine_*.py): the bench_fit module they act on, and the runner that makes
each file runnable alone.

  uv run --no-project python tests/engine_<area>.py     prints its failures and a PASS/FAIL line with the check count

bf is the running bench_fit.py when the tests are started by `bench_fit.py --selftest` (they then act on its globals, as
they did when they lived in it); otherwise it is the imported bench_fit module."""
import os
import sys
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
CHECK_NAMES = {"chk", "eq", "check"}


def _bench_fit():
    main = sys.modules.get("__main__")
    if os.path.basename(getattr(main, "__file__", None) or "") == "bench_fit.py" and hasattr(main, "run_selftests"):
        return main
    import bench_fit
    return bench_fit


bf = _bench_fit()
from engine.state import state     # the per-run state (engine/state.py): the same object bf (and any copy of it) uses


class _Globals:
    """vars(bf) for the self-tests' save / patch / restore tables, with the per-run state fields read and written on state."""
    def __getitem__(self, k):
        return getattr(state, k) if k in state.FIELDS else vars(bf)[k]

    def __setitem__(self, k, v):
        if k in state.FIELDS:
            setattr(state, k, v)
        else:
            vars(bf)[k] = v

    def update(self, d=(), **kw):
        for k, v in dict(d, **kw).items():
            self[k] = v


def bf_globals():
    return _Globals()


def _counter(names):
    """Count calls of the check helpers (chk, eq, check) nested in the named self-tests; returns (counts, stop)."""
    counts = {"n": 0}
    mon = getattr(sys, "monitoring", None)
    if mon is None:
        return counts, lambda: None
    for tool in (3, 4):
        try:
            mon.use_tool_id(tool, "engine-tests")
            break
        except ValueError:
            continue
    else:
        return counts, lambda: None

    def on_start(code, offset):
        if code.co_name in CHECK_NAMES and code.co_qualname.split(".", 1)[0] in names and "<locals>" in code.co_qualname:
            counts["n"] += 1
            return None
        return mon.DISABLE

    mon.register_callback(tool, mon.events.PY_START, on_start)
    mon.set_events(tool, mon.events.PY_START)

    def stop():
        mon.set_events(tool, 0)
        mon.free_tool_id(tool)
    return counts, stop


def run_tests(title, tests):
    """Run self-test functions (each returns its list of failures); print the failures and one PASS/FAIL line."""
    counts, stop = _counter({t.__name__ for t in tests})
    fails, t0 = [], time.time()
    try:
        for t in tests:
            try:
                f = t()
            except Exception:
                f = ["raised:\n" + traceback.format_exc()]
            for x in f:
                fails.append(f"{t.__name__}: {x}")
    finally:
        stop()
    for x in fails:
        print("  FAIL " + x)
    print(f"{title}: {'FAIL' if fails else 'PASS'} ({counts['n']} checks, {len(fails)} failed, {time.time() - t0:.1f}s)")
    return 1 if fails else 0
