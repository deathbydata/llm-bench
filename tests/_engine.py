"""Shared by the engine self-test files (tests/engine_*.py): the bench_fit module they act on, and the runner that makes
each file runnable alone.

  uv run --no-project python tests/engine_<area>.py     prints its failures and a PASS/FAIL line with the check count

bf stands for the running bench_fit.py when the tests are started by `bench_fit.py --selftest`, otherwise for the imported
bench_fit module.  Reading bf.X reads bench_fit.X.  bench_fit's code has moved into engine/*.py, where it looks names up in
its own module, so bf is a stand-in rather than the module itself: an assignment (bf.X = stub, or bf_globals()["X"] = stub)
is made on bench_fit and on every engine module that holds X as the same object (setg), so a stub reaches the code wherever
it now lives, as it did when that code shared one namespace.  vars(bf) is not available: use bf_globals(), setg, or
vars(<engine module>) for a name only that module looks up (a builtin it shadows, such as open)."""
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


_bf = _bench_fit()
from engine.state import state     # the per-run state (engine/state.py): the same object bf (and any copy of it) uses
_MISSING = object()


def holders(name):
    """The globals of bench_fit (each loaded copy) and of every engine module that hold `name` as the same object as bf does
    (an engine module's global of that name that is another object is another name, and is left alone).  A name bf does not
    have: bf only."""
    cur = vars(_bf).get(name, _MISSING)
    out = [vars(_bf)]
    if cur is _MISSING:
        return out
    for mn, m in list(sys.modules.items()):
        if m is None or not (mn == "bench_fit" or mn == "engine" or mn.startswith("engine.") or
                             (mn == "__main__" and os.path.basename(getattr(m, "__file__", None) or "") == "bench_fit.py")):
            continue
        d = getattr(m, "__dict__", None)
        if d is not None and d.get(name, _MISSING) is cur and all(d is not x for x in out):
            out.append(d)
    return out


def home_of(name):
    """The module where bench_fit's function `name` is defined (engine.request for load_settings, ...)."""
    return sys.modules[getattr(_bf, name).__module__]


# Names a test may stub although no engine module holds them (they land on bench_fit only): name -> reason.  Empty today:
# a stub that reaches nothing is almost always a test that proves nothing.  A name whose stub does not reach engine code
# but must stay goes here with "# HOLE: see H8 report".
BF_ONLY = {}


def setg(name, value):
    """bf.name = value, made in every module that holds name (holders).  Raises AttributeError for a KEPT state field
    (write state.X) and for a name no engine module holds (the stub would reach nothing) unless it is in BF_ONLY."""
    if name in state.KEPT:
        raise AttributeError(f"{name} is a per-run state field kept in engine.core: write state.{name}, not bf.{name}")
    hs = holders(name)
    if len(hs) == 1 and name not in BF_ONLY:
        raise AttributeError(f"stub {name}: no engine module holds this name, so the stub would reach nothing "
                             f"(assign state.{name} for a state field, or the name the engine module really looks up)")
    for d in hs:
        d[name] = value


class _Bf:
    """bench_fit for the self-tests: a read comes from the module; an assignment goes to every holder (setg)."""
    __slots__ = ()

    def __getattr__(self, k):
        return getattr(_bf, k)

    def __setattr__(self, k, v):
        setg(k, v)

    def __repr__(self):
        return f"<bench_fit for the self-tests: {_bf!r}>"


bf = _Bf()


class _Globals:
    """bench_fit's globals for the self-tests' save / patch / restore tables, with the per-run state fields read and written
    on state; a write goes to every holder (setg)."""
    def __getitem__(self, k):
        return getattr(state, k) if k in state.FIELDS else vars(_bf)[k]

    def __setitem__(self, k, v):
        if k in state.FIELDS:
            setattr(state, k, v)
        else:
            setg(k, v)

    def update(self, d=(), **kw):
        for k, v in dict(d, **kw).items():
            self[k] = v


def bf_globals():
    return _Globals()


def _counter(names):
    """Count calls of the check helpers (chk, eq, check) nested in the named self-tests; returns (counts, stop)."""
    counts = {"n": 0, "ok": True}
    mon = getattr(sys, "monitoring", None)
    if mon is None:
        counts["ok"] = False
        return counts, lambda: None
    for tool in (3, 4):
        try:
            mon.use_tool_id(tool, "engine-tests")
            break
        except ValueError:
            continue
    else:
        counts["ok"] = False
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
    if not counts["ok"]:
        print("WARNING: check counter unavailable")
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
    zero = counts["ok"] and counts["n"] == 0
    if zero:
        print("  FAIL no check ran (0 checks counted)")
    print(f"{title}: {'FAIL' if fails or zero else 'PASS'} ({counts['n']} checks, {len(fails)} failed, {time.time() - t0:.1f}s)")
    return 1 if fails or zero else 0
