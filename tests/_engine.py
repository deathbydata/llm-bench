"""Shared by the engine self-test files (tests/engine_*.py): the bench_fit module they act on, and the runner that makes
each file runnable alone.

  uv run --no-project python tests/engine_<area>.py     prints its failures and a PASS/FAIL line with the check count
  uv run --no-project python tests/engine_<area>.py --only <id or scenario function>

bf stands for the running bench_fit.py when the tests are started by `bench_fit.py --selftest`, otherwise for the imported
bench_fit module.  Reading bf.X reads bench_fit.X.  bench_fit's code has moved into engine/*.py, where it looks names up in
its own module, so bf is a stand-in rather than the module itself: an assignment (bf.X = stub, or bf_globals()["X"] = stub)
is made on bench_fit and on every engine module that holds X as the same object (setg), so a stub reaches the code wherever
it now lives, as it did when that code shared one namespace.  vars(bf) is not available: use bf_globals(), setg, or
vars(<engine module>) for a name only that module looks up (a builtin it shadows, such as open).

record() is the body of a nested chk (an id, or the two-argument form). patched() sets names on bf, on state, or on any
module or object, and restores them. The layout rule is in tests/README.md."""
import ast
import contextlib
import inspect
import os
import sys
import textwrap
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


_seen_ids = {}


def _reset_ids(tests):
    """A run counts ids from scratch, so a file may be run twice; within the run an id is still unique per file."""
    for t in tests:
        code = getattr(t, "__code__", None)
        if code is not None:
            _seen_ids.pop(code.co_filename, None)


def record(fails, a, b, c=None):
    """One check, appended to `fails`.

    record(fails, "area.name", condition, message) stores a failure as "id: message". The id is unique within the
    caller's file. record(fails, condition, message) is the two-argument form, with no id. The function a scenario
    nests must itself be named chk, eq or check: record is not a check, and neither counter counts any other name."""
    if c is None:
        cid, cond, msg = None, a, b
    else:
        cid, cond, msg = a, b, c
    if cid is not None:
        seen = _seen_ids.setdefault(inspect.currentframe().f_back.f_code.co_filename, set())
        if cid in seen:
            fails.append(f"{cid}: duplicate check id")
        else:
            seen.add(cid)
        if not cond:
            fails.append(f"{cid}: {msg}")
    elif not cond:
        fails.append(msg)


def scenario_ids(fn):
    """Check ids written in fn: the first argument of a chk() call of three or more arguments, when it is a string
    literal. --only uses this and does not run the other scenarios."""
    try:
        src = inspect.getsource(fn)
    except (OSError, TypeError):
        return []
    try:
        tree = ast.parse(textwrap.dedent(src))
    except SyntaxError:
        return []
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or len(node.args) < 3:
            continue
        func = node.func
        if not (isinstance(func, ast.Name) and func.id == "chk"):
            continue
        arg0 = node.args[0]
        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
            found.append(arg0.value)
    return found


def _only_arg(argv=None):
    """The --only value, '' when the flag has no value, None when the flag is absent."""
    argv = sys.argv[1:] if argv is None else argv
    if "--only" not in argv:
        return None
    i = argv.index("--only")
    if i + 1 >= len(argv) or argv[i + 1].startswith("-"):
        return ""
    return argv[i + 1]


def select_only(tests, only):
    """The one scenario `only` names: its function name, else a check id from its source. (None, error) when that is
    missing, unknown, or written in more than one scenario. A function name matches before an id does."""
    if not only:
        return None, "unknown id or scenario function"
    named = [t for t in tests if getattr(t, "__name__", None) == only]
    if len(named) == 1:
        return named, None
    if len(named) > 1:
        return None, f"unknown id or scenario function {only!r}"
    hit = [t for t in tests if only in scenario_ids(t)]
    if len(hit) == 1:
        return hit, None
    if not hit:
        return None, f"unknown id or scenario function {only!r}"
    return None, f"id {only!r} is in more than one scenario"


def _target_kind(target):
    if target is bf or target is _bf:
        return "bf"
    if target is state:
        return "state"
    return "obj"


def _known(kind, target, name):
    """AttributeError if `name` cannot be patched on this target. Every name is checked before any of them is set."""
    if kind == "bf":
        if name not in vars(_bf):
            raise AttributeError(f"unknown name {name}")
        if name in state.KEPT:
            raise AttributeError(f"{name} is a per-run state field kept in engine.core: patch state.{name}, not bf.{name}")
        if len(holders(name)) == 1 and name not in BF_ONLY:
            raise AttributeError(f"unknown name {name}: no engine module holds it, so the patch would reach nothing")
        return
    if kind == "state":
        if name not in state.FIELDS:
            raise AttributeError(f"unknown state field {name}")
        return
    if not hasattr(target, name):
        raise AttributeError(f"unknown name {name}")


def _apply(kind, target, name, value):
    """Set one name and return the callable that puts the previous value back."""
    if kind == "bf":
        olds = [(d, d[name]) for d in holders(name)]
        setg(name, value)

        def undo(olds=olds, name=name):
            for d, old in reversed(olds):
                d[name] = old
        return undo
    if kind == "state":
        old = getattr(state, name)
        setattr(state, name, value)

        def undo(old=old, name=name):
            setattr(state, name, old)
        return undo
    old = getattr(target, name)
    setattr(target, name, value)

    def undo(target=target, name=name, old=old):
        setattr(target, name, old)
    return undo


@contextlib.contextmanager
def patched(target, **values):
    """Set names for the body, then restore them in reverse order, including when the body raises.

    target is bf (setg, so every module that holds the name), state (a per-run field), or any other module or object.
    An unknown name raises before any name is changed. Nested patches restore the inner one first."""
    kind = _target_kind(target)
    for name in values:
        _known(kind, target, name)
    saved = []
    try:
        for name, value in values.items():
            saved.append(_apply(kind, target, name, value))
        yield
    finally:
        for undo in reversed(saved):
            undo()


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
    """Run self-test functions (each returns its list of failures); print the failures and one PASS/FAIL line.

    --only <id or scenario function>, on the command line, runs that one scenario, chosen from the functions' source,
    and does not call the others. Unknown, or an id written in more than one scenario, is a failure, not a pass."""
    only = _only_arg()
    tests = list(tests)
    if only is not None:
        picked, err = select_only(tests, only)
        if err:
            print(f"  FAIL --only {only!r}: {err}")
            print(f"{title}: FAIL (0 checks, 1 failed, 0.0s)")
            return 1
        tests = picked
    _reset_ids(tests)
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
