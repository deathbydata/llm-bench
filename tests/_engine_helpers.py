"""Helpers shared by several engine self-test files (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import re

# The subprocess scripts that drive a whole tree (an old commit's and this one) stub names on bench_fit.  In this tree that
# code lives in engine/*.py and looks names up in its own module, so the scripts import bench_fit through this stand-in
# (split_import): b.X = v is made on bench_fit and on every engine module that holds X as the same object, as
# tests/_engine.py's setg does.  An old tree has no engine module holding these names: there it is the plain assignment.
SPLIT_IMPORT = '''import bench_fit as _bf
class _B:
    __slots__ = ()
    def __getattr__(self, k):
        return getattr(_bf, k)
    def __setattr__(self, k, v):
        cur = vars(_bf).get(k, _B)
        setattr(_bf, k, v)
        for n, m in list(sys.modules.items()):
            if m is not None and m is not _bf and n.startswith("engine.") and cur is not _B and vars(m).get(k, _B) is cur:
                setattr(m, k, v)
b = _B()
'''

def split_import(script):
    """script with its 'import bench_fit as b' line replaced by SPLIT_IMPORT."""
    assert script.count("import bench_fit as b\n") == 1
    return script.replace("import bench_fit as b\n", SPLIT_IMPORT)

_RBUDGET_STATE = ("RBUDGET_GLOBAL", "RBUDGET", "RBUDGET_FORK", "RBUDGET_ADD", "RBUDGET_CTX", "RBUDGET_RUN")

def _rbudget_save():
    """Every thinking-budget global main() and run_one set: self-tests that call them restore these (_rbudget_restore)."""
    return state.snapshot(*_RBUDGET_STATE)

def _rbudget_restore(saved):
    state.restore(saved)
    bf._RBUDGET_SLOT.update(key=None, val=None)

def _logfix_strip(old, new):
    """Self-tests comparing a recording with one an earlier develop made: (old, new) without what the recording-events
    contract added to new (compact and forced_final events, per-finding score events, no_answer problems) and what
    run-plan-edits.md added (the plan event with reason "start" and no id at each test start), and in both the
    labels of the requests that are forced finals in new (with their continuation pieces and re-asks) set to None."""
    ids = {e.get("id") for e in new if e.get("ev") == "request" and re.search(r"(^| )final( |$)", str(e.get("label") or ""))}
    def added(e):
        ev = e.get("ev")
        return (ev in ("compact", "forced_final") or ev == "problem" and e.get("kind") == "no_answer"
                or ev == "plan" and e.get("reason") == "start" and "id" not in e
                or ev == "score" and e.get("module") in ("scan", "scanplus", "juiceshop", "agent", "prefill") and e.get("label") != e.get("module"))
    lab = lambda e: dict(e, label=None) if e.get("ev") == "request" and e.get("id") in ids else e
    return [lab(e) for e in old], [lab(e) for e in new if not added(e)]

_PF_KEYS = ("presence_penalty", "frequency_penalty")
_L2_KEYS = ("hard_score_lenient", "hard_attack_hits_lenient", "lenient_v")     # L2: lenient hard fields, absent in an old tree; lenient_v (L3: 1 -> 2) differs from it
_P1_KEYS = ("tmpl_parallel_tools", "server_effort_levels")     # P1 (#93) and E1 (#197): None with a stubbed server start, absent in an old tree

def _pf_strip(o):
    """A whole-run script output ("row", "events", "run_start") without the two sampling keys S1 added (presence_penalty,
    frequency_penalty) where they are None, i.e. never set: in the row and in each run_start's "sampling".  A run made by
    an earlier develop has neither, so with them stripped the "identical to develop" checks still compare everything else;
    a value that is set is kept and still differs."""
    if not isinstance(o, dict):
        return o
    drop = lambda dct: {k: v for k, v in dct.items() if not (k in _PF_KEYS + _P1_KEYS and v is None) and k not in _L2_KEYS}
    def rs(e):
        if isinstance(e, dict):     # the run's process (pid, pid_created, #79) differs between any two processes
            e = {k: v for k, v in e.items() if k not in ("pid", "pid_created")}
        return dict(e, sampling=drop(e["sampling"])) if isinstance(e, dict) and isinstance(e.get("sampling"), dict) else e
    o = dict(o)
    if isinstance(o.get("row"), dict):
        o["row"] = drop(o["row"])
    if isinstance(o.get("events"), list):
        o["events"] = [rs(e) if isinstance(e, dict) and e.get("ev") == "run_start" else e for e in o["events"]]
    if isinstance(o.get("run_start"), dict):
        o["run_start"] = rs(o["run_start"])
    return o

# Files whose fingerprints were changed on purpose after the base commits the "fingerprints as at <commit>" checks compare
# with (0830882 juiceshop, b038fb0 sast_cases, 9820a7c scan v3; all [scores change]).  The unpacked old tree gets the
# current copy, so those checks keep proving the feature under test changed no fingerprint, instead of failing on a
# deliberate test change they do not cover.
_DELIBERATE_FP_FILES = ("juiceshop_test.py", "sast_cases.py", "scan_test.py")

def _overlay_deliberate(base_dir):
    import shutil, os
    for name in _DELIBERATE_FP_FILES:
        shutil.copy2(os.path.join(bf.FP_DIR, name), os.path.join(base_dir, name))     # old trees keep them at the root

def old_tree(sha, dest, chk, what, overlay=True):
    """Unpack commit `sha` into `dest` for an "as at <commit>" comparison; returns dest, or None when it is not to be run.
    A commit this clone does not have FAILS (chk(False, ...)) unless ENGINE_TESTS_OFFLINE=1, which skips and prints the skip line.
    overlay: also put the deliberately changed files over the old tree (_overlay_deliberate)."""
    import io, os, subprocess, tarfile
    try:
        p = subprocess.run(["git", "-C", bf.HERE, "archive", "--format=tar", sha], capture_output=True, timeout=60)
        with tarfile.open(fileobj=io.BytesIO(p.stdout)) as tf:
            tf.extractall(dest)
        if overlay:
            _overlay_deliberate(dest)
        return dest
    except Exception as e:
        if os.environ.get("ENGINE_TESTS_OFFLINE") == "1":
            print(f"  ({what} skipped: no git archive of {sha}: {e})")
        else:
            chk(False, f"{what}: needs commit {sha} in this clone; run with ENGINE_TESTS_OFFLINE=1 to skip old-commit comparisons ({e})")
        return None


class _MainSetupStop(Exception):
    """Raised by the last setup stub so _main stops before a server or a row."""


_UNSET = object()


def main_setup_parents(fork_continue=_UNSET, fork_rbudget=_UNSET, fork_empty=_UNSET, *, fork=True):
    """Run _main until continue_setup, rbudget_setup and empty_setup; return the parent each received
    ({"continue", "rbudget", "empty"}).

    fork=True parses --fork-from, --fork-rid, --fork-system-file, --tests gen and --config (a temp file).
    forkplay.prepare is stubbed to set any a.fork_continue / fork_rbudget / fork_empty passed here (an omitted
    one stays unset, so a fork that recorded no budget yields {}) and to return a minimal fork of module gen.
    fork=False is a plain run with no fork flags: rbudget's parent is None.

    The three setups are stubbed via bf (setg, so engine.cli sees them, not only engine.request) to record
    parent; empty_setup, the last, raises _MainSetupStop. Stubs, and the state _main writes before the setups,
    are restored in finally. The temp config is "{}" so a missed stub errors before results/ or a server.
    """
    import contextlib, io, os, shutil, tempfile, types
    import engine.cli as cli
    import forkplay
    d = tempfile.mkdtemp(prefix="main-setup-parents-")
    cfg = os.path.join(d, "config.json")
    try:
        with open(cfg, "w", encoding="utf-8") as f:
            f.write("{}")
        argv = ["--config", cfg]
        if fork:
            argv += ["--fork-from", "parentrun", "--fork-rid", "1", "--fork-system-file", cfg, "--tests", "gen"]
        a = bf.build_parser().parse_args(argv)
        seen = {}
        minimal = types.SimpleNamespace(plan=types.SimpleNamespace(module="gen"))

        def prepare(args, _results, _defaults):
            if fork_continue is not _UNSET:
                args.fork_continue = fork_continue
            if fork_rbudget is not _UNSET:
                args.fork_rbudget = fork_rbudget
            if fork_empty is not _UNSET:
                args.fork_empty = fork_empty
            return minimal

        def stub_continue(_no_continue, parent=None):
            seen["continue"] = parent

        def stub_rbudget(parent=None):
            seen["rbudget"] = parent

        def stub_empty(parent=None):
            seen["empty"] = parent
            raise _MainSetupStop()

        saved_state = state.snapshot()
        saved_prepare = forkplay.prepare
        saved_setups = (bf.continue_setup, bf.rbudget_setup, bf.empty_setup)
        try:
            if fork:
                forkplay.prepare = prepare
            bf.continue_setup = stub_continue
            bf.rbudget_setup = stub_rbudget
            bf.empty_setup = stub_empty
            if (cli.continue_setup is not stub_continue or cli.rbudget_setup is not stub_rbudget
                    or cli.empty_setup is not stub_empty):
                raise RuntimeError("setup stubs did not reach engine.cli (patched the wrong module)")
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    bf._main(a)
            except _MainSetupStop:
                pass
            except SystemExit as e:
                raise RuntimeError(f"_main exited before the setups recorded their parents: {e}") from e
            else:
                raise RuntimeError("_main returned without the setup stop; the setup stubs did not run")
            return {"continue": seen.get("continue"), "rbudget": seen.get("rbudget"), "empty": seen.get("empty")}
        finally:
            forkplay.prepare = saved_prepare
            bf.continue_setup = saved_setups[0]
            bf.rbudget_setup = saved_setups[1]
            bf.empty_setup = saved_setups[2]
            state.restore(saved_state)
    finally:
        shutil.rmtree(d, ignore_errors=True)
