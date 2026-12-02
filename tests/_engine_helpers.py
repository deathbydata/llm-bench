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
    contract added to new (compact and forced_final events, per-finding score events, no_answer problems), and in both the
    labels of the requests that are forced finals in new (with their continuation pieces and re-asks) set to None."""
    ids = {e.get("id") for e in new if e.get("ev") == "request" and re.search(r"(^| )final( |$)", str(e.get("label") or ""))}
    def added(e):
        ev = e.get("ev")
        return (ev in ("compact", "forced_final") or ev == "problem" and e.get("kind") == "no_answer"
                or ev == "score" and e.get("module") in ("scan", "scanplus", "juiceshop", "agent", "prefill") and e.get("label") != e.get("module"))
    lab = lambda e: dict(e, label=None) if e.get("ev") == "request" and e.get("id") in ids else e
    return [lab(e) for e in old], [lab(e) for e in new if not added(e)]

# Files whose fingerprints were changed on purpose after the base commits the "fingerprints as at <commit>" checks compare
# with (0830882, [scores change] juiceshop).  The unpacked old tree gets the current copy, so those checks keep proving the
# feature under test changed no fingerprint, instead of failing on a deliberate test change they do not cover.
_DELIBERATE_FP_FILES = ("juiceshop_test.py",)

def _overlay_deliberate(base_dir):
    import shutil, os
    for name in _DELIBERATE_FP_FILES:
        shutil.copy2(os.path.join(bf.HERE, name), os.path.join(base_dir, name))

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
