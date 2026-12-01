"""Helpers shared by several engine self-test files (moved from bench_fit.py)."""
import _engine
from _engine import bf
import re

_RBUDGET_STATE = ("RBUDGET_GLOBAL", "RBUDGET", "RBUDGET_FORK", "RBUDGET_ADD", "RBUDGET_CTX", "RBUDGET_RUN")

def _rbudget_save():
    """Every thinking-budget global main() and run_one set: self-tests that call them restore these (_rbudget_restore)."""
    return {k: vars(bf)[k] for k in _RBUDGET_STATE}

def _rbudget_restore(saved):
    vars(bf).update(saved)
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
