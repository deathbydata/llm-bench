"""Puts modules/ (the fingerprinted test-content files) and scripts/ (the hand-run scripts) on sys.path, once, so their flat
imports (import sast_cases, import tune) keep working.  Appended, so the repo root still wins.  docs/contracts/repo-layout.md."""
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
MODULES = os.path.join(ROOT, "modules")
SCRIPTS = os.path.join(ROOT, "scripts")
for _d in (MODULES, SCRIPTS):
    if _d not in sys.path:
        sys.path.append(_d)
del _d
