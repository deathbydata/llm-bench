"""Agentic suite v3.1a: v3.1 plus the cut-off guard (#141, engine/request.py): a tool call cut off at the token cap is
answered with what happened (its length, and the repeated unit when the arguments loop) instead of a bare JSON error, and
two looped cut-off calls in a row end the test as End test does.  No text changes: v3.1 vs v3.1a isolates the guard.
"""
SUITE, VERSION, DEV = "agentic", "3.1a", True
BASE = "agentic:3.1"
SETTINGS = {"cutoff_guard": True}
