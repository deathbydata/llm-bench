"""Agentic suite v3a: v3 plus the cut-off guard (#141, engine/request.py), without v3.1's halfway checkpoint: a tool call cut
off at the token cap is answered with what happened (its length, and the repeated unit when the arguments loop), and two
looped cut-off calls in a row end the test as End test does.  No text changes: v3 vs v3a isolates the guard.
"""
SUITE, VERSION, DEV = "agentic", "3a", True
BASE = "agentic:3"
SETTINGS = {"cutoff_guard": True}
