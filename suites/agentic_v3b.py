"""Agentic suite v3b: v3a (v3 plus the cut-off guard, no checkpoint) with a 200-turn cap for scanplus, per level.  Settings are
inherited from the base, so only scanplus_turns is set here; the cut-off guard stays on.  No text changes: 3a vs 3b isolates the cap.
"""
SUITE, VERSION, DEV = "agentic", "3b", True
BASE = "agentic:3a"
SETTINGS = {"scanplus_turns": 200}
