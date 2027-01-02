"""Agentic suite v3c: v3b (v3a with a 200-turn scanplus cap) plus a 200-turn cap for hard.  Settings are inherited from the base,
so only hard_turns is set here; the scanplus cap and the cut-off guard stay on.  No text changes: 3b vs 3c isolates the hard cap.
"""
SUITE, VERSION, DEV = "agentic", "3c", True
BASE = "agentic:3b"
SETTINGS = {"hard_turns": 200}
