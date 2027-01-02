"""The llm-bench engine (docs/architecture.md, "Inside the engine").  So far: state.py, the per-run state object."""
import repo_paths     # modules/ and scripts/ on sys.path: the engine imports the test modules by flat name
