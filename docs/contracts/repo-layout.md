# Contract: repo layout

Between everything that imports a test module or launches a hand-run script: the engine (`bench_fit.py`, `engine/`), the dashboard (`dashboard.py`), `scores.py`, `lenient.py`, `viz.py`, `tests/` and `devtools/`. Set by unit R3.

## The two folders

- **Question sets:** `modules/qset_test.py` (fingerprinted, all six sets) and `scripts/qset_import.py` (writes `qsets/`, git-ignored).
- **`modules/`: test content.** The fingerprinted files (`FP_FILES` in `engine/fingerprints.py`): `scenario_hard.py`, `sast_cases.py`, `sast_data_general.py`, `sast_data_sqli.py`, `sast_data_xss.py`, `scan_test.py`, `scan_target.py`, `scanplus_test.py`, `scanplus_target.py`, `juiceshop_test.py`, `reasonloop_test.py`, `reasonloop_data.py`, `cap_test.py`; and `scan_extra.py` (the opt-in ZAP and Wapiti tools, not fingerprinted).
- **`scripts/`: hand-run scripts.** `forkplay.py`, `rescan.py`, `nl2cmd.py`, `tune.py`. Run them as `uv run --no-project python scripts/<name>.py`; the dashboard launches `scripts/tune.py`.
- Everything else stays at the root: the entry points, `recorder.py`, `scores.py`, `lenient.py`, `viz.py`, `runqueue.py`, the stores, and `repo_paths.py`.

## The rules

1. **Files in `modules/` are imported by flat name through `repo_paths`** (`import sast_cases`, never `import modules.sast_cases`). `repo_paths.py` appends `modules/` and `scripts/` to `sys.path` once; the root stays first.
2. **Never package-qualify them.** `module_fp` hashes each `FP_FILES` file's whole content, and the files import each other by flat name; rewriting those imports would change every fingerprint and orphan every past result.
3. **Never edit a `modules/` file outside a test-version day** (AGENTS.md rule 5.1). The path is not part of the hash: `FP_FILES` holds bare names, read from `engine/fingerprints.py` `FP_DIR`.
4. **An entry point that imports a moved module by name imports `repo_paths` first.** Today: `bench_fit.py`, `engine/__init__.py`, `dashboard.py`, `scores.py`, `lenient.py`, `viz.py`, `tests/_engine.py`. A script in `scripts/` puts the root on `sys.path` itself, then imports `repo_paths`.
5. The `tests/engine_selection.py` self-test fails when an `FP_FILES` entry is missing from `modules/` or a fingerprinted file name exists at the root.
6. **Do not run a `modules/` file directly.** Run its self-test through `bench_fit.py` (`--selftest-reasonloop`, `--selftest-scoring` and the others). A direct run sees `modules/` as its own folder: `reasonloop_test.py` cannot import `recorder`, and the direct `--selftest` of `scan_test.py` and `scanplus_test.py` looks for `tools/nuclei.exe` and `models.json` there. These lines cannot be fixed before a test-version day (rule 3).

## Where a new file goes

- A new test module, its target or its case data: `modules/` (`devtools/new_test_module.py <name> --dir modules`), then the registration checklist that script prints, including `FP_FILES`.
- A new hand-run script: `scripts/`, with the root bootstrap above.
- Old commits keep the flat layout: an "as at <commit>" check unpacks the old tree as it was and copies today's files from `modules/` over its root (`tests/_engine_helpers.py`).
