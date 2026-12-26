# tests/

Offline engine self-tests, one file per area. They moved out of `bench_fit.py`, `scripts/forkplay.py`, `scripts/tune.py`, `lenient.py` and `scripts/rescan.py`; the scripts still run them through their old commands. `_engine.py` is the shared runner (`run_tests`, and `bf`, the bench_fit module); `_engine_helpers.py` holds helpers used by several files.

The code under test lives in `engine/*.py` (`bench_fit.py` is only the entry script and re-imports every engine name). Each engine module looks names up in its own globals, so `bf` is a stand-in for bench_fit: reading `bf.X` reads `bench_fit.X`, and an assignment (`bf.X = stub`, `bf_globals()["X"] = stub`) is made on bench_fit and on every engine module that holds `X` as the same object (`_engine.setg`). A stub therefore reaches the code wherever it now lives. `vars(bf)` is not available: for a name only one module looks up (a builtin it shadows, such as `open`), patch `vars(_engine.home_of("<function>"))`. The subprocess scripts that drive a whole tree (an old commit's and this one) import bench_fit through `_engine_helpers.split_import`, which applies the same rule.

| File | Covers |
|---|---|
| `engine_agent_loops.py` | tools follow-up after a look-up call; unparseable tool-call arguments |
| `engine_cap.py` | cap module (turn-cap adherence) |
| `engine_chat_faults.py` | server errors and cut-off calls in the agent loops; verdict events |
| `engine_continue.py` | continuation of a reply cut at max_tokens |
| `engine_empty_retry.py` | empty-reply retries |
| `engine_final_reask.py` | final re-ask after a forced final without an answer |
| `engine_fork.py` | forking a run from its recording |
| `engine_forkplay.py` | `scripts/forkplay.py`: plan loading, reply rebuilding, player decisions |
| `engine_hard_loop.py` | hard loop, scan report table, history.csv migration |
| `engine_lenient.py` | `lenient.py`: lenient second score |
| `engine_profile.py` | model profile, remote endpoint, --send-reasoning |

| `engine_qset.py` | question sets: run flow and scorers (`bench_fit.py --selftest-qset`) |
| `engine_qset_import.py` | `scripts/qset_import.py`: the question-set importer |
| `engine_rbudget.py` | thinking budget |
| `engine_recorder.py` | live recorder, lenient second score, call log |
| `engine_rescan.py` | `scripts/rescan.py`: finding new model files |
| `engine_runcontrol.py` | hold between requests, end test, force end |
| `engine_runedit.py` | run edits (retry, goto, add) |
| `engine_selection.py` | module selection, fingerprints, rerun prompt, --list-models |
| `engine_suites.py` | test suites (`suites/`): packs and BASE chains, applied texts restored, markers in each module's first request, fingerprints, forks, `not_investigated` |
| `engine_tune.py` | `scripts/tune.py`: stubbed server and tests |

Run one file (prints failures and a `PASS`/`FAIL` line with the check count; exit 0 on pass):

    uv run --no-project python tests/engine_cap.py

Run all engine tests (they are part of the full bench self-test, which also runs the non-moved tests):

    uv run --no-project python bench_fit.py --selftest

The scripts keep their own commands: `scripts/forkplay.py`, `scripts/tune.py --selftest`, `lenient.py`.

How the selector picks tests: `devtools/test_map.json` maps changed paths to test names (first matching rules, globs); each test name has a command. `uv run --no-project python devtools/select_tests.py <changed files>` prints the tests and commands, and `--run` runs them under the shared lock. A change to a test file runs that file; a change to a script runs its test file and often `bench`. The selector runs the two baseline checks for `bench_fit.py` and `engine/*.py` (`devtools/fpdump.py --check` and `devtools/checkdump.py --check`), `checkdump` and the kit's own test (`testkit`) for `tests/_engine*.py`, `tests/testkit_selftest.py` and `devtools/checkdump.py`, and `checkdump` for `tests/baseline/**`. `checkdump --check` fails after any change of the check count until that unit regenerates `tests/baseline/checks.json` (intended). Tests listed in `never_auto` are skipped unless asked for.

Old-commit comparisons ("as at <sha>") need that commit in the clone: a missing commit FAILS the file; `ENGINE_TESTS_OFFLINE=1` skips them and prints the skip line (`old_tree` in `tests/_engine_helpers.py`).
A stub assigned through `bf.X` or `bf_globals()` must reach an engine module that holds X, or `setg` raises `AttributeError` (exceptions: `BF_ONLY` in `tests/_engine.py`); the per-run state fields (`REC`, `R`, `TEMPERATURE`, `SAMPLING_SEED`, `HARD_NO_CANARY`) are written as `state.X`.
`devtools/checkdump.py` keys check counts as `<file>:<function>` for everything except `bench_fit.py`; a flag that counts 0 checks is a difference, and a test file that counts 0 checks (counter working) fails.

## How a self-test file is laid out

A scenario is a top-level function whose name starts with `selftest`, takes no arguments and returns a list of failure strings. Each file keeps its entry function (`selftest_cap` etc.): it runs the file's scenarios in order and returns their failures joined, because the callers that import it by name (`engine/cli.py` `run_selftests`, `scripts/tune.py`, `scripts/forkplay.py`, `lenient.py`, `scripts/rescan.py`) use that list. The file's `__main__` calls `_engine.run_tests(title, [entry functions])`. A scenario the entry function calls is named `selftest_<area>_<case>` so that it is found like the entry function.

Counting: both counters use one rule, `is_counted` in `devtools/checkdump.py` (imported by `_engine.run_tests`): a check is a call of a function named `chk`, `eq` or `check` nested in a top-level `selftest*` function. A scenario called from the entry function is therefore counted by both; checkdump keys its checks under the scenario's own name. A helper with any other name is counted by neither, and a file that counts 0 checks fails.

An id is the three-argument call `chk("area.name", condition, message)`; the nested function passes its arguments to `_engine.record(fails, a, b, c)`. Two arguments, `chk(condition, message)`, stay valid and count the same. Ids are string literals, each written at one line of the file (calling that line again in a loop is fine; the same id at a second line is reported as a duplicate). A failing check is stored, and printed, as `id: message`.

`python tests/engine_<area>.py --only <id or scenario function>` (or `--only=<...>`) chooses from the functions given to `run_tests` and every other top-level `selftest*` function in the file, reads their source and runs only that one, without its entry function. A function name is matched as written; an id must be the string literal in exactly one scenario. Unknown, ambiguous (two functions of that name, or an id in two scenarios) or missing is a FAIL line and a non-zero exit, not a pass.

The shared fixture: what every scenario needs patched goes in one module-level context manager (`@contextlib.contextmanager def fixture(): with _engine.patched(...): yield`) that each scenario enters itself, so `--only` runs a scenario with the same setup. Scenarios that share data (a recording, a helper's state) stay in one function, or get that data from the fixture.

`with _engine.patched(target, name=value, ...):` sets those names and restores them in reverse order when the block ends, including after an exception. `target` is `bf` (via `setg`, every holder), `state` (one of its fields), or any module or object; a name that lives on the class and is set through an instance is restored by deleting the instance copy. An unknown name raises and nothing is changed. Patches nest. Patch a state field on `state`, not on `bf`.
