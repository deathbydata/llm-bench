# Engine refactor: code quality review and lean-build learnings

Written 2026-12-02, after the engine split on branch `refactor/engine` (stage 4 of `docs/architecture.md`). Two parts: what a read-only quality scan found in the code as it now stands, and what the refactor taught about building with thin briefs and cheaper agents.

The scan was done by three Sonnet agents reading the code, one area each. Nothing was run and nothing was fixed. Every finding comes from reading; those marked *(suspicion)* were not confirmed. Line numbers refer to the branch at the time of writing.

## What the refactor did

| | Before | After |
|---|---|---|
| `bench_fit.py` | 9,680 lines | 114 lines (entry script, re-exports engine names) |
| Engine code | in `bench_fit.py` | `engine/`: `state` 147, `server` 212, `fingerprints` 220, `results` 234, `cli` 525, `runner` 718, `core` 763 (the fingerprinted block, byte-identical), `request` 1,984 |
| Self-tests | 22 functions inside `bench_fit.py`, 4 inside other scripts | 18 files in `tests/engine_*.py`, each runnable alone |
| `tune.py` | imported `bench_fit` and reassigned its globals | imports `engine.*`, sets fields on the state object |

Proof it changed nothing: the fingerprint dump (`devtools/fpdump.py`) is byte-identical to the baseline after every unit; `bench_fit.py --selftest` runs the same 6,913 checks, 0 failed; an independent check compared every moved function with the original by syntax tree and found no difference beyond the intended ones.

## Findings

Almost all of these are old problems that the split carried into new files and made visible. The split itself introduced only the items in "Left over from the split".

### Fix first: results can be lost or silently incomplete

| # | Where | What happens |
|---|---|---|
| 1 | `engine/results.py:211-215` | When a build adds a history column, `history.csv` is read, truncated and rewritten in place. A crash or Ctrl+C in between loses the whole history; the dashboard can read a half file. `rescan.py:35-39` already does this safely (temp file, then `os.replace`). |
| 2 | `engine/results.py:230-234`, `engine/cli.py:501-502` | `save()` truncates the run's `.json` and rewrites it after every row. One value that cannot be serialised leaves a partial file over the earlier good copy, and the error is not caught on the normal path. |
| 3 | `engine/results.py:224-228` | A row field missing from `HIST_COLS` is dropped from `history.csv` with no warning. Nothing checks `HIST_COLS` for duplicates *(suspicion: a duplicate would double a column)*. |

### Fix first: the test machinery can report a pass it did not earn

| # | Where | What happens |
|---|---|---|
| 4 | `tests/engine_cap.py:157`, `engine_continue.py:456`, `engine_empty_retry.py:306`, `engine_rbudget.py:475`, `engine_runedit.py:462`, `engine_fork.py:374, 413` | The "fingerprints unchanged since commit X" checks wrap `git archive` in try/except. If the old commit is missing (fresh or shallow clone) they print "skipped" and the file still passes. |
| 5 | `tests/_engine.py:36-51` | The `bf` stand-in writes a stub to every engine module that holds the name. If no engine module holds it (not exported, rebound, imported later), the stub reaches nothing and no error is raised. About 55 stubs use this path; few tests assert the stub was called. |
| 6 | `devtools/checkdump.py:28-37` | Four test files define a function called `selftest`; the check-count baseline keys by function name, so their counts merge. A loss in one file can be hidden by a gain in another. |
| 7 | `tests/_engine.py:103-119` | If the counting hook (`sys.monitoring`) is unavailable, a file prints "PASS (0 checks)". Checks made outside a self-test function or through a helper not named `chk`/`eq`/`check` are not counted. A single file run is never compared with the baseline. |

### Hidden coupling in the request path (the main risk for future builders)

| # | Where | What happens |
|---|---|---|
| 8 | `engine/request.py:97-128, 281-457, 627-766`; `engine/core.py:44-58` | The frozen `chat()` always calls `REC.response`. Empty-retry, continuation and final re-ask each have to cancel that call through a side channel (`FINAL_REASK_DONE`, `EMPTY_REDIRECT`, `SIG["pending"/"skip"]`), in an order hard-coded in `http()`. Changing one of the three without the others and the recorder breaks the recording. |
| 9 | `engine/request.py:820-828, 991-1005`; `engine/runner.py:354-378, 426-436` | `_hold_start` is also the reset of the whole request layer (via `_sig_start`). Its name and docstring say only "hold". A new per-run counter must be added in four places or counts leak between runs. |
| 10 | request, runner, cli, server | Settings have no single owner. The thinking budget is set in `rbudget_setup`, `run_one` and `server.effective_budget`, and read in `request.py:178-246`. `FINAL_REASK` and `CONTINUE` are each written in one module and read in two others. |
| 11 | `engine/request.py:1833-1858` | `_REASONING` is module state that the reset does not clear *(suspicion: a retried attempt with the same first message could reuse stale reasoning)*. |
| 12 | `engine/request.py:643-649, 725-731, 414-437` | `_continue`, `_empty_retry` and `_final_reask` each carry their own copy of the recorder save/restore and label code. A fix to one does not reach the others. |

### Medium

- **`tune.py` duplicates the engine's budget arguments** (`tune.py:64-83` against `engine/server.py:92-146`) with different rules: it ignores the `--reasoning-budget=N` form and replaces every occurrence where the engine replaces the last. For an entry using the `=` form, the recommended argument line would carry the flag twice.
- **`engine/server.py:168-171`**: if starting llama-server raises (wrong path), the log file handle leaks and stays locked on Windows until garbage collection.
- **`engine/cli.py`**: `_main` is 195 lines with about 25 state writes whose order matters; the "is this a non-run command" list at line 304 repeats the dispatch order, so a new `--selftest-x` flag added in one place only falls through to a real run; `--ctx abc` ends in a traceback; three config loads leave files unclosed and do not handle bad JSON.
- **`engine/runner.py:338-442`**: `run_modules` is 105 lines doing six jobs, with the per-module counter code written twice. `runner.py:282-290`: if `run_start` raises, the recorder is never closed.
- **`engine/request.py:459-554`**: `load_settings` runs three times per start, so a bad `settings.json` warns up to three times; the same "integer in range" test is written about eight times.
- **`engine/request.py:841-855`**: `_hold_label` reads up to 1 MB of the recording and matches the recorder's exact JSON spacing.
- **Magic numbers copied from other modules**: `request.py:1029` (3000, the scan test's cap), `request.py:1249` (`range(1, 10)` for scanplus levels where `runner.py:169` uses 1 to 3).
- **Tests are scenario scripts, not unit tests**: each `selftest_*` is one function of up to 340 lines with a nested `chk(condition, message)`. A check has no stable id and cannot be run alone. Globals are saved and restored by hand-written lists; a missed name leaks into the next test.
- **Tests assert on source text** (`inspect.getsource(...)` contains a string) in about 12 places: they break on a harmless rename and prove nothing about behaviour.
- **`docs/test-template.md` is stale**: its line numbers point into the old `bench_fit.py`.
- **The selector does not run the baseline checks**: `fpdump --check` and `checkdump --check` are manual steps; an engine change selects the full `bench` run but no per-area file.

### Left over from the split

- **`bench_fit.py:109-110`** re-exports every name of every engine module in a loop. Later modules overwrite earlier ones (today that is what makes `bench_fit.SAMPLING_KEYS` right; reordering the tuple would export `None`). Values copied at import (`TEMPERATURE`, `REC`, `RESULTS`, `PORT`) go stale on `bench_fit`; nothing in the repo reads them there. An explicit list with a test would be safer.
- **Dead code**: the "first copy" branches of `state.bind` and `fingerprints.bind` (`engine/state.py:128-135`, `engine/fingerprints.py:31-35`) are unreachable now that `engine/core.py` is imported once; their docstrings still describe the old rule.
- **Import order**: `config_fp` and `module_fp` work only after `engine.core` has been imported; no guard.
- **`dashboard.py:118`** (`DEFS_FILES`, dashboard session's file): the cache of test definitions watches `bench_fit.py` but not `engine/core.py` or `engine/fingerprints.py`, so a running dashboard would show old fingerprints after an engine edit until restarted.
- **`devtools/move_code.py` and `devtools/move_plans/`** are one-off tools; nothing marks them finished.
- **`forkplay.py:17`** defines its own `CONTINUE` (a tuple), unrelated to `state.CONTINUE` (a bool), and repeats defaults that live in `engine/state.py`.

### Frozen (needs a test-version day)

- `engine/core.py:461-694`: `test_hard` is 233 lines in one function.
- `engine/core.py:44-58`: `chat` always records the response; finding 8 exists to work around it.

### In good shape

`rescan.py` (atomic write, backup, dry run); `cap_test.py` and `lenient.py` (pure functions, no module state); `engine/server.py` stop path; `engine/state.py` (closed field list, each field commented); the transport functions and the small classifiers in `engine/request.py`; the run-edit block; test selection and rerun planning in `engine/runner.py`; `tests/README.md` and `devtools/test_map.json` match the files that exist.

### Where `engine/request.py` (1,984 lines) can be split

| Seam | Lines (about) | Note |
|---|---|---|
| Profile, reasoning, `_ToolTap` | 1802-1984 | cleanest; do first |
| Transport and remote | 97-176, 778-810, 1689-1800 | clean |
| Thinking budget and settings | 54-82, 178-279, 459-554 | one shared slot with the recorder |
| Reply post-processing (empty retry, continue, re-ask) | 281-457, 556-776 | depends on run control; fix finding 12 first |
| Run control (hold, End test, run edits) | 812-1687 | the two halves call each other; move as one module |

## Lean-build learnings

### The numbers

| Unit | Model | Tokens | Tool calls | Minutes | Result |
|---|---|---|---|---|---|
| R1 baselines, 22 self-tests out | Opus | 196,822 | 77 | 19 | ok |
| R2 four more self-tests out, 5 stale checks fixed | Sonnet | 88,384 | 24 | 6 | ok |
| R3 state object | Opus | 181,399 | 74 | 12 | ok |
| R4 server, fingerprints, results | Opus | 224,930 | 107 | 31 | ok |
| R5 request, core, runner, cli, tune cycle | Opus | 288,755 | 154 | 55 | ok |
| Independent check | Opus | 219,090 | 78 | 12 | no HIGH |
| Quality scan, three areas | Sonnet ×3 | 82,307 / 101,372 / 145,621 | 13 / 15 / 8 | 1.5 to 2.4 each | this document |

No unit needed a redo. Every unit ran 1.5 to 2.5 times the median for its kind in the ledger; that is the cost of each unit carrying files of several thousand lines.

### What worked

1. **A mechanical acceptance test made a 9,500-line move safe.** The fingerprint dump and the check-count baseline were built first (R1) and every later unit had to reproduce both byte for byte. A builder cannot argue with `cmp`. For any structure-only work, build the comparator before the first move.
2. **A scripted mover beat hand edits.** R1 wrote `devtools/move_code.py` (rewrite driven by a plan file, with a syntax-tree comparison of before and after). R2, on Sonnet, reused it and cost less than half of R1.
3. **Sonnet was enough wherever the pattern existed.** R2 (move tests following R1's pattern, diagnose and fix five stale checks) and all three scans ran on Sonnet with no rework. The scans cost between a third and two thirds of the Opus check each, took about two minutes, and found the results-file and test-machinery problems above. Opus was needed where the unit had to invent the mechanism: the state binding for frozen code (R3), the registration between modules (R4), the test stand-in (R5).
4. **"Stop at the last passing commit" as a rule in the brief.** R4 and R5 committed one module per step, each passing acceptance. Had a step failed, the branch would still have been mergeable. None did, but the rule cost nothing.
5. **Stating the trap in the brief.** R4 and R5 named the monkeypatching trap (a stub on `bench_fit` no longer reaches moved code). Both builders handled it and reported how. A brief that names the one way the unit usually goes wrong is worth more than a longer scope list.
6. **An independent check that was told what the tests cannot see.** The checker was not asked to re-run the suite; it was asked for stale bindings, test-only behaviour and path changes. It confirmed the move by syntax-tree comparison and found the dashboard cache item, which no self-test covers.
7. **One unit at a time when units share a file.** All five touched `bench_fit.py`; running them in sequence on one branch avoided every merge conflict.

### What went wrong

1. **The suite was already red.** `bench_fit.py --selftest` had 5 failing checks on `develop` before the refactor (stale old-commit comparisons after a deliberate scoring change). R1 found it only because it recorded a baseline. A build should start by confirming the suite is green, and a `[scores change]` commit should run the full self-test, not only its own area.
2. **Load on a measuring machine.** The run queue was resumed while builders ran self-tests all night; nobody checked. Speed figures from those runs may be slightly low. A session that plans hours of test runs should check the queue state at the start of each unit, not only at the start of the night.
3. **Two unexplained hangs.** Builders twice saw a self-test run hang with no output and pass on rerun; the checker could not reproduce it. It is recorded, not solved.
4. **A wrong wait condition.** The main session's first "wait until the queue is idle" loop tested the wrong line and fired at once. Small mechanical commands still deserve one dry read.
5. **The tests moved but did not become unit tests.** "Self-tests out of the scripts" was achieved; the files are still long scenario functions. That is the right scope for a structure-only refactor, but it leaves the largest obstacle for cheaper builders in place.

### What would let Sonnet do more of the engine work

The hard-core list in `CLAUDE.md` sends every request-path change to Opus. Most of the cost is not difficulty but hidden coupling: a builder must know things the code does not say. In order of value:

1. **Addressable checks.** `chk("id", condition, message)`, a runner flag `--only <id or function>`, and self-tests split at their numbered scenarios into functions of 60 to 80 lines with one `patched(...)` context manager in place of hand-written save and restore lists. A brief can then name the check that must pass.
2. **Loud test helpers.** A stub with no holder raises; an old-commit comparison with a missing commit fails unless `--offline` is given; a file reporting 0 checks exits non-zero; the count baseline keys by file and function. (Findings 4 to 7.)
3. **A state map.** One docstring listing who writes and who reads each `state` field and each module-level dictionary, where they are reset (`_sig_start`) and where per-module deltas are taken. (Findings 9 and 10.)
4. **One helper for the three reply stages** (finding 12), and one function for the per-module counters in `run_modules`. A new counter becomes one edit.
5. **Atomic result writes** (findings 1 to 3), so that a narrow "add a column" brief cannot corrupt data whatever the builder does.
6. **Split `engine/request.py`** along the seams above, clean ones first. A 2,000-line file costs every unit that touches it.
7. **Brief by function and pipeline, not by line range**, when touching the request path: name `http()` → `_empty_retry` → `_continue` → `_final_reask` → `_SigRecorder.response` in the brief.

With 1 to 5 done, a request-path change that today needs an Opus builder and an Opus check could plausibly be a Sonnet builder with a named check and a small Opus review of the diff. That is an estimate, not a measurement; the next request-path unit after those changes would test it.
