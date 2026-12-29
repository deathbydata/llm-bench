# Architecture

This guide describes how llm-bench is put together today, the structure it is moving to, and the order of the moves. It is for anyone changing the code, human or agent. Status on 2026-12-04: this is an agreed direction, not a description of finished work. Stages 0 and 4 are done (see the [Migration](#migration) table); the rest of "Target" is not built yet.

Two goals drive the design:

- **Split the engine from the web application.** The engine runs models and tests. The web application shows results and starts runs. Today they share a process boundary but not a clean code boundary.
- **Make the code cheap for coding agents to work on.** An agent's cost is its number of turns times what it carries. Small files with one job, tests that run by area, and facts defined in one place cut both.

## Where we are

About 57,500 lines in 120 tracked `.py`, `.js`, `.css` and `.html` files, measured on 2026-12-08. Python standard library only, plain JavaScript, no build step. That part stays.

| File | Lines | What is in it |
|---|---|---|
| `dashboard.py` | 9,170 | `Results`, `Control`, login, the HTTP handler, and its own self-tests (about 4,070 lines, from the `# ---- self test` line on) |
| `bench_fit.py` | 120 | entry script only; the code is in `engine/` |
| `engine/request.py`, `engine/core.py`, `engine/runner.py`, `engine/cli.py`, `engine/results.py`, `engine/fingerprints.py`, `engine/server.py`, `engine/state.py` | 2,670 / 760 / 1,000 / 780 / 310 / 280 / 290 / 160 | the engine: request path, fingerprinted tests, run control, CLI, results, fingerprints, server control, state |
| `tests/*.py` | about 12,030 | 24 self-test files, one per engine area |
| `runqueue.py` | 3,020 | the run queue, self-tests included (`def selftest` at line 1071) |
| `modules/scenario_hard.py`, `modules/scanplus_test.py`, `modules/scanplus_target.py`, `modules/sast_data_*.py`, `modules/sast_cases.py`, `modules/scan_test.py`, `modules/scan_target.py`, `modules/juiceshop_test.py`, `modules/reasonloop_test.py` | about 8,400 | prompts, targets and expected answers |
| `dashboard/app.js` and 22 pages | about 5,850 | about 527,000 characters: few lines, long ones |

The engine split moved the code and the self-tests of `bench_fit.py` into `engine/` and `tests/`. `dashboard.py` is still the one big file, and about half of it is self-tests.

### How the two sides talk today

**Process.** The dashboard starts `bench_fit.py` or `scripts/tune.py` as a child process, one at a time, and passes context in `LLMBENCH_*` environment variables. It stops a child with CTRL_BREAK, then a tree kill after 15 seconds.

**Files.** Everything else goes through files under `results/`:

| File | Written by | Read by |
|---|---|---|
| `<stamp>.json`, `<stamp>.md` (result rows) | engine; **also the dashboard** when a run is deleted or restored | dashboard, engine |
| `calls.jsonl` (`call_start`, `call_end`) | engine; **also the dashboard** as a fallback `call_end` | dashboard |
| `live/<id>.jsonl` (recording events) | engine (`recorder.py`) | dashboard, `scripts/forkplay.py`, `lenient.py` |
| `live/<id>.hold`, `.endtest`, `.kill` (signals) | dashboard | engine |
| `forks/<id>.txt` (edited system prompt) | dashboard | engine |
| `tune/<id>.jsonl` | engine (`scripts/tune.py`) | dashboard |
| `trash/` | dashboard | dashboard |

Outside `results/`: `models.json` (engine reads; dashboard and `scripts/rescan.py` write), `.run-queue.json` (queue only), `scoring.json` (scores only), `.dashboard-auth.json` (dashboard only).

**Imports.** This is where the boundary leaks. `dashboard.py` imports `bench_fit` inside functions for argument parsing, entry validation, the module list and `report_md`. That import pulls the test content, the terminal view and the scan modules into the web process. The dashboard also starts a child Python just to read fresh fingerprints and prompts, and reloads `sast_cases` to rebuild prompts for the Live monitor.

### What makes it hard to change

- **Duplicated facts.** The allowed flags, the module list and order, the one-shot modules, the run file suffixes, port 8090, the free-RAM probe and the model entry keys each exist in two or three places. A new flag or module is several edits in files owned by different sessions.
- **Engine state in module globals.** About 25 globals in `bench_fit.py` are set per model or per run. `scripts/tune.py` imports `bench_fit` and reassigns them. Code that moves to another file loses sight of them unless the state moves first.
- **Two writers for one file.** The dashboard rewrites result files and appends to `calls.jsonl`, in the engine's format.
- **A cycle.** `scripts/tune.py` imports `bench_fit`, and `bench_fit` imports `tune`. When `bench_fit.py` runs as a script, that loads the module twice.
- **Tests inside the code.** `dashboard.py --selftest` takes about 150 seconds and runs everything, for any change.
- **Fingerprints.** See the next section. They are the one constraint that cannot be negotiated.

### The fingerprint rule

A result is comparable with an older one only if its module fingerprint matches. `module_fp` hashes:

1. the **source text** of the functions listed in `_fp_objects` (the `test_*` drivers, `chat`, and a few helpers), read with `inspect.getsource`;
2. the listed constants;
3. the **bytes** of that module's test content files (`FP_FILES`);
4. a few settings.

It does not hash `bench_fit.py` as a file, file names, or line numbers. So:

- A listed function may move to another file if its text stays byte-identical, including indentation and comments.
- A test content file may move to another folder if its bytes are unchanged and the lookup path is updated.
- A helper that is called but not listed (`http`, `_profiled`) may change freely.
- Any edit inside a listed function or a content file changes the fingerprint. That is a `[scores change]`, never a side effect of a refactor.

The acceptance test for every engine move is a fingerprint dump of all modules before and after, compared byte for byte.

## Target

### Five areas, one direction of dependency

```
web  ->  control  ->  contract  <-  engine
 |                       ^
 +----->  scoring  ------+
```

| Area | Job | May import |
|---|---|---|
| `engine/` | load a model, send requests, run tests, write results and recordings | `contract`, standard library |
| `contract` | the facts both sides need, with no side effects | standard library only |
| `control/` | start and stop runs, the queue, signal files, model config edits | `contract` |
| `scoring/` | turn result rows into scores, ranks and second scores | `contract` |
| `web/` | HTTP, login, routes, pages | `control`, `scoring`, `contract` |

The rule that makes it a split: **nothing outside `engine/` imports anything inside it.** The web application reaches the engine through the command line, the files, and `contract`. `control` knows nothing about HTTP, so a different front end (or a script) can drive runs without the dashboard.

### Layout

```
bench_fit.py            entry script: calls engine.cli.main
dashboard.py            entry script: calls web.server.main
tune.py                 entry script
contract/
  __init__.py           flags, modules, row fields, events, file names, ports, validation
engine/
  state.py              the per-run state, one object
  request.py            http(), hosted endpoints, retries, the hook chain
  hooks/                runcontrol.py, fork.py, reask.py
  core.py               chat and the test drivers: the fingerprinted block, moved byte-identical
  modules/              test content, one plug-in per test module
  fingerprints.py
  server.py             llama-server start, stop, wait
  runner.py             run_one, run_modules
  results.py            rows, save, history, report
  cli.py
  recorder.py  forkplay.py  viz.py  tune.py  rescan.py
control/
  launch.py             build command, spawn, stop, kill, calls
  queue.py              today's runqueue.py
  signals.py            hold, end test, force end, fork files
  modelconfig.py        entries, profiles, config editor, backups
scoring/
  scores.py  lenient.py  scoring.json
web/
  server.py             handler and one route table
  results_view.py  live_view.py  trash.py  metrics.py  auth.py  docs.py
  static/               today's dashboard/ folder
tests/
  engine_*.py  control_*.py  web_*.py  scoring_*.py
devtools/
```

The three entry scripts keep their names and command lines, so `run-bench.cmd`, the queue and muscle memory keep working.

### The contract

`contract` is the only code both sides share. It must import in milliseconds and do nothing at import: no file reads, no environment reads, no test content.

It holds:

- **Flags:** the argument parser, and for each flag whether the dashboard may pass it. This replaces `ALLOWED_FLAGS`.
- **Modules:** name, label, order, one-shot or multi-turn. This replaces the three module lists.
- **Rows:** the field names and the metric registry.
- **Events:** recording and tune event names, with the format version.
- **Files:** names and suffixes under `results/`, the signal file format, `signal_for`.
- **Model entries:** allowed keys and `check_entry`, `check_sampling`, `check_prefix`.
- **Machine facts:** ports, the free-RAM probe.

Three rules for the files:

1. **One writer per file.** Result files and `calls.jsonl` belong to the engine. The dashboard's two write paths move behind engine commands (`bench_fit.py --rewrite-run` for delete and restore) or into `engine/results.py` called through a contract function.
2. **Formats carry a version.** Recordings already start with `v:1`. Result files, signal files and queue items get the same. A reader that sees a newer version says so; it does not guess.
3. **Additions are free; changes are not.** New fields and events may be added at any time. Renaming or removing one is a contract change with a version bump and a CHANGELOG line.

What the web side asks the engine for at run time comes from a command, not an import: `bench_fit.py --dump-defs` prints fingerprints, prompts and tool cases as JSON. It replaces the child script the dashboard builds today and the `sast_cases` reload in the Live monitor.

### Inside the engine

- **State.** The module globals become fields of one `state` object that every engine module imports. `scripts/tune.py` sets fields on it and no longer reaches into `bench_fit`. This is the first engine move, because every later one depends on it.
- **The frozen core.** `chat`, the test drivers and their listed helpers stay together in `core.py`. They are moved once, as a block, and afterwards changed only by a deliberate `[scores change]`.
- **Hooks around the request.** Hold, end test, fork replay and the final re-ask are inline branches in `http()` and the run loop today. They become an ordered chain of hooks around the request (before send, after response, on end of test). A new request-layer feature is then a new file, and by construction it cannot touch a fingerprint.
- **Test modules as plug-ins.** Each test module is one folder under `engine/modules/` that declares its name, label, driver, content files, row fields and settings. The registry builds the module list, the fingerprint inputs and the contract's module table from those declarations. Adding a test is adding a folder.
- **Harness adapters.** The built-in agent loop becomes the first implementation of a small interface between the test drivers and the request path: given a task, tools and a turn limit, produce a transcript. A second harness can then run the same tests and be scored the same way. Its fingerprint includes the adapter's name and version, so results from different harnesses are never mixed by accident.

### Inside the web application

- **One route table.** A list of (method, path, handler, needs control, loopback only, needs login) replaces the if-chain. The security checks are applied by the table walker, in one place, and a self-test asserts that every `/api/control/*` row is gated.
- **`Results` splits by job:** runs and scoring views, live recordings, trash. `Control` moves to `control/` and splits as in the layout.
- **Front end.** `app.js` splits into `dom`, `router`, `format`, `api`, `livefeed`, `tables`. Pages over about 300 lines split by panel (the Live monitor into feed, playback, run controls, fork editor). The page list is served by the dashboard, so adding a page does not edit `index.html`. Module names and order come from the contract through the API, not from copies in the scripts.
- **Still no build step.** Lines are wrapped to at most 140 characters, and the existing syntax check enforces it.

## Rules for cheap agent work

These apply from now, not after the migration.

| Rule | Why |
|---|---|
| A code file stays under about 800 lines. A file that passes it is split before the next feature goes in. | An agent reads ranges, but it searches whole files, and units that share a file cannot run in parallel. |
| Tests live in `tests/`, one file per area, each under about 30 seconds. | A unit runs the test for what it touched, not 150 seconds of everything. |
| A fact has one home. If two files need it, it goes in `contract`. | One edit, one owner, no drift. |
| No new import of engine code from the web side. | The boundary only holds if nobody adds to the leak. |
| `docs/code-map.md` lists every file with one line on its job, and `devtools/areas.json` maps paths to area, owner session, hard-core flag and tests. | An agent starts from the map, not from a survey. The selector and the briefs read the same file. |
| JavaScript lines stay under 140 characters. | One search hit should not cost a thousand tokens. |
| A refactor changes structure or behaviour, never both in one commit. | The check is then a diff of outputs, which is cheap and certain. |

## Migration

Each stage lands as one merge, leaves every command working, and has its own acceptance test. Stages 1 and 2 touch only the web side and do not wait for the engine.

| Stage | What | Owner | Acceptance |
|---|---|---|---|
| 0 | Correct the size table in `AGENTS.md` section 4. Add `docs/code-map.md` and `devtools/areas.json`. Done (merge d6466a3). | dashboard session | none needed |
| 1 | Move the self-tests of `dashboard.py` and `runqueue.py` into `tests/`, one file per area. Selector maps source files to areas. Not started. | dashboard session | same number of checks, all passing; `dashboard.py` near 3,000 lines |
| 2 | Split `dashboard.py` into `control/` and `web/` with the route table. Wrap and split the front-end scripts. Not started. | dashboard session | all tests; every browser test; route table gating test |
| 3 | Create `contract`. The dashboard takes flags, modules, fields and validation from it and stops importing `bench_fit`. Add `--dump-defs`. Remove the duplicated lists. Not started. | both sessions | a test that imports `web` and `control` and asserts no engine module was loaded |
| 4 | Engine split: self-tests out, then `state`, `server`, `results`, run control, `cli`, with `core.py` moved as one block. Break the `tune` cycle. Done (merge 63000f2, `refactor/engine`). | harness session | fingerprint dump identical; all self-tests; one short real run equal row for row to a run from before |
| 5 | Request hooks. Test modules as plug-ins with a registry. Not started. | harness session | fingerprint dump identical; a new dummy module added by one folder in a test |
| 6 | Harness adapter interface. Not started. | harness session | built-in harness results identical to stage 5 |

### Queued before stage 1

Small dashboard items that land before the refactor starts, so the refactor moves finished code:

| Item | What | State |
|---|---|---|
| Speed fix | Stop re-scanning the recordings folder per row; cache derived answers. | merged 2026-12-01 |
| Speed fix, follow-up | A recording that is still being written counts as a data change, so cached answers are thrown away between events during a run. Key the cache on what the answer actually reads (result files, scoring file, the names of recordings), not on the size of a growing recording. | merged 2026-12-01 |
| Lazy loading | Long pages draw a first batch and add more on scroll; heavy sections build on first view. | merged 2026-12-01 |
| Saved system prompts | Named, versioned prompts: save and load in the fork editor, a Prompts page, later launch with one. Steps 1-2 (`prompts_store.py` and the Prompts page) are merged; step 3, launching a run with a saved prompt, is issue #31. | partly merged |

Not queued, with a trigger: a SQLite index built from the result and recording files (a derived copy that can be rebuilt at any time, never the source of truth). Worth doing when the runs list passes about 1 MB or queries across recordings get slow. At today's size the cost was folder scans, not the absence of a database.

Conditions for stage 4, from the harness side:

- It lands in one merge with the queue empty or paused. Every run imports the engine fresh, so a half-moved engine breaks the next run.
- Not before the `unit/final-reask` branch is merged and the last owed replay is done; the replay scripts import engine internals.

A rough size for stages 1 and 2 together is four or five small agent units plus one full check. That is an estimate, not a measurement; the ledger will say.

## Open decisions

| Decision | Recommendation |
|---|---|
| Packages (`engine/`, `web/`, ...) or flat files with prefixes | Packages, with the three entry scripts unchanged. Folders are what make ownership and parallel work visible. |
| Where the test content files live | Leave them at the top level until stage 5. Moving them is byte-safe but buys nothing before the plug-in registry exists. |
| A JavaScript formatter | No. It would add Node as a requirement. A line-length check is enough. |
| Release order | Release what is on `develop` first (0.6.0), then start stage 1, so a structural change is never mixed into a feature release. |
| Engine as a long-running service the dashboard talks to over a socket | Not planned. The file and command-line contract already allows the dashboard to move to another machine later; a service adds failure modes for no current need. |

## What this does not change

- The command lines, the result files, the recording format and the scores.
- The standard-library-only rule and the absence of a build step.
- The safety rules in `CLAUDE.md`: no model run without the user, the reserved ports, the hard-core list and its independent checks.
