# llm-bench: how agents work in this repo

Local benchmark harness for GGUF models on llama.cpp (`bench_fit.py`), with a web dashboard (`dashboard.py`, `dashboard/`). README.md describes the product; this file describes how to build in it.

Builds follow the lean method: thin briefs with exact line ranges and named tests, the cheaper model for every layer that allows it, checks sized to risk, and a ledger that measures every unit. An agent's cost is its number of turns times what it is carrying. The build loop is in `.claude/skills/lean-build/SKILL.md`; the roles are in `.claude/agents/`.

## Internal research artifacts

This repo keeps **dated internal research** so future agents can review evidence and build on it instead of rediscovering the same failure modes. Research is not product documentation (README), not a session contract (`docs/contracts/`), and not a substitute for `models.json` (the main session still owns that file).

| Kind of `docs/` file | Purpose | Examples |
|---|---|---|
| **Internal research** | Evidence, recommendations, open questions; meant to be cited and extended | `docs/reasoning-loops.md`, `docs/model-tuning.md`, `docs/scoring-bugs.md` |
| **Contract** | Interface between sessions or harness/dashboard halves | `docs/contracts/*.md` |
| **Product / how-to** | How to run or develop the tool | `README.md`, `docs/running-benchmarks.md`, `docs/developing.md` |

### Required header on every research note

Put a short attribute table at the top (after the title):

- **Kind:** `Internal research artifact`
- **Status:** `Active`, `Superseded by <path>`, or `Historical`
- **Written** (or **Started** for living notes): local calendar date and time with zone, e.g. `2026-12-02 14:32 Pacific/Auckland (UTC+13)` — this machine is Pacific/Auckland
- **Evidence window:** which runs, dates, or recordings the claims rest on (run ids, `results/live/*.jsonl` names, or “none yet”)
- **Requested by** / **Authors:** use **deathbydata** for the human owner; when an agent wrote it, also the cloud-agent URL or bcId so the transcript can be found
- **Builds on** / **Supersedes:** other research or contract paths

### How agents use research

- Before changing sampling, reasoning budgets, system prefixes, or per-model args: read the active research that covers that model or failure mode (`docs/model-tuning.md`, `docs/reasoning-loops.md`, and any note the brief names).
- Prefer **appending a dated Addendum** (same zone and stamp) when new overnight evidence changes a recommendation. Do not silently rewrite the original findings; future agents need the chain.
- A new topic gets a new file under `docs/` with the header above, plus one CHANGELOG Unreleased line and a one-line pointer from `docs/model-tuning.md` or this section’s index when it is model-behaviour research.
- Research may recommend pins and sampling; it must not edit `models.json` / `models.opt.json` unless the brief explicitly says the main session handed that off.
- Cheaper-model work: writing or extending research notes is docs-layer work unless the note changes scoring or test content.

### Active research index

| Path | Topic |
|---|---|
| `docs/reasoning-loops.md` | Thinking-budget burns; Gemma-4 Apex vs StagAI vs Qwen; sampling vs prompt vs budget |
| `docs/multi-tool-calling.md` | Parallel tool calls per turn: Qwen/Anthropic vs StagAI/Apex (0% multi); roles and config advice |
| `docs/model-tuning.md` | Per-model degeneration modes and recommended flags/sampling on this machine |
| `docs/scoring-bugs.md` | Known scoring and parser bugs (hard-core adjacent; do not “fix” by changing fingerprints casually) |

## If you were given a brief

- Read only what the brief names, by line range. Never read a whole large file to get your bearings; grep, then read the range you found.
- Run only the tests the brief names. If another test looks at risk, say so in the report; do not run it.
- Never open a screenshot or image your own run made. Assert on text and state.
- Do not write reference docs (README.md) unless the brief names the file.
- Stop when the brief is met. No tidying, renaming or improving nearby code.
- If the brief cannot be met as written, stop and say so in two lines. Do not widen the work.
- Report in under 15 lines: what changed with file and line, tests run with counts, what was not done.

## If you are writing a brief

- Split a feature by layer before briefing it: the hard core is one unit; the page, the tests and the docs are each their own thin unit. Do not split where the parts share one file.
- Pick the model by the layer: the larger model only for the hard core (listed below), the cheaper model for pages, text, tests and docs.
- One or two items a unit.
- Never give a running agent an addition. A new ask is a new small unit; resuming an agent replays its whole context.
- The full self-tests, the browser checks and README.md run once per build, at the end. Never once per unit.
- The main session writes briefs, not code, and reads only reports.
- Measure every unit (`devtools/ledger.py add`) and compare it with the last one like it.
- Small mechanical changes need no agent at all.

## Large files: never read whole

Read these by line range only. Find the range with `grep -n`.

| File | Lines |
|---|---|
| `dashboard.py` | 2,800 |
| `engine/request.py` | 1,980 |
| `engine/core.py`, `engine/runner.py`, `engine/cli.py` | 760 / 720 / 530 |
| `sast_data_general.py`, `sast_data_sqli.py`, `sast_data_xss.py` | 1,350 / 690 / 640 |
| `scenario_hard.py` | 1,060 |
| `scanplus_test.py`, `scanplus_target.py` | 990 / 720 |
| `viz.py` | 720 |
| `tune.py`, `juiceshop_test.py`, `scores.py` | 580 / 570 / 510 |
| `README.md` | 370 |

The dashboard scripts (`dashboard/app.js`, `dashboard/pages/*.js`) have few lines but very long ones: a 200-line page can be 20,000 characters. Grep for the function you need and read a narrow range.

## The hard core (larger model, full independent check)

- **Test content and scoring:** anything that feeds `module_fps` or `config_fp`: the `test_*` functions, `chat`, the constants in `_fp_objects`, and the `FP_FILES` files (`scenario_hard.py`, `sast_cases.py`, `sast_data_*.py`, `scan_test.py`, `scan_target.py`, `scanplus_test.py`, `scanplus_target.py`, `juiceshop_test.py`). A changed fingerprint makes old results non-comparable, so it is never a side effect. Known scoring and parser bugs are tracked in `docs/scoring-bugs.md`.
- **The request path** (`engine/request.py`): the `_profiled` chat wrapper, `http()`, sampling and system-prefix handling, `--send-reasoning`.
- **Server control:** starting and stopping llama-server, in `engine/server.py` and `tune.py`.
- **`engine/core.py` and `engine/state.py`:** core holds the fingerprinted block (`chat`, the `test_*` functions, their constants), byte-frozen: not one character changes outside a test-version day. `bench_fit.py` is only the entry script; the code is in `engine/`.
- **`recorder.py`:** every run imports it; a fault loses data silently.
- **Dashboard control and security:** the `Control` class, every `/api/control/*` route, login and sessions, the `--lan` address and Host checks, deleting and restoring runs, anything that writes `models.json`.
- **`scores.py` formulas and `scoring.json` weights.**

Everything else is the cheaper model's work: dashboard pages and CSS, `nl2cmd.py` phrases, `viz.py` rendering, README text, self-test additions for the above.

## Tests

All tests are offline self-tests. The harness's live in `tests/engine_*.py`, one file per area, each runnable alone (`uv run --no-project python tests/engine_<area>.py`; `tests/README.md` lists them); the dashboard's are still built into its scripts. The selector maps source files to test commands. Run `uv run --no-project python devtools/select_tests.py <changed files>` to get the commands; add `--run` to execute them under the shared lock with a hard timeout.

| Command | Covers |
|---|---|
| `tests/engine_<area>.py` | one engine area (request path, run control, fork, budget, tune, forkplay, lenient, rescan and so on); prefer one of these in a unit's brief |
| `devtools/fpdump.py`, `devtools/checkdump.py --check` | the fingerprint dump and the self-test check counts against `tests/baseline/`; run both after any structural change to `engine/` |
| `bench_fit.py --selftest` | every `tests/engine_*.py` file, plus `nl2cmd.py`, `rescan.py`, the recorder, viz, hard, sast and scan checks |
| `bench_fit.py --selftest-hard` / `--selftest-sast` / `--selftest-viz` / `--selftest-juiceshop` | one area each; prefer these in a unit's brief |
| `bench_fit.py --selftest-scan` | the scan target and scoring. It binds port 18080, the port the live scan test uses, so it is never run while a benchmark queue is live; the selector lists it and skips it |
| `dashboard.py --selftest` | the server, every API route, control, login, trash (about 430 checks; known to fail about 1 run in 4 with `ConnectionAbortedError` WinError 10053: rerun once before treating it as a fault) |
| `tune.py --selftest` | the tune search and event file |
| `scores.py` | score formulas, weights, coverage |
| `recorder.py` | what a recording stores |
| `devtools/qctl.py --selftest` | the queue command-line client |
| `bench_fit.py --selftest-scanplus` | real nmap and nuclei, several minutes: never in a unit; once per build only if scanplus changed |

Dashboard pages have no test runner. A page change is checked once per build by driving it in one headless Edge instance against a temp results folder.

Use `uv run --no-project python`; plain `python` is not on PATH.

## Never do on this machine

- **No model run.** Do not start llama-server, and do not run `bench_fit.py` or `tune.py` without a `--selftest*`, `--list-*` or `--rescan --dry-run` flag. The user starts benchmarks, or is asked first.
- **Ports 8080, 8090, 8765 and 18080 are taken.** 8090 is the benchmark port, 8080 the user's own server, 8765 the live dashboard, 18080 the scan test's target. Never bind them, and never stop or restart the dashboard; the main session does that.
- Queue actions go through `uv run --no-project python devtools/qctl.py` (list, add, move, edit, remove, pause, resume), not inline scripts.
- **Never write under the real `results/`**, not even to check something. Tests use temp folders.
- **Never edit `models.json`, `models.opt.json` or `.dashboard-auth.json`.** The main session edits model configs. Per-model tuning findings, degeneration modes, and recommended flags/sampling are tracked in `docs/model-tuning.md`.
- **Benchmarks import `bench_fit.py`, `engine/`, `recorder.py` and the test modules fresh at the start of every run, and a queue may be running.** Write each edit to those files in one go and compile-check straight after, so the file is importable at every moment.
- **Other sessions work in this repo.** Edit only the files your brief names. Never revert a change you did not make. A brief says which files another unit or session is changing right now.
- **Keep machine load low** while benchmarks measure speed: one headless browser at a time, no long CPU-heavy loops, downloads at idle priority.
- **No `git commit`, `stash`, `reset` or `push`** unless the brief says so.
- **Take the shared test lock** before a self-test run (the selector's `--run` does it). If it is held, wait and retry; never remove a lock you did not make.

## Git

- `main` is what has been released; `develop` is where finished work is integrated. Never commit on `main`.
- A unit works on its own branch off `develop` (`unit/<short-name>`), in an isolated worktree when the brief gives one, and commits there with the trailer the brief gives. The main session merges unit branches into `develop`, runs the once-per-build checks, and merges `develop` into `main` for a release. Agents never push.
- Benchmarks run from the main checkout at `c:\Users\slide\dev\llm-bench`, which stays on `develop`. Do not switch its branch, stash or reset there: a queue may be importing its files.
- One logical change per commit, with a subject line that says what changed. A change that alters test content or scoring says so in the subject (`[scores change]`).
- Every user-visible change adds a line under "Unreleased" in `CHANGELOG.md`. A release moves those lines under a new version heading and updates `VERSION`.
- Not tracked, on purpose: `results/`, `models.json`, `models.opt.json`, `.dashboard-auth.json`, `tools/`, `*.bak`.
