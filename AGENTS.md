# llm-bench: how agents work in this repo

Local benchmark harness for GGUF models on llama.cpp (`bench_fit.py`), with a web dashboard (`dashboard.py`, `dashboard/`). README.md describes the product; this file describes how to build in it.

This file is the **primary rulebase** for every agent (Claude, Cursor, and others). `CLAUDE.md` imports this file (`@AGENTS.md`) so Claude Code loads it into every session and subagent, and adds only Claude-only pointers. Cursor-only rules live under [Cursor agents](#cursor-agents) below. Roles are named in [Roles](#roles). Do not keep a second full copy of these rules under `.cursor/rules/` — those files are thin pointers only.

Builds follow the lean method: thin briefs with exact line ranges and named tests, the cheaper model for every layer that allows it, checks sized to risk, and a ledger that measures every unit. An agent's cost is its number of turns times what it is carrying. The build loop is in `.claude/skills/lean-build/SKILL.md`; the roles are in `.claude/agents/`.

## Roles

These replace "the main session". One session or person can hold more than one role.

- **Integrator:** merges pull requests into `develop` under the merge gate in [Git](#git), runs the once-per-build checks, and writes briefs. Writes briefs, not code, and reads only reports.
- **Run owner:** the user. Starts benchmarks, restarts the dashboard, pulls the run folder, and edits `models.json` and model configs unless they delegate it.
- **Release owner:** merges `develop` into `main` for a release (the dashboard session today).

## If you were given a brief

- Read only what the brief names, by line range. Never read a whole large file to get your bearings; grep, then read the range you found.
- Run only the tests the brief names. If another test looks at risk, say so in the report; do not run it.
- Never open a screenshot or image your own run made. Assert on text and state.
- Do not write reference docs (README.md) unless the brief names the file.
- Stop when the brief is met. No tidying, renaming or improving nearby code.
- If the brief cannot be met as written, stop and say so in two lines. Do not widen the work.
- Report in under 15 lines: what changed with file and line, tests run with counts, what was not done.
- Deliver every **core brief item** (Goal + numbered Change points) where possible and reasonable. Before finishing, re-read Goal + Change and tick each item against the diff. Do not silently fold brief-required call-site writes into a helper when the brief says keep them explicit at the call site. If a core item cannot be met, say so in the report **and** put a short **Brief divergences** section in the PR body. Green tests alone are not enough if the brief's structure was only partly done.

## If you are writing a brief

- Split a feature by layer before briefing it: the hard core is one unit; the page, the tests and the docs are each their own thin unit. Do not split where the parts share one file.
- Pick the model by the layer: the larger model only for the hard core (listed below), the cheaper model for pages, text, tests and docs.
- One or two items a unit.
- Never give a running agent an addition. A new ask is a new small unit; resuming an agent replays its whole context.
- The full self-tests, the browser checks and README.md run once per build, at the end. Never once per unit.
- The integrator writes briefs, not code, and reads only reports.
- Measure every unit and compare it with the last one like it. The unit's PR description carries its cost; the merger adds the ledger row (see [Git](#git)).
- Tool-call numbers in a brief are an expectation, not a limit. Units like this usually take about N tool calls. Going over is fine for reading the code you change and for running the named tests. Past 2N, stop and report why. Read-only checkers keep a stated hard budget.
- Small mechanical changes need no agent at all.

## Large files: never read whole

Read these by line range only. Find the range with `grep -n`.

| File | Lines |
|---|---|
| `dashboard.py` | 7,500 (section ranges in `docs/code-map.md`) |
| `engine/request.py` | 1,990 |
| `runqueue.py` | 1,940 |
| `engine/core.py`, `engine/runner.py`, `engine/cli.py` | 760 / 720 / 520 |
| `sast_data_general.py`, `sast_data_sqli.py`, `sast_data_xss.py` | 1,570 / 820 / 720 |
| `scanplus_test.py`, `scanplus_target.py` | 1,310 / 780 |
| `scenario_hard.py` | 1,170 |
| `scores.py`, `viz.py` | 900 / 800 |
| `prompts_store.py`, `juiceshop_test.py`, `scan_test.py` | 970 / 650 / 590 |
| `tests/engine_profile.py`, `tests/engine_rbudget.py`, `tests/engine_runcontrol.py`, `tests/engine_runedit.py` | 730 / 570 / 510 / 500 |
| `tune.py` | 460 |
| `dashboard/pages/live.js`, `dashboard/pages/configedit.js` | 910 / 420 (very long lines) |

The dashboard scripts (`dashboard/app.js`, `dashboard/pages/*.js`) have few lines but very long ones: a 200-line page can be 20,000 characters. Grep for the function you need and read a narrow range.

## The hard core (larger model, full independent check)

- **Test content and scoring:** anything that feeds `module_fps` or `config_fp`: the `test_*` functions, `chat`, the constants in `_fp_objects`, and the `FP_FILES` files (`scenario_hard.py`, `sast_cases.py`, `sast_data_*.py`, `scan_test.py`, `scan_target.py`, `scanplus_test.py`, `scanplus_target.py`, `juiceshop_test.py`). A changed fingerprint makes old results non-comparable, so it is never a side effect.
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
- **Ports 8080, 8090, 8765 and 18080 are taken.** 8090 is the benchmark port, 8080 the user's own server, 8765 the live dashboard, 18080 the scan test's target. Never bind them, and never stop or restart the dashboard; the run owner does that.
- Queue actions go through `uv run --no-project python devtools/qctl.py` (list, add, move, edit, remove, pause, resume), not inline scripts.
- **Never write under the real `results/`**, not even to check something. Tests use temp folders.
- **Never edit `models.json`, `models.opt.json` or `.dashboard-auth.json`.** The run owner edits model configs (the user, unless they delegate it).
- **Benchmarks import `bench_fit.py`, `engine/`, `recorder.py` and the test modules fresh at the start of every run, and a queue may be running.** Write each edit to those files in one go and compile-check straight after, so the file is importable at every moment.
- **Other sessions work in this repo.** Edit only the files your brief names. Never revert a change you did not make. A brief says which files another unit or session is changing right now.
- **Keep machine load low** while benchmarks measure speed: one headless browser at a time, no long CPU-heavy loops, downloads at idle priority.
- **No `git stash` or `git reset`, and no git action of any kind in the run folder** (`c:\Users\slide\dev\llm-bench`, and `c:\Users\slide\dev\llm-bench-main` when it exists). Commit and push only your own unit branch, from its own worktree, as set out in [Git](#git).
- **Take the shared test lock** before a self-test run (the selector's `--run` does it). If it is held, wait and retry; never remove a lock you did not make.

## Git

- **GitHub's `develop` is the only `develop`.** Local `develop` is a fast-forward-only copy of `origin/develop`: no local commits, no merges into it. Never push to `develop` or `main` directly.
- **Every change, from any agent** (local Claude sessions, Cursor, cloud agents), is a unit branch `unit/<short-name>` that starts from `origin/develop` after a `git fetch`, in a worktree (`git worktree add ../llm-bench-wt/<unit> -b unit/<short-name> origin/develop`), is pushed, and gets a pull request into `develop`. A worktree started from local `develop` does not fix a stale base: branch from `origin/develop`.
- **Before opening or updating a PR**, `git diff --stat origin/develop HEAD` (two dots) must show only this unit. Refuse if it includes another unit or deletes files this unit did not mean to remove. After a squash, `git log origin/develop..HEAD` still lists old commits even when the files match: trust the two-dot diff, not the commit list.
- **Agents may push their own unit branch and open a PR without asking.** The one exception: the merger may push the shared-files follow-up commit to the PR branch being merged. They still never stash or reset, and never run any git action in the run folder. Commit with the trailer the brief gives.
- **Merge gate, for every agent.** The builder never merges its own PR. Any agent may merge after another agent's check gave a clear go. Your own build or self-tests do not count. The check is the one the lean-build skill sizes to risk, not an extra one: a full independent check for the hard core, a short diff read otherwise, none for docs-only. "Merge with fixes" means fix and re-check first; do not merge on that report alone. Hard-core units additionally need Claude review approval before merge: the full independent check is run by a Claude agent, whichever agent built the unit.
- **Merges happen on GitHub; PRs do not edit the three shared files** (`devtools/ledger.csv`, `CHANGELOG.md`, `tests/baseline/checks.json`), so they never conflict. A PR's description carries its changelog line under "Changelog:" and its cost figures under "Cost:" (model, tokens and tool calls, from the finish notice). Whoever merges adds the changelog line under "Unreleased", adds the ledger row with `devtools/ledger.py add`, and regenerates `tests/baseline/checks.json` on the merged tree when check counts changed, then commits all of those straight away as one follow-up commit. That commit is part of the merge: before merging, the merger brings the PR branch up to date with `origin/develop`, pushes the follow-up commit to the PR branch (an allowed exception to the own-branch rule above), and then merges the PR on GitHub. One PR, one merge, and a `checks.json` built on the tree being merged.
- **Run folders.** The user runs `develop` from `c:\Users\slide\dev\llm-bench` and pulls when they want new work. `main` is releases only: a PR from `develop` to `main`, `VERSION` and a tag. A second folder for `main` (`c:\Users\slide\dev\llm-bench-main`) is planned, not built. Nobody edits either run folder: do not switch its branch, stash or reset there, because a queue may be importing its files.
- **Work items are GitHub issues** (the repo is private), labelled `waiting` (logged, not approved to build), `build` (the user said build) or `finding` (from an independent check). A PR says `Fixes #N`. Briefs stay in the git-ignored `plans/briefs/` folder, so a cloud agent's brief must be pasted into its issue. `devtools/ledger.csv` stays the cost record.
- Every pull request names the brief it was built from on the first line of its description: `Brief: plans/briefs/<id>-<short-name>.md`, the path as written in `plans/briefs/INDEX.md`. Briefs are git-ignored, so give the repo path, not a GitHub URL; for a brief kept elsewhere in the repo, give that path. A PR with no brief says `Brief: none` and why. A PR without the line is not merged until it is added.
- One logical change per commit, with a subject line that says what changed. A change that alters test content or scoring says so in the subject (`[scores change]`).
- Every user-visible change has a changelog line in its PR description; the merger adds it under "Unreleased" in `CHANGELOG.md`. A release moves those lines under a new version heading and updates `VERSION`.
- Not tracked, on purpose: `results/`, `models.json`, `models.opt.json`, `.dashboard-auth.json`, `tools/`, `*.bak`.

## Cursor agents

Rules that apply only to Cursor agents (cloud or Cursor IDE). Repo-general rules, including the merge gate, are in the sections above.

- A cloud agent has no `plans/briefs/` folder: its brief is pasted into its GitHub issue. Work from the issue, and open the PR with `Fixes #N`.
