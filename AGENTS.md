# llm-bench: how agents work in this repo

Local benchmark harness for GGUF models on llama.cpp (`bench_fit.py`), with a web dashboard (`dashboard.py`, `dashboard/`). README.md describes the product; this file describes how to build in it.

This file is the **primary rulebase** for every agent (Claude, Cursor, and others). `CLAUDE.md` imports this file (`@AGENTS.md`) so Claude Code loads it into every session and subagent, and adds only Claude-only pointers. Cursor-only rules live under [section 9, Cursor agents](#9-cursor-agents) below. Roles are named in [section 1, Roles](#1-roles). Do not keep a second full copy of these rules under `.cursor/rules/` — those files are thin pointers only.

Builds follow the lean method: thin briefs with exact line ranges and named tests, the cheaper model for every layer that allows it, checks sized to risk, and a ledger that measures every unit. An agent's cost is its number of turns times what it is carrying. The build loop is in `.claude/skills/lean-build/SKILL.md`; the roles are in `.claude/agents/`. The build loop reads the project's settings from [section 10, Lean-build settings](#10-lean-build-settings).

Sections are numbered and every rule is a numbered list item, so a rule is cited as "rule <section>.<item>", for example "rule 8.5".

## 1. Roles

These replace "the main session". One session or person can hold more than one role.

1. **Integrator:** merges pull requests into `develop` under the merge gate (rule 8.5), runs the once-per-build checks, and writes briefs. Writes briefs, not code, and reads only reports.
2. **Run owner:** the user. Starts benchmarks, restarts the dashboard, pulls the run folder, and edits `models.json` and model configs. Only the run owner restarts the dashboard, unless they delegate it; the integrator and other agents do not.
3. **Release owner:** merges `develop` into `main` for a release (the dashboard session today).

## 2. If you were given a brief

1. Read only what the brief names, by line range. Never read a whole large file to get your bearings; grep, then read the range you found.
2. Run only the tests the brief names. If another test looks at risk, say so in the report; do not run it.
3. Never open a screenshot or image your own run made. Assert on text and state.
4. Do not write reference docs (README.md) unless the brief names the file.
5. Stop when the brief is met. No tidying, renaming or improving nearby code.
6. If the brief cannot be met as written, stop and say so in two lines. Do not widen the work.
7. Report in under 15 lines: what changed with file and line, tests run with counts, what was not done.
8. Deliver every **core brief item** (Goal + numbered Change points) where possible and reasonable. Before finishing, re-read Goal + Change and tick each item against the diff. Do not silently fold brief-required call-site writes into a helper when the brief says keep them explicit at the call site. If a core item cannot be met, say so in the report **and** put a short **Brief divergences** section in the PR body. Green tests alone are not enough if the brief's structure was only partly done.

## 3. If you are writing a brief

1. Split a feature by layer before briefing it: the hard core is one unit; the page, the tests and the docs are each their own thin unit. Do not split where the parts share one file.
2. Pick the model by the layer: the larger model only for the hard core (section 5), the cheaper model for pages, text, tests and docs. A hard-core patch (rule 5.8) may use the cheaper builder; its check stays on the larger model.
3. One or two items a unit.
4. Never give a running agent an addition. A new ask is a new small unit; resuming an agent replays its whole context.
5. The full engine self-test, the browser checks and README.md run once per build, at the end. Never once per unit. Suites CI already covers on every PR (section 6) are not re-run locally in that wrap-up when `develop`'s CI is green (rule 10.7).
6. The integrator writes briefs, not code, and reads only reports.
7. Measure every unit and compare it with the last one like it. The unit's PR description carries its cost; the merger adds the ledger row (rule 8.6).
8. Tool-call numbers in a brief are an expectation, not a limit. Units like this usually take about N tool calls. Going over is fine for reading the code you change and for running the named tests. Past 2N, stop and report why. Read-only checkers keep a stated hard budget.
9. Small mechanical changes need no agent at all.

## 4. Large files: never read whole

Read these by line range only. Find the range with `grep -n`.

| File | Lines |
|---|---|
| `dashboard.py` | 7,920 (section ranges in `docs/code-map.md`) |
| `engine/request.py` | 2,170 |
| `runqueue.py` | 1,990 |
| `engine/core.py`, `engine/runner.py`, `engine/cli.py` | 760 / 750 / 620 |
| `sast_data_general.py`, `sast_data_sqli.py`, `sast_data_xss.py` | 1,570 / 820 / 720 |
| `scanplus_test.py`, `scanplus_target.py` | 1,310 / 780 |
| `scenario_hard.py` | 1,170 |
| `scores.py`, `viz.py` | 900 / 800 |
| `prompts_store.py`, `juiceshop_test.py`, `scan_test.py` | 970 / 650 / 590 |
| `tests/engine_profile.py`, `tests/engine_rbudget.py`, `tests/engine_runedit.py`, `tests/engine_fork.py`, `tests/engine_empty_retry.py`, `tests/engine_runcontrol.py`, `tests/engine_continue.py` | 1,290 / 840 / 770 / 710 / 710 / 540 / 520 |
| `devtools/select_tests.py`, `devtools/uitest/uitest_live.py` | 530 / 1,020 |
| `tune.py` | 450 |
| `dashboard/pages/live.js`, `dashboard/app.js` | 950 / 750 (very long lines) |
| `dashboard/pages/configedit.js` | 420 (very long lines) |

The dashboard scripts (`dashboard/app.js`, `dashboard/pages/*.js`) have few lines but very long ones: a 200-line page can be 20,000 characters. Grep for the function you need and read a narrow range.

## 5. The hard core (larger model, full independent check; a patch may use the cheaper builder, rule 5.8)

1. **Test content and scoring:** anything that feeds `module_fps` or `config_fp`: the `test_*` functions, `chat`, the constants in `_fp_objects`, and the `FP_FILES` files (`scenario_hard.py`, `sast_cases.py`, `sast_data_*.py`, `scan_test.py`, `scan_target.py`, `scanplus_test.py`, `scanplus_target.py`, `juiceshop_test.py`). A changed fingerprint makes old results non-comparable, so it is never a side effect.
2. **The request path** (`engine/request.py`): the `_profiled` chat wrapper, `http()`, sampling and system-prefix handling, `--send-reasoning`.
3. **Server control:** starting and stopping llama-server, in `engine/server.py` and `tune.py`.
4. **`engine/core.py` and `engine/state.py`:** core holds the fingerprinted block (`chat`, the `test_*` functions, their constants), byte-frozen: not one character changes outside a test-version day. `bench_fit.py` is only the entry script; the code is in `engine/`.
5. **`recorder.py`:** every run imports it; a fault loses data silently.
6. **Dashboard control and security:** the `Control` class, every `/api/control/*` route, login and sessions, the `--lan` address and Host checks, deleting and restoring runs, anything that writes `models.json`.
7. **`scores.py` formulas and `scoring.json` weights.**
8. **Hard-core patch: cheaper builder, larger checker.** A hard-core unit that is a patch, fix or tweak may be built by the cheaper model (`thin-builder`) when all of these hold. If any one fails, or you are unsure, build it on the larger model.
    - It is a patch, fix or tweak, not a feature. A new option, setting, route, event type, request, or field in a recording or a run row is a feature. The integrator may allow a change slightly beyond a patch when it is well bounded, and says why in the brief.
    - It changes at most 100 lines of non-test code, in at most two source files. Self-test lines do not count.
    - It changes no fingerprint and no score: nothing in item 1, the byte-frozen block in item 4, or item 7. `fpdump` shows `config_fp` and `module_fps` unchanged.
    - It does not touch login, sessions, the `--lan` address or the Host checks.
    - It is not a request-layer unit that adds, repeats or rewrites a request (the rule 10.11 checklist).

    The check does not shrink: the full independent check by the larger model, run by a Claude agent (rule 8.5). The brief names the unit a hard-core patch, quotes the 100-line limit and gives the selected tests. A builder that finds the fix needs more stops and reports (rule 2.6), and the integrator re-briefs it on the larger model. The ledger row uses kind `core` with the cheaper model, so `ledger.py budget core sonnet` measures the tier.

Everything else is the cheaper model's work: dashboard pages and CSS, `nl2cmd.py` phrases, `viz.py` rendering, README text, self-test additions for the above.

## 6. Tests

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

**CI offload (every PR to `develop`):** `.github/workflows/pr-checks.yml` runs `fpdump`/`checkdump` on Windows, a parallel Windows extras job (scores, recorder, tune, reasonloop, stores, qctl, runqueue, dashboard syntax and `dashboard.py --selftest` with one retry), and an Ubuntu job (`fpdump`/`checkdump` and the portable extras). The Windows `checkdump` runs the full engine suite (`bench_fit.py --selftest`, `--selftest-hard`, `-sast`, `-viz`, `-juiceshop`). It does not run scan/scanplus, llama-server, uitests, or the dashboard self-test on Linux. CI also runs on every push to `develop`. A docs-only PR (every file `*.md`, `*.mdc` or `devtools/ledger.csv`) skips the two Windows jobs and `ubuntu`; a skipped job counts as passed, and a `docsizes` job (the size-table self-test) always runs. Branch protection on `develop` is planned to require all four jobs (`windows-baselines`, `windows-extras`, `ubuntu`, `docsizes`) green and up to date; until it is on, the merger checks green CI on the PR's latest head by hand (rule 6.2). Details: `docs/developing.md`.

Hybrid offload (selector is the local inner loop; CI is the gate for extras the unit did not touch):
1. **Per unit:** run only what `select_tests.py --run` names for the files this unit changed (and anything the brief names). That is how a builder self-fixes in context. Do not pile on CI-covered suites (scores, recorder, tune, reasonloop, stores, qctl, runqueue, dashboard syntax/`dashboard.py --selftest`) unless the selector or brief selected them.
2. **Before merge:** the PR's latest head commit (after the rule 8.6 follow-up) has green CI, run on top of the current `develop`. If `develop` moved since, bring the branch up to date (rule 8.5) and let CI run again. Do not re-run CI-covered suites locally to "confirm" CI. Green CI is not the check sized to risk: the merge gate (rule 8.5) still applies.
3. **CI red:** first re-run the failed jobs once (`gh api -X POST repos/deathbydata/llm-bench/actions/runs/<run_id>/rerun-failed-jobs`). Green on the re-run is a flake: note it in the ledger row, and open a `finding` issue if the same check flakes twice. Still red: open a **thin fix unit** (rule 3.4: a new ask, not an addition to a finished builder) with the failing job name and the failing step's last ~60 log lines pasted into the brief, not the whole log. Prefer that over resuming the original builder (resume replays its whole context). If CI caught a suite the selector should have run for the changed files, add a `devtools/test_map.json` rule in that fix unit so the next builder gets it locally.
4. **Once per build:** skip the CI-covered suites when the CI run on `develop`'s final build commit (the push run) is green; still run locally what CI does not cover (rule 10.7). A failure only CI shows (it passes locally on the same commit) is still red: no merge on red, thin fix unit (rule 6.3).

Use `uv run --no-project python`; plain `python` is not on PATH.

## 7. Never do on this machine

1. **No model run.** Do not start llama-server, and do not run `bench_fit.py` or `tune.py` without a `--selftest*`, `--list-*` or `--rescan --dry-run` flag. The user starts benchmarks, or is asked first.
2. **Ports 8080, 8090, 8765 and 18080 are taken.** 8090 is the benchmark port, 8080 the user's own server, 8765 the live dashboard, 18080 the scan test's target. Never bind them, and never stop or restart the dashboard; the run owner does that, unless they delegate it to a named session. Nobody else restarts it, the integrator included.
3. Queue actions go through `uv run --no-project python devtools/qctl.py` (list, add, move, edit, remove, pause, resume), not inline scripts.
4. **Never write under the real `results/`**, not even to check something. Tests use temp folders.
5. **Never edit `models.json`, `models.opt.json` or `.dashboard-auth.json`.** The run owner edits model configs (the user, unless they delegate it).
6. **Benchmarks import `bench_fit.py`, `engine/`, `recorder.py` and the test modules fresh at the start of every run, and a queue may be running.** Write each edit to those files in one go and compile-check straight after, so the file is importable at every moment.
7. **Other sessions work in this repo.** Edit only the files your brief names (the one exception is the merger's follow-up commit, rule 8.6). Never revert a change you did not make. A brief says which files another unit or session is changing right now.
8. **Keep machine load low** while benchmarks measure speed: one headless browser at a time, no long CPU-heavy loops, downloads at idle priority.
9. **No `git stash` or `git reset`, and no git action that changes the run folder** (`c:\Users\slide\dev\llm-bench`, and `c:\Users\slide\dev\llm-bench-main` when it exists): no checkout or switch, merge, rebase, commit, pull, clean, or edit of its files. Allowed there, run against the run folder's repository, are `git fetch`, `git worktree add` and `git worktree remove` / `prune`: they add or remove worktrees and refs and never change the run folder's checkout. The one other exception is the fast-forward in rule 8.13. Commit and push only your own unit branch, from its own worktree, as set out in rules 8.2 and 8.4.
10. **Take the shared test lock** before a self-test run (the selector's `--run` does it). If it is held, wait and retry; never remove a lock you did not make.

## 8. Git

1. **GitHub's `develop` is the only `develop`.** Local `develop` is a fast-forward-only copy of `origin/develop`: no local commits, no merges into it. Never push to `develop` or `main` directly, and never commit on `main`: it changes only by the release PR (rule 8.7).
2. **Every change, from any agent** (local Claude sessions, Cursor, cloud agents), is a unit branch `unit/<short-name>` that starts from `origin/develop` after a `git fetch`, in a worktree (`git worktree add ../llm-bench-wt/<unit> -b unit/<short-name> origin/develop`; `git fetch` and `git worktree add` are run against the run folder's repository, which rule 7.9 allows because they never change its checkout), is pushed, and gets a pull request into `develop`. A worktree started from local `develop` does not fix a stale base: branch from `origin/develop`.
3. **Before opening or updating a PR**, `git diff --stat origin/develop HEAD` (two dots) must show only this unit. Refuse if it includes another unit or deletes files this unit did not mean to remove. After a squash, `git log origin/develop..HEAD` still lists old commits even when the files match: trust the two-dot diff, not the commit list.
4. **Agents may push their own unit branch and open a PR without asking.** The one exception: the merger may push the shared-files follow-up commit to the PR branch being merged. They still never stash or reset, and never run any git action in the run folder beyond the ones rule 7.9 allows. Commit with the trailer the brief gives.
5. **Merge gate, for every agent.** (The one exception is a hotfix, rule 8.13.) The builder never merges its own PR. Any agent may merge after another agent's check gave a clear go. Your own build or self-tests do not count. The check is the one the lean-build skill sizes to risk, not an extra one: a full independent check for the hard core, a short diff read otherwise, none for docs-only. "Merge with fixes" means fix and re-check first; do not merge on that report alone. Two things are allowed after the clear go: bringing the PR branch up to date with `origin/develop` when that merges with no conflict outside the three shared files, and the merger's follow-up commit (rule 8.6). Any other conflict resolution voids the check. An unfinished local merge into `develop` that lacked a clear go is undone with `git merge --abort`, in your own worktree. Hard-core units additionally need Claude review approval before merge: the full independent check is run by a Claude agent, whichever agent built the unit.
6. **Merges happen on GitHub; PRs do not edit the three shared files** (`devtools/ledger.csv`, `CHANGELOG.md`, `tests/baseline/checks.json`), so they never conflict. The release PR (rule 8.7) is the one PR that edits `CHANGELOG.md`. A PR's description carries its changelog line under "Changelog:" and its cost figures under "Cost:" (model, tokens and tool calls, from the finish notice). Whoever merges adds the changelog line under "Unreleased", adds the ledger row with `devtools/ledger.py add`, and regenerates `tests/baseline/checks.json` on the merged tree when check counts changed, runs `devtools/docsizes.py --write` and commits any change to the size tables (AGENTS.md section 4, `docs/architecture.md`), then commits all of those straight away as one follow-up commit. That commit is part of the merge: before merging, the merger brings the PR branch up to date with `origin/develop` (allowed after the clear go only as rule 8.5 says), pushes the follow-up commit to the PR branch (an allowed exception to the own-branch rule 8.4), and then merges the PR on GitHub. That follow-up commit is data only (the changelog line, the ledger row, the regenerated `checks.json`, the size tables in AGENTS.md section 4 and `docs/architecture.md`) and needs no re-check; a follow-up that changes anything else voids the check. One PR, one merge, and a `checks.json` built on the tree being merged.
7. **Run folders.** The user runs `develop` from `c:\Users\slide\dev\llm-bench` and pulls when they want new work. `main` is releases only: a PR from `develop` to `main`, `VERSION` and a tag. `develop` does not go to `main` while any PR is labelled `post-check` (rule 8.13). A second folder for `main` (`c:\Users\slide\dev\llm-bench-main`) is planned, not built. Nobody edits either run folder, except the hotfix fast-forward in rule 8.13 (never while a queue is importing files, rule 7.6): do not switch its branch, stash or reset there, because a queue may be importing its files. The release PR is the one PR that edits `CHANGELOG.md` (it moves the "Unreleased" lines under a version heading) and `VERSION`.
8. **Work items are GitHub issues** (the repo is public), labelled `waiting` (logged, not approved to build), `build` (the user said build) or `finding` (from an independent check). Pull requests may carry `hotfix` and `post-check` (rule 8.13). A PR says `Fixes #N`. Briefs stay in the git-ignored `plans/briefs/` folder, so a cloud agent's brief must be pasted into its issue. `devtools/ledger.csv` stays the cost record.
9. Every pull request names the brief it was built from on the first line of its description: `Brief: plans/briefs/<id>-<short-name>.md`, the path as written in `plans/briefs/INDEX.md`. Briefs are git-ignored, so give the repo path, not a GitHub URL; for a brief kept elsewhere in the repo, give that path. A PR with no brief says `Brief: none` and why. A PR without the line is not merged until it is added.
10. One logical change per commit, with a subject line that says what changed. A change that alters test content or scoring says so in the subject (`[scores change]`).
11. Every user-visible change has a changelog line in its PR description; the merger adds it under "Unreleased" in `CHANGELOG.md`. The release PR (`develop` to `main`) is the one PR that edits `CHANGELOG.md`: it moves those lines under a new version heading, and it updates `VERSION`.
12. Not tracked, on purpose: `results/`, `models.json`, `models.opt.json`, `.dashboard-auth.json`, `tools/`, `*.bak`.
13. **Hotfix (lean-build skill, tier 1).** Use it when something is broken now (the run queue, the dashboard, a live run) or the fix is a line or two. A unit branch from `origin/develop` in a worktree, run only the test the selector names, push, and open a PR labelled `hotfix` and `post-check`. The builder may merge it straight away: the one exception to the merge gate (rule 8.5). Limits: one or two files; no change to anything fingerprinted or scored; hard-core code only to unbreak a live run, and that needs a Claude post-check. The run owner pulls; when the user asked for the hotfix themselves, the agent may fast-forward the run folder with `git pull --ff-only` (the one exception to rules 7.9 and 8.7; not while a queue is importing files, rule 7.6). Checking after the merge: the next check sized to risk reviews every merged PR still labelled `post-check` and removes the label once it is cleared; a finding opens a `finding` issue. `develop` does not go to `main` while any PR is labelled `post-check`.

## 9. Cursor agents

Rules that apply only to Cursor agents (cloud or Cursor IDE). Repo-general rules, including the merge gate (rule 8.5), are in sections 1 to 8.

1. A cloud agent has no `plans/briefs/` folder: its brief is pasted into its GitHub issue. Work from the issue, and open the PR with `Fixes #N`.

## 10. Lean-build settings

The project-specific values the lean-build skill (`.claude/skills/lean-build/SKILL.md`) asks for. The skill itself names no path, command or label of this repo; it points here.

1. **Worktree root and naming.** Worktrees live under `c:\Users\slide\dev\llm-bench-wt\<unit>`, on branch `unit/<name>`, made with `git fetch origin` then `git worktree add -b unit/<name> <path> origin/develop`, run against the run folder's repository where no other checkout exists (allowed by rule 7.9: neither changes the run folder's checkout). The base branch is `origin/develop`.
2. **Test selector.** `uv run --no-project python devtools/select_tests.py <changed files>` prints the test commands; `--run` executes them under the shared test lock with a hard timeout. The map is `devtools/test_map.json`; a test that mattered but was not selected gets a rule there, inside the unit (including when CI caught it first, rule 6.3). Lock rule: rule 7.10.
3. **Hard core and large files.** The hard-core list is section 5, and the hard-core patch threshold (cheaper builder, larger checker) is rule 5.8; the large-file list is section 4.
4. **Run folder and run owner.** The run folder is `c:\Users\slide\dev\llm-bench` (a queue may be running from it); nobody edits it (rules 7.9 and 8.7). The run owner is the user (section 1): starts benchmarks, restarts the dashboard, pulls the run folder. The agent actions allowed there are `git fetch` and `git worktree add/remove/prune` (rule 7.9) and the hotfix fast-forward in rule 8.13.
5. **Ledger.** `uv run --no-project python devtools/ledger.py budget <kind> <model>` gives the median tool calls for a brief; `devtools/ledger.py add` records a unit; `devtools/ledger.py summary` compares with the last build. The file is `devtools/ledger.csv`.
6. **Issue and PR labels.** Issues: `waiting` (logged, not approved), `build` (approved to build), `finding` (from an independent check). Pull requests: the hotfix label `hotfix` and the post-check label `post-check` (rule 8.13).
7. **Once-per-build checks.** After the units are merged, run only what CI did not already prove on those PRs. **Offload (skip locally when the CI run on `develop`'s final build commit is green):** `bench_fit.py --selftest` and the other engine suites (via `checkdump`), fingerprints unchanged (`fpdump`), `dashboard.py --selftest`, `tests/engine_tune.py` / `tune.py --selftest`, `scores.py`, `recorder.py`, stores/qctl/runqueue self-tests, and dashboard static syntax. **Still local:** `devtools/docsizes.py --check` as a backstop; when the build meant to change a fingerprint, proof that `config_fp` and `module_fps` changed only there; the browser check of changed pages (one headless Edge instance, temp results, then the real results read-only on a spare port without `--control`); `--selftest-scan` / `--selftest-scanplus` when those areas changed; one wrap-up unit for README.md, given the real facts in its brief (never from memory), with a search for statements the change makes stale; tell any other session working in the repo what changed and when, and ask the run owner to restart the dashboard (the integrator does not restart it; the run owner does so when no dashboard-launched run is active, rule 7.2); the ledger summary, after the merger's ledger rows are in. If `develop`'s final CI run was red or skipped for an offloaded suite, run that suite locally before closing the build.
8. **Shared files only the merger edits.** `devtools/ledger.csv`, `CHANGELOG.md` and `tests/baseline/checks.json` (rule 8.6). Units put the changelog line and cost in the PR description. The release PR is the one PR that edits `CHANGELOG.md` and `VERSION` (rule 8.7).
9. **Trailers.** Commits and PR descriptions end with the trailer the brief gives (the attribution lines the session was told to use).
10. **Contracts between sessions.** Interface files live under `docs/contracts/`.
11. **Standing checklist for request-layer units.** A unit that changes `http()`, the chat wrapper or anything that adds, repeats or rewrites a request must say in part 2 of its brief how the change behaves with each item, and its self-test must cover each. Two builds on 2026-12-01 (forced-final re-ask, continuation) each paid for a fix round because the brief left them out.
    - Forks: does a fork from a point after the new behaviour replay the right replies, or is it refused? Do the setting and its value reach a fork (`run_settings`, forkplay `SETTINGS`)?
    - The recorder: request numbering and labels, the conversation tracking, an event for every request the test itself did not make.
    - Hold, End test and Force end arriving during the new behaviour, and the recorded time after a hold.
    - `--force-json` (`response_format`), `--send-reasoning`, a system prefix, remote endpoints.
    - Settings: in `config_fp` only when not the default; a value that means "off" hashes as off.
    - A run that never triggers the new behaviour is identical to develop: requests, row, events, fingerprints.
12. **Repo-specific failure notes.** A builder resumed eight times on 2026-11-29/30 reached 630,000 tokens (a running agent is never given an addition, rule 3.4). Queue actions rewritten as inline scripts made the same field-name mistakes each time: use `devtools/qctl.py` (rule 7.3).
13. **Release branch.** `main` (releases only, rule 8.7). The base branch does not go to it while any PR carries the post-check label.
14. **Hotfix and post-check labels.** `hotfix` and `post-check` (rule 8.13); a finding from a post-check opens an issue labelled `finding`.
15. **Run folder update.** The run owner pulls the run folder. The hotfix fast-forward (`git pull --ff-only`, rule 8.13) is the one agent exception, only when the user asked for the hotfix, and never while a queue is importing files (rule 7.6).
16. **"Broken now" examples (for the hotfix tier).** The run queue, the dashboard, a live run.
17. **Merge-gate and release rules.** The merge gate is rule 8.5, the release and run-folder rule is 8.7, and the hotfix exception is 8.13.
18. **Playbook:** this repo carries agentic-dev-playbook v1.0.0 (tag `v1.0.0`, 406ed5a). Improvements to the lean-build skill, role agents or generic rules go back to that repo as a PR.
