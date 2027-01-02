# Developing

This guide is for people who change llm-bench itself, not for people who only run it. The rules for agents and humans alike are in `AGENTS.md` (the primary rulebase; `CLAUDE.md` only imports it for Claude Code).

The build process is in `AGENTS.md` (lean-build settings in section 10) and `.claude/skills/lean-build/SKILL.md`. `devtools/select_tests.py <changed files>` picks the self-tests, `devtools/ledger.py` records build cost, and `devtools/uitest/` holds headless-Edge page tests.

Branches: `main` is released, `develop` is integration, `unit/<name>` (or `cursor/<name>` for Cursor cloud units) holds one unit. Changes are listed in `CHANGELOG.md` and the version is in `VERSION`.

## Self-tests

Moved from `AGENTS.md` section 6. All tests are offline self-tests. The harness's live in `tests/engine_*.py`, one file per area, each runnable alone (`uv run --no-project python tests/engine_<area>.py`; `tests/README.md` lists them); the dashboard's are still built into its scripts. `uv run --no-project python devtools/select_tests.py <changed files>` prints the commands for the files you changed; `--run` executes them under the shared lock with a hard timeout. On a platform where some checks always fail (the dashboard's process-control checks on Linux), `devtools/known_failures.json` lists them by check-name prefix; `--run` passes a test whose only failures are listed (`PASS ... (N known linux failures)`) and fails on any other. A new entry needs a line saying why; `--no-known` turns this off. Use `uv run --no-project python`; plain `python` is not on PATH.

| Command | Covers |
|---|---|
| `tests/engine_<area>.py` | one engine area (request path, run control, fork, budget, tune, forkplay, lenient, rescan and so on); prefer one of these in a unit's brief |
| `devtools/fpdump.py`, `devtools/checkdump.py --check` | the fingerprint dump and the self-test check counts against `tests/baseline/`; run both after any structural change to `engine/` |
| `bench_fit.py --selftest` | every `tests/engine_*.py` file, plus `scripts/nl2cmd.py`, `scripts/rescan.py`, the recorder, viz, hard, sast and scan checks |
| `bench_fit.py --selftest-hard` / `--selftest-sast` / `--selftest-viz` / `--selftest-juiceshop` | one area each; prefer these in a unit's brief |
| `bench_fit.py --selftest-scan` | the scan target and scoring. It binds port 18080, the port the live scan test uses, so it is never run while a benchmark queue is live; the selector lists it and skips it |
| `dashboard.py --selftest` | the server, every API route, control, login, trash (about 430 checks; known to fail about 1 run in 4 with `ConnectionAbortedError` WinError 10053: rerun once before treating it as a fault) |
| `scripts/tune.py --selftest` | the tune search and event file |
| `scores.py` | score formulas, weights, coverage |
| `recorder.py` | what a recording stores |
| `devtools/qctl.py --selftest` | the queue command-line client |
| `devtools/results.py --selftest` | the read-only results viewer |
| `bench_fit.py --selftest-scanplus` | real nmap and nuclei, several minutes: never in a unit; once per build only if scanplus changed |

`devtools/uitest/uitest_render.py` loads every dashboard page in one headless browser against a temp results folder (no `--control`) and fails on a "Rendering failed" message, a JS exception or a console error. It also fails when a page reads a field that a `/api/` JSON reply does not have, unless `devtools/uitest/optional_fields.json` lists it with a reason (`--write-optional` rewrites the list; an entry left as `TODO` fails). The selector runs it for dashboard changes and CI runs it in `windows-extras`. The deeper per-page UI tests still run once per build, driving each page in one headless Edge instance against a temp results folder. The UI tests find Edge or Chromium themselves; set `UITEST_BROWSER` to override the choice.

## Reading results from the command line

`devtools/results.py` reads result files without opening the dashboard or the harness, and never writes (global options `--dir PATH`, default `<repo>/results`, and `--json` for one JSON document). A stamp may be a unique prefix; a repeat is `stamp:N`.

- `results.py list [-n N] [--model SUBSTR]`: the newest N runs, one line per row with a headline per module (`hard 8/10`, `scan 6/7`, `scanplus 6v/30`); when a lenient score exists and differs it shows as strict|lenient (`hard 7|9/10`, `scanplus 8v|16v/30`).
- `results.py show <stamp> [--repeat N]`: settings, then per module turns used/max, how it ended, seconds, non-zero counters, the lenient values (`score_lenient`, `found_lenient`, `verified_lenient`) and, when recorded, `submits`, `submit_invalid` and whether a text final existed.
- `results.py turns <stamp> [--module hard] [--model SUBSTR] [--repeat N] [--last K]`: the last turns of a detail file and an "ended" line (`empty reply at the context limit` when the last reply was empty at the context limit).
- `results.py compare <stamp>[:N] <stamp>[:N] ...`: one column per row, the shared modules' headline fields (with the `*_lenient` rows when any column has them), and the settings that differ.

## Queue client (qctl)

`devtools/qctl.py` is the only way agents act on the run queue (AGENTS.md rule 7.3). It is a client of the running dashboard's control API (standard library only, it never imports `dashboard.py`), so the dashboard must be up with `--control`; without it `qctl` stops with "dashboard gave no control token (is --control on?)". `--base URL` (before the subcommand) names the dashboard; the default is `http://127.0.0.1:8765`. Authentication: for each change, `qctl` reads the control token from the dashboard's `/api/control/info` and sends it in an `X-Bench-Token` header. There is no login and no file to read. A request that cannot connect is retried once after a second. Items are named by id; a unique prefix or suffix of the id is enough (`cc33` for `q-cc33`), an ambiguous or unknown one is an error. Every failure prints `error: ...` and exits 1. Format: `uv run --no-project python devtools/qctl.py [--base URL] <command> ...`; `--selftest` runs the offline self-test.

| Command | Options and arguments | What it does |
|---|---|---|
| `list` | `--all` | First line `paused` or `running` (the queue's state), then the number of running and of waiting items; then the items that are waiting, starting or running. `--all` instead shows the last 30 items of any state. A line is `state id limit-in-minutes args`, plus `ERROR: ...` when the item has one. |
| `add` | `[--front] [--limit MIN] [--ram GB] [--note TEXT] [--by agent\|user] [--suite a,b] -- <benchmark arguments>` | Adds one queue item and prints its id. The benchmark arguments go after `--` and are required. `--front` puts it at the front of the queue. `--limit` is the item's time limit (whole minutes). `--ram` sets the item's minimum free RAM in GB. `--by` records who added it (default `agent`). `--suite a,b` adds one item per suite, in the order given (with `--front` they still end up in the given order), by appending `--suite X` to the arguments; `baseline` and `baseline:1` add nothing. Do not give `--suite` both to `qctl` and after the `--`. |
| `move` | `<id> top\|front\|bottom\|back\|up\|down` | Moves an item in the queue. |
| `remove` | `<id>` | Removes an item. |
| `edit` | `<id> [--limit MIN] [--note TEXT] [--ram GB] [-- <benchmark arguments>]` | Changes only the fields given. Benchmark arguments, when given, replace the item's arguments. |
| `pause` / `resume` | none | Pauses or resumes the whole queue (a running item is not stopped by `pause`). |
| `cancel` | `[<id>] [--by agent\|user]` | Cancels the item `<id>`, or without an id the one that is running now (with none running, or several, it is an error and the server's message is shown), recording who asked (default `agent`). |
| `wait-idle` | `[--timeout S]` | Polls every 30 s (or until the timeout) until no item is starting or running; waiting items do not count. Prints `idle` and exits 0, or `timeout: still running` and exits 2. |
| `wait` | `<id> [--timeout S]` | Polls every 30 s (or until the timeout) until the item is no longer waiting, starting or running. Prints its line and exits 0 if it ended `ok`, 1 for any other end state (or if the item is gone), 2 on timeout (`timeout: still <state>`). |

Examples (run them in the repo, with the dashboard up):

```
# add a run at the front of the queue with a 45-minute limit and a note; prints the item id
uv run --no-project python devtools/qctl.py add --front --limit 45 --note "agentic recheck" -- --models X --suite agentic:1.1

# wait for that item (up to 2 hours); exit 0 only if it ended ok
uv run --no-project python devtools/qctl.py wait q-ab12 --timeout 7200

# raise a waiting item's limit
uv run --no-project python devtools/qctl.py edit q-ab12 --limit 120
```

Things that catch agents out:

- `edit` changes waiting items only (the queue refuses any other state: "only waiting items can be changed"). To change a running item's limit, cancel it and add it again.
- Item states: `waiting`, `starting`, `running`, `ok`, `failed`, `timed_out`, `cancelled`, `skipped`, `interrupted`. The last six are end states.
- After a dashboard restart, an item that was starting or running is recorded `interrupted` ("the queue restarted while this item was ...") and is not re-run by itself; add it again. The one exception is a running item whose process is still alive: the queue adopts it and waits for it to end. In both cases the queue comes back paused (the restart pauses it whenever an item was active); run `resume` when you want it to continue.
- `--limit` is the item's wall-clock time limit in whole minutes (1 to 1440). When it is reached the run is killed and the item ends `timed_out`. Without `--limit` the item gets the queue's default time limit (90 minutes unless the setting was changed).
- `--repeat N` is a benchmark argument, so it goes after `--`. It stays one queue item that runs N repeats.

To read what a finished item produced, use `devtools/results.py` ("Reading results from the command line" above).

## CI on pull requests

Every PR into `develop`, and every push to `develop`, runs `.github/workflows/pr-checks.yml` on GitHub runners. A newer push to a PR cancels its older run. A first `changes` job marks a PR docs-only when every changed file is `*.md`, `*.mdc` or `devtools/ledger.csv`; a docs-only PR skips `windows-baselines`, `windows-extras`, `windows-ui` and `ubuntu` (a skipped job counts as passed; if `changes` fails, everything runs), while pushes to `develop` and manual runs always run everything. `docsizes` always runs (the size-table self-test, plus a check that README.md and CHANGELOG.md exist and are under 512 KB, since the dashboard serves them). Branch protection on `develop` is planned to require the jobs below green and up to date; until it is on, the merger checks green CI on the PR's latest head by hand (rule 6.2 in AGENTS.md). Jobs:

| Job | Runner | Runs |
|---|---|---|
| `windows-baselines` | Windows | `devtools/fpdump.py --check`, `devtools/checkdump.py --check` (runs `bench_fit.py --selftest`, `--selftest-hard`, `-sast`, `-viz`, `-juiceshop`) |
| `windows-extras` | Windows | `scores.py`, `recorder.py`, `tests/engine_tune.py`, `bench_fit.py --selftest-reasonloop`, `prompts_store` / `modules_store` `--selftest`, `devtools/qctl.py --selftest`, `runqueue.py`, dashboard JS/CSS/HTML syntax via `select_tests.py --check-syntax`, `dashboard.py --selftest` (one retry for the known WinError 10053 flake) |
| `windows-ui` | Windows | one matrix entry per headless Edge uitest: `uitest_live`, `_queue`, `_columns`, `_config`, `_settings`, `_prompts`, `_docs`, `_perf`, `_runs_test`, and the agent monitor's `agent_monitor/tests/uitest_shell.py`, `uitest_graph.py`, `uitest_target.py` (once it exists), `uitest_all.py`, `uitest_transcript.py`, `uitest_pathsmodel.py`, `uitest_paths.py`, `uitest_callcard.py`, `uitest_ticker.py`, `uitest_viewctl.py` and `uitest_findrow.py` (each retried once, 15 minutes each) |
| `docsizes` | Ubuntu | `devtools/docsizes.py --selftest`; runs on every PR, docs-only included |
| `ubuntu` | Ubuntu | `fpdump --check`, `checkdump --check`, plus the portable extras (scores, recorder, reasonloop, prompts/modules stores, qctl, dashboard syntax). No dashboard self-test (its Control checks are Windows-only), engine_tune, or runqueue |

Left out on purpose (still local): `--selftest-scan` (binds port 18080), `--selftest-scanplus` (needs nmap/nuclei), anything that starts llama-server, and the headless Edge uitests `uitest_real.py` (reads the real results), `uitest.py` and `uitest_compare.py` (`uitest_render.py` runs in `windows-extras`, the rest in `windows-ui`).

The build's wrap-up PR (or the only open unit) runs `devtools/docsizes.py --write`, so the size tables update once per build; nothing fails CI for drift.

## CI offload for agents

`AGENTS.md` rules 6.1 to 6.4 in full. The selector is the local inner loop, so a builder can self-fix in context; CI is the gate for the extras the unit did not touch.

1. **Per unit (rule 6.1):** one local run, after the change, of the suite that holds the unit's new or changed checks, plus `--check-syntax` for changed pages. The selector names the tests that cover a file; the CI-covered ones among them are not run locally.
2. **Before merge (rule 6.2):** the PR's latest head commit has green CI, run on top of the current `develop`. If `develop` moved since, bring the branch up to date (rule 8.5) and let CI run again. Do not re-run CI-covered suites locally to "confirm" CI. Green CI is not the check sized to risk: the merge gate still applies. Until branch protection is on, the merger checks this by hand.
3. **CI red (rule 6.3):** first re-run the failed jobs once (`gh api -X POST repos/deathbydata/llm-bench/actions/runs/<run_id>/rerun-failed-jobs`). Green on the re-run is a flake: note it in the ledger row, and propose a `finding` issue (rule 8.8) if the same check flakes twice. Still red: open a thin fix unit (a new ask, not an addition to a finished builder, rule 3.4) with the failing job name and the failing step's last ~60 log lines pasted into the brief, not the whole log. Prefer that over resuming the original builder. If CI caught a suite the selector should have run for the changed files, add a `devtools/test_map.json` rule in that fix unit.
4. **Once per build (rule 6.4):** skip the CI-covered suites when the CI run on `develop`'s final build commit (the push run) is green; still run locally what CI does not cover (see "Once-per-build checks"). A failure only CI shows (it passes locally on the same commit) is still red: no merge, thin fix unit.

## Merging a pull request

The steps behind `AGENTS.md` rules 8.5 and 8.6.

- Merges happen on GitHub. With two or more units open, PRs never edit the three shared files (`devtools/ledger.csv`, `CHANGELOG.md`, `tests/baseline/checks.json`), so they never conflict. The only open unit writes its own changelog line (and the baseline, if it changed an engine suite) as its last commit (`AGENTS.md` rule 8.6); the merger commits and pushes the ledger row to the PR branch before merging, and there is no wrap-up PR. The release PR also edits `CHANGELOG.md`.
- A PR's description carries its changelog line under "Changelog:" and its cost under "Cost:" (model, tokens and tool calls, from the finish notice).
- After the check's clear go (for a page or other small unit, the integrator's own diff read, rule 8.5), the merger:
  1. brings the PR branch up to date with `origin/develop` (allowed only when it merges with no conflict outside the three shared files; any other conflict resolution voids the check);
  2. merges the PR on GitHub once CI on that head is green (rule 6.2);
  3. notes the unit's changelog line and cost for the build's wrap-up PR.
- **Baseline with two or more units:** a unit that changes engine check counts (`bench_fit.py`, `engine/`, `tests/`, `scripts/` or a module self-test) carries the regenerated `tests/baseline/checks.json` in its own PR (`checkdump.py > tests/baseline/checks.json`, then `--check`), one such unit at a time, because CI's `checkdump --check` needs exact counts. `checkdump` runs every engine suite and takes minutes: a dashboard-only unit never runs it.
- **Wrap-up PR, once per build** (two or more units, rule 8.6): one unit branch from `origin/develop` with every merged unit's changelog line under "Unreleased" and ledger row (`devtools/ledger.py add`, builder and check, from the finish notices) not already on `develop`, and `devtools/docsizes.py --write`. Data only: green CI is its check, and the integrator merges it.
- After a squash, `git log origin/develop..HEAD` still lists old commits even when the files match: trust the two-dot diff (rule 8.3).
- **Wave build** (skill tier 4, `AGENTS.md` rule 8.5): each unit of a wave is checked, then merged into the wave branch `wave/<name>-<n>` (from `origin/develop`), not into `develop`.
- One PR takes the wave branch into `develop` and CI runs once on the combined result; a red run is traced to its unit by the failing test's file and fixed there.
- The integrator merges that PR after green CI; `develop` is merged in and CI re-run only when files overlap with what merged in between.

## Releases and run folders

The detail behind `AGENTS.md` rules 8.7 and 8.11.

- The user runs `develop` from the run folder `c:\Users\slide\dev\llm-bench` and pulls when they want new work.
- `main` is releases only: a PR from `develop` to `main`, `VERSION` and a tag. `develop` does not go to `main` while any PR is labelled `post-check` (rule 8.13).
- The release PR is the one PR that edits `CHANGELOG.md` (it moves the "Unreleased" lines under a new version heading) and `VERSION`.
- A second folder for `main` (`c:\Users\slide\dev\llm-bench-main`) is planned, not built.
- Nobody edits either run folder, except the hotfix fast-forward (never while a queue is importing files, rule 7.6). Do not switch its branch, stash or reset there: a queue may be importing its files.

## Hotfix procedure

`AGENTS.md` rule 8.13 and the lean-build skill's tier 1, with this repo's names.

1. Use it when something is broken now (the run queue, the dashboard, a live run) or the fix is a line or two.
2. A unit branch from `origin/develop` in a worktree; run only the test the selector names; push; open a PR labelled `hotfix` and `post-check`.
3. The builder may merge it straight away: the one exception to the merge gate (rule 8.5).
4. Limits: one or two files; no change to anything fingerprinted or scored; hard-core code only to unbreak a live run, and that needs a Claude post-check.
5. The run owner pulls. When the user asked for the hotfix themselves, the agent may fast-forward the run folder with `git pull --ff-only` (the one exception to rules 7.9 and 8.7), not while a queue is importing files (rule 7.6).
6. After the merge, the next check sized to risk reviews every merged PR still labelled `post-check` and removes the label once it is cleared; a finding is proposed as a `finding` issue (rule 8.8). `develop` does not go to `main` while any PR is labelled `post-check`.

## Once-per-build checks

`AGENTS.md` rule 10.7 in full. After the units are merged, run only what CI did not already prove on those PRs.

- **Offload (skip locally when the CI run on `develop`'s final build commit is green):** `bench_fit.py --selftest` and the other engine suites (via `checkdump`), fingerprints unchanged (`fpdump`), `dashboard.py --selftest`, `tests/engine_tune.py` / `scripts/tune.py --selftest`, `scores.py`, `recorder.py`, the stores/qctl/runqueue self-tests, and dashboard static syntax. If that CI run was red or skipped for an offloaded suite, run that suite locally before closing the build.
- **Still local:**
  - `devtools/docsizes.py --check` as a backstop;
  - when the build meant to change a fingerprint, proof that `config_fp` and `module_fps` changed only there;
  - the browser check of changed pages (one headless Edge instance, temp results, then the real results read-only on a spare port without `--control`);
  - `--selftest-scan` / `--selftest-scanplus` when those areas changed;
  - one wrap-up unit for README.md, given the real facts in its brief (never from memory), with a search for statements the change makes stale;
  - tell any other session working in the repo what changed and when, and ask the run owner to restart the dashboard (the integrator does not restart it; the run owner does so when no dashboard-launched run is active, rule 7.2);
  - the ledger summary, after the merger's ledger rows are in.

## Request-layer checklist

`AGENTS.md` rule 10.11 in full. A unit that changes `http()`, the chat wrapper or anything that adds, repeats or rewrites a request must say in part 2 of its brief how the change behaves with each item, and its self-test must cover each. Two builds on 2026-12-01 (forced-final re-ask, continuation) each paid for a fix round because the brief left them out.

- Forks: does a fork from a point after the new behaviour replay the right replies, or is it refused? Do the setting and its value reach a fork (`run_settings`, forkplay `SETTINGS`)?
- The recorder: request numbering and labels, the conversation tracking, an event for every request the test itself did not make.
- Hold, End test and Force end arriving during the new behaviour, and the recorded time after a hold.
- `--force-json` (`response_format`), `--send-reasoning`, a system prefix, remote endpoints.
- Settings: in `config_fp` only when not the default; a value that means "off" hashes as off.
- A run that never triggers the new behaviour is identical to develop: requests, row, events, fingerprints.

## Failure notes

`AGENTS.md` rule 10.12, moved here.

- A builder resumed eight times on 2026-11-29/30 reached 630,000 tokens. A running agent is never given an addition (rule 3.4).
- Queue actions rewritten as inline scripts made the same field-name mistakes each time. Use `devtools/qctl.py` (rule 7.3).
