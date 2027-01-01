# llm-bench: how agents work in this repo

A llama.cpp benchmark harness (`bench_fit.py`, `engine/`) with a web dashboard (`dashboard.py`, `dashboard/`). This is the one rulebase for every agent; `CLAUDE.md` imports it and `.cursor/rules/` only points here. The build loop is `.claude/skills/lean-build/SKILL.md`, the roles are `.claude/agents/`, and the CI, merge, release and hotfix procedures are in `docs/developing.md`. Cite rules as "rule 8.5". Numbers never change; a moved rule keeps its number and a pointer.

## 1. Roles

One session or person can hold more than one role.

1. **Integrator:** writes briefs (not code), reads only reports (and a checker's fix commits, rule 8.5), merges PRs into `develop` under rule 8.5, runs the once-per-build checks.
2. **Run owner:** the user. Starts benchmarks, restarts the dashboard, pulls the run folder, edits `models.json` and model configs. Nobody else restarts the dashboard unless the run owner delegates it.
3. **Release owner:** merges `develop` into `main` for a release (the coordinator session today).

## 2. If you were given a brief

1. Read only what the brief names, by line range: grep, then read the range.
2. Run only the named tests. Another test at risk goes in the report, not run.
3. Never open a screenshot or image your run made. Assert on text and state.
4. No reference docs (README.md) unless the brief names the file.
5. Stop when the brief is met. No tidying, renaming or improving nearby code.
6. If the brief cannot be met as written, say so in two lines and stop.
7. Report in under 15 lines: what changed with file and line, tests with counts, what was not done.
8. Deliver every core item (the Goal and each numbered Change point) and tick each against the diff; green tests are not enough. Keep call-site writes explicit when the brief says so. An item you cannot meet goes in the report and a "Brief divergences" section of the PR body.

## 3. If you are writing a brief

The brief format, tiers and checks are in the lean-build skill.

1. Split a feature by layer (hard core, page, tests, docs), except parts that share one file.
2. The larger model only for the hard core (section 5). A hard-core patch (rule 5.8) may use the cheaper builder; its check stays on the larger model.
3. One or two items a unit.
4. Never give a running agent an addition; a new ask is a new unit. A checker fixing its own findings (rule 8.5) is not an addition.
5. The full engine self-test, browser checks and README.md run once per build, at the end (rule 10.7).
6. The integrator writes briefs, not code, and reads only reports.
7. Measure every unit and compare it with the last one like it. Its cost goes in its PR description; the merger adds the ledger row (rule 8.6).
8. Tool-call numbers are an expectation (about N). Over is fine for reading the changed code and running named tests; past 2N, stop and report why. A checker keeps a hard budget for its check; its fixes (rule 8.5) come on top.
9. Small mechanical changes need no agent.
10. **Answers first.** After the owner answers a question block (the interactive dialog), reply with your reading of each answer side by side (a short table: question, answer, what you will do) and wait for the owner's OK before briefing, building, launching agents or opening issues. A plain "yes, do X" for one fully stated action may be acted on, but still goes in the table.

## 4. Large files: never read whole

Read these by line range only. Find the range with `grep -n`.

| File | Lines |
|---|---|
| `dashboard.py` | 9,450 (section ranges in `docs/code-map.md`) |
| `engine/request.py` | 2,670 |
| `runqueue.py` | 3,020 |
| `engine/core.py`, `engine/runner.py`, `engine/cli.py` | 760 / 1,000 / 780 |
| `modules/sast_data_general.py`, `modules/sast_data_sqli.py`, `modules/sast_data_xss.py` | 1,570 / 820 / 720 |
| `modules/scanplus_test.py`, `modules/scanplus_target.py` | 1,310 / 780 |
| `modules/scenario_hard.py` | 1,170 |
| `scores.py`, `viz.py` | 1,090 / 800 |
| `prompts_store.py`, `modules/juiceshop_test.py`, `modules/scan_test.py` | 970 / 650 / 610 |
| `tests/engine_profile.py`, `tests/engine_rbudget.py`, `tests/engine_runedit.py`, `tests/engine_fork.py`, `tests/engine_empty_retry.py`, `tests/engine_runcontrol.py`, `tests/engine_continue.py` | 2,270 / 840 / 770 / 710 / 840 / 540 / 530 |
| `devtools/select_tests.py`, `devtools/uitest/uitest_live.py` | 610 / 1,070 |
| `scripts/tune.py`, `scripts/forkplay.py` | 460 / 520 |
| `dashboard/pages/live.js`, `dashboard/app.js` | 1,020 / 860 (very long lines) |
| `dashboard/pages/configedit.js` | 420 (very long lines) |
| `tests/engine_suites.py` | 1,240 |
| `tests/engine_final_reask.py` | 610 |
| `lenient.py` | 950 |
| `tests/engine_lenient.py` | 750 |
| `suites/__init__.py` | 500 |
| `kbview.py` | 570 |
| `prompttap.py` | 1,150 |
| `devtools/uitest/uitest_render.py` | 760 |
| `tests/prompttap_selftest.py` | 840 |
| `agent_monitor/selftest.py` | 510 |
| `agent_monitor/core/stream.py` | 1,000 |
| `agent_monitor/server/app.py` | 1,140 |
| `agent_monitor/static/views/graph.js` | 850 |
| `agent_monitor/static/views/target.js` | 1,000 |
| `agent_monitor/tests/selftest_base.py` | 1,280 |
| `agent_monitor/tests/uitest_all.py` | 830 |
| `agent_monitor/tests/uitest_shell.py` | 800 |
| `agent_monitor/tests/uitest_target.py` | 1,150 |
| `alerts.py` | 510 |
| `tests/engine_scan_extra.py` | 520 |
| `agent_monitor/tests/selftest_plugins.py` | 530 |
| `agent_monitor/tests/selftest_requests.py` | 610 |
| `agent_monitor/plugins/strix/adapter.py` | 510 |

The dashboard scripts (`dashboard/app.js`, `dashboard/pages/*.js`) have very long lines: grep for the function and read a narrow range.

## 5. The hard core (larger model, full independent check; a patch may use the cheaper builder, rule 5.8)

1. **Test content and scoring:** anything feeding `module_fps` or `config_fp`: the `test_*` functions, `chat`, the `_fp_objects` constants, and the `FP_FILES` (`modules/scenario_hard.py`, `modules/sast_cases.py`, `modules/sast_data_*.py`, `modules/scan_test.py`, `modules/scan_target.py`, `modules/scanplus_test.py`, `modules/scanplus_target.py`, `modules/juiceshop_test.py`, `modules/qset_test.py`). A fingerprint change is never a side effect.
2. **The request path** (`engine/request.py`): the `_profiled` chat wrapper, `http()`, sampling, system prefix, `--send-reasoning`.
3. **Server control:** starting and stopping llama-server (`engine/server.py`, `scripts/tune.py`).
4. **`engine/core.py` and `engine/state.py`.** Core's fingerprinted block (`chat`, the `test_*` functions, their constants) is byte-frozen outside a test-version day.
5. **`recorder.py`:** every run imports it; a fault loses data silently.
6. **Dashboard control and security:** the `Control` class, `/api/control/*` routes, login and sessions, `--lan` and Host checks, deleting and restoring runs, anything writing `models.json`.
7. **`scores.py` formulas and `scoring.json` weights.**
8. **Hard-core patch.** The cheaper builder may build a hard-core unit only when all hold (if unsure, the larger model):
    - a patch, not a feature (a new option, setting, route, event type, request, or recording or run-row field is a feature; the integrator may allow slightly more, saying why);
    - at most 100 lines of non-test code, in at most two source files;
    - no fingerprint or score change (items 1 and 7, and the byte-frozen block in item 4; `fpdump` unchanged);
    - no login, sessions, `--lan` or Host checks;
    - no request added, repeated or rewritten (rule 10.11).

    The check stays full, on the larger model, by a Claude agent. The brief says "hard-core patch", quotes the 100-line limit and names the tests. A builder needing more stops (rule 2.6), and the integrator re-briefs it on the larger model. Ledger kind `core`, cheaper model.

## 6. Tests

All tests are offline self-tests. `uv run --no-project python devtools/select_tests.py <changed files>` names them; `--run` runs them under the shared lock with a timeout. Plain `python` is not on PATH. After a structural change to `engine/`, run `devtools/fpdump.py` and `devtools/checkdump.py --check`. Rerun `dashboard.py --selftest` once before calling a failure a fault. Commands, quirks and CI jobs: `docs/developing.md`, "Self-tests" and "CI on pull requests".

1. Per unit: one local run, after the change, of the suite that holds the unit's new or changed checks (the brief names it), plus `select_tests.py --check-syntax` for changed pages and any suite CI leaves out that the unit touches (`docs/developing.md`, "CI on pull requests": the scan suites and the uitests `uitest_real.py`, `uitest.py` and `uitest_compare.py`). Everything else is CI's (`windows-extras` runs `dashboard.py --selftest` and `uitest_render.py`, `windows-ui` the other uitests, `windows-baselines` the engine suites): run it locally only in a hard-core unit or to look into a CI failure. A new check is shown failing on the old code only when it guards a bug fix, and only by the builder. A single failure that looks like load is left to CI, not rerun.
2. Before merge: green CI on the PR's latest head, on current `develop`. It does not replace rule 8.5. In a wave build CI may be taken later, as rule 8.5 says.
3. CI red: re-run failed jobs once; still red, a thin fix unit (`docs/developing.md`, "CI offload for agents").
4. Once per build: rule 10.7. A failure only CI shows is still red.

## 7. Never do on this machine

1. **No model run.** No llama-server; `bench_fit.py` and `scripts/tune.py` only with `--selftest*`, `--list-*` or `--rescan --dry-run`. The user starts benchmarks, or is asked first.
2. **Ports 8080, 8090, 8765, 18080 are taken:** 8090 the benchmark port, 8080 the user's own server, 8765 the live dashboard, 18080 the scan test's target. Never bind them. Never stop or restart the dashboard unless the run owner delegates it to a named session (rule 1.2); that includes the integrator.
3. Queue actions only through `devtools/qctl.py`, never inline scripts. Commands: `docs/developing.md`, "Queue client (qctl)".
4. **Never write under the real `results/`.** Tests use temp folders.
5. **Never edit `models.json`, `models.opt.json` or `.dashboard-auth.json`.**
6. **A queue may import `bench_fit.py`, `engine/`, `recorder.py` and the test modules in `modules/` at any moment:** one write per edit, then compile-check.
7. **Other sessions work here.** Edit only the files your brief names (the merger's baseline or ledger-row commit excepted, rule 8.6). Never revert a change you did not make.
8. **Keep load low:** one headless browser, no long CPU-heavy loops, downloads at idle priority.
9. **No `git stash` or `git reset`; nothing that changes a run folder** (`c:\Users\slide\dev\llm-bench`, and `c:\Users\slide\dev\llm-bench-main` if it exists): no checkout, switch, merge, rebase, commit, pull, clean or file edit there. Allowed: `git fetch`, `git worktree add/remove/prune`, and rule 8.13's fast-forward.
10. **Take the shared test lock** (the selector's `--run` does). If held, wait; never remove a lock you did not make.

## 8. Git

1. **GitHub's `develop` is the only `develop`.** Local `develop` only fast-forwards: no local commits, no merges into it. Never push to `develop` or `main`, and never commit on `main`; it changes only by the release PR (rule 8.7).
2. **Every change is a unit branch** `unit/<short-name>` from `origin/develop` after `git fetch`, in a worktree (rule 10.1), with a PR into `develop`. A worktree from local `develop` does not fix a stale base.
3. **Before opening or updating a PR,** `git diff --stat origin/develop HEAD` (two dots) must show only this unit. Refuse if it includes another unit or deletes files this unit did not mean to remove.
4. **Push your own unit branch and open its PR without asking.** Only the merger's baseline or ledger-row commit (rule 8.6) and a checker's fixes (rule 8.5) touch another branch. Use the brief's trailer.
5. **Merge gate** (hotfix exception: rule 8.13).
    - Never merge your own PR (one exception: the data-only wrap-up PR, rule 8.6). Merge only after another agent's check gave a clear go; your own build or tests do not count. CI must be green too (rule 6.2).
    - The check is sized to risk (lean-build skill): full independent check for the hard core, run by a Claude agent; a `diff-checker` agent for code every route passes through (`_send`, `_json`, the handler's routing and gating); for everything else (a page, text, a self-test, a route or helper behind an existing pattern) the integrator's own read of the diff is the check, since the integrator did not build it; none for docs-only.
    - **Fix in the check (the default).** Every check is briefed in fix mode (rule 10.19). The checker fixes the should-fix faults and nits it found, in the PR, when all hold: each fault is local; all fixes together are at most about 60 non-test lines; no redesign; no fingerprint or score change (as rule 5.8); nothing in the request path (section 5 item 2, rule 10.11); nothing in login, sessions, `--lan` or the Host checks. One commit per fix, each with a self-test that fails without it where a test can cover it. The checker then re-runs the selected tests, and its deliberate breaks for a full check. Before merging, the merger reads the fix commits' diff itself; that read is the other agent's check of the fixes, and the original check covers the rest. The cost stays on the check's ledger row, noting how many faults it fixed. A separate fix unit for a fault that was inside these limits is a process fault: the merger says so on that unit's ledger row.
    - Anything else (a blocker, a design fault, over the limit, an excluded area) goes to a fresh builder or thin fix unit with a fresh check sized to risk. "Merge with fixes" never merges on the report alone.
    - After the go, only: updating from `origin/develop` with no conflict outside the shared files, and the merger's data-only baseline or ledger-row commit (rule 8.6). Other conflict resolution voids the check.
    - An unfinished local merge without a go: `git merge --abort`, in your own worktree.
    - **Wave build (skill tier 4).** For wave builds only, CI may be taken later:
      (a) a unit that only adds files nothing loads yet merges into the wave branch on its check alone;
      (b) the units of one wave, which share no files, are merged into one wave branch `wave/<name>-<n>` and CI runs once on the combined result, whose PR goes into `develop`; a red run is traced to its unit by the failing test's file and fixed there;
      (c) a re-run on current `develop` is needed only when files overlap with what merged in between;
      (d) each unit still gets its check sized to risk before it joins the wave branch, and the wave PR is merged by the integrator after green CI.
      (e) rule 8.3 holds for each unit branch against the wave branch; the wave PR's diff is the wave's units together, and a unit that changes engine check counts (rule 8.6) is not put in a wave.
      Hard-core units are never part of a wave build.
6. **Who edits the three shared files** (rule 10.8) depends on how many units are open; the brief says which case applies. The release PR's `CHANGELOG.md` is apart (rule 8.7). The description always carries "Changelog:" and "Cost:" (model, tokens, tool calls from the finish notice).
    - **Only open unit** (no other unit branch or PR open against `develop` at the time): the builder, as its last commit, adds the changelog line to `CHANGELOG.md` under "## Unreleased", regenerates the baseline when the unit changed `bench_fit.py`, `engine/`, `tests/`, `scripts/` or a module self-test (`uv run --no-project python devtools/checkdump.py > tests/baseline/checks.json`, then `devtools/checkdump.py --check` must exit 0) and runs `devtools/docsizes.py --write`. A checker in fix mode that adds or removes checks regenerates the baseline again in its last commit. The ledger row stays with the merger.
    - **Two or more open units:** PRs do not edit the changelog or the ledger. A unit that changes engine check counts (it touched `bench_fit.py`, `engine/`, `tests/`, `scripts/` or a module self-test) carries the regenerated baseline in its own PR, as its last commit or a data-only commit by the merger before merge, one such unit at a time, because CI's `checkdump --check` needs the exact counts. At the end of the build the integrator opens one wrap-up PR with every merged unit's changelog line and ledger row not already on `develop`, and `devtools/docsizes.py --write`. The wrap-up PR is data only: green CI is its check, and the integrator may merge it (`docs/developing.md`, "Merging a pull request").
7. **Releases:** the user runs and pulls the run folder; `main` gets a PR from `develop`, `VERSION` and a tag, never while a PR is labelled `post-check` (`docs/developing.md`, "Releases and run folders").
8. **Work items are GitHub issues** (public repo), labelled `waiting`, `build` (approved) or `finding`. A fault found checking a PR is fixed in that PR and recorded in its comments; an issue is only for work outside the PR's scope, a fault you defer, or a post-merge finding. **No agent opens an issue without the owner's yes.** Propose the issue (title, label, one line) to the owner, or in your report to whoever started you, and open it only after the owner agrees. This overrides every "opens an issue" elsewhere in this file, `docs/developing.md` and the lean-build skill. A PR says `Fixes #N`. Briefs live in git-ignored `plans/briefs/`. Sensitive work is not an issue, and a sensitive finding is not a PR comment: rule 8.15.
9. **First line of every PR:** `Brief: plans/briefs/<id>-<short-name>.md` (repo path, as in `plans/briefs/INDEX.md`; a brief kept elsewhere in the repo gives that path) or `Brief: none` and why. No line, no merge.
10. One logical change per commit; test content or scoring changes say `[scores change]` in the subject.
11. Every user-visible change has a changelog line in its PR description.
12. Untracked on purpose: `results/`, `models.json`, `models.opt.json`, `.dashboard-auth.json`, `tools/`, `*.bak`.
13. **Hotfix** (skill tier 1): broken now (rule 10.16) or a one- or two-line fix; one or two files; nothing fingerprinted or scored; hard-core code only to unbreak a live run, with a Claude post-check. Labels `hotfix`, `post-check`; the builder may merge at once. If the user asked for the hotfix, the agent may `git pull --ff-only` the run folder, never while a queue imports files. Procedure: `docs/developing.md`, "Hotfix procedure".
14. **PR status is reported as bullets.** Any report on a PR's status, to the owner or to whoever started you (opened, checked, CI, merged, blocked), is a bullet list, one fact per bullet, no prose paragraphs: the PR number and title; its state; the check's verdict and who gave it; CI on the latest head; what is left before merge; what needs the owner. Leave out a bullet that has nothing to say. Everywhere, briefs included, an issue or PR is cited at every mention as its number plus a short plain-English title; put this rule in every subagent brief. Every reply to the owner that refers to a GitHub item (issue, PR, release, commit, workflow run) gives its link at every mention: the first in full, as "PR #333 (Rules: playbook v1.3.0 recorded, rule 10.18): https://github.com/deathbydata/llm-bench/pull/333"; after that, and in tables, the number is the link.
15. **Nothing sensitive goes in a public place.** A public place is anything outsiders can open: an issue, PR, comment, commit message, branch name, changelog, doc, CI log, release or shared page of a public repo. Sensitive means:
    - **A weakness that is not fixed everywhere we run it:** in our code, our setup or someone else's product. That includes a missing security update, and how a sandbox or lock is tested or got around.
    - **The private environment:** host, container and network names, addresses, paths on a machine, run ids, people and customers. Paths inside the repo are fine.
    - **Raw material:** prompts, transcripts, and findings against a target.
    - **Secrets:** keys, passwords, tokens, cookies. These go in no issue, PR, brief, message or report, private ones included; say where a secret is kept, never its value.

    Before you post or push, find out whether the repo is public (`gh repo view --json visibility`) and reread the exact text against this list. Put sensitive work in the private list (rule 10.22). The public item, if one is needed, says what will change, not what is weak, where, or how to use it. A unit that fixes a weakness has a neutral brief name, branch, title and text, and no cloud agent. Its diff and test show the weakness too, so ask the owner before pushing it, and have it ready to go live as soon as it merges. Details follow once the fix is live and the owner says yes. If unsure, keep it private and ask. A weakness in someone else's product goes to the owner, who decides on a private report to its maintainers.

    **After a leak,** tell the owner at once, and not in a public comment. Save a private copy, then propose the removal. Editing leaves the old text in the edit history until someone deletes that revision on GitHub, an issue is deleted only on the owner's yes, and a PR or pushed commit stays reachable, so assume it was read. Replace a leaked secret straight away; removing the text is not enough.

## 9. Cursor agents

1. A cloud agent's brief is pasted into its GitHub issue. Work from it; the PR says `Fixes #N`.

## 10. Lean-build settings

1. **Worktrees:** `c:\Users\slide\dev\llm-bench-wt\<unit>`, branch `unit/<name>`: `git fetch origin`, then `git worktree add -b unit/<name> <path> origin/develop`. Base: `origin/develop`.
2. **Test selector:** `devtools/select_tests.py`, `--run` for lock and timeout (rule 7.10). A test that mattered but was missed gets a rule in `devtools/test_map.json`, in the unit.
3. **Hard core:** section 5 (rule 5.8). **Large files:** section 4.
4. **Run folder:** `c:\Users\slide\dev\llm-bench`. Run owner: the user (rule 1.2).
5. **Ledger:** `devtools/ledger.py budget <kind> <model>` (median tool calls), `add`, `summary`; `devtools/ledger.csv`.
6. **Labels:** issues `waiting`, `build`, `finding` (post-merge faults, repeat CI flakes); PRs `hotfix`, `post-check`.
7. **Once-per-build checks:** skip CI-covered suites when `develop`'s final CI is green; `docs/developing.md`, "Once-per-build checks", lists what stays local.
8. **Shared files:** `devtools/ledger.csv`, `CHANGELOG.md`, `tests/baseline/checks.json`. Only the merger edits them, except that the only open unit writes the last two itself (rule 8.6).
9. **Trailers:** the brief's.
10. **Contracts:** `docs/contracts/`.
11. **Request-layer checklist:** `docs/developing.md`, "Request-layer checklist".
12. (moved: see `docs/developing.md`, "Failure notes")
13. **Release branch:** `main` (rule 8.7).
14. **Hotfix labels:** `hotfix`, `post-check` (rule 8.13); a post-check finding is proposed as a `finding` issue (rule 8.8).
15. **Run folder update:** the run owner pulls; rule 8.13 is the one exception.
16. **"Broken now":** the run queue, the dashboard, a live run.
17. **Gates:** merge 8.5, release 8.7, hotfix 8.13.
18. **Playbook:** agentic-dev-playbook v1.3.0 (tag `v1.3.0`, 6fed527); improvements to the skill, role agents or generic rules go back there as a PR.
19. **Fix in the check:** rule 8.5 (about 60 non-test lines, and its exclusions). Fix mode is the default for every check: a `diff-checker`, or a full check's general-purpose agent, which is told to follow the "Fix mode" section of `.claude/agents/diff-checker.md`. Every check brief names the worktree, the branch, the trailer and the test command the fixes need. A check is read-only only when its brief says "read-only" and why.
20. **Tests per unit and checks:** rule 6.1 overrides the skill's "seen failing first" for every new check: locally only what CI cannot run, one run after the change, failing first only for a bug fix. Diff checks run no deliberate breaks (only a full hard-core check does) and run the local tests once, after their fixes. Shared files: one wrap-up PR per build (rule 8.6). Rules 6.1 and 8.5 also override the skill's check-sizing table (a page or helper unit gets the integrator's diff read, not a `diff-checker`) and the role agents' selector `--run` (run the command the brief names).
21. **Wave build:** the lean-build skill's tier 4 and rule 8.5. The interface file is usually `plans/<feature>-interface.md`; every unit brief points to it and to one common brief for the wave build.
22. **Private list** (rule 8.15): a file in the git-ignored `plans/` folder; the workspace guide names it. An agent that cannot reach it tells the owner instead.
