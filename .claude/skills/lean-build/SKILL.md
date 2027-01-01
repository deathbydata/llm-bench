---
name: lean-build
description: A lean build loop for any project that uses subagents - four tiers (hotfix, lean build, full build with a feature lead, wave build), thin six-part briefs, checks sized to risk, once-per-build work at the end, and a cost record for every unit. Reads the project's names and commands from the "Lean-build settings" section of AGENTS.md.
---
# Lean build

The integrator writes briefs, not code, and reads only reports. **First read the project's Lean-build settings in AGENTS.md** and use the names, paths, commands and labels it gives: the worktree root, the test selector, the hard-core list, the run folder and run owner, the ledger command, the labels, the once-per-build checks, the shared files only the merger edits, and the trailers. AGENTS.md also holds the standing rules, the large-file list, the hard core and the machine rules. Below, "settings" means that section.

## Four tiers

| Tier | Use when | Who |
|---|---|---|
| 1. Hotfix | Something is broken now (the project's "broken now" examples, in the settings), or the fix is a line or two. | One builder; merges first, checked after. |
| 2. Lean build (the default) | Everything else that is one small unit or a few independent ones. | Flat: one thin builder per unit, briefed directly. |
| 3. Full build | A feature with a hard core and more than one layer. | A feature lead, who builds the core and briefs thin builders for the rest. |
| 4. Wave build | One feature whose parts can own separate files (four or more parts). No hard core. | The integrator writes the interface, then briefs builders wave by wave. |

Take the cheapest tier that fits. A small mechanical change needs no agent at all.

### Tier 1: hotfix

A hotfix is a lean build that merges first and is checked after.

- **Branch:** a unit branch from the base branch after a fetch, in a worktree (settings: worktree root and naming).
- **Tests:** run only the test the selector names (settings: test selector). Nothing else.
- **Push and PR:** push, and open a PR with the hotfix and post-check labels (settings: labels).
- **Merge:** the builder may merge it straight away. This is the one exception to the merge gate in AGENTS.md.
- **Pull:** the run owner pulls the run folder (settings). When the user asked for the hotfix themselves, the agent may update the run folder only as the settings' run-folder update entry allows.
- **Limits:** one or two files; no change to anything fingerprinted or scored; hard-core code only to unbreak a live run, and that one needs a Claude post-check.
- **Check after the merge:** the next check sized to risk, at any tier, reviews every merged PR still carrying the post-check label and removes the label once it is cleared. A finding opens an issue with the finding label. The base branch does not go to the release branch (settings) while any PR carries the post-check label.

### Tier 2: lean build

The loop below, flat: one thin builder briefed directly per unit. Units that share no file run side by side; tell each which files the other is changing.

### Tier 3: full build

The loop below with a feature lead. Skip the lead when the feature is one small unit with no hard core, or when everything sits in one file.

### Tier 4: wave build

The loop below, run in waves, for one feature whose parts can own separate files.

1. **Interface first.** Before any code, the integrator writes one short file of the names and shapes every part uses: data fields, exported functions, mount signatures, and who owns which existing file. Units build against the file, not against each other's code. Only the integrator changes it.
2. **Wave 0: what everything shares.** The data and state units, usually two, side by side.
3. **Wave 1: every part that owns its own files, all at once.** Model by difficulty: the larger model on the one difficult or shared file, the middle model on parts that edit existing code, the cheap fast model on new stand-alone parts.
4. **Wave 2: one wire-up.** It mounts the parts, fixes the seams, adds CI lines and docs, and runs the one end-to-end test. Seams are limited to about 60 non-test lines; over that, it stops and the interface gets fixed.
5. **One shared common brief** (setup, do-nots, test and report rules) plus a short brief per unit.

**Use it** for a feature with four or more parts, most of them new files or files only one part touches, and a look or behaviour already agreed (a mock-up or a contract).

**Do not use it** for hard-core work (the settings point to the list), a change mostly inside one file, or a design that is still open, because the interface file freezes it.

**CI in a wave build.** CI is taken later and runs once per wave, not once per unit. The project's merge gate says exactly how.

- A unit that only adds files nothing loads yet merges into the wave branch on its check alone.
- The units of one wave, which share no files, are merged into one wave branch and CI runs once on the combined result; that PR goes into the base branch.
- A red run is traced to its unit by the failing test's file and fixed there.
- A re-run on the current base branch is needed only when files overlap with what merged in between.
- Each unit still gets its check, sized to risk, before it joins the wave branch. The integrator merges the wave PR after green CI.

## The loop (tiers 2 and 3)

1. **Find what the change touches.** Read only the item's own section of the request or spec. `grep -n` for the symbols to get files and line ranges; count lines if a file is unfamiliar. Run the test selector over the files you expect to change and keep its output.
2. **Decide the tier, and split by layer.** Do not split where the parts share one file.
3. **Budget each unit from the ledger** (settings: ledger command). Put the median tool calls in the brief.
4. **Write each brief thin** (the six parts below) and launch it. Agent definitions in `.claude/agents/` (thin-builder, feature-lead, diff-checker) load only in a session started inside the repo after they exist. In any other session, launch a general-purpose agent on the right model and make the first line of its brief "First read `.claude/agents/<role>.md` and follow it."
5. **Check, sized to risk** (table below). Where the settings allow it, the checker fixes small local faults itself in the same PR (fix in the check, below), and you read those fix commits before merging. Fix anything else with a fresh thin unit, tests first. Faults are fixed inside the build; they do not become backlog.
6. **Record after every unit:** put the model, tokens and tool calls from the unit's finish notice (not from its report) under "Cost:" in the unit's PR description, with one line on why if it ran over. Who edits the shared files is set by the settings (shared files only the merger edits), and the brief says which case applies. A sole open unit writes its own changelog line and baseline, and the merger adds only the ledger row. With two or more units open, the merger adds the ledger row, the changelog line and any regenerated baseline as one follow-up commit on the PR branch, as AGENTS.md says.
7. **Once per build, at the end:** the once-per-build checks (settings), then the ledger summary against the last build.
8. **Report a PR's status as bullets,** never as prose: one fact per bullet (the PR and its title, its state, the check's verdict, CI on the latest head, what is left, what needs the owner). This holds for every status report, mid-build or final, by the integrator or by an agent in its report.

Between builds, write a short state file (what is live, what is built and waiting, what is decided, how to work) and start the next build in a fresh session that reads it. A long session carries its whole history on every turn.

## The six-part brief

A brief has six parts and nothing else. If a part would be long, the unit is too big: split it.

1. **Setup.** One line: "First read `.claude/agents/<role>.md` and follow it. Units like this usually take about N tool calls. Going over is fine for reading the code you change and for running the named tests. Past 2N, stop and report why." The worktree (settings: worktree root and naming), the head commit to confirm, the commit trailer (settings: trailers), and "push only your own unit branch and open a PR into the base branch, never switch branch, no stash or reset, never touch the run folder". Cite issues and PRs, at every mention, as number plus a short title. If the repo is public, add: "nothing sensitive in the PR, commits or comments (AGENTS.md rule 8.15)"; if the unit fixes a weakness, give the neutral title and text to use.
2. **The change.** What to build, with each file and the line range to read. Name the existing pattern to copy and where it is.
3. **Do not.** No whole large files (name them), no reference docs, no screenshots, no full self-tests, no browser checks, no tidying, and the files another unit or session is changing right now.
4. **Tests.** The exact command from the selector. Each new behaviour gets a self-test check seen failing first. The lock rule: wait and retry if held, never remove a lock you did not make.
5. **Docs.** The changelog line goes in the PR description under "Changelog:". The settings decide whether the unit also edits the shared files: a sole open unit writes the changelog line and baseline itself, otherwise it does not. Say which case applies. Otherwise change-note lines only, or "return three sentences in your report".
6. **Report.** Under 15 lines: what changed with file and line, tests with counts, what was not done.

Example (from llm-bench), cut down:

```markdown
First read `.claude/agents/thin-builder.md` and follow it. Units like this usually take about 20 tool calls. Going over is fine for reading the code you change and for running the named tests. Past 40, stop and report why.

## 1. Setup
- Work in the worktree c:\Users\slide\dev\llm-bench-wt\runs-time (branch unit/runs-time, from origin/develop). Commit there, push the branch, open a PR into develop.

## 2. The change: elapsed time column on the Runs page
- `dashboard/pages/runs.js`: grep for `Total %`, read 15 lines either side only.
  Add a "Time" column straight after it showing `run_s` as m:ss or h:mm:ss; blank when missing; sortable like its neighbours.
- Copy the pattern of the `Total %` column in the same file.

## 3. Do not
Read `dashboard.py` or `app.js` whole, touch any .py file, write README.md, run the dashboard self-test, open a browser or an image.
`dashboard/pages/compare*.js` are being changed by another unit.

## 4. Tests
None exist for pages. Check the file still parses: `uv run --no-project python devtools/select_tests.py --run dashboard/pages/runs.js`

## 5. Docs
Return one change-note sentence in your report.

## 6. Report, under 15 lines
What changed (file and line); the check you ran; what you could not do.
```

## Project-specific checklists

If the settings list a standing checklist for a kind of unit (for example one for a risky layer), put it in part 2 of the brief of every such unit, fix units included, and have the unit's self-test cover each item.

## Work shared with another session

- The interface is one short file in the project's contracts folder (settings), written before either side builds and edited by whichever side changes it. Messages between sessions point at the file; they do not carry the contract.
- A request that needs only the other session's files goes to that session from the user directly, not through this one.
- One build at a time in a file. Two builders in one file at once save wall time and cost a careful merge and a second self-test run.
- To pause a builder, let it finish its current step and commit, then stop. A builder stopped mid-step is rebuilt by a fresh one that re-reads everything.

## Checks sized to risk

Every unit that changes behaviour gets a check by an agent that did not write it.

| The unit touched | Check |
|---|---|
| The hard core (the settings point to the list) | A full independent check that runs things: the diff, the intended behaviour, a list of pointed questions, the selected self-tests, and two deliberate breaks to prove a self-test fails each time. Larger model, general-purpose agent. |
| Page behaviour, a small action, a helper outside the hard core | A `diff-checker`: four to six pointed questions, a stated tool-call budget, git and grep only for the check; then it fixes its small local faults (fix in the check), unless the brief says read-only and why. |
| Text, docs, a self-test only | None. |
| A merged hotfix | The post-check: a diff read, or the full check for hard-core code. Sized the same way. |

- The checker never sees the builder's report. It gets the diff or the file ranges, the intended behaviour in a few lines, and the questions.
- Write the questions yourself and make them pointed. "Can a request without the token reach this handler?" finds more than "review this change".
- A second look only when the fix adds logic, and then the diff only. The integrator reading a 50-line fix diff is often enough.
- **Fix in the check (the default).** Every check brief is in fix mode and names the worktree, the branch, the trailer and the test command; a read-only check needs "read-only" and the reason in its brief. A fresh fix builder and a re-check each pay to load the same code again. So, within the project's limits (settings), the checker fixes the should-fix faults and nits it found: local faults, a small total size, no redesign, nothing in the areas the project excludes. One commit per fix, with a self-test that fails without it where a test can cover it; then the checker re-runs its tests (and its deliberate breaks, for a full check). The integrator reads the fix commits' diff before merging: that read checks the fixes; the original check covers the rest. A blocker, a design fault, or anything over the limits goes to a fresh unit and a fresh check. The checker's cost stays on its ledger row, noting how many faults it fixed.
- The independent check always belongs to an agent that did not build the unit, and it is the same check the merge gate in AGENTS.md asks for, not an extra one. A lead checking its own subagents is not independent.

## What still goes wrong

| What happened | Rule |
|---|---|
| A fix told to change "the clock call" changed two other timers too. | Name the one line to change. Read every fix diff yourself. |
| A subagent found the test lock held, ran anyway, then removed the other unit's lock. | Every brief says: wait and retry; never remove a lock you did not make. |
| A new check could not be shown failing first because it did not run against the old code. | The full check does two deliberate breaks instead. |
| A wrap-up unit briefed from memory wrote wrong facts into the docs. | Give the wrap-up the real facts, and search for stale statements. |
| A test run hung for hours and held the lock. | Every test command runs under a hard timeout (the selector's run mode). |
| A builder was resumed with additions and replayed its whole context each time. | A running agent is never given an addition. |
| A lead that reads all its subagents' work becomes the large agent again. | A lead reads reports only, and its report carries a cost table. |
| An agent's own count of its tool calls was lower than the harness's. | Take the figures from the finish notice. |
| A fix round's faults came from a brief that only listed the findings. | Give a fix unit the project's checklist too; then read the fix diff yourself. |
| A contract between two sessions took four rounds of long messages and then lived only in chat. | Write it to the contracts folder first. |
| Checks were briefed read-only by habit, so each small fault cost a separate fix unit that loaded the code again. | Fix mode is the default; read-only must be stated with a reason. |

## Using this skill in another project

Copy this folder (`.claude/skills/lean-build/`) into the project, and optionally `.claude/agents/` (three role files that name AGENTS.md sections; adjust them). Then add one section to the project's AGENTS.md, "Lean-build settings", that provides:

- worktree root and naming, and the base branch;
- the test selector command, how to run it under a lock, and the shared test lock rule;
- a pointer to the hard-core list (and the large-file list);
- the run folder and the run owner's role;
- the ledger commands (budget, add, summary);
- the issue and PR labels (the hotfix, post-check and finding labels included), and the release branch;
- how the run folder is updated, and what counts as "broken now";
- the once-per-build checks;
- the shared files only the merger edits;
- the commit and PR trailers;
- optional: the contracts folder and any standing checklist for a risky layer;
- optional: the fix-in-check limits (how much a checker may fix itself, and the areas it may not touch).

The project's AGENTS.md also needs a merge gate, with the hotfix exception, and a release gate on the post-check label. The settings name which rules they are. It also needs the rule that PR status is reported as bullets.
