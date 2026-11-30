---
name: lean-build
description: The build loop for llm-bench. Use when building or fixing anything in this repo with subagents - thin six-part briefs, flat or three-tier units, checks sized to risk, once-per-build work at the end, and a ledger row for every unit.
---
# Lean build

The main session writes briefs, not code, and reads only reports. CLAUDE.md holds the standing rules, the large-file list, the hard core and the machine rules; read it first.

## The loop

1. **Find what the change touches.** Read only the item's own section of the request or spec. `grep -n` for the symbols to get files and line ranges; count lines if a file is unfamiliar. Run the selector over the files you expect to change and keep its output: `uv run --no-project python devtools/select_tests.py <files>`.
2. **Decide flat or three-tier, and split by layer.** Flat: one thin builder briefed directly. Three-tier: a feature lead for a feature with a hard core and more than one layer. Skip the lead when the feature is one small unit with no hard core, or when everything sits in one file. Features that share no file run side by side; tell each which files the other is changing. A small mechanical change needs no agent.
3. **Budget each unit from the ledger.** `uv run --no-project python devtools/ledger.py budget <kind> <model>` gives the median tool calls; put that number in the brief.
4. **Write each brief thin** (the six parts below) and launch it. Agent definitions in `.claude/agents/` load only in a session started inside this repo after they exist. In any other session, launch a general-purpose agent on the right model and make the first line of its brief "First read `.claude/agents/<role>.md` and follow it."
5. **Check, sized to risk** (table below). Fix what the check finds with a fresh thin unit, tests first. Faults are fixed inside the build; they do not become backlog.
6. **Record after every unit:** `devtools/ledger.py add` with tokens and tool calls from the unit's finish notice (not from its report), one line on why if it ran over, and a new rule in `devtools/test_map.json` if a test mattered that was not selected.
7. **Once per build, at the end:** see the list below. Then print `devtools/ledger.py summary` against the last build.

Between builds, write a short state file (what is live, what is built and waiting, what is decided, how to work) and start the next build in a fresh session that reads it. A long session carries its whole history on every turn.

## The six-part brief

A brief has six parts and nothing else. If a part would be long, the unit is too big: split it.

1. **Setup.** One line: "First read `.claude/agents/<role>.md` and follow it. Aim to finish in under N tool calls." The worktree (`c:\Users\slide\dev\llm-bench-wt\<unit>`, made by the main session with `git worktree add -b unit/<name> <path> develop`), the head commit to confirm, the commit trailer, and "never push, never switch branch, no stash, never touch the live checkout".
2. **The change.** What to build, with each file and the line range to read. Name the existing pattern to copy and where it is.
3. **Do not.** No whole large files (name them), no README, no screenshots, no full self-tests, no browser checks, no tidying, and the files another unit or session is changing right now.
4. **Tests.** The exact command from the selector. Each new behaviour gets a self-test check seen failing first. The lock rule: wait and retry if held, never remove a lock you did not make.
5. **Docs.** Change-note lines only, or "return three sentences in your report".
6. **Report.** Under 15 lines: what changed with file and line, tests with counts, what was not done.

Example, cut down:

```markdown
First read `.claude/agents/thin-builder.md` and follow it. Aim to finish in under 20 tool calls.

## 1. Setup
- Work in c:\Users\slide\dev\llm-bench. Edit in place; no branch, no commit.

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

## Checks sized to risk

Every unit that changes behaviour gets a check by an agent that did not write it.

| The unit touched | Check |
|---|---|
| The hard core (CLAUDE.md lists it) | A full independent check that runs things: the diff, the intended behaviour, a list of pointed questions, the selected self-tests, and two deliberate breaks to prove a self-test fails each time. Larger model, general-purpose agent. |
| Page behaviour, a small action, a helper outside the hard core | A read-only `diff-checker`: four to six pointed questions, a stated tool-call budget, git and grep only. |
| Text, docs, a self-test only | None. |

- The checker never sees the builder's report. It gets the diff or the file ranges, the intended behaviour in a few lines, and the questions.
- Write the questions yourself and make them pointed. "Can a request without the token reach this handler?" finds more than "review this change".
- A second look only when the fix adds logic, and then the diff only. The main session reading a 50-line fix diff is often enough.
- The independent check always belongs to the main session. A lead checking its own subagents is not independent.

## Once per build, never per unit

- `bench_fit.py --selftest`, `dashboard.py --selftest`, `tune.py --selftest`, `scores.py`, `recorder.py` in full.
- Proof that `config_fp` and `module_fps` are unchanged, or changed only where the build meant them to.
- The browser check of changed pages: one headless Edge instance, temp results, then the real results read-only on a spare port without `--control`.
- One wrap-up unit for README.md, given the real facts in its brief (never from memory), with a search for statements the change makes stale.
- Tell any other session working in the repo what changed and when; restart the dashboard when no dashboard-launched run is active.
- The ledger summary.

## What still goes wrong

| What happened | Rule |
|---|---|
| A fix told to change "the clock call" changed two other timers too. | Name the one line to change. Read every fix diff yourself. |
| A subagent found the test lock held, ran anyway, then removed the other unit's lock. | Every brief says: wait and retry; never remove a lock you did not make. |
| A new check could not be shown failing first because it did not run against the old code. | The full check does two deliberate breaks instead. |
| A wrap-up unit briefed from memory wrote wrong facts into the docs. | Give the wrap-up the real facts, and search for stale statements. |
| A test run hung for hours and held the lock. | Every test command runs under a hard timeout (the selector's `--run`). |
| A builder was resumed with additions and replayed its whole context each time. In this repo one builder was resumed eight times on 2026-11-29/30 and reached 630,000 tokens. | A running agent is never given an addition. |
| A lead that reads all its subagents' work becomes the large agent again. | A lead reads reports only, and its report carries a cost table. |
| An agent's own count of its tool calls was lower than the harness's. | Take the figures from the finish notice. |
