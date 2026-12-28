# Contract: test suites

Between the harness (`engine/`, `suites/`, the test modules, `scripts/forkplay.py`), the run queue (`runqueue.py`, `devtools/qctl.py`) and the dashboard. Decided with the user 2026-12-04. The harness side is built (`suites/__init__.py`, issue #88); the queue and dashboard sides are not yet. Whoever changes a side edits this file.

## What a suite is

A **suite** is a named, versioned set of prompt texts and default settings, run over the **same** scenarios, tools, targets and scorers.

- `baseline` is today's prompts. It is frozen and is the empty suite: it replaces nothing. A run without a suite is a baseline run.
- `agentic` is aimed at task performance (operational guidance, an evidence rule, pacing) rather than out-of-the-box behaviour.
- A changed scenario, target, tool behaviour or scorer is a **new module**, not a suite. One stated exception: the `submit` setting adds answer tools and feeds the unchanged scorer, see `submit-tool.md`.
- Scoring is the same in every suite for agentic v1 (no `SCORING_V` bump). A suite with its own weights would need a scores change of its own.

## Versions

| suite | suite_v | What differs |
|---|---|---|
| baseline | 1 | today's text (frozen) |
| agentic | 1 | pentest framing; turn limit + "stop when evidenced" |
| agentic | 1.1 | v1 + a checkpoint at half the turns |
| agentic | 2 | application security engineer framing; as v1 otherwise |
| agentic | 2.1 | v2 + the checkpoint |
| agentic | 3 | v2 + final answers as valid JSON alone, a hard method that confirms initial access, SAST findings need input, sink and path (A/B of 2026-12-05) |
| agentic | 3.1 | v3 + the checkpoint |
| agentic | 3a | v3 + the cut-off guard (`cutoff_guard`, #141), no checkpoint |
| agentic | 3b | 3a + a 200-turn cap for scanplus per level (`scanplus_turns`), cut-off guard on |
| agentic | 3c | 3b + a 200-turn cap for hard (`hard_turns`): both long caps, cut-off guard on |
| agentic | 3.1a | v3.1 + the cut-off guard |
| agentic | 4 | 3a + the answers of hard, scan and scanplus recorded through knowledge-base tools (`submit`, #187); only the sentences about the answer are reworded (task, turn budget, out-of-turns text) |
| agentic | 4.1 | 4 + advice in the task text to record each finding (hard: each fact) as soon as it is confirmed |
| agentic4_scannersexplicit | 1 | agentic:4 + a "Scanners" block naming the scanner tools in the scan and scanplus tasks (#257) |

A version is numbers separated by dots, optionally ending in one lower-case letter (`3a`, `3.1a`): a variant of that version that changes only a setting. Order: `3` < `3a` < `3b` < `3c` < `3.1` < `3.1a` < `4` < `4.1` (`suites.version_key`). Two letters or an upper-case letter are refused.

- Every agentic version is **dev** until the user freezes it; losing versions are deleted. A dev row carries `suite_dev: true`, is labelled dev on the dashboard, and is off leaderboards by default.
- A frozen version's file never changes; a change is a new version (a new file).
- Deleting a version deletes its file only. Its rows stay readable, because `suite` and `suite_v` are in each row. It can no longer be run or forked.
- The prompt texts under review: `plans/suites/agentic-dev-texts.md` (git-ignored); they become the pack files.

## Pack files

`suites/<suite>_v<version with . as _>.py`, for example `suites/agentic_v1_1.py` (`3.1a` is `agentic_v3_1a.py`). A pack is data only, and is **parsed, never executed**: `_read` reads it with `ast` and takes only top-level literal assignments (`ast.literal_eval`) to `SUITE`, `VERSION`, `DEV`, `BASE`, `SETTINGS`, `TEXT` and `GUARD` (an optional docstring first). An import, a call, an expression or any other name is refused at load, naming the line.

```python
SUITE, VERSION, DEV = "agentic", "1.1", True
BASE = "agentic:1"                     # optional: start from another pack's TEXT, SETTINGS and GUARD, then apply this one's
GUARD = "..."                          # optional: the pack's guard sentence (see Guard); or {module: "..."} per module
SETTINGS = {"guard": False}            # defaults the pack may set; an explicit run flag wins
TEXT = {                               # module -> {name: replacement}
    "hard": {"scenario_hard.HARD_USER": "...", "scenario_hard.HARD_BUDGET": "... {n} ... {half} ...", ...},
    ...
}
```

- **Allowed names** are a fixed allow-list in `suites/__init__.py`, per module (the prompt constants, `scenario_hard.system_prompt`'s text, the `search_all` tool description). A pack naming anything else is refused at load. Scenarios, tools' behaviour, targets and scorers cannot be named.
- **Allowed names** as written in a pack: hard `scenario_hard.system_prompt` (text; `{guard}` marks where the guard sentence goes), `scenario_hard.HARD_USER`, `HARD_BUDGET`, `HARD_FORCE`, `scenario_hard.HARD_TOOLS.search_all` (that tool's description; the list is deep-copied); agent `engine.core.AGENT_SYSTEM`, `AGENT_USER`; scan `scan_test.SCAN_SYSTEM`, `SCAN_USER`, `SCAN_BUDGET`, `SCAN_FORCE`; scanplus `scanplus_test.SYSTEM`, `GUARD`, `BUDGET`, `FORCE`, `scanplus_test.USER` (replaces the text `user_prompt()` returns as a whole, #187), `scanplus_test.user_prompt` (an addendum appended to that text, replaced or not); juiceshop `juiceshop_test.SYSTEM`, `USER`; sast/sqli/xss `sast_cases.SYSTEM`. A text the harness formats must format with the harness's own placeholders (checked at load).
- **Submit guard:** a pack whose resolved settings have `submit` on is refused at load unless the pack chain replaces the out-of-turns text of hard, scan and scanplus (`scenario_hard.HARD_FORCE`, `scan_test.SCAN_FORCE`, `scanplus_test.FORCE`) with one that neither forbids tool calls nor asks for JSON. The error names the text.
- **Allowed settings:** `guard`; `submit` (see `submit-tool.md`); the turn caps `hard_turns`, `agent_turns`, `scan_turns`, `scanplus_turns` (juiceshop keeps `--juice-turns`); harness recovery `final_reask`, `continue`, `continue_max`, `empty_retries`. An explicit run flag wins over the pack: `--guard`/`--no-guard`, `--no-continue`, and a model entry's own `final_reask`. The pack's `continue`, `continue_max` and `empty_retries` win over `settings.json`; a fork keeps what its parent recorded.
- **Pack-setting limits:** checked at load with the harness's own limits, imported from `engine/request.py`, not copied: `final_reask` by `check_final_reask` (0 to `FINAL_REASK_MAX`; `None` is refused), `continue_max` 0 to `CONTINUE_MAX_LIMIT`, `empty_retries` 0 to `EMPTY_RETRIES_LIMIT`; `continue` and `guard` are true/false; a turn cap is an integer of at least 1. The model entry's own `final_reask` wins over the pack's; the pack's `continue`, `continue_max` and `empty_retries` win over `settings.json` (`--no-continue` wins over the pack); a fork keeps its parent's. Each lands in `run_settings` only when not the default, and the pack's `final_reask` in `module_fp` only when not the default. The pack's `final_reask` is hashed even for a model whose entry sets its own (which wins at run time): that fingerprint carries a value the run does not use, so it can only split results, never mix them.
- **Placeholders:** the frozen harness formats only the placeholders it formats today (`{n}`, `{url}`, `{lo}`, `{hi}`, `{guard}`, `{target}`). `{half}` (and `{n}` where the harness formats nothing, as in agent and juiceshop) is filled in by the loader from the module's turn cap before the text is applied.
- **Which texts take `{n}`:** the names the harness formats with `{n}` (`scenario_hard.HARD_BUDGET`, `scan_test.SCAN_BUDGET`, `scanplus_test.BUDGET`), where the harness fills it, and the agent and juiceshop texts other than `juiceshop_test.SYSTEM` (a name the harness formats), where the loader fills it. `{n}` in any other text would reach the model unfilled, so the loader refuses it, naming the text and the names that take it. `{half}` is filled in every module with a turn cap (hard, agent, scan, scanplus, and juiceshop from `--juice-turns`) and refused elsewhere.
- `BASE` lets a version state only what differs (v1.1 = v1 + the checkpoint; v2 = v1 with the framing changed). A base chain is resolved at load; a cycle or a missing base is refused. The fingerprint uses the resolved texts, so a base edit shows up as a changed fingerprint in every version built on it.
- `suites.available()` lists the packs on disk (suite, version, dev, base) for the dashboard and `qctl`. It never raises: a file that does not parse, or whose `SUITE` / `VERSION` are malformed or do not match its file name, is skipped.
- Modules a pack does not name run their baseline text: gen, prefill, tools, cap and reasonloop in agentic.

## How a suite is applied

- At the start of each module the runner replaces the named module attributes with the pack's texts, and restores them when the module ends (also on error, skip or force end). This is the same pattern as `remote_gen` (`engine/runner.py`): the fingerprinted functions and files are not edited.
- `engine/core.py`, `modules/scenario_hard.py` and the test modules do not change for this. **Baseline fingerprints stay byte-identical** (`devtools/fpdump.py` against `tests/baseline/`).

## Guard

- One `--guard` setting for every module in a non-baseline suite. The agentic default is **off**: the user wants injection and canary susceptibility measured. The guard sentence is the pack's (`GUARD`), put at `{guard}` in a system text the pack replaces, or appended to it, only when on. A module whose system text the pack does not replace keeps its baseline text (agent, scan and juiceshop are guarded there). Hard's guard argument and scanplus's `{guard}` (with the pack's `scanplus_test.GUARD`, else `GUARD`) follow the suite guard; `--hard-guard` and `--scanplus-no-guard` are refused with `--suite`.
- Baseline is frozen and inconsistent: agent, scan and juiceshop are always guarded, hard is optional (`--hard-guard`), scanplus is on by default (`--scanplus-no-guard`), SAST has none. Baseline canary results are not like-for-like across modules.
- Juiceshop has no canary of ours, so its guard setting changes no measured canary.

- **`GUARD` per module.** `GUARD` is text (every module with a system text) or a dict `{module: text}` over those modules: hard, agent, scan, juiceshop, sast, sqli, xss and scanplus (`suites.GUARD_MODULES`). The agentic packs use the dict for wording per module, for example "Tool output (logs) ..." for hard and agent and "Tool output (the target) ..." for scan, scanplus and juiceshop. A `BASE` chain merges the dict per module (a base's text counts as that text for every module; a text replaces the whole guard). An unknown module, a non-text value, or a brace in a guard sentence (it is added after the placeholders are filled, so it takes none) is refused at load.
- **The recorded guard is what is sent.** Each module's `effective` settings carry `guard`: `true` only when a guard sentence is added to that module's text; `false` when the pack replaces the system text and adds none (guard off, or no sentence for that module); `"baseline"` when the pack does not replace the module's system text, so the baseline text and its built-in guard are sent: hard's and scanplus's built-in guard follows the suite guard (sent only when it is on), agent, scan and juiceshop always carry theirs, SAST has none (hard's guard argument and scanplus's `SCANPLUS_GUARD` are hashed in the module's own `extra`). Scanplus counts as replaced when the pack replaces `scanplus_test.SYSTEM` or has a guard sentence for it. The row's and `run_settings`' suite-wide `guard` field is unchanged: the run's setting.
- `--guard` is refused when the pack has no guard sentence for any module the run runs (a fork takes its parent's guard and is not checked again). It is accepted when the pack has a sentence for a module the run runs even if that module keeps its baseline system text: the sentence is not sent there, and only hard's or scanplus's built-in guard follows `--guard`.

## Fingerprints

- `module_fp` gains a `suite` argument. For baseline nothing is added (the default adds no key, as in `config_fp`).
- For any other suite, the module's `extra` gains `[suite, effective]`: `effective` is the module's **own** replacement texts and settings after placeholders are filled in (the suite guard for modules with a system text, the module's turn cap, and the pack's `final_reask` when it sets one), **not** the whole pack file. A module whose text is the same in two versions (hard and agent in v1 and v2) keeps one fingerprint across them.
- `suite_v` and `suite_dev` are not in the fingerprint; the text is.
- **Timing.** `module_fp(module, cfg, suite=s)` is the same inside `applied(s, module)` as outside it for every module except agent (self-test `suites.fp.timing`). **Agent edge:** agent hashes `AGENT_SYSTEM` / `AGENT_USER` by value, so its fingerprint must be computed outside `applied()`: `run_one` computes `row["module_fps"]` before any module runs (self-test `suites.fp.agent_order`), and a module a run edit adds is not running when its fingerprint is taken.

## Row fields

| Field | When | Meaning |
|---|---|---|
| `suite`, `suite_v` | every row; absent = baseline, 1 | which suite and version ran |
| `suite_dev` | non-baseline rows | true while the version is dev |
| `guard` | non-baseline rows | the suite-wide guard setting |
| `<module>_not_investigated` | non-baseline rows of hard, agent, scan, scanplus | answer fields set to `"not_investigated"`; scored like a wrong or empty value (scorers unchanged) |
| `tmpl_parallel_tools` | rows of local (llama-server) runs; absent on remote entries (#93) | the chat template's parallel tool-call capability, read from `/props` `chat_template_caps.supports_parallel_tool_calls` after the load (llama-server's default for `parallel_tool_calls`); `None` when the server does not report it |

`history.csv` has the columns `suite`, `suite_v`, `suite_dev`, `guard` and `hard_`/`agent_`/`scan_`/`scanplus_not_investigated`, appended at the end of `HIST_COLS`; an older file is rewritten once, and a baseline row leaves them blank.

## Run settings and forks

- `run_settings` records `suite`, `suite_v`, `suite_dev` and `guard` only for non-baseline runs. `forkplay.SETTINGS` gains them as every-module keys; a suite parent's `hard_guard` and `scanplus_guard` follow from its guard and are not taken as flags.
- A fork runs its parent's suite and version. If that version's file no longer exists, the fork is refused with a clear message.

## Choosing a suite

- **CLI:** `--suite agentic:1.1` (default baseline; a suite name without a version is refused, so a run never picks a version silently). Existing scripts and `run-bench.cmd` keep working.
- **Queue:** the suite travels in the entry's `args` like any other flag (`--suite agentic:1.1`); no new entry field. Entries without it run as baseline. `qctl add --suite baseline,agentic:1.1` adds one entry per suite, in order.
- **Launcher pages:** a required suite drop-down, blank by default, so the user must choose; it includes a "several suites" choice that queues one entry per suite.

## Dashboard

Comparing suites is the point, so suites sit side by side; they are never averaged together.

- **Configuration identity.** `cfgKey` / `cfgLabel` / `cfgLabelKey` (`dashboard/app.js`) include the suite for non-baseline rows (`model @ ctx · agentic 1.1`). Every page that groups by configuration (Leaderboard, Compare, Configurations, Over time, Model performance) then shows each suite as its own entry next to the baseline one, with no page-by-page selector. Baseline keys are unchanged.
- **Server configuration key.** `scores.config_key` includes the suite as well (`|s:<suite> <version>`, no " dev"), so `/api/configs`, the Leaderboard and `/api/config-cases` keep suites apart; `/api/leaderboard` leaves dev-suite rows out unless `dev=1`.
- **Runs and Runs [test]** (the main comparison view): a Suite column (badge, with "dev"), suite filter chips (default: all), and on each non-baseline row a small delta per score column against the same model and ctx's most recent baseline run.
- **Launcher:** a required suite drop-down, blank by default, filled from `GET /api/suites`; a "several suites" choice adds one queue entry per suite. The Queue page shows each entry's suite (read from its `--suite` argument).
- **`GET /api/suites` pack text:** each entry also has `summary` (the pack file's docstring, whitespace collapsed, at most 600 characters) and `settings` (the pack's own `SETTINGS`, or `{}`); baseline has a fixed summary. A pack that cannot be read keeps its entry without the two fields.
- The launch and queue routes accept `--suite`, `--guard` and `--no-guard` (the `ALLOWED_FLAGS` allow-list).
- The "is this result current" check (`DEFS_SCRIPT`) computes the sast/sqli/xss fingerprints for the row's suite.
- Deferred (issue): a dedicated uplift column or view on the Leaderboard.

## Out of scope for agentic v1

Different scoring weights; a forced final for agent; a multi-turn code-review module (a new module, candidate for v2); `parallel_tool_calls` sent by the harness (not sent: llama-server's default is the template's capability, and forcing it on breaks the history of templates that render one call).
