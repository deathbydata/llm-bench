# Contract: global thinking budget

Between the harness (`bench_fit.py`, `tune.py`) and the dashboard. Proposed 2026-12-01 by the dashboard session; the harness-side points marked **(harness to confirm)** are the harness owner's to decide. Whoever changes a side edits this file.

## What the user asked for

On 2026-12-01 the user found that thinking is cut at the budget in about 14% of replies with reasoning (44% in sqli) and decided:

- the thinking budget becomes a **global parameter that can be switched on and off, like every other global parameter**, set on the Settings page;
- its value is **8192** tokens;
- it is **reflected in the launch screens** (Launch page, Query builder);
- it applies **now**: to every run that starts after it lands, including items already waiting in the queue.

## Settings file

Two new keys in `settings.json` (written only by the dashboard, read by the harness at the start of every run; missing file, missing key or bad value = the default):

| Key | Type | Default | Meaning |
|---|---|---|---|
| `reasoning_budget_global` | bool | `true` | On: the global value below replaces every model entry's own `--reasoning-budget`. Off: each entry's own args apply, as before this contract. |
| `reasoning_budget` | int, -1 or 0..32768 | `8192` | Tokens of thinking allowed per reply. `-1` = no limit. `0` = thinking off. Passed to llama-server as `--reasoning-budget <n>`. |

## Harness behaviour **(harness to confirm)**

- When `reasoning_budget_global` is on, the server args for a local model are built with the entry's `--reasoning-budget <x>` replaced by the global value (added if the entry has none). An entry's `--reasoning-budget-message`, `--reasoning on` and chat template args are left alone.
- An entry can opt out with a new optional entry field `reasoning_budget_pin: true`: the entry's own value is used even when the global is on. This keeps the budget experiments (`stagai-rb512`, `stagai-rb2048`, `stagai-opt-rb2048`) meaningful. The dashboard session sets the field on those entries and adds it to the config editor.
- Per run override on the command line: `--reasoning-budget-run <n|entry>`: a number uses that budget for this run only; `entry` uses each entry's own value. It beats the settings file.
- Remote endpoints: no effect (no llama-server is started).
- `config_fp` already covers the server args, so a different budget is a different configuration with no extra rule. Nothing else may change: a run with the global off and no flag is identical to today (requests, row, events, fingerprints).
- `tune.py`: its `reasoning` parameter search sets the budget itself and must not be overridden by the global.
- Forks: a fork replays with its parent's recorded server args, not the current setting.
- Row and recording, so the value is never hidden: row field `reasoning_budget` (the effective int) and `reasoning_budget_source` (`"global"`, `"entry"`, `"run"`); `run_start.settings` gains both.

## Dashboard side

- Settings page: both keys from the schema table, group "Test behaviour". Saves from this PC only, as for every setting.
- Launch page and Query builder: show the thinking budget a run will use and where it comes from ("8192, global setting"), with a per-run control (global / entry's own / a number) that adds `--reasoning-budget-run`. `--reasoning-budget-run` is added to the dashboard's allowed launch flags when the harness says the flag is merged.
- `/api/control/info`: each model's entry carries its own budget, the pin, and the effective budget under the current settings.
- Runs, run detail: show `reasoning_budget` and its source; a quiet tag when the source is not the global.

## Interaction to settle **(harness to confirm)**

A larger budget means more replies reach a test's own reply token limit while still thinking. The 300-token `gen` test already returns no visible answer for 123 of 134 thinking replies. Whether continuation (`continue`) picks those up, and whether `gen` should be left as a pure speed test, is the harness owner's call with the user.
