# Contract: global thinking budget

Between the harness (`bench_fit.py`, `tune.py`) and the dashboard. Proposed 2026-12-01 by the dashboard session; harness side confirmed with the user the same day. Whoever changes a side edits this file.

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

## Harness behaviour (confirmed by the harness session with the user, 2026-12-01)

- **Launch args.** When `reasoning_budget_global` is on, llama-server is started with the entry's `--reasoning-budget <x>` replaced by the global value (added if the entry has none). An entry's `--reasoning-budget-message`, `--reasoning on` and chat template args are left alone.
- **Pin.** An entry with `reasoning_budget_pin: true` keeps its own value even when the global is on.
- **Thinking on top of the reply limit, shrunk to fit the context** (the user's choices, 2026-12-01). A test's reply limit is meant for the answer. When the global is on, every chat request to a local model carries a per-request thinking limit, `reasoning_budget_tokens` (llama-server honours it: probed on 2026-12-01 with Qwen, 200 gave 199 thinking tokens, 1500 gave 1499, 0 gave none), and a raised `max_tokens`:
  - room = context size - estimated prompt tokens - the test's own `max_tokens` - 512;
  - if room >= 1024: thinking limit = min(effective budget, room), and `max_tokens` sent = the test's value + that limit;
  - if room < 1024 (context nearly full): thinking limit = min(effective budget, 1024) and `max_tokens` is the test's own value, which is what every run did before this contract;
  - the effective budget is the global value, or a pinned entry's own; -1 (no limit) counts as 8192 here; 0 means thinking off: nothing is added and the limit sent is 0.
  - Not for `gen` and `prefill` (speed tests that generate a fixed number of tokens), hosted endpoints, tune runs or the replayed requests of a fork.
  - Request layer only: no test fingerprint changes. The request event records `max_tokens_sent` and `reasoning_budget_sent`; `max_tokens` stays the test's own.
- **An entry whose own budget is 0** (thinking switched off, e.g. `qwen36-nothink`) is treated as pinned: the global never switches its thinking on.
- **Not a configuration change** (the user's choice: "its a global system parameter - so config matching shouldnt be affected"). `config_fp` is computed from the entry's own args exactly as before and ignores the global budget, so runs at 1024 and at 8192 share a configuration and a column. The row fields below tell them apart. Consequence: `--rerun never` treats a 1024 row as already run.
- **Global off:** a run is identical to before this contract: launch args, requests, row apart from the two new fields, events, fingerprints.
- **Remote endpoints:** no effect on a hosted one. An entry with `"server": "llama"` (#199) gets the per-request limit and the raised `max_tokens` as a local model; nothing is launched, and its `args` are ignored.
- **`tune.py`:** its `reasoning` search sets the budget itself; the global never overrides a tune run and nothing is added to its `max_tokens`.
- **Forks:** a fork runs with its parent's recorded effective budget and source (`run_start.settings`); a parent recorded before this contract runs with its entry's own value and nothing added to `max_tokens`. The parent's recorded values are used whatever the entry's pin is today.
- **Row and recording:** row fields `reasoning_budget` (the effective int; absent for a hosted endpoint) and `reasoning_budget_source` (`"global"` or `"entry"`; a pinned entry is `"entry"`), also in history.csv; `run_start.settings` carries both; `run_start.server_args` is what was launched.
- **Per-run flag** `--reasoning-budget-run`: not built in the first version.

## Dashboard side

- Settings page: both keys from the schema table, group "Test behaviour". Saves from this PC only, as for every setting.
- Launch page and Query builder: show the thinking budget a run will use and where it comes from ("8192, global setting"), The per-run control waits for `--reasoning-budget-run`, which is not in the first version.
- `/api/control/info`: each model's entry carries its own budget, the pin, and the effective budget under the current settings.
- Runs, run detail: show `reasoning_budget` and its source; a quiet tag when the source is not the global.

## Replies that reach the limit

- With thinking added on top and shrunk to the room left, a reply should not run out of tokens while still thinking. Without the per-request limit it does: in the probe, a server budget of 8192 with a 6,000-token reply limit produced 6,000 tokens of thinking and no answer.
- Continuation still does not continue a reply that has no answer text (thinking only); it continues a cut answer as before.
- `gen` stays a pure speed test: its 300-token limit is unchanged and a thinking model may return no visible answer there. Its score is tokens per second, not the answer.
- Known cost: a model stuck in a repetition loop now runs to the test's limit plus the budget (up to about 11,000 tokens) before it is cut.
