# Standard for a new test module

A test module is one entry in `MODULES` (`engine/runner.py`). The harness runs it through `run_modules` in that file, records it with `recorder.py`, and merges its returned dict into the result row. Skeleton: `devtools/test_template.py` (`uv run --no-project python devtools/test_template.py` prints PASS). Below, `tmpl` stands for your module name `<m>`.

To start a file and see every registration site, run `uv run --no-project python devtools/new_test_module.py <name>`. That copies the skeleton and prints the checklist. It does not edit the engine. Uploading source through the dashboard stores it as pending; see [Import / scaffold](#5-import--scaffold).

## 1. Logging schema (from recorder.py, as it is)

Who writes what:

| Event | Written by | Fields |
|---|---|---|
| `module_start` | `run_modules` in `engine/runner.py`, from `module_plan` | module, total, unit, bounded, attempt (only when >= 2) |
| `module_end` | `run_modules` | module, status, headline, seconds |
| `request` | `chat()` in `engine/core.py` via `REC.request` | id, module, label, n_messages, new_messages, tools, max_tokens |
| `response` | `chat()` via `REC.response` | id, content, reasoning, tool_calls, finish_reason, prompt_tokens, gen_tokens, pp_tps, tg_tps, wall_s, cached_tokens |
| `problem` | `chat()` on a request error, `run_modules` on error/skip, recorder itself (truncated, empty, invalid_tool_call, canary_followed) | kind, module, label, request, text |
| `score` (module level) | `run_modules`: `detail` = the whole returned dict | module, label (= module name), checks None, detail |
| **`set_label`** | **the test or its wrapper** | next request's label; default is `"<m> <n>"` (`"<m> turn <n>"` for hard and agent only) |
| **`tool_result`** | **the test or its wrapper**, one per tool call | id (= last request id unless `rid=`), name, arguments, result (clipped 4000), result_len, valid, flags, canaries, followed |
| **`score`** (per case) | **the test or its wrapper** | module, label, checks `[{id, name, ok}]`, detail dict |

The first three bold rows are the test's job. Everything else comes free from the harness: never call `module_start`, `module_end`, `request` or `response` from a test. `valid=False` in `tool_result` raises an `invalid_tool_call` problem by itself. Events `hold`, `continue`, `final_missed`, `final_reask`, `end_test` and friends belong to the request layer (`engine/request.py`); a test does not emit them.

Required from every test:
- A plan: add the module to `module_plan` in `engine/runner.py` so `module_start` carries `total, unit, bounded`. `bounded=False` means total is only a turn cap. The live tile counts the module's requests against it.
- `REC.set_label(...)` before each request whose label should say more than `"<m> <n>"`: the turn, the case id, or `"final"` for a forced final.
- `REC.tool_result(...)` for every tool call the test executes (also invalid ones), right after the reply that made the call, so `id` is that reply's request id. Pass `valid`, and `flags`/`canaries`/`followed` if the scenario has them.
- `REC.score(module, label, checks=...)` per case when the test has cases (tools, code, cap do), so the monitor shows which case failed and why. `checks[].ok` is a bool; `id` is short and stable.

Optional: `detail` on a score (expected vs found, per finding); `REC.problem(kind, text)` for a failure the request layer cannot see (answer not parseable, scoring error). Request errors already produce a problem.

## 2. Row fields

All keys start `<m>_`. Use these names so dashboards and the end-test code find them:
`<m>_score` (+ `<m>_total`), `<m>_s` (seconds; held time is subtracted from `<m>_s` fields named in `HOLD_SECS` in `engine/request.py`, only for the listed modules), `<m>_turns`, `<m>_calls`, `<m>_invalid`, `<m>_calls_truncated` (tool-call replies cut at max_tokens), `<m>_max_turns`, `<m>_forced_final` (bool: the turn cap hit and the forced answer was given), `<m>_finished` (bool: a final answer exists), `<m>_answer` (clipped text), `<m>_partial` and `<m>_partial_error` (a request error mid-run: keep and score what was done).

Status (decided by `run_modules`, not the test): `ok`; `error: <text>` when the function raises, or when the returned dict holds `hard_error`, `scan_error`, `scanplus_error`, `juice_error` (a new `<m>_error` key needs its own `elif` in `run_modules`; simplest is to raise); `skipped by user`; `force-ended by user`. Return `<m>_error` or raise only for a run that produced no usable result; use `<m>_partial` otherwise.

Saved in `HIST_COLS` (`engine/results.py`): every row key you want in history.csv must be listed (an unlisted key is dropped). Missing columns are not migrated by hand, the header is.

## 3. Adding a test, in order

1. `<m>_test.py` in the repo root, copied from `devtools/test_template.py` (or `devtools/new_test_module.py <m>`). The module takes `chat` and `msg_of` as arguments when the harness imports it (scan, scanplus, juiceshop, cap, reasonloop). Call the handed-in `chat(messages, max_tokens, tools=None, cache_prompt=False)` and nothing else for model requests: recording, thinking budget, continuation and the forced-final re-ask all happen inside `chat` (`engine/core.py`) and `http` (`engine/request.py`).
2. Tool loop, when the module has tools: loop to a turn cap; append the assistant message; execute each call; record it from the wrapper; append the `tool` message. At the cap send one last request without tools and label it `"<m> final"`.
3. Wrapper in `engine/runner.py` (a function like `run_scanplus`, `run_juiceshop` or `run_reasonloop`): `lchat` sets the label then calls `chat`; emit `REC.score` per case. The wrapper is not in `FP_FILES`, so a label change does not change the module fingerprint.
4. Register:
   - `engine/runner.py`: import, `MODULES`, `MODULE_DESC`, `ALIASES` (the `code` alias is the code-review group), `module_plan`, `headline`, `_module_table`;
   - `engine/fingerprints.py`: `FP_FILES` and `_fp_objects` (`[]` when `chat` is handed in);
   - `engine/results.py`: `HIST_COLS`, including `<m>_force_ended` and the one-shot `<m>_ended_by_user`, `<m>_ended_at`, `<m>_cases_planned` columns;
   - `engine/request.py`: `ENDTEST_ONESHOT` when each case is its own request;
   - `dashboard.py`: `MODULE_LABELS`, `MODULE_ORDER`, the `_K` rows, the per-module time row;
   - `devtools/test_map.json`: map the new file to a self-test command;
   - `engine/cli.py`: a `--selftest-<m>` flag when the module has its own offline self-test.
5. Fingerprints: `module_fp` hashes `_fp_objects` and the bytes of `FP_FILES`. Do not hash `viz.py` or the wrapper. Keep `REC.` calls out of the hashed module file.
6. Self-test: fake `chat`, real `recorder.Recorder` in a temp folder (never under `results/`). Run it with no model and no ports.

## 4. Reviewer checklist

- [ ] No model run, no port, nothing written under `results/`; self-test prints PASS.
- [ ] Module file does not import bench_fit or recorder; no `REC.` calls in a hashed file.
- [ ] All model requests go through the handed-in `chat`.
- [ ] `module_plan` entry with sensible `total, unit, bounded`.
- [ ] Every request label says what it is; per-case `score` events have `checks`.
- [ ] Row keys start with `<m>_` and the scalars are in `HIST_COLS`.
- [ ] Registered in runner, fingerprints, results, dashboard labels and order, and test_map.json.
- [ ] Editing a scoring constant changes `module_fp`; editing the wrapper does not.
- [ ] Skip, End test and Force end are not caught (`except Exception` only, never `except BaseException`).

## 5. Import / scaffold

`devtools/new_test_module.py` is stdlib only:

```
uv run --no-project python devtools/new_test_module.py <name> [--dir DIR] [--print-only]
uv run --no-project python devtools/new_test_module.py --selftest
```

It copies the skeleton to `<name>_test.py` and prints the registration checklist above. It does not patch the engine.

The dashboard upload API stores a package and does not register it in the running process (a live queue keeps importing the harness it started with):

- `GET /api/modules` and `GET /api/modules/<name>` list what is on disk. `status` is `pending`, `registered` is false.
- `POST /api/control/modules/save` with `{"name", "source", "data"?}` writes `<uploaded_modules>/<name>/<name>_test.py` and an optional data file. `source` must be valid Python, at most 256 KiB. Built-in module names are refused. A later save of the same uploaded name replaces it.
- `POST /api/control/modules/delete` with `{"name"}` moves that package to `uploaded_modules/.trash`.

Both posts are gated like the other control routes (loopback, `--control`, the startup token). Nothing is executed on upload. Wiring the package into `MODULES` is the checklist, done in a later process.
