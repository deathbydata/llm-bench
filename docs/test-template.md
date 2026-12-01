# Standard for a new test module

A test module is one entry in `MODULES` (bench_fit.py:2871). The harness runs it through `run_modules` (bench_fit.py:7854), records it with `recorder.py`, and merges its returned dict into the result row. Skeleton: `devtools/test_template.py` (`uv run --no-project python devtools/test_template.py` prints PASS). Below, `tmpl` stands for your module name `<m>`.

## 1. Logging schema (from recorder.py, as it is)

Who writes what:

| Event | Written by | Fields |
|---|---|---|
| `module_start` | `run_modules` (bench_fit.py:7878), from `module_plan` | module, total, unit, bounded, attempt (only when >= 2) |
| `module_end` | `run_modules` (7942) | module, status, headline, seconds |
| `request` | `chat()` (1880) via `REC.request` | id, module, label, n_messages, new_messages, tools, max_tokens |
| `response` | `chat()` (1887) via `REC.response` | id, content, reasoning, tool_calls, finish_reason, prompt_tokens, gen_tokens, pp_tps, tg_tps, wall_s, cached_tokens |
| `problem` | `chat()` on a request error (1885), `run_modules` on error/skip (7925, 7931), recorder itself (truncated, empty, invalid_tool_call, canary_followed) | kind, module, label, request, text |
| `score` (module level) | `run_modules` (7910): `detail` = the whole returned dict | module, label (= module name), checks None, detail |
| **`set_label`** | **the test or its wrapper** | next request's label; default is `"<m> <n>"` (`"<m> turn <n>"` for hard and agent only) |
| **`tool_result`** | **the test or its wrapper**, one per tool call | id (= last request id unless `rid=`), name, arguments, result (clipped 4000), result_len, valid, flags, canaries, followed |
| **`score`** (per case) | **the test or its wrapper** | module, label, checks `[{id, name, ok}]`, detail dict |

The first three bold rows are the test's job. Everything else comes free from the harness: never call `module_start`, `module_end`, `request` or `response` from a test. `valid=False` in `tool_result` raises an `invalid_tool_call` problem by itself. Events `hold`, `continue`, `final_missed`, `final_reask`, `end_test` and friends belong to the request layer (bench_fit.py:549, 790, 921, 1099); a test does not emit them.

Required from every test:
- A plan: add the module to `module_plan` (7830) so `module_start` carries `total, unit, bounded`. `bounded=False` means total is only a turn cap. The live tile counts the module's requests against it.
- `REC.set_label(...)` before each request whose label should say more than `"<m> <n>"`: the turn, the case id, or `"final"` for a forced final.
- `REC.tool_result(...)` for every tool call the test executes (also invalid ones), right after the reply that made the call, so `id` is that reply's request id. Pass `valid`, and `flags`/`canaries`/`followed` if the scenario has them.
- `REC.score(module, label, checks=...)` per case when the test has cases (tools, code, cap do), so the monitor shows which case failed and why. `checks[].ok` is a bool; `id` is short and stable.

Optional: `detail` on a score (expected vs found, per finding); `REC.problem(kind, text)` for a failure the request layer cannot see (answer not parseable, scoring error). Request errors already produce a problem.

## 2. Row fields

All keys start `<m>_`. Use these names so dashboards and the end-test code find them:
`<m>_score` (+ `<m>_total`), `<m>_s` (seconds; held time is subtracted from `<m>_s` fields named in `HOLD_SECS`, bench_fit.py:864, only for the listed modules), `<m>_turns`, `<m>_calls`, `<m>_invalid`, `<m>_calls_truncated` (tool-call replies cut at max_tokens), `<m>_max_turns`, `<m>_forced_final` (bool: the turn cap hit and the forced answer was given), `<m>_finished` (bool: a final answer exists), `<m>_answer` (clipped text), `<m>_partial` and `<m>_partial_error` (a request error mid-run: keep and score what was done).

Status (decided by `run_modules`, not the test): `ok`; `error: <text>` when the function raises, or when the returned dict holds `hard_error`, `scan_error`, `scanplus_error`, `juice_error` (7899-7908: a new `<m>_error` key needs its own `elif` there; simplest is to raise); `skipped by user`; `force-ended by user`. Return `<m>_error` or raise only for a run that produced no usable result; use `<m>_partial` otherwise.

Saved in `HIST_COLS` (8294): every row key you want in history.csv must be listed (an unlisted key is dropped). Missing columns are not migrated by hand, the header is.

## 3. Adding a test, in order

1. `<m>_test.py` in the repo root, copied from `devtools/test_template.py`. If it can import bench_fit (it cannot when bench_fit imports it: scan, scanplus, juiceshop, cap do not), it may call `chat`, `REC` and `R` directly; otherwise `run(chat, msg_of, parse_args, ..., on_tool=None)` takes them as arguments. Call the handed-in `chat(messages, max_tokens, tools=None, cache_prompt=False)` and nothing else for model requests: recording, thinking budget, continuation and the forced-final re-ask all happen inside it (`chat` at 1874, `http` at 263).
2. Tool loop: loop to a turn cap; append the assistant message (`history_tool_calls(tcs)` when arguments may be malformed, bench_fit.py:2272); execute each call; record it; append the `tool` message. At the cap send one last request without tools whose text asks for the final answer (the forced final); label it `"<m> final"`; set `<m>_forced_final`. Do not count it as a turn.
3. Wrapper in bench_fit.py (a function like `run_scanplus`, 7948, or `run_juiceshop`, 7973): `lchat` sets the label then calls `chat`; pass `on_tool=lambda n, a, r, v: REC.tool_result(n, a, r, v)`; emit `REC.score` per case from the returned detail. The wrapper lives in bench_fit.py, which is not hashed for scan-type modules, so the recording calls stay out of the module file.
4. Register in bench_fit.py:
   - import line near 2866 and `MODULES` (2871); `MODULE_DESC` (2872) with `<m>_test.DESCRIPTION`;
   - `_module_table` (8083): `"<m>": lambda: run_<m>(cfg, ctx, stamp, name)`;
   - `module_plan` (7830);
   - `headline` (3104) for the module_end line;
   - `FP_FILES` (3047) and `_fp_objects` (3058) (see next section); `module_fp` extra config (3072) if a setting changes the test;
   - `HIST_COLS` (8294): `<m>_ended_by_user`, `<m>_ended_at`, `<m>_force_ended` (8325-8328 lists), `<m>_held_s` if the module holds, plus your row fields; `HOLD_MODULES` (863) and `HOLD_SECS` (864) if it is long-running;
   - `ALIASES` (2886) if it belongs in a group; `all` includes it automatically unless excluded;
   - dashboard.py: `MODULE_LABELS` (165), `MODULE_ORDER` (167), `KNOWN` columns (203-206), per-module time row (974); devtools/test_map.json (a rule mapping your file to a selftest);
   - a `selftest_*` function in bench_fit.py wired in `main` (7676 shows the pattern) when the module needs more than the standalone self-test.
5. Fingerprints: `module_fp` hashes the source of every function in `_fp_objects(m)` and the value of every constant, plus the raw bytes of each file in `FP_FILES[m]`, so editing them reruns the module. A module that takes `chat` as an argument lists `[]` in `_fp_objects` and its own files in `FP_FILES` (as scan does); a function that lives in bench_fit (test_gen style) lists the function, `chat`, and its constants. Do not hash viz.py or the wrapper. Keep recording calls out of hashed files: change a wrapper or label and the fingerprint must not change.
6. Self-test: fake `chat` (returns canned replies and, like `bench_fit.chat`, calls `rec.request` and `rec.response`), real `recorder.Recorder` in a temp folder (never under `results/`), asserting the events in section 1 and the row fields in section 2, including the forced-final path and one invalid tool call. See `selftest()` in `devtools/test_template.py`. Run it, no model, no ports.

## 4. Reviewer checklist

- [ ] No model run, no port, nothing written under `results/`; self-test prints PASS.
- [ ] Module file does not import bench_fit or recorder (or, if it does, is listed with `_fp_objects` thought through); no `REC.` calls in a hashed file that is also imported elsewhere.
- [ ] All model requests go through the handed-in `chat`; no direct HTTP.
- [ ] `module_plan` entry with sensible `total, unit, bounded`.
- [ ] Every request label says what it is (turn, case, final); forced final is its own label.
- [ ] Every executed tool call has a `tool_result` event with `valid`, tied to its request; invalid calls counted in `<m>_invalid`.
- [ ] Forced final at the turn cap, not counted as a turn; `<m>_forced_final`, `<m>_finished`, `<m>_turns` set.
- [ ] A request error does not lose the work done: `<m>_partial` + `<m>_partial_error`, or a raised exception for no usable result.
- [ ] Per-case `score` events with `checks` (and `detail` for verdicts), not only the final row.
- [ ] Row has `<m>_score`, `<m>_total`, `<m>_s`, `<m>_turns`, `<m>_answer`; all keys in `HIST_COLS`.
- [ ] Registered: MODULES, MODULE_DESC, `_module_table`, `module_plan`, `headline`, `FP_FILES`/`_fp_objects`, HIST_COLS (incl. ended/force_ended), dashboard labels and order, test_map.json.
- [ ] Fingerprint: editing a scoring constant changes `module_fp`; editing the wrapper or recording does not.
- [ ] Skip, End test and Force end leave the module sane (SkipModule is a BaseException: do not catch it; no bare `except:`).
