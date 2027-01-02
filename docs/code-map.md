# Code map

Measured at commit `075045b`. Line numbers drift with every edit: use them to pick a range, then confirm with `grep -n` before you read. Counts come from `wc -l`.

Areas are the five from [architecture.md](architecture.md): **engine**, **contract**, **control**, **scoring**, **web**. `contract` has no files yet. The same mapping, with owners, is in `devtools/areas.json`. Docs, tooling and process files sit outside the five areas.

Never read a file over 800 lines whole. Use its section table.

## Top-level scripts and modules

| File | Lines | Area | What it holds |
|---|---|---|---|
| `bench_fit.py` | 114 | engine | entry script; re-exports every engine name |
| `dashboard.py` | 7,069 | web (Control inside) | results views, Control, Auth, HTTP handler, self-tests; see table |
| `runqueue.py` | 1,840 | control | persistent run queue and its runner; see table |
| `alerts.py` | 498 | web | the bell's alerts and updates: triggers, `Store`, `Monitor` ([contracts/alerts.md](contracts/alerts.md)); wired by `alert_monitor` in `dashboard.py`, tested by `tests/alerts_selftest.py` |
| `scores.py` | 899 | scoring | score formulas, ranks, per-case outcomes; see table |
| `scoring.json` | 33 | scoring | score weights (hard core) |
| `lenient.py` | 287 | scoring | lenient second score from a recording |
| `recorder.py` | 488 | engine | live event recorder, JSON Lines in `results/live/` (hard core) |
| `prompttap.py` | 663 | web | logging proxy between a harness and a model endpoint, and its log renderer ([prompttap.md](prompttap.md)) |
| `scripts/forkplay.py` | 455 | engine | fork a run from its recording with an edited system prompt |
| `scripts/tune.py` | 465 | engine | series of short trials to find the best request settings for one model |
| `scripts/rescan.py` | 184 | engine | find new `.gguf` files and add them to the models config |
| `scripts/nl2cmd.py` | 328 | control | plain-English request to `bench_fit` arguments |
| `scripts/qset_import.py` | 478 | engine | import a downloaded question set into `qsets/` |
| `viz.py` | 801 | engine | console board, grids and reporters; display only; see table |
| `modules/cap_test.py` | 145 | engine | cap module: turn-cap adherence (fingerprinted) |
| `modules/juiceshop_test.py` | 648 | engine | juiceshop module: Juice Shop challenges (fingerprinted) |
| `modules/qset_test.py` | 357 | engine | question sets: prompts, scorers, run loop (fingerprinted) |
| `modules/scenario_hard.py` | 1,173 | engine | hard module: incident scenario, logs, tools, tracker; see table (fingerprinted) |
| `modules/sast_cases.py` | 333 | engine | static-code-review sets and their scoring (fingerprinted) |
| `modules/sast_data_general.py` | 1,568 | engine | sast code cases as data; see table (fingerprinted) |
| `modules/sast_data_sqli.py` | 819 | engine | sqli code cases as data (fingerprinted) |
| `modules/sast_data_xss.py` | 723 | engine | xss code cases as data (fingerprinted) |
| `modules/scan_target.py` | 133 | engine | small vulnerable web app for the scan module (fingerprinted) |
| `modules/scan_test.py` | 588 | engine | scan module: tools, scoring (fingerprinted) |
| `modules/scanplus_target.py` | 780 | engine | harder vulnerable lab for scanplus (fingerprinted) |
| `modules/scanplus_test.py` | 1,307 | engine | scanplus module: tools, scoring, board, run; see table (fingerprinted) |
| `agent_monitor/` | 1,250 | web | agent live monitor: prompt stream reader (`core/stream.py`), loopback server (`server/app.py`), start inside the dashboard (`embed.py`), tests (`tests/`), page ([agent-monitor.md](agent-monitor.md)) |
| `models.example.json` | 142 | data | example models config |
| `run-bench.cmd`, `run-dashboard.cmd` | 2 each | process | launchers |

"Fingerprinted" means the bytes feed `config_fp`; any edit is a `[scores change]`.

## engine/

| File | Lines | Area | What it holds |
|---|---|---|---|
| `engine/__init__.py` | 1 | engine | package docstring |
| `engine/state.py` | 147 | engine | the per-run state object (hard core) |
| `engine/core.py` | 763 | engine | frozen core: `chat`, `test_*` drivers, tool schemas, scenarios (byte-frozen) |
| `engine/request.py` | 1,984 | engine | request path and run control; see table |
| `engine/runner.py` | 718 | engine | module selection, `run_one`, `run_modules`, reruns |
| `engine/fingerprints.py` | 220 | engine | module and config fingerprints, skip key |
| `engine/results.py` | 234 | engine | report tables, result file writing, history |
| `engine/locks.py` | 144 | engine | lock file, whole-line append, unique result stamp (two processes, one results folder) |
| `engine/server.py` | 212 | engine | llama-server start, wait, stop (hard core) |
| `engine/cli.py` | 525 | engine | `build_parser`, `main`, `--list-*`, self-test dispatch |

## Section tables for files over 800 lines

### dashboard.py (web; the Control class belongs to control)

| Lines | Block |
|---|---|
| 1-162 | imports, git info, docs list and read, `test_defs` |
| 163-321 | metric registry |
| 322-446 | result row parsing, attempts |
| 447-486 | `Memo` cache |
| 487-1739 | `Results`: listing, snapshot, scores, delete and restore runs (738-922), run stats, config cases, live and tune recordings (1066-1366), hold and end-test (1367-1529), `detail` (1544-1739) |
| 1740-1753 | `QueueHandle` |
| 1754-3144 | `Control` (hard core): queue glue 1780-2051, models and profile 2052-2140, config editor 2141-2411, settings 2412-2513, info 2514-2582, validate and fork 2583-2750, launch and tune 2751-2856, stop and kill 2857-2912, calls 2913-3144 |
| 3145-3202 | `Auth`: sessions, login rate limit |
| 3203-3655 | `make_handler`, handler class `H`: helpers 3210-3304, GET routes `_handle` 3305-3518, `do_GET` 3525, `do_POST` with `/api/control/*` gating 3541-3655 |
| 3656-3713 | `QuietServer`, `check_bind`, `make_server`, `log` |
| 3714-6659 | self-test functions: control 3714, remote control 4084, queue 4249, hold 4592, testcmd 4868, fork 5098, config editor 5317, settings 5635, lan 5840, auth 5922, trash 6093, cache 6262, fill 6399, attempts 6492 |
| 6660-7008 | `selftest()` driver (server, every API route) |
| 7009-7069 | `main` and entry |

### engine/request.py

| Lines | Block |
|---|---|
| 1-83 | imports, `bind_core` |
| 84-280 | `http`, `_http_send`, reasoning-budget helpers, `_rec_request` |
| 281-458 | final re-ask (`_final_*`) |
| 459-555 | `load_settings`, continue and budget setup |
| 556-694 | continue after a cut reply |
| 695-787 | empty-reply retry |
| 788-819 | remote endpoint wait |
| 820-930 | hold between requests (`_hold_*`) |
| 931-1089 | signal files (`_sig_*`, `signal_for`), forced-final notes |
| 1090-1153 | `_SigRecorder` |
| 1154-1339 | end test, force end, kill check |
| 1340-1688 | test commands: retry, goto, add (`_cmd_*`) |
| 1689-1801 | `_http_once`, remote request, errors, abandon |
| 1802-1940 | per-model profile: sampling, system prefix, reasoning (`_profiled`) |
| 1941-1984 | `_ToolTap` |

### Other large Python files

| File | Lines | Block |
|---|---|---|
| `runqueue.py` | 1-85 | docstring, constants |
| | 86-197 | checks and parsing of queue items |
| | 198-322 | Windows process, port and RAM helpers |
| | 323-1005 | `RunQueue` class |
| | 1006-1840 | `selftest` (about 835 lines) |
| `scores.py` | 1-229 | validation, weights, module scores, `score_row` |
| | 230-313 | configuration aggregates |
| | 314-486 | ranks and `leaderboard` |
| | 487-533 | scanplus breakdown |
| | 534-666 | `cases`: per-case outcomes for every module |
| | 667-899 | `selftest` |
| `viz.py` | 40-152 | colour, formatters |
| | 153-264 | hard board |
| | 265-316 | code grids |
| | 317-547 | `NullReporter`, `Reporter` |
| | 548-666 | `demo` |
| | 667-801 | `selftest` |
| `modules/scenario_hard.py` | 54-94 | log rendering |
| | 95-537 | per-host log builders and `build_hard` |
| | 538-662 | tools, `system_prompt`, `HardTools` |
| | 663-1173 | evidence flags, `Tracker`, host naming, remaining helpers |
| `modules/scanplus_test.py` | 98-172 | prompt, scope, `Target`, `raw_request` |
| | 173-365 | `ScanPlusTools` |
| | 366-693 | answer parsing, `score`, `combine` |
| | 694-770 | final board |
| | 771-935 | run loop |
| | 936-962 | reference answers, probes |
| | 963-1307 | self-tests |
| `modules/sast_data_general.py` | 10-1568 | case source text as strings, one block per case: g01 10, g02 78, g03 147, g04 222, g05 290, g06 369, g07 435, g08 513, g09 604, g10 691, rest to end |
| `modules/sast_data_sqli.py` | whole | case source text as strings |

## dashboard/ (web)

Front-end scripts have few lines but very long ones. Grep for the function, read a narrow range.

| File | Lines | What it holds |
|---|---|---|
| `dashboard/index.html` | 48 | page shell |
| `dashboard/app.css` | 632 | dark theme, all styles |
| `dashboard/favicon.svg` | 6 | browser tab icon |
| `dashboard/app.js` | 754 | router, DOM helpers, API, live feed, shared tables |
| `dashboard/pages/board.js` | 108 | Leaderboard |
| `dashboard/pages/builder.js` | 176 | query builder |
| `dashboard/pages/changelog.js` | 55 | Changelog page |
| `dashboard/pages/compare.js` | 241 | Compare shell and filters |
| `dashboard/pages/compare_score.js` | 78 | Compare: Scoreboard tab |
| `dashboard/pages/compare_tests.js` | 72 | Compare: Tests tab |
| `dashboard/pages/compare_trends.js` | 79 | Compare: Trends tab |
| `dashboard/pages/configedit.js` | 418 | Config editor (models.json) |
| `dashboard/pages/configs.js` | 102 | Configurations page |
| `dashboard/pages/detail.js` | 205 | run detail |
| `dashboard/pages/docs.js` | 255 | Docs page, markdown renderer |
| `dashboard/pages/inspect.js` | 182 | request inspector |
| `dashboard/pages/kb.js` | 260 | Knowledge base page: shell, run picker, scrubber, the cursor both views read |
| `dashboard/pages/kb_lanes.js` | 215 | Knowledge base page: Lanes view |
| `dashboard/pages/kb_scope.js` | 213 | Knowledge base page: Scope view |
| `dashboard/pages/launch.js` | 303 | Launch page |
| `dashboard/pages/live.js` | 720 | Live monitor (feed, playback, run controls, fork editor) |
| `dashboard/pages/perf.js` | 307 | model performance: Explorer, scorecard, pins |
| `dashboard/pages/perf_compare.js` | 91 | model performance: side-by-side compare |
| `dashboard/pages/perf_model.js` | 119 | model performance: By model view |
| `dashboard/pages/queue.js` | 314 | Queue and Finished panels (mounted by Launch) |
| `dashboard/pages/runs.js` | 204 | runs list |
| `dashboard/pages/settings.js` | 156 | Settings page |
| `dashboard/pages/tap.js` | 262 | Prompt stream page: the gateway and prompttap logs as calls |
| `dashboard/pages/time.js` | 116 | time view |
| `dashboard/pages/tune.js` | 234 | Tune page |

## devtools/ (tooling)

| File | Lines | What it holds |
|---|---|---|
| `devtools/select_tests.py` | 466 | map changed files to test commands; `--run` under the lock |
| `devtools/test_map.json` | 110 | path to test rules |
| `devtools/ledger.py` | 236 | build-unit ledger commands |
| `devtools/ledger.csv` | 161 | the ledger |
| `devtools/move_code.py` | 335 | move functions between modules and rewrite them |
| `devtools/move_plans/*.json` | 139, 16, 16, 16, 16 | plans for `move_code.py` (r1_selftests, r2_forkplay, r2_lenient, r2_rescan, r2_tune) |
| `devtools/checkdump.py` | 139 | self-test check counts against `tests/baseline/` |
| `devtools/fpdump.py` | 73 | fingerprint dump |
| `devtools/qctl.py` | 285 | run queue command-line client |
| `devtools/test_template.py` | 155 | skeleton of a test module |
| `devtools/uitest/uitest.py` | 338 | headless Edge driver, shared |
| `devtools/uitest/uitest_columns.py` | 393 | table column helper test |
| `devtools/uitest/uitest_compare.py` | 277 | Compare page test |
| `devtools/uitest/uitest_config.py` | 294 | Config editor test |
| `devtools/uitest/uitest_docs.py` | 234 | Docs page test |
| `devtools/uitest/uitest_live.py` | 639 | Live monitor test |
| `devtools/uitest/uitest_perf.py` | 453 | performance and Leaderboard test |
| `devtools/uitest/uitest_queue.py` | 346 | Queue, Launch, Tune, Configurations test |
| `devtools/uitest/uitest_real.py` | 239 | read-only sweep of real results |
| `devtools/uitest/uitest_settings.py` | 242 | Settings page test |

## tests/ (engine area)

Run one file: `uv run --no-project python tests/engine_<area>.py`. `tests/README.md` (38 lines) explains the stand-in `bf` module.

| File | Lines | Covers |
|---|---|---|
| `tests/_engine.py` | 150 | shared runner, `bf`, `setg` |
| `tests/_engine_helpers.py` | 59 | helpers shared by several tests |
| `tests/engine_agent_loops.py` | 213 | tools follow-up, bad tool-call arguments |
| `tests/engine_cap.py` | 190 | cap module |
| `tests/engine_chat_faults.py` | 370 | server errors, cut-off calls, verdict events |
| `tests/engine_continue.py` | 494 | continuation of a cut reply |
| `tests/engine_empty_retry.py` | 362 | empty-reply retries |
| `tests/engine_final_reask.py` | 308 | final re-ask |
| `tests/engine_fork.py` | 448 | fork from a recording |
| `tests/engine_forkplay.py` | 221 | `scripts/forkplay.py` |
| `tests/engine_hard_loop.py` | 239 | hard loop, scan report, history migration |
| `tests/engine_lenient.py` | 176 | `lenient.py` |
| `tests/engine_profile.py` | 682 | model profile, remote endpoint, send-reasoning |
| `tests/engine_rbudget.py` | 576 | thinking budget |
| `tests/engine_recorder.py` | 155 | recorder |
| `tests/prompttap_selftest.py` | 377 | `prompttap.py` |
| `tests/engine_rescan.py` | 128 | `scripts/rescan.py` |
| `tests/engine_runcontrol.py` | 508 | hold, end test, force end |
| `tests/engine_runedit.py` | 508 | run edits |
| `tests/engine_selection.py` | 255 | module selection, fingerprints |
| `tests/engine_tune.py` | 235 | `scripts/tune.py` |
| `tests/baseline/checks.json`, `fingerprints.json` | 226, 330 | expected check counts and fingerprints |

The dashboard, queue, scores and viz self-tests are still inside their own scripts (see the section tables). There are no `web_*`, `control_*` or `scoring_*` test files yet.

## Docs, templates, process (outside the five areas)

`README.md` 47, `CHANGELOG.md` 163, `ROADMAP.md` 54, `CLAUDE.md` 100, `VERSION` 1. `docs/*.md`: architecture 228, running-benchmarks 164, refactor-review 137, dashboard 115, design 110, models-and-profiles 108, run-control 86, scoring-and-results 81, test-template 72, developing 7. `docs/contracts/*.md`: 5 files, 37 to 73 lines. `templates/gemma4-google-2026-07-09.jinja` 390. `.claude/agents/` and `.claude/skills/lean-build/`.
