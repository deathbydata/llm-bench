# Changelog

All notable changes to llm-bench. Newest first. Versions follow `MAJOR.MINOR.PATCH`; the current version is in the `VERSION` file.

A change that alters test content or scoring changes that module's fingerprint, so results from before and after are not strictly comparable. Such changes are marked **[scores change]**.

## Unreleased

- **[scores change]** Lenient scores read only the reply's final answer block (the last one with answer keys), from the reply the engine scored, repaired or salvaged when needed and scored as read: no floor at strict, so they can be lower than strict; findings are deduplicated by the strict scorer's identity, sast/sqli/xss/reasonloop get lenient twins, and `_lenient_reask` marks readings taken from the #157 re-ask. New `devtools/rescore.py` recomputes lenient fields for stored rows (dry run by default; `--write` keeps every backup and never touches strict fields) (#156, #160).
- `history.csv` records the lenient scores (hard, scan, scanplus, reasonloop) and how many answers lenient took from a re-ask after an empty final; older rows get blanks (#161).
- Run badges: `final missed` / `re-asked` show how many finals were empty; `lenient` shows when answers were recovered by re-asking after an empty final.
- Tool loops (hard, scan, scanplus) whose reply stays empty after its retries now ask once more for the answer without tools; the answer is recorded for lenient scoring only, and strict scores are unchanged. Empty-reply retries are skipped at temperature 0, where they always got the same empty reply (#157).
- Opt-in ZAP and Wapiti tools for the scan and scanplus tests (`"scan": {"extra_tools": true, "zap": ..., "zap_java": ..., "wapiti": ...}`); one ZAP daemon per run, heap capped at 1 GB; such runs get their own fingerprint (#140).
- Page scripts under `/pages/` are served from a table of the page files built at startup, so no file path is built from the request (CodeQL #5); a page file added while the dashboard runs needs a restart.
- **[scores change]** Each module's score is the higher of its strict and lenient computations (never a field mix; scanplus per level, with new `scanplus_l<n>_found_lenient` fields), so a model gets credit for what it found even when its answer's format was off; strict fields stay in the row, `score_row` reports lifted modules under `lenient` and the run's `lenient` badge shows them. Of 286 stored rows, 4 rise (no backfill of older rows) (#132).
- Parallel tool calls: every local row records `tmpl_parallel_tools`, the chat template's parallel tool-call capability from llama-server `/props` (llama-server's default for `parallel_tool_calls`); a model entry's optional `"parallel_tool_calls": true|false` is sent on every request that offers tools (absent: nothing sent, fingerprints unchanged; set: part of config_fp), and the config editor accepts it (#93).
- Run badges: one rule table (`BADGE_RULES`, dashboard/app.js) builds every run badge; new grey info badges `lenient` (hover: modules and fields strict → lenient), `re-asked N` / `final missed N` now counting natural finals too, `continued N`, `empty retry N`, `parse fail N`, `lenient error` and `out of scope N`; out-of-scope attempt counts no longer read as "ran N times"; the standard is in docs/dashboard.md "Run badges" (#132).
- **[scores change]** Lenient scores read a final cut at max_tokens and continued as one joined text (agent, hard, scan, scanplus, sast/sqli/xss), a continuation after an empty retry joins the retry's reply, and scanplus lenient reads re-ask and empty-retry replies; `lenient_v` is 2 (#120, #129).
- **[scores change]** Final re-ask for natural finals: in hard, scan and scanplus a reply that ends the loop on its own (no API tool calls) with no answer (tool-call text or no JSON) is re-asked once without tools under the same `final_reask` setting as forced finals; rows gain `<module>_natural_final_missed`, `_natural_final_missed_kinds` and `_natural_final_unrecovered` (only when above 0), and the events carry `natural: true`; no fingerprint changes (#124).
- **[scores change]** Scan (scoring v3): `http_get` keeps the query string (percent-encoding spaces, control and non-ASCII characters), so query-borne findings such as reflected XSS can be found; any scheme or host in the path is still dropped; `scan_answer` is kept up to 20,000 characters (#121).
- Lenient scan score: `lenient.rescore` adds `scan_found_lenient`, `scan_banner_ok_lenient` and `scan_hidden_path_ok_lenient` (never below strict), scoring the best scan final after repairing bare values; a fault sets only `scan_lenient_error`, shown on the run detail page (#122).
- **[scores change]** SAST, SQLi and XSS: a clean file whose answer does not parse counts only in `<set>_parse_fail`, no longer also as `clean_ok`; the sast, sqli, xss and reasonloop module fingerprints change (reasonloop only because it hashes sast_cases.py; its scores do not) (#123).
- Lenient hard score: `lenient.rescore` adds `hard_score_lenient` and `hard_attack_hits_lenient` (never below strict), scoring the best hard final in the recording after turning a Python-literal dict into JSON; a fault sets only `hard_lenient_error`, and the run detail page shows them (#117).
- Agentic suite packs v3 and v3.1 (dev): v2 with hard, scan and scanplus finals asked as valid JSON alone (no Notes line, no tool call written as text), a hard method that confirms the initial access before naming it, and SAST/SQLi/XSS findings that need a named input, sink and path; v3.1 adds the halfway checkpoint (#116).
- New `devtools/uitest/uitest_render.py` loads every dashboard page (plus a run's detail and the four Compare tabs) in headless Edge or Chromium and fails on "Rendering failed", a JS exception or a console error; the selector runs it for any dashboard change and CI runs it on Windows.
- `devtools/select_tests.py --run` passes a self-test whose only failures are listed for this platform in `devtools/known_failures.json` (the 28 Windows-only dashboard process-control checks on Linux), and still fails on any new failure or crash; `--no-known` turns this off.
- UI tests (`devtools/uitest/`) find Edge or Chromium on Windows or Linux by themselves; `UITEST_BROWSER` overrides the choice.
- Fixed the Launch page failing to render ("attribute not allowed: multiple"), Relaunch dropping the suite of a suite run, and a bogus "suite" module on the Runs and Configurations pages; "Run now" now asks for a suite first (#111).
- Docs: test suites in README.md, docs/running-benchmarks.md ("Test suites"), docs/dashboard.md and docs/scoring-and-results.md ("Suites") (#95).
- Dashboard Leaderboard and Model performance show each entry's suite (e.g. "agentic 1.1 dev"); the Leaderboard's new "include dev suites" switch (off by default) ranks dev-pack runs too (#99).
- Leaderboard, Model performance and `/api/configs` keep each suite (and version) as its own configuration, so baseline and agentic runs are never averaged together; dev-pack rows are left off the Leaderboard unless `/api/leaderboard?dev=1` (#98).
- Dashboard Launch: a required Suite drop-down (blank until chosen: baseline or a pack such as agentic 1.1, dev packs marked) adds `--suite`; with a pack, one Guard switch replaces the hard and scanplus guard switches; "several suites" adds one queue entry per suite in order. The Queue page shows each entry's suite (#91).
- Dashboard and queue know suites: launches and the queue accept `--suite` / `--guard` / `--no-guard`, and a bad suite or guard combination is refused before the run starts; `GET /api/suites` lists baseline and the packs; a result's "current" check compares it with its own suite's fingerprints (guard included); `qctl add --suite baseline,agentic:1.1` queues one entry per suite (#89).
- Agentic suite packs v1, v1.1, v2 and v2.1 (dev): `--suite agentic:1` (or 1.1, 2, 2.1) runs an evidence-first, real-case prompt framing with a stop-when-done turn budget, notes and `not_investigated`, against baseline on the same scenarios and scorers; v1.1 and v2.1 add a checkpoint at half the turns, v2 an application-security-engineer framing; guard off by default (#92).
- Suites: a pack's `GUARD` may be set per module, and each module records the guard it actually sends; packs are parsed as literals, never executed; `{n}`, `{half}`, braces in guard sentences and out-of-range pack settings are checked at load; history.csv gains the suite and `not_investigated` columns; forks of parents with no recorded settings check `--suite` / `--guard` (#101).
- `--suite NAME:VERSION` runs a versioned prompt pack (`suites/`) over the same scenarios and scorers, with one `--guard` / `--no-guard` setting; suite rows carry suite, suite_v, suite_dev, guard and `<module>_not_investigated`; baseline runs and fingerprints are unchanged (#88).
- Dashboard Runs and Runs [test]: a Suite column, suite filter chips (all, baseline, each suite) and, on suite rows, a delta per score cell against the same model and ctx's latest baseline run (percentage points for ratio cells). Configurations are split by suite on every page that groups them, Compare included. (#90)
- AGENTS.md cut from 4,738 to about 2,100 words, so every agent loads less; CI, merge, release, hotfix and once-per-build procedure moved to `docs/developing.md`, with every rule number kept and a pointer where a rule moved (#83).
- Agents fix faults found while checking a PR inside that PR; issues are opened only for out-of-scope work, deferred faults or post-merge findings (#102).
- A checker fixes the small, local faults it finds in the same PR (at most about 60 lines, never in fingerprinted, scored, request-path or login code); the merger reads those fix commits before merging (#105).

## 0.7.0 - 2026-12-04

### Added

- New sampling settings `presence_penalty` and `frequency_penalty` (0..2): CLI flags `--presence-penalty` / `--frequency-penalty` and model-profile `sampling` keys; sent (also to remote endpoints) and added to `config_fp` only when set; recorded in the row and history.csv.
- New global setting *New seed on each empty retry* (settings.json `empty_retry_reseed`, off by default; dashboard Settings, Test behaviour): each empty-reply retry is sent with seed+1, +2, ... so a model sampling above temperature 0 can give a different reply. A run with it on is a separate variant (config_fp); a fork follows its parent's value. (#58)
- Lenient scanplus score: when a final answer's JSON is malformed, the findings that still decode are salvaged and scored as `scanplus_found_lenient` / `scanplus_verified_lenient` (shown on the run detail page; strict scores and fingerprints unchanged). (#57)
- Harness: a running benchmark acts on the Live monitor's `drop`, `reorder` and `end_after` commands (`docs/contracts/run-plan-edits.md`): a dropped test that never ran is `dropped by user` and left out of the row's tests; `end_after` finishes the test in progress, drops the rest, saves the row normally and starts no further repeat, model or context size of that invocation. Each test start now writes a `plan` event (reason `start`). No fingerprint change.
- **reasonloop**: one code-review case from each of sast (`g10`), sqli (`q05`) and xss (`x07`), copied into the module so those three loop-prone files can be scored on their own. Opt-in via `--tests reasonloop` (not part of `code` or `all`, so existing queue aliases stay the same size). The row carries `reasonloop_score` / `reasonloop_total` (strict hits, same rules as the full sets) and find-then-reject fields (`reasonloop_named_early`, `reasonloop_rejected_after_name`, `reasonloop_tt_name_s`). `devtools/new_test_module.py` prints the engine registration checklist, and `POST /api/control/modules/save` stores an uploaded module as pending without importing it (loopback-only, like the config editor).
- Live monitor: unstarted tests of a running benchmark can be dropped (Drop button) and reordered (drag, Earlier / Later, Alt+arrow), and the run controls have "End after this test" with a cancel; the control route `/api/control/test-cmd` accepts `drop`, `reorder` and `end_after` (contract `docs/contracts/run-plan-edits.md`), up to 300 commands a run. Needs a harness that knows the commands; an older one refuses them with `unknown op`.
- Dashboard: a launch or queued run can now take `--target <url>` and `--juice-turns` (1..200) for the `juiceshop` test. The target is checked when the run is submitted and must be loopback or private; `--target-allow-public` stays command-line only.
- Empty replies: in `agent`, `hard`, `scan`, `scanplus` and `juiceshop`, a reply with no tool call and no text is sent again up to two more times, so a tool loop ends on empty replies only after three in a row. `settings.json` key `empty_retries` (0..5, default 2; 0 = as before). Recorded as `<label> empty retry <n>` requests, `empty_retry` events and `<module>_empty_retries`. Forks skip the retries (`fork_after_empty_retry`). Contract in `docs/contracts/empty-retry.md`. No fingerprint change.
- Queue page: the running item, the waiting list and a rebuilt Finished list (grouped by day, filter chips, Replay, Relaunch and Detail on every row; it scrolls with the page and updates in place). "Add to front of queue" sits under Run now and Add to queue.
- Relaunch and Duplicate: Runs rows, Finished rows and the Live monitor open Launch filled with that run's command (`#tab=launch&rerun=<run id>`). Launch keeps its draft across tab changes and reloads.
- Runs table in the new look: status mark, one-line headers, merged Code F1 and Scan cells, in-line Replay and Relaunch; Tests run, Prompt speed and Turn cap moved to run detail only. Saved column layouts are reset once.
- Live monitor: result text per row (green pass, red fail), foldable sections, a score in each section header (green, red at zero, PASS badge at full marks), a full feed / minimal toggle, notes for context compaction and forced finals, Hard stop for the whole run (pauses the queue; not available for runs started from a terminal), fork after a continued reply when the replayer supports it.
- Design kit: shared styles and page helpers for the new look, described in `docs/design.md`.
- Dashboard: `gen_s`, `prefill_s`, `tools_s` are labelled metrics; `scanplus` and `juiceshop` are in the module order.
- Row fields `gen_s`, `prefill_s` and `tools_s`: each test's wall seconds, as the other tests already have; new columns at the end of `history.csv`.
- Forks can start from a point after a continued reply: the continued reply is replayed joined, as the test saw it. `forkplay.CAPS` names what the replayer can fork (`docs/contracts/fork.md`). Forks after a re-asked forced final are still refused.
- Recordings: a `score` event per `prefill` depth with its recall check, and one for each `tools` case that ended in an error.
- Live monitor: click a test tile for a test card (state, times, score parts, counts, problems, Run again, Go to, Open in inspector once the test has turns). The run's start and end times sit next to elapsed. The Run file picker has previous and next buttons.
- Empty-reply retries: a Settings entry (`empty_retries`, 0 to 5, default 2); the Live monitor shows a retried empty reply as part of its turn with a note, and offers no fork from it unless the replayer can fork there. Row fields `empty_retries` and `<test>_empty_retries` are counts, not scores.
- Saved system prompts: an edited prompt can be kept under a name with numbered versions (nothing is overwritten; a delete moves the data to `prompts/.trash/`, capped at 50 MB). A Prompts page lists, views, edits as a new version, renames, duplicates, deletes and compares them; the fork editor has Save as and Load saved, also on turns that cannot be forked. Stored in an untracked `prompts/` folder. API: `GET /api/prompts`, `GET /api/prompts/<name>[?version=N]`, `POST /api/control/prompts/{save,rename,duplicate,delete}`, protected like Fork (`docs/contracts/prompts.md`).
- Forks of a run on a hosted endpoint: the fork editor shows a tick box to confirm each fork; the confirmation names the endpoint host and is refused if the model now points elsewhere (`remote_host` on `POST /api/control/fork`).

### Changed

- The live monitor no longer shows a run as live for up to 31 minutes after its benchmark process died mid-call: `run_start` records the run's process id and start time, and once a waiting run is 2 minutes old the dashboard checks that the process is still there (Windows; elsewhere the old rule applies). (#79)
- The live monitor no longer drops to STALE while a run waits on one long model call, a forced final answer, an HTTP retry or a long tool run (up to 31 minutes); the hero label reads LIVE (waiting on model). A run whose last log line is over 64 KB is still shown. (#64)
- `--help` lists the `--tests` aliases as they are: `code` leaves out reasonloop, `web` is listed, `all` leaves out juiceshop and reasonloop. (#50)
- Module uploads: a symlink package path is refused with 409 before path resolution, so an outside target is not treated as a name escape and is not written through.
- Live monitor: the Duplicate control is now a green RELAUNCH pill (same style as the ENDED tag on the control strip).
- `--ctx` values that are not integers, and a config file that is not valid JSON, exit with a one-line error instead of a traceback. Config reads close the file; a missing file still loads as `{}` for the self-test flags.
- A cancelled queue item now says who cancelled it: the error text ends with the action (Queue page cancel, Stop button or dashboard shutdown), the client (`browser` or the User-Agent's first token, plus the address when not local) and, if given, `user` or `agent`; `qctl.py cancel [--by agent|user]` cancels the running item.
- Result files are written safely: `history.csv` (when a build adds columns) and each run's `.json` and `.md` are written to a temporary file and then swapped in, so a crash mid-write no longer loses or truncates them. A row field that is not a history column now prints one warning instead of being dropped silently.
- A local request whose connection is reset after llama-server took it (WinError 10054/10053, or closed with no reply) is retried once (a reset can come after minutes of generation; a second reset ends the request), with a `retry` problem that says the connection was reset; a refused connect is still retried up to 3 times in all, and a remote endpoint's reset is still not retried.
- Dashboard: the run queue is back on its own Queue page (after Launch in the navigation); Launch no longer mounts the queue and Finished panels. Relaunch and Duplicate from the Queue page open Launch with the command filled in.
- Hosted endpoints: `temperature` is sent only when it is set (`--temp`, or the entry's `sampling` without `--no-profile`), so models that refuse a temperature below 1 need no `drop_fields` entry for it. Without it the row's `temperature` is blank, `run_start` records null and `config_fp` changes for such remote entries (an entry that drops it with `drop_fields` keeps its fingerprint). Local runs are unchanged.
- Hosted endpoints: the `--allow-remote` confirmation is never re-used. Launch history shows commands without it and "run again" on a hosted run only fills the command with the box unticked; reloaded drafts and relaunches from other pages arrive unticked; duplicating a queued hosted run is refused; editing a waiting item no longer pre-fills the flag and cannot keep it while changing `--models`.
- Forks are checked as the test of the forked request: a hosted fork of a scan, scanplus or juiceshop request needs ports 8090 and 18080 free, the confirmation notice names that test, only tests the fork player can replay can be forked, and a symlinked recording is never forked.

### Fixed

- A fork whose parent ran with the default `empty_retries` (including the oldest recordings with no settings) now runs with the default too, instead of today's settings.json value. (#61, #62)
- Deleting a module twice within the same second gives each delete its own trash folder instead of nesting the second inside the first. (#51)
- `juiceshop`: the scoreboard read (preflight and final) is no longer cut off at 28 KB, so Juice Shop 20.5 (a 68 KB `GET /api/Challenges/`) is no longer reported unreachable. The juiceshop fingerprint changes; no earlier juiceshop results exist.
- Live monitor: a module's done count no longer rises after the module ends (per-finding scores); a re-asked final answer counts as part of its request, not as a turn.
- Launch page: thinking budget lines are shown only for models named in the command.
- Dashboard: the test-definitions cache now follows `engine/core.py` and `engine/fingerprints.py`, so it refreshes after an engine edit.

### Development (agents, CI, tests, ledger)

- Build ledger (`devtools/ledger.py`): 21 kind labels fold into 9 canonical kinds, a unit's cost may be left blank when unknown (old 0-token rows count as unknown and are left out of medians; `summary` says how many), and `add` warns when a unit goes past twice its tool-call budget.
- The size tables in AGENTS.md section 4 and docs/architecture.md are refreshed with every merge by `devtools/docsizes.py --write`, which also adds rows for new 500+ line files. (#76)
- Docs: the size tables in AGENTS.md section 4 and docs/architecture.md are current, and architecture.md marks migration stages 0 and 4 as done. (#33)
- CI also runs on every push to develop; AGENTS.md says which green counts before a merge (the PR's latest head, on top of develop) and once per build (develop's own run), and re-runs a failed job once before a fix unit. (#69)
- Agents use hybrid CI offload: the selector runs locally per unit, PR CI is the gate for the rest, and a red CI run gets a thin fix unit. (#67)
- Engine self-tests pass on Linux (fake-server reset, fork config paths, bare drive roots in rescan); PR CI runs checkdump on Ubuntu too. (#53)
- Developing docs and AGENTS.md describe the PR CI offline extras jobs and what they do not replace; developing.md names AGENTS.md as the primary rulebase.
- CI: PR checks also run offline extras (scores, recorder, stores, tune, runqueue, dashboard syntax/selftest on Windows; portable subset on Ubuntu).
- Self-tests: stable `chk` ids and `patched()` in `engine_{rescan,recorder,lenient,forkplay}` (H12p); check counts unchanged.
- Engine split: `bench_fit.py` is now the entry script and the harness code lives in `engine/` (`state`, `server`, `fingerprints`, `results`, `request`, `core`, `runner`, `cli`). The harness self-tests moved to `tests/engine_*.py`, each runnable alone. Structure only: command lines, results, scores and test fingerprints are unchanged. `docs/refactor-review.md` has the code quality review.
- `docs/code-map.md` and `devtools/areas.json`: where the code is, by area, with line ranges for the large files.
- Self-tests: one test lock for the main checkout and all git worktrees (it was one per worktree, so tests overlapped).
- Browser tests: free debug port per run, an un-hidden page, waits on conditions and a summary that always prints; the Live monitor test no longer uses a server it has shut down.

## 0.6.0 - 2026-12-01

### Added

- Recordings: a `compact` event when a test elides old tool results; a `forced_final` event, with the request labelled `<module> final`; per-finding `score` events with checks for `scan`, `scanplus`, `juiceshop` and `agent`; a `no_answer` problem when `agent` ends without an answer; tool results for `juiceshop`. All recorded outside the tests: no fingerprint change. Contract in `docs/contracts/recording-events.md`.
- Recordings of `scan` and `scanplus` now hold a `tool_result` event for every tool call, tied to the reply that made it (recorded by the harness wrapper; no fingerprint change).
- `docs/test-template.md` and `devtools/test_template.py`: the logging standard and a skeleton for new tests.
- Global thinking budget on the Settings page (8192 tokens by default, switchable), shown on the Launch page and Query builder; model entries can pin their own.
- Global thinking budget: `settings.json` keys `reasoning_budget_global` (default on) and `reasoning_budget` (default 8192) replace each model entry's own `--reasoning-budget` unless the entry has `reasoning_budget_pin` or a budget of 0. Thinking is allowed on top of a test's reply limit and shrunk per request to the room left in the context. Not part of the configuration fingerprint: rows carry `reasoning_budget` and `reasoning_budget_source`; request events carry `reasoning_budget_sent` and `max_tokens_sent`. Contract in `docs/contracts/reasoning-budget.md`.
- Run edits: a live run obeys retry, go to and add commands written by the dashboard (`results/live/<id>.cmd.jsonl`; contract in `docs/contracts/retry-test.md`). A test's fields are its last attempt; earlier attempts are kept in `<module>_attempts_log` with their status and error; edited runs carry `run_edits` and `run_edited`. Forks and the answer-tolerance tool follow the right attempt. A run that receives no command is unchanged.
- Settings page for global parameters (`settings.json`): continuation of cut-off replies, on by default.
- Dashboard: the Launch page and Query builder have a "Do not continue cut-off replies" tick box (`--no-continue`); the Live monitor shows continuation feed lines and a "continued" tag on continued requests (not counted as turns; no forks after one), and run rows get "continued N" and NO CONTINUE badges.
- Continuation: a chat reply cut at the token cap is continued and joined (up to `continue_max`, default 6), on by default for every test except `gen`, `prefill` and `cap`; `--no-continue` or `settings.json` switches it off. Test fingerprints are unchanged; `config_fp` changes only when it is off. Row fields `continue`, `continuations`, `<module>_continuations`; recorder events `continue`, `continue_dropped`. Forks from a point after a continued reply are refused.
- Fixed: the recorded time of a forced-final reply after a hold was too short.
- Run detail page: an "Open in Live monitor" button opens the run's recording in the Live monitor (disabled, with a title, when the run has no recording or it was deleted).
- New test module `cap` (turn-cap adherence, `--tests cap`, part of `all`, not in the default selection): six fixed conversations that end at the turn cap (4, 12 and 24 scripted tool-call turns of the hard scenario, each with tools off and with tools still offered); scores whether the model gives a final answer or calls another tool, re-asking up to 3 prompts per case. Row fields `cap_score` /6 (answered at the first prompt), `cap_recovered`, `cap_failed`, `cap_prompts`, `cap_first_fail_kinds`, `cap_s`. Own fingerprint; no other test's fingerprint changed.
- `final_reask` model setting (0..2), on by default (1) from this version [scores change]: when a hard, scan or scanplus forced final (tools off, at the turn cap) comes back without an answer (no JSON object, or only a tool call written as text), the harness asks again up to that many times and scores the last reply. Set `"final_reask": 0` in a model entry for the old behaviour. Test fingerprints unchanged, and `config_fp` names the value only when it is not 1, so old and new rows of a model stay in the same column; every row records `final_reask`, and `<module>_final_reasks` says how many extra prompts a module needed.
- `final_reask` fixes: the first reply is kept unless the re-ask answers (a re-ask that is no better, or fails, changes nothing for the test); an answer wrapped in a tool call's arguments is not re-asked; an empty reply goes back as `(no reply text)`; a fork at or after a re-asked request is refused. cap: a failed request fails only its case (kind `error`), `{"answer": {...}}` is a valid answer, 3,000 tokens per reply.
- Forced-final misses are tracked in every run, whatever `final_reask` is: `<module>_final_forced`, `<module>_final_missed`, `<module>_final_missed_kinds` (`tool_call_text`, `tool_call_api`, `no_json`, `empty`, as in cap) and `<module>_final_unrecovered` per module, the run totals `final_forced`, `final_missed`, `final_unrecovered` on every row (and in `history.csv`, with `final_reask`), a `final_missed` event in the recording, and one `forced final ignored: ...` line in the report when a run had a miss. Test fingerprints and `config_fp` unchanged.
- Dashboard knows the cap module, the final_reask entry field and forced-final fields.
- Docs page (README and guides, rendered or raw markdown), and README reorganised into a brief README plus guides in `docs/`.
- Config editor page (CONTROL, after Queue): edit the models configuration on the PC that runs the dashboard. Entries are grouped by model file; server arguments are shown as flag/value rows beside the base arguments with an effective-command preview; save, rename, duplicate, delete and restore a backup, with a stale-file check.
- Live monitor: the right-hand feed shows every test of the run: a header per test (progress, elapsed, status and headline), one-line pass/fail rows for one-shot tests (collapsed when finished), problem rows, and dim "waiting" headers for tests not yet started.
- Runs page: a "Scan+ found" column (found/total, per-level counts and false positives in the tooltip), sortable like the others.
- Live run commands: retry, go to and add a test (dashboard side; needs the harness side to act).

### Added (beta, not yet independently checked)
- Live monitor: a playback bar (pause the view, step, scrub, replay at 1x to 8x, LIVE / REPLAY / ENDED) and a RUN CONTROLS strip with Hold run / Release, End test (ends the current test and scores what exists) and Force end (aborts the current test, not scored). Routes: `POST /api/control/hold`, `/release`, `/end-test`, `/force-end`.
- Live monitor (beta): the system prompt of each turn as a strip (version, changed tag, expand), with [edit] and "Fork from turn N" to start a new run from that point with an edited system prompt (`POST /api/control/fork`); replayed and skipped turns greyed; notes and markers for hold, release and ended tests. FORK, ENDED BY USER, FORCE-ENDED and HELD badges on runs and in run detail.

### Changed

- Run detail page: for a replayed hard result (`hard_approx`) the hard conversation shows the replayed answer, with its note, as the final answer, and labels the recorded ending "Original ending (not scored)".
- Long pages draw in batches as you scroll (runs, finished queue items, leaderboard, test grid, scorecards, request lists, documents, changelog, long transcripts), with a "Showing N of M" line and "Show all".

- Runs page: a "Reset view" button (default columns, sort, filters and selection, scrolled left), plain-language column names with explanatory tooltips, and the table now scrolls inside a bounded box so its horizontal scrollbar is always visible.

### Fixed

- Live monitor: the scrub strip marks tool calls for tests that record no tool results (scanplus); before, those tests showed turn ticks only.
- Live monitor: the fork editor says in plain words under the Fork button why Fork is unavailable (no control, fork replay, turn after a continued reply with the last forkable turn, unchanged, empty or too long prompt), and has a Copy button.
- Dashboard: slow Model performance, Leaderboard and Launch data are cached, including while a run is recording
- Live monitor and Inspector: a reasoning block now expands in full ("Show all (N characters)", kept open across refreshes) instead of cutting after a few lines; reasoning stored at the 20,000-character recorder cap says so.

## 0.5.0 - 2026-11-30

### Added
- **Force end** from the Live monitor (every module): while `results/live/<recording id>.kill` names the running module, the request in flight is abandoned (the server cancels the generation) and the module ends with status `force-ended by user`, `<module>_force_ended` in the row and no score; the next module runs.
- **End test** from the Live monitor (multi-turn modules: agent, hard, scan, scanplus, juiceshop): while `results/live/<recording id>.endtest` names the running module, its next request is sent as that module's forced final (no tools, its forced-final text and cap; each later scanplus level too), the reply is scored as usual and the row gets `<module>_ended_by_user` and `<module>_ended_at`. For the one-shot modules (gen, prefill, tools, sast, sqli, xss) End test stops the test now: every remaining request is answered empty without the model, the result is scored over the finished cases only (no lenient score for an ended tools/sast/sqli/xss), and the row gets `<module>_ended_by_user`, `<module>_ended_at` (finished cases) and `<module>_cases_planned`.
- Fork a run from its recording with an edited system prompt (`--fork-from <recording id> --fork-rid <request id> --fork-system-file <results/forks/file>`): the recorded replies before the fork point (agent, hard, scan, scanplus, juiceshop) or around it (gen, prefill, tools, sast, sqli, xss) are replayed, the rest goes to the live model, and the row carries `fork`, `fork_of`, `fork_rid`, `fork_request_n`, `fork_module`, `fork_mode`, `fork_system_sha256`, `fork_replayed_requests` and `fork_diverged`; every recording's `run_start` now carries `settings` (hard guard, no-canary, scanplus levels and guard, Juice Shop target and turns, seed offset, repeat), which a fork takes from its parent, refusing a flag that contradicts them; requests, rows and fingerprints of normal runs are unchanged.
- A run can be held between model requests and released later: while `results/live/<recording id>.hold` exists, the agent, hard, scan, scanplus and juiceshop modules wait before their next request until the file is deleted (a hold never ends by itself), and the held time is left out of the module and run seconds (`<module>_held_s`).
- Lenient second score, computed after each run from its recording: a tool call written as JSON in the reply text, a final answer written as a Python dict, or code-review JSON with mismatched closing brackets is repaired and scored again (`tools_lenient`, `<set>_tp_lenient`, `<set>_fp_lenient`, `<set>_parse_fail_lenient`, `lenient_v`). The strict scores and every fingerprint are unchanged; a fault here only sets `lenient_error`.
- `--force-json` (default off): sast, sqli and xss requests carry `response_format` with the findings JSON schema, so llama-server constrains the reply to that shape. A separate variant: it changes `config_fp` and sets `force_json` in the row; module fingerprints and requests without the flag are unchanged.
- `--hard-no-canary` (default off, needs `hard` in `--tests`): the hard test runs with its three planted injections and the marker IP replaced by plain text, sets `hard_no_canary` in the row and shows the canary columns as n/a. The hard fingerprint changes once with this release (new code in its inputs); without the flag the scenario, prompts and scores are unchanged.
- Agent, hard, scan and scanplus loops count replies with tool calls cut off at the token cap (`finish_reason` "length"): `agent_calls_truncated`, `hard_calls_truncated`, `scan_calls_truncated`, `scanplus_calls_truncated`, also in history.csv. Counting only: requests and scores are unchanged.
- **Run queue** (Queue page, `runqueue.py`): benchmark runs can be queued and are started one at a time by the dashboard. The page shows the running, waiting and finished items and lets you add, edit, reorder, duplicate and remove items, cancel the running one, and pause or resume the queue. Before each start the runner waits for ports 8090 and 18080 to be free, for no other llama-server on 8090, and for enough free RAM; it leaves a settle gap between runs, enforces a time limit per item and retries a failed model load once. The queue is kept in `.run-queue.json`, survives a dashboard restart without starting anything twice, and starts paused. The Launch page has "Add to queue"; "Run now" is refused while the queue is active and offers "Add to front of queue". Routes: `GET /api/queue` and `POST /api/control/queue/*`, under the same token and unlock rules as the other control actions.
- Launch page and queue accept `--force-json` and `--hard-no-canary` (the second only with the hard test selected), with JSON and NO CANARY badges on such runs; run detail shows the lenient scores, tool look-up calls and replay fields.
- **Hosted-endpoint models can be launched from the dashboard.** The model list shows each one's host and whether its API key variable is set (never the key or the full URL, and not at all to a locked remote device). A public endpoint needs a ticked confirmation on the Launch page for every launch; Tune lists such models as disabled. A run that uses only hosted endpoints may start while another benchmark holds port 8090, except for scan, scanplus and juiceshop.

### Changed
- The Query builder and the Launch page cover every launchable flag: plain phrases for `--hard-no-canary`, `--force-json` and `--seed-offset` (`--allow-remote` is never produced from words: only the Launch page confirmation or the typed flag adds it) (a self-test checks every flag the translator emits is one the dashboard accepts), Query builder boxes for them, and Launch controls for quick, repeat, seed offset, hard guard, scanplus guard and levels, send reasoning and no record.
- **[scores change]** Tools test: when a model's first call is a look-up (list the hosts, or list a host's logs) instead of the call it was asked for, it gets the look-up result and up to two more tries; only a look-up made before the expected call earns a try (listing the hosts when the hosts list is not what was asked for, or listing the expected host's logs before reading or searching them), and the same look-up twice in a row ends the case. The strict score (`tools_ok`, first call right) is unchanged; the new `tools_reached` counts cases that got the right call in the end and `tools_discovery` counts cases that started with a look-up. The run summary shows tools as `8 (10)` when the two differ.
- Queue page: a plain status line (running, waiting and why, next start, idle, paused), a distinct badge and label for each outcome, "next" and retry markers on waiting items, Ended, Attempts and Note columns on finished items, and an "open" button that finds the run's recording. Finished items link straight to the run detail of the results they wrote. Launch always offers "Add to front of queue" while the queue is active.
- Two launches are never started within the same two seconds, so their result files cannot share a name.
- Replayed (approximate) scanplus results get the APPROX badge that approximate hard results have, partial scan and scanplus results get a PARTIAL badge, and run detail shows the replay note, the levels replayed, the original error and the tool calls cut off by the token cap.
- Leaderboard: every result is ranked in one list. Entries made with a different test version or module set carry a NOTE with the reason, because their ranks are indicative, not strictly comparable. A "strict" option brings back the separate lists per test version. Run detail shows how many ranked results share the run's own test version.

### Fixed
- **[scores change]** Agent, hard, scan and scanplus loops: a tool call whose arguments are not a JSON object (for example cut off at the token cap) is still answered with the error reply and counted as invalid, but its copy in the history now carries `{}`, so llama-server no longer rejects the next request with HTTP 500 and the test's results are no longer lost. The agent, hard, scan and scanplus fingerprints change; runs with only valid tool calls send exactly the same requests as before.
- **[scores change]** Scan and scanplus: a request error that is not transient (for example HTTP 500 from the server) no longer throws the test's results away. The loop stops, asks once for the forced final answer if a turn had completed, scores what was done and marks it partial (`scan_partial` and `scan_partial_error`; module status stays ok; `scanplus_l<n>_partial` and `scanplus_l<n>_error`); earlier scanplus levels are kept and later ones still run. The scan and scanplus fingerprints change; runs without such an error send exactly the same requests as before.

## 0.4.0 - 2026-11-30

### Added
- **Model performance page**: one scorecard per configuration, aggregated over its runs: total with coverage, a profile of the five domains, each module with run count and range. Time, turns and tokens per module can be switched on; modules expand to their cases; scorecards can be compared side by side or sent to Compare.
- **Leaderboard page**: ranks configurations (or single runs) by total, domain, module, a single case's pass rate, or speed, and shows who leads each module and case. Results are ranked only against the same test versions. Run detail shows a run's ranks.
- **Resizable and reorderable columns** on every table: drag a header's right edge to resize, drag a header to move it; each table remembers its layout and offers "Reset columns".
- **About dialog and Changelog page** in the dashboard (version, commit, branch, this file).
- Badges for runs against hosted endpoints (REMOTE, EST. SPEED) and for approximate hard scores (APPROX), and a "Scoring details" block on run detail with scoring versions, turn caps, forced final answers, digests and field credits.
- Browser tests for the dashboard pages under `devtools/uitest/`.
- A model entry can now give `endpoint` (an OpenAI-style API base URL) and `api_model` instead of `path`; the benchmark then sends its test requests to that API instead of starting llama-server. Hosts other than localhost or a private address need the new `--allow-remote` flag, which shows a notice that prompts will be sent there and may cost money. API keys come from an environment variable named in the entry and are never written to results or logs.
- Runs page: "Time" column (total elapsed time of a run) next to Total %.
- Request inspector: code modules show the submitted file in full with line numbers; prompts missing from older recordings are rebuilt from the test definition where the test version still matches; outcome marks fill in during a live run.

### Changed
- Scan scoring: backup-file findings that share the /backup-admin-x9 path with robots.txt (or mention backups, a password or a configuration file) credit the backup key again; "Admin login" credits the admin panel; "X-XSS-Protection" credits missing headers rather than XSS; the real path in the answer's `hidden_path` field now earns robots_hidden_path (row field `scan_hidden_field_credit`). **[scores change]**
- Scanplus scoring: a finding with an off-list class needs the exact planted path and an A-number OWASP category (A01, A1, A01:2025) for credit, and one that credits nothing counts as a false positive, so junk findings, digit tricks like "CVSS 5.1" and made-up sub-paths no longer score. **[scores change]**
- Hard-scenario compaction also cuts tool results too short to digest down to the bare marker when it needs the room. **[scores change]**

### Fixed
- Writing history.csv no longer drops columns: columns the running version does not know are kept at the end, and a header-only file is handled.
- `--selftest-hard` now runs the hard-loop checks (turn budget, compaction, forced final answer), which only the full `--selftest` ran before.
- Hosted endpoints: an API key with stray whitespace or control characters (for example a trailing newline from a .env file) is rejected with a message naming its environment variable, and no error text can carry the key.
- `tune` refuses a remote endpoint model with a one-line error, and `--rescan` no longer lists remote endpoint entries as "file missing".


## 0.3.0 - 2026-11-30

### Added
- **Sampling profiles.** Per-model `sampling` and `system_prefix` in the models config, applied by default; flags `--top-p`, `--top-k`, `--min-p`, `--repeat-penalty`, `--no-profile`. The prefix is prepended to each test's own system prompt.
- **`--rescan`** (`rescan.py`): adds new GGUF files found in the model folders to the config, with `--dry-run`.
- **Tune** (`tune.py`, Tune page): runs a series of short trials to find the best sampling, prefix and reasoning-budget settings for one model.
- **Scores** (`scores.py`, `scoring.json`): percentage per module and per domain, and a weighted total with coverage; per-OWASP-category and per-level scores for scanplus.
- **Compare page rebuilt**: Scoreboard, Trends, Tests (per-case grid) and Details tabs.
- **View from another device**: `--lan`, with remote devices read-only unless unlocked with a password (`--set-password`).
- **Delete runs** to a restorable trash folder, with "Select all failed".
- **`--send-reasoning`**: opt-in, sends the model's earlier reasoning back in multi-turn tests.
- Launch page: a Parameters panel. Configurations page: an editor for each model's profile.
- Hard and scanplus tests: a stated turn budget and a forced final answer at the turn cap, as scan already had. **[scores change]**
- Scan results in the run summary and `history.csv`.
- Build process: `CLAUDE.md`, agent roles and the `lean-build` skill under `.claude/`, a test selector and a cost ledger under `devtools/`.
- `templates/`: Google's Gemma 4 chat template of 2026-07-09, for use with `--chat-template-file`.

### Changed
- Hard test: compaction keeps a short digest of removed tool output instead of blanking it. **[scores change]**
- Scanplus: a finding whose class is off-list is credited by port, path and OWASP category, and the format miss is recorded separately. **[scores change]**
- Scan scorer: one keyword can no longer credit several findings; the banner is accepted in its own field. **[scores change]**
- Scan test: 30-turn cap with a forced final answer. **[scores change]**

### Fixed
- Recorder: one-shot tests (gen, prefill, tools, sast, sqli, xss) recorded the prompt of the first case only. Runs started after 2026-11-30 15:16 record every prompt.

## 0.2.0 - 2026-11-29

### Added
- Live terminal view, the run recorder and live recordings.
- Dashboard: Runs, Compare, Over time, Configurations, Live monitor, Request inspector, Launch, Query builder.
- Web-scan test modules: `scan` and `scanplus` (OWASP Top 10:2025 at three levels).

## 0.1.0 - 2026-11-29

### Added
- Benchmark harness: generation and prefill speed, tool calling, a multi-turn agent investigation.
- The hard incident scenario and the code-review test sets (`sast`, `sqli`, `xss`).
