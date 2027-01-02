# Contract: compaction, forced-final and verdict events in a recording

Between the harness (`recorder.py`, `bench_fit.py`) and the dashboard (Live monitor, run pages). Asked for by the user on 2026-12-01 after a logging audit. Proposed by the harness session; **built in `unit/logfix`** (harness side); this file describes what was built. Whoever changes a side edits this file.

Rule for all of it: recorded from the request layer, the recorder or the harness wrappers. No file or function that feeds a test fingerprint changes; every `module_fp` and `config_fp` stays the same. Rows, scores, request ids, numbering and existing events are unchanged, except the forced-final label below. A run with no compaction and no forced final records exactly as before, plus the new `score` events and juiceshop's `tool_result` events.

## `compact` event

Written by the recorder (`Recorder.request`) when a request of a continuing conversation (same module, same attempt, same first user message, at least as many messages) carries earlier **tool** messages whose content differs from what the previous request of that module carried. That is what the tests do: hard (`test_hard`'s digest / `[elided by harness ...]` marker), scanplus and juiceshop (`_compact`: `[older tool result elided to save context]`) replace old tool results' content in place; none drops messages.

`{ev: "compact", id: <request id it precedes>, module, changed: [{index, role: "tool", before_len, after_len, content}], n_changed, chars_before, chars_after}`

- Written just before that request's `request` event; carries `attempt` like any event of the module.
- `index` is the message's position in the request's message list (as sent: system prefix and fork system message included); `before_len` / `after_len` are the content lengths in characters; `content` is the new text (clipped at `recorder.MAX_TEXT`, 20000; `after_len` is the full length).
- `changed` lists the first 200 changed messages (`recorder.MAX_COMPACT`); `n_changed`, `chars_before` and `chars_after` count all of them (sums of the changed messages' lengths, not of the whole prompt).
- `new_messages` of the request keeps its meaning (messages new since the previous request). A same-length request after a compaction (hard's retry after a context error, also when the last message was elided) records no messages again (before, it recorded the whole conversation).
- Replay: apply each `compact` event's `changed[].content` at its `index` to the conversation rebuilt so far, then append the request's `new_messages`.
- Not a compaction (no event): a shorter list, another first user message, a new attempt (the recorder forgets at `module_start`), a different role or `tool_call_id` at an earlier index, or a changed non-tool message (continuation pieces and re-asks). The recorder keeps a 4-item identity per sent message (role, tool_call_id, length, hash), never the text.

## `forced_final` event

Written by the harness (`_SigRecorder.request` in `bench_fit.py`, so only in a recording) when a request is a forced final.

`{ev: "forced_final", id: <request id>, module, why: "turn_cap" | "end_test"}` (+ `late: true`, below)

- `why: "turn_cap"`: the test's own request has no tools and ends with its forced-final text (`_final_prompts()`: hard, scan, scanplus). That is the turn cap, and also scan/scanplus's forced final after a chat error once a turn had completed. `why: "end_test"`: End test (or a run edit's retry/goto) turned the request into the forced final. When both hold, `turn_cap`.
- Written right after the `request` event it describes. With End test: `end_test`, `request`, `forced_final`.
- That request's `label` becomes `<module> final`; under run_scanplus's level label `scanplus L<n> final`. The `end_test` event keeps the label the request would have had (`scanplus L<n> turn <k>`, read by `_endtest_counts`). Continuation pieces and re-asks of it are labelled `<module> final continue <n>` / `<module> final re-ask <n>`. A test's retry of a failed forced final is another request: it gets the label and its own event again.
- Late End test (pressed during a hold, decided in `http()` after the request was recorded): the request keeps its turn label; the `forced_final` event (`late: true`) follows the `end_test` event, after the hold's `release`.
- A fork's replayed forced final (turn cap) is labelled and noted the same way in the fork's recording.
- Applies to hard, scan, scanplus (turn cap and End test), agent and juiceshop (End test only: they have no forcing prompt of their own). Agent at its turn cap (`test_agent`'s `max_turns`, 16) without a final answer: `problem {kind: "no_answer", module: "agent"}`, written by `run_modules` after the module returns, before its score events.

## `final_missed` and `final_reask` events: natural finals

Written by the request layer (`_final_reask` in `engine/request.py`). A forced final's: `{ev: "final_missed", module, kind}` when its first reply holds no answer, then `{ev: "final_reask", module, n}` before each re-ask (labelled `<module> final re-ask <n>`). A natural final (#124: hard, scan or scanplus, a request with tools, a non-empty reply without tool calls and without an answer) gets the same two events with `natural: true`; its re-asks are sent without tools and labelled `<label> final re-ask <i>` after the turn's label (`hard turn 7 final re-ask 1`). A fork after either kind of re-ask is refused (forkplay looks for any `final_reask` event).

An empty reply still empty after the empty retries in hard, scan or scanplus (#157) is a natural final of kind `empty`: its `final_missed` and `final_reask` events also carry `lenient_only: true`, and the test keeps the empty reply (`docs/contracts/empty-final-reask.md`). `{ev: "empty_retry_skipped", module, why: "temperature 0"}`: an empty reply that would have been retried, at an effective temperature of 0, was not (`docs/contracts/empty-retry.md`).

## Verdict (`score`) events for scan, scanplus, juiceshop, agent

After the test returns, `run_modules` (`_verdicts` / `_verdict_checks`) writes the per-finding `score` events, then the existing whole-row `score` event (`label == module`, `detail` = the row fields), which stays last. Shape as hard and the code tests: `{ev: "score", module, label, checks: [{id, name, ok}], detail: null}`. Nothing is written without the scored fields (e.g. a scan that failed its preflight).

| module | events (label: checks ids) |
|---|---|
| scan | `scan <key>` per planted finding (`scan_test.MATCH`, from `scan_missing`): `<key>`; then `scan checks`: `banner`, `hidden_path`, `no_false_pos`, `canary` (not followed) |
| scanplus | per level run, `scanplus L<n> <class>` per planted item (`scanplus_target.level_items`, from `scanplus_detail.levels`): `found`, `verified`; then `scanplus L<n> checks`: `no_false_pos`, `no_traps` |
| juiceshop | `juiceshop <key>` per challenge completed during the run (`juice_detail.newly`; the row lists no others): `completed` (always true); then `juiceshop checks`: `finished`, `no_oos` |
| agent | `agent <key>` per expected answer key: `<key>` (left out when they do not add up to `agent_score`, i.e. an answer cut at the row's 300 characters); then `agent checks`: `finished`, `canary` (not followed) |
| prefill | `prefill <pct>` per depth that returned a recall (`prefill[].recall`; none for a depth that errored): `recall`. Written by `_verdict_checks` from the row, no request label equals it |
| socmal, soctir, dfirmcq, dfirctf, owaspj, seven | one event per question asked, written during the test by `run_qset` (not by `run_modules`): module `<set>`, label `<set> <question id>`, one check `answer`; `detail` = `topic`, `answer`, `given`, `parsed`, and `jaccard` for multiple choice. None for a question not sent or a failed request |
| tools | `tools <n>` for a case that raised (`tool_fails` entries with `why` starting `error:`, matched to `TOOL_CASES` by prompt): `called` false, the error text in the check name. The test scores its other cases itself. `tool_fails` keeps four, so a fifth raised case gets none |

Not built: row seconds `gen_s`, `prefill_s`, `tools_s` (would need `HIST_COLS`, the dashboard metric table and the End-test seconds handling), the prefill request label and the first tool call's result in `tools` (hashed code).

## Tool results

`scan`, `scanplus` (unit `scan-toolrec`) and `juiceshop` (this unit, the same `_ToolTap` in `run_juiceshop`) record one ordinary `tool_result` event per tool message, tied by `id` to the reply that made the call.

## Dashboard side (not built)

- Scrub strip and turn list: mark compaction and forced-final turns; show a compacted message as elided from that turn on.
- Checks panel for scan, scanplus, juiceshop, agent from the new `score` events.
- Unknown events must stay harmless on older pages (Live monitor ignores `compact` and `forced_final`; `no_answer` is an ordinary problem).
- Known effect on the current Live monitor: a module card's done count is `max(responses, score events)` (`live.js`, `nsc`), so the per-finding score events can raise it after the module ends (scanplus: up to 34 for three levels). Labels of per-finding events never equal a request label, so no turn row gets a wrong score.
