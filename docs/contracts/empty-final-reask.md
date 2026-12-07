# Contract: re-ask of an empty final (issue #157)

Between the request layer (`_final_reask` in `engine/request.py`) and lenient scoring (`lenient.py`). Request side built 2026-12-07 (unit 157-empty-reask); the lenient side is another unit. Whoever changes a side edits this file.

## When

In hard, scan and scanplus (`NATURAL_FINAL_MODULES`), a request that offered tools, a module not ended by the user: a reply that is still empty after the empty retries (`_empty_reply`: no tool calls, blank content) is the loop's final answer. It is now a natural final missed with kind `empty`, counted in `FINAL_STATS` like any natural miss, and re-asked without tools (`final_reask` > 0) like any natural re-ask: the same body without `tools` and `tool_choice`, plus `FINAL_REASK_EMPTY` as the assistant message and `FINAL_REASK_PROMPT`.

A refused reply (`finish_reason` `content_filter` or `refusal`, #144/#151) is never sent again: no empty retry, no `empty_retry_skipped` event, no empty-final re-ask.

## Live log

- `{ev: "final_missed", module, kind: "empty", natural: true, lenient_only: true}`.
- Then for each attempt `{ev: "final_reask", module, n, natural: true, lenient_only: true}`, followed by its `request` / `response`, labelled `<turn label> final re-ask <i>` (`scanplus L2 turn 12 final re-ask 1`).
- The answer is that response's message content. Recovered = a re-ask's reply holds an answer; none, or a failed re-ask, = unrecovered.

## Strict score

- The test always gets the first (empty) reply, even when a re-ask answers: strict fields are exactly what they were without the re-ask.

## Lenient score (lenient.py)

- For each module, take the last re-ask answer that follows a `final_reask` event with `lenient_only: true`, and its level from the turn label.
- Score it into the existing `*_lenient` fields, keeping the higher of strict and lenient.
- Write `<module>_lenient_reask` = how many answers it took from such a re-ask, only when > 0.

## Forks

- A fork after any `final_reask` event is refused, as for every re-ask.
