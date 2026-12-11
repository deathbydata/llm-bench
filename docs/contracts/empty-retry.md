# Contract: empty-reply retries

Between the harness (`bench_fit.py`, `forkplay.py`) and the dashboard. Harness side built 2026-12-02 (unit emptyretry). The dashboard side (Settings page key, Live monitor labels, fork caps) is not built yet. Whoever changes a side edits this file.

## What it does

In the multi-turn tests (`agent`, `hard`, `scan`, `scanplus`, `juiceshop`) a reply with no tool calls is the test's "no more tool calls": its loop ends and it goes to its final answer. A model sometimes sends a reply with no tool calls and no text (blank content; thinking only counts as blank). Such a reply is now sent again, the same request, up to `empty_retries` more times. The test gets the first reply that is not empty, or the last empty one: so the loop ends this way only after three empty replies in a row (default).

Request layer only (`bench_fit.http()`): no test fingerprint changes. Order: the empty retry first; continuation and the forced-final re-ask then act on the reply returned, as before.

Not for: a request without tools (a forced final: the re-ask's), the one-shot modules and `cap`, `gen`/`prefill`, a fork's replayed request, tune runs, an error reply, a module after End test or Force end, a request with `response_format`. Applies to remote endpoints too.

Temperature 0 (#157): when the request is sent with temperature 0 (the body's `temperature` is 0; a remote endpoint that is sent no temperature, whether TEMP_SET is off or its `drop_fields` name `temperature`, and a body without one, are not), a retry would get the same reply, with or without reseed. No retry is sent; one event `{"ev": "empty_retry_skipped", "module": M, "why": "temperature 0"}` instead, and the empty reply goes on to the empty-final re-ask (`docs/contracts/empty-final-reask.md`).

A refused reply (`finish_reason` `content_filter` or `refusal`, #144/#151) is never sent again: no empty retry, no `empty_retry_skipped` event, no empty-final re-ask.

## Setting

| Key in `settings.json` | Type | Default | Meaning |
|---|---|---|---|
| `empty_retries` | int 0..5 | `2` | Most retries of one empty reply. `0` = an empty reply ends the loop at once (behaviour before this contract). |

- Missing file, missing key or bad value = the default (one warning line for a bad value).
- `run_start.settings.empty_retries`: only when not the default.
- `config_fp`: unchanged at any value except `0`, which adds `"empty_retries": 0` (a variant, as continuation off).

## Recording

- Before each retry: event `{"ev": "empty_retry", "module": M, "n": N}` (`n` counts the module's retries in the run).
- Each retry is its own request event, label `<label> empty retry <i>` (`i` = 1, 2 for that test request; for example `hard turn 7 empty retry 2`). It records no new messages (the same request) and does not advance the request counter: the next test request keeps the label it would have had.
- Every empty reply is recorded once under its own request; the reply the test got is recorded under the last retry.
- A retry that fails: a `problem` with `kind: "empty_retry_error"`; the test gets the last empty reply.
- A continuation of the reply returned after retries is labelled from the test request (`hard turn 7 continue 1`), not from the retry.

## Row

- `<module>_empty_retries`: retries sent in that module, only when more than 0.
- `empty_retries`: run total, only when more than 0.
- A run that meets no empty reply has neither field: requests, events and row are as before this contract.
- Not in `history.csv` (as `<module>_continuations`).

## Forks

- `forkplay.CAPS` has `"fork_after_empty_retry"`.
- Retry requests are not test requests: they are left out of the request list and the fork point count.
- The reply replayed for the test request is the last retry's reply that was recorded (a replacement, not a join); continuation pieces after it are joined onto it.
- A retry as fork point is refused: "request R (...) is an empty-reply retry, not a request the test made; fork from the request it retried (request X)".
- Replayed requests are never retried. A fork runs with its parent's recorded `empty_retries`; none recorded = `settings.json` decides.
