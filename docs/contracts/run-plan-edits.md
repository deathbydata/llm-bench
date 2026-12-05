# Contract: drop, reorder and "end after this test" in a live run

Between the harness (`engine/request.py`, `engine/runner.py`) and the dashboard (Live monitor). Asked for by the user on 2026-12-02. Proposed by the harness session. Both sides built: the dashboard first, the harness in unit H6 (`engine/request.py` run-edits block, `engine/runner.py`, the `--repeat` loop in `engine/cli.py`). It extends `retry-test.md`: everything there stays as it is, and this file only adds to it. Whoever changes a side edits this file.

Rule for all of it: run-control code only. No file or function that feeds a test fingerprint changes; every `module_fp` and `config_fp` stays the same. A run that receives none of the new commands records and scores exactly as before, apart from one new event: the harness writes `plan {modules, done, reason: "start"}` (no `id`) at each test start, so `done` in the last `plan` event is always current. Readers keep counting `module_end` events after the last `plan` event for recordings made before this.

## Command file

The same file, `results/live/<recording id>.cmd.jsonl`, same writer, same limits, same reading points. Three new values of `op`:

| Line | Meaning |
|---|---|
| `{"id", "t", "by", "op": "drop", "module": M}` | Take M out of the tests still to run. |
| `{"id", "t", "by", "op": "reorder", "module": M, "before": N}` | Move M, which has not started, to just before N, which has not started either. `"before": null` moves M to the end. |
| `{"id", "t", "by", "op": "end_after", "module": M}` | Finish M, the test in progress, then end the run. Nothing after it runs. |
| `{"id", "t", "by", "op": "end_after", "module": M, "cancel": true}` | Take that back. |

- `before` is required for `reorder` (the key must be there; `null` is a value). `cancel` is optional and must be a boolean.
- A harness from before this contract refuses all three with `unknown op`, so the dashboard can send them to any run and show the refusal.
- "Pending" below means an entry of the plan after the test in progress: a test not started yet, or a repeat of a finished test waiting for a `retry`.
- In a `plan` event, `done` counts the entries that have ended. While a test is running, `modules[done]` is the test in progress and the pending entries are `modules[done+1:]`. Between tests nothing is in progress and the pending entries are `modules[done:]`.
- A test is in progress from its `module_start` event to its `module_end`. The harness reads commands once between tests, before it picks the next one, so a command read there finds the next test still pending: `drop` and `reorder` of it are accepted, and `end_after` is refused `not in progress`. The next read is at that test's first request, after its `module_start`.
- The commands name a module, so only the first pending entry of a module can be addressed. Later pending entries of the same module (a second queued retry) cannot be dropped or moved until the first has gone.
- A module name that matches the test in progress always means the test in progress: `drop` and `reorder` of it are refused `in progress`, also when the same module has a pending entry (a `retry` of the running test queues its restart). That restart cannot be dropped or moved while the attempt runs.
- An **owed restart** is a pending entry of M whose last attempt ended for a `retry` (that attempt's result went to the attempts log) and which has not started yet: it is the only result M still gets. It can be moved (`reorder`, `goto`) but not dropped: `drop M` is refused `restart pending`. A pending retry of a finished test (its result still on the row) is not owed and can be dropped.
- The harness reads the file by bytes (64 KB) and assumes nothing about the number of lines; the line limit is the dashboard's own.

## Meaning

- **`drop M`.** The first pending entry of M leaves the plan.
  - M has never run in this run: its status becomes `dropped by user`, it is left out of the row's `tests`, and it has no fields (as a test skipped by the user).
  - M has run and the entry was a pending retry: the result M already has stays, and its status does not change.
  - A dropped test can be put back with `add`.
  - Dropping the last pending test is allowed: the run ends after the test in progress.
- **`reorder M before N`.** The first pending entry of M moves to just before the first pending entry of N, or to the end. A move that changes nothing is accepted and acknowledged.
- **`end_after M`.** Sets a mark on the run. M runs to its normal end (its turn cap, its own finish, or End test). When it ends, every pending entry is dropped as by `drop`, and the run finishes the normal way: the row is saved, `run_end` has its normal status, the server stops.
  - With `cancel: true` the mark is removed. Possible until M ends: a cancel written before M's last request finished is read as M ends, before the mark takes effect, and honoured (the run carries on). A `retry` of M read at that same point is honoured too: M runs again (as a retry of a finished test), the mark stays and the run ends after that attempt. Any command read before that cancel or retry at that point is refused `run finishing`; lines after an accepted one in the same read are judged as at any read between tests (after a cancel they are accepted as normal, after a retry they meet the mark's refusals). One exception: when M also has a pending entry of its own (an `add M` sent before the mark), the late `retry` is refused `already pending` and the mark then drops that entry; M's result stays on the row.
  - Refused `restart pending` while another test has an owed restart pending (the mark would drop the only result it still gets). M's own owed restart is the allowed retry of M below.
  - While the mark is set, `add`, `goto`, `drop`, `reorder` and a `retry` of a finished test are refused. A `retry` of M itself is allowed: M starts again and the run ends after that attempt.
  - End test, Hold and Force end work as before and keep their priority. End test on M with the mark set gives "end this test now, then end the run".
- **Runs started from a terminal** read the same file when they have a recording, so `end_after` is also the way to end such a run cleanly from the dashboard.
- **`--repeat` runs:** `drop` and `reorder` reach only the repeat in progress, as in `retry-test.md`. `end_after` ends the whole run (the user's choice, 2026-12-02): when its mark takes effect, nothing more of that `bench_fit.py` invocation starts: no further repeat, and no further model or context size of the repeat in progress (the loop nests models and context sizes inside each repeat). The harness prints one line saying so. The runs that never started write no row and no recording.
- Fork runs refuse every command; tune runs never read the file. Unchanged.

## Refusals (`problem` events, `kind: "cmd_refused"`), added to the table in `retry-test.md`

| reason | when |
|---|---|
| `missing before` | a `reorder` line without the `before` key |
| `before must be a module or null` | `before` is not a string or null |
| `cancel must be true or false` | `cancel` is there and not a boolean |
| `in progress` | `drop` or `reorder` of the test in progress, or `reorder` with `before` naming it |
| `not pending` | `drop` or `reorder` of a test that is not pending |
| `before is not pending` | `reorder` whose `before` names a test that is not pending, or M itself |
| `not in progress` | `end_after` naming a test that is not the one in progress (it ended while the command was on its way; the dashboard sends again), or `end_after` with `cancel: true` naming another test than the marked one |
| `already ending after this test` | a second `end_after` while the mark is set |
| `not ending after this test` | `end_after` with `cancel: true` while no mark is set |
| `run ending after this test` | `add`, `goto`, `drop`, `reorder`, or `retry` of a finished test, while the mark is set |
| `restart pending` | `drop` of an owed restart (it can be moved, not dropped); `end_after` while another test than the one named has an owed restart pending |

The checks of `retry-test.md` come first and are unchanged (malformed line, `fork replay`, `run finishing`, `unknown module`, `needs a target`); then `missing before`, `before must be a module or null` and `cancel must be true or false`; then, while the mark is set, `run ending after this test` (before `in progress` or `not pending`); then the rest. `restart pending` comes after `in progress` and `not pending` for a `drop`, and after `not in progress` for an `end_after`. A `retry` of a test that has not started is still `not run yet` while the mark is set. Commands read as the marked test ends, before its cancel or retry is accepted, are refused `run finishing` then; commands read after the mark took effect are refused `run finishing` at run end.

## Acknowledgement (recorder events, each with the command's `id`)

- `test_dropped {id, module}` for a `drop` command. It never carries `why`.
- `test_moved {id, module, before}` (`before` is null for the end)
- `end_after {id, module, on: true|false}` when the mark is set or removed.
- After every accepted command, the `plan` event of `retry-test.md`: `plan {modules, done, reason: <op>, id}`. Setting or removing the mark writes one too, with the plan unchanged, so the dashboard has one event to redraw from.
- When the mark takes effect (M has ended): one `test_dropped {id, module, why: "end_after"}` for each test dropped, then `plan {modules, done, reason: "end_after", id}` with only what ran. `id` is the `end_after` command's, so one id can have several events: the first event with an id is the command's acknowledgement, and these always carry `why: "end_after"`.
- The mark is removed only by a cancel command or by taking effect, so the last `end_after {on}` event always tells whether it is set. Force end ends one test, as End test does: Force end of M under the mark is followed by the end-after drops and events above. A run that breaks off before the mark takes effect (the server lost) writes no event for it and no `test_dropped`; the tests that did not run keep the status the error path gives them, and the mark still stops the whole invocation (no further repeat, model or context size), as when it takes effect.
- `test_dropped` and `end_after` events carry `attempt` like any event with `module`, when that module is on attempt 2 or later (`retry-test.md`, Attempts).
- A dropped test has no `module_start` and no `module_end`.

## Row

- `run_edits` gets one entry per accepted command, as now: `{t, op, module, id, by}`, plus `before` for a `reorder` and `cancel: true` for a cancel. `run_edited` is true.
- `module_status[M]` is `dropped by user` for a test that never ran because of a `drop` or an `end_after`.
- `tests` leaves out dropped tests that never ran, as it leaves out skipped ones. Scores and coverage treat them as tests that were not run.
- No new row field and no new `history.csv` column.
- The order tests ran in is in the `plan` events; the row does not record it.

## Time limit and queue

- None of the three commands extends the queue item's time limit.
- A queue run ended by `end_after` counts as finished, and the queue carries on with its next item (the user's choice, 2026-12-02). Pausing the queue is a separate action.

## Dashboard side (route and page built)

- Live monitor plan list: drag a test that has not started, a remove button on it, and an "End after this test" switch on the test in progress, each sending one line through `POST /api/control/test-cmd`.
- Built: the route accepts the three new ops and the `before` and `cancel` fields. The line limit per run is 300 (still under 64 KB at about 110 bytes a line); the page sends a `reorder` when a drag ends, not while it moves. The route pre-checks what it can from the last `plan` event; the harness stays the authority, and a race shows the harness's refusal.
- The page draws the plan from `plan` events only, and shows a refusal next to the control that caused it.
- Runs list and run detail: `dropped by user` shown as its own status, next to `skipped by user`.
