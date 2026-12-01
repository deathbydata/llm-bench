# Contract: retry, go to and add a test in a live run

Between the harness (`bench_fit.py`) and the dashboard. Agreed 2026-12-01. Whoever changes a side edits this file.

## Command file

`results/live/<recording id>.cmd.jsonl`: append-only, written only by the dashboard (`POST /api/control/test-cmd`; server-made ids; at most 100 lines and 64 KB per run). One JSON object per line:

`{"id": str, "t": epoch seconds, "by": "user"|"agent", "op": "retry"|"goto"|"add", "module": name}`

- The harness deletes a stale file at run start, before `run_start` is recorded. At run end it reads the file once more, refuses every command left ("run finishing", recorded before `run_end`), then deletes it. The final open and the delete are retried on PermissionError (3 tries, 0.2 s apart; the dashboard opens the file briefly on each queue tick); a missing file is fine.
- The harness reads it where hold and End test are checked (before each request, between modules) and remembers the lines consumed. It reads at most the first 64 KB; a file past that gets one refusal (id "", reason "command file too large") and is read no further.
- Empty lines are skipped silently. A line that is not valid JSON or lacks a field is refused (id "" when unreadable). A last line without a newline is left for the next read, and is not read again until the file's length changes.
- The dashboard accepts commands for any active bench run (also one started from the CLI) and refuses fork replays and finished runs before writing. The harness judges everything else.
- Only a recorded bench run reads the file. A fork run refuses every command for the whole run ("fork replay"). Tune runs never read it.

## Meaning

- `retry M`: M in progress: end this attempt now (its partial result goes to the attempts log) and start M again. M finished: run M again next, after the module in progress.
- `goto M`: end the module in progress now (its partial result is kept, as with End test) and run M next. Pending modules skipped over stay in the plan after M.
- `add M`: append M to the end of the plan. Refused when M is already pending.
- A module End test cannot end (`cap`) stopped by a retry or goto leaves at its next request with no partial result (as a skip: status "skipped by user", no fields).
- Hold and Force end keep their priority.
- In `--repeat` runs each repeat has its own recording id and command file: a command reaches only the repeat in progress.
- A module whose target cannot start is refused when it would start.

## Refusals (`problem` events, `kind: "cmd_refused"`)

| reason | when |
|---|---|
| `not a JSON object`, `missing <fields>`, `id and module must be strings`, `unknown op` | a malformed line |
| `by must be user or agent`, `t must be a number` | a bad `by` or `t` (a boolean is not a number) |
| `fork replay` | any command in a fork run |
| `run finishing` | any command read after the last module ended |
| `unknown module` | a module the run cannot run |
| `needs a target` | `add` or `goto` of `juiceshop` when no target is configured |
| `not run yet` | `retry` of a module that has not started |
| `already pending` | `retry` of a finished module, or `add` of a module, that is already pending |
| `in progress` | `goto` of the module in progress |
| `already ending for a retry` | a second `retry` of the attempt in progress |
| `command file too large` | the file passed 64 KB (once, id "") |

## Acknowledgement (recorder events, each with the command's `id`)

- `test_retry {id, module, attempt, prev_s}`: attempt = number of the new attempt; prev_s = seconds of the last finished attempt, or of the attempt just ended.
- `test_goto {id, module, attempt, prev_s}`
- `test_added {id, module}`
- `problem {kind: "cmd_refused", id, op, module, reason}`
- After every accepted command: `plan {modules: [run order, finished and repeats included], done: count, reason, id}`.
- A command acted on later (retry of a finished module, add) is acknowledged when accepted.
- An `end_test` event for a module ended by a retry or goto carries the command's `op` and `id`.

## Attempts

- `REC.module_start(module, total, unit, bounded, attempt=N)`. For N >= 2 the recorder stamps `attempt` on module_start, module_end, request, response, tool_result, score and any event with `module=`; attempt 1 writes no key (readers treat missing as 1). Each module_start resets the module's label counter.
- `score` events of a retried module carry `module=`.
- Per-module signal state (Force end, End test) is reset at every attempt start. The `.endtest` and `.kill` files carry no attempt: in attempt 2 or later, a file whose `t` is earlier than the attempt's start is stale, deleted and ignored.
- Forks and the answer-tolerance tool select requests by module and attempt (the lenient score uses each module's last attempt).

## Row

- Plain `<m>_*` fields: the last attempt.
- `<m>_attempts` (int, only when > 1); `<m>_attempts_log`: earlier attempts, each `{attempt, ended: "retry"|"goto"|"finished", s, status, error, fields}`. `status` is the attempt's own module status; `error` its errors joined with "; " ("" when none).
- `error` and `module_status` describe last attempts only: an earlier attempt's errors move to its log entry, so a failed attempt 1 and a passing attempt 2 leave no error and `run_end` is not "error".
- The totals `final_forced`, `final_missed`, `final_unrecovered` and `continuations` count last attempts only.
- `run_edits`: `[{t, op, module, id, by}]`; `run_edited`: true only when there are any.
- Added modules appear in `tests`.
- An earlier attempt's conversation file is renamed with `.attempt<N>` before the extension. The sast, sqli and xss sets of earlier attempts are written at run end to `<stamp>_<model>_<ctx>_sast.attempt<N>.json`.
- Edited runs are badged and count in averages and the leaderboard as normal runs (the user's choice).

## Time limit

The dashboard extends the running queue item when a command is accepted: `max(15 min, 1.5 x prev_s)`; without `prev_s`, 15 minutes.
