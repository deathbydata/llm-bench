# Contract: retry, go to and add a test in a live run

Between the harness (`bench_fit.py`) and the dashboard. Agreed 2026-12-01. Whoever changes a side edits this file.

## Command file

`results/live/<recording id>.cmd.jsonl`: append-only, written only by the dashboard (`POST /api/control/test-cmd`; server-made ids; at most 100 lines and 64 KB per run). One JSON object per line:

`{"id": str, "t": epoch seconds, "by": "user"|"agent", "op": "retry"|"goto"|"add", "module": name}`

- The harness deletes a stale file at run start and the file at run end (tolerating absence, retrying on PermissionError: the dashboard opens it briefly on each queue tick).
- The harness reads it where hold and End test are checked (before each request, between modules) and remembers the lines consumed.
- Empty lines are skipped silently. A line that is not valid JSON or lacks a field is refused (id "" when unreadable). A last line without a newline is left for the next read.
- The dashboard accepts commands for any active bench run (also one started from the CLI) and refuses fork replays and finished runs before writing. The harness judges everything else.

## Meaning

- `retry M`: M in progress: end this attempt now (its partial result goes to the attempts log) and start M again. M finished: run M again next, after the module in progress.
- `goto M`: end the module in progress now (its partial result is kept, as with End test) and run M next. Pending modules skipped over stay in the plan after M.
- `add M`: append M to the end of the plan. Refused when M is already pending.
- Hold and Force end keep their priority.
- Refused with a reason: unknown module; fork replays; tune runs; a run that is finishing; in `--repeat` runs, anything but the repeat in progress. A module whose target cannot start is refused when it would start.

## Acknowledgement (recorder events, each with the command's `id`)

- `test_retry {id, module, attempt, prev_s}`: attempt = number of the new attempt; prev_s = seconds of the last finished attempt, or of the attempt just ended.
- `test_goto {id, module, attempt, prev_s}`
- `test_added {id, module}`
- `problem {kind: "cmd_refused", id, op, module, reason}`
- After every accepted command: `plan {modules: [run order, finished and repeats included], done: count, reason, id}`.
- A command acted on later (retry of a finished module, add) is acknowledged when accepted.

## Attempts

- `REC.module_start(module, total, unit, bounded, attempt=N)`. For N >= 2 the recorder stamps `attempt` on module_start, module_end, request, response, tool_result, score and any event with `module=`; attempt 1 writes no key (readers treat missing as 1). Each module_start resets the module's label counter.
- `score` events of a retried module carry `module=`.
- Per-module signal state (Force end, End test) is reset at every attempt start.
- Forks and the answer-tolerance tool select requests by module and attempt.

## Row

- Plain `<m>_*` fields: the last attempt.
- `<m>_attempts` (int, only when > 1); `<m>_attempts_log`: earlier attempts, each `{attempt, ended: "retry"|"goto"|"finished", s, fields}`.
- `run_edits`: `[{t, op, module, id, by}]`; `run_edited`: true only when there are any.
- Added modules appear in `tests`.
- An earlier attempt's conversation file is renamed with `.attempt<N>` before the extension.
- Edited runs are badged and count in averages and the leaderboard as normal runs (the user's choice).

## Time limit

The dashboard extends the running queue item when a command is accepted: `max(15 min, 1.5 x prev_s)`; without `prev_s`, 15 minutes.
