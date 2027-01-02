# Run control

This guide covers steering benchmarks that are queued or already running: the run queue, holding a run, ending a test early, and forking a run with a different system prompt. Read it if you start more than one run at a time. The Live monitor controls are marked beta in the changelog and have not been independently checked, so treat them with the suspicion you would give any new tool that can kill your run.

## Run queue (CONTROL > Queue)
Needs `run-dashboard.cmd --control`. Benchmark runs can be queued; the dashboard starts them one per free lane, or alone. A queue item is a bench_fit argument list (the same flags the Launch page accepts), a note, a time limit in minutes (default 90, 1 to 1440) and an optional free-RAM override.

- The page shows a plain status line (running, waiting and why, next start, idle, paused), the running items (models, context, tests, flags, elapsed time, current module), the waiting items in order, and the finished items with their outcome: ok, failed, timed out, cancelled, skipped, interrupted. Each outcome has its own badge and label.
- Finished rows are grouped by day with filter chips and offer Replay, Relaunch and Detail; Relaunch and Duplicate open Launch with the command filled in (`#tab=launch&rerun=<run id>`). "Add to front of queue" sits under Run now and Add to queue on Launch.
- Waiting items can be edited, moved up, down or to the top, duplicated and removed. They show "next" and retry markers. A running item can be cancelled (the queue carries on). The whole queue can be paused (running items finish, nothing new starts) and resumed. Finished items can be cleared.
- Finished items show Ended, Attempts and Note columns, link straight to the run detail of the results they wrote, and have an "open" button that finds the run's recording.
- A lane is the host:port of a `models.json` entry's `endpoint` (`localhost` is `127.0.0.1`; two host names of one server count as two lanes). An item holds the lanes of all its `--models`. Items that share no lane run together, up to the setting `max_parallel` (0 to 16; default 0 = automatic, one per lane). With 1, items run one at a time and the head of the queue blocks the rest.
- An item naming a local or unknown model, or no `--models`, runs alone. Later remote items can pass it, so it starts only once nothing runs. At most one running item has the `juiceshop` test, because it is one external target.
- Items with a scan-type module (`scan`, `scanplus`, `juiceshop`) run side by side, each on its own block of ports (`--scan-block`, chosen by the queue and refused in an item's arguments). The setting `scan_max` caps them; its default 0 allows as many as there are llama-server lanes that answer. A scan item does not start beside another one while free RAM is below `scan_min_free_ram_gb` (default 2.5 GB): it waits, and is never skipped for that.
- Every 15 seconds the runner asks each `"server": "llama"` lane's `/health` whether it answers. An item whose lane does not is held with "lane <host:port> is not answering", and skipped after the precheck wait. With `max_parallel` 1 this check holds nothing.
- A waiting item that its lane or one of these rules holds is passed over for a later one that can start. One held by an unmet precondition keeps its place before later items of its own lane only.
- Before a remote item whose entry has `"server": "llama"` starts, the runner checks twice, 10 seconds apart, that its server's `/metrics` shows no request running or waiting. If it is in use the item is held with "lane <host:port> is busy with another client", like any unmet precondition. A read that fails (for instance a server started without `--metrics`) does not block. The check applies with `max_parallel` 1 too.
- Before each start the runner waits until ports 8090 and 18080 (for a scan item, 18080 plus 1000 times its block) are free, no llama-server is using port 8090 (a server of your own on another port is ignored), and free RAM is at least the threshold (default 13 GB). An item with no value of its own whose `--models` are all endpoint entries in `models.json` needs only 2 GB. It retries every 15 seconds for 5 minutes, then marks the item skipped with the reasons and goes on. A lane that is busy with another client is rechecked every 15 seconds for as long as it stays busy; the item is never skipped for that, and it holds back only items for the same lane. If the check itself cannot run, the queue pauses and says why. It never stops a process it did not start.
- There is a 45 second settle gap between items on the same lane (after an item that ran alone, before any item). An item over its time limit is stopped and recorded as timed out. A model that fails to load is retried once after 90 seconds; other lanes carry on meanwhile. Every item runs with `--rerun always` and `--viz off` unless it says otherwise, and the full command is stored with the result.
- Settings (some only through the API): `max_parallel`, `scan_max`, `scan_min_free_ram_gb`, free RAM threshold, settle gap, wait times, default time limit, and how many finished items to keep (default 200).
- The queue is stored in `.run-queue.json` next to the scripts (not tracked by git). It starts paused the first time. After a dashboard restart, waiting items are kept, items that were running are never started again (each is recorded as interrupted, or watched on its lane until it ends if its process is still alive), and the queue comes back paused. A damaged queue file starts nothing: the page shows the problem and a "Reset queue" button.
- Launch page: "Add to queue" queues the command instead of running it. While the queue is active "Run" is refused and the page offers "Add to front of queue". A manual launch or tune is still one at a time, and no queue item starts beside it.
- From another device the queue is read-only until unlocked with the password, and argument lists and notes are hidden until then.
- API: `GET /api/queue`; `POST /api/control/queue/add|edit|remove|move|duplicate|clear-finished|pause|resume|cancel|settings|reset` with the same token and unlock rules as the other control actions. `cancel` takes an optional `id`; without it, it cancels the only running item and is refused (400) when several run. `POST /api/control/stop` with several running stops nothing and says so. `add` takes `args`, `note`, `time_limit_min`, `min_free_ram_gb`, `front` and `added_by` ("user" or "agent").
- `cancel` takes an optional `by` ("user" or "agent"); the server adds the action and the client, and stores the result on the item as `cancelled_by` (at most 200 characters) and at the end of its error text.
- Not in the queue yet: tune runs, runs at a set clock time, two Juice Shop runs at once.

## Lane runs
A lane is one llama-server on another machine whose model changes from time to time. An entry with `"lane": true` names the lane, not a model: `--models lane-a` (and a queue item) runs whatever that server has loaded, and the result is named after the model file the server reports.

```json
"models": {
  "lane-a": {
    "endpoint": "http://192.0.2.10:8080/v1",
    "api_model": "any",
    "api_key_env": "RIG_API_KEY",
    "server": "llama",
    "lane": true,
    "ctx": [32768],
    "sampling": {"temperature": 0.6}
  }
},
"lane_sampling": [
  {"match": "qwen", "sampling": {"temperature": 0.7, "top_p": 0.8, "top_k": 20}},
  {"match": "gemma", "sampling": {"temperature": 1.0, "top_k": 64}}
]
```

- `lane` needs `endpoint` and `"server": "llama"` ([a llama-server on another machine](models-and-profiles.md)). Entries without it behave as before.
- **Name:** before the first test the run reads the model file from the server's `/props`. The row keeps `model` (the entry name; relaunch and file names use it) and gains `served_name`: the file name without folder, `.gguf` and the `-00001-of-0000N` part. If the server reports no model file, the run stops with an error before any test.
- **Sampling:** `lane_sampling` is an optional list at the top level of `models.json`. The first item whose `match` text is in the file name (case ignored) replaces the entry's `sampling` for the run; with no match the entry's own is used. The row says which: `sampling_from` is `family` or `entry` (absent with `--no-profile`, which uses neither).
- **Grouping:** lane runs are one configuration when served model, context, sampling values, suite and the other request settings recorded in the row are equal, so one model on two lanes is one series. Those settings are thinking effort, system prefix, reasoning sent back, forced JSON, `final_reask`, `parallel_tool_calls`, continuation off and, above temperature 0, `--seed-offset` (the repeats of one run stay together); each is in the key only when it is not the default. Other rows group by their configuration fingerprint, as before.
- **Thinking budget:** lane runs, and other runs on an endpoint, that record a thinking budget (`reasoning_budget`) are one configuration only at the same budget, and a test counts as already run only at the same budget. A run that records none stays its own configuration, and its tests count as already run at any budget.
- **Rerun prompt:** a test counts as already run on a lane only when the same model was served. If the lane's model changes between the prompt and the start of the run, or cannot be read then, nothing is skipped.
- **Fork:** a fork of a lane's run is refused while the lane serves another model than the parent's.
- **Model changed during the run:** the server is asked again after the tests, also after an error or a cancel. `served_end` is the model it then reports, or null when it cannot be read. Another model than at the start sets `served_changed`: the run stays listed and is no error, but it is left out of rankings, averages and the rerun lookup.
- **API:** rows and the entries of `/api/configs` and `/api/leaderboard` have `shown_model` (`served_name`, else `model`), computed when read. The `models=` filter accepts either name.

## Control a running test (hold, end test, force end)
Three signal files next to the run's live recording `results/live/<recording id>.jsonl` steer a run in progress. They need a recording, so they are not available with `--no-record`. The dashboard's Live monitor writes them (its RUN CONTROLS strip has Hold run / Release, End test and Force end); you can also create them by hand. A stale signal file is deleted when a run starts. With no signal file every request is identical to a normal run and no test version (fingerprint) changes. The Live monitor also has a playback bar; see [Live monitor](dashboard.md#live-monitor).

| File | What it does | Scored? | Module status |
|---|---|---|---|
| `<id>.hold` | Pauses a multi-turn test before its next request until the file is deleted | Yes, held time is excluded | unchanged |
| `<id>.endtest` | Ends the named test early, with a final answer where the test has one | Yes (finished part only) | `ok` |
| `<id>.kill` | Abandons the named test at once, mid-request if need be | No score, no timing | `force-ended by user` |

Routes used by the Live monitor: `POST /api/control/hold`, `/release`, `/end-test`, `/force-end`.

- **Hold** (any content): while the file exists, the multi-turn tests (agent, hard, scan, scanplus, juiceshop) wait before sending their next request; a request already in flight finishes first. Deleting the file releases the run. A hold never ends by itself. The skip key and Ctrl+C still work during a hold. The held time is recorded as `<module>_held_s` and taken out of the test's own seconds, the scanplus per-level seconds and the run total, so speed and time figures stay undistorted. One-shot tests ignore the file. Recording events: `hold`, `release` (with `held_s`).
- **End test**: one JSON line with `"module": "<test name>"`. It acts only if that test is the one running (a file naming another test is removed; an unreadable one is left alone).
  - Multi-turn tests: the next request is sent as the test's forced-final request (the one its turn limit uses, no tools), the answer is scored normally and the run goes on; scanplus ends the level in progress and each remaining level on its first request.
  - One-shot tests (gen, prefill, tools, sast, sqli, xss): the remaining cases are not sent to the model and the result covers only the finished cases (e.g. `tools_total` 4 after ending at case 4), with `<module>_cases_planned` keeping the original number; the lenient second scores are left out for such a test.
  - Row fields `<module>_ended_by_user` (true) and `<module>_ended_at` (the request, or the number of finished cases). The status stays `ok`, so the result counts in totals.
  - Limit: in the hard test the forced final normally trims old tool output first to make room; End test cannot, so very close to the context limit the server may reject the request.
  - Events: `end_test` (mode `forced_final` or `skip_rest`), and `skipped` for each request not sent.
  - The suite setting `cutoff_guard` (#141, `agentic:3a` and `agentic:3.1a`) ends a multi-turn test the same way after two looped cut-off tool calls in a row (scanplus: only the stuck level; the next level runs as usual); its `loop_stopped` problem comes just before the `end_test` event, and the row is not marked ended by the user ([Scores and results](scoring-and-results.md)).
- **Force end**: same one-line format. Works on every test, also while a request is in flight: the connection to llama-server is closed (which cancels the generation), no final answer is asked for, no score or timing fields are written, the status is `force-ended by user`, the row gets `<module>_force_ended`, and the run continues with the next test; llama-server keeps running. Because the status is not `ok`, the test is left out of scores and totals instead of counting as zero. It wins over End test and Hold. Event: `force_end`.

## Fork a run with an edited system prompt
```
run-bench.cmd --fork-from <recording id> --fork-rid <request id> --fork-system-file results/forks/<name>.txt --models <same model> --ctx <same ctx>
```

This starts a new run of the one test that request belongs to, with the system prompt replaced by the file's text (UTF-8, at most 20,000 characters; the file must be directly inside `results/forks/`).

In the Live monitor (beta) each turn's system prompt is shown as a strip (version, changed tag, expand). Use [edit] to change it and "Fork from turn N" to start the new run from that point (`POST /api/control/fork`). Replayed and skipped turns are greyed, and hold, release and ended tests leave notes and markers.

- How it works: the test's normal loop runs from its start, but the model's replies before the chosen request come from the parent recording, so the test re-runs its own tool calls and rebuilds its state; from the chosen request on, the live model answers. In the one-shot tests only the chosen request goes to the model and the others come from the recording. With `--send-reasoning` the replayed replies carry their reasoning. The parent run is not changed.
- The fork's recording is complete on its own: `run_start` has a `fork` object (parent recording, request, mode `continue` or `single`, hashes of the old and new system prompt) and each replayed reply is followed by a `replayed` event. Row fields: `fork`, `fork_of`, `fork_rid`, `fork_request_n`, `fork_module`, `fork_mode`, `fork_system_sha256`, `fork_replayed_requests`, and `fork_diverged` when the replayed part did not match the parent (for example a longer system prompt made context trimming fall differently); the fork carries on and is marked.
- Settings: every run records its settings in `run_start` (hard guard, no-canary, scanplus levels and guard, juiceshop target and turns, seed offset, repeat, plus sampling, system prefix, send-reasoning, force-json and the thinking effort). A fork takes them from the parent; a command-line flag that contradicts the parent is an error. For a parent recorded before this was added, the fork prints a warning and compares the parent's first system prompt with its own; a mismatch stops the fork with a hint about which flag to try. Model and ctx must equal the parent's, `--repeat` must be 1, and a fork cannot be combined with `--no-record`.
- Limits: a parent whose reply or message was 20,000 characters or longer cannot be forked (the recording clips text there) and is refused before the server starts. scan and scanplus forks re-run the real scanners for the replayed part, so a fork from a late turn takes a few minutes before it goes live. A juiceshop fork replays the recorded calls against the target, so reset the Juice Shop instance first. Hold, End test and Force end act on a fork's live requests only.

## Retry, go to and add a test
The RUN CONTROLS strip of the Live monitor (beta, live runs only, not on a fork replay) can change the plan of a run that is going on:

- **Retry test**: ends the test in progress and runs it again from its beginning. The attempt that was running stays in the recording and is shown under its test ("attempt 1 (retried, not scored)").
- **Run again** (on a finished test's tile): the test runs again after the one in progress.
- **Go to** (on a finished or waiting test's tile): ends the test in progress now and runs the chosen one next.
- **Add test**: appends a test that is not pending to the end of the run's plan.
- **Drop** (on a test that has not started) leaves it out; it shows as `dropped by user` and is not in the row's tests. Unstarted tests can also be reordered (drag, Earlier / Later, Alt+arrow).
- **End after this test**: finishes the test in progress, drops the rest, saves the row normally and starts no further repeat, model or context size of that invocation; it has a cancel.

Each button posts `POST /api/control/test-cmd` with `{"recording", "op": "retry"|"goto"|"add"|"drop"|"reorder"|"end_after", "module"}`, plus `"before"` (a module, or null for the end; required) for `reorder` and an optional `"cancel": true|false` for `end_after` (contracts: `docs/contracts/retry-test.md`, `docs/contracts/run-plan-edits.md`). The dashboard appends one line to `results/live/<recording id>.cmd.jsonl` (at most 300 lines and 64 KB per run). Before writing it refuses what the recording already rules out (400 for a bad shape, 409 for the run's state): a `drop` or `reorder` of the test in progress or of a test not pending, a `reorder` whose `before` is not pending, an `end_after` of a test not in progress, a second `end_after` or a cancel with no mark set, and, while the run is ending after the test in progress, any `add`, `goto`, `drop`, `reorder` or `retry` of another test. The harness stays the authority. It reads the file before each request and between tests and answers with a recording event: `test_retry`, `test_goto`, `test_added`, `test_dropped`, `test_moved` or `end_after` (accepted; the first event carrying the command's id), or a `problem` of kind `cmd_refused` with a reason. Only an accepted `retry`, `goto` or `add` extends the running queue item's time limit. The Commands list under the strip shows each command as "waiting for the harness", "accepted" or "refused: <reason>". After 60 seconds without an answer it adds a hint: commands are read before each request and between tests, and a run started before run commands were installed never answers.

Scoring and badges:
- Scores use the last attempt of each test only. Earlier attempts are listed in the run's detail page ("Earlier attempts (not scored)") and are never counted in averages or the leaderboard.
- A run with accepted commands is marked EDITED (hover for the list) and carries `run_edits`; a retried test shows a "x2" tag. Edited runs count in scores like any other run.
- The Inspector groups requests by test and attempt.

Time limit: when a run started from the queue gets an accepted command, its time limit is extended automatically so the repeated test can finish: for retry and go to, the larger of 15 minutes and 1.5 times the test's last duration; for add, the original limit divided by the number of tests (at least 15 minutes). The Queue page shows the running item as "limit 90 min (+30 for retry)".

The harness refuses a command with a reason, shown in the Commands list as "refused: <reason>" in plain words (a refusal with no command id, such as a malformed line, is shown above the list):

| Reason | Meaning |
|---|---|
| `already pending` | the test is already waiting to run (retry of a finished test, or add) |
| `in progress` | go to the test that is running now; use Retry test |
| `not run yet` | retry of a test that has not started |
| `fork replay` | the run is a fork replay; it takes no commands |
| `run finishing` | the last test has ended |
| `unknown module` | the run cannot run that test |
| `needs a target` | add or go to `juiceshop` with no target configured |
| `already ending for a retry` | a second retry of the attempt in progress |
| `command file too large` | the command file passed 64 KB |
| malformed line (`not a JSON object`, `missing ...`, `unknown op`, `by must be ...`, ...) | the harness could not read the command |

Earlier attempts' conversation files are kept with `.attempt<N>` in the name.
