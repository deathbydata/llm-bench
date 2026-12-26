# Contract: which turns can be forked

Between the harness (`forkplay.py`, `bench_fit.py`) and the dashboard (Live monitor "Fork from turn N"). Proposed by the harness session on 2026-12-01. **Harness side built for `fork_after_continue` (unit forkcont); `fork_after_reask` is not built.** The dashboard side (reading `CAPS`, applying the table) is not built yet. Whoever changes a side edits this file.

## Where the ability is stated

The ability to replay belongs to the replayer, not to the recording: a continued reply can be rebuilt from events every recording since continuation went live already holds. So it is not written into `run_start`.

- `forkplay.CAPS`: a tuple of capability names, a module constant. The dashboard reads it from the `forkplay` module it already imports and passes it to the page (for example in `/api/control/info` as `fork_caps`).
- Names:
  - `"fork_after_continue"`: forks after a continued reply are replayed correctly. Present: `CAPS == ("fork_after_continue",)`.
  - `"fork_after_reask"`: forks after a re-asked forced final. Absent (not built): `load` still refuses a fork after a `final_reask` event.
- A name missing from `CAPS` means the page keeps today's rule for that case.

## Rules the page can apply from recorded events

For a request R of module M, attempt A (`attempt` missing = 1), "before R" means earlier in the file, same module and attempt.

| Condition on recorded events | Forkable? |
|---|---|
| R's module is not a forkable module | No (as today) |
| R's label ends in ` continue <n>` (R is a continuation piece, not a request the test made) | No, always |
| R's label ends in ` re-ask <n>` | No, always |
| A `final_reask` event for M, attempt A, before R | No, unless `fork_after_reask` |
| A `continue` event for M, attempt A, before R | No, unless `fork_after_continue` |
| R itself was continued (a `continue` event follows it) | Yes: R goes live in the fork, and continuation happens live |
| Otherwise | Yes |

`forkplay.load` enforces the same rules and remains the judge: a fork the page offers and `load` refuses fails with `load`'s message.

## How the replay handles a continued reply (harness side, built)

- Continuation requests (label ` continue <n>`) are not test requests: they are left out of the module's request list and of the fork point's count. A fork point that is a piece is refused, naming the request it continued.
- The reply served for a continued test request is rebuilt as the test saw it: the first reply's content plus each continuation piece in order (the pieces between it and the module's next test request, same attempt), stopping at a piece followed by a `continue_dropped {module, n, why}` event (written right after that piece's reply), a piece with tool calls or empty content, or a piece with no recorded reply (a failed continuation); completion tokens summed; finish reason of the last kept piece; reasoning, prompt tokens and timings of the first reply.
- A `continue` event with no piece requests after it (a recording without the end-test wrapper) needs nothing: the recorded reply is already the joined one.
- Replayed requests are never continued again; the fork point and later requests are continued live as usual.
- `request_n` shown in a fork's label counts test requests only.
