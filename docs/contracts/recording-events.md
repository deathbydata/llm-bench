# Contract: compaction, forced-final and verdict events in a recording

Between the harness (`recorder.py`, `bench_fit.py`) and the dashboard (Live monitor, run pages). Asked for by the user on 2026-12-01 after a logging audit. Proposed by the harness session; **being built in `unit/logfix`**; the builder corrects this file to what was built. Whoever changes a side edits this file.

Rule for all of it: recorded from the request layer, the recorder or the harness wrappers. No file or function that feeds a test fingerprint changes; every `module_fp` and `config_fp` stays the same. Rows, scores, request ids, numbering and existing events are unchanged, except the forced-final label below.

## `compact` event

Written by the recorder when a request of a continuing conversation carries earlier messages that differ from what the previous request of the same module and attempt carried (a test elided old tool results or dropped messages to fit the context).

`{ev: "compact", id: <request id it precedes>, module, changed: [{index, role, before_len, after_len}], dropped: <messages removed>, chars_before, chars_after}`

- Written just before that request's `request` event.
- `new_messages` of the request keeps its meaning (messages new since the previous request); a compaction must no longer make the recorder record the whole conversation again as if it were new.
- The replay of a recording should show a changed message as the model saw it from that request on: the event gives the index and new length; the new text of each changed message is in `changed[].content` (clipped like any message).
- `list` fields are capped (first 200 changed messages).

## `forced_final` event

Written by the harness when a request is a test's forced final (the turn cap was reached, or End test was pressed, and the test asks for its final answer with its forcing prompt).

`{ev: "forced_final", id: <request id>, module, why: "turn_cap" | "end_test"}`

- Written right after the `request` event it describes.
- That request's `label` becomes `<module> final` (scanplus: `<its level label> final`). Re-asks keep their ` re-ask <n>` suffix after it.
- Applies to hard, scan, scanplus, juiceshop, and agent when it gains nothing new (agent has no forced final; when it reaches its turn cap with no answer a `problem {kind: "no_answer"}` is written instead).

## Verdict (`score`) events for scan, scanplus, juiceshop, agent

After the test returns, the harness wrapper writes one `score` event per planted finding / challenge / check, in the shape `hard` and the code tests already use (`checks`), built from the returned result. The existing whole-row `score` event stays and stays last.

## Tool results

`scan`, `scanplus` (unit `scan-toolrec`) and `juiceshop` record one ordinary `tool_result` event per tool message, tied by `id` to the reply that made the call.

## Dashboard side (not built)

- Scrub strip and turn list: mark compaction and forced-final turns; show a compacted message as elided from that turn on.
- Checks panel for scan, scanplus, juiceshop, agent from the new `score` events.
- Unknown events must stay harmless on older pages.
