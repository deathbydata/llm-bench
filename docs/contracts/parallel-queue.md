# Contract: parallel queue

Between the queue engine (`runqueue.py`), run control (`dashboard.py`) and the pages and clients that read the queue. Issue #241, stage 1. User-facing text: [run control](../run-control.md#run-queue-control--queue).

## Which items run together

- **Lane:** the host:port of a `models.json` entry's `endpoint` (`localhost` = `127.0.0.1`; two host names of one server count as two lanes). An item holds the lanes of all its `--models`. Items sharing no lane run together, up to the setting `max_parallel` (default 4, 1 to 16). With 1 they run one at a time and the head of the queue blocks the rest.
- **Rule a:** an item naming a local or unknown model, or no `--models`, runs alone. It starts only once nothing runs, so later remote items can pass it.
- **Rule b:** at most one running item has a scan-type module (`scan`, `scanplus`, `juiceshop`): their ports are fixed.
- A waiting item whose lane is busy, or that rule a or b holds, is passed over for a later one that can start. One held by an unmet precondition keeps its place before later items of its own lane only.
- The settle gap and the load-failure retry wait belong to what the ended item used: its lanes, or everything when it ran alone.
- A manual launch or tune is one at a time, is refused while any queue item runs, and nothing starts beside it.
- After a dashboard restart every item whose process still runs is adopted and watched, each on its lane.
- Result stamps are reserved, so two runs starting in the same second never share a file name. `history.csv` and `calls.jsonl` are written under a lock file.

## Lane-idle check

- Applies before a remote item starts, for entries with `"server": "llama"`, also with `max_parallel` 1.
- `GET <endpoint without /v1>/metrics` with the entry's key. `llamacpp:requests_processing` and `llamacpp:requests_deferred` must be 0 on two reads 10 s apart.
- In use: held with "lane <host:port> is busy with another client", rechecked every 15 s for as long as the lane stays busy. The item is never skipped for a busy lane, and it holds back only items for the same lane.
- A read that fails (for instance a server started without `--metrics`) does not block.

## State and info shapes

- `GET /api/queue` adds `running`: `[{id, pid, proc_created, call_id, lanes, scan, adopted, stopping, started_t, time_limit_min}]` (`lanes` null = runs alone) and `waits`: `[{id, since, reasons, next}]`. `current`, `adopted`, `holds_slot` and `waiting_on` describe the first. A locked remote device gets `lanes` as null.
- `GET /api/control/info` adds `active_calls`: `[{id, kind, queue_item}]` and `queue.running_items`: `[{id, call_id, pid, proc_created, stopping}]`. `active`, `active_kind` and `queue.running` name the first.

## Cancel and stop

- `POST /api/control/queue/cancel` takes an optional `id`. Without it, it cancels the only running item and is refused (400) when several run.
- `POST /api/control/stop` with several running stops nothing and says so.
- Hard stop on the Live monitor cancels only the queue item that owns the recording shown, and does not pause the queue.

## Matching a recording to an item

- A recording belongs to the item whose process wrote it: `run_start` `pid` and `pid_created` equal the item's `pid` and `proc_created`, and it did not start before the item.
- A `run_start` that names no process counts by its start time, and only while a single item runs.
- There is no extend route: an accepted `retry`, `goto` or `add` command extends the time limit of the item that owns the recording.

## Seam for stage 2

Rule b is the `SCAN_PORTS` resource in `runqueue.py`, held beside an item's lanes. Stage 2 gives each run its own port block, which replaces that resource (the queue side is not built).

The engine side is `bench_fit.py --scan-block N` (0 to 15, default 0; `engine/scan_block.py`). Block 0 is the configured ports. Block N adds 1000*N to `scan.target_port` (18080), `scanplus.ports` (18181-18183) and `scanplus.range` (18180-18189), so two runs may scan at the same time only in different blocks. The block changes no fingerprint: `module_fps` hashes the config as it was before the block. For N > 0 the row and `run_start` carry `scan_block`: `{block, target_port, ports, range}`. If a port of the block is already in use, the run ends with exit code 1 and an error naming the port, before a server starts or a model is asked. ZAP's own port avoids the ports of every block.
