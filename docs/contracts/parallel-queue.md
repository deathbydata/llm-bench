# Contract: parallel queue

Between the queue engine (`runqueue.py`), run control (`dashboard.py`) and the pages and clients that read the queue. Issue #241 (run several queue items at once), stages 1 and 2. User-facing text: [run control](../run-control.md#run-queue-control--queue).

## Which items run together

- **Lane:** the host:port of a `models.json` entry's `endpoint` (`localhost` = `127.0.0.1`; two host names of one server count as two lanes). An item holds the lanes of all its `--models`. Items sharing no lane run together, up to the setting `max_parallel` (0 to 16, default 0 = automatic: one per lane, at most 16; a value already in the queue file is kept). With 1 they run one at a time and the head of the queue blocks the rest.
- **Rule a:** an item naming a local or unknown model, or no `--models`, runs alone. It starts only once nothing runs, so later remote items can pass it.
- **Rule b:** at most one running item has the `juiceshop` module: it is one external target.
- **Scan cap:** running items with a scan-type module (`scan`, `scanplus`, `juiceshop`) are at most `scan_max` (0 to 16, default 0 = automatic: as many as llama-server lanes that answer, at least one). One held by the cap or by rule b is passed over, with no reason listed.
- **Memory guard:** a scan item does not start beside another running one while free RAM is below `scan_min_free_ram_gb` (default 2.5). It waits with the reason in `waits`, is never skipped for it, and later scan items do not pass it. It never holds the only scan item or an item without a scan-type module.
- A waiting item whose lane is busy, or that rule a, rule b or the scan cap holds, is passed over for a later one that can start. One held by an unmet precondition keeps its place before later items of its own lane only.
- The settle gap and the load-failure retry wait belong to what the ended item used: its lanes, or everything when it ran alone.
- A manual launch or tune is one at a time, is refused while any queue item runs, and nothing starts beside it.
- After a dashboard restart every item whose process still runs is adopted and watched, each on its lane.
- Result stamps are reserved, so two runs starting in the same second never share a file name. `history.csv` and `calls.jsonl` are written under a lock file.

## Scan port blocks

- Each running item with a scan-type module holds one block, 0 to 15. Block N is ports 18080 and 18180-18189 plus 1000*N; block 0 is the usual ports. The queue counts from these default ports and does not read `scan` or `scanplus` in the config.
- An item takes the lowest block that no running item holds and on whose ports nothing listens. If none is free it is held with "no block of scan ports is free". A local-model item, and every item with `max_parallel` 1, always takes block 0.
- A fork of a scan-type request runs on its parent's block (`run_start.scan_block.block`, else 0), queued or launched by hand: the messages it replays name those ports. While a running item holds that block it is passed over.
- The block is stored on the item as `scan_block` (null = no scan-type module) and kept when the item is adopted after a restart. A running item stored without one, from before blocks existed, counts as block 0.
- The run gets `--scan-block N` only for N > 0. The option is refused in an item's own arguments and in a manual launch.
- Before the start, ports 8090 and 18080 + 1000*N are checked again.

## Lane health

- Every 15 s the runner asks each distinct lane of the `"server": "llama"` entries `GET <endpoint without /v1>/health`, without a key, redirect or proxy, 2 s at most, on a thread of its own. A lane is up on HTTP 200, so not while its server loads a model. Nothing holds a fixed number of lanes.
- An item with a lane that is down is held with "lane <host:port> is not answering", also when the scan cap would hold it. Like any unmet precondition it is skipped after `precheck_wait_s`, counted afresh once the lane has answered.
- With `max_parallel` 1 the answers are listed but hold nothing.

## Lane-idle check

- Applies before a remote item starts, for entries with `"server": "llama"`, also with `max_parallel` 1.
- `GET <endpoint without /v1>/metrics` with the entry's key. `llamacpp:requests_processing` and `llamacpp:requests_deferred` must be 0 on two reads 10 s apart.
- In use: held with "lane <host:port> is busy with another client", rechecked every 15 s for as long as the lane stays busy. The item is never skipped for a busy lane, and it holds back only items for the same lane.
- A read that fails (for instance a server started without `--metrics`) does not block.

## State and info shapes

- `GET /api/queue` adds `running`: `[{id, pid, proc_created, call_id, lanes, scan, scan_block, adopted, stopping, started_t, time_limit_min}]` (`lanes` null = runs alone; `scan_block` null = no scan-type module), `waits`: `[{id, since, reasons, next}]` and `lanes`: `[{lane, up, checked_t}]` (`up` null = not asked yet; `checked_t` is wall time). `current`, `adopted`, `holds_slot` and `waiting_on` describe the first. A locked remote device gets both `lanes` fields as null.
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

The queue side is "Scan port blocks" above. An older version refuses a queue file that has the settings `scan_max` and `scan_min_free_ram_gb` ("unknown setting"): after going back, take both out of the file, and set `max_parallel` to 1 or more if it is 0.

The engine side is `bench_fit.py --scan-block N` (0 to 15, default 0; `engine/scan_block.py`). Block 0 is the configured ports. Block N adds 1000*N to `scan.target_port` (18080), `scanplus.ports` (18181-18183) and `scanplus.range` (18180-18189), so two runs may scan at the same time only in different blocks. The block changes no fingerprint: `module_fps` hashes the config as it was before the block. For N > 0 the row and `run_start` carry `scan_block`: `{block, target_port, ports, range}`. For N > 0, if a port of the block is already in use, the run ends with exit code 1 and an error naming the port, before a server starts or a model is asked. ZAP's own port avoids the ports of every block.
