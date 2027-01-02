# Alerts and updates: the bell's contract

What the dashboard detects for the notification bell, where it keeps it, and its two routes. Code: `alerts.py` (imports nothing of the
dashboard or the engine), wired in `dashboard.py` (`alert_monitor`). Test: `tests/alerts_selftest.py`.

## Routes
`GET /api/alerts` (`?dismissed=1` includes dismissed events) gives `{"seq", "events", "unreviewed": {"alerts", "updates"}}`, events by
`last_time`, newest first. `seq` grows with every change. `unreviewed` counts what is not dismissed, with or without `dismissed=1`.

| Event field | Type | Meaning |
|---|---|---|
| `id` | string | Opaque |
| `kind` | string | `alert` or `update` |
| `type` | string | See Triggers |
| `severity` | string | `red`, `amber`, or `mint` (every update) |
| `title` | string | Ready to show |
| `lane`, `model`, `caller`, `route` | string or null | From the call record, or the lane or queue item |
| `number` | string or null | The key figure, ready to show, for example `212 s, still generating` |
| `time`, `last_time` | string | UTC, ISO 8601: first and latest occurrence |
| `count` | int | Folded repeats, 1 for a single one |
| `evidence` | string[] | At most 8 short lines: numbers, names and times, never prompt or reply text |
| `focus` | object or null | `{"page": "tap" or "queue", "query": {}}`; for a call `query` is `{"tp": <log id>}` |
| `dismissed` | bool | |

`POST /api/alerts/dismiss` with `{"ids": [...]}` (at most 500; unknown ids are ignored) gives `{"ok": true, "dismissed": n}`. 400: a bad
body. 500: it could not be saved, and nothing was dismissed.

**Gates.** The GET is open to every client the dashboard serves, like `/api/tap`. A remote device (`--lan`) that has not logged in gets no
`model_change` or `run_*` events, as `/api/lanes` and `/api/queue` hide the same facts. The POST passes the same gate as `/api/control/*`:
private client, login for a remote device, Host, JSON content type, `X-Bench-Token`, Origin, and `--control` (else 403).

## Triggers
| Type | Severity | When | Repeats fold by |
|---|---|---|---|
| `runaway` | red | A chat call runs for more than 180 s, or ends with finish reason `length` at 8,192 or more output tokens. When the call ends, its row shows how | lane, route |
| `client_gone` | amber | 3 or more disconnects (`client_gone`, or a message starting with `499`) on one route within 5 minutes; each further one counts | route |
| `time_limit` | amber | A call ends in error after 590 s or more | lane, route |
| `empty_answer` | amber | A chat call ends `ok` with no text and no tool call | lane, route |
| `agent_start` | mint | First call of a new conversation id; `number` is the agents active on the route in the last 10 minutes | route, caller |
| `run_start`, `run_resume`, `run_finish` | mint | A benchmark queue item starts, starts again (attempt 2 or later), or ends in any state | item |
| `model_change` | mint | A lane's server names another model than at the last look (a lane that does not answer keeps its last model) | lane, new model |

A repeat joins the open row with the same type and fold; after a dismissal it starts a new row. One call never counts twice.

**Left out** (`LEFT_OUT` in `alerts.py`), until there is data:
- `pool_full`: the use of a lane's context pool is not read anywhere.
- `slow_first`: the time to first token is only known when the call ends.
- `slow_tokens`: tokens per second per slot is only an estimate per finished call.
- `lane_trouble`: a restart between two health checks is not seen.
- `unit_finish`: the ledger has no pass counts.
- `framework_run`: the call records have no run id, so a framework run's start, resume and finish are not seen.

**Adding one:** a function marked `@trigger(type, source)` and an entry in `THRESHOLDS`, both in `alerts.py`.

## Thresholds
`THRESHOLDS` in `alerts.py` holds the defaults. The object `alerts` in `settings.json` overrides single values, for example
`{"alerts": {"runaway": {"running_s": 240}}}`; a value that is not a number above 0 is ignored. Edit the file by hand: the Settings page
does not show it, and a save there keeps it. It is read on every pass.

## Sources and storage
- One pass every 15 seconds on its own thread, so a slow log folder never holds up a page or the run queue.
- Calls: the two newest day files of the gateway's log ([prompt-stream.md](prompt-stream.md)), only the bytes added since the last pass. `prompttap` logs are not
  read: they have no route or lane, and a call through both would count twice.
- Queue items: only with `--control`. Lanes: the models config's `lane` entries, asked at most once a minute (the same `GET /props` as `/api/lanes`).
  A lane's name here is its config entry; in call events it is the gateway's deployment name.
- `<results>/alerts/events.json`: the newest 500 events, the dismissed state and how far each source was read. Written whole to a temp file, then
  replaced. A missing or damaged file starts empty. The first look at a source reports nothing old; after a restart the calls of the last 24 hours
  not read yet, queue changes and lane changes are reported.

## Limits
- The records do not say how many tokens a running call has made, so `runaway` goes by time, and time spent waiting in the server's queue counts too.
- A running call is not reported once its log has been silent for 30 minutes or it started over an hour ago: its writer was stopped.
- A queue item that starts and ends between two passes shows only its end.
