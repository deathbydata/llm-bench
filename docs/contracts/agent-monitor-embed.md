# The agent monitor inside the dashboard: contract

The dashboard can start the agent live monitor ([agent-monitor.md](../agent-monitor.md)) beside itself: the monitor's own server, on
its own loopback port, in a daemon thread of the dashboard's process. No monitor request passes through the dashboard. Code:
`agent_monitor/embed.py` (imports nothing of the dashboard) and `AgentMonitor` in `dashboard.py`. Tests:
`agent_monitor/tests/selftest_embed.py` and `selftest_agent_monitor` in `dashboard.py`.

## Settings block
The object `agent_monitor` in the dashboard's `settings.json`. Edit it by hand: the Settings page does not show it, and a save there keeps
it. It is read once, when the dashboard starts.
```
{"agent_monitor": {"enabled": true, "prompt_stream_dir": "/path/to/stream", "strix_runs_dir": "/path/to/strix_runs"}}
```
| Key | Default | Meaning |
|---|---|---|
| `enabled` | false | Only `true` starts it. Absent or anything else: no thread, no import of `agent_monitor` |
| `port` | 0 | Port on 127.0.0.1; 0 takes any free one. The ports the monitor refuses stay refused |
| any other key | | Passed to the monitor as it is: the keys of its own settings file. `agent_monitor/settings.json` is not read |

**Failure.** A wrong setting, a data folder that is set but not there, a taken port or a failed import gives one log line,
`agent monitor: not started (...)`, without the value. The dashboard goes on without the monitor and does not try again.
The start has its own thread, so a slow network folder does not hold up the dashboard; until it is done, `running` is false.
A folder that goes away later is handled by the monitor itself. The monitor is closed, thread and port, when the dashboard shuts down.

## `GET /api/monitor/info`
`{"enabled": bool, "running": bool, "url": string or null}`. `url` is `http://127.0.0.1:<port>/`, given only while the monitor runs and only
to a client whose connection comes from exactly `127.0.0.1` or `::1`. Every other client gets null, also one that has logged in under `--lan`.

## The two header changes
| Server | `Content-Security-Policy` |
|---|---|
| Dashboard | `default-src 'self'; frame-src http://127.0.0.1:<port>` while the monitor runs, for the clients that get the `url`; otherwise `default-src 'self'` as before |
| Monitor | `; frame-ancestors http://127.0.0.1:<dashboard port>` at the end: only the dashboard, opened at that address, may frame it |

Opened as `http://localhost:<port>/` the dashboard is another origin and the browser refuses the frame: use `127.0.0.1`, or link to `url`.
The monitor on its own (`python -m agent_monitor`) sends the header it always sent.

## `embed.start(settings, allow_parent=None)`
Returns a handle with `port`, `running` and `close()`. `allow_parent` is one origin (`http://host:port`); without it the header says
`frame-ancestors 'none'`. Raises `ValueError` (what is wrong, never a value) or `OSError` (the port). It binds 127.0.0.1 only.

## In a container
- Mount the data folders and give their paths inside the container in the block (`prompt_stream_dir`, `strix_runs_dir`, `target_maps_dir`).
- Set a fixed `port` and publish it as one more loopback port, with the same number inside and outside: the `url` and both headers carry it.
- The monitor listens on the container's own 127.0.0.1, and the `url` goes only to a loopback client. Docker's bridge port publishing
  meets neither, so use the host's network (`--network host`).
