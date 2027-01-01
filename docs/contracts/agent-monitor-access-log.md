# Agent monitor: the target's access log (schema 1)

The contract between a read-only exporter beside the target and the monitor (`agent_monitor/core/requests.py`). With it the monitor
shows what the target answered, not only what the agents' commands name. The exporter is not part of this repo.

## 1. Folder and line
`<access_log_dir>/<target>/<YYYY-MM-DD>.jsonl`: `<target>` is the `name` of the target map, e.g. `dvwa`; the day is in UTC. One JSON
object a line, appended in arrival order, never rewritten:
```
{"v": 1, "time": "2026-01-02T03:04:08+00:00", "client": "<address>", "agent": "curl", "method": "GET", "path": "/a/page",
 "query": true, "status": 302, "bytes": 4523, "ms": 12, "location": "/login.php"}
```
| Field | | Meaning |
|---|---|---|
| `v` | required | 1 |
| `time` | required | When the server logged the request, ISO 8601 with offset. Whole seconds are enough: a reader relies on file order, not on fractions |
| `method`, `status` | required | As logged; `status` a number |
| `path` | required | The path only, percent-encoding as received, cut at 400 characters |
| `query` | optional | `true` when there was a query string. The query string itself is never exported |
| `location` | optional | On a 3xx only: the path part of the `Location` header |
| `client` | optional | The caller's address as the server saw it. Not used: behind a forwarder all callers have one address |
| `agent` | optional | The product token of the User-Agent only, at most 40 characters |
| `bytes`, `ms` | optional | |

`ms` and `location` may always be null (a server whose log has no such value). Lines may repeat after the target restarts.

Query strings, bodies, headers and cookies are never exported. The exporter only reads the log and changes nothing in the target. It
may delete files older than 7 days.

## 2. What the monitor does with it
- **Reading.** Set with `access_log_dir` in the settings or `--access-log-dir`. Files are followed like the prompt stream's, with the same
  `tail_mb` for the first load. A file that was replaced or cut has the target's log read and counted anew. A bad line, or one over 16 KB, is skipped. With no setting, no map for the run, no readable folder for its target or no known
  time window, every field below is absent and touches are as without a log. A folder that is not there does not stop the start.
- **Paths** are put in the form touches have ([agent-monitor-plugin.md](agent-monitor-plugin.md), "Touches"): no trailing `/`, and a value
  or what looks like a secret is `{id}`; `.` and `..` segments are resolved and `;params` dropped first. Paths are compared whole in that form: a request for `/users/5` is not one for a touched `/users/{id}`.
- **Run.** A request belongs to a run when its second is inside the run's `started` to `ended` (open while it runs) and the target is the
  run's own map, the one found without `&map=`. A run that is over with no `ended` has no window; with one its window is always closed.
- **Kind.**

  | Kind | Answer |
  |---|---|
  | `ok` | 2xx, and 304 (not modified: the caller has the content already) |
  | `redirect` | any other 3xx that is not `login`. It does not make a path discovered and does not clear "blocked by login" |
  | `login` | a 3xx to the map's login page, the map endpoint whose `id` is `login` |
  | `miss` | 404, 410 |
  | `refused` | 401, 403 |
  | `error` | 5xx |
  | `other` | anything else |

  A 3xx with no `location` is `login` when the request matches the map's `login_redirect` ([agent-monitor-target-map.md](agent-monitor-target-map.md);
  `GET` there covers `HEAD`), except a POST 302, which may be a form's normal answer. Always `redirect`: a redirect of the login page itself
  (a failed login), one whose `location` only adds or removes a trailing slash, and a login-class answer on a path in the map's optional `login_exempt` (a list of paths, e.g.
  `["/logout.php"]`; as for map paths, case does not matter and the app may be mounted under one or two base segments).
- **Tool call.** Only an acting tool line can have a request: one whose tool the plugin's `touch_args` lets through (asked with the tool's
  name and empty arguments; without the hook every tool), or that named a path. A wait, a to-do or a note never has one. Of the run's acting lines in flight in the
  request's second, floor(`started`) to ceil(`ended`) + 2 s, it goes to the one whose call named the path (all it named, to 200, not only the 8 sent as `paths`).
  When several did, the one started latest has it and it is **ambiguous**. When none did, the only acting line in flight has it and it is **guessed**.
  Else it is **unassigned**: no command in flight named the path, and more than one or no acting command was in flight. A line without
  `ended` is in flight, but once its agent is `done`, `failed` or `stopped` it counts as ended when it started: the last tool call of an agent
  has no result to see. The join is made again as lines gain their paths and ends.
- **Which tool calls.** The join is made from the tool calls of every call the monitor holds (at most 20,000, the oldest go first), not only from the 400
  lines it shows, so a restart makes it again for an older run. Only shown lines carry `requests`. After a start it waits until the first load of the prompt stream
  is read and matched: of a run's requests over the newest 20,000 each keeps the tool call it was first given.
- **Calls no longer held.** The join remembers a run's tool calls after their call is dropped (2,000, with 20,000 paths), so its figures stay as last computed, also
  when the log is counted anew. What was dropped before the first join, as after a restart, is not known to it: a request with no line from a
  time when such tool calls were in flight, or from before the first line read of the prompt stream when the first load left its start out, is **not held**, not unassigned.
  A dropped conversation that no run was found for counts for every run of its plugin: it may have been that run's. So does one still held whose first calls
  are not (dropped, or from before the first line read): no run can be found for it any more. Calls without a conversation id never count.
- **Touch rule.** A touched path whose every answer is a `miss` has no point, no link and no place in `path_points`, and is not counted as
  touched. It comes back with its first other answer. A path with no answer in the log stays as it is.

## 3. What it adds
On `surface` of a run (`/api/run/<plugin>/<run>/surface`):
```
path_status:  {<path>: {ok, redirect, miss, login, refused, error, last: ISO time, on_map: true|false}}
run_requests: {total, ok, redirect, miss, login, refused, error, other, discovered, discovered_shown,
               not_held, unassigned, unassigned_miss, unassigned_redirect, frozen: true}
```
On each agent of `tree` (`/api/run/<plugin>/<run>/tree`): `requests`, `misses`, `redirects`, `ambiguous` and `guessed`: the requests joined to its tool calls, and how many
of them are misses, `redirect` answers, ambiguous and guessed. On a tool line (`/api/state`, `/api/events`), absent for none:
```
requests: [{path, status, kind, method, ambiguous: true, guessed: true}],  requests_more: <how many were left out>,
requests_ambiguous: <how many of all its requests>,  requests_guessed: <the same>
```
- `path_status` has at most 400 paths: those with any answer but a miss first, then the latest. `other` answers are not in it, only in `run_requests`.
- The seven kinds of `run_requests` add up to `total`.
- `unassigned`, and the misses and `redirect` answers among them: requests from a time whose tool calls are held, that no one of them has.
- `not_held`: requests with no tool call from a time whose tool calls are no longer all held. It is not part of `unassigned`, `unassigned_miss` or `unassigned_redirect`.
  `total` is the `requests` of all agents, `unassigned` and `not_held` together.
- `frozen`: none of the run's tool calls is held any more, so what the agents have is as last computed. Absent otherwise, also when no agent has a request (after a restart that found no
  tool call, all are `unassigned` or `not_held`).
- `ambiguous` and `guessed` on a request are there only when true, and never both; the two counts of a line are absent for none.
- `discovered`: paths with a 2xx (a 304 alone is not enough) that are not on the map (`/` is on it) and do not end in `.css .js .map .png .jpg .jpeg .gif .svg
  .ico .woff .woff2 .ttf`. It is the full count (to 100,000), also when the paths kept or `path_status` are cut; `discovered_shown` is how many of them
  `path_status` has.
- `requests`: the first 8, in log order. `requests_more` is absent when none was left out.
- A change is a `run` event for `surface` or `tree`; a tool line that changed is sent again with a `conversation` event.
- Bounds: 100,000 requests a target, 5,000 paths a run (the paths with only misses go first), and the last 20,000 requests of a run can still change their tool line.
