# Agent monitor: ARTEX export files (schema 1)

Status: draft. The contract between the exporter that runs beside ARTEX and the monitor's ARTEX plugin
(`agent_monitor/plugins/artex/`). ARTEX's data reaches the monitor as plain files. The monitor only reads
them: it holds no ARTEX login and makes no call to it. The exporter is not part of this repo.

## 1. The exporter
- Reads ARTEX's Postgres database with a read-only role (SELECT only) and never writes to ARTEX.
- Writes one folder per task under one export folder, `artex_runs_dir` in the monitor's settings.
- Writes every file whole to a temp name and renames it over the old one, so a reader never sees half a file.
- Polls every 5 to 15 seconds while a task runs, writes once more when it ends, and nothing after that.
- Cuts text to the lengths below. No request or response bodies, cookies, tokens or passwords in any file.

## 2. Folder
```
<artex_runs_dir>/<task id>/
  task.json       the run
  agents.json     the roles: goals, planner, worker
  findings.json   what ARTEX reported
  surface.json    endpoints ARTEX knows
  usage.json      token totals
  calls.json      one row per model call, for matching
  plan.json       ARTEX's exploration steps
```
A file ARTEX has nothing for is left out; the monitor shows nothing for it. The run's id is the folder's name.

## 3. Shapes
The words are the monitor's own; the exporter maps ARTEX's words onto them and passes the original in `raw`.
```
task.json      {"schema": 1, "id", "name", "target", "status": "running|ended|failed|interrupted", "started", "ended",
                "exported": time of this write, "raw"?, "addresses"?: ["scheme://host:port"]}
agents.json    {"agents": [{"id", "name", "role", "status": "running|waiting|done|failed|stopped",
                "task" (at most 300 characters), "error", "raw"?}]}
findings.json  {"findings": [{"id", "rule", "level": "critical|error|warning|note", "raw", "title" (at most 200),
                "location" (path only, no query), "agent", "time"}]}
surface.json   {"points": [{"id", "label" (path only), "kind", "state": "untested|clean|vulnerable|blocked", "depth"?, "raw"?}],
                "links"?: [{"agent", "point", "time"}]}
usage.json     {"requests", "input_tokens", "output_tokens", "cached_tokens"}
calls.json     {"calls": [{"time", "agent", "input_tokens", "output_tokens", "status"}]}     the newest 2,000
plan.json      {"todos": [{"id", "agent", "title" (at most 200), "status": the state as ARTEX words it, "updated"}]}
```
Times are ISO 8601 UTC. `depth` only if ARTEX records how far a breach went. A task whose `schema` is not 1 is not shown.

## 4. Sources and mappings
| File, field | From | Rule |
|---|---|---|
| task.json | `tasks` (`created_at`, `first_run_at`, `run_segment_started_at`, `active_run_seconds`, `completed_at`, `paused`) | |
| task.json `target` | `task_scope.domain` | The first root domain |
| task.json `addresses` | the distinct scheme://host:port of the task's `assets` URLs | Optional. Without it only a target written with its port is matched |
| task.json `status` | derived | `tasks.status` can say "created" for a task that runs, so it is not used. `running`: a model call in the last 3 minutes, or an open run segment. `ended`: `completed_at` is set. Otherwise `interrupted` once it has calls; a task without calls is left out |
| agents.json | the distinct `llm_usage.worker` values; `agents` where it adds a name | One agent per role (`goals`, `planner`, `worker`), no parent. Two workers at once are both `worker`. `reporter` is added when the task has reporter calls (below) |
| findings.json | `findings`, and `finding_cases` where it holds the severity | |
| findings.json `level` | severity | critical: `critical`; high: `error`; medium: `warning`; low, info and anything else: `note`. The page shows ARTEX's own word, from `raw`; the level picks the colour and the order |
| findings.json `location` | `findings.asset_ids` to `assets.url` | The path of the first asset, without its query; left out when there is none |
| surface.json `points` | `assets`, `task_asset_links` | One point per distinct URL path. `vulnerable` when a finding names the asset, otherwise `untested`. ARTEX does not record "tested and clean", so `clean` is never written |
| surface.json `links` | none | Left out: the monitor adds touched paths from the tool calls it sees |
| usage.json | sums over `llm_usage` | `cached_tokens` is the sum of `cache_read`. The reporter's calls are included |
| calls.json | `llm_usage` | One row per model call. **Rows with 0 input and 0 output tokens are left out**: they are failed calls and look alike. The reporter's calls are included, with the agent `reporter` |
| plan.json | `exploration_nodes` (title, state, owner) | ARTEX's states (open, running, done, confirmed, blocked, origin) are steps of its exploration, not of an endpoint, so they are the plan and not on the target map |

**The reporter.** ARTEX logs the calls of its report-writing agent in `llm_usage` with no `task_id` and an empty `worker`. The exporter gives such a row to
the one task whose span holds its time, and leaves it out when no task or more than one does. The span starts at `first_run_at`, else `created_at`. It ends
at `completed_at`; without one, at the present for the task that started last, and at the task's own last call for any other. So a task left open long
ago does not claim a later task's reports.

The plugin shows plan steps as `todo` (open, blocked and any other word), `active` (running) or `done` (done, confirmed), with
ARTEX's word in `raw`.

## 5. Matching conversations to roles
The prompt stream carries the caller `artex` and a conversation id, but no task and no role. `llm_usage` has every call with its
time, task, role and token counts. The plugin's `match` places a conversation on a role only when all of this holds:
- its caller is `artex`, and the stream gives the token counts of a call (`first_usage`), which are not 0 and 0. The first such call
  decides; those before it ended without counts (they failed, mostly);
- its first call and the deciding one both began within the task's span: from `started` to `ended`; for a running task to now; for a task that stopped
  without an `ended`, to `exported`;
- exactly one row of the task's calls.json has the same input and output counts and a time within 120 seconds of the deciding call's, and
  agents.json lists that row's role;
- no other task could claim the deciding call.

Everything else is no match, and the page shows the conversation without a role. That includes every doubt: a row with the same
counts whose time cannot be read or whose counts are not whole numbers (`"500"`), a full calls.json (2,000 rows) that may have lost an older row, and another task that was on at
the time and has such a row, or whose calls.json is missing or cannot be read.

What the rule cannot see:
- Only the first call with counts decides. A conversation whose later calls belong to another role stays with that one's; if a call
  without counts before it was another role's, that does not show.
- It decides on the rows written so far. A second row with the same counts that is exported later does not undo a match.
- The rule assumes that the stream and `llm_usage` count tokens alike. No self-test can show that; a real run does.

## 6. For the exporter's owner
- Where the export folder is, and that the monitor's machine can read it.
- The read-only database role.
- Whether a conversation in the prompt stream stays within one ARTEX role.

## 7. Changes
- Optional `addresses` in task.json; the schema stays 1.
- 2026-12-31: a conversation whose first call failed is matched by its first call with token counts.
