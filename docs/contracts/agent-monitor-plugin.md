# Agent monitor: plugin contract (version 1)

Status: version 1. A change to the contract gets a line in "Changes" at the end.

The monitor is a base plus one plugin per agent framework. The base owns the server, the prompt
stream, live updates and the view shells. A plugin tells the base what one framework's runs
look like. This file is what every plugin must supply and what it gets back.

## 1. Folder
```
agent_monitor/plugins/<name>/
  plugin.json   required
  adapter.py    required unless capabilities is empty
  theme.css     optional
  view.js       optional
```
`<name>` is lower-case letters, digits and `-`. The built-in `stream` plugin has only
`plugin.json`.

## 2. plugin.json
```json
{
  "contract": 1,
  "name": "strix",
  "title": "Strix",
  "callers": ["strix"],
  "runs_setting": "strix_runs_dir",
  "capabilities": ["tree", "notes", "plan", "findings", "surface", "usage"],
  "views": ["graph", "target", "panels", "feed"],
  "default_view": "graph"
}
```
| Field | Meaning |
|---|---|
| `contract` | The version of this file the plugin was written for. The base refuses a higher one |
| `callers` | `lab.caller` values of the prompt stream this plugin claims. A caller also belongs to a claimed name when it ends in `-` plus that name (`site2-strix` to `strix`) or begins with that name plus `-` (`strix-site2`); an exact claim wins, then the longest ending, then the longest beginning. A caller claimed by no plugin goes to `stream` |
| `runs_setting` | Name of the key in the untracked settings file that holds the run folder. Never a path |
| `capabilities` | What `adapter.py` supplies (section 3). The base hides every slot whose capability is missing |
| `views` | Which base views make sense for it: `graph`, `target`, `panels`, `feed`. The page offers only these, and `feed` always. `orbit`, the old name of `target`, is still read |
| `default_view` | Optional, one of `views`: what the page opens with. A view the user has chosen, or one in the address, wins while the plugin offers it |

## 3. adapter.py: the data side
A module with one function per declared capability, plus `runs` and `match`. Every function is
read-only, takes no lock, returns plain JSON-able data, and returns the empty value (not an
error) when its source file is missing or half-written. The base caches by file size and mtime
and calls again only on a change.

| Function | Capability | Returns |
|---|---|---|
| `runs(root)` | always | `[run]`, newest first |
| `match(run, conversation)` | always | agent id or `None`; `conversation` = `{id, caller, first_record, first_time}`, `first_user_tail` when it was cut, `first_usage` when known, and `first_usage_time` when that is of a later call |
| `tree(run)` | `tree` | `{agents: [agent], flags: [flag]}` |
| `notes(run)` | `notes` | `[note]` |
| `plan(run)` | `plan` | `{todos: [todo], extras: [section]}` |
| `findings(run)` | `findings` | `[finding]` |
| `surface(run)` | `surface` | `{points: [point], links: [link]}` |
| `usage(run)` | `usage` | `{requests, input_tokens, output_tokens, cached_tokens}` |
| `sequence(run)` | `sequence` | `{steps: [step], current}` |

Two more functions are optional and belong to no capability; the base uses them for touches (section 4):

| Function | Returns |
|---|---|
| `addresses(run)` | Every spelling of the address of the run's target, when the framework rewrites it (Strix does for a loopback target). Without it: `target` alone |
| `touch_args(name, arguments)` | The arguments of a tool call, or None when that tool does not act on the target. Without it every tool counts. Also asked with `{}` as the arguments, to learn whether the tool acts at all: decide by the name |
A hook that fails gives None: no touch, and its error is in `/api/plugins`. The server reaches both through `plugins.hook(name, function)`.

A conversation is one run of calls under a stream id. When a call begins again at the opening after the conversation had gone past it
(a framework's root agent opens every run with the same text), it starts a new conversation, with its own first call, first time and tail.
So it does when the conversation never went past its opening, if its latest call began more than 10 minutes before, or if its only call ended
in an error and began at least 60 seconds before. Sooner than that it is a retry and stays in the conversation.
The first keeps the stream's `gen_ai.conversation.id`; a later one is `<stream id>~<span id of its first call>`, the same whenever the lines are read again.

`match` never guesses: a conversation it cannot place stays without an agent and is shown so.
`first_record` is `{system, messages}` of the conversation's first call. The monitor keeps the first 64 KB
of a message; `first_user_tail` is there only when the first user message was cut, and holds its last
32 KB as text (`""` when that is not known: the message holds more than text, say). The text between
the two is not given.
`first_usage` is `{input_tokens, output_tokens}` of the first call for which the stream gives both, not 0 and 0. Calls before it
ended without them (they failed, mostly); one that still runs is waited for. When it is not the conversation's first call,
`first_usage_time` is when it began (`None` when not known); otherwise the key is absent and `first_time` holds. `first_record` and
`first_time` are always the first call's. With no such call, `first_usage` is the first call's own counts (0 and 0, say), and
absent when the stream does not give both; none is made up. A conversation still without an agent is asked about again once they change.

The Strix adapter reads a run's agents from `.state/agents.json`. While that file is missing or unreadable (Strix may write it late), they come
from `.state/agents.db`, opened read-only: its sessions and the `create_agent` and `stop_agent` calls in it; the root then has no task. While the run is running, agents the file does not list yet are added from the database too; an agent the file has is taken from the file alone.

The Strix adapter takes only a conversation that began within the run, and reads its first user message:
- A sub-agent: the message ends in its identity block, which is its own id, its parent's id, perhaps
  further ancestors' ids in order, then its own task up to the end, each at most 200 characters after the
  one before. Ids and tasks before the block are inherited context and decide nothing. An agent whose
  task is not listed is not matched.
- No match when a word like an id (8 hex digits) that no run lists stands in the block or at most 200
  characters before it (it may be the own id of a sub-agent not written yet; a word of an ancestor's
  task, often quoted there, does not count when it stands before the block), when a listed child of that
  agent, or an agent listed without a parent so far, stands there, when the kept end starts too close to
  the own id to tell, or when two agents fit.
- Without the parent's id: only in a message that was not cut, names that one agent and holds no other
  hex word of 8 or more digits, and still ends in its task. A helper call that only names an agent matches nobody.
- No id: the root, when the run has exactly one agent without a parent and the message is that
  agent's whole task text.
- Another run that was on at the time and could claim it too (it lists the same agent id): no match. By the task alone, that is also
  a run whose root's task is not known, or one started in the last 10 minutes that lists no agent yet.
  A killed run whose file still says running counts as on.

Shapes (a field a framework lacks is left out; the base shows nothing for it):
```
run      {id, name, target, mode, status: running|ended|failed|interrupted, started, ended}
agent    {id, parent, name, status: running|waiting|done|failed|stopped, task, skills[],
          pending, error}
flag     {key, label, level: info|warn|stop}
note     {id, title, text, category, tags[], agent, created, updated}
todo     {id, agent, title, priority, status, updated}
section  {title, rows: [{label, value}]}            free-form plan extras (threat model, ...)
finding  {id, rule, level: critical|error|warning|note, raw?, title, location, agent, time}
         critical is above error; the base lists the worst level first and else keeps the adapter's order
         raw: the framework's own word for the level (`high`, `P1`), shown in place of the level: as text, at most 24 characters
         any other level counts as `note`, and its word is kept in `raw`
point    {id, label, kind, state: untested|follow_up|clean|vulnerable|blocked, depth?, evidence?, inferred?}
         one attack-surface item; depth only if the framework records it (base draws
         vulnerable = through the shell, nothing deeper, when absent)
         follow_up: recorded by the framework and left open; a reader that does not know it shows untested
         inferred: true is set by the base alone: a path only touched, not recorded by the framework
link     {agent, point, recorded: true|false, time, count?, tool?}  false = inferred from tool calls; the base
         adds it, with the number of tool calls and the name of the latest one's tool
step     {id, label, state: todo|active|done}
```
Statuses, levels and states are the base's fixed words: the adapter maps its framework's own
words onto them and may pass the original in `raw` for display.
A run that is not running has `ended`: the framework's own, else the last write or export the adapter knows of. None of its
agents is `running` or `waiting`: the Strix adapter reports those as `stopped`, the framework's word kept in `raw`.

## 4. What the base supplies
- Conversations and calls from the prompt stream, already rebuilt and already matched to agents
  through `match`: `{conversation, agent, caller, lane, calls: [call]}`, `call` =
  `{span, state: running|ok|error, start, duration_ms, tokens_in, tokens_out, new_messages,
  reasoning, tool_calls, tool_results}`.
- Per-agent figures computed from those calls: call count, tokens, last tool call, last lane,
  in flight or not.
- Slots a plugin fills by declaring a capability:

| Slot | Needs | Without it |
|---|---|---|
| Graph and Target nodes | `tree` | one node per conversation, flat |
| Endpoints on the shell, probes and breaches (Target) | `surface` | hidden, unless a target map fits |
| Finding markers on nodes, Findings panel | `findings` | hidden |
| Wiki panel | `notes` | hidden |
| Plan panel | `plan` | hidden |
| Phase rail | `sequence` | hidden |
| Header totals | `usage` | summed from the stream |
| Feed | nothing | always shown |

### Touches
With the `surface` capability the base adds to it what the agents' own tool calls name on the target. One touch is an agent, a
path, the time of the call and the tool's name.
- **Which calls.** Finished calls of a conversation matched to an agent of the run. A running call has no arguments yet, so
  nothing is drawn for it. A reply that ended in an error gives nothing: its tool calls were not made. What an agent says outside
  a tool call is not read.
- **Which tools.** A touch means that the agent acted on the target, not that it named a URL. For Strix `touch_args` lets through
  only whole tool names on an allow-list, `ACTS` in `plugins/strix/adapter.py`: terminal, shell and command execution
  (`exec_command`, `terminal_execute`, `write_stdin`), Python execution (`python_action`), browser actions (`browser_action`,
  `browser_navigate`) and requests (`send_request`, `repeat_request`). Notes, to-dos, creating and messaging agents, reports,
  finishing, thinking, reading the proxy's history and any tool not known make none. A Referer or Origin header value, text
  that `echo` or `printf` only prints, a `#` comment and an output file name (`-o`, `--output`) make no touch. Text piped into
  what requests or runs it (`xargs`, a shell, `while`, `python3`, `nc`, `httpx` and a few more) counts. It is a scan, not a shell:
  text printed to a file that a later command reads is missed, and a `//` comment, a comment behind code in a quoted script, an
  `echo` in one and Python's `print` still count.
  ARTEX lets through `Bash` only.
- **Which addresses.** A URL with the host and port of the run's `target` (or another spelling from `addresses`), or of a `hosts` entry
  of the run's target map; an entry without a port goes with the target's own. `localhost` and `127.0.0.1` are two hosts unless both are named so.
  A URL in the path or query of another one is a value and never counts.
- **Which paths.** Those of such URLs in any argument, of `host:port/path` without a scheme, of what follows a variable that was given
  such a URL in the same text (`$T/rest/x`, `BASE + "/rest/x"`), and each value of a `for` loop over a list written in the text when
  the loop variable stands in one of these. Any other relative path is not taken.
- **What is dropped.** User name and password, query, body and fragment (a `#/route` stays). A segment that is not a plain name (a
  payload, a value, a placeholder such as a variable left open, `{i}`, `$(...)`, `FUZZ` or `§x§`) or looks like a secret (an e-mail address, `name:value`, a JWT, 16 or more hex digits, 20 or
  more mixed letters and digits, any 32 with a digit or without a separator) is `{id}`, as is one over 64 characters; 20 segments and 300 characters are kept; a path of nothing else is none. `.` and `..`
  segments are resolved and `;params` dropped, as in the target's log. A path with `{id}` that is on no recorded point and on no endpoint of the run's
  own target map gets no point and no link, but still joins requests in the log; for a run without a map it gets a point like any other. A short secret that looks like a word (`/reset/hunter2`) cannot be told from a name and stays.
- **In the surface.** A path that a recorded point's label names is on that point (the worst one of several). Else it has a point of
  its own: `{id, label, state: "untested", inferred: true}`, both the path, without `kind`, since nobody named one. Per agent and
  point one link `{agent, point, recorded: false, time, count, tool}`, beside a recorded one if there is any. Recorded points, their
  states, links and findings are never changed. `path_points` beside `points` and `links` is `{path: point id}`: the point each touched
  path is on, the same one its link names. Like `touches_dropped` it is there only once there is a touch.
- **On the tool lines.** Each line of `tool_lines` (`/api/state`, `/api/events`) also says what its own call did. `paths`: the target
  paths that tool call named, by the same rules and the same `touch_args` gate, in alphabetical order, at most 8; one over 200 characters is
  left out, not cut. Absent for none, so also before the call is read, without the `surface` capability and for a conversation with no
  agent. The totals in `links` count every path, also those a line leaves out. `started`: when the reply that made the tool call ended (the line's
  `time`), absent when that is not known. `ended`: when the call that brought the tool's result began, absent until that call's
  messages are read; a call whose result is never seen has none. A line that gains paths is sent again with a `conversation` event, right after the
  `run` event for `surface`. A path dropped over the 2,000 is no longer in `path_points`, though an old line may still name it.
- **With the target's access log** ([agent-monitor-access-log.md](agent-monitor-access-log.md)) a line can also have `requests` and `requests_more`, the
  surface `path_status` and `run_requests`, and each agent of the tree `requests`, `misses` and `redirects`. A touched path the target only ever answered with
  404 or 410 then has no point, no link and no `path_points` entry. An adapter gives none of these.
- **Bounds.** 2,000 distinct paths a run; over it those untouched for longest go, and `touches_dropped` beside `points` and `links` counts
  them (one that comes back and goes again counts twice). `touches_dropped` is there only once there is a touch. The first 65,536
  characters of a tool call's arguments are read, at most 2,000 paths of a text.
- **When.** Within about two seconds of the call's end line, with a `run` event for `surface`. Each call is read once; when the target gets
  another address (a map with `hosts` is found), the calls still held are read for that one. A restart reads what the stream's
  store holds again, so touches of calls it no longer holds are gone.

## 5. theme.css: the look
One rule, `[data-plugin="<name>"] { ... }`, that sets tokens from this list. The page reads the file, keeps what is on the
list with a plain value, and puts it on while the plugin is shown; the 3D scene takes its colours from the same tokens.
Another plugin's page never sees it. Every token is optional.

| Token | Value |
|---|---|
| `--am-bg`, `--am-panel`, `--am-line`, `--am-text`, `--am-muted` | Colours of the page, its panels, lines and text |
| `--am-accent`, `--am-accent-dim` | What is chosen or live; a quiet fill of the same colour |
| `--am-st-running`, `-waiting`, `-done`, `-failed`, `-stopped` | Agent states |
| `--am-lv-critical`, `-error`, `-warning`, `-note` | Finding and event levels; `-critical` is for findings alone and has to be louder than `-error` |
| `--am-pt-untested`, `-clean`, `-vulnerable`, `-blocked` | Attack-surface points; `-vulnerable` is also the breach |
| `--am-branch-1` to `--am-branch-6` | The branches under the root, in turn |
| `--am-lane-a` to `--am-lane-d` | Model lanes |
| `--am-font-data`, `--am-font-ui` | Font families, from the fonts of the machine |
| `--am-glow` | A `box-shadow` |
| `--am-radius` | Corner of a panel, in `px` |
| `--am-node-shape` | `circle`, `hex`, `square` (Graph) |
| `--am-edge-style` | `curve`, `elbow`, `straight` (Graph) |
| `--am-texture` | `dots`, `grid`, `scan`, `none`: the ground of the Graph and the Target view |

Left out, with a note on the page: other selectors and properties, `@import`, `@media`, `url()`, `image()`, `var()`, `env()`, `attr()`,
words like `inherit`, a value that does not fit its token.

## 6. view.js: optional behaviour
A module that calls `AM.plugin("<name>", {...})` once, while it loads. Every hook is optional and must be pure: data in, plain
data or a DOM node out, no fetches of its own, no storage, no timers. A hook gets a copy of the data.

| Hook | Purpose | Gives |
|---|---|---|
| `nodeChips(agent, figures)` | The small chips of a Graph node, in place of the base's | At most 6 of `{label?, value, tone?}` or text; `null` for none |
| `nodeLine(agent, figures)` | The status line of a Graph node | `{lead?, text, tone?}` or text; `null` for the base's line |
| `agentOrder(a, b)` | Order of siblings, everywhere | A number, as for `sort` |
| `surfaceLabel(point)` | Short label of an attack-surface point | Text; `null` for the point's own label |
| `panels()` | Extra panels in the Panels view; asked once | At most 6 of `{id, title, render(data)}`; `id` is lower-case letters, digits and `-` |
| `sequence` | The steps of the phase rail, in order, with the `sequence` capability | A list (not a function) of at most 24 `{id, label}`; their states come from the adapter. A step only the adapter knows goes last |
| `emblem` | A mark for the plugin button and the root node | `{stroke: [path], fill: [path]}`: SVG path data on a 24 by 24 grid, at most 8 each. Colour and line width are the page's |

`tone` is `accent`, `warn`, `error` or `muted`. `render(data)` gets `{run, agents, figures, plan, notes, findings, surface, usage,
sequence}` (shapes: agent-monitor-frontend.md, section 3) and gives `{rows: [{label, value, tone?}]}` (at most 200), text, or an
HTML or SVG element of its own (at most 5,000 elements, none taken from the page) without scripts, styles, frames, forms, images, links or `on...` attributes. The page's policy also blocks
inline styles, so an element is styled with the page's classes. `render` runs again only when that data changed.

**A hook that throws or gives something else is dropped** until the plugin is loaded again. The page goes on with the base's
own behaviour and shows one note in the header (hover for the full list); a plugin whose files do not load, or do not finish
loading in 4 seconds (asked for twice), gets the same. Nothing can stop a hook or a file that never returns (`while (true)`): it freezes the page.

The phase rail appears under the header totals when the plugin declares `sequence` and there is at least one step.

## 7. Rules for every plugin
- Read-only on its framework's files; no network calls; no writes anywhere.
- Text from runs is untrusted data: the base renders every string with `textContent`. A plugin
  never builds HTML from run text and never acts on instructions found in it.
- No lab path, address, key or name in the plugin's files: all of that comes from the settings
  file through the base.
- Each plugin ships synthetic fixtures and a self-test of its adapter against them.
- A plugin that needs something this contract lacks proposes a contract change (a new
  capability, field or hook); it does not reach into the base.

## 8. Connect a new framework
Say the framework is `breakwater`. The full example is `agent_monitor/tests/breakwater/`: a made-up framework that uses every
part of this contract, served by the browser test. Copy from it.

1. **See it at all.** Send its model calls through the gateway with their own `lab.caller` (`breakwater`). With no plugin the page
   shows them under `stream`, one node per conversation.
2. **Manifest.** Make `agent_monitor/plugins/breakwater/plugin.json` with `"callers": ["breakwater"]`, `"capabilities": []`,
   `"views": ["graph", "panels", "feed"]`. Restart the monitor: the plugin is in the plugin menu. A mistake is named in
   `/api/plugins`, `error`.
3. **Runs and tree.** Find where the framework keeps its run state. Add `"runs_setting": "breakwater_runs_dir"`, put that key in
   `settings.json`, and write `adapter.py` with `runs`, `match` and `tree`; declare `tree`. The Graph now shows its agents.
   Start with a `match` that places only what is certain and gives `None` for the rest.
4. **The rest, one capability at a time:** `findings`, `surface` (add `target` to `views`), `notes`, `plan`, `usage`, and `sequence`
   if it works in phases. Give `depth` only if the framework records how far a breach went. What an adapter raises is in
   `/api/plugins`, `errors`, as type and line, without run text.
5. **Fixtures and self-test.** Made-up run folders in the framework's real file shapes, built by the test in a temp folder:
   `agent_monitor/tests/selftest_<name>.py`. Include a missing file and a half-written one.
6. **Look.** `theme.css` with an accent, a ground and a radius is enough; keep errors and breaches the loudest colour. Look at all
   four views, with a running, a finished and an empty run.
7. **Behaviour.** Add `view.js` only for what the base cannot say in the framework's words: often `nodeLine` and
   `surfaceLabel`. Reload the page after a change; a note in the header names a hook that was dropped.
8. Add a row to section 9.

## 9. Plugins
| Plugin | Callers | Capabilities | State |
|---|---|---|---|
| `stream` | any unclaimed | none | built with the base |
| `strix` | `strix` | tree, notes, plan, findings, surface, usage | first plugin |
| `artex` | `artex` | tree, findings, surface, usage, plan | manifest and adapter; reads export files ([agent-monitor-artex-export.md](agent-monitor-artex-export.md)) |
| `bugtrace` | `bugtrace` | to be read from its run state; has phases, so likely `sequence` | later |
| `cai` | to be confirmed | to be read | later |

## Changes
- 2026-12-29: draft 1.
- 2026-12-29: `point` gains optional `depth` and `evidence`; breach depth is two steps (touched, breached) unless a plugin supplies `depth`.
- 2026-12-29: `theme.css`, `view.js`, `views` and `default_view` take effect. View `orbit` is now `target`. New tokens (points, branches,
  lanes, `--am-font-ui`, `--am-radius`, `--am-texture`), hook `emblem`, what each hook may give, dropping, section 8.
- 2026-12-29: touches: `point.inferred`, `link.count` and `link.tool`, `touches_dropped`, and the optional `addresses` and `touch_args`. No plugin has to change.
- 2026-12-30: finding level `critical` above `error`, `finding.raw`, the token `--am-lv-critical`, findings listed worst first. No plugin has to change.
- 2026-12-30: `match` gets optional `first_usage`, the first call's token counts. No plugin has to change.
- 2026-12-30: call paths: `paths`, `started` and `ended` on the tool lines, `path_points` on the surface. No plugin has to change.
- 2026-12-31: `match`: `first_usage` may be a later call's when those before it ended without counts; optional `first_usage_time`. No plugin has to change.
- 2026-12-30: the target's access log: `requests`, `requests_more`, `misses`, `path_status`, `run_requests`, set by the base. No plugin has to change.
