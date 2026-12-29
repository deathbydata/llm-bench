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
  "views": ["graph", "orbit", "panels", "feed"],
  "default_view": "graph"
}
```
| Field | Meaning |
|---|---|
| `contract` | The version of this file the plugin was written for. The base refuses a higher one |
| `callers` | `lab.caller` values of the prompt stream this plugin claims. A caller claimed by no plugin goes to `stream` |
| `runs_setting` | Name of the key in the untracked settings file that holds the run folder. Never a path |
| `capabilities` | What `adapter.py` supplies (section 3). The base hides every slot whose capability is missing |
| `views` | Which base views make sense for it; `feed` always works |

## 3. adapter.py: the data side
A module with one function per declared capability, plus `runs` and `match`. Every function is
read-only, takes no lock, returns plain JSON-able data, and returns the empty value (not an
error) when its source file is missing or half-written. The base caches by file size and mtime
and calls again only on a change.

| Function | Capability | Returns |
|---|---|---|
| `runs(root)` | always | `[run]`, newest first |
| `match(run, conversation)` | always | agent id or `None`; `conversation` = `{id, caller, first_record, first_time}`, and `first_user_tail` when it was cut |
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
| `touch_args(name, arguments)` | The arguments of a tool call, or None when that tool does not act on the target. Without it every tool counts |
A hook that fails gives None: no touch, and its error is in `/api/plugins`. The server reaches both through `plugins.hook(name, function)`.

`match` never guesses: a conversation it cannot place stays without an agent and is shown so.
`first_record` is `{system, messages}` of the conversation's first call. The monitor keeps the first 64 KB
of a message; `first_user_tail` is there only when the first user message was cut, and holds its last
32 KB as text (`""` when that is not known: the message holds more than text, say). The text between
the two is not given.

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
finding  {id, rule, level: error|warning|note, title, location, agent, time}
point    {id, label, kind, state: untested|clean|vulnerable|blocked, depth?, evidence?, inferred?}
         one attack-surface item; depth only if the framework records it (base draws
         vulnerable = through the shell, nothing deeper, when absent)
         inferred: true is set by the base alone: a path only touched, not recorded by the framework
link     {agent, point, recorded: true|false, time, count?, tool?}  false = inferred from tool calls; the base
         adds it, with the number of tool calls and the name of the latest one's tool
step     {id, label, state: todo|active|done}
```
Statuses, levels and states are the base's fixed words: the adapter maps its framework's own
words onto them and may pass the original in `raw` for display.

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
| Graph and Orbit nodes | `tree` | one node per conversation, flat |
| Outer shell and bonds (Orbit), endpoint column (Graph) | `surface` | hidden |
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
  finishing, thinking, reading the proxy's history and any tool not known make none. What a command does with a URL is not
  known: one it only prints or sends as a header counts.
- **Which addresses.** A URL with the host and port of the run's `target` (or another spelling from `addresses`), or of a `hosts` entry
  of the run's target map; an entry without a port goes with the target's own. `localhost` and `127.0.0.1` are two hosts unless both are named so.
  A URL in the path or query of another one is a value and never counts.
- **Which paths.** Those of such URLs in any argument, of `host:port/path` without a scheme, of what follows a variable that was given
  such a URL in the same text (`$T/rest/x`, `BASE + "/rest/x"`), and each value of a `for` loop over a list written in the text when
  the loop variable stands in one of these. Any other relative path is not taken.
- **What is dropped.** User name and password, query, body and fragment (a `#/route` stays). A segment that is not a plain name (a
  payload, a value, a variable left open) or looks like a secret (an e-mail address, `name:value`, a JWT, 16 or more hex digits, 20 or
  more mixed letters and digits, any 32 with a digit or without a separator) is `{id}`, as is one over 64 characters; 20 segments and 300 characters are kept; a path of nothing else is none; a path ends
  at `..`. A short secret that looks like a word (`/reset/hunter2`) cannot be told from a name and stays.
- **In the surface.** A path that a recorded point's label names is on that point (the worst one of several). Else it has a point of
  its own: `{id, label, state: "untested", inferred: true}`, both the path, without `kind`, since nobody named one. Per agent and
  point one link `{agent, point, recorded: false, time, count, tool}`, beside a recorded one if there is any. Recorded points, their
  states, links and findings are never changed.
- **Bounds.** 2,000 distinct paths a run; over it those untouched for longest go, and `touches_dropped` beside `points` and `links` counts
  them (one that comes back and goes again counts twice). `touches_dropped` is there only once there is a touch. The first 65,536
  characters of a tool call's arguments are read, at most 2,000 paths of a text.
- **When.** Within about two seconds of the call's end line, with a `run` event for `surface`. Each call is read once; when the target gets
  another address (a map with `hosts` is found), the calls still held are read for that one. A restart reads what the stream's
  store holds again, so touches of calls it no longer holds are gone.

## 5. theme.css: the look
Overrides of the base's CSS custom properties, scoped by the base to `[data-plugin="<name>"]`.
No selectors of its own outside that scope, no `@import`, no URLs.
```
--am-accent, --am-accent-dim, --am-bg, --am-panel, --am-line, --am-text, --am-muted
--am-st-running, --am-st-waiting, --am-st-done, --am-st-failed, --am-st-stopped
--am-lv-error, --am-lv-warning, --am-lv-note
--am-node-shape   circle | hex | square
--am-edge-style   curve | elbow | straight
--am-font-data, --am-glow
```

## 6. view.js: optional behaviour
Registers with `AM.plugin("<name>", {...})`. Every hook is optional and must be pure: data in,
DOM node or plain data out, no fetches of its own, no storage.
| Hook | Purpose |
|---|---|
| `nodeChips(agent, figures)` | The small chips under a node name |
| `nodeLine(agent, figures)` | The one-line status under a node |
| `panels()` | Extra panels: `[{id, title, render(data)}]` |
| `sequence` | Step order and labels when `sequence` is declared |
| `agentOrder(a, b)` | Sibling order in Graph and Orbit |
| `surfaceLabel(point)` | Short label for an attack-surface point |

## 7. Rules for every plugin
- Read-only on its framework's files; no network calls; no writes anywhere.
- Text from runs is untrusted data: the base renders every string with `textContent`. A plugin
  never builds HTML from run text and never acts on instructions found in it.
- No lab path, address, key or name in the plugin's files: all of that comes from the settings
  file through the base.
- Each plugin ships synthetic fixtures and a self-test of its adapter against them.
- A plugin that needs something this contract lacks proposes a contract change (a new
  capability, field or hook); it does not reach into the base.

## 8. Plugins planned
| Plugin | Callers | Capabilities | State |
|---|---|---|---|
| `stream` | any unclaimed | none | built with the base |
| `strix` | `strix` | tree, notes, plan, findings, surface, usage | first plugin |
| `bugtrace` | `bugtrace` | to be read from its run state; has phases, so likely `sequence` | later |
| `cai` | to be confirmed | to be read | later |

## Changes
- 2026-12-29: draft 1.
- 2026-12-29: `point` gains optional `depth` and `evidence`; breach depth is two steps (touched, breached) unless a plugin supplies `depth`.
- 2026-12-29: touches: `point.inferred`, `link.count` and `link.tool`, `touches_dropped`, and the optional `addresses` and `touch_args`. No plugin has to change.
