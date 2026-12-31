# Agent monitor: front-end contract (version 1)

Status: version 1. What a view module is, the one model every view reads, and the style tokens. Plain ES modules, no build
step, no framework, served from `agent_monitor/static/`.

## 1. Files
| Path | Holds |
|---|---|
| `static/index.html`, `static/app.js`, `static/base.css` | The shell: header, view switch, drawer, URL hash, tokens |
| `static/boot.js` | Starts the page again, at most twice, when one of its scripts was lost or never answered |
| `static/look.js` | A plugin's `theme.css` and `view.js`: loads, checks, applies and removes them |
| `static/model.js` | The model, built from the server's routes; `onPath`; small DOM helpers |
| `static/views/<id>.js`, `static/views/<id>.css` | One view each: `graph`, `target`, `panels`, `feed` |
| `static/views/live.js`, `live.css` | The LIVE line and the event ticker, shared by the Graph and the Target view |
| `static/vendor/` | three.js, used by the Target view |

## 2. A view module
```js
export const id = "graph";            // "graph" | "target" | "panels" | "feed"
export const title = "Graph";
export function mount(root, api) {    // root: an empty element the view owns
  return { update(model), destroy() };
}
```
- `update(model)` gets the whole model on every change. A view compares for itself and does not rebuild what it shows when
  nothing in it changed.
- `api.select({kind: "agent"|"endpoint"|"finding"|null, id})` tells the shell what is selected; the shell opens the drawer.
  `model.selection` carries it back to every view. The id of an endpoint is that of its surface point, or of the map's endpoint
  when no point is on it yet; the drawer takes either.
- `api.openFeed(agentId)` switches to the Feed view filtered to that agent.
- `api.loadConversation(id)` asks for a conversation's messages; they arrive in `model.details`.
- `api.pref(key, value?)` reads or writes a small preference, kept in localStorage as `am.<view>.<run id>.<key>`, or
  `am.<view>.<key>` with no run. It gives `null` when there is none. **A view reads its preferences again when `model.run.id`
  changes**, and drops a save that is still waiting.
- `api.panel(id)` gives the body (an element) of one of the plugin's own panels in `model.panels`, or `null` when it is gone.
- A view never fetches and never touches storage itself, sets all run text with `textContent`, and styles only with the
  tokens below. `destroy()` removes its listeners, timers and WebGL context.
- A view adds its own stylesheet, so that it also stands alone in a test.

## 3. The model
```
model = {
  run:      {id, name, target, mode, status, raw, started, ended} | null,
  plugin:   {name, title, capabilities[], callers[], views[] | null, default_view | null, looks[]},   // looks: which of theme.css, view.js it has
  agents:   [{id, parent, name, status, raw, task, skills[], pending, error, chips?, line?}],     // chips, line: from the plugin's hooks
  branch:   {<agent id>: 0 to 6},         // 0 the root's accent, else --am-branch-<n>, handed down
  figures:  {<agent id>: {calls, tokens_in, tokens_out, in_flight, last_tool, last_lane, last_time}},
  flags:    [{key, label, level}],
  conversations: [{id, agent, plugin, caller, lane, model, state, messages, earlier_missing, dropped, errors, other_run,
                   calls: [{span, state, start, end, duration_ms, ttft_ms, tokens_in, tokens_out, cached, lane, model, base,
                            error_type, error_message, system_hash, tools_hash, tool_names[], tool_args}]}],
  details:  {<conversation id>: the reply of /api/conversation/<id>},      // the 12 newest, and those asked for
  notes:    [{id, title, text, category, tags[], agent, created, updated, changed}],
  plan:     {todos: [{id, agent, title, priority, status, raw, updated}], extras: [{title, rows: [{label, value}]}]},
  findings: [{id, rule, level, raw?, title, location, agent, time}],
  surface:  {path_points: {path: point id}, points: [{id, label, kind, state, raw, depth?, evidence?, inferred?, short?}],
             links: [{agent, point, recorded, time, count?, tool?}], touches_dropped},
  map:      null | the annotated map, as agent-monitor-target-map.md, "Annotated map",
  usage:    {requests, input_tokens, output_tokens, cached_tokens},
  sequence: {steps: [{id, label, state}], current},
  events:   [{time, text, level, state, agent, who, what, lane?}],        // newest first, at most 50; state is the call's, or "finding"
  event_count, last_event,                // all events held; the time of the newest call event, or null
  emblem:   {stroke[], fill[]} | null,  panels: [{id, title}],
  look, look_notes: [text],               // look changes when the theme or the hooks do; notes on what was dropped
  selection:{kind, id} | null,
  live:     true | false,                 // false: the stream has not answered for 10 s
  contacted, settled: true | false,       // the stream has answered once; the first load is over
  busy:     true | false,                 // true: the plugin was busy (503); what is shown is its last data
  info, runs, plugins, seq                // as the routes give them, for the shell
}
```
- What a plugin lacks is an empty list or `null`; a view hides what is empty. A field a framework lacks is missing, not empty.
- `last_tool` is `{name, args}` or `null`: the latest call with a tool call. `args` and a call's `tool_args` are one short line
  (`command: ls, timeout: 30`) and empty until the conversation's messages are loaded.
- `raw` is the framework's own word beside the fixed one (`state: "untested", raw: "needs_follow_up"`). A finding's level is written with `levelWord(finding)` of `model.js`: `raw` when there is one, else the level.
- Times are ISO 8601 strings in UTC. A view prints them with `clock` (local time), names the zone with `zone()` and titles them `utc(t)`.
- Views may rely on `in_flight`, `call_count` (model calls held) and `calls_total` (held and dropped), and per call `tools_more` and
  `tool_time` (when its tools were asked for).
- Without the `tree` capability there is one agent per conversation, with the conversation's id.
- A link with `recorded: false` was inferred from tool calls: `count` of them, the latest at `time` with `tool`. An agent can have a
  recorded link to the same point as well. A point with `inferred: true` is a path that tool calls named and the framework did not
  record: it is `untested` and has no `kind`. `touches_dropped` is how many such paths went over the bound (0 for none).
- `map.figures` has `endpoints_recorded` and `endpoints_inferred`, which add up to `endpoints_touched`.
- A running call names no endpoint, so a view shows it at its agent only.
- `other_run: true` marks a conversation whose agent is not in the run shown. The figures, the events and the feed leave it out;
  the lane table counts it.
- **Whose traffic a conversation is.** Each conversation of `/api/state` has `run`: `{plugin, id}` of the run it was placed on, or `null`
  while it is not placed. An agent id alone does not tell: in ARTEX it is a role, the same in every task. An unplaced one also has
  `first_start` and `last_start`: when its earliest and its latest call began, those counted in `calls_dropped` included (ISO; both `null` when one is not known).
  For the run shown, of a plugin with the `tree` capability, the page must go by these, in this order:
  1. `plugin` is not the plugin shown: leave the conversation out.
  2. `run` is set: count it only when `run.plugin` and `run.id` are those of the run shown. Any other is `other_run`, also when its
     `agent` is in the tree shown.
  3. `run` is `null`: count it only when it lies in the run's time, `started <= first_start` and `last_start <= ended`, with `started`
     rounded down and `ended` up to whole seconds. A run with status `running` has no end. Leave it out when a time is `null`, when the run has no
     `started`, or when it is over without an `ended`. Compare instants, not text; a time without an offset is UTC.
  "Leave out" means its calls, `calls_dropped`, tokens, events and tool lines, everywhere. "N unmatched" is how many conversations (not calls)
  rule 3 leaves out; those it counts, and those left out by rules 1 and 2, are not in N.
  `(no conversation)`, the calls whose record names none, goes by the same rules as one conversation. It is never placed, its `plugin` is that of
  its latest caller, and it spans every such call since the monitor started, so rule 3 mostly leaves it out, as 1 of N.
  A conversation is sent again when it is placed; it then has `run` and no longer the two times, so replace the whole entry.
  Apply the rules again when the run shown changes or ends. The page does not do this yet: it still sets `other_run` by agent id alone.
- **What the server let go.** The server holds a bounded number of calls and conversations. In `/api/state`:
  - Per conversation, `calls`, `errors`, `unfinished`, `input_tokens` and `output_tokens` are of the calls **held only**, and fall when old ones are dropped.
    `total_input_tokens`, `total_output_tokens`, `total_cache_read_tokens` and `total_errors` are over **all** its calls the monitor has read; how many
    those are is `calls + calls_dropped`. Each call counts once, by its last line, also when a log is read again: so a failed attempt whose
    retry worked under the same `span_id` is no error any more, the one case in which a total falls. This memory goes back 50,000 dropped calls.
  - `conversations_dropped` (top level): how many conversations were dropped whole to stay within the limits and have not come back. One
    with a running call is dropped only when all the others have one too.
  - A conversation that comes back keeps its id, its `run` and `agent`, its totals and its `calls_dropped`, and has `returned: true`. Its earlier
    messages are gone: `earlier_missing` is `true` until a call brings the full list. The newest 2,000 dropped ones are remembered so; an older one starts anew.
  - After a **monitor restart** nothing is remembered: a conversation whose opening lies before the part of the log that is read is not placed.
- **Unfinished.** A call without an end line is `unfinished` once a later call of its conversation has ended and 5 minutes have passed since
  (not in `(no conversation)`), or once its log has had no new line for over 30 minutes. A late end line replaces it.
- **The same opening again** starts a new conversation (`<stream id>~<span id>`) when the earlier one had gone past it, when its latest call began more
  than 10 minutes before, or when its only call ended in an error and began at least 60 seconds before. Otherwise it is a retry and stays.
- **The stream's health** is `stream` in every reply of `/api/state`: `{state, readable, last_line_age_s, bad_lines}`. `state` is `ok`, `not set` or
  `folder not found`, as in `/api/info`; `readable` is whether the folder could be listed at the last look (about once a second);
  `last_line_age_s` the whole seconds since the newest line read was written, by its file's time, `null` before the first one; `bad_lines` the
  lines skipped since the start. A high age alone is no fault: nobody may be calling. No event is sent when these change: ask `/api/state` also when no event comes.
- `usage` is summed from the stream when the plugin gives none.

Fixed words: run `running|ended|failed|interrupted`; agent `running|waiting|done|failed|stopped`; call
`running|ok|error|unfinished`; conversation `running|idle`; todo `todo|active|done`; point `untested|clean|vulnerable|blocked`;
known vulnerability `unfound|found|missed`; finding level `critical|error|warning|note`, findings listed in that order; event level the same, `critical` only for a finding; flag level `info|warn|stop`.

`onPath(location, path)` in `model.js` says how well a finding's location lies on an endpoint: 0 for not, more for a longer
path. It compares whole path segments (`/login2` is not on `/login`), lets `{id}` stand for any segment, and allows one or two
segments in front, for an app that is mounted below the root.

## 4. Which run is shown
The run and plugin chosen on the page or in the hash. With none chosen: the plugin with a running run and its newest running
run, else the plugin shown last, else one with any run, else the stream alone. A run that ends while it is shown stays, until
another one runs. Choosing another run or plugin clears the selection.

The view: the one chosen, or in the hash, while the plugin offers it; else the plugin's `default_view`; else Panels.

## 5. Tokens (`base.css`, on `:root`, overridable per plugin under `[data-plugin]`)
`--am-bg --am-panel --am-line --am-text --am-muted --am-accent --am-accent-dim`
`--am-st-running --am-st-waiting --am-st-done --am-st-failed --am-st-stopped`
`--am-lv-critical --am-lv-error --am-lv-warning --am-lv-note`
`--am-pt-untested --am-pt-clean --am-pt-vulnerable --am-pt-blocked`
`--am-branch-1` to `--am-branch-6`, `--am-lane-a` to `--am-lane-d`
`--am-font-data --am-font-ui --am-glow --am-radius --am-node-shape --am-edge-style --am-texture`

Values a plugin may give them: agent-monitor-plugin.md, section 5. The other custom properties in `base.css` are made from these
and are not for plugins. A view that draws outside CSS (the 3D scene) reads the tokens again when `model.look` changes.

## 6. Tests
Each view has `agent_monitor/tests/uitest_<view>.py`, which mounts it alone on a made-up model in headless Edge;
`uitest_shell.py` covers the shell, Panels and Feed on made-up replies; `uitest_all.py` covers all four on the real
server, and the made-up plugin in `tests/breakwater/` from its files to the page.

## Changes
- 2026-12-29: version 1, from the draft the views were built against. New: `busy`, `details`, `other_run`, `tool_args`,
  `plugin` per conversation, `callers`; `last_tool` is `{name, args}`; preferences are kept per run.
- 2026-12-29: plugin looks: `look.js`, `api.panel`, `branch`, `sequence`, `emblem`, `panels`, `look`, `look_notes`, `event_count`, `last_event`,
  `contacted`, `settled`; events say who and what; tokens for branches, lanes, radius and texture.
- 2026-12-29: touches: `inferred`, `count`, `tool`, `touches_dropped`, and the two figures.
- 2026-12-30: call paths: `paths`, `started` and `ended` on the tool lines, `path_points` on the surface.
- 2026-12-31: `/api/state`: `run` per conversation, and `first_start` and `last_start` on one that is not placed.
- 2026-12-31: `/api/state`: `stream`, `conversations_dropped`, and per conversation `total_*` and `returned`; the 5-minute rule for `unfinished`.

## Tool lines: one line per tool call
```
tool_lines: [{id, span_id, time, conversation, agent, tool, text, status, paths?, started?, ended?}]      // at most 400, all conversations together
```
- The server sends them, in `/api/state` and on `/api/events`, without a conversation's messages being loaded. `model.js`
  puts them in the model under this name, those of the open run only.
- One entry for each tool call in a finished call's reply (none for a call that ended in an error). `text` is the arguments
  flattened like `tool_args`, with control, bidi and zero-width characters as spaces too, at most 200 characters, not masked. `tool` may be empty.
- `paths`: the paths on the target that the call names, at most 8, in alphabetical order; absent when it names none.
  `surface.path_points` (`{path: point id}`, `{}` until the run has a touch) says which point each one is.
- `started` and `ended`: ISO times. `ended` is absent while the call is in flight, and stays absent when its result is never
  seen: take such a call as over once its agent or its run is no longer running.
- `time` is when the reply ended (or `null`), `agent` is `null` until the conversation is matched.
- `status`: `running` until a later call of the conversation brings the tool's result, then `ok`, or `error` when the result part has
  `is_error: true`. **The recorder writes no such mark today, so a failed tool reads `ok`.** Results without an id go to the
  newest tool calls without one. With no result seen it stays `running`: so does the last tool call of an agent that stopped.
  On the page `ok` reads returned (`[<-]`), and `running` in a run or agent that is over reads unfinished.
- `/api/state` gives those changed after `after`; with `reset: true` all of them, oldest first. An event of `/api/events` (`call` or `conversation`)
  has `tool_lines` when it changed any and no later event changed them again.
- To keep a copy: on `reset` empty it; drop the lines of each conversation in `removed_conversations`, and those whose `span_id` is
  in `calls`; then put each line received by `id`, and keep the newest 400. Lines of a call in `removed_calls` stay.
  Keep the copy with `/api/state?after=`, asked at each event, as `model.js` does: it gives the lines in the server's order. The events' own lines
  are enough to show a line at once, not for the order: a line changed again comes with the later event. A copy may hold a few older
  lines than the server: those it let go for newer lines that are gone by now.

## Card navigation
The card on the right (the drawer) has one navigation, `static/nav.js`, the same in every view and for every kind of selection.

### Selection
Two kinds beside `agent`, `endpoint` and `finding`: **`asset`** and **`layer`**, with the ids of the target map. Without a map there
are none. `api.select`, the hash (`sel=asset:<id>`, `sel=layer:<id>`) and the card take all five.

`model.selection` is `{kind, id, focus, via?, step?}`. A view gives `kind` and `id`; the shell adds the rest.
| Field | Meaning |
|---|---|
| `focus` | `{kind, id}`: what to look at. The selection itself, unless a step says more. `kind` is a selection kind or `vuln` (id of the map's vulnerability, else of the finding), `evidence` (id of the endpoint), `calls` (id of the agent) |
| `via` | The exploit the card is on. A selection made in a view stays on it when that exploit reaches what was selected. Not in the hash |
| `step` | The step, when several steps show the same card |

**Every view offers selection of whatever it draws, layers and assets included, and follows `model.selection` and its `focus`.**
`focus` is a hint: a view that draws no such thing goes by `kind` and `id`, and one that draws neither ignores the selection.

### `model.js`
- `steps(model, selection)`: the way through one exploit, `[{id, label, kind, select, focus, learn}]`, in this order: `endpoint`, `vuln`,
  `evidence`, each `layer` from the shell inward followed by its `asset`s that the breach reaches, `agent`, `calls`. What is not known is
  left out. `select` is the selection the step shows, `learn` one line of text. No exploit behind the selection: a list of one.
- `stepAt(steps, selection)`: the index of the step the selection stands on.
- `sequence(model, selection)`: `{ids, at, text, label, scope, prev, next}`. The findings, and the breached endpoints that no finding
  speaks for, by the time they were found (else the time an agent's link was recorded; what has no time is last). `text` is "2 of 4";
  `prev` and `next` are selections, or `null` at an end. On the card of an asset, a layer or an agent they stay on that card and move over
  its own exploits. No exploit: `ids` is empty.
- `exploits(model)`, `exploitsAt(model, selection)`: the exploits themselves, and those a selection is part of.

`learn` comes from the map (agent-monitor-target-map.md, "Text to learn from"), else from one general line per common class, else one
per kind of step.

### `nav.js`
`nav(steps, sequence, at, onGo)` returns one element; `onGo` gets a selection. It has no step row for fewer than two steps and no exploit
row without a sequence. Its rows have a fixed height and it is the first thing on the card, so its buttons do not move between steps.
A theme restyles it by the tokens.

Keys while a card is open and no field has the focus: left and right arrow for steps, `[` and `]` for exploits, Escape closes. The shell
takes them before the views do. The arrows are left to the view when the card has no steps.

- 2026-12-29: card navigation: the kinds `asset` and `layer`, `focus`, `via` and `step` in `model.selection`, `nav.js`; `id` and `asset_ids` in the
  steps of `breachDepth`.

## The live transcript (`static/views/transcript.js`, `static/transcript.css`)
One component that any view can mount: every agent's tool calls, one line each, newest at the bottom.
```js
import { transcript } from "./transcript.js";
const t = transcript(parent, api, { lines: model => model.tool_lines });     // it fills `parent`, which gives it its size
t.update(model);                 // on every change, as a view
const off = t.onLine(line => {});
t.destroy();
```
- **Input:** `options.lines(model)` gives `[{id?, time, conversation, agent, tool, text, status}]`, oldest or newest first; `model.tool_lines`
  when it is left out. `status` is `running`, `ok` or `error`; a running line of an agent that is done, failed or stopped is drawn as unfinished. `agent` may be `null`: then the agent with the conversation's id is used, if there is one.
  A line is known by its `id`; without one by its conversation, time, tool and text, which then must not change when it ends. Lines of an `other_run`
  conversation are left out.
- **From the model** it also reads `run`, `plugin.name`, `agents`, `branch`, `conversations`, `selection`, `live` and `settled`.
- **Following:** it stays at the bottom. The pointer on the lines, a scroll up or keyboard focus pauses it, and the foot counts the lines that
  came since; the "live" button or End goes on. Up and Down walk the rows, Right and Left change between a row's two controls.
- **Filter:** with an agent selected, its lines only, with one control to show all. Another selection, or another run, filters again.
- **Clicks:** a row calls `api.select`, its second control `api.openFeed(agentId)`.
- **`onLine(fn)`** calls `fn(line)` once when a line appears and once when a running one ends, for all agents, also while the panel is
  collapsed or hidden. Not for what is there at mount, before `settled`, or when the run changes. It returns a function that removes `fn`.
- **Limits:** the newest 300 rows are in the page and their elements are used again. While the panel is collapsed or hidden no row is touched.
- **Preference:** `transcript`, `"open"` or `"closed"`, per run.
- `drawLine(host)` gives a function that draws one line into `host`; the ticker in `live.js` uses it too. The colours of a line's parts are in `live.css`.
