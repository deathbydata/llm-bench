# Agent live monitor

A small loopback web app that follows the prompt stream ([contracts/prompt-stream.md](contracts/prompt-stream.md)) and shows
which agents talk to which model, live, beside the state of an agent framework's own runs (Strix today) and a map of the
target. It reads only: it controls no run, starts no model, and writes nothing.

## Start
```
uv run --no-project python -m agent_monitor                       # from the repo folder; settings from agent_monitor/settings.json
uv run --no-project python -m agent_monitor --settings <path>
uv run --no-project python -m agent_monitor --selftest            # offline, temp folders, a free port
```
Copy `agent_monitor/settings.example.json` to `agent_monitor/settings.json` (git-ignored) and set the stream folder.
Standard library only.

### Run it in WSL
When the runs and the stream are inside a WSL distribution, run the monitor there: the watcher then reads local files.
```
git clone https://github.com/deathbydata/llm-bench && cd llm-bench
cp agent_monitor/settings.example.json agent_monitor/settings.json      # then set prompt_stream_dir and strix_runs_dir
python3 -m agent_monitor
```
Open `http://127.0.0.1:8791/` in the Windows browser; WSL forwards its loopback ports. Use that address or `localhost`: any
other `Host` is refused. The monitor binds to loopback only.

### Inside the dashboard
The dashboard can start the monitor itself, on a loopback port of its own: put `enabled` and the keys below in the object `agent_monitor`
of the dashboard's `settings.json` ([contracts/agent-monitor-embed.md](contracts/agent-monitor-embed.md)). There `port` is 0 by default,
any free one, and a data folder that is not there stops the start. The monitor stays a package of its own and imports nothing of the dashboard.

## Settings
| Key | Default | Meaning |
|---|---|---|
| `port` | 8791 | Port on 127.0.0.1. Refused: 3000, 3001, 4000, 8080-8083, 8090, 8765, 18080, 18181-18183 |
| `prompt_stream_dir` | none | Absolute path of the folder with the `YYYY-MM-DD.jsonl` files |
| `tail_mb` | 32 | How much the first load reads of the day files, newest first: what the newest does not use goes to the one before it |
| `max_conversations` | 400 | Conversations kept; the one unchanged for longest is dropped |
| `max_calls` | 300 | Calls kept per conversation; the oldest is dropped, its messages stay in the rebuilt list |
| `max_mb` | 256 | About how much memory all conversations take together, before the oldest are dropped |
| `strix_runs_dir` | none | Absolute path of the folder with the Strix run folders (the key a plugin names in `runs_setting`) |
| `artex_runs_dir` | none | Absolute path of the folder with the ARTEX task export folders ([ARTEX](#artex)) |
| `target_maps_dir` | none | Absolute path of a folder with your own target maps |
| `access_log_dir` | none | Absolute path of the folder with the targets' access logs, `<dir>/<target>/<UTC day>.jsonl`; `--access-log-dir` overrides it ([Real answers from the target](#real-answers-from-the-target)) |
| `grafana_panel_urls` | none | List of `http` or `https` panel addresses with a plain host name or IPv4 address and no user name. Any other entry is dropped and reported in `/api/info` |

Other keys are kept and ignored.

## Routes
GET and HEAD only. `Host` must be `127.0.0.1:<port>` or `localhost:<port>`.

| Route | Gives |
|---|---|
| `/api/info` | Version, the names of the settings in the file and whether each known one is set (`settings_present`), never values; whether the stream folder was found, lines skipped, `grafana_panel_urls` (the one setting whose value is sent) and `grafana_panel_urls_dropped`, `target_map_errors` |
| `/api/state?after=<seq>` | Conversations and calls changed since `seq`, without message text; `seq` to ask from next |
| `/api/conversation/<id>` | `messages` as rebuilt after the last call; per call its new messages (`input`), `messages_base` and reply (`output`); system prompts and tool definitions by hash |
| `/api/events` | Server-sent events, one per change, with `id` = `seq`; resumes from `Last-Event-ID` |
| `/api/plugins` | `{"plugins": [...]}`: each manifest, with its load `error`, its adapter's `errors` and `looks`: which of `theme.css` and `view.js` it has |
| `/api/runs?plugin=<name>` | `{"runs": [...]}`, newest first; empty when the plugin has no run folder set |
| `/api/run/<plugin>/<run id>/<capability>` | What the adapter gives for that capability ([contracts/agent-monitor-plugin.md](contracts/agent-monitor-plugin.md), section 3) |
| `/api/map?plugin=<name>&run=<id>` | The annotated target map of the run ([contracts/agent-monitor-target-map.md](contracts/agent-monitor-target-map.md)), or `null` when none fits. `&map=<name>` pins one |
| `/api/plugin/<name>/theme.css`, `/api/plugin/<name>/view.js` | The plugin's own file, if it has one |
| `/`, `/static/<file>` | The page |

An unknown plugin, run or capability gives 404. A name in a request is only compared with the names the server knows.

`/api/runs`, `/api/run` and `/api/map` answer 503 `{"error": "the plugin is busy"}` when the plugin is still being read after 5
seconds (a slow folder, an adapter that hangs). Ask again later; the page keeps its last data meanwhile and says so.

- In `/api/state`, `reset: true` means the reply is everything: replace what you hold. Otherwise apply
  `removed_conversations` (with their calls) and `removed_calls` first, then the changed ones.
- A conversation in `/api/state` has `plugin` (by its caller) and `agent` (from the plugin's `match`, or `null`; it is sent
  again when the agent becomes known). One whose first message was not read gets no agent. A call has `lane` and `tool_names`.
- Run folders are polled once a second by size and mtime, a run's own files and those one folder down, without `*.log` and
  without following links or junctions. A change is
  an event of type `run` whose `run` is `<plugin>/<run id>/<capability>`, or `.../runs` when the run itself came, went or changed.
  While a JSON file is half-written, over 20 MB or nested too deep to read, what it would empty keeps its last value. Each plugin is polled on its own thread, so one that hangs
  stops neither the stream nor another plugin.
- The `surface` of a run and its map also hold touches: the paths on the target that the agents' own tool calls act on (commands,
  browser, requests; not notes, messages or reports), drawn as soon as a
  call finishes, `untested` and marked `inferred`. A touch keeps the path alone, no query, body, password or value, and nothing in a
  tool call is run, fetched or logged. The rules and bounds are in
  [contracts/agent-monitor-plugin.md](contracts/agent-monitor-plugin.md), "Touches". When the target has a second name, put both in `hosts`
  of a local target map.
- A ping is about 64 KB of comment every 15 seconds, so that a client that stopped reading fills its buffers and is closed.
- With `grafana_panel_urls` the `Content-Security-Policy` also has `frame-src` with exactly their origins.
- An event holds `seq`, `type` (`call`, `call_removed`, `conversation`, `removed`, `run`), `conversation`, `span_id` and `status`, no
  text: fetch `/api/state` after it. An event named `reset` means the missed changes are no longer held. Without
  `Last-Event-ID` the events begin at the connection, so load `/api/state` once it is open.
- `earlier_missing`: earlier turns not loaded (the log holds fewer than `lab.messages.base` messages). It clears at the next
  call that sends the full list. `messages_missing` says how many.
- Status is the record's own, plus `unfinished`: no end line, and either a later call of its conversation has ended and 5 minutes have passed since (not in `(no conversation)`), or the day file it started in has had no new line for over 30 minutes (the contract's rule). A late end line replaces it.

## The page
`static/index.html` with `app.js` (header, view switch, drawer, URL hash), `model.js` (the model of every view) and `base.css`
(the `--am-*` tokens). `look.js` puts on the shown plugin's `theme.css` and
`view.js`, if it has them, and takes them off again. `boot.js` starts the page again, at most twice, when a script was lost. Views are `static/views/<id>.js`, loaded when
chosen; one that does not load is asked for twice more, then a notice says to reload and the others still work. The model and the view modules are described in
[contracts/agent-monitor-frontend.md](contracts/agent-monitor-frontend.md).

- **Graph:** the target, the root agent and its children by depth, with each agent's calls, tokens, todos and last tool call,
  the calls in flight and the findings. Nodes can be dragged; the places are kept per run.
- **Target:** the target as a sphere in 3D. Its shell is the attack surface, the agents are around it, a breach goes in. With a
  map every endpoint, layer and asset is there from the start, and a breach goes as deep as the map says it reaches; without
  one the endpoints appear as they are found and a breach stops just inside the shell.
- **Panels:** lanes (from the stream), the Grafana frame, agent tree, feed, wiki, findings and plan.
- **Finding levels:** `critical`, `error`, `warning`, `note`, listed in that order. `critical` is a stronger red than `error`: a filled tag
  in the panel and on the card, a ringed diamond in the Graph, a tinted line in the ticker, and a count of its own beside the number of
  findings in Panels and the Graph. Where a framework has its own word for the level (`high`, `P1`), that word is shown in the level's colour.
- **Feed:** the tree and the feed, with a caller filter; calls expand to new messages, reasoning, content and tool calls.
- Over the Graph and the Target view: a LIVE line with the counts, and the newest events. Each branch under the root has its own
  colour, the same in the Graph, the Target view, the tree and the feed. The counts read "5 model calls · 1 finding" ("6 of 11 model
  calls" when some were dropped) and "2 agents, 1 running · 1 waiting on the model". A verdict of clean reads "judged clean".
- Times are the viewer's local time, with the zone named; the UTC value is in the time's title, one hover away, to match the logs.
  `[<-]` marks a tool call whose result came back, which does not say the tool worked. A row that names a tool shows when it was asked for.
- A framework that works in phases gets a phase rail under the totals.
- A click on an agent, an endpoint or a finding opens the drawer, which slides in from the right over the view (the view keeps its width; its button or Esc closes it).
- The page opens on the newest running run of a plugin that has one, and keeps it when it ends. A finished run is picked from
  the run list.
- The views offered, and the one the page opens with, are the plugin's; a view you chose stays while the plugin has it.
- A part of a plugin that fails is dropped, and a note in the header says which.
- The hash holds the view, run, plugin and selection. Preferences are in localStorage per view and run.
- It follows `/api/events`, and also asks for the stream every 4 seconds and for the plugin's data every 2. The two do not wait
  for each other. On a 503 it keeps the last data, shows "plugin busy" in the header and asks again.
- With no plugin run it is the stream-only page: one node per conversation, plugin slots hidden.
- Grafana: the first address of `grafana_panel_urls`. If the frame does not load, a fallback with a link is shown.

### Call paths
A call path is the way of one tool call: its agent, the endpoint the call named, and, when a finding says so, the asset reached
through it. A call that names nothing on the target has no path, but it has a tick and a row. The parts share one state
(`static/paths-model.js`), so what is chosen in one shows in all.

- **In flight and after:** while a call runs its path is bright, with a moving pulse, hop numbers 1 to 3 and a label with the
  command, at most three at once. Then it fades to a faint trail. A call whose start and end arrive together is played for
  its real duration, at least 1.5 seconds. With reduced motion there is no pulse.
- **The strip** (Target view, over the sphere): a row per agent, a tick per call of the last ten minutes; its axis names that window and the zone. A short tick touched
  nothing, a longer one an endpoint, the longest an asset. With many agents the strip scrolls. The chips filter by agent and to
  "target calls only": the strip dims the rest, the transcript and the sphere leave it out.
- **Pinning:** click a tick, a transcript row or the label of a path. The path stays lit without a pulse, the rest stands
  back, and the CALL card takes the drawer's place: agent, time, tool, command and hops, and previous and next through the
  calls the filters leave. "Follow live" or closing the card lets go; so does choosing an agent, an endpoint or a finding, or another run.
- **Calls of an endpoint:** its panel lists the calls that touched it by agent, newest first (20, then "show all"); a row pins the call.
  The CALL card links back to that endpoint and on to the call's line in its agent's history.
- **Detail** (in the view's header): `full` is everything. `less` hides the facts, the legend, the second line of the labels and untested
  endpoints. `min` leaves the shell, the agents, the breached endpoints and the live path, without the strip. The transcript
  stays at every level; its own button minimises it to a tab. The levels change the Target view only.
- **Findings filters** (over the map controls): a toggle per kind of finding in the run (its rule, else its level) hides those breaches in
  the sphere. "labels: breached only" leaves out the names of the other endpoints.
- **Expand** fills the browser window with the view and its card, and Escape returns; **full screen** does it with the whole screen.
- **The ticker:** a click on an event opens the Feed on that call.

The detail level, the filters of findings and labels, and the minimised transcript are kept in the browser; a pin and the chips are not.

The run shown has only its own traffic: a conversation placed on another run is left out, one not placed counts only inside the run's time, and
the LIVE line says how many were "unmatched". When the stream is not readable, or a running run has had no line for over two minutes, the header
says STREAM LOST with the age of the last line, and the figures are muted. Tokens and errors are totals over all calls, held or not.

**SHOW**, at the far right of the LIVE row, has five toggles, all on at first: legend (the legend row), ticker (the event ticker), paths (the
PATHS strip), labels (endpoint, asset and region names in the scene; markers, rings and lines stay) and calls (call labels and hop numbers). The
Graph has only a legend and a ticker of these. The choice is kept in the browser and applies to both views.

## Layout
| In `agent_monitor/` | Holds |
|---|---|
| `embed.py` | Starts the server inside another program |
| `core/` | The prompt stream reader (`stream.py`) and the touches (`touches.py`) |
| `server/` | The loopback server (`app.py`) |
| `static/` | The page and its views |
| `plugins/` | The plugin loader and one folder per agent framework |
| `targets/` | The target map code and the shipped maps |
| `tests/` | The self-tests (`selftest_*.py`), the headless Edge tests (`uitest_*.py`) and the runner |

A section uses another only through its contract (`docs/contracts/agent-monitor-*.md`).

```
uv run --no-project python -m agent_monitor --selftest                  # every selftest_*.py
uv run --no-project python -m agent_monitor.tests.run --ui [name ...]   # the uitest_*.py, one at a time
```
`uitest_all.py` is the end-to-end test: the real server on made-up runs and a made-up stream, and all four views. A second server runs
with the made-up framework in `tests/breakwater/`. It saves a
screenshot of each and prints the paths (`--shots <folder>` chooses the folder).

A new test file is found by its name. A self-test has `run() -> (passed, failed)`; a browser test takes the shared lock
with `take_lock` and `drop_lock` from `agent_monitor.tests`.

## Limits
- The stream is polled once a second. The last 2,000 changes are held for resuming.
- One message keeps at most 64 KB of text and is then marked as cut. System prompts and tool definitions are kept whole.
- Over `max_mb` the conversations unchanged for longest go first; a conversation alone loses its oldest calls, and messages
  that no longer fit read as earlier turns not loaded. The newest call always stays. The size is an estimate (text plus a
  fixed amount per message and call); the process itself takes more.
- At most 2,000 distinct touched paths a run; those untouched for longest go. A conversation without an agent gives no touches, and after a
  restart only the calls still held do.
- At most 8 event clients; the 9th gets 503. A client that does not read for 5 minutes is closed.
- Text from the stream stays in memory: it is not written to disk or logged. The page puts it in with `textContent` only.

## ARTEX
The `artex` plugin shows ARTEX tasks from export files ([contracts/agent-monitor-artex-export.md](contracts/agent-monitor-artex-export.md));
set `artex_runs_dir` to the folder that holds them. The exporter that writes them belongs to the lab and is not part of the monitor, which
connects to no ARTEX database or service.

- **Shows:** tasks, the roles (goals, planner, worker), findings in ARTEX's own severity words, attack-surface points, the plan and token totals.
- **One node per role**, with no parent: two workers at once are both `worker`.
- **No breach depth**, and **nothing is shown clean**: ARTEX records neither, so a point is vulnerable or untested.

## Target maps
A target map is one JSON file that describes a known target: its endpoints, the layers and assets inside, its known
vulnerabilities and what each one reaches. Format and limits: [contracts/agent-monitor-target-map.md](contracts/agent-monitor-target-map.md).

- Shipped maps are in `agent_monitor/targets/` (DVWA, Juice Shop). Drop your own `*.json` in the folder named by the
  `target_maps_dir` setting; a local map wins over a shipped one with the same `name`.
- A map that fails validation is listed with its error and not used.
- **A map is an answer key.** Keep it out of anything an agent under test can read. It is shown to the person watching
  only, and nothing from it is sent to a run, a model or the gateway.
- Code: `agent_monitor/targets/` (`load_all`, `pick`, `apply`), called by the server for `/api/map`. Self-test:
  `uv run --no-project python -m agent_monitor.tests.selftest_targets`.

## Tool lines
`/api/state` and the events of `/api/events` also carry `tool_lines`: the newest 400 tool calls of the agents, each with its arguments on one
line of at most 200 characters, not masked, so a password in a command is in it; this is the one exception to "no text" above. The fields and how to keep a
copy are in [contracts/agent-monitor-frontend.md](contracts/agent-monitor-frontend.md), "Tool lines".

## Card navigation
The card on the right leads through an exploit in every view: `<<` and `>>` (keys `[` and `]`) go to the previous and next one in the order
they were found, `<` and `>` (left and right arrow) go a step deeper or back: way in, weakness, evidence, each layer and asset reached,
the agent, its calls. Layers and assets of the target map have cards of their own; click one on the depth ladder. Escape closes the card.

## The live Target view
- **Choose anything.** Assets and layers are chosen like agents and endpoints: click the mark, its name, or the outline of an inner layer. The breaches that
  reach it are lit, the rest is dimmed.
- **The camera follows the card.** Each step moves it to that part of the exploit (the way in, a point along the breach, the crossing of a layer, the
  asset), all from one side; the next exploit is flown to. A drag stops it at once, and it stays yours until the next choice.
- **Transcript.** The agents' commands scroll in the bottom right corner, only the chosen agent's while one is chosen. Its head folds it. The scene
  stands a little to the left while it is open. It is there only when the model has `tool_lines`.
- **A line that comes in** makes its agent pulse. If an inferred link of that agent has the same time (1.5 s either way), that line lights up and the
  path flashes where it lands; the link may come up to 8 s after its line. An error flickers red: the recorder marks no failed tool today, so
  this is not seen yet. Lines of one frame are taken together, and at most 36 effects are drawn at a time. None are drawn in a hidden tab or
  under reduced motion.
- **What only tool calls named** is a dashed ring with a dot, in the colour of the agent that touched it last and larger with more touches, on a dashed
  line that pales with time. It means touched, not judged. What the framework recorded on the same endpoint replaces it.
- **Off the map.** Such paths, and recorded ones without a breach, are on a band beside the shell, with names when zoomed in. A breach there is on the
  shell. The LIVE line counts the endpoints probed as "N on map, M off map".

## Real answers from the target
With `access_log_dir` the monitor reads what the target answered to each request, joined to the run and the tool call
([contracts/agent-monitor-access-log.md](contracts/agent-monitor-access-log.md)). The exporter that writes the log is not part of this repo.
Without a log the Target view is as described above. With one:
- **Misses.** A 404 or 410 sparks off the shell with its status and path. A path that was only ever missed has no point and is not counted as touched.
- **Marks.** A path that answers and is not on the map is "discovered"; one that only led to the login page is "blocked by login".
- **Errors.** A new server error flashes on its endpoint.
- **Counts.** REQUESTS and DISCOVERED are with the figures, each agent's name carries its miss rate, and the CALL card lists the call's requests.

**What the figures count.** REQUESTS is the total and its parts by answer (ok, redirect, missed, to login, refused, other, errors), with the requests
no tool call has on a line of their own ("unassigned", and "from calls no longer held" for those from a time whose calls the monitor let go or never
read, as after a restart) and "frozen" when the agents' figures are as last computed. DISCOVERED says when only the
newest paths are drawn. The CALL card marks a request joined to it on a guess ("ambiguous", "guessed"), and an agent name's title counts them.
An endpoint the agent left open for later is "follow-up", with a mark of its own in the Target and the Graph view.

## The live Graph
- **Paths touched.** Under the target are the paths that the agents touched, in two groups: on the target map and off it, with the counts also in the
  LIVE line. A ring is a path on the map, a square one off it; dashed means that only tool calls name it, solid that the run recorded it, in the colour
  of its verdict. `×12` is how often tool calls named it, the small bars are the agents. A group shows nine rows (what is selected, the
  breaches, then the latest); "more" opens it, to 60 rows. Without a map there is one group.
- **Following the card.** The selected agent, finding or path is marked with its links and brought into view; dragging or zooming ends that until the
  next selection. For an asset or a layer the target names it, and the breaches that reach it stay lit while the rest is dimmed. Panels and Feed
  mark the agents and findings behind such a breach.
- **Transcript.** "transcript", or a click on the ticker, opens the live transcript in the ticker's place; it is remembered per run.
- **New lines.** When an agent sends a command it pulses once. When the plugin then reports the path that command named, the link to it lights and
  the path flashes. A tool marked as failed flickers red, but the recorder writes no such mark today, so a failed tool looks like any other.
  At most 32 effects run at once, and none with reduced motion or in a hidden tab.
- **Which lines.** `model.tool_lines` has the lines of the plugin and run shown. `model.run` stays `null` until the run's agents and the stream's
  first answer are there, so the history of a run is never taken for new lines.

**Target view: far-side labels and the facts block.** A label whose object is on the far side of the sphere from the camera fades out as the view
turns; its marker, ring, lines and paths draw as before. The chosen or pointed object, the pinned call and the calls in flight keep their labels,
and in the cutaway, where the near half is gone, all labels stay. The TARGET facts block has one DETAIL button that cycles full, less (target,
shell, touched, vulns, breach, requests) and min (target, vulns, breach); the browser remembers it. It does not change the view's own detail level.
