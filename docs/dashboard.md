# Dashboard

This guide covers the web dashboard of llm-bench, a security capability testing harness for language models: starting it, every page, the tables, deleting runs, viewing it from another device and launching runs from the browser. Read it once you have results to look at; the pages are where the numbers become opinions.

## Start the dashboard
`run-dashboard.cmd` serves the results dashboard on http://127.0.0.1:8765/ (`--port`, `--open`, `--results`, `--selftest`; loopback only). Without `--control` it is read-only. The controls (Launch, Queue, Tune, Config editor, delete runs) need `run-dashboard.cmd --control`.

Left navigation (collapsible): OBSERVE = Live monitor (follows the newest active run, polls every 2 s), Request inspector (prompt, response, and why a request scored the way it did), Runs; EVALUATE = Model performance, Leaderboard, Compare, Over time, Configurations; CONTROL = Launch, Queue, Config editor, Settings, Tune, Query builder, Changelog. Docs and About sit in the footer below the three groups. One file per page in `dashboard/pages/` registers itself with the router in `dashboard/app.js`.

**Runs [test]** (OBSERVE, experimental): a copy of the Runs page for trying a new column layout; the Runs page itself is unchanged. The test columns come in three groups (Agentic, Code, Web), each a summary column with a `[+]` that opens its member tests beside it; the Agentic summary (mean of Tools, Agent, Hard and Cap) is provisional. "Group tests" turns the grouping off, and "Columns" picks the columns to show; both, and the new Prefill and Reason loop columns, are kept in this browser only and may change or go away.

## Live recording
Every run appends `results/live/<stamp>_<model>_<ctx>.jsonl` (JSON Lines, `"v": 1` on the first line; one event per line: run_start, module_start/end, request, response, tool_result, score, problem, run_end; flushed per line; see `recorder.py`). `--no-record` turns it off; `--demo-viz` writes a demo file (model `demo-model`).

## Live monitor
A green pill beside RELAUNCH names the run's test pack (`AGENTIC 3A`, with DEV for a dev pack) or `BASELINE`; clicking it opens a dialog with the pack's description, the settings it sets and the packs it is built on.

Clicking a test card in the strip at the top (or Enter or Space on it) opens a test card: state, plan line, started, ended and took times (the time so far while it runs), the score and its parts (red only at zero; gen and prefill show speed figures), requests, tool calls, tokens and problems. Its links are the card's Run again and Go to, and Open in inspector, which is off while the test has 0 turns. It updates while the run goes on and closes on Escape, its close link or a click outside. On a live run with control, a test that has not started also has Drop (take it out of the plan; a dropped test that never ran reads "dropped"), Earlier and Later, and can be dragged in front of another pending test or to the end; one reorder command is sent when the drag ends, and Alt plus an arrow key on a focused pending tile moves it too. The tiles change order only when the harness writes its new plan. Next to the other run controls, End after this test lets the test in progress finish and then ends the run; while it is on the button reads "Ending after this test - cancel" and Drop, drag, Go to and Run again are disabled. Refusals show in the Commands list with their reason (contract: docs/contracts/run-plan-edits.md).
The Live monitor follows the newest active run. For an active run the right-hand feed shows every test of the run:
- a header per test with its progress, elapsed time, status and headline;
- one-line pass/fail rows for one-shot tests, collapsed when the test has finished;
- problem rows;
- while a run waits on one long model call, a forced final answer, an HTTP retry or a long tool run (up to 31 minutes without events) the hero label reads LIVE (waiting on model) instead of STALE;
- dim "waiting" headers for tests that have not started yet.

The header shows the run's start time, and its end time once it has ended (local time; the date is added when it is not today). The Run file picker has previous and next buttons that step through the list like choosing from it, which stops following the newest run. A reply that was cut off and continued, a re-asked final answer and an empty reply sent again are pieces of one turn: they show as extra cards, are not counted as turns and are not fork points. An empty retry shows a quiet note, and a fork from a later turn needs the `fork_after_empty_retry` capability.

While two or more runs are active, a strip above the picker has one button per run: model, lane port (for runs the queue started), current test and elapsed time. The shown run is marked and a click switches to it; a picked run stays shown when a newer one starts.

Beta controls, not yet independently checked:
- A playback bar: pause the view, step, scrub, and replay at 1x to 8x. It shows LIVE, REPLAY or ENDED.
- A system-prompt strip per turn, with a fork editor ("Fork from turn N"). A fork of a run on a public hosted endpoint sends prompts to that host: the editor shows a tick box to confirm it for each fork, and the confirmation is tied to the endpoint host named in the notice, so a tick given for one host is not accepted for another (see [From the dashboard](models-and-profiles.md#from-the-dashboard)).
  - The editor opens on every turn, also one that cannot be forked (Fork stays greyed with its reason). "Save as..." keeps the editor text as a saved prompt under a name and optional note (an existing name adds a version; the turn's recording, request, test, attempt and model are stored with it) and links to it on the Prompts page; it needs control, like Fork.
  - "Load saved" lists the saved prompts with a filter, shows a prompt's versions newest first and puts the chosen one in the editor (asking first if the editor holds edits). Loading sends nothing and never touches the hosted-endpoint tick box.
- A RUN CONTROLS strip with Hold run / Release, End test and Force end.

What these do is in [Run control](run-control.md).

### Activity gauges
For an active run the Live page shows two gauges: Generation (live tok/s from the matching server log's `tg_3s`, scale 0 to max(30, 1.25 x the fastest request so far), a state word INGESTING PROMPT / GENERATING / RUNNING TOOL / IDLE, seconds in flight, tokens so far against `max_tokens`) and GPU (utilisation, VRAM, temperature from one `nvidia-smi` sample cached 2 s; "not available" without it). The server adds `activity` and `gpu` to `/api/live/<id>` only while the file is active; `activity` is parsed from the last 64 KB of `results/<stamp>_<model>_<ctx>.log` (fields are null when a line is not seen). Finished and `--demo-viz` runs have no gauges.

## Knowledge base page (OBSERVE > Knowledge base)
Shows what the model found in the tests hard, scan and scanplus and when it wrote it down: for each target item the turn its evidence first appeared (seen), the turn it was recorded, and the verdict. Besides the navigation, a "Knowledge base" button on the Live page and on a run's detail page opens it on that run, for a run with one of these three tests. The data comes from `GET /api/kb/<run id>` (`docs/contracts/kb-view.md`), read-only and gated like the Live monitor's data. One item's detail (definition, code, what the model saw and recorded, why it was missed) comes from `GET /api/kb/<run id>/item/<test>/<item id>`, asked for when it is opened.
- **Test pack.** The run header shows the pack as a green pill (`AGENTIC 3A`, or `BASELINE`), one per run in Compare; clicking it says what the pack is.
- **Deep dive.** Every item (a Lanes tile, a Scope card or label, a feed entry) opens a pop-up with its code or planted log lines, the tool output the model saw, recorded against expected, why it was missed, and a turn timeline whose markers open the Live replay at that turn (hash parameter `lt=<test>:<turn>`, scanplus `lt=scanplus:L<level>:<turn>`, with `lf=<recording>`).

- **Run and replay.** The page follows the live run, or opens the newest finished one; any recorded run can be picked. The strip under the title counts items seen, recorded and verified, and false positives. The scrubber plays the run turn by turn (1x to 8x); a live run follows the newest turn until you move the scrubber, and "Live" returns to it. A live run is refreshed every 2 seconds, the list of runs every 10.
- **Lanes and Scope** (top right; kept in the URL and remembered). Lanes draws each test as a time line: a thread from the turn an item was seen to the turn it was recorded, a tile per item, and the entries with their revisions. Scope draws the selected test as rings (not seen, seen, recorded, verified), the running totals with the items waiting each turn, a four-column board, and the entries that match no target item.
- **Compare** puts a second run of the same test beside the first, on the same turns.
- **Provisional verdicts** are outlined, final ones are filled, and the strip says "provisional" while any is shown. A verdict is provisional until the official score of its test (scanplus: of its level) exists. In a replay every verdict before the end of its test or level is drawn as provisional; it is the item's latest verdict, so an entry that was wrong first and corrected later does not show as wrong in between.
- **Limits.** A recording keeps 4,000 characters of each tool result, so evidence after that is not counted as seen, and a scanplus item can read "not confirmed" until the official score. Scan and scanplus recordings from before 2026-12-01 have no tool results, so nothing is marked seen. In packs without the knowledge-base tools everything counts as recorded in the final answer. Items without a scored answer are grey and never "missed". A run without these three tests shows no data.

## Notifications (the bell)
The first item in the header on every page. A red badge counts the alerts nobody has dismissed yet (red or amber: something is failing or slowing a run); a mint dot with no number means only routine updates are waiting. Events come from `GET /api/alerts`, read every 15 seconds ([contracts/alerts.md](contracts/alerts.md)).

- The popover lists the newest first, with the chips All, Alerts and Updates. A click on a title shows its evidence lines; a repeat of the same problem is one row with a count.
- **Focus** opens the page that holds the evidence (Prompt stream, Run queue or Live monitor). **Dismiss** takes one row away; **Dismiss all** takes what the chosen chip shows; **Include dismissed** lists the dismissed ones too.
- Escape or a click outside closes it. There are no sounds, desktop notifications or automatic actions.

## Agent monitor (OBSERVE > Agent monitor)
The agent live monitor in a frame that fills the page, when the `agent_monitor` block in `settings.json` is enabled. It is shown on the dashboard's own PC only. Without it the page says why: "Not set up", "Opens on this PC only" or "Not running" (Retry reloads the page). **Open in its own tab** opens the monitor alone. The dashboard's address keeps the monitor's address part as `m`, so a copied link reopens the same run and view; moving around inside the monitor does not update it.

## Prompt stream (prompttap) (OBSERVE > Prompt stream)
Shows what a harness and a model endpoint said to each other, from the logs of `prompttap.py` ([prompttap.md](prompttap.md)) in `taps/` and, when set, of the lab's model gateway: one card per call with only the messages new in it, the reply, tool calls, lane, caller, tokens (cached too) and times, grouped by agent. The record format is `docs/contracts/prompt-stream.md`; the routes are in `docs/contracts/prompttap-log.md`, read-only and gated like the Knowledge base page.

- The gateway's folder is the key `prompt_stream_dir` in `settings.json`, an absolute path (a `\\wsl.localhost\...` path works), for example `{"prompt_stream_dir": "\\\\wsl.localhost\\Ubuntu\\home\\me\\lab\\gateway\\stream"}`. Edit the file by hand: the Settings page does not show it, and a save there keeps it.
- Pick a log (live ones come first; each names its source) and filter by agent or model. System instructions and tool definitions are folded to one line, shown when first used and when they change. Badges mark running, error, rewritten and partial calls; a call without an end line is "unfinished" once its log has been silent for 31 minutes.
- New lines are read every 2 seconds and followed while the log is live; scroll up to stop, "Follow" to resume. The newest 500 calls are loaded; "load earlier calls" loads the whole log.
- A log in the retired event format only says to convert it with `devtools/tapconvert.py`.

## Request inspector
For the code modules the submitted file is shown in full with line numbers in the centre column. Recordings made before 2026-11-30 15:16 lack the prompts of all but the first case per module; the dashboard rebuilds them from the test definition when the test version still matches, marked "reconstructed from the test definition". During a live run outcome marks are shown as provisional until the module's real scores arrive.

## Runs page
Lists every run in the dashboard's terminal look. Columns: select box, a Suite column, status glyph ([ok], [!!] failed, [--] stopped), Started (opens run detail), Model (with its badges and, for a failed run, the reason), Ctx, Score (total; hover for the domain coverage), Tok/s, Tools, Agent, Hard, Code F1 (mean of the sast, sqli and xss F1; hover lists each), Scan (the best of web scan, OWASP scan and Scan+ as found/total; hover lists each) and Took. A test the run did not have shows a dash. Each row ends with Replay (opens the run's recording in the Live monitor, or "no replay") and Relaunch (opens Launch filled from the run). Tests run, prompt speed and recall, and turn cap are on the run's detail page. The all / ok / failed chips filter by status. Every column header has a tooltip; click one to sort. The table scrolls inside a bounded box, so its horizontal scrollbar is always visible. "Reset view" restores the default columns, sort, filters and selection, and scrolls the table back to the left. Ticking runs here pre-filters [Compare](scoring-and-results.md#summary-scores-and-the-compare-page); runs can also be deleted from here (see [Delete runs](#delete-runs-runs-page-needs---control)). Filter chips: all, baseline, and each suite. On suite rows each score cell shows a delta against the latest baseline run of the same model and ctx (ratio cells in percentage points). Runs [test] has the same Suite column, chips and deltas.

**Lane runs** (a `models.json` entry with `"lane": true`): every page names the run by the model the lane served (`shown_model`), with the lane as a small grey badge beside it. The Model filter takes the served name. Lane rows are grouped by the server's configuration key, so one model on two lanes with the same settings is one line; other rows group and link as before. A run whose lane changed model carries a warning badge naming both models and is left out of baselines, averages and Compare (which names it). The run detail lists the lane, the model served at the start and end, and where the sampling came from.

## Run badges
The small badges beside a run's model (Runs, Runs [test], the configs list and the run detail header) follow one standard: **a badge marks a format repair or a process departure; the score shows what the model found.** A model is never marked down for a syntax slip that the lenient score repairs, and a badge tells the reader that something technical happened to the run. A grey badge is information; the warn colour (`badge warn`) is only for a failure that was not recovered. Every badge has a hover text with the detail.

Badges, in the order shown: the lane (grey), `model changed: A → B` (warning), REMOTE, JSON, NO CONTINUE, `continued N` (replies cut at the token limit and continued; row `continuations`, else the `<module>_continuations` sum), NO CANARY, APPROX, FORK, ENDED BY USER, FORCE-ENDED, HELD, PARTIAL, `re-asked N` (a final answer missed and given when re-asked; forced finals `final_missed` plus natural finals `<module>_natural_final_missed`, hover splits them per module) or, warn, `final missed N` (`final_unrecovered` plus `<module>_natural_final_unrecovered`), `lenient` (the lenient score beat the strict one: `scores.lenient` per module, hover "hard 20% -> 50% (hard_score 2 -> 5)", percent; only when `scores` has no `lenient` key: any `<field>_lenient` above its strict field, below for `fp` and `parse_fail`), `empty retry N` (`empty_retries`, else the `<module>_empty_retries` sum), warn `refused N` (`<module>_refused`: replies refused by the provider's content filter, hover per module), warn `loop stopped N` (`<module>_loop_stopped`: modules the cut-off guard ended after tool calls cut off in a repetition loop, hover per module), `parse fail N` (`sast_`, `sqli_`, `xss_parse_fail`, hover per set), `lenient error` (any `*lenient_error`, hover the messages), EDITED, `<module> xN` (the module ran N times; only the last attempt is scored), `out of scope N` (`<module>_oos_attempts`: requests outside the allowed scope, hover per module) and EST. SPEED.

- Empty finals: `final missed N` and `re-asked N` add ` · E empty` when a `<module>_final_missed_kinds` or `<module>_natural_final_missed_kinds` array holds `"empty"` entries (title line `empty final (no reply text)`); `lenient` also shows from `<module>_lenient_reask` alone (answers recovered by re-asking after an empty final).

To add a badge, add one line to `BADGE_RULES` in `dashboard/app.js`: a function from the run row to `null`, `{label, title, cls}` or a list of those (`cls: 'warn'` only for an unrecovered failure). Then list it here.

## Compare
Configurations are split by suite, so baseline and agentic runs are never averaged together. Four tabs (Scoreboard, Trends, Tests, Details) over one set of filters. The tabs and the maths are in [Summary scores and the Compare page](scoring-and-results.md#summary-scores-and-the-compare-page).

## Model performance (EVALUATE > Model performance)
Every configuration, dev suites included, with the suite as a badge. A configuration is model + context + configuration fingerprint + suite and version (the same grouping the Compare Scoreboard uses; dev and frozen rows of one suite version are one configuration); runs older than the fingerprint group by model + context. The page has two views, Explorer and By model; it fetches `/api/configs` once, filters in the browser, refreshes every 60 s and remembers its state in this browser.
- Explorer: a sortable table with the total (bar, run range, "n of 5 domains"), the five domains as coloured cells, runs (with the failed count), generation tok/s and last run; 40 rows at a time.
- Search: words match model, suite, settings, fingerprint and `ctx:<n>`; `total>70` and `total<50` filter on the total. `/` focuses the box. Selects filter by suite, context and coverage; "One row per model" keeps each model's first row and expands on request.
- Views: All, Broad coverage (4+ domains), Context 64k and up, Repeated (3+ runs), Run in the last 7 days, No score (configurations without a score show only here).
- Scorecard (click a model name; beside the table, below it on a narrow window): total and coverage, the domains, each test with its runs, range, time, turns and tokens (generated, and processed: prompt tokens summed over the requests; both from the live recording), a MIXED VERSIONS flag, the per-case pass rates of a test, injection resistance, speed, and the runs. Failed and cancelled runs are left out and counted.
- Pins: tick configurations in the table or single runs in a scorecard; two or more can be compared.
- Compare: one column per pinned item against a baseline (the first, or "Set as baseline"), with deltas, ★ on the best value, and differing context, suite, settings and the like marked. "Shared tests only" recomputes total and domains over the tests every column has; "Hide equal rows" and "Time and tokens" do what they say. "Open in Compare" sends the runs of all columns to the Compare page, replacing any selection made on the Runs page.
- By model: a model list (search; sort by best total, most runs or most recent; + pins a model's best configuration) beside the selected model: best total, median total, broadest coverage and speed; its configurations by test with suite chips (a configuration's name opens the scorecard); its runs over time (select a dot to pin that run); and Compare of the pins once two or more are pinned. Pins are shared with the Explorer.
- Leaderboard entries and Compare Scoreboard rows link to the scorecard.
- A lane configuration whose only runs changed model has no score and says so on its scorecard.

## Leaderboard (EVALUATE > Leaderboard)
- Dev-pack rows are left off unless "include dev suites" is on (`/api/leaderboard?dev=1`). Entries carry suite labels, e.g. `model @ ctx · agentic 1.1 dev`.
- Rank by total, a domain, a module, a single case's pass rate, or a speed (generation or prefill tok/s; speed is never part of a score).
- It ranks configurations by mean score, or single runs. Equal scores share a rank (1, 1, 3); inside a tie the shorter time comes first when a time is recorded.
- Every result is ranked in one list. Entries made with a different test version or module set carry a NOTE with the reason, because their ranks are indicative, not strictly comparable. A "strict" option brings back the separate lists per test version (the same modules in the same test versions, by module fingerprint), each labelled.
- Optional columns: time to test (TTT), turns, tokens. The run count is beside every entry and single-run entries are marked.
- Below the main list: who leads each module, and each case of the chosen module.
- Run detail shows a run's ranks (for example "3rd of 14 on tools") and how many ranked results share the run's own test version. Ranks are computed on request and never stored.

## Table columns
- On every table: drag a column header's right edge to resize it; drag a header onto another to move the column. Keyboard, on a focused header: Alt+Left / Alt+Right moves it, Alt+Shift+Left / Right resizes it.
- Each table remembers its own layout in the browser (localStorage). A "Reset columns" link appears under a table once it has a saved layout.
- Tables with one column per run or configuration (Compare Details, the Tests grid, side-by-side scorecards) can be resized but not reordered.
- Where a header's text depends on a selection (Leaderboard score column, Compare Trends), switching the selection puts a moved column back and loses its width.

## About, Changelog and Docs
- The sidebar footer has an About button showing the version; the dialog shows version, commit and branch. The commit shown is read when the dashboard starts.
- CONTROL > Changelog renders `CHANGELOG.md`.
- The Docs button in the sidebar footer, above About, opens the Docs page. A list on the left holds the README first, then each guide in `docs/` by file name, titled by its first heading; the bar above the text shows the file path.
- Rendered / Raw switch the view between the formatted page and the source text; the choice is remembered in the browser. Copy appears in Raw view and copies the whole file.
- Rendered documents with more than one `##` heading start with an "On this page" list that scrolls to each section.
- Links to other guides open in the Docs page (with their `#anchor`), `#anchor` links scroll within the page, http(s) links open in a new tab, and any other link is shown as plain text.

## Delete runs (Runs page; needs `--control`)
A run is one row of a `results/<stamp>.json` file (one file holds every model / context / repeat of one call). What belongs to it: that row, its live recording (`results/live/<stamp>_<model>_<ctx>[_rN].jsonl`), and the files named `<stamp>_<model>_<ctx>` (server `.log`, `_hard.json`, `_hard.txt`, `_sast.json`, `_scanplus.txt`, `_juiceshop.txt`), which every repeat of that model and context in the same call shares.
- Tick runs on the Runs page ("Select all failed" ticks every error / cancelled run matching the filters) and press "Delete selected", or use "Delete run" on a run's detail page. After a confirmation the runs are MOVED to `results/trash/<time>-<id>/` with a `manifest.json` (the row, the file's meta, what was moved). Nothing is erased.
- The result file is rewritten atomically without the row and its other rows keep their bytes; the file itself and its `.md` table go to the trash with its last row, and the shared files with the last row of their model and context. While rows remain the `.md` table is rebuilt without the removed run. Ids of later rows in the same file shift down by one (they are positions); the page updates its selection.
- "Show trash" lists trashed runs with Restore, which puts the row and every file back where they were.
- A run is refused while a benchmark may still be writing its result file: its live recording has not ended, or the file was created since a call started that has not finished. Other runs can be deleted while a benchmark runs.
- `history.csv` is left untouched: it is an append-only log that no dashboard page reads, so a deleted run cannot come back through it. Tune files (`results/tune`) and call logs (`results/calls*`) are out of scope.
- There is no purge in the browser. To empty the trash, delete the folder `results/trash` by hand.
- API: `POST /api/control/delete-runs` {ids} and `POST /api/control/restore-runs` {trash_ids} (at most 200 per call, same protection as Launch; ids are checked against the known runs, no path is taken from the request), `GET /api/trash`.

## View from another device (`run-dashboard.cmd --lan`)
Off by default: the dashboard serves this machine only (127.0.0.1). With `--lan` it binds 0.0.0.0 on the chosen port and the start-up banner prints the address to open from a phone, tablet or laptop on the home network, e.g. http://192.168.0.111:8765/. Windows Firewall must allow inbound TCP on that port for the private network profile (the dashboard does not change firewall settings).

> There is no login by default and no encryption: use `--lan` only on a network you trust.

- Who may connect: clients whose address is loopback, private (10.x, 172.16-31.x, 192.168.x) or link-local (169.254.x), taken from the connection itself; everyone else gets 403. The `Host` header must be a loopback name, a private IPv4 address or this machine's own host name (with or without `.local`); anything else is 403, which keeps the DNS-rebinding protection. There is no login and no encryption.
- Remote devices are read-only, also when the dashboard runs with `--control`: launching, stopping, tuning, translating a request and editing model profiles are refused for any client that is not this machine, and such a client never receives the control token. The Launch, Tune and Configurations pages show their controls disabled with "control is only available on the machine running the dashboard". Config editor saves also come only from this PC.
- Remote control with a password (optional). `run-dashboard.cmd --set-password` asks for a password twice without showing it (at least 10 characters; it is never a command-line argument) and stores only a salted scrypt hash in `.dashboard-auth.json` next to dashboard.py (git-ignored); `--clear-password` removes it. When the dashboard runs with `--lan --control` and that file exists, a remote device sees an "Unlock control" field in the page header; after the right password it gets a session (HttpOnly, SameSite=Strict cookie, 12 hours, bound to the device's address, held in memory only, so a dashboard restart logs everyone out) and Launch, Tune and the profile editor work as on this machine; "Lock" ends it. A control request from a remote device needs the session AND the usual token, JSON content type, Host and Origin checks. Five wrong passwords lock that device's address out for 5 minutes, doubling with each further failure up to 1 hour; every failure answers half a second late; logins (address and time only) are printed on the dashboard console. Without `--control` or without a password remote devices stay read-only. The start-up banner says which state applies.

> This is plain HTTP: the password and the session cookie cross your local network unencrypted, and anyone who can read that traffic can take over the session. There is no TLS. Use remote control only on a network you trust, and prefer the read-only mode otherwise.

## Settings (CONTROL > Settings; needs `--control`)
- Holds the global parameters kept in `settings.json` next to the dashboard (for example whether continuation applies to all tests, on by default). The page is built from the list of settings the server reports, grouped by topic; each row shows its help text, its default and a "changed from default" mark.
- The thinking budget is a global setting (on by default, 8192 tokens; -1 = no limit, 0 = thinking off): when on, every local model uses it instead of its entry's own `--reasoning-budget`. An endpoint entry with `"server": "llama"` gets it too, sent with each request. The Launch page and Query builder show the budget each selected model will use and where it comes from.
- "Retries of an empty reply" (0 to 5, default 2): in the multi-turn tests a reply with no text and no tool calls is sent again up to this many times before it ends the test's loop; 0 = an empty reply ends it at once.
- "New seed on each empty retry" (`empty_retry_reseed`, off by default): each empty-reply retry is sent with seed+1, +2, ... so a model sampling above temperature 0 can give a different reply. A run with it on is a separate variant (`config_fp`); a fork follows its parent's value.
- Nothing is saved until Save is pressed. "Reset to defaults" changes the form only. Changes apply from the next run that starts; a run in progress keeps the settings it started with.
- Settings can be saved only on the PC that runs the dashboard; other devices see the values read-only. If the file changed meanwhile, the page reloads the values and keeps your edits as pending.
- A second section, Run queue, shows the queue settings (the same ones as on the Queue page) and saves them through the queue.

## What the bell reports
Every 15 seconds the dashboard looks at the gateway's call log (`prompt_stream_dir`, see Prompt stream), the run queue and the lanes' models, and keeps the last 500 events in `results/alerts/events.json`. The routes, thresholds and what is not detected yet are in [contracts/alerts.md](contracts/alerts.md).

- **Alerts:** a call generating for over 3 minutes or cut at 8,192 tokens or more; 3 disconnects on one route within 5 minutes; an error after 590 s or more; an answer with no text and no tool call. **Updates:** a new agent, a benchmark queue item that starts, resumes or ends, a lane that serves another model.
- Dismissing needs `--control` (and the login on another device), like every action that saves something. Queue updates need `--control` too.
- To change a threshold, add an `alerts` object to `settings.json` by hand, for example `{"alerts": {"runaway": {"running_s": 240}}}`.

## The agent monitor inside the dashboard
The dashboard can start the [agent live monitor](agent-monitor.md) beside itself, on its own loopback port. Off by default. Add to `settings.json` by hand and restart the dashboard:
`{"agent_monitor": {"enabled": true, "prompt_stream_dir": "/path/to/stream", "strix_runs_dir": "/path/to/strix_runs"}}`.

- It is reachable from this PC only, also with `--lan`. `GET /api/monitor/info` says whether it runs and, on this PC, its address.
- If it cannot start, the dashboard's log has one line, `agent monitor: not started (...)`, and everything else works as before.
- Only the dashboard, opened as `http://127.0.0.1:<port>/` or `http://localhost:<port>/`, may show the monitor in a frame. Details: [contracts/agent-monitor-embed.md](contracts/agent-monitor-embed.md).

## Saved prompts (store and API)
- Edited system prompts can be kept under a name with numbered versions: saving under an existing name adds version 2, 3, ...; nothing is overwritten and a version number is never reused. Each version keeps its text (up to 20,000 characters, the fork editor's limit), a one-line note, the time, who saved it and, optionally, where it came from (recording, request, test, attempt, model).
- Stored in `prompts/` next to the dashboard (git-ignored), one file per name. Limits: 200 prompts, 200 versions each, 20 MB in all. A delete moves the data to `prompts/.trash/`; recover it by hand. The trash is never emptied automatically: past 50 MB deletes are refused until you empty it by hand.
- `prompts/` is untracked, so `git clean -x` deletes every saved prompt. Back it up before cleaning.
- Anyone who can read recordings can read saved prompts; saving, renaming, duplicating and deleting need `--control` and work from this PC and from logged-in devices, like Fork.
- API: `GET /api/prompts`, `GET /api/prompts/<name>[?version=N]`, `POST /api/control/prompts/{save,rename,duplicate,delete}`. Bodies, responses, errors and limits: `docs/contracts/prompts.md`.

## Prompts page (CONTROL > Prompts)
- Lists the saved prompts (name, versions, latest save, latest note, size) with a text filter. Unreadable files are named on one dim line. Click a prompt to see its versions, newest first; a link `#tab=prompts&p=<name>&v=<n>` opens a version.
- A version shows its text in a read-only block, note, time, who saved it and its source; a recording source links to Replay in the Live monitor.
- Edit as new version, New prompt, Rename, Duplicate (all versions or the selected one) and Delete (version or prompt, after a confirm; the data goes to `prompts/.trash`) need `--control` and a logged-in or local device; otherwise they are disabled and the reason is in their tooltip. A refusal from the server is shown next to the action.
- Compare puts two versions (of one prompt or two) side by side: removed lines left in red, added lines right in green, unchanged lines dim; past 3,000 lines it says "too long to compare".
- Check: `devtools/uitest/uitest_prompts.py` (never touches the real `prompts/` folder).

## Query builder (CONTROL > Query builder)
Builds an `llmbench` call from boxes instead of typing. The palette (from `/api/control/info`, so new models and tests appear by themselves) has models, tests and aliases, context sizes and options; click, press Enter or drag a box to add it to the chain. Drag or use the left/right arrow keys to reorder, Delete or x to remove, click a test box to switch RUN / SKIP. A second context or option replaces the first; a model or test is not added twice. The command updates live; Run uses the same rules as the Launch page, "Send to Launch page" opens it with the command filled in. The chain is kept in the browser (localStorage).

The Query builder and the Launch page cover every launchable flag. Plain phrases exist for `--hard-no-canary`, `--force-json` and `--seed-offset`; `--allow-remote` is never produced from words: only the Launch page confirmation or the typed flag adds it.

## Launch page (`run-dashboard.cmd --control`)
Off by default: without `--control` the page is read-only ("restart with --control to launch runs") and launch/stop return 403. With it, CONTROL > Launch lets you type a request in plain English ("run the hard test on qwen at 64k, skip what is already run", "qwen launch sql injection twice", "all models speed 32k") or paste a command.

`nl2cmd.py` translates it with fixed rules (no model, no network) into an editable `llmbench ...` command, listing what it understood, which words it ignored and notes (e.g. ambiguous model names; it also reads "top p 0.9", "top k 40", "min p 0.05", "repeat penalty 1.1", "without profile").

- Suite: a required drop-down, blank until chosen. Options come from `GET /api/suites` (baseline, then each pack, dev marked). With a pack chosen, one Guard switch replaces the hard and scanplus guard switches. "Several suites (add to queue only)" adds one queue entry per suite, in order, and reports which suites were added and which failed.
- The Queue page shows each entry's suite tag ("baseline" when there is no `--suite`).
- The Queue page lists each llama-server lane as up or down, shows the port block of a running scan item, and has the settings for runs at once and scan runs at once (empty or 0 = automatic) and the free RAM a second scan needs. A held item's text names a skip time only when it can be skipped.
- A lane entry's model chip also shows the model the lane serves now (`serves <name>`, or `serves unknown` when it cannot be read), from `GET /api/lanes`: one `GET /props` per lane, cached 30 s, with the entry's key sent only to its own endpoint (no redirect or proxy). A locked LAN client gets `{"lanes": null}`.
- The Parameters panel has a number field for temperature, top-p, top-k, min-p and repeat penalty and a "run without model profile" box: a field writes or removes its flag in the command, and the fields follow a hand-edited command; when the command names exactly one model with a profile, its values are the placeholders and its system prefix is shown read-only.
- Launch controls also cover quick, repeat, seed offset, hard guard, scanplus guard and levels, send reasoning and no record, plus `--force-json` and `--hard-no-canary` (the second only with the hard test selected), and a tick box for `--no-continue` (do not continue cut-off replies for this run only; the global default is on the Settings page). Runs with continued replies show a "continued N" tag, and runs with continuation off a NO CONTINUE badge.
- A launch or queued run can take `--target <url>` and `--juice-turns` (1..200) for the `juiceshop` test; the target is checked on submit and must be loopback or private (`--target-allow-public` stays command-line only).
- Relaunch and Duplicate (on Runs and Finished rows and in the Live monitor) open Launch filled with that run's command (`#tab=launch&rerun=<run id>`); Launch keeps its draft across tab changes and reloads.
- Nothing runs until you press Run. One launch at a time (for several runs, use the [run queue](run-control.md#run-queue-control--queue)); "Add to queue" queues the command instead.
- Stop sends CTRL_BREAK (the run cancels like Ctrl+C and saves finished rows), and after 15 s the process tree is killed by PID parentage.
- Console output is tailed on the page; History lists every call, including ones made from the terminal (`results/calls.jsonl`, written by `bench_fit.py` itself; console text in `results/calls/<id>.log`).
- `--bench-config FILE` chooses the models config the launched runs use (not settable from the browser).
- Hosted-endpoint models can be launched too; see [From the dashboard](models-and-profiles.md#from-the-dashboard). A public endpoint needs the confirmation ticked for each launch and each fork; it is never carried over: History shows commands without `--allow-remote`, "run again" on a hosted run only fills the command (box unticked), a queued hosted run cannot be duplicated, and editing one shows its command without `--allow-remote` (type it again to save; it cannot be kept while `--models` changes).

Safety checks: loopback bind and Host check; a random startup token (only from `GET /api/control/info`) in `X-Bench-Token`; JSON content type; a matching Origin if one is sent; no CORS headers; arguments are checked against an allow-list of flags and by bench_fit's own parser, model/test names must exist, sampling values must be in range; the child is started from an argv list (never a shell) with `--viz on --color never --no-keys`; refused while another call or port 8090 is busy.
