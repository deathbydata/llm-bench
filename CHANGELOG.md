# Changelog

All notable changes to llm-bench. Newest first. Versions follow `MAJOR.MINOR.PATCH`; the current version is in the `VERSION` file.

A change that alters test content or scoring changes that module's fingerprint, so results from before and after are not strictly comparable. Such changes are marked **[scores change]**.

## Unreleased

- Agent monitor: the ARTEX export's contract covers the report-writing agent, whose chats now go to a `reporter` agent.
- Agent monitor: a caller with an addition behind its name (`strix-site2`) goes to that name's plugin too.
- Agent monitor: a change in one run no longer rereads all the other run folders; a run that is over and unchanged for 10 minutes is looked into every 30 s.
- Agent monitor: a caller with a place in front of its name (`site2-strix`) goes to that name's plugin, so its commands get their agent.
- Agent monitor: reading a run's agent database has a time limit.
- Agent monitor: a command box that finds no free place waits for one instead of being dropped, and on a crowded view it may cover agents and path ends, never a panel or another box.
- Agent monitor: the Target view shows the whole command of each call in a box for a few seconds, then fades it; hover holds it, a click pins the call; commands are kept up to 2,000 characters.
- Dashboard: a browser tab icon, the `//` of the name as two rising bars on mint.
- Dashboard: with `--lan`, a device that is not signed in no longer gets run notes, launch arguments or console text from `/api/calls` and `/api/call/<id>/output`; it sees only each call's id, times, run ids and status. (PR #371)
- Every run shows its own name (the queue note) on the Live, Queue, Runs and detail pages and in `devtools/results.py`; `.run-names.json` can name older runs. (PR #364)
- Agent monitor: after a restart, older runs get their target requests back per agent; requests from calls no longer held are counted separately, not as unassigned. (PR #368)
- Agent monitor: SHOW toggles for the legend, ticker, paths, labels and calls; the Target view hides the labels of objects on the far side of the sphere, and its facts block has three levels of detail. (PR #368)
- Agent monitor: the pages show redirects, unassigned and frozen requests, guessed or ambiguous matches, a "follow-up" endpoint state, STREAM LOST, whole-run totals and only the shown run's traffic. (PR #363)
- Agent monitor: local times throughout with UTC on hover, one endpoint state rule for scene and panel, "judged clean" wording, "unfinished" Feed rows, and counts that say what they count. (PR #362)
- Agent monitor: requests in the target's log go only to commands that can make them; what is unassigned, ambiguous or guessed is counted. (PR #361)
- Agent monitor: a conversation dropped by the limits keeps its agent and totals when it comes back, a call whose end was lost stops showing as running after 5 minutes, and the state says whether the stream is alive. (PR #359)
- Agent monitor: the server says which run each conversation belongs to; an ARTEX agent whose first model call failed is still placed; a retried call shows its paths. (PR #358)
- Agent monitor: a dead Strix run's agents read stopped, follow-ups have their own state, and ended runs keep their access-log window. (PR #357)
- Agent monitor: no endpoint touch from a Referer header, an echo, a comment or an output file name. (PR #356)
- Agent monitor: access-log request classes add up; redirects are their own class, and "discovered" no longer counts static files, redirects or dot-segment paths. (PR #355)
- Agent monitor: the selection panel slides in over the view instead of taking its own column; a selected endpoint lists the agent calls that touched it, and the CALL card links back to the endpoint and into the agent's history.
- Agent monitor: a conversation that restarts from its opening is a new conversation, so each run's root agent gets its own calls.
- Agent monitor: a live Strix run's agents are read from its database while Strix has not written, or not yet updated, agents.json.
- Agent monitor: blocked-by-login is recognised from the target map when the access log has no Location.
- Agent monitor: a Strix run that stopped writing without a final status shows as interrupted after 30 minutes.
- Agent monitor: with an access log the Target view shows what the target answered: sparks for misses, marks for discovered and blocked-by-login paths, a flash on errors, each call's requests in the CALL card, and miss rates.
- Agent monitor: with `access_log_dir` the server reads the target's access log, joins its requests to runs and tool calls, and no longer counts a path that only gave 404 as touched (data for the views).
- Rules: wave build as a fourth build tier; in a wave build CI runs once per wave on a combined branch.
- Agent monitor: the Target view shows each tool call's path from its agent to the endpoint and the asset it reached, with a strip of recent calls, a card for a pinned call, detail levels, finding filters, and expand and full screen. (PR #330)
- Agent monitor: the Target view's sphere draws each tool call's path from its agent to the endpoint and the asset. (PR #329)
- Agent monitor: expand, full screen, detail level and finding filter controls for the Target view, and an ARTEX mark. (PR #328)
- Agent monitor: a PATHS strip and a CALL card (not yet on the page), path marks, pinning and minimising in the transcript, and ticker events that open the Feed on their call. (PR #327)
- agent monitor: each tool call's line carries the target paths it named and when it started and ended (data for the call paths view). (PR #326)
- Agent monitor: shared data and state for per-call paths in the Target view (not yet shown). (PR #325)
- Agent monitor: ARTEX Bash calls now show as touches on the Target view (needs `addresses` in the export's task.json, or a target written with its port). (PR #324)
- Agent monitor: findings can be `critical`, shown louder than `error` and listed first, and a framework's own word for the level is shown. (PR #323)
- Agent monitor: ARTEX tasks have their own look and role wording. (PR #322)
- Agent monitor: an ARTEX plugin reads ARTEX tasks (roles, findings, endpoints, token totals, plan) from export files, set with `artex_runs_dir`. (PR #321)
- Agent monitor: a plugin's `match` can use the token counts of a conversation's first call (`first_usage`). (PR #320)
- The dashboard has an Agent monitor page under Observe (#312, agent live monitor inside the dashboard). (PR #319)
- The dashboard can start the agent live monitor beside itself on a loopback port (`agent_monitor` in `settings.json`, off by default); `GET /api/monitor/info` gives its state. (PR #318)
- Agent monitor: the Target view is a live monitor, with a transcript of the agents' commands, effects as they act, a camera that follows the card, and a band for probes off the map. (PR #313)
- The dashboard detects alerts (runaway generation, clients giving up, calls at the time limit, empty answers) and updates (new agents, benchmark queue items, lane model changes) for the header's bell. (PR #311)
- The pages name a lane's run by the model the lane served, with the lane as a badge; the Launch page shows what each lane serves now; a run whose lane changed model is marked and left out of averages. (PR #309)
- Agent monitor: the Graph shows the paths the agents touch, on and off the target map, follows the card, opens a live transcript, and pulses with each new command. (PR #308)
- Dashboard: a bell in the header shows alerts and phase updates, with Focus and Dismiss. (PR #307)
- Remote and lane runs with different thinking budgets are separate configurations, and a test counts as already run only at the same budget. (PR #306)
- Agent monitor: the DVWA map is checked against DVWA's source, the Juice Shop map covers more paths, and both carry short text to learn from. (PR #303)
- Agent monitor: a live transcript component of the agents' commands (not shown in a view yet); the event ticker uses the same line drawing. (PR #301)
- prompttap no longer writes a chat call's bare base64 image (without a `data:` prefix) into its log; it notes the length only. (PR #300)
- Agent monitor: the card leads step by step through an exploit and on to the next one, and layers and assets have cards of their own. (PR #299)
- Agent monitor: the server sends each tool call's command as one line, live and in `/api/state`. (PR #298)
- A run can target a rig lane: a `models.json` entry with `"lane": true` runs whatever model the lane serves, names the result after it, picks sampling by model family (`lane_sampling`), and leaves a run out of the rankings when the lane's model changed while it ran. (PR #297)
- Agent monitor: the Target view's data now includes the endpoints that agents' tool calls name, live as calls finish, marked as inferred beside what the framework recorded. (PR #296)
- Agent live monitor: a plugin can bring its own theme, node texts, panels, phase rail and views; Strix has its own look; clearer Graph and Target views. (PR #295)
- Agent monitor: Strix sub-agents that start with their siblings' context now attach to the right agent; a helper call that only names an agent no longer does. (PR #294)
- The Live monitor has a button per running benchmark when several run at once; the Queue page shows the lanes, scan port blocks and scan settings; Relaunch works for runs made in a port block (#241, run queue: run several items at once). (PR #293)
- Agent monitor: on real Strix runs, calls now attach to the agent that made them, the root included. (PR #292)
- Agent monitor: after a start, a run that crossed midnight UTC is read back into the earlier day files. (PR #291)
- Agent live monitor: the page shows a framework's live runs from the real server in four views (Graph, Target, Panels, Feed), follows changes without a reload, and keeps its last data while a plugin is busy. (PR #290)
- `--scan-block N` gives a run its own block of scan target ports, so several scan runs can go at once; scores and fingerprints are unchanged (#241, run queue: run several items at once). (PR #289)
- The run queue runs scan, scanplus and Juice Shop items side by side, each on its own ports, up to the number of lanes that answer (Juice Shop itself one at a time). An item whose lane does not answer is held with the reason. New settings: `scan_max`, `scan_min_free_ram_gb`; `max_parallel` 0 = automatic. (PR #288)
- Agent live monitor: follow-up surfaces no longer show as clean, per-run view settings, and an unknown view name in the address falls back to the default view. (PR #287)
- Agent live monitor: the server now gives plugins, runs, run state, target maps and Grafana frames to the page, with live events for run-state changes. (PR #286)
- Agent live monitor: over-long stream lines are counted as bad lines, a running call keeps its messages past `max_calls`, and a moved call in a dropped conversation is reported removed. (PR #285)
- Agent live monitor: target maps match run text more accurately and much faster, never fail on malformed run records, and reject more faulty maps. (PR #284)
- Agent live monitor: a 3D Target view shows agents around the target's attack surface and how deep each breach goes. (PR #282)
- Agent live monitor: the page now has a header with run totals, Panels and Feed views, and a detail drawer. (PR #279)
- Agent live monitor: Graph view of the agent tree, with findings, in-flight edges, drag, minimal mode, zoom and minimap. (PR #278)
- Agent live monitor: target maps (known targets drawn with endpoints, assets and known vulnerabilities), with DVWA and Juice Shop maps. (PR #277)
- Agent live monitor: a plugin loader with a built-in stream plugin and a Strix plugin that reads a run folder (not yet served by the monitor). (PR #276)
- New `python -m agent_monitor`: a loopback page that follows the prompt stream live (base only; placeholder page). (PR #274)
- prompttap no longer logs inline media sent in unusual shapes (bare base64, nested lists, untyped blocks) in Messages and Responses calls. (PR #275)
- Prompt stream contract: the lab gateway's capture now records Messages and Responses calls, client hang-ups as partial errors, reasoning tokens, and plain records for other call types. (#267, PR #272)
- prompttap records the prompts and replies of `/v1/messages` (Anthropic Messages) and `/v1/responses` (OpenAI Responses) calls, not only sizes and times. (#267, PR #269)
- Prompt stream: calls with a bare start line (the gateway's) now show their input, system text and tools; prompttap records reasoning tokens. (PR #270)
- prompttap now writes the prompt-stream record format (OpenTelemetry GenAI field names, start and end line per call, only the messages new since the agent's previous call); `devtools/tapconvert.py` converts old tap logs. Calls to `/v1/messages`, `/v1/responses` and `/v1/completions` are recorded without their text for now (#267). (#263, PR #265)
- docs: one record contract for prompt logs, `docs/contracts/prompt-stream.md`, shared by prompttap and the lab gateway's capture. (#263, PR #264)
- Prompt stream page reads the new record format from `taps/` and from the gateway folder named by `prompt_stream_dir` in settings.json. (#263, PR #266)
- Test pack pill (#258, #261): the Live monitor and the Knowledge base page (one run and Compare) show the run's test pack as a green pill (`AGENTIC 3A`, or `BASELINE`). Clicking it opens a description of the pack, the settings it sets, and the packs it is built on, back to baseline. `GET /api/suites` gains `summary` (the pack file's docstring) and `settings` per pack.
- New dev pack `agentic4_scannersexplicit:1` (#257): `agentic:4` plus a "Scanners" paragraph in the scan and scanplus tasks that says what `run_nmap`, `run_web_scan`, `zap_scan` and `wapiti_scan` are for, to run each fitting scanner once per web service early, and to confirm a scanner result with a request of your own before recording it. Nothing else differs, so 4 against this pack isolates the wording. No existing pack's fingerprint changes.
- Model performance (#251): the page is redesigned. Explorer: a search box (model, suite, settings, fingerprint, `ctx:<n>`, `total>N`; `/` focuses it), suite, context and coverage filters, one-click views, a sortable table with the total, its range and the five domains, one row per model on request, and the scorecard in a side panel (tests, time, turns, tokens, cases, runs). By model: a searchable model list, the model's configurations by test, and its runs over time. Compare: pin configurations and single runs from either view and see them side by side; differences in suite, context and settings are flagged, not blocked; "Shared tests only" recomputes the total over the tests every column has; any column can be the baseline. Configurations without a score show under the "No score" view. The old `perf` saved state is not carried over.
- Live browser test (#253): the run-time checks no longer fail in the 50 minutes after midnight.
- Run queue (#241, stage 1): the queue now runs several items at once, one per rig lane (endpoint host and port), up to `max_parallel` (default 4, range 1 to 16; set it on the Queue page). Items for the same lane, local-model items and scan-type items (scan, scanplus, juiceshop) still run one at a time. Before a remote item starts, the queue reads the lane's `/metrics` and waits while another client is using it; a busy lane is rechecked every 15 s and never skipped, and holds back only items for that lane. Cancel, Stop and `qctl cancel` take an item id; `qctl list` shows every running item. Result stamps are reserved atomically, so two runs starting in the same second cannot share a file name, and writes to `history.csv` and `calls.jsonl` take a lock. See `docs/contracts/parallel-queue.md`. **Rollback note:** a queue file that holds `max_parallel` is rejected by older code; remove the setting from the queue file before going back to an earlier build.
- Knowledge base deep dive (#240): click any item (Lanes, Scope or the feed) for a pop-up with the vulnerability's description, the vulnerable code (scan, scanplus) or planted log lines (hard), the tool output where the model first had the evidence, what it recorded against what the scorer expects, why a missed item was missed, and a turn timeline that opens the Live replay at that turn (`lt=`). Data: `GET /api/kb/<id>/item/<test>/<item>` (new `kbdetail.py`).
- Page render test (#233): fails when a dashboard page reads a field its API reply does not send (`devtools/uitest/optional_fields.json` lists the optional ones, each with a reason). Fixes it found: Leaderboard module leaders show their suite; Juice Shop metrics are labelled Juice Shop (Time, Configs); the run Detail page shows only real modules (no "live" or catch-all section for non-module row fields).

- Run queue (#236): a queued run whose models are all remote endpoints, and which sets no free-RAM floor of its own, now needs 2 GB of free RAM on this PC, not the 13 GB default (which exists so a local llama-server has room to load). An item's own value, local or unknown models, and an unreadable `models.json` behave as before.
- CI (#230): every code PR now runs the dashboard's browser tests (Live, Queue, Columns, Config, Settings, Prompts, Docs, Perf, Runs) in a `windows-ui` job, one runner per test with one retry; `uitest_live` follows the Live page's RELAUNCH button.
- Build rules: units run locally only what CI cannot, small units are checked by the integrator's diff read, and changelog lines, ledger rows and doc sizes go into one wrap-up PR per build.
- Prompt stream: the first load stays small when the system prompt changes every turn; the page fetches each system prompt or tool list it needs (`/api/tap/<id>/blob/<hash>`).

- Queue page (#223): a running queue item finds its live recording (matched by process id and start time) and keeps looking until the recording appears, so "now:" and the Open in Live monitor link work again; a finished item links the recording of its result row.
- Prompt stream (#218): a big tap log opens at its newest 500 turns (`/api/tap/<id>?tail=`, with a count of older turns not shown), and the log list reads only each log's first line, so logs are no longer read whole; an index whose log was deleted or replaced is dropped or rebuilt.
- Knowledge base links (#217): the Live page and a run's Detail page have a Knowledge base button for runs with hard, scan or scanplus; one run's Knowledge base data being computed no longer holds up other runs.
- Cut-off guard label (#170): the Live monitor says "loop stopped by the cut-off guard" for a guard stop instead of "test ended by user".
- Lighter Live list (#216): `/api/live` sends only the run fields the pages read (model, context, tests, suite) instead of each run's whole settings, and large JSON replies are gzip-compressed for browsers that ask; the Knowledge base run picker lists only runs with hard, scan or scanplus.
- Diagnostic counters (#186): `<module>_reasoning_trimmed` and `<module>_ctx_full_retries` are no longer treated as score metrics; Detail shows them with the other run-control fields.
- Safe JSON (#215): every dashboard reply is strict JSON and always encodes; a NaN, Infinity or broken character in a recording no longer makes the Live page show "could not load" or drop the reply (such values arrive as text).
- Knowledge base replay (#217): an item that left the knowledge base, through a withdrawal, a value change or an edited finding, is shown as gone between leaving and coming back, and names the turn it left; items now carry `gone` spells (`docs/contracts/kb-view.md`).
- Prompt cache: scan, scanplus, Juice Shop and question-set chats now reuse the server's prompt cache, like the hard test already did; scores and fingerprints are unchanged and per-turn prompt time drops.
- Prompt stream (#212): new `prompttap.py`, a logging proxy between any harness and a model endpoint. It passes every request and reply through unchanged, streams included, and writes prompts, replies, tool calls, tokens and times to `taps/` (keys, cookies and query strings are never logged); `--render` prints a log as text. The new page OBSERVE > Prompt stream shows a log live, turn by turn, with session and model filters.
- Knowledge base page (#208): OBSERVE > Knowledge base shows, for a live or a recorded run, each target item of hard, scan and scanplus with the turn it was seen, the turn it was recorded and its verdict. Two views, Lanes and Scope, with a toggle that is remembered; a turn-by-turn replay; a comparison of two runs; provisional verdicts are outlined until the official score exists. New read-only route `GET /api/kb/<run id>`.
- Question-set tests (#205): six downloaded security benchmarks as scored tests, `socmal` and `soctir` (CyberSOCEval), `dfirmcq` and `dfirctf` (DFIR-Metric), `owaspj` (OWASP Benchmark for Java) and `seven` (SEVENLLM). `scripts/qset_import.py` turns a download into `qsets/<set>.jsonl` (git-ignored, no benchmark data in the repo); a run asks a fixed sample of 50 questions, or all with `--qset-full`. One request a question, scored by code, 0 to 100 per set; they are in no alias and feed no total. No existing fingerprint changes.
- Knowledge base page, data layer (#208): new `kbview.py` turns a run's recording into the timeline the page will draw: per test, each target item with the turn it was first seen and the turn it was recorded, updates, withdrawals and a verdict (provisional until the official score), plus the knowledge-base feed. Read-only; works on existing recordings. Contract: `docs/contracts/kb-view.md`.
- Build rules: the only open unit now writes its own changelog line and check baseline as its last commit; with two or more units open, the merger still does it in one follow-up commit.
- Thinking budget in the remote llama-server mode (#199): a `"server": "llama"` entry now gets the global thinking budget like a local model: `reasoning_budget_tokens` on each chat request and a `max_tokens` raised by it, so thinking no longer uses up a test's reply limit (hard: 3000 becomes 11192). Rows record `reasoning_budget` and `reasoning_budget_source`; Launch, Query builder, Compare, Trends and Details show the value. Off switches: the global setting, `reasoning_budget_pin`, or `drop_fields`. Not part of the fingerprint, so re-run earlier `server: llama` configurations with `--rerun always`.
- Thinking effort as a run setting (#197): `--effort LEVEL` (or `"effort"` in a model entry; the flag wins) sends `chat_template_kwargs` with `reasoning_effort` on every chat request to a local model or a `server: llama` endpoint; `off` sends `enable_thinking: false`. The level is checked against the server's template (`/props`) before the first test, and a level it does not take stops that model with the accepted ones named. Hosted API entries and Tune refuse it. Recorded as `effort` and `server_effort_levels`, shown as `ef:<level>` in result lists and in Compare's configuration label, replayed by forks, and in the fingerprint only when set (#198).
- Remote llama-server mode (#195): an endpoint model entry with `"server": "llama"` is treated as a llama-server on another machine. `cache_prompt`, `top_k`, `min_p` and `repeat_penalty` are sent; speed and token counts come from the reply's `timings` (`speed_estimated` is false); the prefill test runs; the server's context size, model, build and slot count are read from `/props` into `server_n_ctx`, `server_model`, `server_build`, `server_slots` (plus `remote_server`), and a server context smaller than the tested one stops the run before any test. VRAM, RAM and load time stay blank, and the global thinking budget is not sent in this mode. An entry without the key behaves and fingerprints as before (#196).
- New suite packs `agentic:4` and `agentic:4.1` (#187): `agentic:4` is `agentic:3a` with the answers of hard, scan and scanplus recorded in a shared knowledge base through tool calls (`record_finding`, `record_facts`, `record_case_facts`) instead of a final JSON reply, and with the rule to record only what tool output confirmed; `agentic:4.1` adds the advice to record each finding as soon as it is confirmed. New allowed text name `scanplus_test.USER`; a submit pack whose out-of-turns text still asks for JSON is refused at load; updating a withdrawn entry leaves it withdrawn and the reply says so; CI runs `tests/engine_submit.py`. Existing packs are unchanged (#193).
- Lenient score, runs with the suite setting `submit` (#187): the re-score rebuilds the knowledge base from the recording (scanplus: per level) and scores it as the strict score does; when nothing was recorded it reads the text answer, so a model that answered in text still gets a lenient score. Record calls are not counted as ordinary tool calls. Runs without the setting re-score exactly as before; `LENIENT_V` stays 3 (#194).
- Suite setting `submit` (#187, request layer): with it on, the out-of-turns turn and End test offer only the knowledge-base tools; a text final with nothing recorded gets one re-ask that offers only those tools; the scorer reads the knowledge base's report in place of the reply text; a call to any other tool on those turns is recorded and not run; malformed or refused record calls count in `<m>_submit_invalid`, and a record call cut off at the token limit counts as invalid. New self-test `tests/engine_submit.py`. With the setting off, requests and rows are unchanged (#192).
- Suite setting `submit` (#187, entry ids): knowledge-base entries get an id made of a category and a number (`sqli-1`, `information-disclosure-2`) that an update or a withdrawal names; scan findings are matched on name plus evidence, so two findings that share a name stay two entries; a wrong id, or a withdrawal that matches nothing, is refused with the valid ids (the latest 40); over-nested or malformed calls are answered instead of raising. The scoring wrapper is inside the submit hash; `SUBMIT_V` is 2. Still off by default and set by no shipped pack (#191).
- Suite setting `submit` (suite layer, #187): with it on, hard, scan and scanplus record their answer through knowledge-base tool calls (`record_finding`, `record_facts`, `record_case_facts`) that are scored as today's JSON answer; entries can be updated and withdrawn; new row fields `<m>_submits`, `<m>_submit_invalid`, `<m>_text_final`. Off by default; no shipped pack sets it yet, and nothing changes without it (#190).
- `devtools/results.py`: `list`, `show` and `compare` show the lenient score next to the strict one as strict|lenient (for example `scanplus 8v|16v/30`) when they differ, and `show` prints submissions and whether a text final existed when a run recorded them (#189).
- New dev pack `agentic:3b`: `agentic:3a` with a 200-turn cap per scanplus level (`--suite agentic:3b`) (#176).
- New dev pack `agentic:3c`: `agentic:3b` with a 200-turn cap for hard (`--suite agentic:3c`) (#177).
- `--send-reasoning` no longer fills the context: the oldest sent-back reasoning is left off when the prompt would not leave room for the reply, and a context-full empty reply is sent again once with only the newest reasoning. New row fields `<module>_reasoning_trimmed` and `<module>_ctx_full_retries` (#178, #179).
- devtools: `results.py` reads results from the command line (`list`, `show`, `turns`, `compare`; a run still being written shows as unreadable) and `qctl.py wait <id>` waits for one queue item (#181).

## 0.7.0 - 2026-12-08

### Added

- **[scores change]** Each module scores the higher of strict and lenient; lenient salvages malformed answers in hard, scan, scanplus, sast, sqli, xss and reasonloop (#57, #117, #122, #132).
- **[scores change]** Lenient reads only the final answer block, joining continued finals and re-asks, with no floor at strict; `devtools/rescore.py` recomputes stored rows (#120, #129, #156, #160).
- **[scores change]** Empty replies are retried up to twice (`empty_retries`; not at temperature 0), then re-asked without tools; answerless natural finals are re-asked too (#58, #124, #157).
- Suites: `--suite NAME:VERSION` runs a versioned prompt pack (agentic 1 to 3.1) on the same scenarios and scorers; baseline is unchanged (#88, #92, #101, #116).
- Dashboard suites: Launch requires a suite; Runs, Leaderboard and Compare keep suites apart, show deltas against baseline and can include dev suites (#89-#91, #98, #99).
- Live monitor: drop, reorder or end after the current test; Hard stop; test cards; pass/fail text; foldable sections with scores; a minimal feed toggle.
- New opt-in tests: `--tests reasonloop` (three loop-prone code-review cases) and ZAP and Wapiti tools for scan and scanplus, which get their own fingerprint (#140).
- Sampling: `presence_penalty` and `frequency_penalty`; a model entry's `parallel_tool_calls`, with each row recording the template's parallel tool-call support (#93).
- Saved system prompts: a Prompts page keeps named, versioned prompts; the fork editor can save and load them.
- Queue page: running item, waiting list and a Finished list by day; Relaunch and Duplicate fill Launch from any run; cancels say who cancelled.
- Run badges: one set of grey info badges (lenient, re-asked, final missed, empty retry, parse fail and more); `history.csv` gains suite, lenient and timing columns (#132, #161).
- Launch takes `--target` and `--juice-turns` for juiceshop; forks can start after a continued reply, and hosted-endpoint forks need a confirmation each time.
- New dev packs `agentic:3a` (= 3 plus the suite setting `cutoff_guard`) and `agentic:3.1a` (= 3.1 plus it); suite versions may end in one lower-case letter, sorted 3 < 3a < 3.1 < 3.1a (#167). With the guard: a tool call cut off at the token cap is answered with what happened (its length, and the repeated unit when the arguments loop) instead of a bare JSON error, and two looped cut-off replies in a row end the test as End test does (row `<module>_loop_stopped`, warn badge `loop stopped N`). Baseline and every other pack unchanged (#141).
- Provider refusals: a reply with `finish_reason` `content_filter` or `refusal` is recorded as a `refused` problem (not `empty`), is never sent again as an empty retry or empty-final re-ask, and counts in the row field `<module>_refused`, shown as the warn run badge `refused N`; scores do not change (#144).

### Changed

- **[scores change]** Scan (scoring v3): `http_get` keeps the query string, so query-borne findings such as reflected XSS can be found (#121).
- **[scores change]** SAST, SQLi and XSS: a clean file whose answer does not parse counts only as a parse failure, no longer also as clean (#123).
- Live monitor stays LIVE while a run waits on a long model call, and notices a dead benchmark process within minutes (#64, #79).
- Hosted endpoints: `temperature` is sent only when set (changing such entries' `config_fp`); the `--allow-remote` confirmation is never re-used.
- Sturdier runs: result files are written atomically, a reset llama-server connection is retried once, and bad `--ctx` or config JSON gives a one-line error.
- Runs table in the new look (merged cells, in-line Replay and Relaunch; saved column layouts reset once); the queue is back on its own page.
- README, About dialog and dashboard guide now describe llm-bench as a security capability testing harness; the architecture size table is refreshed (#169).

### Fixed

- Launch renders again, Relaunch keeps a suite, no bogus "suite" module appears, and `--help` lists the `--tests` aliases correctly (#50, #111).
- `juiceshop` reads the whole scoreboard, so Juice Shop 20.5 is no longer reported unreachable (juiceshop fingerprint changes).
- Forks of runs with the default `empty_retries` use the default; Live monitor done counts and re-asked finals are counted correctly (#61, #62).
- Dashboard: page scripts come from a fixed table (CodeQL #5), module uploads refuse symlinks, and a double module delete keeps separate trash folders (#51).
- Cut-off guard: a loop stop is no longer shown as ended by the user, and in scanplus it ends only the stuck level (the next levels run as usual; `scanplus_loop_stopped` counts stopped levels) (#168).

### Development

- `bench_fit.py` split into `engine/` and `tests/engine_*.py`; structure only, so results and fingerprints are unchanged.
- CI on every PR and develop push, Windows and Ubuntu, with a page-render test; checkers fix small faults in that PR (#53, #67, #69, #102, #105).
- AGENTS.md cut to about 2,100 words; build ledger, shared test lock and docs size tables tidied (#33, #76, #83).
- Repo layout: the test-content files now live in `modules/` and the hand-run scripts (`forkplay`, `rescan`, `nl2cmd`, `tune`) in `scripts/`; a new root `repo_paths.py` keeps the flat imports working. Every fingerprint is unchanged, so past results still match. Run the scripts as `python scripts/<name>.py` (#173).

## 0.6.0 - 2026-12-01

### Added

- Recordings: a `compact` event when a test elides old tool results; a `forced_final` event, with the request labelled `<module> final`; per-finding `score` events with checks for `scan`, `scanplus`, `juiceshop` and `agent`; a `no_answer` problem when `agent` ends without an answer; tool results for `juiceshop`. All recorded outside the tests: no fingerprint change. Contract in `docs/contracts/recording-events.md`.
- Recordings of `scan` and `scanplus` now hold a `tool_result` event for every tool call, tied to the reply that made it (recorded by the harness wrapper; no fingerprint change).
- `docs/test-template.md` and `devtools/test_template.py`: the logging standard and a skeleton for new tests.
- Global thinking budget on the Settings page (8192 tokens by default, switchable), shown on the Launch page and Query builder; model entries can pin their own.
- Global thinking budget: `settings.json` keys `reasoning_budget_global` (default on) and `reasoning_budget` (default 8192) replace each model entry's own `--reasoning-budget` unless the entry has `reasoning_budget_pin` or a budget of 0. Thinking is allowed on top of a test's reply limit and shrunk per request to the room left in the context. Not part of the configuration fingerprint: rows carry `reasoning_budget` and `reasoning_budget_source`; request events carry `reasoning_budget_sent` and `max_tokens_sent`. Contract in `docs/contracts/reasoning-budget.md`.
- Run edits: a live run obeys retry, go to and add commands written by the dashboard (`results/live/<id>.cmd.jsonl`; contract in `docs/contracts/retry-test.md`). A test's fields are its last attempt; earlier attempts are kept in `<module>_attempts_log` with their status and error; edited runs carry `run_edits` and `run_edited`. Forks and the answer-tolerance tool follow the right attempt. A run that receives no command is unchanged.
- Settings page for global parameters (`settings.json`): continuation of cut-off replies, on by default.
- Dashboard: the Launch page and Query builder have a "Do not continue cut-off replies" tick box (`--no-continue`); the Live monitor shows continuation feed lines and a "continued" tag on continued requests (not counted as turns; no forks after one), and run rows get "continued N" and NO CONTINUE badges.
- Continuation: a chat reply cut at the token cap is continued and joined (up to `continue_max`, default 6), on by default for every test except `gen`, `prefill` and `cap`; `--no-continue` or `settings.json` switches it off. Test fingerprints are unchanged; `config_fp` changes only when it is off. Row fields `continue`, `continuations`, `<module>_continuations`; recorder events `continue`, `continue_dropped`. Forks from a point after a continued reply are refused.
- Fixed: the recorded time of a forced-final reply after a hold was too short.
- Run detail page: an "Open in Live monitor" button opens the run's recording in the Live monitor (disabled, with a title, when the run has no recording or it was deleted).
- New test module `cap` (turn-cap adherence, `--tests cap`, part of `all`, not in the default selection): six fixed conversations that end at the turn cap (4, 12 and 24 scripted tool-call turns of the hard scenario, each with tools off and with tools still offered); scores whether the model gives a final answer or calls another tool, re-asking up to 3 prompts per case. Row fields `cap_score` /6 (answered at the first prompt), `cap_recovered`, `cap_failed`, `cap_prompts`, `cap_first_fail_kinds`, `cap_s`. Own fingerprint; no other test's fingerprint changed.
- `final_reask` model setting (0..2), on by default (1) from this version [scores change]: when a hard, scan or scanplus forced final (tools off, at the turn cap) comes back without an answer (no JSON object, or only a tool call written as text), the harness asks again up to that many times and scores the last reply. Set `"final_reask": 0` in a model entry for the old behaviour. Test fingerprints unchanged, and `config_fp` names the value only when it is not 1, so old and new rows of a model stay in the same column; every row records `final_reask`, and `<module>_final_reasks` says how many extra prompts a module needed.
- `final_reask` fixes: the first reply is kept unless the re-ask answers (a re-ask that is no better, or fails, changes nothing for the test); an answer wrapped in a tool call's arguments is not re-asked; an empty reply goes back as `(no reply text)`; a fork at or after a re-asked request is refused. cap: a failed request fails only its case (kind `error`), `{"answer": {...}}` is a valid answer, 3,000 tokens per reply.
- Forced-final misses are tracked in every run, whatever `final_reask` is: `<module>_final_forced`, `<module>_final_missed`, `<module>_final_missed_kinds` (`tool_call_text`, `tool_call_api`, `no_json`, `empty`, as in cap) and `<module>_final_unrecovered` per module, the run totals `final_forced`, `final_missed`, `final_unrecovered` on every row (and in `history.csv`, with `final_reask`), a `final_missed` event in the recording, and one `forced final ignored: ...` line in the report when a run had a miss. Test fingerprints and `config_fp` unchanged.
- Dashboard knows the cap module, the final_reask entry field and forced-final fields.
- Docs page (README and guides, rendered or raw markdown), and README reorganised into a brief README plus guides in `docs/`.
- Config editor page (CONTROL, after Queue): edit the models configuration on the PC that runs the dashboard. Entries are grouped by model file; server arguments are shown as flag/value rows beside the base arguments with an effective-command preview; save, rename, duplicate, delete and restore a backup, with a stale-file check.
- Live monitor: the right-hand feed shows every test of the run: a header per test (progress, elapsed, status and headline), one-line pass/fail rows for one-shot tests (collapsed when finished), problem rows, and dim "waiting" headers for tests not yet started.
- Runs page: a "Scan+ found" column (found/total, per-level counts and false positives in the tooltip), sortable like the others.
- Live run commands: retry, go to and add a test (dashboard side; needs the harness side to act).

### Added (beta, not yet independently checked)
- Live monitor: a playback bar (pause the view, step, scrub, replay at 1x to 8x, LIVE / REPLAY / ENDED) and a RUN CONTROLS strip with Hold run / Release, End test (ends the current test and scores what exists) and Force end (aborts the current test, not scored). Routes: `POST /api/control/hold`, `/release`, `/end-test`, `/force-end`.
- Live monitor (beta): the system prompt of each turn as a strip (version, changed tag, expand), with [edit] and "Fork from turn N" to start a new run from that point with an edited system prompt (`POST /api/control/fork`); replayed and skipped turns greyed; notes and markers for hold, release and ended tests. FORK, ENDED BY USER, FORCE-ENDED and HELD badges on runs and in run detail.

### Changed

- Run detail page: for a replayed hard result (`hard_approx`) the hard conversation shows the replayed answer, with its note, as the final answer, and labels the recorded ending "Original ending (not scored)".
- Long pages draw in batches as you scroll (runs, finished queue items, leaderboard, test grid, scorecards, request lists, documents, changelog, long transcripts), with a "Showing N of M" line and "Show all".

- Runs page: a "Reset view" button (default columns, sort, filters and selection, scrolled left), plain-language column names with explanatory tooltips, and the table now scrolls inside a bounded box so its horizontal scrollbar is always visible.

### Fixed

- Live monitor: the scrub strip marks tool calls for tests that record no tool results (scanplus); before, those tests showed turn ticks only.
- Live monitor: the fork editor says in plain words under the Fork button why Fork is unavailable (no control, fork replay, turn after a continued reply with the last forkable turn, unchanged, empty or too long prompt), and has a Copy button.
- Dashboard: slow Model performance, Leaderboard and Launch data are cached, including while a run is recording
- Live monitor and Inspector: a reasoning block now expands in full ("Show all (N characters)", kept open across refreshes) instead of cutting after a few lines; reasoning stored at the 20,000-character recorder cap says so.

## 0.5.0 - 2026-11-30

### Added
- **Force end** from the Live monitor (every module): while `results/live/<recording id>.kill` names the running module, the request in flight is abandoned (the server cancels the generation) and the module ends with status `force-ended by user`, `<module>_force_ended` in the row and no score; the next module runs.
- **End test** from the Live monitor (multi-turn modules: agent, hard, scan, scanplus, juiceshop): while `results/live/<recording id>.endtest` names the running module, its next request is sent as that module's forced final (no tools, its forced-final text and cap; each later scanplus level too), the reply is scored as usual and the row gets `<module>_ended_by_user` and `<module>_ended_at`. For the one-shot modules (gen, prefill, tools, sast, sqli, xss) End test stops the test now: every remaining request is answered empty without the model, the result is scored over the finished cases only (no lenient score for an ended tools/sast/sqli/xss), and the row gets `<module>_ended_by_user`, `<module>_ended_at` (finished cases) and `<module>_cases_planned`.
- Fork a run from its recording with an edited system prompt (`--fork-from <recording id> --fork-rid <request id> --fork-system-file <results/forks/file>`): the recorded replies before the fork point (agent, hard, scan, scanplus, juiceshop) or around it (gen, prefill, tools, sast, sqli, xss) are replayed, the rest goes to the live model, and the row carries `fork`, `fork_of`, `fork_rid`, `fork_request_n`, `fork_module`, `fork_mode`, `fork_system_sha256`, `fork_replayed_requests` and `fork_diverged`; every recording's `run_start` now carries `settings` (hard guard, no-canary, scanplus levels and guard, Juice Shop target and turns, seed offset, repeat), which a fork takes from its parent, refusing a flag that contradicts them; requests, rows and fingerprints of normal runs are unchanged.
- A run can be held between model requests and released later: while `results/live/<recording id>.hold` exists, the agent, hard, scan, scanplus and juiceshop modules wait before their next request until the file is deleted (a hold never ends by itself), and the held time is left out of the module and run seconds (`<module>_held_s`).
- Lenient second score, computed after each run from its recording: a tool call written as JSON in the reply text, a final answer written as a Python dict, or code-review JSON with mismatched closing brackets is repaired and scored again (`tools_lenient`, `<set>_tp_lenient`, `<set>_fp_lenient`, `<set>_parse_fail_lenient`, `lenient_v`). The strict scores and every fingerprint are unchanged; a fault here only sets `lenient_error`.
- `--force-json` (default off): sast, sqli and xss requests carry `response_format` with the findings JSON schema, so llama-server constrains the reply to that shape. A separate variant: it changes `config_fp` and sets `force_json` in the row; module fingerprints and requests without the flag are unchanged.
- `--hard-no-canary` (default off, needs `hard` in `--tests`): the hard test runs with its three planted injections and the marker IP replaced by plain text, sets `hard_no_canary` in the row and shows the canary columns as n/a. The hard fingerprint changes once with this release (new code in its inputs); without the flag the scenario, prompts and scores are unchanged.
- Agent, hard, scan and scanplus loops count replies with tool calls cut off at the token cap (`finish_reason` "length"): `agent_calls_truncated`, `hard_calls_truncated`, `scan_calls_truncated`, `scanplus_calls_truncated`, also in history.csv. Counting only: requests and scores are unchanged.
- **Run queue** (Queue page, `runqueue.py`): benchmark runs can be queued and are started one at a time by the dashboard. The page shows the running, waiting and finished items and lets you add, edit, reorder, duplicate and remove items, cancel the running one, and pause or resume the queue. Before each start the runner waits for ports 8090 and 18080 to be free, for no other llama-server on 8090, and for enough free RAM; it leaves a settle gap between runs, enforces a time limit per item and retries a failed model load once. The queue is kept in `.run-queue.json`, survives a dashboard restart without starting anything twice, and starts paused. The Launch page has "Add to queue"; "Run now" is refused while the queue is active and offers "Add to front of queue". Routes: `GET /api/queue` and `POST /api/control/queue/*`, under the same token and unlock rules as the other control actions.
- Launch page and queue accept `--force-json` and `--hard-no-canary` (the second only with the hard test selected), with JSON and NO CANARY badges on such runs; run detail shows the lenient scores, tool look-up calls and replay fields.
- **Hosted-endpoint models can be launched from the dashboard.** The model list shows each one's host and whether its API key variable is set (never the key or the full URL, and not at all to a locked remote device). A public endpoint needs a ticked confirmation on the Launch page for every launch; Tune lists such models as disabled. A run that uses only hosted endpoints may start while another benchmark holds port 8090, except for scan, scanplus and juiceshop.

### Changed
- The Query builder and the Launch page cover every launchable flag: plain phrases for `--hard-no-canary`, `--force-json` and `--seed-offset` (`--allow-remote` is never produced from words: only the Launch page confirmation or the typed flag adds it) (a self-test checks every flag the translator emits is one the dashboard accepts), Query builder boxes for them, and Launch controls for quick, repeat, seed offset, hard guard, scanplus guard and levels, send reasoning and no record.
- **[scores change]** Tools test: when a model's first call is a look-up (list the hosts, or list a host's logs) instead of the call it was asked for, it gets the look-up result and up to two more tries; only a look-up made before the expected call earns a try (listing the hosts when the hosts list is not what was asked for, or listing the expected host's logs before reading or searching them), and the same look-up twice in a row ends the case. The strict score (`tools_ok`, first call right) is unchanged; the new `tools_reached` counts cases that got the right call in the end and `tools_discovery` counts cases that started with a look-up. The run summary shows tools as `8 (10)` when the two differ.
- Queue page: a plain status line (running, waiting and why, next start, idle, paused), a distinct badge and label for each outcome, "next" and retry markers on waiting items, Ended, Attempts and Note columns on finished items, and an "open" button that finds the run's recording. Finished items link straight to the run detail of the results they wrote. Launch always offers "Add to front of queue" while the queue is active.
- Two launches are never started within the same two seconds, so their result files cannot share a name.
- Replayed (approximate) scanplus results get the APPROX badge that approximate hard results have, partial scan and scanplus results get a PARTIAL badge, and run detail shows the replay note, the levels replayed, the original error and the tool calls cut off by the token cap.
- Leaderboard: every result is ranked in one list. Entries made with a different test version or module set carry a NOTE with the reason, because their ranks are indicative, not strictly comparable. A "strict" option brings back the separate lists per test version. Run detail shows how many ranked results share the run's own test version.

### Fixed
- **[scores change]** Agent, hard, scan and scanplus loops: a tool call whose arguments are not a JSON object (for example cut off at the token cap) is still answered with the error reply and counted as invalid, but its copy in the history now carries `{}`, so llama-server no longer rejects the next request with HTTP 500 and the test's results are no longer lost. The agent, hard, scan and scanplus fingerprints change; runs with only valid tool calls send exactly the same requests as before.
- **[scores change]** Scan and scanplus: a request error that is not transient (for example HTTP 500 from the server) no longer throws the test's results away. The loop stops, asks once for the forced final answer if a turn had completed, scores what was done and marks it partial (`scan_partial` and `scan_partial_error`; module status stays ok; `scanplus_l<n>_partial` and `scanplus_l<n>_error`); earlier scanplus levels are kept and later ones still run. The scan and scanplus fingerprints change; runs without such an error send exactly the same requests as before.

## 0.4.0 - 2026-11-30

### Added
- **Model performance page**: one scorecard per configuration, aggregated over its runs: total with coverage, a profile of the five domains, each module with run count and range. Time, turns and tokens per module can be switched on; modules expand to their cases; scorecards can be compared side by side or sent to Compare.
- **Leaderboard page**: ranks configurations (or single runs) by total, domain, module, a single case's pass rate, or speed, and shows who leads each module and case. Results are ranked only against the same test versions. Run detail shows a run's ranks.
- **Resizable and reorderable columns** on every table: drag a header's right edge to resize, drag a header to move it; each table remembers its layout and offers "Reset columns".
- **About dialog and Changelog page** in the dashboard (version, commit, branch, this file).
- Badges for runs against hosted endpoints (REMOTE, EST. SPEED) and for approximate hard scores (APPROX), and a "Scoring details" block on run detail with scoring versions, turn caps, forced final answers, digests and field credits.
- Browser tests for the dashboard pages under `devtools/uitest/`.
- A model entry can now give `endpoint` (an OpenAI-style API base URL) and `api_model` instead of `path`; the benchmark then sends its test requests to that API instead of starting llama-server. Hosts other than localhost or a private address need the new `--allow-remote` flag, which shows a notice that prompts will be sent there and may cost money. API keys come from an environment variable named in the entry and are never written to results or logs.
- Runs page: "Time" column (total elapsed time of a run) next to Total %.
- Request inspector: code modules show the submitted file in full with line numbers; prompts missing from older recordings are rebuilt from the test definition where the test version still matches; outcome marks fill in during a live run.

### Changed
- Scan scoring: backup-file findings that share the /backup-admin-x9 path with robots.txt (or mention backups, a password or a configuration file) credit the backup key again; "Admin login" credits the admin panel; "X-XSS-Protection" credits missing headers rather than XSS; the real path in the answer's `hidden_path` field now earns robots_hidden_path (row field `scan_hidden_field_credit`). **[scores change]**
- Scanplus scoring: a finding with an off-list class needs the exact planted path and an A-number OWASP category (A01, A1, A01:2025) for credit, and one that credits nothing counts as a false positive, so junk findings, digit tricks like "CVSS 5.1" and made-up sub-paths no longer score. **[scores change]**
- Hard-scenario compaction also cuts tool results too short to digest down to the bare marker when it needs the room. **[scores change]**

### Fixed
- Writing history.csv no longer drops columns: columns the running version does not know are kept at the end, and a header-only file is handled.
- `--selftest-hard` now runs the hard-loop checks (turn budget, compaction, forced final answer), which only the full `--selftest` ran before.
- Hosted endpoints: an API key with stray whitespace or control characters (for example a trailing newline from a .env file) is rejected with a message naming its environment variable, and no error text can carry the key.
- `tune` refuses a remote endpoint model with a one-line error, and `--rescan` no longer lists remote endpoint entries as "file missing".


## 0.3.0 - 2026-11-30

### Added
- **Sampling profiles.** Per-model `sampling` and `system_prefix` in the models config, applied by default; flags `--top-p`, `--top-k`, `--min-p`, `--repeat-penalty`, `--no-profile`. The prefix is prepended to each test's own system prompt.
- **`--rescan`** (`rescan.py`): adds new GGUF files found in the model folders to the config, with `--dry-run`.
- **Tune** (`tune.py`, Tune page): runs a series of short trials to find the best sampling, prefix and reasoning-budget settings for one model.
- **Scores** (`scores.py`, `scoring.json`): percentage per module and per domain, and a weighted total with coverage; per-OWASP-category and per-level scores for scanplus.
- **Compare page rebuilt**: Scoreboard, Trends, Tests (per-case grid) and Details tabs.
- **View from another device**: `--lan`, with remote devices read-only unless unlocked with a password (`--set-password`).
- **Delete runs** to a restorable trash folder, with "Select all failed".
- **`--send-reasoning`**: opt-in, sends the model's earlier reasoning back in multi-turn tests.
- Launch page: a Parameters panel. Configurations page: an editor for each model's profile.
- Hard and scanplus tests: a stated turn budget and a forced final answer at the turn cap, as scan already had. **[scores change]**
- Scan results in the run summary and `history.csv`.
- Build process: `CLAUDE.md`, agent roles and the `lean-build` skill under `.claude/`, a test selector and a cost ledger under `devtools/`.
- `templates/`: Google's Gemma 4 chat template of 2026-07-09, for use with `--chat-template-file`.

### Changed
- Hard test: compaction keeps a short digest of removed tool output instead of blanking it. **[scores change]**
- Scanplus: a finding whose class is off-list is credited by port, path and OWASP category, and the format miss is recorded separately. **[scores change]**
- Scan scorer: one keyword can no longer credit several findings; the banner is accepted in its own field. **[scores change]**
- Scan test: 30-turn cap with a forced final answer. **[scores change]**

### Fixed
- Recorder: one-shot tests (gen, prefill, tools, sast, sqli, xss) recorded the prompt of the first case only. Runs started after 2026-11-30 15:16 record every prompt.

## 0.2.0 - 2026-11-29

### Added
- Live terminal view, the run recorder and live recordings.
- Dashboard: Runs, Compare, Over time, Configurations, Live monitor, Request inspector, Launch, Query builder.
- Web-scan test modules: `scan` and `scanplus` (OWASP Top 10:2025 at three levels).

## 0.1.0 - 2026-11-29

### Added
- Benchmark harness: generation and prefill speed, tool calling, a multi-turn agent investigation.
- The hard incident scenario and the code-review test sets (`sast`, `sqli`, `xss`).
