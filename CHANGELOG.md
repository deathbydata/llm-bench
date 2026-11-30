# Changelog

All notable changes to llm-bench. Newest first. Versions follow `MAJOR.MINOR.PATCH`; the current version is in the `VERSION` file.

A change that alters test content or scoring changes that module's fingerprint, so results from before and after are not strictly comparable. Such changes are marked **[scores change]**.

## Unreleased

### Added
- **Run queue** (Queue page, `runqueue.py`): benchmark runs can be queued and are started one at a time by the dashboard. The page shows the running, waiting and finished items and lets you add, edit, reorder, duplicate and remove items, cancel the running one, and pause or resume the queue. Before each start the runner waits for ports 8090 and 18080 to be free, for no other llama-server on 8090, and for enough free RAM; it leaves a settle gap between runs, enforces a time limit per item and retries a failed model load once. The queue is kept in `.run-queue.json`, survives a dashboard restart without starting anything twice, and starts paused. The Launch page has "Add to queue"; "Run now" is refused while the queue is active and offers "Add to front of queue". Routes: `GET /api/queue` and `POST /api/control/queue/*`, under the same token and unlock rules as the other control actions.
- **Hosted-endpoint models can be launched from the dashboard.** The model list shows each one's host and whether its API key variable is set (never the key or the full URL, and not at all to a locked remote device). A public endpoint needs a ticked confirmation on the Launch page for every launch; Tune lists such models as disabled. A run that uses only hosted endpoints may start while another benchmark holds port 8090, except for scan, scanplus and juiceshop.

### Changed
- Queue page: a plain status line (running, waiting and why, next start, idle, paused), a distinct badge and label for each outcome, "next" and retry markers on waiting items, Ended, Attempts and Note columns on finished items, and an "open" button that finds the run's recording. Launch always offers "Add to front of queue" while the queue is active.
- Two launches are never started within the same two seconds, so their result files cannot share a name.
- Replayed (approximate) scanplus results get the APPROX badge that approximate hard results have, partial scan and scanplus results get a PARTIAL badge, and run detail shows the replay note, the levels replayed, the original error and the tool calls cut off by the token cap.
- Leaderboard: every result is ranked in one list. Entries made with a different test version or module set carry a NOTE with the reason, because their ranks are indicative, not strictly comparable. A "strict" option brings back the separate lists per test version. Run detail shows how many ranked results share the run's own test version.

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
