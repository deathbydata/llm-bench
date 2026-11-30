# Changelog

All notable changes to llm-bench. Newest first. Versions follow `MAJOR.MINOR.PATCH`; the current version is in the `VERSION` file.

A change that alters test content or scoring changes that module's fingerprint, so results from before and after are not strictly comparable. Such changes are marked **[scores change]**.

## Unreleased

### Added
- Runs page: "Time" column (total elapsed time of a run) next to Total %.
- Request inspector: code modules show the submitted file in full with line numbers; prompts missing from older recordings are rebuilt from the test definition where the test version still matches; outcome marks fill in during a live run.

### In progress
- Model performance page (one scorecard per configuration) and Leaderboard page.
- Resizable and reorderable columns on all tables.
- About dialog and Changelog page in the dashboard.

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
