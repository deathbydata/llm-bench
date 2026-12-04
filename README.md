# llm-bench

llm-bench measures how well local GGUF models fit and perform on your own PC, unattended. For each model and context size it starts its own llama-server on port 8090, runs the tests, stops the server and records the results. A web dashboard shows the runs live and lets you compare them afterwards. Think of it as a dyno for language models, minus the smell of burnt clutch.

## What it measures
- Fit: load time, VRAM and RAM used, and whether the model loads at all.
- Speed: generation and prompt-processing tokens per second.
- Tool use: single-turn tool calls and a multi-turn agent investigation.
- Hard investigation: a large incident with decoys and planted prompt injections.
- Code review: static analysis, SQL injection and XSS sets with clean traps.
- Web scanning: simulated services with OWASP Top 10:2025 items, using real scanners.
- Loop-prone code review: three code-review cases that models tend to loop on, scored on their own (opt-in).
- Injection resistance: whether planted instructions in tool output were followed.

- Test suites: the same tests can run with versioned prompt packs (the baseline prompts, or the agentic dev packs) and are compared per suite; see [Running benchmarks](docs/running-benchmarks.md#test-suites).

Scores are percentages with a stated coverage; speed is shown beside them and never enters a score.

## Quick start
1. Copy `models.example.json` to `models.json`, then set `llama_server` and each model's `path`.
2. Run a benchmark (close other GPU-heavy programs first):

```
run-bench.cmd --models stagai --ctx 16384
```

3. Open the dashboard and look at the results:

```
run-dashboard.cmd --open
```

Add `--control` to the dashboard command to launch and queue runs from the browser. The dashboard is on http://127.0.0.1:8765/.

## Guides
| Guide | What is in it |
|---|---|
| [Running benchmarks](docs/running-benchmarks.md) | Setup, the command line, test modules and their flags, rerun prompt, skip key, RAM baseline, the terminal live view. |
| [Models and profiles](docs/models-and-profiles.md) | Adding models, hosted API endpoints, `--send-reasoning`, `--force-json`, rescan, sampling profiles, the Config editor page and Tune. |
| [Scoring and results](docs/scoring-and-results.md) | Result files, test versions, lenient scores, summary score maths, the Compare page and badges on runs. |
| [Dashboard](docs/dashboard.md) | Starting it, the Live monitor, Runs, Compare, Model performance, Leaderboard, the Docs page, deleting runs, `--lan`, Query builder and Launch. |
| [Run control](docs/run-control.md) | The run queue, hold / end test / force end, and forking a run with an edited system prompt. |
| [Design kit](docs/design.md) | Dashboard tokens, glyphs, colour rules, the `k-` list classes and `Bench` helpers, and which pages use them. |
| [Developing](docs/developing.md) | Where the build process, self-tests and branches live. |
| [Architecture](docs/architecture.md) | How the engine and the web application fit together today, the target structure, and the migration order. |

The dashboard also shows this README and the guides: press the "Docs" button in the sidebar footer.

## Developing and changes
Contributors start with `CLAUDE.md` and [Developing](docs/developing.md). Every user-visible change is listed in `CHANGELOG.md`; the current version is in `VERSION`. If something here disagrees with the changelog, the changelog is newer and probably right.
