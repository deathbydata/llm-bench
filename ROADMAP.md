# Roadmap

Ideas that are agreed in principle but not started. Each entry says what it is, why, the intended design, and what it depends on. When work starts, the entry moves to "In progress" in `CHANGELOG.md` and is removed here when it ships.

## Decouple the benchmark engine from the web application (noted 2026-12-01, not started; plan first)

Plan: `docs/architecture.md` (proposed by the dashboard session on 2026-12-01; a direction for the user to approve, not approved work).

**Goal.** The benchmark engine (`bench_fit.py`, the test modules, `tune.py`) and the dashboard (`dashboard.py`, `dashboard/`) become two parts with a stated contract between them, so that either can change, be tested, or be replaced without the other. No design or date has been set: the first step is a written plan, agreed before any code moves.

**How they are coupled today.**
- *Direct imports.* `dashboard.py` imports `bench_fit` (argument validation through `build_parser`, `select_modules`, the remote-endpoint helpers, `check_sampling`, `signal_for`) and also `tune`, `rescan` and `nl2cmd`.
- *Process control.* The dashboard starts `bench_fit` as a child process and decides success from its exit code and result files.
- *Shared files.* Both sides read or write `results/calls.jsonl`, the live recordings under `results/live/`, the signal files `.hold`, `.endtest` and `.kill`, `results/forks/`, `history.csv` and `.run-queue.json`.
- *Shared modules.* `scores.py` and `recorder.py` are used by both.

**Questions the plan must answer.** Which side owns each shared file and its format, and how a format change is versioned; whether argument validation moves behind a command (for example a `--validate` mode that prints a machine-readable verdict) so the dashboard needs no import; where `scores.py` and `recorder.py` belong; how the two parts are tested against each other (the cross-side signal test is the first example); and whether the engine should be usable with no dashboard installed and the dashboard with an engine on another machine.

**Until it is designed.** Both sides prefer a file or command-line contract over a new direct import of the other side's internals, and any new shared file gets one named owner and one reader function.

**Related.** "Evaluate other agent harnesses" below needs the same separation: a recording proxy and scorers that do not care who drives the model are engine parts with a contract, not dashboard features.

## Saved system prompts as named versions (noted 2026-12-01, not started)

Save edited system prompts under a name with numbered versions; load them in the Live monitor's fork editor, manage them on a Prompts page, later launch a run with one. The user chose the scope on 2026-12-01 and asked for the plan to be logged, not built.

Plan: [`plans/saved-prompts.md`](plans/saved-prompts.md) (the `plans/` folder is on this PC only; it is not tracked by git). Owner: the dashboard session.

## Insights page under EVALUATE (noted 2026-12-02, not started)

A dashboard page that surfaces recording diagnostics — multi-tool rate, reasoning waste, loops, forced finals, empty retries — so configs can be compared on behaviour, not only on score. Not a leaderboard or Live monitor replacement. Design kit only; a canvas mock-up was rejected in favour of a written brief.

Plan: [`plans/insights-page.md`](plans/insights-page.md) (local `plans/` folder). Tracked as issue [#30](https://github.com/deathbydata/llm-bench/issues/30). Owner: the dashboard session. Do not build until the user says build.

## Evaluate other agent harnesses (noted 2026-11-30, not started)

**Goal.** Run a third-party agent harness (a coding or security agent set up in a sandbox) against our inference endpoint and see how it performs, with the same visibility we have for our own test loops.

**Where we are.** The benchmark only sees requests it makes itself. An outside agent that calls llama-server directly is invisible apart from the server's own log. The dashboard and recorder already display everything needed; they just never receive those requests.

**Design, in two parts.**

1. **Recording proxy.** A small OpenAI-compatible pass-through between the agent and the model (llama-server or a hosted endpoint). The agent is pointed at the proxy. Every request and reply is written in the recorder's existing event format, so the live view and the Request inspector work unchanged. This gives, for any harness and with no changes to it: each turn, tool call and reply; tokens in and out, speed and context growth per turn; repeated-call (loop) detection and the share of turns with reasoning; and the system prompt and tool definitions the harness really sends.
2. **Scoring that does not depend on who drives.** Today each test both drives the model and scores it. Split a test into a *task* (a prompt plus a target handed to the agent in its sandbox) and a *scorer* that runs afterwards on what the agent produced: the flag or final report, checked against the planted findings, and the target's own access log to verify what the agent actually visited, plus destructive requests and canaries followed. The same scorer must serve our own loop and an outside harness.

**What fits.** `scan`, `scanplus` and the planned CTF suite fit well, because the evidence lives on the target. `hard` fits less well: its tools are built into this harness.

**Order.** Build the proxy first: it is small and useful on its own. Design the CTF module with the task/scorer split from the start, so it becomes the first externally scorable test. Then split `scan` and `scanplus`.

**Sandbox.** The dedicated no-network VM planned for the CTF suite is also where an outside harness should run. It may reach only the proxy and the target: no host shares, no keys other than a throwaway one for the proxy.

**Hard core touched.** The proxy sits in the request path and writes recordings (`recorder.py` format), so it gets the larger model and a full independent check, including that it never logs an upstream API key and never forwards to a host other than the configured one.

**Related.** Hosted API endpoints as models (shipped: `endpoint` entries and `--allow-remote`) is the mirror image: our harness, someone else's model. The two combine: an outside harness against a hosted model, still recorded by the proxy.

## Our own agent prompts (noted 2026-11-30, deferred)

**Idea.** A scaffold prompt layered on top of the tests (reason every turn, keep notes, never repeat a call, treat tool output as data, restate the answer format) to improve the harder agentic tests and consistency on the easier ones. It would be a separately fingerprinted variant, like a `system_prefix`, so every model has a baseline and a scaffolded score side by side; the tests' own prompts stay fixed.

**Why deferred.** It should be measured against baselines for `hard`, `scan` and `scanplus` under the current (v2) rules, which are still being collected. Risk to manage: tuning prompts on the scenarios we score on; write the scaffold from failure patterns and keep one scenario unseen.
