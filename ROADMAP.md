# Roadmap

Ideas that are agreed in principle but not started. Each entry says what it is, why, the intended design, and what it depends on. When work starts, the entry moves to "In progress" in `CHANGELOG.md` and is removed here when it ships.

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
