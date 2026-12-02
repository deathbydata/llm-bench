# Multi-tool calling: Qwen vs Gemma-4 (StagAI / Apex)

| | |
|---|---|
| **Kind** | Internal research artifact (not product docs; not a contract) |
| **Status** | Active — build on this; append dated Addenda with new evidence |
| **Written** | 2026-12-02 14:44 Pacific/Auckland (UTC+13) |
| **Evidence window** | All `results/live/*.jsonl` with tool turns on this machine at write time (112 runs); family aggregates below |
| **Requested by** | deathbydata |
| **Author** | Cursor cloud agent run [Speculative decoding local MoE](https://cursor.com/agents/bc-9f4c5458-dc13-4bf8-9343-4f2df513661f) (`bc-9f4c5458-dc13-4bf8-9343-4f2df513661f`) |
| **Builds on** | `docs/model-tuning.md`, `docs/reasoning-loops.md` |
| **Supersedes** | — (first dated multi-tool pattern writeup) |

Why Qwen (and Anthropic remotes) issue several tool calls in one assistant turn while Gemma-4 derivatives here almost never do — and what to change in configs, templates, and model choice.

A **multi-tool turn** means one `response` event whose `tool_calls` array has length ≥ 2. That is parallel / batched tool use in one decode, not “many tools across a long conversation.”

---

## Findings from this machine’s recordings

Scanned every live jsonl that contained at least one tool-calling turn.

| Family | Runs | Tool turns | Multi-tool turns | Rate | Max calls / turn |
|---|---:|---:|---:|---:|---:|
| Anthropic (Opus / Sonnet) | 12 | 185 | 151 | **81.6%** | 8 |
| Qwen family (qwen36, heretic, cyber-ornith, ornith-heretic) | 46 | 2049 | 1319 | **64.4%** | 58† |
| StagAI (all variants / templates / probes) | 43 | 1684 | **0** | **0.0%** | 1 |
| BugTraceAI Apex (all variants incl. newtpl / rec / opt) | 10 | 325 | **0** | **0.0%** | 1 |

† One Qwen `-c64` outlier hit 58 calls in a single turn (degeneration); healthy Qwen multi-tool turns typically peak at 3–7.

### Pattern detail

- **Qwen on agentic suites:** On strong runs, `hard` / `scan` / `scanplus` often show 50–95% multi-tool turns (e.g. `qwen36-q4km-ub4096-kvq4` 20261201-153933: hard 85%, scan 88%, scanplus 94%, avg ~3 calls/turn). Overnight `qwen36-…-t03-rp105` still ~71% multi on a mixed suite.
- **StagAI:** Across every config tried (default, f16, rb pins, opt, clean, probe, think, kvq4, newtpl), **max_in_turn is always 1**. Same on `hard`, `scan`, and `scanplus`. It does call tools — often more total turns because it serialises what Qwen batches.
- **Apex:** Same serial pattern (0% multi across 325 tool turns). HF maintainers state Apex is a **thinking** model, not a tool/agent fine-tune; tooling belongs to their CORE line ([discussion](https://huggingface.co/BugTraceAI/BugTraceAI-Apex-G4-26B-Q4/discussions/1)).
- **Anthropic remotes:** Closest to “batch freely” behaviour; useful as an upper bound for how the harness scores when the model parallelises.

Efficiency implication: serial tool use multiplies wall time and KV growth. On scanplus, Qwen often finishes a level’s probes in one turn (3–5 `http_request`s); StagAI/Apex pay one forward pass per probe.

---

## What model cards and docs say

| Source | Claim |
|---|---|
| [Gemma 4 function calling](https://gemma.ai/get-started/capabilities/function-calling/) | Native tool use; multiple independent calls in one turn; return multiple `tool_responses`. |
| [gemma4.dev parallel guide](https://gemma4.dev/guides/gemma-4-function-calling) | Parallel tool calls supported; output may be a JSON array of calls. |
| Cloudflare Gemma 4 26B-A4B | Exposes `parallel_tool_calls` (default true) on the API surface. |
| Amazon Bedrock Gemma 4 31B | Explicitly **does not** support parallel tool calls in that deployment — shows host/stack can disable what the base model can do. |
| [Qwen3 function calling](https://github.com/QwenLM/Qwen3/blob/main/docs/source/framework/function_call.md) | Prefer Hermes-style tool use; model may use **one or many** functions. |
| Qwen3 Hermes convention | Parallel calls = consecutive `<tool_call>…</tool_call>` blocks in one assistant turn. |
| BugTraceAI org on Apex | Apex = deep CoT / DPO reasoning; **not** trained for tool-calling/agentic tasks; use CORE-Ultra / CORE-Pro / CORE-Fast for tooling. |
| This repo’s Gemma templates (`templates/gemma4-*.jinja`) | Correctly **render** multiple `tool_calls` in history (loop over calls). They do not forbid emission; the gap is behavioural / training, not “template can only show one.” |

So: base Gemma 4 **can** parallelise; StagAI and Apex **do not** in our harness. Apex’s vendor position is that tooling was never the training objective. StagAI’s card/behaviour here looks like a security specialist that serialises tools even when the architecture allows batches.

---

## Why this shows up as “Qwen is more efficient”

1. **Training objective:** Qwen3 instruct/thinking stacks are trained for Hermes multi-call agent loops. Apex is trained to stay in `<thinking>`. StagAI is strong at static review (`sast`/`sqli`/`xss`) and weak at scanplus partly because each HTTP probe costs a full turn.
2. **Decode economics:** One multi-tool turn ≈ one thinking+prefill cost for N probes. Serial N turns ≈ N× that cost, plus larger histories.
3. **Not a harness bug:** The recorder and chat path already accept `tool_calls` arrays. Gemma templates round-trip multiple calls. Anthropic and Qwen prove the path works.
4. **Not fixed by our Apex stop message alone:** Budget-stop text can allow “tool calls” (plural) but cannot invent parallel-call training Apex never had.

---

## Recommendations

### Model roles (keep clear)

| Job | Prefer | Avoid expecting |
|---|---|---|
| Agentic `hard` / `scan` / `scanplus` / `tools` / `juiceshop` | Qwen36 (and Anthropic remotes for ceiling) | Apex as primary agent; StagAI for scanplus |
| Static code review `sast` / `sqli` / `xss` | StagAI (and Qwen) | — |
| Deep offline reasoning / writeups | Apex | Apex as a parallel tool runner |

If deathbydata wants a Gemma-class **tool** model from the same vendor, evaluate **BugTraceAI CORE-Ultra** (Qwen3-27B SFT for tooling per their docs) as a separate entry — do not expect Apex pins or templates to create multi-call behaviour.

### Config / prompt levers (limited upside for Gemma)

1. **Do not chase multi-call rate with larger reasoning budgets on Apex/StagAI** — overnight showed budgets fund rumination, not batching (`docs/reasoning-loops.md`).
2. **Optional A/B for StagAI only** (worth one short `hard` or `scan` run, not a full night): a short `system_prefix` line such as “When several independent tool calls are needed, emit them together in one assistant turn.” Measure multi-tool %; revert if scores drop or digit loops return.
3. **Keep Qwen sampling thinking-safe** (`t≈0.3–0.6`, `top_k`/`top_p`, `repeat_penalty≥1.05`) so multi-call stays healthy and does not become the `-c64` 58-call degeneration.
4. **Template:** keep using a Gemma-4 template that loops `tool_calls` (already true for `gemma4-stagai-gguf.jinja` / Google 2026-07-09). Switching Apex to Google’s template alone did not produce multi-calls here (`bugtraceai-apex-newtpl`: still max 1).
5. **Scoring / dashboards:** when comparing wall time or turns-to-score across families, normalise for serial vs parallel tool use or you will mis-rank Gemma agents.

### What not to do

- Do not treat 0% multi-tool on StagAI/Apex as a llama.cpp or recorder regression.
- Do not “fix” Apex multi-tool with aggressive system prompts that also worsen reasoning loops.
- Do not change test fingerprints to reward multi-call count; efficiency is a run metric, not a scoring contract.

---

## Minimal check if someone claims “Gemma parallel is fixed”

```text
--models <candidate>,qwen36-q4km-ub4096-t03-rp105 --tests hard --ctx 32768
```

Pass signal: candidate multi-tool rate on `hard` tool turns ≥ ~30% (still below Qwen’s best, but no longer stuck at 0%) without a score collapse vs its own prior. Fail: still max 1 call/turn after a full `hard` — treat as training limit, not a config miss.

---

## Open questions

- Does StagAI’s upstream training mix include parallel tool examples, or only single-call?
- Would CORE-Ultra on this machine close the scanplus gap vs Qwen36?
- Is there a llama-server / grammar flag that collapses Gemma multi-calls to one? (No evidence in our args today; Anthropic/Qwen multi-calls work on the same stack.)
