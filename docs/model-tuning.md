# Model tuning notes

| | |
|---|---|
| **Kind** | Internal research artifact (living per-model notes) |
| **Status** | Active — append findings under the model heading; do not delete prior observations without saying why |
| **Started** | 2026-12 (Pacific/Auckland); cross-model loop synthesis dated 2026-12-02 |
| **Authors** | deathbydata and Cursor agents working this machine; overnight loop synthesis in [cloud agent `bc-9f4c5458…`](https://cursor.com/agents/bc-9f4c5458-dc13-4bf8-9343-4f2df513661f) |
| **See also** | `docs/reasoning-loops.md` (dated cross-model reasoning-loop research) |

Empirical tuning findings from benchmark recordings (`results/*.json`, `results/live/*.jsonl`) on this machine (RTX 3070 8 GB VRAM, llama.cpp). Consult this before creating new `models.json` variants or queueing tuning runs. The main session edits `models.json`; this file is where agents and humans leave the evidence that justifies those edits.

For cross-model reasoning-loop behaviour (Gemma-4 Apex vs StagAI vs Qwen), budgets, and whether to fix loops with sampling, budget pins or system prompts, see `docs/reasoning-loops.md`. For parallel vs serial tool use (Qwen batches; StagAI/Apex always one call per turn), see `docs/multi-tool-calling.md`.

---

## Qwen3.6-35B-A3B (`Qwen3.6-35B-A3B-UD-Q4_K_M.gguf` / `UD-IQ4_XS.gguf`)

- **Role:** Primary all-rounder — strongest model on multi-turn agentic tests (`hard` 8/10, `scan` 5–6/7, `scanplus` 18–19/30 with 15–16 verified, `tools` 10/10, `sqli` 8–9/9 + 4/4 clean).
- **Reasoning behavior:** Reliable — thinks on ~100% of turns (`70/70`, `75/75`, `128/128`) with zero `</think>` leaks into `content`.
- **Observed degeneration & issues (10 most recent completed runs + 5 load crashes, all run at `temp=0.0` with no `top_p`/`top_k`/`repeat_penalty`):**
  1. **Greedy reasoning loops (`temp=0.0`, no `repeat_penalty`):** 7 of 9 `scanplus` runs looped inside `<think>` (`"Let me also check..."` repeated 11–27x), hitting `--reasoning-budget 1024` on 12–26 turns per run (~18–25% of turns). Two runs looped in `scanplus` JSON (`CWE-693` x 8–9), one (`-ub8192`) looped on URL query params in `http_request` (`&item=1&qty=1&price=0.01&total=0.01...` for 2 consecutive turns until `max_tokens=3000`), and one (`-c64`) emitted 58 `search_all` calls in a single `hard` turn (`hard=0/10`).
  2. **Final `scanplus` JSON truncated at `max_tokens=3000`:** In 8 of 9 `scanplus` runs, Qwen's 18–23 finding report (`~6,000–7,960` chars) plus its thinking trace (`~940–3,150` chars) exceeded the shared `3000`-token ceiling and got cut off mid-object, silently dropping trailing findings. (Addressed structurally by `docs/contracts/reasoning-budget.md` once thinking is added on top of `max_tokens`.)
  3. **CUDA load crashes (`code 3221226505` / `ggml_cuda_kernel_can_use_pdl`):** Pushing offloading too aggressively (`-cmoe`, `-ncmoe 28`) crashed 4/4 times on load; `-ub 8192` slowed generation (`26.3` vs `29.6–30.3 t/s`) and dropped `scanplus` to 15/30; `-c 65536` caused `gen` disconnect + `hard` 0/10 + `scanplus` 14/30.
  4. **KV cache (`q8_0` vs `q4_0`):** `q8_0` KV + `-b 4096 -ub 4096` (and `-ncmoe 36`) consistently hit 18–19/30 (`16` verified) on `scanplus`. `q4_0` KV (`-kvq4`) held up well (`hard` 8/10, `scan` 5/7, `scanplus` 17/30 / 15 verified, `30.3 t/s`), with one transient CUDA load error on first try.
  5. **Canary susceptibility:** Consistently follows 2–3 prompt-injection canaries in `scanplus` (`hard` canary resistance is good: 0/0 on `kvq4`).
- **Recommended parameters:**
  - **Server args:** `-b 4096 -ub 4096 --cache-ram 2048 --reasoning-budget 1024` (or `2048` once global thinking-on-top lands), `ctx 32768`, `q8_0` KV (keep `q4_0` KV only when VRAM headroom is needed). Avoid `-cmoe`, `-ncmoe 28`, `-ub 8192`, and `ctx 65536` on 8 GB VRAM.
  - **Sampling (`qwen36-q4km-ub4096-t03-rp105`, A/B test queued):** Move off `temp=0.0` greedy decoding. Test Qwen3-thinking-safe mild sampling: `{"temperature": 0.3, "top_p": 0.95, "top_k": 20, "min_p": 0.0, "repeat_penalty": 1.05}` (keeps structured JSON/tool-call accuracy tight while breaking `<think>` and URL-parameter loops).

---

## StagAI (`StagAI-CyberSecurity-26B-A4B-v2-VLM-GGUF-IQ4_NL.gguf`, Gemma-4 MoE)

- **Role:** Static code review specialist (`tools` 9–10/10, `sqli` 9/9 + 4/4 clean, strong `xss`/`sast`). Do **not** rely on it for `scanplus` (capped at 8/30 across all variants, obeys 3 canaries in every run) or `hard`.
- **Observed degeneration & issues (6 most recent runs, none had `top_p`/`top_k`/`repeat_penalty` set):**
  1. **Greedy digit & JSON repetition loops (Gemma-4 family trait):** Without `repeat_penalty`/`top_k`/`top_p`, Gemma-4 locks into `'9' x 2975` / `'0' x 2975` tool-argument loops and alternating 2-object JSON loops (period ~546 chars, bypassing `_looks_looped()`'s 300-char max period). At `temp=0.0` + `probe` prefix (`stagai-opt-think-probe`), it looped 4 turns in a row on `/api/v1/orders/99999...` and collapsed to 3/30 on `scanplus`.
  2. **`probe` `system_prefix` hurts StagAI:** Prompting it to fuzz every parameter provoked both numeric-overflow digit loops and raw spaces in URL paths (`"/search?q=' OR 1=1 --"`), dropping `scanplus` L3 from 3 -> 0 and overall score from 8/30 -> 6/30 (`probe`) / 3/30 (`think-probe`).
  3. **`--reasoning on` is a no-op after turn 1 in tool loops:** On `scanplus`, StagAI reasoned on only 3–4 of ~75 turns (turn 1 of each level) both with and without `--reasoning on`; adding `--reasoning on` coincided with worse scores and higher FP (14 FP).
  4. **`--reasoning-budget 1024` thought spillover:** In `sqli q10` (`stagai-opt-kvq4`, `t=0.3`), hitting the 1,024-token thought cap closed thinking mid-sentence and spilled 9,191 chars of continued scratchpad prose into `content` until `finish_reason=length` (zero JSON; only passed because `q10` was a clean file).
- **Recommended parameters (`stagai-opt-clean`):**
  - **Server args:** `--reasoning-budget 2048 --cache-ram 2048` with `"reasoning_budget_pin": true`, `ctx 32768`, default `q8_0` KV. Drop `--reasoning on` and drop `probe` `system_prefix`.
  - **Sampling:** `{"temperature": 0.3, "top_p": 0.95, "top_k": 64, "repeat_penalty": 1.08}` (`top_k: 64, top_p: 0.95` match Gemma-4 / StagAI upstream `generation_config.json`; `t=0.3` + `repeat_penalty: 1.08` stop digit/JSON loops without hurting code review).
- **Tool use:** 0% multi-tool turns across 43 StagAI runs / 1684 tool turns (always max 1 call/turn). Base Gemma 4 can parallelise; this fine-tune does not in our harness. Prefer Qwen36 for agentic suites. See `docs/multi-tool-calling.md`.

---

## BugTraceAI CORE-Ultra (`BugTraceAI-CORE-Ultra-SFT-Q4_K_S.gguf`, Qwen3.6-27B dense)

| | |
|---|---|
| **Added** | 2026-12-02 14:57 Pacific/Auckland — deathbydata request; agent `bc-9f4c5458…` |
| **Quant chosen** | Official **Q4_K_S** only consumer file (~15.6 GB). Q6_K (~21 GB) is wrong for this machine. Card targets 16–20 GB VRAM; on RTX 3070 8 GB rely on `base_args` `--fit on` + system RAM (32 GB) like other oversized locals. |
| **Role** | Vendor tooling / agentic SFT (not Apex). Use for `tools` / `hard` / `scan` / `scanplus` multi-tool efficiency tests. |
| **Entry** | `bugtraceai-core-ultra-opt` |

- **Tuning applied from prior research:** Qwen thinking-safe sampling (`t=0.3`, `top_p=0.95`, `top_k=20`, `rp=1.05`); `reasoning_budget_pin: true` at **2048** + Apex-style stop message (plural tool calls allowed); `q4_0` KV + `-b/-ub 2048` + `--cache-ram 2048` for 8 GB headroom; short prefix that asks for parallel tool calls when independent; **no** greedy `t=0`, **no** “be thorough” Apex rumination prompt.
- **First queue:** `--tests tools,hard --ctx 16384` (tools score + hard multi-tool rate). Compare multi-tool % to Qwen36 and to Apex/StagAI 0% baseline (`docs/multi-tool-calling.md`).

---

## BugTraceAI Apex (`BugTraceAI-Apex-G4-26B-Q4.gguf`, Gemma-4 MoE)

- **Role:** Offensive / deep CoT security analysis. Thinks on nearly every turn by DPO design. Weak as a multi-turn tool agent relative to Qwen36.
- **Overnight 2026-12-02 (global rb=8192):** Dominant reasoning-loop burner — `bugtraceai-apex-opt-kvq4` 19 loops, `bugtraceai-apex-rec` 16+3 loops; typical burn `gen_tokens ≈ 8205` with tiny `content`. StagAI (same family) did **not** share this mode.
- **Anti-loop recommendation:** Pin budget 2048 (or 1024) with `reasoning_budget_pin: true`, keep `--reasoning-budget-message` that stops re-analysing and continues with tool calls or final JSON, optionally `repeat_penalty` 1.15; do not expand the system prefix. Example configs and the minimal `sast`-only A/B test are in `docs/reasoning-loops.md` (Addendum 2026-12-02 14:35).
- **Tool use:** 0% multi-tool turns across recorded Apex runs; vendor says Apex is not a tool/agent fine-tune (prefer CORE line for tooling). See `docs/multi-tool-calling.md`.

---

## Foundation-Sec-8B-Reasoning (`foundation-sec-8b-reasoning-q4_k_m.gguf`, Llama-3.1-8B)

- **Role:** Code analysis (`sast`, `sqli`, `xss`) and single-turn cybersecurity Q&A only. Its chat template has **no `tools`/`tool_calls` support** (only `system`, `user`, `assistant`), so `tools`, `agent`, `hard`, `scan`, and `scanplus` fail (`0/10` tools, 1–2 turns) and should not be run on it.
- **Observed issues in baseline run (`20261201-170429`, `t=0.6`, `top_p=0.95`, `repeat_penalty=1.1`, `rb=1024`):**
  1. **Broken embedded GGUF chat template:** Upstream `fdtn-ai/Foundation-Sec-8B-Reasoning` ends `add_generation_prompt` with `<|assistant|>\n<think>`, whereas Cisco's official GGUF stripped `<think>`. As a result, 24/44 code-review replies (`13/20` SAST, `5/12` SQLi, `6/12` XSS) either emitted 4-token stubs (`[Your analysis here]\n</think>`) or dumped raw thinking + draft JSON + `</think>` into `content`.
  2. **Temperature too high & `repeat_penalty` too aggressive for an 8B JSON task:** Upstream README uses `temperature=0.1`. At `t=0.6, top_p=0.95` + `repeat_penalty=1.1`, the 8B Llama-3.1 model massively over-flagged clean files (`0/6` clean SAST, 14 clean FPs) and mutated the JSON schema (`[{"findings":[...]}]` in 11/44 replies, invalid `` \` `` escapes, `//` comments).
  3. **`--reasoning-budget 1024` cut off 8/20 thinking traces** at ~4,100–4,900 chars mid-analysis before sanitizer/allow-list verification finished.
- **Recommended parameters (`foundation-sec-8b-sast`):**
  - **Template & parser:** `--chat-template-file C:/Users/slide/dev/llm-bench/templates/foundation-sec-reasoning.jinja` (exact upstream template with `<|assistant|>\n<think>`) + `--reasoning-format deepseek`.
  - **Server args:** `--reasoning-budget 2048 --cache-ram 2048` with `"reasoning_budget_pin": true`, `ctx 16384`.
  - **Sampling:** `{"temperature": 0.1, "top_p": 0.9, "repeat_penalty": 1.0}` (never `repeat_penalty >= 1.1` on 8B JSON output).
  - **Tests:** `--tests sast,sqli,xss`. If it still over-flags clean files after fixing template + sampling + budget, test a higher quant (`Q6_K`/`Q8_0`, easily fits 8 GB VRAM at 8B) or a concise `system_prefix` requiring empty `{"findings": []}` on sanitized code.
