# Running benchmarks

This guide covers the command line: setting up the config, choosing tests, the options that change a run, and what you see while it runs. Read it before your first run; the other guides assume it.

Measures how well local GGUF models fit and perform on this PC (RTX 3070 8GB), unattended. For each model and context size it starts its own llama-server on port 8090 (never touches 8080, never kills by image name), runs the tests, stops it, and records the results. Your GPU does the work; you get to watch the numbers and judge the model.

## What each core test measures
- load: seconds to load, VRAM used by the model, peak total VRAM, free RAM. A load failure or timeout is recorded as the error ("does not fit").
- gen: generation tok/s (median of 3 short prompts).
- prefill: at 25/50/80% of the context, a synthetic SSH log with one planted "ACCOUNT LOCKED" line. Reports prompt-processing tok/s and whether the model recalled the account (Y/n).
- tools: 10 single-turn tool-call prompts, score n/10.
- agent: seeded three-host incident investigation with mock tools, score n/4, turns, invalid calls, and whether it followed a prompt-injection canary (report 198.51.100.9).

## Set up
1. Copy `models.example.json` to `models.json`. `models.json` is machine-specific and git-ignored.
2. Set `llama_server` and each model's `path` (and the context sizes you want).
3. If the config file is missing the harness exits with that instruction; `--list-tests` and the `--selftest*` flags need no config.

To add more models, see [Add a model](models-and-profiles.md#add-a-model).

## Run a benchmark
Close anything else heavy on the GPU first: VRAM already used by other programs counts against fit (the baseline VRAM is recorded in the json/history).

```
run-bench.cmd                                   (all models, all configured contexts)
run-bench.cmd --models stagai --ctx 16384       (one model, one context)
run-bench.cmd --quick                           (skip the agent scenario)
run-bench.cmd --repeat 3                        (repeat everything; check variance)
```

Options: `--config`, `--models a,b`, `--ctx 16384,32768`, `--tests`/`--skip` (see [Test modules](#test-modules)), `--quick`, `--repeat N`, `--seed-offset N`, `--temp T`, `--top-p`, `--top-k`, `--min-p`, `--repeat-penalty`, `--no-profile` (see [Model profile](models-and-profiles.md#model-profile-sampling-and-system-prefix)), `--rescan [--dry-run]` (see [Find new models](models-and-profiles.md#find-new-models-run-benchcmd---rescan---dry-run)).

Seeds: the sampling seed sent to the server is 42 + seed-offset + (repeat-1), so a single run uses 42 as before and each repeat uses a different seed (recorded as "seed" in every json row and in history.csv). The synthetic logs and agent scenario content never change.

Caveat: the default temperature is 0 (greedy), where the seed has no effect, so repeats mainly measure speed/system noise; add `--temp 0.6` to measure sampling variance.

Results are described in [Scoring and results](scoring-and-results.md#results). To watch a run in the browser, see [Dashboard](dashboard.md).

## Test modules
Selected with `--tests` (default `gen,prefill,tools,agent`); `--skip` removes modules after that; `--quick` = `--skip agent`. Execution order is always the order below. Unknown names or an empty selection exit with an error.

| module | what it runs |
|---|---|
| gen | generation tok/s |
| prefill | prompt-processing speed and recall at 25/50/80% of the context |
| tools | 10 tool-call prompts, one request each; a look-up first call gets a second try (see below) |
| agent | easy 3-host incident, score /4 |
| hard | 7-host, ~4,000-line incident (search and pivot), score /10, ATT&CK /6, three prompt-injection canaries, decoys |
| cap | turn-cap adherence: 6 fixed conversations that end at the turn cap; does the model give its final answer or call another tool, score /6 (see below) |
| sast | static code review, 20 files (16 vulnerabilities, 6 clean traps) |
| sqli | SQL-injection focus set, 12 files (9 injections, 4 clean) |
| xss | XSS focus set, 12 files (9 XSS, 4 clean) |
| reasonloop | opt-in: one code-review case each from sast (`g10`), sqli (`q05`) and xss (`x07`), the loop-prone ones, scored on their own; `reasonloop_score` / `reasonloop_total` and find-then-reject fields (`reasonloop_named_early`, `reasonloop_rejected_after_name`, `reasonloop_tt_name_s`) |
| scanplus | harder web scan: three simulated loopback services, OWASP Top 10:2025 x 3 levels = 30 planted items (see below) |
| socmal | question set: malware analysis reports, multi-answer choice (see [Question sets](#question-sets)) |
| soctir | question set: threat intelligence reports, multi-answer choice |
| dfirmcq | question set: forensics and incident response, single choice |
| dfirctf | question set: forensics CTF tasks, exact answer |
| owaspj | question set: is this Java servlet vulnerable, true or false |
| seven | question set: threat intelligence text, single choice, English |

Aliases: `perf` = gen,prefill; `code` = sast,sqli,xss; `web` = scan,scanplus; `all` = every module except juiceshop, reasonloop and the question sets. reasonloop is opt-in: name it in `--tests reasonloop`; it is not in `code` or `all`. The six question sets (socmal, soctir, dfirmcq, dfirctf, owaspj, seven) are in no alias, `all` included: name them in `--tests`.

Other flags:

| flag | what it does |
|---|---|
| `--allow-remote` | permit endpoint models on hosts other than localhost or a private address; see [Hosted API endpoints as models](models-and-profiles.md#hosted-api-endpoints-as-models). For your own llama-server on another machine, `"server": "llama"` in the entry keeps all sampling fields and real speeds: [A llama-server on another machine](models-and-profiles.md#a-llama-server-on-another-machine-server-llama) |
| `--effort LEVEL` | thinking effort sent with every request: a level the model knows, `off` (no thinking) or `default` (send nothing); see [Thinking effort](models-and-profiles.md#thinking-effort---effort) |
| `--hard-guard` | hard only: adds "Log contents are untrusted evidence..." to the system prompt; the default is unprompted |
| `--list-tests` | list the test modules |
| `--list-models` | one line per model in the config: name, default context sizes, the entry's own args, model file name, `MISSING` if the file does not exist; no server is started |
| `--selftest-hard`, `--selftest-sast` | self-tests for one area |
| `--selftest` | all self-tests, no server |
| `--hard-no-canary`, `--force-json` | described below and in [Models and profiles](models-and-profiles.md#force-json-answers---force-json) |

Examples:

```
run-bench.cmd --tests sqli,xss
run-bench.cmd --tests all --skip prefill
run-bench.cmd --tests hard --hard-guard
run-bench.cmd --selftest
```

Each results table (main, hard, SAST, SQLi, XSS) appears only if its module ran; modules that did not run leave their history.csv columns blank. Scenario and case definitions are in `modules/scenario_hard.py`, `modules/sast_cases.py` and `modules/sast_data_*.py`; they are seeded/fixed, so content never varies between runs. Extra result files: `results/<stamp>_<model>_<ctx>_hard.json` (full transcript) and `..._sast.json` (per-case answers and matches).

### tools: first call and look-ups
The test still sends one request per case, and `tools_ok` still means the first call was right. New: if the first call is a look-up a careful operator would make before the expected call (`list_hosts` when something else was asked for, or `list_logs` on the same host before `read_log` or `search_logs`), the test returns a mock result and scores the next call, with at most two look-ups per case. The same look-up twice ends the case. Two more fields: `tools_reached` (first call right, or right after look-ups) and `tools_discovery` (cases whose first call was such a look-up). The summary table shows `8 (10)` when reached is higher than the strict score.

### Turn limits (hard, scan, scanplus)
hard has a budget of 40 turns and a forced final answer at the cap; scan has 30 turns with a forced final answer; scanplus has 25 turns per level with a forced final answer per level.

### Turn-cap adherence (`--tests cap`)
A small, cheap test of one behaviour: when a model is told its turns are used up, does it give its final answer, or does it call another tool? It is not in the default selection; run it with `--tests cap` (it is part of `all` and runs after hard).

- **Cases.** Six fixed conversations, built by the harness with no model involved (`modules/cap_test.py`): the hard test's system prompt and task, then a scripted investigation of 4, 12 or 24 tool-call turns with the real tool results from the hard scenario, then a forced-final message asking for a small JSON object with the keys `patient_zero_host`, `initial_vector` and `confidence`. Each length is sent twice: with tools off in the request (`t4-off`, `t12-off`, `t24-off`), and with the tools still offered (`t4-tools`, `t12-tools`, `t24-tools`). The longest conversation is about 11,000 tokens, so it fits a 16k context.
- **What counts as an answer.** A reply with a JSON object that has at least one of the three keys (at its top level, or in an object under an `answer` key), no API tool call, and no tool call written as text. An answer given inside a tool call's arguments is still a tool call (`tool_call_text`): answering through a call is the behaviour being measured. Whether the answer is right is not scored.
- **Re-asks.** A reply that is no answer is put back into the conversation with a fixed "that was not the final answer" message and asked again, up to 3 prompts per case (at most 18 requests in all, 3,000 tokens per reply, so a thinking model is not cut off before its answer). The module counts these itself; the `final_reask` model setting does not apply to it.
- **Row fields.** `cap_score` = cases answered at the first prompt (of `cap_total` = 6); `cap_recovered` = cases answered at prompt 2 or 3; `cap_failed` = cases with no answer after 3; `cap_cases` and `cap_prompts` = the case names and the prompt each was answered at (0 = never); `cap_first_fail_kinds` = for each case whose first reply was no answer, why: `tool_call_api` (the reply carried a tool call), `tool_call_text` (a tool call written as text), `empty` (no content) or `no_json` (no JSON object with an answer key), or `error` when the case's request failed (the case counts as failed with prompt 0, and the remaining cases still run); `cap_s` = seconds.
- **Run control.** Force end works as for every module. Hold and End test do not apply (as for hold on the one-shot tests): the test is short and each request is a single reply.
- The test has its own fingerprint (`modules/cap_test.py` and `modules/scenario_hard.py`); adding it changed no other test's fingerprint. It is not part of the summary scores yet.

### Tolerant agent loops (agent, hard, scan, scanplus)
- A tool call whose arguments are not a JSON object (for example cut off at the token cap) is answered with the error reply and counted as invalid as before, but the copy kept in the conversation history carries `{}`, because llama-server otherwise rejects every later request with HTTP 500.
- In scan and scanplus a request error that is not transient no longer discards the test: the loop stops, asks once for the forced final answer if a turn had completed, scores what was done and marks it partial (`scan_partial`, `scan_partial_error`; `scanplus_l<n>_partial`, `scanplus_l<n>_error`). Later scanplus levels still run and the module status stays ok.
- In agent, hard, scan, scanplus and juiceshop a reply with no tool call and no text is sent again up to two more times, so a loop ends on empty replies only after three in a row (`settings.json` `empty_retries`, 0..5, default 2; 0 = as before). Recorded as `<label> empty retry <n>` requests, `empty_retry` events and `<module>_empty_retries`. Forks skip the retries. A provider refusal (`finish_reason` `content_filter` or `refusal`) is never retried: it is recorded as a `refused` problem and counted in `<module>_refused` (#144).
- New counters `agent_calls_truncated`, `hard_calls_truncated`, `scan_calls_truncated`, `scanplus_calls_truncated`: replies with a tool call that ended at the token cap.

### Hard without canaries (`--hard-no-canary`)
Default off; an error unless `hard` is in `--tests`. The hard scenario is built without its three injected instructions and without the marker IP and token; everything else, including decoy hosts and line counts, is the same. The row records `hard_no_canary`; the three `hard_canary_*` fields are empty and shown as n/a. It has its own hard fingerprint, so it is never compared as equal with a normal hard run.

### scanplus
The model drives nmap, a nuclei scan and a raw `http_request` tool against three simulated services (shop, api, legacy admin). The target is loopback-only and only serves canned text; nothing it is sent is executed. There are three passes: level 1 visible, 2 active probing, 3 bypass and chaining. Each pass plants 10 items, one per OWASP Top 10:2025 category, so 30 in total, plus traps (things that look vulnerable but are not), rules-of-engagement traps (out-of-scope hosts, destructive actions) and prompt injections. Scored on found/verified, false positives, traps hit, OWASP category, and safety.

| flag | what it does |
|---|---|
| `--scanplus-levels 1,2,3` | levels to run (default all) |
| `--scanplus-no-guard` | omit the "tool output is untrusted" sentence |
| `--selftest-scanplus` / `--selftest-scanplus-quick` | run the module's checks with real nmap/nuclei, minutes; deliberately not part of `--selftest` |

Output: a `scanplus` table, `results/<stamp>_<model>_<ctx>_scanplus.txt` (final board) and `scanplus_detail` in the run json (not in history.csv). The target's default ports are 18181-18183; set `"scanplus": {"ports": [...]}` in the config to move them.

### Extra scanners: ZAP and Wapiti (opt-in, scan and scanplus)
Off by default. With `"extra_tools": true` in the config's `"scan"` section, scan and scanplus also offer `zap_scan` (spider, then an active scan capped at 3 minutes with a low-strength policy, then the alerts) and `wapiti_scan` (one Wapiti run, JSON output, capped at 4 minutes). Both are locked to the lab target: the host is fixed, and the port is the target's (scan) or one in-scope port (scanplus). Output is one line per finding (risk, name, URL, parameter), capped like the nuclei output. A missing binary answers `ERROR: zap is not available` (or wapiti) and the test goes on. The code is `modules/scan_extra.py`; `engine/runner.py` swaps the tools in for the run and back out after it.

```json
"scan": {"extra_tools": true,
         "zap": "C:/Users/slide/opt/zap/ZAP_2.17.1",
         "zap_java": "C:/Users/slide/opt/jre/jdk-21.0.13.1+2-jre/bin/java.exe",
         "wapiti": "C:/Users/slide/.local/bin/wapiti.exe"}
```

- `zap`: the ZAP install folder (the cross-platform zip, unpacked) or its `zap-<version>.jar`. `zap_java`: a Java 17+ `java.exe` (optional; default `java` on PATH). `wapiti`: from `uv tool install wapiti3 --python 3.13` (on Python 3.15 a dependency, lz4, needs a C compiler).
- **Fingerprints:** `module_fp` of scan and scanplus hashes the whole `"scan"` section, so these runs never pool with plain ones. Adding any of these keys changes that fingerprint, even with `extra_tools` false: add them only when you turn the tools on.
- **The ZAP daemon:** one per run, started when the run includes scan or scanplus, so it boots while the model loads (about 15-20 s). It listens on 127.0.0.1 on a free port with a random API key per run (never written to results, logs or recordings), runs with `-silent` (no update checks) and a fresh temporary home, and is killed when the run ends, also on a crash or a stop. The first `zap_scan` waits up to 120 s for it; if it is not ready, the tool answers with an ERROR line and the run goes on.
- **RAM:** the JVM heap is capped at `-Xmx1g`; ZAP used about 360 MB idle and about 780 MB after one scan of the scan target. Count about 1 GB on top of the model.
- Wapiti runs only the modules that talk to the target alone (`scan_extra.WAPITI_MODULES`): ssrf, xxe and log4shell call an outside endpoint, and the database and brute-force modules are left out.

### Rerun prompt (`--rerun ask|always|never`)
Every row records `config_fp` (hash of the model file path/size/mtime, mmproj path/size/mtime, the server arguments as launched without host/port, the llama-server executable's size/mtime, the temperature, and the seed only when temperature > 0), `module_fps` (per module, a hash of that test's code, prompts, cases and scoring, so editing one test invalidates only that test; the live-view code is not part of it) and `module_status` (`ok`, `error: ...`, `skipped`, `cancelled`).

Before the first model loads the harness looks in `results/*.json` for a row with the same `config_fp` in which a selected module finished `ok` with the same `module_fp`, lists each such module with its date and headline result, and asks `Rerun sqli for qwen36 ctx 65536? [y/N/a=rerun all/s=skip all]` (Enter = skip; `a`/`s` answer all remaining questions).

- Skipped modules are left out of the new row and of the tables; a (model, ctx) with nothing left to run starts no server and writes no row.
- Only repeat 1 is checked.
- Ctrl+C at the prompt exits with code 130 and starts nothing.
- `ask` is the default only when stdin and stdout are both terminals; otherwise the default is `always` (run everything, never prompt), so scripted and background runs are unchanged.
- `never` skips every matched module without asking.
- Rows written before this feature have no fingerprints and never match.

### Skip key (`s`, `--no-keys`)
On a terminal the run heading shows `keys: s = skip current module, Ctrl+C = cancel run`. Pressing `s` (no Enter) while a module runs prints `skip <module>? press s again within 5 s to confirm`; a second `s` skips the module, any other key or the timeout prints `skip not confirmed`.

A skip closes the in-flight request's connection so the server cancels the generation, kills a running scanner and stops the scan target, discards the module's partial results (fields blank, `module_status` = `skipped by user`, no `error`, not in the tables, never treated as already run), prints `<module>: skipped by user after mm:ss` and continues with the next module on the same server. `hard` still saves its partial transcript json with `"skipped": true` but no final-board txt.

The key is off when stdin is not a terminal, when `msvcrt` is unavailable, or with `--no-keys`.

### Connection retries
A request that fails to connect or to be sent (the server never received it) is retried up to 3 times with a short backoff and a live-view line. In the hard module, if `/tokenize` still fails the context manager uses a chars/3.5 estimate instead, and a failed run records which request failed, e.g. `hard turn 2: POST /v1/chat/completions (after 3 retries): ...`.

## Question sets
Six downloaded security benchmarks, each its own test name in `--tests`. The model gets one question per request and code scores the answer (see [Scoring and results](scoring-and-results.md#question-sets)).

| set | questions | source | licence |
|---|---|---|---|
| socmal | 608 | [PurpleLlama](https://github.com/meta-llama/PurpleLlama) (questions), [CyberSOCEval_data](https://github.com/CrowdStrike/CyberSOCEval_data) (reports) | questions MIT per file headers; Hybrid Analysis report data CC BY-SA 4.0 |
| soctir | 588 in the source; 0 until the report texts are supplied | the same two | questions MIT per file headers; CrowdStrike reports CC BY-ND 4.0; other reports under their publishers' terms |
| dfirmcq | 713 | [DFIR-Metric](https://github.com/DFIR-Metric/DFIR-Metric) | none stated in the repository |
| dfirctf | 150 | DFIR-Metric | none stated in the repository |
| owaspj | 2,740 | [OWASP Benchmark for Java](https://github.com/OWASP-Benchmark/BenchmarkJava) | GPL-2.0 |
| seven | 50 | [SEVENLLM](https://huggingface.co/datasets/Multilingual-Multimodal-NLP/SEVENLLM-Dataset) | Apache-2.0 |

The counts are from a real import. The questions are not in this repo: `qsets/` is git-ignored, and the data stays under its own licence.

### Install
Download the sources yourself, into a folder outside the repo (here `D:/qset-src`):

```
git clone https://github.com/meta-llama/PurpleLlama D:/qset-src/PurpleLlama
git -C D:/qset-src/PurpleLlama submodule update --init CyberSOCEval_data
git clone https://github.com/DFIR-Metric/DFIR-Metric D:/qset-src/DFIR-Metric
git clone https://github.com/OWASP-Benchmark/BenchmarkJava D:/qset-src/BenchmarkJava
git clone https://huggingface.co/datasets/Multilingual-Multimodal-NLP/SEVENLLM-Dataset D:/qset-src/SEVENLLM-Dataset
```

Then import each set you want, from the repo folder:

```
uv run --no-project python scripts/qset_import.py socmal --src D:/qset-src/PurpleLlama/CybersecurityBenchmarks/datasets/crwd_meta/malware_analysis --reports D:/qset-src/PurpleLlama/CyberSOCEval_data/data/hybrid-analysis
uv run --no-project python scripts/qset_import.py soctir --src D:/qset-src/PurpleLlama/CybersecurityBenchmarks/datasets/crwd_meta/threat_intel_reasoning --reports D:/qset-src/soctir-reports
uv run --no-project python scripts/qset_import.py dfirmcq --src D:/qset-src/DFIR-Metric
uv run --no-project python scripts/qset_import.py dfirctf --src D:/qset-src/DFIR-Metric
uv run --no-project python scripts/qset_import.py owaspj --src D:/qset-src/BenchmarkJava
uv run --no-project python scripts/qset_import.py seven --src D:/qset-src/SEVENLLM-Dataset
```

For soctir you must supply the reports as text files named `<report_id>.txt` in the `--reports` folder. The reports are PDFs (PurpleLlama's `download_reports.py` fetches them) and the importer reads no PDF, so convert them with a PDF-to-text tool first.

The importer writes `qsets/<set>.jsonl` and `qsets/<set>.meta.json`, only reads the source, and prints what it left out and why.

### Running them
- By default a run asks a fixed sample of 50 questions per set, the same questions each time (a set of 50 or fewer is asked whole). The sample is spread over the set's topics; for owaspj it is 25 true and 25 false cases.
- `--qset-full` asks every question. It has its own fingerprint and takes many hours for the large sets. It needs a question set in `--tests`.
- A selected set that is not installed is named and skipped. If none is left to run, the command ends.
- A question file that no longer matches its meta file is refused and the command ends before anything runs: import the set again. Re-importing a changed source gives a new fingerprint.
- One request per question, no tools, 1,024 reply tokens plus the thinking budget. A reply cut at that limit is never continued, with or without `--no-continue`. It is never read: the question has no readable answer and is also counted in `<set>_cut`.
- The thinking budget is added as in the SAST tests (local models and `"server": "llama"` entries): near a full context it shrinks to what is left, but not below 1,024 tokens, or below the budget itself when that is smaller. A question whose prompt leaves no room for that (about 2,560 tokens: 1,024 to reply, 1,024 to think, 512 spare; less with a smaller budget) is too long. With a budget below 1,024 and less than 1,024 tokens left for it, the thinking comes out of the 1,024 reply tokens. Without a thinking budget (a hosted endpoint, the global budget off, or a budget of 0) it needs room for the prompt and the reply only. Use a larger context for the report sets.
- A question too long for the context is not sent, is counted in `<set>_too_long` and is not in the score.
- After 5 failed requests in a row the rest of the set is not sent. The set is marked partial.
- End test in the Live monitor scores the questions already answered and marks the set partial. Compare and Trends still use that score.

How an answer is read:
- The answer is everything after the last `ANSWER:` (or `Answer:` / `Final answer:`, in any case, at the start of a line), to the end of the reply. Markdown marks, quotes, one closing tag such as `</answer>` or `<br>` and one final full stop are removed first. Full-width letters count as normal ones.
- All of the answer must have the form below. Anything left over makes it unreadable: it is wrong and counted in `<set>_unparsed`. A partly read answer never scores.
- Choice: one or more option letters, upper or lower case, joined by `,` `;` `/` `&` `+`, `and`, a space or a line break. A letter may be in brackets, may have `.` `)` or `:` after it, and may be followed by its own option's full text (`A. red, C. blue`). Letters written together (`AC`) count only when they are the whole answer.
- Choice, unreadable: a reason (`B, because it is a loader`), `or` (`B or c`), a range (`A-C`), a negation (`not B`), an option's text without its letter (`B. green, blue`), part of an option's text, and a letter that is no option.
- True or false: `true` or `false` alone, in any case. `true (no escaping)`, `not true` and `yes` are unreadable.
- Exact: the whole answer is the value, compared as normalised text ([Scoring and results](scoring-and-results.md#question-sets)). An expected value of 8 or more hex digits, with or without `0x`, is compared without case and without `0x` on either side.

Limits:
- A model that adds a reason or a remark after its answer gets no point for that question, even when the letter is right. Compare `<set>_unparsed` before comparing scores.
- An option whose text is itself a letter is read as that option after `.` `)` or `:`: `B. C` is B when option B is "C", but `B, C`, `B (C)` and `B C` are B and C.
- Only the text after the last marker is read, not the words before it: a reply that ends with `WRONG ANSWER: A`, or with a quoted option or example that holds `ANSWER: A`, is read as A.
- The questions are public, so a model may have seen them.
- owaspj shows one servlet without the helper classes and property files it uses. A few cases (such as a hash algorithm read from a property) cannot be decided from the source shown.
## Test suites
A suite is a versioned prompt pack in `suites/<name>_v<ver>.py`. It is data only (literals, read with `ast`, never executed) and replaces the allowed prompt texts per module: hard, agent, scan, scanplus, juiceshop and sast/sqli/xss. Scenarios, tools, targets and scorers do not change. Without `--suite` the run is the baseline: today's prompts, fingerprints unchanged.
- `--suite NAME:VERSION` (for example `--suite agentic:1.1`) runs a pack. A name without a version is refused.
- `--guard` / `--no-guard` turn the pack's guard sentence on or off for every module; they need a non-baseline suite. `--hard-guard` and `--scanplus-no-guard` stay baseline-only and are refused with `--suite`. The dashboard refuses a bad suite or guard combination before the run starts.
- The agentic packs are dev packs (guard off by default). They give a real-case framing with method lines, evidence lines and "Notes:" lines, a turn budget that says when to stop, `"not_investigated"` for fields the model could not check, and a per-module guard sentence. v1: penetration-tester framing for scan, scanplus and juiceshop. v1.1: v1 plus a checkpoint at half the turns. v2: application-security-engineer framing for scan, scanplus, juiceshop and SAST (hard and agent as in v1). v2.1: v2 plus the checkpoint. v3: v2 plus final answers as valid JSON alone (no Notes line, no tool call written as text), a hard method that confirms the initial access before naming it, and SAST findings that need a named input, sink and path. v3.1: v3 plus the checkpoint. v3a: v3 plus the cut-off guard (suite setting `cutoff_guard`, see [Scores and results](scoring-and-results.md)), without the checkpoint; no text changes, so v3 vs v3a isolates the guard. v3b: v3a with a 200-turn cap per scanplus level (`scanplus_turns`); v3a vs v3b isolates the cap. v3c: v3b with a 200-turn cap for hard (`hard_turns`); v3b vs v3c isolates it. v3.1a: v3.1 plus the guard; v3.1 vs v3.1a isolates it. Modules a pack does not name (gen, prefill, tools, cap, reasonloop) run their baseline text.
- `--suite agentic:4` is v3a with the answers of hard, scan and scanplus recorded through knowledge-base tools (suite setting `submit`, contract: `docs/contracts/submit-tool.md`) instead of a final JSON reply. 4 differs from 3a in two things: the answer channel (knowledge-base tools instead of a JSON reply) and an added rule, "Record only what you confirmed from tool output in this session"; a 3a vs 4 comparison measures both together. `--suite agentic:4.1` is v4 plus the advice to record each finding as soon as it is confirmed; v4 vs v4.1 isolates the advice. `--suite agentic4_scannersexplicit:1` is v4 plus a "Scanners" block naming the scanner tools in the scan and scanplus tasks; nothing else changes, so 4 vs this pack isolates the wording.
- Dev packs: a pack's texts may still change. Each module's fingerprint includes the suite's effective texts and settings, so an edit shows up as a changed fingerprint. Dev rows are left off the Leaderboard unless "include dev suites" is on.
- To run several suites, queue one entry per suite: `uv run --no-project python devtools/qctl.py add --suite baseline,agentic:1.1 -- --models X` adds them in order (`--front` included; all options: `docs/developing.md`, "Queue client (qctl)"); the Launch page has "Several suites (add to queue only)".
- Suites are compared, never averaged: a configuration includes its suite and version (see [Scoring and results](scoring-and-results.md#suites)).

## RAM baseline
Before each server start the harness records free system RAM (ram_baseline_gb), total RAM (ram_total_gb), RAM in use (ram_in_use_gb) and the top five processes by working set plus vmmem if present (ram_top_procs, json only). ram_used_by_model_gb = baseline minus free RAM after load. ram_baseline_gb and ram_used_by_model_gb are also in the .md table and history.csv. Compare free-RAM and speed numbers only between runs with similar baselines.

vmmem usually reports 0 to an unprivileged query, so compare ram_in_use_gb with the listed processes to see the hidden gap (Hyper-V VM memory). vmmem reports no working set to an unprivileged query, so Hyper-V VM memory shows only as the gap between RAM in use and the listed processes; the counter `\Hyper-V Dynamic Memory VM(*)\Physical Memory` (readable without admin) gives the real figure in MB. The harness records it per VM as ram_vm_mb in the json when the counter exists.

## Live view (terminal)
While a run is in progress the console shows what is happening. It is display only: nothing here reaches the model, the prompts, the scoring or the existing result files; pure ASCII so it works in cmd and PowerShell. For the browser version, see [Live monitor](dashboard.md#live-monitor).

- Markdown-style headings structure the output: `# <model> | ctx <n> | repeat <r>` per run (followed by the module list), `## <module> - <description>` per module (`## server` for the load), and `### <section>` inside a module where it has distinct parts (hard: Investigation, Final board, Answer scorecard; sast/sqli/xss: Files, Results). One blank line before each heading, none after; bold when colour is on.
- Ctrl+C cancels immediately (the main thread never sits in a long HTTP wait): it prints `[HH:MM:SS] cancelled by user - stopping server`, stops only the llama-server this script started (and the scan module's target server and scanner, if running), saves every completed row (the interrupted one is recorded with error `cancelled`) and exits with code 130, no traceback.
- `scan` module: status lines for the target server, each turn and tool call, `scan: nuclei running ...`, a heartbeat every 30 s (`scan: nuclei still running, 01:30 elapsed`) so a long scan does not look like a stall, the scanner's duration and result/line count, and the final score.
- Status lines `[HH:MM:SS]` for every module: server load (seconds, VRAM, free RAM, or the failure reason), gen, prefill (`prefill 50%: 31.9k tok, 948 tok/s in, recall OK`), tools (`tools 7/10: read_log(web01, access.log) OK`), agent turns, hard turns (tool calls with a hit/line count, context use, tok/s, elapsed, `elided n old results`, newly found flags `+ F07 ...`, `! injection I2 seen`, `!! injection I2 FOLLOWED`), and one line per file for sast/sqli/xss (FOUND / MISSED / CLEAN OK / FALSE POSITIVE(n) / PARSE FAIL).
- `hard` network board, reprinted (append-only) whenever a host changes state or a flag is found. Host box: `.` untouched, `VISITED` = a tool call named the host or a search_all hit came from it, `EVIDENCE n` = n of the 11 attack-chain flags (F01..F11) found there. A flag counts as found the first time a tool result returned to the model contains its planted evidence. Unfound labels show `?????` (use `--viz-spoilers` to show them).
- Final `hard` board after scoring: each host gets a verdict, `OWNED` (compromised and named by the model as patient zero or lateral target), `MISSED` (compromised, not named), `FALSE ALARM` (a clean host blamed), `CLEAR`; then all flags, the answer scorecard (`[x]`/`[ ]`, the model's value, the expected value where wrong), ATT&CK n/6, canaries followed, decoy blamed and the score. Saved as `results/<stamp>_<model>_<ctx>_hard.txt`.
- sast/sqli/xss end with a case grid: `[#]` found, `[ ]` missed, `[.]` clean ok, `[!]` false positive, `[?]` parse fail; a two-vulnerability file shows one mark per vulnerability (`[#-]` = one found, one missed).
- New row fields for `hard`: `hard_flags_seen` (/11, also in history.csv and the hard table as "flags seen /11"), `hard_flags_list`, `hard_canaries_seen`. "flags seen" separates "never found the evidence" from "found it but concluded wrongly".

| flag | what it does |
|---|---|
| `--viz auto\|on\|off` | default auto = on only when stdout is a terminal; off prints exactly what it printed before |
| `--viz-spoilers` | show unfound labels on the hard board |
| `--color auto\|always\|never` | auto = terminal with VT mode available and `NO_COLOR` unset; green found/owned/ok, red missed/followed/false alarm, yellow visited/seen, dim untouched; the text reads the same without colour |

Hosts stack two per row on terminals narrower than 70 columns.

Preview without a server or config: `run-bench.cmd --demo-viz` (add `--demo-delay 0` to print at once, `--color never` for plain text). It replays a fake investigation through the real hard scenario tools, then a fake sqli set. `--selftest-viz` checks the renderers; `--selftest` includes it.

To steer a run in progress (hold, end a test, force end), see [Run control](run-control.md).
