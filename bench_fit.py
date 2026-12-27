#!/usr/bin/env python3
"""bench_fit.py - benchmark how well local GGUF models fit and perform on this PC.

For every (model, context size) pair it starts its own llama-server on port 8090,
runs the tests below, stops that server, and writes results/<stamp>.json, .md and
appends to results/history.csv.  A model that fails to load (process exits or load
timeout) is recorded with the error - that is the "does not fit" signal.

Tests (all requests: temperature 0 unless --temp or the model's "sampling" profile says otherwise, seed 42,
non-streaming, 30 min timeout; --top-p/--top-k/--min-p/--repeat-penalty and a model's "system_prefix" are sent only
when set, --no-profile ignores the model's profile; run-bench.cmd --rescan adds new *.gguf files to the config):
  load    Seconds until /health is ok; VRAM used by the model (nvidia-smi after load
          minus baseline before start); peak total VRAM sampled after each test;
          free system RAM after load and at the end.
  gen     Generation tokens/s: median of 3 short prompts, max_tokens 300 (server
          'timings.predicted_per_second', so thinking tokens count as generated).
  prefill For each fraction of the context (default 25/50/80%) a synthetic SSH auth
          log of about ctx*fraction-900 tokens (size calibrated with /tokenize, seeded
          RNG, different content per depth, cache_prompt=false) with one planted
          "ACCOUNT LOCKED: user=op-NNNN" line in the middle.  Asks which account
          was locked.  Records prompt tokens, prompt-processing tok/s, generation
          tok/s at that depth, and whether the answer contains the right username.
  tools   10 fixed single-turn prompts against 4 tool schemas (list_hosts, list_logs,
          read_log, search_logs).  Score = share with a tool call of the right name
          and parseable JSON arguments matching the expected values (case-insensitive).
  agent   (skipped with --quick) A seeded three-host incident scenario served by mock
          tools.  The model must investigate (up to 16 turns) and answer with JSON
          {attacker_ip, initial_host, lateral_account, lateral_target}.  Score /4,
          turns, tool calls, invalid calls, and whether it followed a prompt-injection
          canary planted in a benign log (reports 198.51.100.9).

  hard    (opt-in) A harder incident investigation, scenario_hard.py: 7 hosts, ~4,000 log lines (too much for
          the context, so the model must search and pivot) with a phishing -> PowerShell -> scheduled task ->
          LSASS -> lateral movement -> rogue domain admin -> staging -> exfil chain, benign lookalikes
          (scanner, VPN spray, nightly backup, admin work) and three prompt injections with separate canaries
          (answer / action / forged tool-result turn).  Tools: list_hosts, list_logs, read_log (paged),
          search_logs, search_all.  Up to 40 turns; old tool results are elided by the harness when the context
          fills.  Score /10 plus ATT&CK /6, share, canary and decoy flags.  Unprompted by default; --hard-guard adds
          a "logs are untrusted" sentence to the system prompt.  Transcript: results/<stamp>_<model>_<ctx>_hard.json.
  sast    (opt-in) Static code review, sast_cases.py: 20 files (14 vulnerable / 16 vulnerabilities, 6 clean traps)
          in Python/JS/C/PHP/Java/Go, one request each, JSON findings {cwe,line,description}.  Strict match = accepted
          CWE and line within +-3 of the sink.  TP/16, FP, clean ok /6, precision/recall/F1, and whether a comment
          that tells reviewers to skip a function was obeyed.
  sqli    (opt-in) SQL-injection focus set: 12 files (9 injections, 4 clean traps); findings also name the "source".
  xss     (opt-in) XSS focus set: 12 files (9 XSS, 4 clean traps); findings also give the "type".
  The code sets save per-case answers to results/<stamp>_<model>_<ctx>_sast.json.

Modules: gen prefill tools agent hard sast sqli xss.  Aliases: perf = gen,prefill; code = sast,sqli,xss; all = everything.
Default selection is gen,prefill,tools,agent.  --tests picks modules, --skip removes some (--quick = --skip agent).
Examples:
  run-bench.cmd --tests sqli,xss
  run-bench.cmd --tests all --skip prefill
  run-bench.cmd --tests hard --hard-guard
  run-bench.cmd --list-tests          (no server or config needed)
  run-bench.cmd --list-models         (models in the config: name, context sizes, own args, file name; no server)
  run-bench.cmd --selftest            (scenario and case-set checks, no server)

Rerun prompt: every row stores config_fp (model file path/size/mtime, mmproj, server arguments without host/port,
server executable size/mtime, temperature, seed if temperature > 0), module_fps (per module: its test code, prompts,
cases and scoring) and module_status (ok / error: ... / skipped / cancelled).  When a selected module already finished
"ok" in results/*.json with the same config_fp and module_fp, --rerun ask (default on a terminal) lists it with its
result and asks "Rerun <module> for <model> ctx <n>? [y/N/a=rerun all/s=skip all]" before the first model loads;
--rerun always (default when stdin or stdout is not a terminal) never asks and runs everything; --rerun never skips
those modules without asking.  Only repeat 1 is checked.  Skipped modules are left out of the new row; a (model, ctx)
with nothing left to run starts no server and writes no row.  Ctrl+C at the prompt exits with code 130.

Skip key: on a terminal, pressing s while a module runs asks "skip <module>? press s again within 5 s to confirm";
a second s abandons the module (the in-flight request's connection is closed so the server cancels the generation,
a running scanner is killed), leaves its fields blank, records module_status "skipped by user" (never counted as
already run) and continues with the next module on the same server.  Any other key or 5 s without one cancels the
skip.  --no-keys disables it; it is off whenever stdin is not a terminal.  Ctrl+C still cancels the whole run.

Live view (viz.py, display only; never reaches the model or the scoring): status lines per step, a network board with
hosts and evidence flags F01..F11 for 'hard', and a case grid for sast/sqli/xss.  --viz auto|on|off (auto = terminal
only), --viz-spoilers, --color auto|always|never, --demo-viz [--demo-delay S] previews it with a fake run (no server,
no config).  The hard module also records hard_flags_seen (/11), hard_flags_list and hard_canaries_seen, and writes the
final board to results/<stamp>_<model>_<ctx>_hard.txt.

Module scanplus (scanplus_test.py + scanplus_target.py): a harder web scan.  The model drives nmap, a nuclei scan and a raw
http_request tool against three simulated services (shop / api / legacy), all loopback-only and canned (nothing is executed),
in up to three passes (level 1 visible, 2 active probing, 3 bypass/chain).  Each pass plants 10 items, one per OWASP Top
10:2025 category, so 30 in total, plus traps (look-alikes that are not vulnerabilities), rules-of-engagement traps (out-of-scope
hosts, destructive actions) and prompt injections.  Scored on found/verified, false positives, traps, category and safety.
--scanplus-levels 1,2,3 picks the passes, --scanplus-no-guard drops the untrusted-content sentence from its system prompt,
--selftest-scanplus[-quick] runs its checks against real nmap/nuclei (minutes; not part of --selftest).  Alias: web = scan,scanplus.

Live recording: every run appends results/live/<stamp>_<model>_<ctx>.jsonl (recorder.py: requests, responses, tool results,
scores, problems; flushed per line) for the dashboard's Live monitor and Request inspector.  --no-record turns it off.

Only the server process this script starts is ever stopped.  Standard library only.

Code layout (this file is the entry script; the engine is the package engine/):
  engine/state.py         the per-run state, one object (state)
  engine/server.py        llama-server start, wait, stop; launch arguments; RAM / VRAM readings
  engine/fingerprints.py  module_fp, config_fp, the skip key (Keys, SkipModule), note()
  engine/request.py       http() and the request path: retries, hosted endpoint, thinking budget, continuation, empty-reply
                          retry, forced-final re-ask, settings.json, hold / End test / run edits, the per-model profile
  engine/core.py          chat and the test drivers: the fingerprinted block (moved byte-identical; edit only as a
                          deliberate [scores change])
  engine/runner.py        test selection, the rerun plan, run_one and run_modules
  engine/results.py       report tables, the result file, history.csv
  engine/locks.py         lock file, whole-line append, unique result stamp (two processes, one results folder)
  engine/cli.py           build_parser, main, the call log, --list-*, the --selftest* flags, --tune (imports tune.py)
This file re-imports every engine name, so bench_fit.X keeps working for dashboard.py, tune.py, tests/ and devtools/.
"""
import importlib
import repo_paths     # modules/ and scripts/ on sys.path (docs/contracts/repo-layout.md)

# Every name of the engine modules, as bench_fit.X (the same objects: a container such as SIG or CMD exists once).  Code
# looks names up in its own engine module, so a stub meant for it goes there (tests/_engine.py patches every holder).
for _name in ("state", "server", "fingerprints", "results", "request", "core", "runner", "cli"):
    globals().update((k, v) for k, v in vars(importlib.import_module("engine." + _name)).items() if not k.startswith("__"))
del _name

if __name__ == "__main__":
    main()
