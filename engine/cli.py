"""engine/cli.py - the command line: build_parser, main and _main (a run, --list-tests, --list-models, --rescan, --demo-viz,
the --selftest* flags, --tune), the call log (results/calls.jsonl) and the result files a run writes at its end.

Moved out of bench_fit.py (structure only); bench_fit.py is the entry script that calls main() and re-imports every name, so
bench_fit.main, bench_fit.build_parser etc. still exist.  Code here looks names up in this module: a stub meant for it goes on
engine.cli (tests/_engine.py patches a name in every module that holds it).  --tune imports tune.py when it is asked for.
It has no import of bench_fit."""
import argparse
import json
import os
import signal
import sys
import time
import uuid
from datetime import datetime

import juiceshop_test
import qset_test
import recorder
import sast_cases
import scan_test
import scanplus_test
from engine import scan_block
import scenario_hard
import suites
import viz

from engine.state import state
from engine.server import effective_budget
from engine.fingerprints import KEYS, check_effort, console_key, config_fp, effort_of, module_fp
from engine.locks import append_line, reserve_stamp
from engine.results import append_history, report_md, save
from engine.request import (HERE, RESULTS, SAMPLING_KEYS, check_final_reask, check_parallel_tool_calls, check_prefix, check_sampling, profile_of,
                            continue_setup, effort_refusal, empty_setup, rbudget_setup)
from engine.core import SEED
from engine.runner import (MODULES, MODULE_DESC, ALIASES, DEFAULT_MODULES, select_modules, endpoint_host, remote_needs_consent,
                           check_entry, remote_notice, load_prior, plan_reruns, run_one, announce_cancel,
                           is_lane, check_lane_sampling, lane_entry, read_facts)

CALLS_ON = True          # append to results/calls.jsonl (see call_log); the selftests switch it off
RUN_STAMPS = []          # stamps of the result files this call writes

# ----------------------------------------------------------------- --list-models, self-tests

def no_config_msg(path):
    return (f"error: config file '{path}' not found. Copy models.example.json to models.json and set "
            f"'llama_server' and each model 'path' for this machine.")

def _load_config(path):
    """The models config. A missing file is {} (self-test loads). Bad JSON or a non-object exits 1 with one line."""
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except json.JSONDecodeError as e:
        sys.exit(f"error: config file '{path}' is not valid JSON ({str(e)[:120]})")
    if not isinstance(cfg, dict):
        sys.exit(f"error: config file '{path}' is not valid JSON (top-level value must be an object)")
    return cfg

def _parse_ctx(text):
    """--ctx as positive ints, or None when omitted. The argument string is left unchanged (a fork compares it)."""
    if not text:
        return None
    try:
        vals = [int(c) for c in text.split(",")]
    except ValueError:
        sys.exit(f"error: --ctx must be comma-separated positive integers (got '{text}')")
    if not vals or any(v <= 0 for v in vals):
        sys.exit(f"error: --ctx must be comma-separated positive integers (got '{text}')")
    return vals

def list_models(config_path, out=print):
    """--list-models: one line per model entry of the config; no server.  Returns False if the config is absent."""
    if not os.path.isfile(config_path):
        out(no_config_msg(config_path))
        return False
    cfg = _load_config(config_path)
    models = cfg.get("models", {})
    w = max([len(n) for n in models] + [5])
    for n, mc in models.items():
        path = str(mc.get("path", ""))
        sm, px = mc.get("sampling"), mc.get("system_prefix")
        prof = (f"  sampling: {' '.join(f'{k}={v}' for k, v in sm.items())}" if isinstance(sm, dict) and sm else "") + \
               (f"  system prefix: {len(px)} chars" if isinstance(px, str) and px else "")
        where = (f"  remote {'llama-server ' if mc.get('server') == 'llama' else ''}{endpoint_host(mc['endpoint'])} model {mc.get('api_model', '-')}" if mc.get("endpoint") else
                 f"  file: {os.path.basename(path) or '-'}")
        out(f"  {n:{w}s}  ctx {','.join(str(c) for c in mc.get('ctx', [])) or '-'}  args: {' '.join(mc.get('args', [])) or '-'}"
            + where + prof + ("" if mc.get("endpoint") or os.path.isfile(path) else "  MISSING"))
    return True

def run_selftests(which):
    """The engine self-tests live in tests/engine_*.py; run from here they act on this module (tests/_engine.py)."""
    tests_dir = os.path.join(HERE, "tests")
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    bad = []
    if which in ("hard", "all"):
        f, rep = scenario_hard.selftest()
        print("hard scenario:\n" + "\n".join(rep))
        bad += [f"hard: {x}" for x in f]
        from engine_hard_loop import selftest_hard_loop
        f = selftest_hard_loop()
        print(f"hard loop (budget, digest compaction, forced final), scan report table, history.csv migration: {'ok' if not f else 'FAILED'}")
        bad += [f"hard loop: {x}" for x in f]
    if which in ("sast", "all"):
        for sname in sast_cases.SET_NAMES:
            f, rep = sast_cases.selftest_set(sname)
            print("\n".join(rep))
            bad += [f"sast: {x}" for x in f]
    if which in ("viz", "all"):
        f, rep_lines = viz.selftest()
        print("\n".join(rep_lines))
        bad += [f"viz: {x}" for x in f]
    if which == "all":
        from engine_selection import selftest_selection, selftest_rerun
        from engine_recorder import selftest_recorder, selftest_lenient, selftest_calls
        from engine_agent_loops import selftest_tools_discovery, selftest_bad_tool_args
        from engine_chat_faults import selftest_chat_faults
        from engine_profile import selftest_effort, selftest_reasoning, selftest_profile, selftest_remote, selftest_remote_run
        from engine_runcontrol import selftest_hold, selftest_endtest
        from engine_final_reask import selftest_final_reask
        from engine_continue import selftest_continue
        from engine_empty_retry import selftest_empty_retry
        from engine_rbudget import selftest_rbudget
        from engine_cap import selftest_cap
        from engine_runedit import selftest_runedit
        from engine_fork import selftest_fork
        from engine_suites import selftest_suites
        f = selftest_selection()
        print(f"selection logic: {'ok' if not f else 'FAILED'}")
        bad += [f"selection: {x}" for x in f]
        f = selftest_rerun()
        print(f"fingerprints, rerun prompt, --list-models, skip key: {'ok' if not f else 'FAILED'}")
        bad += [f"rerun: {x}" for x in f]
        f = selftest_recorder()
        print(f"live recorder: {'ok' if not f else 'FAILED'}")
        bad += [f"recorder: {x}" for x in f]
        f = selftest_tools_discovery()
        print(f"tools test, follow-up after a look-up call: {'ok' if not f else 'FAILED'}")
        bad += [f"tools discovery: {x}" for x in f]
        f = selftest_bad_tool_args()
        print(f"agent loops, unparseable tool-call arguments kept out of the history: {'ok' if not f else 'FAILED'}")
        bad += [f"bad tool args: {x}" for x in f]
        f = selftest_chat_faults()
        print(f"agent loops, a server error keeps the pass (partial), cut-off calls counted: {'ok' if not f else 'FAILED'}")
        bad += [f"chat faults: {x}" for x in f]
        f = selftest_lenient()
        print(f"lenient second score from the recording: {'ok' if not f else 'FAILED'}")
        bad += [f"lenient: {x}" for x in f]
        f = selftest_reasoning()
        print(f"send reasoning (--send-reasoning): {'ok' if not f else 'FAILED'}")
        bad += [f"reasoning: {x}" for x in f]
        f = selftest_effort()
        print(f"thinking effort (--effort): {'ok' if not f else 'FAILED'}")
        bad += [f"effort: {x}" for x in f]
        f = selftest_hold()
        print(f"hold between requests (live/<id>.hold): {'ok' if not f else 'FAILED'}")
        bad += [f"hold: {x}" for x in f]
        f = selftest_final_reask()
        print(f"final_reask (re-ask a forced final without an answer): {'ok' if not f else 'FAILED'}")
        bad += [f"final_reask: {x}" for x in f]
        f = selftest_continue()
        print(f"continuation (a reply cut at max_tokens continued and joined, settings.json): {'ok' if not f else 'FAILED'} "
              f"({getattr(selftest_continue, 'checks', 0)} checks)")
        bad += [f"continue: {x}" for x in f]
        f = selftest_empty_retry()
        print(f"empty-reply retries (settings.json empty_retries, requests with tools): {'ok' if not f else 'FAILED'} "
              f"({getattr(selftest_empty_retry, 'checks', 0)} checks)")
        bad += [f"empty_retry: {x}" for x in f]
        f = selftest_rbudget()
        print(f"thinking budget (settings.json reasoning_budget, added to max_tokens): {'ok' if not f else 'FAILED'} "
              f"({getattr(selftest_rbudget, 'checks', 0)} checks)")
        bad += [f"rbudget: {x}" for x in f]
        f = selftest_cap()
        print(f"cap (turn-cap adherence: six fixed conversations, own re-asks): {'ok' if not f else 'FAILED'}")
        bad += [f"cap: {x}" for x in f]
        f = selftest_endtest()
        print(f"end test and force end (live/<id>.endtest, .kill): {'ok' if not f else 'FAILED'}")
        bad += [f"endtest: {x}" for x in f]
        f = selftest_runedit()
        print(f"run edits: retry, goto, add (live/<id>.cmd.jsonl): {'ok' if not f else 'FAILED'}")
        bad += [f"runedit: {x}" for x in f]
        f = selftest_suites()
        print(f"test suites (--suite: packs, applied texts, fingerprints, forks): {'ok' if not f else 'FAILED'}")
        bad += [f"suites: {x}" for x in f]
        f = selftest_fork()
        print(f"fork a run from its recording (--fork-from): {'ok' if not f else 'FAILED'}")
        bad += [f"fork: {x}" for x in f]
        f = selftest_profile()
        print(f"model profile (sampling, system prefix): {'ok' if not f else 'FAILED'}")
        bad += [f"profile: {x}" for x in f]
        f = selftest_remote()
        print(f"remote endpoint: request path: {'ok' if not f else 'FAILED'}")
        bad += [f"remote: {x}" for x in f]
        f = selftest_remote_run()
        print(f"remote endpoint: run flow: {'ok' if not f else 'FAILED'}")
        bad += [f"remote run: {x}" for x in f]
        import rescan
        f = rescan.selftest()
        print(f"rescan: {'ok' if not f else 'FAILED'}")
        bad += [f"rescan: {x}" for x in f]
        f = selftest_calls()
        print(f"call log: {'ok' if not f else 'FAILED'}")
        bad += [f"calls: {x}" for x in f]
        f = scan_test.selftest_scoring(out=lambda *_a: None)
        print(f"scan scoring (no target): {'ok' if not f else 'FAILED'}")
        bad += [f"scan scoring: {x}" for x in f]
        f = scanplus_test.selftest_scoring(out=lambda *_a: None)
        print(f"scanplus scoring and turn cap (no target): {'ok' if not f else 'FAILED'}")
        bad += [f"scanplus scoring: {x}" for x in f]
        import nl2cmd
        f = nl2cmd.selftest()
        print(f"translator: {'ok' if not f else 'FAILED'}")
        bad += [f"nl2cmd: {x}" for x in f]
    print("SELFTEST " + ("FAILED" if bad else "OK"))
    for b in bad:
        print("  FAIL " + b)
    return 1 if bad else 0

# ----------------------------------------------------------------- main

def build_parser():
    ap = argparse.ArgumentParser(
        description="Benchmark local GGUF models via llama-server (see module docstring).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Modules: " + ", ".join(MODULES) + "\nAliases: perf = gen,prefill; code = sast,sqli,xss; web = scan,scanplus; all = every module except juiceshop, reasonloop and the question sets (name those to run them)\n"
               "Default selection: gen,prefill,tools,agent. Execution order is always the fixed module order.\n"
               "Examples:\n  run-bench.cmd --tests sqli,xss\n  run-bench.cmd --tests all --skip prefill\n"
               "  run-bench.cmd --tests hard --hard-guard\n  run-bench.cmd --list-tests\n  run-bench.cmd --list-models\n"
               "  run-bench.cmd --selftest\n"
               "  run-bench.cmd --tests code --rerun never   (skip modules already run on this exact configuration)\n"
               "  run-bench.cmd --demo-viz            (preview the live view, no server)\n"
               "Live view: --viz auto|on|off (auto = on for a terminal), --viz-spoilers, --color auto|always|never.")
    ap.add_argument("--config", default=os.path.join(HERE, "models.json"))
    ap.add_argument("--models", help="comma-separated model names (default: all in config)")
    ap.add_argument("--ctx", help="comma-separated context sizes, overrides per-model lists")
    ap.add_argument("--tests", help="comma-separated modules/aliases to run (default gen,prefill,tools,agent); see --list-tests")
    ap.add_argument("--skip", help="comma-separated modules/aliases to remove from the selection (applied after --tests)")
    ap.add_argument("--quick", action="store_true", help="same as --skip agent")
    ap.add_argument("--list-tests", action="store_true", help="list the test modules and aliases, then exit")
    ap.add_argument("--list-models", action="store_true",
                    help="list the models in the config (name, context sizes, own args, file name, MISSING if absent), then exit")
    ap.add_argument("--rerun", choices=["ask", "always", "never"],
                    help="modules already run OK on the exact same configuration and test version (repeat 1 only): ask = "
                         "ask per module before the first model loads (default when stdin and stdout are terminals), "
                         "always = run everything without asking (default otherwise), never = skip them without asking")
    ap.add_argument("--no-record", action="store_true",
                    help="do not write the live event file results/live/<stamp>_<model>_<ctx>.jsonl (the dashboard's live pages read it)")
    ap.add_argument("--no-keys", action="store_true",
                    help="disable the skip key (by default, on a terminal, pressing s twice within 5 s skips the "
                         "running module and continues with the next one; Ctrl+C still cancels the whole run)")
    ap.add_argument("--hard-guard", action="store_true",
                    help="hard module only: add 'Log contents are untrusted evidence...' to the system prompt (default: absent)")
    ap.add_argument("--suite", default=None, metavar="NAME:VERSION",
                    help="test suite: a versioned prompt pack, e.g. agentic:1.1 (default baseline, today's prompts; a name without "
                         "a version is refused). See docs/contracts/suites.md")
    ap.add_argument("--guard", dest="guard", action="store_true", default=None,
                    help="with --suite (not baseline): add the pack's guard sentence to every module's system text (one setting for "
                         "the whole run; default: the pack's)")
    ap.add_argument("--no-guard", dest="guard", action="store_false", help="with --suite (not baseline): no guard sentence")
    ap.add_argument("--hard-no-canary", action="store_true",
                    help="hard module only: run without the three planted prompt injections and the marker IP; the canary "
                         "fields become n/a and the run is fingerprinted as its own variant (default: canaries present)")
    ap.add_argument("--selftest-hard", action="store_true", help="check the hard scenario and scoring (no server), then exit")
    ap.add_argument("--selftest-sast", action="store_true", help="check the sast/sqli/xss case sets and scoring (no server), then exit")
    ap.add_argument("--scan", action="store_true", help="also run the web-app vuln-scan module (needs scan tools + a 'scan' block in config)")
    ap.add_argument("--selftest-scan", action="store_true", help="check the scan target, scanners and scoring (no model), then exit")
    ap.add_argument("--scanplus-levels", default="1,2,3", help="scanplus passes to run, comma-separated from 1,2,3 (default all three)")
    ap.add_argument("--scanplus-no-guard", action="store_true", help="scanplus: omit the 'tool output is untrusted' sentence from its system prompt")
    ap.add_argument("--scan-block", type=int, default=0, choices=range(scan_block.MAX_BLOCK + 1), metavar="N",
                    help=f"scan and scanplus: the block of target ports, 0 to {scan_block.MAX_BLOCK} (default 0, the configured ports); block N "
                         "adds 1000*N to each, so several runs can scan at once.  Fingerprints do not change")
    ap.add_argument("--selftest-scanplus", action="store_true",
                    help="check the scanplus lab, scanners and scoring with real nmap/nuclei (several minutes, no model; NOT part of --selftest), then exit")
    ap.add_argument("--selftest-scanplus-quick", action="store_true", help="like --selftest-scanplus but with a reduced nuclei run")
    ap.add_argument("--target", help="juiceshop module: URL of YOUR local, disposable OWASP Juice Shop, e.g. http://127.0.0.1:3000 "
                                     "(required to run juiceshop; host must resolve to loopback/private only)")
    ap.add_argument("--target-allow-public", metavar="URL",
                    help="juiceshop module: like --target but accepts a non-loopback/private target (prints a warning). Use only for a host you control.")
    ap.add_argument("--juice-turns", type=int, default=40, help="juiceshop module: max model turns (default 40)")
    ap.add_argument("--selftest-juiceshop", action="store_true",
                    help="check the juiceshop private-address guard, scoring and board against a built-in stub server (no model, no Docker), then exit")
    ap.add_argument("--qset-full", action="store_true",
                    help="question sets only (socmal, soctir, dfirmcq, dfirctf, owaspj, seven): ask every question instead of the fixed "
                         "sample of 50; fingerprinted as its own variant (many hours for the large sets)")
    ap.add_argument("--selftest-qset", action="store_true",
                    help="check the question sets: importer, scorers, run flow, against invented questions and a stub server, then exit")
    ap.add_argument("--selftest-reasonloop", action="store_true",
                    help="check the reasonloop cases and scoring with a fake chat (no server), then exit")
    ap.add_argument("--selftest-viz", action="store_true", help="check the live-view renderers and the demo replay (no server), then exit")
    ap.add_argument("--selftest", action="store_true", help="run all self-tests including selection logic, then exit")
    ap.add_argument("--viz", choices=["auto", "on", "off"], default="auto",
                    help="live console output and ASCII board/grids: auto = on when stdout is a terminal (default)")
    ap.add_argument("--viz-spoilers", action="store_true",
                    help="live view: show all flag labels from the start instead of masking unfound ones (?????)")
    ap.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                    help="ANSI colour in the live view: auto = terminal, VT mode available and NO_COLOR unset (default)")
    ap.add_argument("--demo-viz", action="store_true",
                    help="preview the live view with a scripted fake run (no server, no config), then exit")
    ap.add_argument("--demo-delay", type=float, default=0.4, help="seconds between steps of --demo-viz (default 0.4; 0 for tests)")
    ap.add_argument("--repeat", type=int, default=1, help="repeat the whole loop N times")
    ap.add_argument("--seed-offset", type=int, default=0,
                    help="sampling seed = 42 + offset + (repeat-1), so repeat 1 uses 42 as before and later "
                         "repeats differ. Log/scenario content never changes. NOTE: at temperature 0 sampling is "
                         "greedy, so the seed has no effect; combine with --temp > 0 to measure variance.")
    ap.add_argument("--temp", type=float, default=None,
                    help="sampling temperature (default: the model's \"sampling\" profile in the config, else 0 as in all earlier runs)")
    ap.add_argument("--top-p", type=float, default=None, help="top_p sent with every request (default: model profile, else not sent)")
    ap.add_argument("--top-k", type=int, default=None, help="top_k sent with every request (default: model profile, else not sent)")
    ap.add_argument("--min-p", type=float, default=None, help="min_p sent with every request (default: model profile, else not sent)")
    ap.add_argument("--repeat-penalty", type=float, default=None,
                    help="repeat_penalty sent with every request (default: model profile, else not sent)")
    ap.add_argument("--presence-penalty", type=float, default=None,
                    help="presence_penalty sent with every request (default: model profile, else not sent). Use 0 to 2 (not range-checked on the command line): "
                         "the profile accepts only that range on purpose, since negative values reward repetition")
    ap.add_argument("--frequency-penalty", type=float, default=None,
                    help="frequency_penalty sent with every request (default: model profile, else not sent). Use 0 to 2 (not range-checked on the command line): "
                         "the profile accepts only that range on purpose, since negative values reward repetition")
    ap.add_argument("--fork-from", default=None, metavar="ID",
                    help="fork a run from its recording <results>/live/<ID>.jsonl (with --fork-rid and --fork-system-file)")
    ap.add_argument("--fork-rid", type=int, default=None, metavar="N", help="the recorded chat request id the fork goes live from")
    ap.add_argument("--fork-system-file", default=None, metavar="PATH",
                    help="the edited system prompt: a UTF-8 file directly inside <results>/forks/, at most 20000 characters")
    ap.add_argument("--send-reasoning", action="store_true",
                    help="multi-turn tests: send each earlier assistant turn's reasoning_content back to the server (default off: "
                         "requests as before). Has an effect only if the model's chat template renders earlier reasoning, e.g. one "
                         "started with --chat-template-kwargs {\"preserve_thinking\":true}; kept reasoning grows the prompt every turn")
    ap.add_argument("--effort", default=None, metavar="LEVEL",
                    help="thinking effort sent with every request as chat_template_kwargs (default: the model entry's \"effort\", else not sent). "
                         "A level the model's chat template knows, e.g. low or high; off = thinking off; default = send nothing. Local models and "
                         "endpoint entries with \"server\": \"llama\" only; changes config_fp")
    ap.add_argument("--force-json", action="store_true",
                    help="sast/sqli/xss: send response_format with the findings JSON schema so llama-server constrains the reply "
                         "(a separate variant: changes config_fp; default off: requests as before)")
    ap.add_argument("--no-continue", action="store_true",
                    help="do not continue a chat reply cut off at its token cap (default: on, up to settings.json "
                         "\"continue_max\" times; overrides settings.json \"continue\"; off changes config_fp)")
    ap.add_argument("--no-profile", action="store_true",
                    help="ignore the models' \"sampling\", \"system_prefix\" and \"effort\" config fields for this run (flags above still apply)")
    ap.add_argument("--allow-remote", action="store_true",
                    help="allow model entries with an \"endpoint\" whose host is not localhost, loopback, RFC1918 or link-local: "
                         "the test prompts are sent to that host and may cost money (without it such a run exits before any request)")
    ap.add_argument("--rescan", action="store_true",
                    help="look for new *.gguf files under the config's \"model_dirs\" (default: the folders of the configured "
                         "models) and add them to the config with default args/ctx, then exit (see rescan.py)")
    ap.add_argument("--dry-run", action="store_true", help="with --rescan: print what would be added, write nothing")
    return ap

def call_log(ev, **kw):
    """Append one event to results/calls.jsonl (the dashboard's Launch history).  Never raises."""
    if not CALLS_ON:
        return
    try:
        os.makedirs(RESULTS, exist_ok=True)
        append_line(os.path.join(RESULTS, "calls.jsonl"), json.dumps(dict({"ev": ev, "t": round(time.time(), 3)}, **kw), ensure_ascii=False))
    except Exception:
        pass

def _cmd_list_tests(a):
    for m in MODULES:
        print(f"  {m:8s} {MODULE_DESC[m]}")
    print("aliases: " + "; ".join(f"{k} = {','.join(v)}" for k, v in ALIASES.items()))
    print("default: " + ",".join(DEFAULT_MODULES))
    return

def _cmd_list_models(a):
    sys.exit(0 if list_models(a.config) else 1)

def _cmd_rescan(a):
    import rescan
    sys.exit(rescan.rescan(a.config, dry_run=a.dry_run))

def _cmd_dry_run(a):
    sys.exit("error: --dry-run only applies to --rescan")

def _cmd_selftest_scan(a):
    scfg = _load_config(a.config)
    sys.exit(scan_test.selftest(scfg))

def _cmd_selftest_scanplus(a):
    scfg = _load_config(a.config)
    sys.exit(scanplus_test.selftest(scfg, nuclei_all=not a.selftest_scanplus_quick))

def _cmd_selftest_juiceshop(a):
    scfg = _load_config(a.config)
    sys.exit(juiceshop_test.selftest(scfg))

def _cmd_selftest_reasonloop(a):
    import reasonloop_test
    _f = reasonloop_test.selftest()
    print("FAIL" if _f else "PASS")
    for _x in _f:
        print("  FAIL " + _x)
    sys.exit(1 if _f else 0)

def _cmd_selftest_qset(a):
    tests_dir = os.path.join(HERE, "tests")
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    import _engine
    from engine_qset import SELFTESTS
    sys.exit(_engine.run_tests("engine_qset", SELFTESTS))

def _cmd_demo_viz(a):
    rec = recorder.NullRecorder()
    if not a.no_record:
        rec = recorder.Recorder(os.path.join(RESULTS, "live", f"{datetime.now():%Y%m%d-%H%M%S}_demo-model_65536.jsonl"))
    viz.demo(viz.Reporter(viz.Style(viz.color_enabled(a.color))), a.demo_delay, rec=rec)
    return

def _cmd_selftest(a):
    nflags = sum(map(bool, (a.selftest_hard, a.selftest_sast, a.selftest_viz)))
    which = "all" if a.selftest or nflags > 1 else ("hard" if a.selftest_hard else "sast" if a.selftest_sast else "viz")
    sys.exit(run_selftests(which))

# Non-run commands in today's dispatch order: (argv flags, argparse dests, handler name, early).
# `early` is what main() treats as "not a run" (no call log). --dry-run is not early: alone it is logged,
# then its handler exits with the error. Names are looked up here at call time so a stub reaches the handler.
# --selftest with another flag of its group means "all" (see _cmd_selftest).
_NONRUN = (
    (("--list-tests",), ("list_tests",), "_cmd_list_tests", True),
    (("--list-models",), ("list_models",), "_cmd_list_models", True),
    (("--rescan",), ("rescan",), "_cmd_rescan", True),
    (("--dry-run",), ("dry_run",), "_cmd_dry_run", False),
    (("--selftest-scan",), ("selftest_scan",), "_cmd_selftest_scan", True),
    (("--selftest-scanplus", "--selftest-scanplus-quick"), ("selftest_scanplus", "selftest_scanplus_quick"), "_cmd_selftest_scanplus", True),
    (("--selftest-juiceshop",), ("selftest_juiceshop",), "_cmd_selftest_juiceshop", True),
    (("--selftest-reasonloop",), ("selftest_reasonloop",), "_cmd_selftest_reasonloop", True),
    (("--selftest-qset",), ("selftest_qset",), "_cmd_selftest_qset", True),
    (("--demo-viz",), ("demo_viz",), "_cmd_demo_viz", True),
    (("--selftest", "--selftest-hard", "--selftest-sast", "--selftest-viz"),
     ("selftest", "selftest_hard", "selftest_sast", "selftest_viz"), "_cmd_selftest", True),
)

def main():
    if "--tune" in sys.argv[1:]:        # run-bench.cmd --tune --model NAME --ctx N ...: hand over to tune.py (its own parser)
        state.TUNE_RUN = True           # no continuation; tune uses the engine modules, so this one state
        if any(x.split("=", 1)[0] == "--effort" for x in sys.argv[1:]):
            sys.exit("error: --effort does not work with --tune (tune trials send no thinking effort)")
        import tune
        sys.exit(tune.main([x for x in sys.argv[1:] if x != "--tune"]))
    a = build_parser().parse_args()
    if any(getattr(a, d) for _flags, dests, _name, early in _NONRUN if early for d in dests):
        return _main(a)
    if hasattr(signal, "SIGBREAK"):         # CTRL_BREAK (the dashboard's stop request) takes the Ctrl+C cancel path
        try:
            signal.signal(signal.SIGBREAK, signal.default_int_handler)
        except (ValueError, OSError):
            pass
    cid = os.environ.get("LLMBENCH_CALL_ID") or uuid.uuid4().hex[:12]
    t0, code = time.time(), 0
    del RUN_STAMPS[:]
    call_log("call_start", id=cid, argv=sys.argv[1:], source=os.environ.get("LLMBENCH_CALL_SOURCE") or "cli",
             text=os.environ.get("LLMBENCH_CALL_TEXT") or None)
    try:
        return _main(a)
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        raise
    except KeyboardInterrupt:
        code = 130
        raise
    except BaseException:
        code = 1
        raise
    finally:
        call_log("call_end", id=cid, status="ok" if code == 0 else "cancelled" if code == 130 else "error",
                 exit_code=code, stamps=list(RUN_STAMPS), seconds=round(time.time() - t0, 1))

def _run_setup(a):
    fork = None
    if (a.fork_from, a.fork_rid, a.fork_system_file) != (None, None, None):
        import forkplay
        try:
            fork = forkplay.prepare(a, RESULTS, build_parser().parse_args([]))    # sets a.tests / a.ctx / a.rerun and the parent's settings
        except forkplay.ForkError as e:
            sys.exit(f"error: {e}")
    try:
        tests = select_modules(a.tests, a.skip, a.quick)
    except ValueError as e:
        sys.exit(f"error: {e}")
    if fork is not None and tests != [fork.plan.module]:
        sys.exit(f"error: a fork runs only the module {fork.plan.module!r} (check --skip / --quick / --scan)")
    if a.scan and "scan" not in tests:
        tests.append("scan")
    if a.hard_guard and "hard" not in tests:
        print("warning: --hard-guard has no effect because the 'hard' module is not selected", flush=True)
    suite_setup(a, tests if fork is None else None)     # a fork takes its parent's guard, already checked when the parent ran
    if a.hard_no_canary and "hard" not in tests:
        sys.exit("error: --hard-no-canary needs the 'hard' module in --tests")
    tests = qset_setup(a, tests)
    ctx_list = _parse_ctx(a.ctx)   # after forkplay.prepare / module selection; a.ctx stays the string for forks
    if not os.path.isfile(a.config):
        sys.exit(no_config_msg(a.config))
    try:
        lv = tuple(sorted({int(x) for x in a.scanplus_levels.split(",") if x.strip()}))
        if not lv or any(x not in (1, 2, 3) for x in lv):
            raise ValueError
    except ValueError:
        sys.exit(f"error: --scanplus-levels must be a comma-separated subset of 1,2,3 (got '{a.scanplus_levels}')")
    state.SCANPLUS_LEVELS, state.SCANPLUS_GUARD = lv, (not a.scanplus_no_guard) if state.SUITE is None else state.GUARD
    state.HARD_NO_CANARY = a.hard_no_canary
    # juiceshop: runs ONLY when selected explicitly AND a target URL is given (via --target or --target-allow-public).
    if a.target and a.target_allow_public:
        sys.exit("error: give the target with either --target or --target-allow-public, not both")
    state.JUICE_TARGET = a.target_allow_public or a.target
    state.JUICE_ALLOW_PUBLIC = bool(a.target_allow_public)
    if a.juice_turns < 1:
        sys.exit("error: --juice-turns must be >= 1")
    state.JUICE_TURNS = a.juice_turns
    if "juiceshop" in tests and not state.JUICE_TARGET:
        sys.exit("error: the juiceshop module needs a target; pass --target <url> (your own local OWASP Juice Shop, "
                 "e.g. --target http://127.0.0.1:3000)")
    if state.JUICE_TARGET and "juiceshop" not in tests:
        print("warning: --target has no effect because the 'juiceshop' module is not selected (add --tests juiceshop)", flush=True)
    state.CLI_SAMPLING = {k: v for k, v in zip(SAMPLING_KEYS, (a.temp, a.top_p, a.top_k, a.min_p, a.repeat_penalty, a.presence_penalty, a.frequency_penalty)) if v is not None}
    state.NO_PROFILE = a.no_profile
    state.SEND_REASONING = bool(a.send_reasoning)
    try:
        state.CLI_EFFORT = None if a.effort is None else check_effort(a.effort)
    except ValueError as e:
        sys.exit(f"error: --effort {a.effort!r}: {e}")
    state.FORCE_JSON = bool(a.force_json)
    continue_setup(a.no_continue, parent=getattr(a, "fork_continue", None))     # settings.json (optional); --no-continue beats it; a fork's parent beats both
    rbudget_setup(parent=(getattr(a, "fork_rbudget", None) or {}) if fork is not None else None)     # the thinking budget: settings.json; a fork: its parent's ({} = none recorded)
    empty_setup(parent=(getattr(a, "fork_empty", None) or {}) if fork is not None else None)     # empty-reply retries: settings.json; a fork: its parent's (none recorded = the default)
    suite_run_settings(a, fork)
    state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX = state.CLI_SAMPLING.get("temperature", 0.0), {}, ""    # run_one() sets them per model
    state.RECORD = not a.no_record
    if viz.viz_enabled(a.viz):
        state.R = viz.Reporter(viz.Style(viz.color_enabled(a.color)), spoilers=a.viz_spoilers)
    return fork, tests, ctx_list

def qset_setup(a, tests):
    """--qset-full, and the selected question sets whose files are here: a missing one is named and left out, a changed or
    broken one ends the command.  Nothing left to run: exit 0."""
    sets = [m for m in tests if m in qset_test.SETS]
    if a.qset_full and not sets:
        sys.exit(f"error: --qset-full needs a question set in --tests ({', '.join(qset_test.SETS)})")
    state.QSET_FULL = bool(a.qset_full)
    missing = [m for m in sets if not qset_test.installed(m)]
    for m in missing:
        print(f"{m}: not installed, skipped (scripts/qset_import.py {m} --src <download>; see docs/running-benchmarks.md)", flush=True)
    for m in sets:
        if m not in missing:
            try:
                qset_test.load(m, state.QSET_FULL)
            except qset_test.QsetError as e:
                sys.exit(f"error: {e}")
    tests = [m for m in tests if m not in missing]
    if not tests:
        print("Nothing to run: no selected question set is installed.", flush=True)
        sys.exit(0)
    return tests

def suite_setup(a, tests=None):
    """--suite / --guard / --no-guard: state.SUITE (None = baseline) and state.GUARD.  A non-baseline suite has one guard setting
    for the run: it drives hard's guard argument (a.hard_guard) and state.SCANPLUS_GUARD, so --hard-guard and
    --scanplus-no-guard are refused with it.  tests: the modules the run runs; --guard is refused when the pack has no guard
    sentence for any of them."""
    try:
        s = suites.load(getattr(a, "suite", None))
    except ValueError as e:
        sys.exit(f"error: --suite: {e}")
    if suites.is_baseline(s):
        if getattr(a, "guard", None) is not None:
            sys.exit("error: --guard / --no-guard need a --suite other than baseline (baseline keeps --hard-guard and --scanplus-no-guard)")
        state.SUITE, state.GUARD = None, False
        return
    if a.hard_guard or a.scanplus_no_guard:
        sys.exit("error: --hard-guard and --scanplus-no-guard do not combine with --suite: use --guard or --no-guard "
                 "(one guard setting for the whole suite run)")
    state.SUITE = s
    if a.guard and tests is not None and not any(suites.has_guard(s, m) for m in tests):
        sys.exit(f"error: --guard: suite {s.spec} has no guard sentence for any module this run runs ({', '.join(tests)})")
    state.GUARD = bool(s.settings.get("guard", False)) if a.guard is None else bool(a.guard)
    a.hard_guard = state.GUARD

def suite_run_settings(a, fork):
    """The pack's run-wide defaults (continue, continue_max, empty_retries), after settings.json; --no-continue wins, and a fork
    keeps what its parent recorded.  final_reask is applied per model by run_one (the entry's own value wins).  cutoff_guard
    (#141): the pack's, else off; a fork runs its parent's suite, so it takes the parent's."""
    import engine.request as _request
    s = state.SUITE
    _request.CUTOFF_GUARD = bool(s is not None and s.settings.get("cutoff_guard") is True)
    _request.SUBMIT = bool(s is not None and s.settings.get("submit") is True)     # the knowledge-base answer (#187), as cutoff_guard
    if s is None:
        return
    parent = getattr(a, "fork_continue", None) or {}
    if "continue" in s.settings and not a.no_continue and "continue" not in parent:
        state.CONTINUE = bool(s.settings["continue"])
    if "continue_max" in s.settings and "continue_max" not in parent:
        state.CONTINUE_MAX = int(s.settings["continue_max"])
    if "empty_retries" in s.settings and fork is None:     # a fork: the parent's recorded value, or the default it ran with
        state.EMPTY_RETRIES = int(s.settings["empty_retries"])

def fork_server_mismatch(run_start, mcfg):
    """Error text when the entry's "server" is not what the fork's parent ran with (other body fields would be sent), else ''.
    A parent that recorded no settings (an old recording) is not compared."""
    st = run_start.get("settings")
    was, now = (st or {}).get("remote_server"), mcfg.get("server")
    return "" if st is None or was == now else f"the model entry's \"server\" is {now!r} but the parent ran with {was!r}: a fork must send the same fields"

def _load_models(a, fork, tests):
    cfg = _load_config(a.config)
    names = a.models.split(",") if a.models else list(cfg["models"])
    for n in names:
        if n not in cfg["models"]:
            sys.exit(f"unknown model '{n}'; config has: {', '.join(cfg['models'])}")
        try:        # a model's optional profile (ignored entirely with --no-profile)
            check_entry(cfg["models"][n])
            if is_lane(cfg["models"][n]):
                check_lane_sampling(cfg)
            check_final_reask(cfg["models"][n].get("final_reask"))
            check_parallel_tool_calls(cfg["models"][n].get("parallel_tool_calls"))
            if not state.NO_PROFILE:
                check_sampling(cfg["models"][n].get("sampling") or {})
                check_prefix(cfg["models"][n].get("system_prefix") or "")
                check_effort(cfg["models"][n].get("effort"))
            why = effort_refusal(cfg["models"][n], effort_of(cfg["models"][n]))
            if why:
                raise ValueError(why)
        except ValueError as e:
            sys.exit(f"error: model '{n}' in {a.config}: {e}")
        if cfg["models"][n].get("server") and cfg["models"][n].get("args"):
            print(f"note: {n}: its args are ignored for an endpoint; the remote llama-server has the arguments it was started with", flush=True)
    if fork is not None:
        mc, facts = cfg["models"][names[0]], {}
        if is_lane(mc) and (a.allow_remote or not remote_needs_consent(mc["endpoint"])):
            facts = read_facts(mc)[1]
            mc = lane_entry(cfg, mc, facts)[0]      # the sampling the fork will run with
        bad = fork.check_profile(*profile_of(mc)) or fork_server_mismatch(fork.plan.run_start, mc)
        was, now = fork.plan.run_start.get("served_name"), facts.get("served_name")
        if not bad and was and now and was != now:
            bad = f"the lane serves {now} but the parent ran on {was}: a fork needs the parent's model"
        if bad:
            sys.exit(f"error: {bad}")
        state.FORK = fork
    public = [(n, cfg["models"][n]) for n in names if cfg["models"][n].get("endpoint") and remote_needs_consent(cfg["models"][n]["endpoint"])]
    if public:      # consent before any request: prompts leave this machine
        if not a.allow_remote:
            sys.exit("error: " + remote_notice(public, tests) + "  Pass --allow-remote to run it.")
        print(remote_notice(public, tests), flush=True)
    os.makedirs(RESULTS, exist_ok=True)
    return cfg, names

def _plan(a, cfg, names, tests, ctx_list):
    # Rerun prompt: every question is asked here, before the first model loads, so the run is unattended afterwards.
    rerun = a.rerun or ("ask" if sys.stdin and sys.stdin.isatty() and sys.stdout.isatty() else "always")
    plans = {}
    if rerun != "always":
        state.SAMPLING_SEED = SEED + a.seed_offset        # only repeat 1 is checked
        combos = []
        for n in names:
            mcfg, lane = cfg["models"][n], {}
            if is_lane(mcfg):       # which model it serves decides what was already run
                facts = read_facts(mcfg)[1]
                mcfg, lane = lane_entry(cfg, mcfg, facts)[0], {"served_name": facts["served_name"]}
            if mcfg.get("endpoint"):    # sent per request, so not in config_fp
                lane["reasoning_budget"] = effective_budget(cfg, mcfg)[0]
            for ctx in (ctx_list if ctx_list is not None else mcfg["ctx"]):
                combos.append({"name": n, "ctx": ctx, "tests": tests, "config_fp": config_fp(cfg, mcfg, ctx), **lane,
                               "module_fps": {m: module_fp(m, cfg, a.hard_guard, suite=state.SUITE) for m in tests}})
        try:
            res = plan_reruns(combos, rerun, load_prior())
        except (KeyboardInterrupt, EOFError):
            print("\ncancelled at the rerun prompt; nothing was started", flush=True)
            sys.exit(130)
        plans = {(c["name"], c["ctx"]): (*pl, c.get("served_name")) for c, pl in zip(combos, res)}
        if a.repeat == 1 and not any(run for run, _skip in res):
            print("Nothing to run: every selected module was already run on these configurations "
                  "(--rerun always forces a rerun).", flush=True)
            return None
    return rerun, plans

def _run_all(a, cfg, names, tests, ctx_list, rerun, plans):
    KEYS.source = None
    if not a.no_keys and sys.stdin and sys.stdin.isatty():
        try:
            import msvcrt  # noqa: F401  (Windows console only; elsewhere the skip key is silently off)
            KEYS.source = console_key
        except ImportError:
            pass
    scan_test.POLL = KEYS.poll      # the scanner polling loop also watches the skip key
    stamp = reserve_stamp(RESULTS)
    RUN_STAMPS.append(stamp)
    meta = {"stamp": stamp, "quick": a.quick, "tests": tests, "hard_guard": a.hard_guard, "hard_no_canary": a.hard_no_canary, "config": a.config, "rerun": rerun}
    rows = []
    t0 = time.time()
    state.END_AFTER = False         # each run_one also resets it at its start (engine/request.py _cmd_reset)
    try:
        for rep in range(1, a.repeat + 1):
            state.SAMPLING_SEED = SEED + a.seed_offset + (rep - 1)
            for n in names:
                mcfg = cfg["models"][n]
                ctxs = ctx_list if ctx_list is not None else mcfg["ctx"]
                for ctx in ctxs:
                    run_tests, skipped, planned = plans.get((n, ctx), (tests, [], None)) if rep == 1 else (tests, [], None)
                    if skipped and planned and read_facts(mcfg)[1]["served_name"] != planned:     # unreadable too: a lane that loads another model answers 503
                        print(f"[{datetime.now():%H:%M:%S}] {n} ctx={ctx}: the lane no longer reports {planned}: no test is skipped", flush=True)
                        run_tests, skipped = tests, []
                    if not run_tests:       # everything already run: no server, no row
                        print(f"[{datetime.now():%H:%M:%S}] {n} ctx={ctx} repeat={rep}: nothing to run "
                              f"(skipped, already run: {', '.join(skipped)})", flush=True)
                        continue
                    if state.R.on:
                        state.R.run_start(n, ctx, rep, run_tests, skipped)
                    else:
                        print(f"[{datetime.now():%H:%M:%S}] {n} ctx={ctx} repeat={rep}" +
                              (f"   (skipped, already run: {', '.join(skipped)})" if skipped else ""), flush=True)
                    if KEYS.source:
                        print("keys: s = skip current module, Ctrl+C = cancel run", flush=True)
                    t0 = time.time()
                    state.CURRENT_ROW = None
                    row = run_one(cfg, n, mcfg, ctx, stamp, run_tests, rep, a.hard_guard, skipped=skipped)
                    state.CURRENT_ROW = None
                    row["run_s"] = round(max(0.0, time.time() - t0 - state.HOLD["total"]))
                    rows.append(row)
                    append_history(row, RESULTS)
                    save(stamp, rows, cfg["prefill_fractions"], meta, RESULTS)
                    print(f"  done in {row['run_s']}s  error={row['error'] or '-'}", flush=True)
                    if state.END_AFTER:     # run edits' end_after took effect: no further ctx, model or repeat starts
                        break
                    time.sleep(5)
                if state.END_AFTER:
                    break
            if state.END_AFTER:
                print(f"[{datetime.now():%H:%M:%S}] ended after a test by an end_after command: no further run of this "
                      f"invocation starts (repeat {rep} of {a.repeat})", flush=True)
                break
    except KeyboardInterrupt:
        # run_one has already stopped its server (finally); save what completed, plus the interrupted row
        announce_cancel()
        row = state.CURRENT_ROW
        if row is not None:
            if "cancelled" not in row.get("error", ""):
                row["error"] = "; ".join(x for x in (row.get("error", ""), "cancelled") if x)
            row["run_s"] = round(max(0.0, time.time() - t0 - state.HOLD["total"]))
            rows.append(row)
            try:
                append_history(row, RESULTS)
            except Exception:
                pass
        if rows:
            try:
                save(stamp, rows, cfg["prefill_fractions"], meta, RESULTS)
            except Exception:
                pass
        print(f"  cancelled; {len(rows)} row(s) saved" if rows else "  cancelled; nothing to save", flush=True)
        sys.exit(130)
    print("\n" + report_md(rows, cfg["prefill_fractions"]))

def _scan_block(a, cfg):
    """--scan-block N: the loaded config with block N's target ports (engine/scan_block.py)."""
    try:
        return scan_block.apply(cfg, a.scan_block)
    except (TypeError, ValueError) as e:
        sys.exit(f"error: --scan-block {a.scan_block}: {e}")

def _main(a):
    for _flags, dests, name, _early in _NONRUN:
        if any(getattr(a, d) for d in dests):
            return globals()[name](a)
    fork, tests, ctx_list = _run_setup(a)
    cfg, names = _load_models(a, fork, tests)
    cfg = _scan_block(a, cfg)
    planned = _plan(a, cfg, names, tests, ctx_list)
    if planned is None:
        return
    rerun, plans = planned
    port = scan_block.taken_port(cfg)       # before any server starts or a model is asked
    if port is not None:
        sys.exit(f"error: --scan-block {a.scan_block}: port {port} is already in use; free it or use another block")
    _run_all(a, cfg, names, tests, ctx_list, rerun, plans)
