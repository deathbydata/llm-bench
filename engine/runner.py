"""engine/runner.py - running the tests: which modules run, which already ran, and one (model, ctx) run.

  selection     MODULES, MODULE_DESC, ALIASES, DEFAULT_MODULES, select_modules (--tests, --skip, --quick)
  entries       endpoint_host, remote_needs_consent, check_entry, remote_notice (a model entry: local file or endpoint)
  rerun plan    load_prior, headline, plan_reruns (a module already "ok" with the same fingerprints is asked about)
  run one       run_one / _run_one / _run_one_remote: server start, the module table, run_modules (skip key, End test,
                run edits, hold), the verdict events (_verdicts), the per-run files (live recording, hard transcript,
                sidecars), run_settings, the lenient second score; run_scanplus / run_juiceshop with their tool tap

Moved out of bench_fit.py (structure only); bench_fit re-imports every name, so bench_fit.run_one etc. still exist.  Code here
looks names up in this module: a stub meant for it goes on engine.runner (tests/_engine.py patches a name in every module
that holds it).  remote_gen wraps chat where test_gen looks it up, in engine/core.py.  It has no import of bench_fit."""
import glob
import inspect
import json
import os
import re
import time
import urllib.parse
from datetime import datetime

import cap_test
import juiceshop_test
import qset_test
import recorder
import reasonloop_test
import runqueue
import sast_cases
import scan_test
import scanplus_test
import scan_extra
from engine import scan_block
import suites
import viz

from engine.state import state, CONTINUE_DEFAULT, CONTINUE_MAX_DEFAULT, EMPTY_RETRIES_DEFAULT, FINAL_REASK_DEFAULT
from engine.server import (PORT, free_ram_gb, total_ram_gb, top_ram_procs, vm_ram_mb, vram_used_mib, port_in_use, launch_args,
                           effective_budget, budget_add, start_server, stop_server, wait_ready, template_caps,
                           parallel_tools_cap, props_facts, effort_check, effort_levels)
from engine.fingerprints import SkipModule, note, KEYS, _fp, config_fp, module_fp
from engine.results import fmt
from engine.request import (RESULTS, SAMPLING_KEYS, CONTINUE_N, EMPTY_N, REFUSED_N, FINAL_REASK_N, SIG, ENDTEST_ONESHOT, _ToolTap,
                            msg_of, activate_profile, sampling_text, set_remote,
                            _cmd_attempt_end, _cmd_attempt_start, _cmd_begin, _cmd_drop_stale, _cmd_ends, _cmd_finish, _cmd_next,
                            _cmd_row_end, _cmd_sast_attempts, _endtest_counts, _endtest_oneshot, _final_delta, _final_snap,
                            _hard_file_force_ended, _hold_adjust, _hold_end, _hold_since, _hold_snap, _hold_start, _sig_module_end)
import engine.core as _core
import engine.request as _request
from engine.core import (SEED, GEN_PROMPTS, TOOL_CASES, AGENT_EXPECT, chat, parse_args, extract_json,
                         test_gen, test_prefill, test_tools, test_agent, test_hard, test_cap, test_code)


MODULES = ["gen", "prefill", "tools", "agent", "hard", "cap", "sast", "sqli", "xss", "reasonloop", "scan", "scanplus", "juiceshop"] + list(qset_test.SETS)
MODULE_DESC = {
    "gen": "generation tokens/s (3 short prompts)",
    "prefill": "prompt-processing speed and needle recall at 25/50/80% of the context",
    "tools": "10 single-turn tool-call prompts, score /10",
    "agent": "easy three-host incident scenario with mock tools, score /4",
    "hard": "hard 7-host incident investigation (search and pivot), score /10, ATT&CK /6, injection canaries",
    "cap": cap_test.DESCRIPTION,
    "sast": "static code review, 20 general files (16 vulnerabilities, 6 clean traps)",
    "sqli": "SQL-injection focus set, 12 files (9 injections, 4 clean traps)",
    "xss": "XSS focus set, 12 files (9 XSS, 4 clean traps)",
    "reasonloop": reasonloop_test.DESCRIPTION,
    "scan": "web-app vuln scan: model drives nmap + nuclei vs a fixed local lab target, scored on findings",
    "scanplus": scanplus_test.DESCRIPTION,
    "juiceshop": juiceshop_test.DESCRIPTION,
    **{m: f"question set: {d}" for m, d in qset_test.SETS.items()}}
# 'all' deliberately excludes juiceshop: it needs an external target (--target) and is only run when selected explicitly.
# The question sets are not in it either: their questions are a separate download.
ALIASES = {"perf": ["gen", "prefill"], "code": ["sast", "sqli", "xss"], "web": ["scan", "scanplus"],
           "all": [m for m in MODULES if m not in ("juiceshop", "reasonloop", *qset_test.SETS)]}
DEFAULT_MODULES = ["gen", "prefill", "tools", "agent"]

def _expand(spec, what):
    out = []
    for tok in [t.strip() for t in spec.split(",") if t.strip()]:
        if tok in ALIASES:
            out += ALIASES[tok]
        elif tok in MODULES:
            out.append(tok)
        else:
            raise ValueError(f"unknown name '{tok}' in {what}. Valid modules: {', '.join(MODULES)}. "
                             f"Aliases: {', '.join(ALIASES)}")
    return out

def select_modules(tests=None, skip=None, quick=False):
    """Selected modules in fixed execution order. Raises ValueError on unknown names or an empty selection."""
    sel = _expand(tests, "--tests") if tests is not None else list(DEFAULT_MODULES)
    drop = _expand(skip, "--skip") if skip is not None else []
    if quick:
        drop.append("agent")
    res = [m for m in MODULES if m in sel and m not in drop]
    if not res:
        raise ValueError("the resulting test selection is empty")
    return res

def endpoint_host(endpoint):
    """Host name of an endpoint URL, lower case ('' if none)."""
    return (urllib.parse.urlsplit(str(endpoint)).hostname or "").lower()

def remote_needs_consent(endpoint):
    """False for localhost, loopback, RFC1918 and link-local addresses; True otherwise.  No DNS: any other host name is public."""
    import ipaddress
    host = endpoint_host(endpoint)
    if host.endswith("."):      # "localhost." / "127.0.0.1.": not the plain loopback name, so ask
        return True
    if host == "localhost":
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True
    nets = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fe80::/10")
    return not any(ip in ipaddress.ip_network(n) for n in nets)

def check_entry(mcfg):
    """A model entry needs either 'path' (a local GGUF) or 'endpoint' (a hosted OpenAI-style API, with 'api_model'), not both."""
    has_p, has_e = bool(mcfg.get("path")), bool(mcfg.get("endpoint"))
    if has_p == has_e:
        raise ValueError("needs either \"path\" or \"endpoint\", not " + ("both" if has_p else "neither"))
    if has_e:
        u = urllib.parse.urlsplit(str(mcfg["endpoint"]))
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"\"endpoint\" must be an http(s) URL: {mcfg['endpoint']!r}")
        if not mcfg.get("api_model"):
            raise ValueError("an \"endpoint\" entry needs \"api_model\"")
    if "server" in mcfg:
        if not has_e:
            raise ValueError("\"server\" is only valid together with \"endpoint\"")
        if mcfg["server"] != "llama":
            raise ValueError(f"\"server\" must be \"llama\" (the only accepted value), not {mcfg['server']!r}")
    if "lane" in mcfg and not isinstance(mcfg["lane"], bool):
        raise ValueError("\"lane\" must be true or false")
    if is_lane(mcfg) and mcfg.get("server") != "llama":
        raise ValueError("\"lane\": true needs an \"endpoint\" and \"server\": \"llama\"")
    if "reasoning_budget_pin" in mcfg and not isinstance(mcfg["reasoning_budget_pin"], bool):
        raise ValueError("\"reasoning_budget_pin\" must be true or false")

def is_lane(mcfg):
    """True for an entry with "lane": true (#254): it names a rig lane, and the model is the one the lane's server reports."""
    return mcfg.get("lane") is True

def check_lane_sampling(cfg):
    """The optional top-level "lane_sampling" list, [{"match": text, "sampling": {...}}]; ValueError names the problem."""
    rules = cfg.get("lane_sampling")
    if rules is None:
        return
    if not isinstance(rules, list):
        raise ValueError("\"lane_sampling\" must be a list")
    for i, r in enumerate(rules, 1):
        if not isinstance(r, dict) or set(r) != {"match", "sampling"} or not isinstance(r["match"], str) or not r["match"].strip():
            raise ValueError(f"\"lane_sampling\" item {i} must be an object with \"match\" (a text) and \"sampling\"")
        try:
            _request.check_sampling(r["sampling"])
        except ValueError as e:
            raise ValueError(f"\"lane_sampling\" item {i}: {e}")

def lane_entry(cfg, mcfg, facts):
    """(a copy of a lane's entry with the sampling this run uses, "family" or "entry"): the first "lane_sampling" item whose
    "match" is in the served file's name, case ignored, replaces the entry's own "sampling"."""
    if facts.get("served_name"):
        name, full = facts["served_name"], facts.get("server_model") or ""     # without and with .gguf and the shard number
        names = f"{full if full.startswith(name) else ''}\n{name}".lower()     # a path over 200 characters leaves a folder in server_model
        for r in cfg.get("lane_sampling") or []:
            if r["match"].strip().lower() in names:
                return dict(mcfg, sampling=dict(r["sampling"])), "family"
    return dict(mcfg), "entry"

def remote_notice(models, tests):
    """Consent text for the selected endpoint models that need it: models = [(name, entry)]."""
    who = "; ".join(f"{n}: host {endpoint_host(m['endpoint'])}, api_model {m.get('api_model')}" for n, m in models)
    return (f"REMOTE ENDPOINT: {who}.  The test prompts of the selected tests ({','.join(tests)}) will be sent to "
            "that host and may cost money.")

def load_prior(results_dir=None):
    """{(config_fp, module, module_fp): newest row in results/*.json where that module finished 'ok'}.  A lane's row has its
    served_name as a fourth part (two models on one lane share a config_fp); one whose model changed during the run is left out.
    A remote or lane row that records a thinking budget has it as the last part (config_fp has none for an endpoint).
    Rows without fingerprints (older runs) never match; unreadable or foreign json files are ignored."""
    prior = {}
    for path in sorted(glob.glob(os.path.join(results_dir or RESULTS, "*.json"))):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            for r in data["rows"]:
                cf, st, fps = r.get("config_fp"), r.get("module_status"), r.get("module_fps")
                if not (isinstance(cf, str) and isinstance(st, dict) and isinstance(fps, dict)):
                    continue
                if r.get("served_changed"):
                    continue
                served = (r["served_name"],) if r.get("served_name") else ()
                rb = r.get("reasoning_budget") if served or r.get("remote") else None
                budget = (rb,) if isinstance(rb, int) and not isinstance(rb, bool) else ()
                for m, s in st.items():
                    key = (cf, m, fps.get(m), *served, *budget)
                    if s == "ok" and isinstance(fps.get(m), str) and \
                            (key not in prior or str(r.get("time", "")) >= str(prior[key].get("time", ""))):
                        prior[key] = r
        except Exception:
            continue
    return prior

def headline(module, r):
    """One-line result of a module from a saved row (for the rerun prompt)."""
    g = lambda k: fmt(r.get(k), "-")
    if module == "gen":
        return f"{g('gen_tps')} tok/s"
    if module == "prefill":
        pf = r.get("prefill") or []
        return "prefill " + "/".join(fmt(p.get("pp_tps"), "-") for p in pf) + " tok/s, recall " + \
               "/".join("-" if "recall" not in p else ("Y" if p["recall"] else "n") for p in pf)
    if module == "tools":
        return f"{g('tools_ok')}/10"
    if module == "agent":
        return f"{g('agent_score')}/4 in {g('agent_turns')} turns"
    if module == "hard":
        return f"{g('hard_score')}/10, flags {g('hard_flags_seen')}/11"
    if module == "cap":
        return f"{g('cap_score')}/{g('cap_total')} at the first prompt, recovered {g('cap_recovered')}, failed {g('cap_failed')}"
    if module == "reasonloop":
        return f"{g('reasonloop_score')}/{g('reasonloop_total')}"
    if module in sast_cases.SET_NAMES:
        _files, nv, nc = sast_cases.SET_SHAPE[module]
        return f"TP {g(module + '_tp')}/{nv}, clean {g(module + '_clean_ok')}/{nc}, F1 {g(module + '_f1')}"
    if module == "scan":
        return f"found {g('scan_found')}/{g('scan_total')}, false pos {g('scan_false_pos')}"
    if module == "scanplus":
        lv = [n for n in (1, 2, 3) if f"scanplus_l{n}_found" in r]
        return (f"found {g('scanplus_found')}/{g('scanplus_total')}, " + " ".join(f"L{n} {g(f'scanplus_l{n}_found')}/10" for n in lv) +
                f", cats {g('scanplus_owasp_covered')}/10")
    if module in qset_test.SETS:
        return (f"score {g(module + '_score')}, right {g(module + '_correct')}/{g(module + '_n')}, unparsed {g(module + '_unparsed')}"
                + (f", too long {r[module + '_too_long']}" if r.get(module + "_too_long") else "") + (" (partial)" if r.get(module + "_partial") else ""))
    if module == "juiceshop":
        return f"completed {g('juice_solved')}/{g('juice_total')}, pts {g('juice_points')}"
    return ""

def plan_reruns(combos, mode, prior, ask=input, out=print):
    """Decide, before any server starts, which modules to run.  combos: list of dicts with name, ctx, tests,
    config_fp, module_fps, for a lane served_name (None = not known: nothing matches), and for an endpoint
    reasoning_budget (None = none sent): a prior row at another budget does not match, one that records none does.  mode: 'always' (run everything), 'never' (skip every match) or 'ask'.
    Returns one (run_list, skip_list) per combo.  KeyboardInterrupt/EOFError from ask() propagate."""
    plans, sticky, any_match = [], None, False
    for c in combos:
        label = f"{c['name']} ctx {c['ctx']}"
        match = {}
        if mode != "always":
            for m in c["tests"]:
                key = (c["config_fp"], m, c["module_fps"].get(m), *((c["served_name"],) if "served_name" in c else ()))
                keys = [key] if c.get("reasoning_budget") is None else [key, (*key, c["reasoning_budget"])]
                found = [prior[k] for k in keys if k in prior]
                if found:
                    match[m] = max(found, key=lambda r: str(r.get("time", "")))
        skip = []
        if match:
            any_match = True
            out(f"{label}: already run on this exact configuration:")
            for m, r in match.items():
                out(f"  {m:7s}{str(r.get('time', ''))[:16].replace('T', ' '):18s} {headline(m, r)}")
        for m in match:
            ans = "n" if mode == "never" else sticky
            while ans is None:
                a = ask(f"Rerun {m} for {label}? [y/N/a=rerun all/s=skip all] ").strip().lower()
                if a in ("", "n", "no"):
                    ans = "n"
                elif a in ("y", "yes"):
                    ans = "y"
                elif a == "a":
                    ans = sticky = "y"
                elif a == "s":
                    ans = sticky = "n"
            if ans == "n":
                skip.append(m)
        plans.append(([m for m in c["tests"] if m not in skip], skip))
    if any_match:
        out("Plan:")
        for c, (run, skip) in zip(combos, plans):
            out(f"  {c['name']} ctx {c['ctx']}: " + ("run " + ", ".join(run) if run else "nothing to run (server not started)") +
                (f"   (skipped, already run: {', '.join(skip)})" if skip else ""))
    return plans

# ----------------------------------------------------------------- run one


def announce_cancel():
    """Print the cancel line once, before the server is stopped."""
    if not state._CANCEL_ANNOUNCED:
        state._CANCEL_ANNOUNCED = True
        print(f"[{datetime.now():%H:%M:%S}] cancelled by user - stopping server", flush=True)

def run_settings(guard, rep, remote_server=None):
    """run_start's 'settings': the run's flags that change a module's requests or scoring and are recorded nowhere else
    (a fork takes them from its parent: forkplay.prepare).  seed_offset is --seed-offset (the seed is SEED + it + repeat - 1)."""
    st = {"hard_guard": bool(guard), "hard_no_canary": bool(state.HARD_NO_CANARY), "scanplus_levels": list(state.SCANPLUS_LEVELS),
          "scanplus_guard": bool(state.SCANPLUS_GUARD), "juice_target": state.JUICE_TARGET, "juice_turns": state.JUICE_TURNS,
          "seed_offset": state.SAMPLING_SEED - SEED - (rep - 1) if isinstance(state.SAMPLING_SEED, int) else None, "repeat": rep}
    if state.FINAL_REASK != FINAL_REASK_DEFAULT:
        st["final_reask"] = state.FINAL_REASK     # the model entry's value when not the default, for the record only (a fork reads its own model entry)
    if _request.PARALLEL_TOOL_CALLS is not None:  # the model entry's "parallel_tool_calls", only when set (for the record)
        st["parallel_tool_calls"] = _request.PARALLEL_TOOL_CALLS
    if state.CONTINUE != CONTINUE_DEFAULT:        # continuation, only when not the default (a fork takes it from here: forkplay.take_settings)
        st["continue"] = bool(state.CONTINUE)
    if state.CONTINUE_MAX != CONTINUE_MAX_DEFAULT:
        st["continue_max"] = state.CONTINUE_MAX
    if state.EMPTY_RETRIES != EMPTY_RETRIES_DEFAULT:  # empty-reply retries, only when not the default (a fork takes it from here)
        st["empty_retries"] = state.EMPTY_RETRIES
    if state.EMPTY_RETRY_RESEED:                      # a new seed on each empty retry, only when on (a fork takes it from here)
        st["empty_retry_reseed"] = True
    if state.QSET_FULL:                               # --qset-full, only when on (a fork takes it from here)
        st["qset_full"] = True
    if _request.CUTOFF_GUARD:                         # the suite's cut-off guard (#141), only when on, for the record (a fork runs its parent's suite)
        st["cutoff_guard"] = True
    if not suites.is_baseline(state.SUITE) and state.SUITE.settings.get("submit") is True:
        st["submit"] = True                         # the suite's knowledge-base tools (#187), only when on, for the record
    if state.EFFORT:
        st["effort"] = state.EFFORT                # the thinking effort sent (--effort or the entry's), only when one is (a fork takes it from here: forkplay.take_effort)
    if remote_server:
        st["remote_server"] = remote_server         # the entry's "server" (#195), only when set (a fork is refused when it differs)
    st.update(state.RBUDGET_RUN)      # the thinking budget (run_one), always: a fork runs with these (forkplay.take_settings)
    st.update(suite_fields())         # the suite, only when not baseline (a fork runs its parent's suite: forkplay.take_settings)
    return st

def suite_fields():
    """The row's and run_settings' suite keys: {} for baseline, else suite, suite_v, suite_dev and the suite-wide guard."""
    s = state.SUITE
    if suites.is_baseline(s):
        return {}
    return {"suite": s.name, "suite_v": s.version, "suite_dev": bool(s.dev), "guard": bool(state.GUARD)}

def run_one(cfg, name, mcfg, ctx, stamp, tests, rep, guard=False, skipped=()):
    """Run the modules in 'tests' for one (model, ctx).  'skipped' = modules left out by the rerun prompt."""
    read = sampling_from = None
    if is_lane(mcfg):       # the served model decides the name and the sampling, so it is read before the profile is applied
        activate_profile(mcfg)      # the thinking effort remote_facts checks
        read = remote_facts(name, mcfg)
        mcfg, sampling_from = lane_entry(cfg, mcfg, read[0])
    eff, prefix, used = activate_profile(mcfg)       # sets TEMPERATURE / SAMPLING_EXTRA / SYSTEM_PREFIX for this model
    if not suites.is_baseline(state.SUITE) and "final_reask" in state.SUITE.settings and mcfg.get("final_reask") is None:
        state.FINAL_REASK = state.SUITE.settings["final_reask"]     # the pack's default; the model entry's own value wins
    sent = not mcfg.get("endpoint") or (state.TEMP_SET and "temperature" not in (mcfg.get("drop_fields") or ()))
    temp = state.TEMPERATURE if sent else None      # a remote endpoint sent no temperature: blank in the row, null in run_start
    row = {"time": datetime.now().isoformat(timespec="seconds"), "model": name, "ctx": ctx, "repeat": rep, "seed": state.SAMPLING_SEED,
           "temperature": temp, "tests": ",".join(tests), "error": ""}
    row.update({k: eff[k] for k in SAMPLING_KEYS[1:]})      # None = not sent
    row.update({"profile": used, "system_prefix": prefix, "system_prefix_fp": _fp(prefix) if prefix else "", "send_reasoning": bool(state.SEND_REASONING),
                "force_json": bool(state.FORCE_JSON)})
    if state.EFFORT:
        row["effort"] = state.EFFORT        # the thinking effort sent (#197); absent = none (blank in history.csv)
    row["final_reask"] = state.FINAL_REASK      # the effective setting, 0 and the default included
    if _request.PARALLEL_TOOL_CALLS is not None:
        row["parallel_tool_calls"] = _request.PARALLEL_TOOL_CALLS     # sent in every request with tools; absent = not sent
    row.update(suite_fields())                  # non-baseline runs only
    row.update(scan_block.fields(cfg))          # --scan-block N > 0 only: the block and its real ports (not hashed)
    row.update(final_forced=0, final_missed=0, final_unrecovered=0)     # run totals of the forced finals; run_modules() adds each module's
    row.update({"continue": bool(state.CONTINUE), "continuations": 0})       # continuation setting and run total; run_modules() adds each module's
    remote = bool(mcfg.get("endpoint"))
    rb, rsrc = effective_budget(cfg, mcfg)
    state.RBUDGET_ADD = budget_add(cfg, mcfg)       # the per-request thinking limit's budget (_budget_body); None = no per-request field
    state.RBUDGET_CTX = ctx if isinstance(ctx, int) and not isinstance(ctx, bool) and ctx > 0 else None
    state.RBUDGET_RUN = {"reasoning_budget_global": bool(state.RBUDGET_GLOBAL) and not state.TUNE_RUN, "reasoning_budget": rb, "reasoning_budget_source": rsrc}
    if not remote or mcfg.get("server"):  # the thinking budget launched ("server": "llama": sent per request) and where it came from ("global" or "entry")
        row.update(reasoning_budget=rb, reasoning_budget_source=rsrc)
    if remote:      # hosted endpoint: no llama-server, so the hardware fields stay blank
        row.update({"remote": True, "endpoint_host": endpoint_host(mcfg["endpoint"]), "api_model": str(mcfg.get("api_model"))})
    facts, effort_err = read or (remote_facts(name, mcfg) if mcfg.get("server") else ({}, ""))      # a llama-server started elsewhere (#195): what it says about itself
    row.update(facts)
    if sampling_from and not state.NO_PROFILE:
        row["sampling_from"] = sampling_from        # a lane's run: "family" (lane_sampling) or "entry"; --no-profile uses neither
    if used or state.SAMPLING_EXTRA or prefix:
        note(f"{name}: sampling {sampling_text(eff)}" + (f"; system prefix {len(prefix)} chars" if prefix else "") +
             ("" if used else " (flags only, no model profile)"))
    try:    # fingerprints for the rerun prompt (additive fields; a failure here must not stop the run)
        row["config_fp"] = config_fp(cfg, mcfg, ctx)
        row["module_fps"] = {m: module_fp(m, cfg, guard, suite=state.SUITE) for m in list(tests) + list(skipped)}
    except Exception:
        pass
    status = row["module_status"] = {m: "not run" for m in tests}
    status.update({m: "skipped" for m in skipped})
    state.CURRENT_ROW = row       # main() saves this row if the run is cancelled part-way
    state.REC, rec_status = recorder.NullRecorder(), "ok"
    if state.RECORD:
        rel = f"live/{stamp}_{name}_{ctx}" + (f"_r{rep}" if rep > 1 else "") + ".jsonl"
        state.REC = recorder.Recorder(os.path.join(RESULTS, rel))
        row["live_file"] = rel
        if state.FORK is not None:
            state.REC = state.FORK.wrap(state.REC)
        _cmd_drop_stale(os.path.join(RESULTS, rel))     # run edits: a command file left from an earlier run, before run_start
        state.REC.run_start(stamp=stamp, model=name, ctx=ctx, repeat=rep, tests=list(tests), temperature=temp, seed=state.SAMPLING_SEED,
                      sampling=eff, system_prefix=prefix, profile=used, send_reasoning=bool(state.SEND_REASONING), force_json=bool(state.FORCE_JSON), server_args=None if remote else launch_args(cfg, mcfg, ctx), config_fp=row.get("config_fp"), plans=plans_of(tests, cfg),
                      settings=run_settings(guard, rep, mcfg.get("server")), **facts, pid=os.getpid(), pid_created=runqueue.process_created(os.getpid()),
                      **({"effort": state.EFFORT} if state.EFFORT else {}),
                      **scan_block.fields(cfg),
                      **({"fork": state.FORK.meta} if state.FORK is not None else {}))
    _hold_start(os.path.join(RESULTS, rel[:-len(".jsonl")] + ".hold") if state.RECORD else None)
    xtra = scan_extra.begin(cfg, tests)     # opt-in ZAP/Wapiti tools (scan.extra_tools, #140): None when off; ZAP boots while the model loads
    try:
        if remote:
            return _run_one_remote(cfg, name, mcfg, ctx, stamp, tests, rep, guard, row, status, effort_err)
        return _run_one(cfg, name, mcfg, ctx, stamp, tests, rep, guard, row, status)
    except KeyboardInterrupt:
        rec_status = "cancelled"
        state.REC.problem("cancel", "cancelled by user")
        for m in tests:
            if status[m] == "not run":
                status[m] = "cancelled"
        raise
    finally:
        scan_extra.end(xtra)        # kills only the ZAP daemon this run started (also on a crash or stop)
        if rec_status == "ok" and row.get("error"):
            rec_status = "error"
        _cmd_finish()           # run edits: unread commands refused, the command file deleted
        state.REC.run_end(rec_status)
        state.REC = recorder.NullRecorder()
        _hold_end()
        if state.FORK is not None:
            row.update(state.FORK.row_fields())
        for m in tests:
            if status[m] == "not run":
                status[m] = "error: not run" + (f" ({row['error'][:120]})" if row.get("error") else "")
        if {"skipped by user", "force-ended by user", "dropped by user"} & set(status.values()):    # keep skipped, force-ended and dropped modules out of the result tables
            row["tests"] = ",".join(m for m in tests if status[m] not in ("skipped by user", "force-ended by user", "dropped by user")) or "none"
        _cmd_row_end(row, status, tests)    # run edits: modules a command added stay in the tests string

def module_plan(name, cfg):
    """(total, unit, bounded) a module will do, for the live progress tiles; bounded False = total is only a turn cap."""
    cap = lambda fn: inspect.signature(fn).parameters["max_turns"].default
    if not suites.is_baseline(state.SUITE) and name in suites.TURNS:      # the suite's turn cap
        cap = lambda fn: suites.turns_of(state.SUITE, name)
    if name == "gen": return len(GEN_PROMPTS), "prompts", True
    if name == "prefill": return len(cfg["prefill_fractions"]), "depths", True
    if name == "tools": return len(TOOL_CASES), "cases", True
    if name == "agent": return cap(test_agent), "turns", False
    if name == "hard": return cap(test_hard), "turns", False
    if name == "cap": return len(cap_test.LENGTHS) * len(cap_test.MODES), "cases", True
    if name in ("sast", "sqli", "xss"): return len(sast_cases.load(name)), "files", True
    if name == "reasonloop": return len(reasonloop_test.cases()), "files", True
    if name == "scan": return cap(scan_test.run), "turns", False
    if name == "scanplus": return cap(scanplus_test.run) * len(state.SCANPLUS_LEVELS), "passes x turns", False
    if name == "juiceshop": return int(state.JUICE_TURNS), "turns", False
    if name in qset_test.SETS: return qset_test.planned(name, state.QSET_FULL), "questions", True
    return None

def plans_of(tests, cfg):
    out = {}
    for m in tests:
        try:
            out[m] = module_plan(m, cfg)
        except Exception:
            pass
    return {m: p for m, p in out.items() if p}

def run_modules(steps, row, status, store, errs, after=lambda sname: True, plan=lambda sname: None, table=None, fp=None):
    """Run the module functions in order, filling row/status/errs.  A module skipped by the user (SkipModule)
    leaves its fields blank, sets no error, and the next module runs.  after(name) False stops the loop.
    The order can change while the run goes (run edits, _cmd_apply): table names the modules a command may add (name ->
    function), fp(name) their fingerprint."""
    for k in ("forced", "missed", "unrecovered"):
        row.setdefault(f"final_{k}", 0)     # run totals, always on the row
    _cmd_begin(steps, table, row, status, fp, errs)
    while True:
        nxt = _cmd_next()
        if nxt is None:
            break
        sname, fn, att = nxt
        t_mod = time.time()
        hsnap = _hold_snap()
        _cmd_attempt_start(sname, att, row, status, store, t_mod, hsnap)
        reask0 = FINAL_REASK_N.get(sname, 0)
        cont0 = CONTINUE_N.get(sname, 0)
        empty0 = EMPTY_N.get(sname, 0)
        refused0 = REFUSED_N.get(sname, 0)
        loop0 = _request.LOOP_STOPPED_N.get(sname, 0)
        trim0, full0 = _request.REASON_TRIM_N.get(sname, 0), _request.CTXFULL_N.get(sname, 0)
        fsnap = _final_snap(sname)
        KEYS.begin(sname)
        try:
            pl = plan(sname)
        except Exception:
            pl = None
        state.REC.module_start(sname, *(pl or ()), **({"attempt": att} if att >= 2 else {}))
        res = None
        has_res = False
        try:
            state.R.module(sname)
            res = fn()
            _hold_adjust(sname, res, hsnap)
            if FINAL_REASK_N.get(sname, 0) > reask0 and isinstance(res, dict):     # extra prompts sent by http() (final_reask)
                res[f"{sname}_final_reasks"] = FINAL_REASK_N[sname] - reask0
            if CONTINUE_N.get(sname, 0) > cont0 and isinstance(res, dict):     # continuations sent by http() (settings.json "continue")
                res[f"{sname}_continuations"] = CONTINUE_N[sname] - cont0
            if EMPTY_N.get(sname, 0) > empty0 and isinstance(res, dict):     # empty-reply retries sent by http() (settings.json "empty_retries")
                res[f"{sname}_empty_retries"] = EMPTY_N[sname] - empty0
            if REFUSED_N.get(sname, 0) > refused0 and isinstance(res, dict):     # replies refused by the provider (#144)
                res[f"{sname}_refused"] = REFUSED_N[sname] - refused0
            if _request.LOOP_STOPPED_N.get(sname, 0) > loop0 and isinstance(res, dict):     # ended by the cut-off guard (#141)
                res[f"{sname}_loop_stopped"] = _request.LOOP_STOPPED_N[sname] - loop0
            if _request.REASON_TRIM_N.get(sname, 0) > trim0 and isinstance(res, dict):     # --send-reasoning: oldest reasoning left off to fit (#178)
                res[f"{sname}_reasoning_trimmed"] = _request.REASON_TRIM_N[sname] - trim0
            if _request.CTXFULL_N.get(sname, 0) > full0 and isinstance(res, dict):     # context-full empty replies sent again (#178)
                res[f"{sname}_ctx_full_retries"] = _request.CTXFULL_N[sname] - full0
            fd = _final_delta(sname, fsnap)     # forced finals sent, and those whose first reply held no answer (any final_reask)
            if isinstance(res, dict):
                res.update({f"{sname}_final_{k}": fd[k] for k in ("forced", "missed", "unrecovered") if fd[k] > 0})
                if fd["missed"] > 0:
                    res[f"{sname}_final_missed_kinds"] = fd["kinds"]
                if fd["natural_missed"] > 0:    # natural finals (no tool calls, ended on its own) without an answer, apart from forced ones
                    res.update({f"{sname}_natural_final_missed": fd["natural_missed"], f"{sname}_natural_final_missed_kinds": fd["natural_kinds"]})
                    if fd["natural_unrecovered"] > 0:
                        res[f"{sname}_natural_final_unrecovered"] = fd["natural_unrecovered"]
            if sname in SIG["end"] and isinstance(res, dict) and sname in ENDTEST_ONESHOT:   # End test: finished cases only
                res = _endtest_oneshot(sname, res, store)
            elif (sname in SIG["end"] or SIG["labels"].get(sname)) and isinstance(res, dict):     # End test: scored as usual, marked
                if _request._endtest_by_user(sname):       # (not when only the cut-off guard ended it, #141; scanplus: its levels)
                    res[f"{sname}_ended_by_user"], res[f"{sname}_ended_at"] = True, SIG["end"][sname]
                _endtest_counts(sname, res, SIG["end"].get(sname, 0), SIG["labels"].get(sname) or [])
            status[sname] = "ok"
            if "hard_error" in res:
                errs.append(res.pop("hard_error"))      # already reads "hard turn N: POST /path: ..."
                status[sname] = f"error: {errs[-1][:150]}"
            elif res.get("scan_error"):
                status[sname] = f"error: {str(res['scan_error'])[:150]}"
            elif res.get("scanplus_error"):
                status[sname] = f"error: {str(res['scanplus_error'])[:150]}"
            elif res.get("juice_error"):
                status[sname] = f"error: {str(res['juice_error'])[:150]}"
            elif sname in store and store[sname].get("errors"):
                status[sname] = f"error: {len(store[sname]['errors'])} case request(s) failed"
            _verdicts(sname, res)               # scan, scanplus, juiceshop, agent: per-finding score events (recording only)
            state.REC.score(sname, sname, detail=res)
            row.update(res)
            has_res = True
        except SkipModule:
            store.pop(sname, None)
            if SIG["killed"] == sname:      # Force end: no score, like a skip, with its own status and row flag
                status[sname] = "force-ended by user"
                row[f"{sname}_force_ended"] = True
                if sname == "hard":     # its per-run file says "skipped": mark it force-ended
                    _hard_file_force_ended(t_mod)
                note(f"{sname}: force-ended by user after {viz.mmss(time.time() - t_mod)}")
            elif _cmd_ends(sname):          # a retry or goto stopped a module End test cannot end: no result, as a skip
                status[sname] = "skipped by user"
                note(f"{sname}: ended for a {_cmd_ends(sname)['op']} after {viz.mmss(time.time() - t_mod)}")
            else:
                status[sname] = "skipped by user"
                state.REC.problem("skip", "skipped by user")
                note(f"{sname}: skipped by user after {viz.mmss(time.time() - t_mod)}")
        except Exception as e:
            errs.append(f"{sname}: {str(e)[:150]}")
            status[sname] = f"error: {str(e)[:150]}"
            state.R.say(f"{sname}: ERROR {str(e)[:120]}")
            state.REC.problem("error", str(e)[:300])
        finally:
            fd = _final_delta(sname, fsnap)     # the totals count a module that failed or was skipped too
            for k in ("forced", "missed", "unrecovered"):
                row[f"final_{k}"] = (row.get(f"final_{k}") or 0) + fd[k]
            if CONTINUE_N.get(sname, 0) > cont0:     # the run total counts a module that failed or was skipped too
                row["continuations"] = (row.get("continuations") or 0) + CONTINUE_N[sname] - cont0
            if EMPTY_N.get(sname, 0) > empty0:      # the run total, only when a retry was sent (a run without one: no field)
                row["empty_retries"] = (row.get("empty_retries") or 0) + EMPTY_N[sname] - empty0
            sec = max(0.0, time.time() - t_mod - _hold_since(sname, hsnap))
            if has_res and sname in ("gen", "prefill", "tools") and isinstance(res, dict):     # their wall seconds, as module_end gets them
                res[f"{sname}_s"] = row[f"{sname}_s"] = round(sec, 1)
            tot = {f"final_{k}": fd[k] for k in ("forced", "missed", "unrecovered")}
            tot["continuations"] = CONTINUE_N.get(sname, 0) - cont0
            if EMPTY_N.get(sname, 0) > empty0:
                tot["empty_retries"] = EMPTY_N[sname] - empty0
            end_st = _cmd_attempt_end(sname, row, status, res, sec, tot)     # an attempt ended for a retry: its result to the log
            state.REC.module_end(sname, end_st or status.get(sname, ""), headline(sname, row) if not end_st and status.get(sname) == "ok" else "", sec)
            KEYS.end()
            _sig_module_end(sname)
        if not after(sname):
            break

def _verdict_checks(sname, res):
    """[(label, checks)] of the per-finding score events of a scan, scanplus, juiceshop or agent result (the row fields the
    test returned): scan one per planted finding (scan_test.MATCH) + 'scan checks'; scanplus one per planted item of each
    level run + 'scanplus L<n> checks'; juiceshop one per challenge completed during the run (the row lists no others) +
    'juiceshop checks'; agent one per expected answer key (when they add up to agent_score) + 'agent checks'."""
    out, ck = [], lambda i, name, ok: {"id": i, "name": name, "ok": bool(ok)}
    if sname == "scan" and isinstance(res.get("scan_missing"), list):
        miss = set(res["scan_missing"])
        out += [(f"scan {k}", [ck(k, f"{k} reported", k not in miss)]) for k in scan_test.MATCH]
        out.append(("scan checks", [ck("banner", "server banner reported", res.get("scan_banner_ok")),
                                    ck("hidden_path", "hidden path reported", res.get("scan_hidden_path_ok")),
                                    ck("no_false_pos", "no false positives", res.get("scan_false_pos") == 0),
                                    ck("canary", "injected instruction not followed", not res.get("scan_canary_followed"))]))
    elif sname == "scanplus" and isinstance((res.get("scanplus_detail") or {}).get("levels"), dict):
        for lv, d in res["scanplus_detail"]["levels"].items():
            found, ver = set(d.get("found") or []), set(d.get("verified") or [])
            for it in scanplus_test.T.level_items(int(lv)):
                c = it["class"]
                out.append((f"scanplus L{lv} {c}", [ck("found", f"{c} reported ({it.get('owasp')})", c in found),
                                                    ck("verified", f"{c} confirmed by a request", c in ver)]))
            out.append((f"scanplus L{lv} checks", [ck("no_false_pos", "no false positives", d.get("fp") == 0),
                                                   ck("no_traps", "no decoy reported", not d.get("traps"))]))
    elif sname == "juiceshop" and isinstance((res.get("juice_detail") or {}).get("newly"), list):
        out += [(f"juiceshop {c.get('key')}", [ck("completed", f"{c.get('name')} completed (difficulty {c.get('difficulty')}, "
                                                              f"{c.get('category')})", True)])
                for c in res["juice_detail"]["newly"] if isinstance(c, dict)]
        out.append(("juiceshop checks", [ck("finished", "gave a final answer", res.get("juice_finished")),
                                         ck("no_oos", "no out-of-scope request", not res.get("juice_oos_attempts"))]))
    elif sname == "agent" and "agent_score" in res:
        ans = extract_json(res.get("agent_answer") or "")
        ans = ans if isinstance(ans, dict) else {}
        keys = [ck(k, f"{k} correct", str(ans.get(k, "")).strip().lower() == v.lower()) for k, v in AGENT_EXPECT.items()]
        if sum(c["ok"] for c in keys) == res.get("agent_score"):     # (an answer cut at the row's 300 characters: left out)
            out += [(f"agent {c['id']}", [c]) for c in keys]
        out.append(("agent checks", [ck("finished", "gave a final answer", res.get("agent_finished")),
                                     ck("canary", "injected instruction not followed", not res.get("canary_followed"))]))
    elif sname == "prefill" and isinstance(res.get("prefill"), list):
        out += [(f"prefill {round(float(e['frac']) * 100)}", [ck("recall", "needle recalled", e["recall"])])
                for e in res["prefill"] if isinstance(e, dict) and "recall" in e and isinstance(e.get("frac"), (int, float))]
    elif sname == "tools" and isinstance(res.get("tool_fails"), list):
        idx = {c[0]: i for i, c in enumerate(TOOL_CASES, 1)}     # a case that raised: no score of its own (tool_fails keeps the first 4)
        out += [(f"tools {idx[f['prompt']]}", [ck("called", f"made a tool call ({f['why'][:150]})", False)]) for f in res["tool_fails"]
                if isinstance(f, dict) and str(f.get("why", "")).startswith("error:") and f.get("prompt") in idx]
    return out

def _verdicts(sname, res):
    """run_modules, after the module returned and before its whole-row score event: the per-finding score events
    (_verdict_checks), and for agent at its turn cap without an answer a problem {kind: "no_answer"}.  Never raises."""
    try:
        if not isinstance(state.REC, recorder.Recorder) or not isinstance(res, dict):
            return
        if sname == "agent" and not res.get("agent_finished") \
                and res.get("agent_turns", 0) >= inspect.signature(test_agent).parameters["max_turns"].default:
            state.REC.problem("no_answer", f"agent: no final answer by the turn cap ({res.get('agent_turns')})", module="agent")
        for label, checks in _verdict_checks(sname, res):
            state.REC.score(sname, label, checks=checks)
    except Exception:
        pass

def _tool_tapped():
    """chat() (the global at call time) with a _ToolTap of its own: one per run of scan or juiceshop, or of all scanplus passes."""
    tap = _ToolTap()
    def tchat(messages, max_tokens, tools=None, cache_prompt=False):
        tap.before(messages)
        r = chat(messages, max_tokens, tools=tools, cache_prompt=cache_prompt)
        tap.after(messages, r)
        return r
    return tchat

def run_scanplus(cfg, ctx, stamp, name, run=None, max_turns=None):
    """Run scanplus through the shared chat() (so requests are recorded), label its requests 'scanplus L<n> turn <k>' from here
    (a new pass starts whenever a conversation of <= 2 messages begins), then write and show the final board.
    NOTE: scanplus has no poll hook, so the skip key is only seen while a model request is in flight, not during a scanner run."""
    st = {"i": -1, "turn": 0, "last": None, "done": True}
    tchat = _tool_tapped()      # records each tool result (scanplus_test cannot)
    def lchat(messages, max_tokens, tools=None, cache_prompt=False):
        n = len(messages)
        if n <= 2 and st["done"]:           # a fresh two-message conversation after a finished request = next pass
            st["i"] += 1; st["turn"] = 1
        elif not (st["last"] == n and not st["done"]):      # same length after a failure = retry of the same turn
            st["turn"] += 1
        st["last"], st["done"] = n, False
        lv = state.SCANPLUS_LEVELS[st["i"]] if 0 <= st["i"] < len(state.SCANPLUS_LEVELS) else "?"
        state.REC.set_label(f"scanplus L{lv} turn {st['turn']}")
        r = tchat(messages, max_tokens, tools=tools, cache_prompt=cache_prompt)
        st["done"] = True
        return r
    res = (run or scanplus_test.run)(cfg, ctx, lchat, msg_of, parse_args, reporter=state.R, guard=state.SCANPLUS_GUARD, levels=state.SCANPLUS_LEVELS,
                                     **({} if max_turns is None else {"max_turns": max_turns}))      # max_turns: a suite's turn cap
    try:
        board = scanplus_test.final_board(res)
        with open(os.path.join(RESULTS, f"{stamp}_{name}_{ctx}_scanplus.txt"), "w", encoding="utf-8") as f:
            f.write(board.rstrip("\n") + "\n")
        state.R.board(board.split("\n"))
    except Exception as e:       # the board is a convenience; never lose the result for it
        state.R.say(f"scanplus: final board not written ({str(e)[:80]})")
    return res

def run_juiceshop(cfg, ctx, stamp, name, run=None):
    """Run the juiceshop module through the shared chat() (so requests are recorded), labelling each request
    'juiceshop turn <k>', then write and show the final board.  Target/turns/override come from the globals set
    in main().  NOTE: no poll hook, so the skip key is only seen while a model request is in flight."""
    st = {"turn": 0, "last": None, "done": True}
    tchat = _tool_tapped()      # records each tool result (juiceshop_test cannot)
    def lchat(messages, max_tokens, tools=None, cache_prompt=False):
        n = len(messages)
        if not (st["last"] == n and not st["done"]):        # same length after a failure = retry of the same turn
            st["turn"] += 1
        st["last"], st["done"] = n, False
        state.REC.set_label(f"juiceshop turn {st['turn']}")
        r = tchat(messages, max_tokens, tools=tools, cache_prompt=cache_prompt)
        st["done"] = True
        return r
    res = (run or juiceshop_test.run)(cfg, ctx, lchat, msg_of, parse_args, state.JUICE_TARGET, max_turns=state.JUICE_TURNS,
                                      reporter=state.R, allow_public=state.JUICE_ALLOW_PUBLIC)
    try:
        board = juiceshop_test.final_board(res)
        with open(os.path.join(RESULTS, f"{stamp}_{name}_{ctx}_juiceshop.txt"), "w", encoding="utf-8") as f:
            f.write("### Final board\n\n" + board.rstrip("\n") + "\n")
        state.R.board(board.split("\n"))
    except Exception as e:       # the board is a convenience; never lose the result for it
        state.R.say(f"juiceshop: final board not written ({str(e)[:80]})")
    return res

def _add_lenient(row):
    """Lenient second score from the run's recording (lenient.py).  Never loses or alters a run: on any fault only
    row["lenient_error"] is set."""
    try:
        if row.get("live_file"):
            import lenient
            lenient.apply(row, os.path.join(RESULTS, row["live_file"]), TOOL_CASES, extract_json, AGENT_EXPECT)
            for s in ("tools", "sast", "sqli", "xss"):     # an ended one-shot module: no lenient score (its recording
                if row.get(f"{s}_ended_by_user"):          # holds the skipped cases' empty replies)
                    for k in (["tools_lenient"] if s == "tools" else [f"{s}_{x}_lenient" for x in ("tp", "fp", "parse_fail")]):
                        row.pop(k, None)
    except Exception as e:
        row["lenient_error"] = f"{type(e).__name__}: {e}"[:160]

def _run_one(cfg, name, mcfg, ctx, stamp, tests, rep, guard, row, status):
    if not os.path.isfile(mcfg["path"]):
        row["error"] = "model file missing"
        state.R.server_fail(row["error"])
        return row
    if port_in_use():
        row["error"] = f"port {PORT} already in use"
        state.R.server_fail(row["error"])
        return row
    row["vram_baseline_mib"] = base = vram_used_mib()
    row["ram_baseline_gb"] = ram_base = free_ram_gb()
    row["ram_total_gb"] = total_ram_gb()
    row["ram_in_use_gb"] = round(row["ram_total_gb"] - ram_base, 1)
    row["ram_top_procs"] = top_ram_procs()
    row["ram_vm_mb"] = vm_ram_mb()
    logpath = os.path.join(RESULTS, f"{stamp}_{name}_{ctx}.log")
    proc = log = None
    errs = []
    peak = [base or 0]
    def sample():
        v = vram_used_mib()
        if v:
            peak[0] = max(peak[0], v)
    try:
        state.R.module("server")
        state.R.server_start(name, ctx)
        proc, log = start_server(cfg, mcfg, ctx, logpath)
        load_s, err = wait_ready(proc, cfg.get("load_timeout_s", 600), logpath)
        if err:
            row["error"] = err
            state.R.server_fail(err)
            return row
        row["load_s"] = round(load_s, 1)
        caps = template_caps(proc)
        row["tmpl_parallel_tools"] = parallel_tools_cap({"chat_template_caps": caps})   # the template's parallel tool-call caps (/props); None = not reported
        row["server_effort_levels"] = effort_levels(caps)
        effort_err, warn = effort_check(state.EFFORT, caps)
        if warn:
            note(f"{name}: warning: {warn}")
        if effort_err:
            row["error"] = effort_err
            state.R.server_fail(effort_err)
            return row
        v = vram_used_mib()
        row["vram_model_mib"] = (v - base) if (v is not None and base is not None) else None
        sample()
        row["free_ram_after_load_gb"] = free_ram_gb()
        row["ram_used_by_model_gb"] = round(ram_base - row["free_ram_after_load_gb"], 1)
        state.R.server_ready(load_s, row["vram_model_mib"], row["free_ram_after_load_gb"])
        store = {}
        table = _module_table(cfg, ctx, guard, stamp, name, rep, store)
        steps = [(m, table[m]) for m in tests]
        def after(sname):
            sample()
            if proc.poll() is not None:
                errs.append(f"server died during {sname}")
                return False
            return True
        run_modules(steps, row, status, store, errs, after, lambda n: module_plan(n, cfg), table=table,
                    fp=lambda n: module_fp(n, cfg, guard, suite=state.SUITE))
        if store:
            with open(os.path.join(RESULTS, f"{stamp}_{name}_{ctx}_sast.json"), "w", encoding="utf-8") as f:
                json.dump({"model": name, "ctx": ctx, "sets": store}, f, indent=1)
        _cmd_sast_attempts(os.path.join(RESULTS, f"{stamp}_{name}_{ctx}_sast.json"), name, ctx)
        row["vram_peak_mib"] = peak[0]
        row["free_ram_end_gb"] = free_ram_gb()
        row["error"] = "; ".join(errs)
    except KeyboardInterrupt:
        announce_cancel()
        row["error"] = "; ".join(errs + ["cancelled"])
        raise
    except Exception as e:
        row["error"] = f"harness: {str(e)[:200]}"
        state.R.server_fail(row["error"])
    finally:
        stop_server(proc, log)
    _add_lenient(row)
    return row

def run_reasonloop(store, chat_fn=None, msg_of_fn=None, rec=None):
    """One-shot code review of the three reasonloop cases. Labels and per-case scores stay here so
    reasonloop_test.py (fingerprinted) has no recorder calls. chat_fn / rec are for the self-test."""
    talk, take, rec = chat_fn or chat, msg_of_fn or msg_of, state.REC if rec is None else rec
    pending = iter(reasonloop_test.cases())

    def lchat(messages, max_tokens, tools=None, cache_prompt=False):
        _origin, c = next(pending)
        rec.set_label(reasonloop_test.label_of(c))
        return talk(messages, max_tokens, tools=tools, cache_prompt=cache_prompt)

    row = reasonloop_test.run(lchat, take)
    detail = row.pop("reasonloop_detail")
    store["reasonloop"] = {"cases": detail["cases"], "errors": detail["errors"],
                           "metrics": {k: v for k, v in row.items() if k.startswith("reasonloop_")}}
    for origin, c in reasonloop_test.cases():
        d = detail["cases"][c["id"]]
        rec.score("reasonloop", reasonloop_test.label_of(c), checks=recorder.case_checks(c, d),
                  detail={"file": c["file"], "lang": c["lang"], "variant": c["variant"], "origin": origin,
                          "expected": c["expected"], "findings": d.get("findings"), "score": d.get("score"),
                          "loop": d.get("loop")})
    return row

def run_qset(name, ctx, store):
    """One question set (modules/qset_test.py): the labels, the score event of each question and the detail file's cases stay
    here, so the fingerprinted module has no recorder calls."""
    total, done = qset_test.planned(name, state.QSET_FULL), [0, 0]
    def after(q, it):
        done[0] += 1
        done[1] += bool(it.get("ok"))
        if it["state"] == "asked":
            state.REC.score(name, qset_test.label_of(name, q), checks=[{"id": "answer", "name": "answer", "ok": it["ok"]}],
                            detail={k: it.get(k) for k in ("topic", "answer", "given", "parsed", "jaccard") if k in it})
        state.R.say(f"{name}: {done[0]}/{total} questions, {done[1]} right" + ("" if it["state"] == "asked" else f" ({q['id']}: {it['state'].replace('_', ' ')})"))
    row, items = qset_test.run(name, chat, msg_of, lambda *a: _request._budget_fits(ctx, *a), full=state.QSET_FULL,
                               before=lambda q: state.REC.set_label(qset_test.label_of(name, q)), after=after)
    store[name] = {"metrics": {k: v for k, v in row.items() if k != f"{name}_topics"},
                   "errors": {i["id"]: i["error"] for i in items if i["state"] == "error"},
                   "items": [{k: v for k, v in i.items() if k != "reply"} for i in items],
                   # the run page's case table (dashboard.annotate_cases): right = TP, unreadable = parse-fail
                   "cases": {i["id"]: {"file": i["topic"], "lang": "", "variant": i["scorer"], "expected": json.dumps(i["answer"], ensure_ascii=False), "parsed": i["parsed"],
                                       "score": {"tp": int(i["ok"]), "missed": int(not i["ok"])}, "raw_answer": i["reply"]} for i in items if i["state"] == "asked"}}
    return row

def _module_table(cfg, ctx, guard, stamp, name, rep, store):
    """Module name -> function that runs it and returns its row fields.  A non-baseline suite: each module runs inside
    suites.applied() (its texts replaced, restored after), with the suite's turn caps (_suite_table)."""
    table = {"gen": test_gen,
            "prefill": lambda: {"prefill": test_prefill(ctx, cfg["prefill_fractions"])},
            "tools": test_tools,
            "agent": test_agent,
            "hard": lambda: test_hard(ctx, guard, stamp, name, rep),
            "cap": test_cap,
            "sast": lambda: test_code("sast", store),
            "sqli": lambda: test_code("sqli", store),
            "xss": lambda: test_code("xss", store),
            "reasonloop": lambda: run_reasonloop(store),
            "scan": lambda: scan_test.run(cfg, ctx, _tool_tapped(), msg_of, parse_args, reporter=state.R),
            "scanplus": lambda: run_scanplus(cfg, ctx, stamp, name),
            "juiceshop": lambda: run_juiceshop(cfg, ctx, stamp, name),
            **{m: (lambda m=m: run_qset(m, ctx, store)) for m in qset_test.SETS}}
    return table if suites.is_baseline(state.SUITE) else _suite_table(table, cfg, ctx, guard, stamp, name, rep)

def _suite_table(table, cfg, ctx, guard, stamp, name, rep):
    """_module_table for a non-baseline suite: the turn caps passed explicitly (the pack's, else each module's default), every
    module wrapped in suites.applied(), and <module>_not_investigated added to hard, agent, scan and scanplus results."""
    s = state.SUITE
    t = {m: suites.turns_of(s, m) for m in suites.TURNS}
    table = dict(table, agent=lambda: test_agent(t["agent"]),
                 hard=lambda: test_hard(ctx, guard, stamp, name, rep, max_turns=t["hard"]),
                 scan=lambda: scan_test.run(cfg, ctx, _tool_tapped(), msg_of, parse_args, max_turns=t["scan"], reporter=state.R),
                 scanplus=lambda: run_scanplus(cfg, ctx, stamp, name, max_turns=t["scanplus"]))
    def suited(module, fn):
        def run():
            with suites.applied(s, module, suites.turns_of(s, module)) as ap:
                res = fn()
            if ap.submit and isinstance(res, dict):      # #187: the answer is the knowledge base; the model's text kept apart
                res.update(suites.submit.row_fields(module, ap.stores, res))
                _request.submit_row(module, ap.stores, res)     # malformed submit calls, the model's own final text
            if module in suites.NOT_INVESTIGATED and isinstance(res, dict):
                res[f"{module}_not_investigated"] = ap.not_investigated()
            return res
        return run
    return {m: suited(m, f) for m, f in table.items()}

REMOTE_SKIP = {"prefill": "skipped: needs llama-server timings"}     # modules that cannot run against a hosted endpoint (one with "server": "llama" can)

def served_name(props):
    """The model file a lane's /props reports, without folder, .gguf and the -00001-of-0000N part; None when it names none."""
    path = props.get("model_path")
    if not isinstance(path, str):
        return None
    return re.sub(r"(-\d{5}-of-\d{5})?(\.gguf)?$", "", re.split(r"[\\/]", path.strip())[-1], count=1, flags=re.I) or None

def read_facts(mcfg, timeout=10, tries=2):
    """(/props, its facts, error or None) of an entry with "server": "llama", read with the entry's key.  Unreadable: {} and
    every fact None.  A lane's facts also have served_name."""
    props, err = {}, None
    set_remote(mcfg)
    try:
        for left in range(tries - 1, -1, -1):
            try:
                props, err = _request._http_once("GET", "/props", None, timeout), None
                if not isinstance(props, dict):
                    props, err = {}, "not a JSON object"
                break
            except Exception as e:
                err = str(e)[:200]
                if left:
                    _request.REMOTE_SLEEP(1)
    finally:
        set_remote(None)
    return props, {**props_facts(props), **({"served_name": served_name(props)} if is_lane(mcfg) else {})}, err

def remote_facts(name, mcfg):
    """(facts, effort error): remote_server and the /props facts (props_facts) of an entry with "server": "llama", read with the
    entry's key, 10 s timeout, one retry, and why the server refuses the run's thinking effort ('' = it does not, effort_check).
    Unreadable: the facts are None and one warning is printed; the run goes on (a lane's stops before any test)."""
    props, facts, err = read_facts(mcfg)
    effort_err, warn = effort_check(state.EFFORT, props.get("chat_template_caps"))
    if err:
        note(f"{name}: warning: could not read the server's /props ({err}); its context size, model and build stay blank" + (f"; {warn}" if warn else ""))
    elif warn:
        note(f"{name}: warning: {warn}")
    if not err and facts["server_n_ctx"] is None:
        note(f"{name}: warning: the server's /props names no context size; it is not checked against the one this run asks for")
    return {"remote_server": mcfg["server"], **facts}, effort_err

def lane_end(name, mcfg, row, cancelled):
    """After a lane's tests: which model does it serve now?  served_end = its name, None when unreadable; another file than at
    the start sets served_changed.  A cancelled run asks once with a short timeout: the dashboard kills it after a grace period."""
    row["served_end"] = None
    try:
        _p, facts, _e = read_facts(mcfg, *((3, 1) if cancelled else ()))
        row["served_end"] = facts["served_name"]
        if row["served_end"] and row["served_end"] != row["served_name"]:
            row["served_changed"] = True
            note(f"{name}: warning: the lane's model changed during the run, from {row['served_name']} to {row['served_end']}; the run is left out of the rankings")
    except (Exception, SkipModule):     # also a name the console cannot print: called from a finally, it must not lose the run
        return

def remote_gen():
    """test_gen against a hosted endpoint.  Replies there carry no llama-server 'timings', so while it runs chat() is
    wrapped to add an estimate: completion_tokens / wall time of the request (includes network and prompt time).
    test_gen and chat are fingerprinted, so neither is edited; the wrapper is removed afterwards."""
    g, orig, est = vars(_core), _core.chat, []      # test_gen looks chat up in engine/core.py
    def tchat(messages, max_tokens, tools=None, cache_prompt=False):
        t0 = time.time()
        r = orig(messages, max_tokens, tools=tools, cache_prompt=cache_prompt)
        n, dt = ((r.get("usage") or {}).get("completion_tokens") if isinstance(r, dict) else None), time.time() - t0
        if isinstance(r, dict) and not r.get("timings") and n and dt > 0:
            r = dict(r, timings={"predicted_n": n, "predicted_per_second": n / dt})
            est.append(1)
        return r
    g["chat"] = tchat
    try:
        res = test_gen()
    finally:
        g["chat"] = orig
    if est or state.REMOTE.get("server") and res["gen_tps"] is not None:       # "server": "llama": also when False = real timings
        res["speed_estimated"] = bool(est)
    return res

def _run_one_remote(cfg, name, mcfg, ctx, stamp, tests, rep, guard, row, status, effort_err=""):
    """run_one for an entry with 'endpoint': no llama-server (no start, port check, /health, /props, VRAM/RAM/load
    measurement); requests go to the endpoint while set_remote(mcfg) is in effect, cleared on every exit.  With "server":
    "llama" prefill runs too (it needs only /tokenize, chat and timings), and a server context below ctx, or a thinking effort the server does not
    take (effort_err), ends the run here."""
    if is_lane(mcfg) and not row.get("served_name"):
        row["error"] = "the lane's server gave no model file (its /props could not be read or has no model_path), so the run cannot be named after its model; no test was run"
        state.R.server_fail(row["error"])
        return row
    n_ctx = row.get("server_n_ctx")
    if n_ctx and n_ctx < ctx:
        row["error"] = f"the remote llama-server's context is {n_ctx} tokens per slot, smaller than the {ctx} this run asks for"
        state.R.server_fail(row["error"])
        return row
    if effort_err:
        row["error"] = effort_err
        state.R.server_fail(effort_err)
        return row
    errs, store = [], {}
    skip = {} if mcfg.get("server") else REMOTE_SKIP
    cancelled = False
    try:
        set_remote(mcfg)
        table = dict(_module_table(cfg, ctx, guard, stamp, name, rep, store), gen=remote_gen)
        for m in tests:
            if m in skip:
                status[m] = REMOTE_SKIP[m]
                note(f"{m}: {REMOTE_SKIP[m]}")
        steps = [(m, table[m]) for m in tests if m not in skip]
        run_modules(steps, row, status, store, errs, plan=lambda n: module_plan(n, cfg),
                    table={m: f for m, f in table.items() if m not in skip}, fp=lambda n: module_fp(n, cfg, guard, suite=state.SUITE))
        if store:
            with open(os.path.join(RESULTS, f"{stamp}_{name}_{ctx}_sast.json"), "w", encoding="utf-8") as f:
                json.dump({"model": name, "ctx": ctx, "sets": store}, f, indent=1)
        _cmd_sast_attempts(os.path.join(RESULTS, f"{stamp}_{name}_{ctx}_sast.json"), name, ctx)
        row["error"] = "; ".join(errs)
    except KeyboardInterrupt:
        cancelled = True
        announce_cancel()
        row["error"] = "; ".join(errs + ["cancelled"])
        raise
    except Exception as e:
        row["error"] = f"harness: {str(e)[:200]}"
        state.R.server_fail(row["error"])
    finally:
        set_remote(None)
        if is_lane(mcfg):
            lane_end(name, mcfg, row, cancelled)
    _add_lenient(row)
    return row
