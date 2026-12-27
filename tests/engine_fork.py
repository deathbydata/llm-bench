"""Engine self-tests: fork a run from its recording (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import contextlib
import io
import json
import os
import recorder
import scenario_hard
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import types
import forkplay
from _engine_helpers import old_tree, _overlay_deliberate, _pf_strip, _rbudget_restore, _rbudget_save, split_import

_FORK_NORMAL_SCRIPT = r'''
import contextlib, io, json, os, re, sys
D, T = sys.argv[1], sys.argv[2]
sys.path.insert(0, D)
os.chdir(D)
import bench_fit as b
S = getattr(b, "state", b)     # the per-run state (engine/state.py); an older tree: its module globals
sent = []
def stub(method, path, body, timeout, box=None):
    if path == "/tokenize":
        return {"tokens": [0] * (len(body["content"]) // 4)}
    sent.append({k: v for k, v in json.loads(json.dumps(body)).items() if k != "cache_prompt"})    # old trees sent False
    t = 1 + sum(1 for m in body["messages"] if m.get("role") == "assistant")
    if not body.get("tools"):
        msg = {"content": json.dumps(b.scenario_hard.REF_ANSWER)}
    else:
        msg = {"content": f"Note {t}", "tool_calls": [{"id": f"t{t}", "type": "function", "function": {"name": "read_log",
               "arguments": json.dumps({"host": "proxy01", "name": "access.log", "start_line": 1 + 100 * ((t - 1) % 4)})}}]}
    return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
b._http_once, b.RESULTS, b.KEYS.source = stub, T, None
S.REC = b.recorder.Recorder(os.path.join(T, "live", "n.jsonl"))
row, st, errs = {}, {}, []
with contextlib.redirect_stdout(io.StringIO()):
    b.run_modules([("hard", lambda: b.test_hard(16384, False, "s", "m", 1, max_turns=4)), ("tools", b.test_tools)], row, st, {}, errs)
S.REC.f.close()
cfg = json.load(open(os.path.join(D, "models.example.json"), encoding="utf-8"))
if os.name != "nt":      # off Windows "C:/..." is relative, so realpath would hash this tree's folder into config_fp
    cfg = json.loads(re.sub(r'"([A-Za-z]):/', r'"/\1:/', json.dumps(cfg)))
mc = cfg["models"][next(iter(cfg["models"]))]
print(json.dumps({"sent": sent, "row": sorted(row), "fps": {m: b.module_fp(m, cfg, False) for m in b.MODULES}, "config_fp": b.config_fp(cfg, mc, 4096)}))
'''
_FORK_NORMAL_SCRIPT = split_import(_FORK_NORMAL_SCRIPT)

_FORK_SETTINGS_SCRIPT = r"""
import contextlib, io, json, os, re, sys
D, T = sys.argv[1], sys.argv[2]
sys.path.insert(0, D)
os.chdir(D)
import bench_fit as b
S = getattr(b, "state", b)     # the per-run state (engine/state.py); an older tree: its module globals
sent = []
def stub(method, path, body, timeout, box=None):
    if path == "/tokenize":
        return {"tokens": [0] * (len(body["content"]) // 4)}
    sent.append({k: v for k, v in json.loads(json.dumps(body)).items() if k != "cache_prompt"})    # old trees sent False
    t = 1 + sum(1 for m in body["messages"] if m.get("role") == "assistant")
    if not body.get("tools"):
        msg = {"content": json.dumps(b.scenario_hard.REF_ANSWER)}
    else:
        msg = {"content": f"Note {t}", "tool_calls": [{"id": f"t{t}", "type": "function", "function": {"name": "read_log",
               "arguments": json.dumps({"host": "proxy01", "name": "access.log", "start_line": 1 + 100 * ((t - 1) % 4)})}}]}
    return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
def fake(cfg, name, mcfg, ctx, stamp, tests, rep, guard, row, status):
    b.run_modules([("hard", lambda: b.test_hard(16384, guard, stamp, name, rep, max_turns=4)), ("tools", b.test_tools)], row, status, {}, [])
    return row
b._http_once, b._run_one, b.RESULTS, S.RECORD, b.KEYS.source = stub, fake, T, True, None
S.SAMPLING_SEED = b.SEED + 1        # as main() sets it for repeat 2
cfg = json.load(open(os.path.join(D, "models.example.json"), encoding="utf-8"))
if os.name != "nt":      # off Windows "C:/..." is relative, so realpath would hash this tree's folder into config_fp
    cfg = json.loads(re.sub(r'"([A-Za-z]):/', r'"/\1:/', json.dumps(cfg)))
name = next(iter(cfg["models"]))
mc = cfg["models"][name]
with contextlib.redirect_stdout(io.StringIO()):
    row = b.run_one(cfg, name, mc, 4096, "20260101-000000", ["hard", "tools"], 2, True)
rs = json.loads(open(os.path.join(T, row["live_file"]), encoding="utf-8").readline())
rs.pop("t", None)
print(json.dumps({"sent": sent, "row": {k: v for k, v in row.items() if k != "time"}, "run_start": rs, "pid": [os.getpid(), rs.get("pid"), "pid_created" in rs]}, default=str))
"""
_FORK_SETTINGS_SCRIPT = split_import(_FORK_SETTINGS_SCRIPT)

def _raised(fails, e):
    fails.append(f"raised: {e!r} {traceback.format_exc()[-800:]}")


@contextlib.contextmanager
def fixture():
    """Temp results dir, the scripted stub server, and the run/fork helpers. Restores sampling, fork, continuation and key state."""
    saved_rb = _rbudget_save()      # main() and run_one set the thinking budget's globals
    d = tempfile.mkdtemp(prefix="fork-selftest-")
    live, EDITED = os.path.join(d, "live"), "EDITED system prompt"
    try:
        os.makedirs(os.path.join(d, "forks"))
        sysf = os.path.join(d, "forks", "s.txt")
        with open(sysf, "w", encoding="utf-8") as f:
            f.write(EDITED)
        sent, wrong, script, seen = [], set(), {}, []
        def stub(method, path, body, timeout, box=None):
            if path == "/tokenize":
                return {"tokens": [0] * (len(body["content"]) // 4)}
            sent.append(json.loads(json.dumps(body)))
            if script and bf.KEYS.module == "hard":    # 7d: turn t's reply in pieces; a continuation gets the piece after the text so far
                ms = body["messages"]
                parts = script[1 + sum(1 for m in ms if m.get("role") == "user" and str(m.get("content")).startswith("next "))]
                i = 0 if ms[-1].get("content") != bf.CONTINUE_PROMPT else next(
                    j for j in range(1, len(parts) + 1) if "".join(x for x, _f in parts[:j]) == ms[-2]["content"])
                return {"choices": [{"message": {"content": parts[i][0]}, "finish_reason": parts[i][1]}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 20}, "timings": {"prompt_per_second": 500.0, "predicted_per_second": 20.0}}
            t = 1 + sum(1 for m in body["messages"] if m.get("role") == "assistant")
            user = next((m["content"] for m in body["messages"] if m.get("role") == "user"), "")
            tc = lambda i, name, args: {"id": i, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
            if bf.KEYS.module == "tools":
                case = next(c for c in bf.TOOL_CASES if c[0] == user)
                msg = {"content": "", "tool_calls": [tc("x1", "search_logs", {"host": "db01", "pattern": "x"}) if user in wrong else tc("x1", case[1], case[2])]}
            elif bf.KEYS.module == "agent":
                msg = {"content": "", "tool_calls": [tc(f"a{t}", "list_hosts", {})]} if t <= 3 else {"content": "Final: nothing found."}
            elif bf.KEYS.module == "hard" and body.get("tools"):
                msg = {"content": f"Note {t}", "tool_calls": [tc(f"t{t}", "read_log", {"host": "proxy01", "name": "access.log", "start_line": 1 + 100 * ((t - 1) % 4)})]}
            elif bf.KEYS.module == "hard":
                msg = {"content": json.dumps(scenario_hard.REF_ANSWER)}
            else:
                msg = {"content": '{"findings": []}'}
            if state.SEND_REASONING:
                msg["reasoning_content"] = f"thinking {t}"
            return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                    "timings": {"prompt_per_second": 500.0, "predicted_per_second": 20.0}}
        steps = {"hard": lambda: [("hard", lambda: bf.test_hard(16384, False, "s", "m", 1, max_turns=5))], "agent": lambda: [("agent", lambda: bf.test_agent(max_turns=6))],
                 "hardg": lambda: [("hard", lambda: bf.test_hard(16384, True, "s", "m", 1, max_turns=5))],
                 "tools": lambda: [("tools", bf.test_tools)], "sqli": lambda: [("sqli", lambda: bf.test_code("sqli", {}))]}
        def cont_step():        # 7d: a five-turn loop on chat(), keeping the replies the test received
            msgs = [{"role": "system", "content": "SYS"}, {"role": "user", "content": "task"}]
            for t in range(1, 6):
                c = bf.msg_of(bf.chat(msgs, 100))["content"]
                seen.append(c)
                msgs = msgs + [{"role": "assistant", "content": c}, {"role": "user", "content": f"next {t}"}]
            return {"hard_x": 1}
        steps["hardc"] = lambda: [("hard", cont_step)]
        def events(rid):
            with open(os.path.join(live, rid + ".jsonl"), encoding="utf-8") as f:
                return [json.loads(x) for x in f if x.strip()]
        def run(rid, module, fork=None, endtest=False, hold=False):
            state.REC = recorder.Recorder(os.path.join(live, rid + ".jsonl"))
            if fork is not None:
                state.FORK = fork
                state.REC = state.FORK.wrap(state.REC)
            state.REC.run_start(model="m", ctx=16384, sampling={"temperature": 0.0}, system_prefix="", profile=False, send_reasoning=bool(state.SEND_REASONING),
                          force_json=False, **({"fork": fork.meta} if fork else {}))
            hold = hold or endtest
            if hold:        # what run_one does with a recording (continuation pieces recorded as their own requests)
                bf._hold_start(os.path.join(live, rid + ".hold"))
            if endtest:     # then a .endtest there from the first request on
                with open(os.path.join(live, rid + ".endtest"), "w", encoding="utf-8") as f:
                    f.write(json.dumps({"t": time.time(), "by": "dashboard", "module": steps[module]()[0][0]}) + "\n")
            del sent[:]
            row, st, errs = {}, {}, []
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    bf.run_modules(steps[module](), row, st, {}, errs)
            finally:
                state.REC.run_end("ok")
                state.REC.f.close()
                state.REC, state.FORK = recorder.NullRecorder(), None
                if hold:
                    bf._hold_start(None)
            if fork is not None:
                row.update(fork.row_fields())
            return row, st, events(rid), list(sent)
        reqs = lambda ev: [e for e in ev if e["ev"] == "request"]
        def fork_of(parent, n, child, module, system=EDITED, endtest=False, check=False):
            rid = reqs(events(parent))[n - 1]["id"]
            plan = forkplay.load(os.path.join(live, parent + ".jsonl"), rid, parent)
            return run(child, module, forkplay.Fork(plan, system, **({"check_system": True} if check else {})), endtest)
        def tool_results(ev, ids):
            return [(e["name"], e["arguments"], e["result"]) for e in ev if e["ev"] == "tool_result" and e["id"] in ids]
        h = types.SimpleNamespace(
            d=d, live=live, EDITED=EDITED, sysf=sysf, sent=sent, wrong=wrong, script=script, seen=seen,
            events=events, run=run, fork_of=fork_of, reqs=reqs, tool_results=tool_results)
        with _engine.patched(state, TEMPERATURE=0.0, SAMPLING_EXTRA={}, SYSTEM_PREFIX="", SAMPLING_SEED=42,
                             REC=state.REC, SEND_REASONING=False, FORK=None,
                             CONTINUE=state.CONTINUE, CONTINUE_MAX=state.CONTINUE_MAX):
            with _engine.patched(bf, RESULTS=d, _http_once=stub):
                with _engine.patched(bf.KEYS, module=bf.KEYS.module, source=None):
                    yield h
    finally:
        _rbudget_restore(saved_rb)
        shutil.rmtree(d, ignore_errors=True)


def selftest_fork():
    """--fork-from: a fork replays the parent's recorded replies before the fork point (continue) or around it (single),
    sends the rest live with the edited system message, records it, guards divergence; CLI checks; a normal run unchanged."""
    fails = []
    for fn in (selftest_fork_hard, selftest_fork_reasoning, selftest_fork_agent, selftest_fork_tools, selftest_fork_sqli, selftest_fork_at1, selftest_fork_diverged, selftest_fork_endtest, selftest_fork_oneshot, selftest_fork_pieces, selftest_fork_cli, selftest_fork_settings, selftest_fork_old_settings, selftest_fork_old_normal):
        fails.extend(fn())
    return fails


def selftest_fork_hard():
    """1) hard, continue, fork at request 4, and that same fork driven through run_one (it compares this fork's row and run_start)."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            # 1) hard, continue, fork at request 4
            prow, pst, pev, psent = run("ph", "hard")
            row, st, fev, fsent = fork_of("ph", 4, "fh", "hard")
            preq, freq = reqs(pev), reqs(fev)
            chk("fork.hard.parent", pst.get("hard") == "ok" and len(psent) >= 6, f"hard parent ran: {pst} {len(psent)}")
            chk("fork.hard.live", len(fsent) == len(psent) - 3 and fsent and fsent[0]["messages"][1:] == psent[3]["messages"][1:],
                f"hard fork: requests 1-3 never reach the server, request 4 is the parent's request 4: {len(fsent)} vs {len(psent)}")
            chk("fork.hard.system", all(b["messages"][0] == {"role": "system", "content": EDITED} for b in fsent), "hard fork: every live body has the edited system message")
            sm = [m for e in freq for m in e["new_messages"] if m.get("role") == "system"]
            chk("fork.hard.recorded", sm and all(m["content"] == EDITED for m in sm) and len(freq) == len(preq), f"hard fork: every recorded request shows the edited system message: {len(sm)}")
            tp, tf = tool_results(pev, {e["id"] for e in preq[:3]}), tool_results(fev, {e["id"] for e in freq[:3]})
            chk("fork.hard.tools", tp and tp == tf, f"hard fork: tool calls of turns 1-3 equal the parent's: {len(tp)} {len(tf)}")
            rp = [(i, e["rid"]) for i, e in enumerate(fev) if e["ev"] == "replayed"]
            chk("fork.hard.replayed", [r for _i, r in rp] == [e["id"] for e in freq[:3]] and all(fev[i - 1]["ev"] == "response" and fev[i - 1]["id"] == r for i, r in rp),
                f"hard fork: a replayed event follows replies 1-3 only: {rp}")
            chk("fork.hard.row", row.get("fork") is True and row.get("fork_of") == "ph" and row.get("fork_rid") == preq[3]["id"] and row.get("fork_request_n") == 4
                and row.get("fork_module") == "hard" and row.get("fork_mode") == "continue" and row.get("fork_replayed_requests") == 3
                and row.get("fork_system_sha256") == forkplay.sha256(EDITED) and "fork_diverged" not in row, f"hard fork: row fields: {row}")
            chk("fork.hard.score", st.get("hard") == "ok" and row.get("hard_score") is not None and row.get("hard_score") == prow.get("hard_score"),
                f"hard fork: normal score {row.get('hard_score')} {prow.get('hard_score')}")
            fm = fev[0].get("fork") or {}
            chk("fork.hard.meta", fev[0]["ev"] == "run_start" and fm.get("request_n") == 4 and fm.get("live_from_request") == 4
                and fm.get("parent_system_sha256") == forkplay.sha256(psent[0]["messages"][0]["content"]), f"hard fork: run_start carries the fork metadata: {fm}")
            chk("fork.hard.cols", all(k in bf.HIST_COLS for k in row if k.startswith("fork")) and "fork_diverged" in bf.HIST_COLS, "fork fields in HIST_COLS")
            # the same fork (scenario 1's recording and row) driven through run_one: server and the module table stubbed, no port
            g = _engine.bf_globals()
            sk = ("port_in_use", "vram_used_mib", "free_ram_gb", "total_ram_gb", "top_ram_procs", "vm_ram_mb", "start_server", "wait_ready", "stop_server", "_module_table")
            g0 = {k: g[k] for k in sk}
            snap = (state.RECORD, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.TEMP_SET, state.FINAL_REASK,
                    state.RBUDGET_ADD, state.RBUDGET_CTX, state.RBUDGET_RUN, state.REC, state.FORK, bf.KEYS.module)
            mpath = os.path.join(d, "m-fork.gguf")
            open(mpath, "w").close()
            fcfg = {"llama_server": os.path.join(d, "srv.exe"), "base_args": [], "models": {}, "prefill_fractions": [0.25]}
            class _P:
                def poll(self):
                    return None
            def one():
                bf.chat([{"role": "system", "content": "ORIG"}, {"role": "user", "content": "fork-probe"}], 32)
                return {}
            def table_of(cfg_, ctx, guard, stamp_, name, rep, store):
                t = {m: (lambda: {}) for m in bf.MODULES}
                t["gen"] = one
                return t
            plan = forkplay.load(os.path.join(live, "ph.jsonl"), reqs(events("ph"))[3]["id"], "ph")
            state.FORK = forkplay.Fork(plan, EDITED)
            g.update(port_in_use=lambda: False, vram_used_mib=lambda: 1000, free_ram_gb=lambda: 10.0, total_ram_gb=lambda: 32.0,
                     top_ram_procs=lambda n=5: [], vm_ram_mb=lambda: None, start_server=lambda cfg_, mcfg, ctx, logpath: (_P(), None),
                     wait_ready=lambda proc, timeout_s, logpath: (1.0, None), stop_server=lambda proc, log: None, _module_table=table_of, RECORD=True)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    frow = bf.run_one(fcfg, "m", {"path": mpath, "args": []}, 4096, "20260101-000011", ["gen"], 1)
                with open(os.path.join(d, frow["live_file"]), encoding="utf-8") as f:
                    fevs = [json.loads(x) for x in f if x.strip()]
            finally:
                g.update(g0)
                (state.RECORD, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.TEMP_SET, state.FINAL_REASK,
                 state.RBUDGET_ADD, state.RBUDGET_CTX, state.RBUDGET_RUN, state.REC, state.FORK, bf.KEYS.module) = snap
            rs0 = fevs[0]
            sysm = [m.get("content") for e in fevs if e.get("ev") == "request" for m in (e.get("new_messages") or []) if m.get("role") == "system"]
            fkeys = ("fork", "fork_of", "fork_rid", "fork_request_n", "fork_module", "fork_mode", "fork_system_sha256")
            chk("fork.hard.runone", rs0.get("ev") == "run_start" and rs0.get("fork") == fev[0].get("fork") and sysm == [EDITED]
                and all(frow.get(k) == row.get(k) for k in fkeys),
                "run_one wraps the recorder, records fork metadata and row fields")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_reasoning():
    """2) --send-reasoning: the live request carries turns 1-3's reasoning as the parent's did."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            # 2) the same with --send-reasoning: live request 4 carries turns 1-3's reasoning exactly as the parent's did
            state.SEND_REASONING = True
            _p2, _s2, _e2, psent2 = run("phr", "hard")
            _r2, _st2, _fe2, fsent2 = fork_of("phr", 4, "fhr", "hard")
            state.SEND_REASONING = False
            chk("fork.reasoning.carry", fsent2 and fsent2[0]["messages"][1:] == psent2[3]["messages"][1:] and sum("reasoning_content" in m for m in fsent2[0]["messages"]) == 3,
                "send-reasoning fork: live request 4 carries the reasoning of turns 1-3 as the parent's request 4")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_agent():
    """3) agent, continue, fork at request 2."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            # 3) agent, continue, fork at request 2
            prow, pst, pev, psent = run("pa", "agent")
            row, st, fev, fsent = fork_of("pa", 2, "fa", "agent")
            chk("fork.agent.at2", len(psent) >= 3 and len(fsent) == len(psent) - 1 and fsent[0]["messages"][1:] == psent[1]["messages"][1:] and row.get("fork_replayed_requests") == 1
                and st.get("agent") == "ok" and row.get("agent_score") == prow.get("agent_score"), f"agent fork at 2: {len(fsent)}/{len(psent)} {row.get('fork_replayed_requests')}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_tools():
    """4) tools, single, fork at case 5: only case 5 is live."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            # 4) tools, single, fork at case 5: only case 5 is live
            prow, pst, pev, psent = run("pt", "tools")
            wrong.add(bf.TOOL_CASES[4][0])
            row, st, fev, fsent = fork_of("pt", 5, "ft", "tools")
            wrong.clear()
            chk("fork.tools.case5", prow.get("tools_ok") == 10 and len(fsent) == 1 and fsent[0]["messages"][-1]["content"] == bf.TOOL_CASES[4][0] and row.get("tools_ok") == 9
                and row.get("fork_mode") == "single" and row.get("fork_replayed_requests") == len(psent) - 1, f"tools fork at case 5: {prow.get('tools_ok')} {row.get('tools_ok')} {len(fsent)}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_sqli():
    """5) sqli, single, fork at request 2."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            # 5) sqli, single, fork at request 2
            prow, pst, pev, psent = run("pq", "sqli")
            row, st, fev, fsent = fork_of("pq", 2, "fq", "sqli")
            chk("fork.sqli.at2", len(psent) > 2 and len(fsent) == 1 and fsent[0]["messages"][1:] == psent[1]["messages"][1:] and fsent[0]["messages"][0]["content"] == EDITED
                and row.get("fork_replayed_requests") == len(psent) - 1 and st.get("sqli") == "ok", f"sqli fork at 2: {len(fsent)}/{len(psent)}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_at1():
    """6) fork at request 1 of a hard parent: nothing replayed, still a fork."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            run("ph", "hard")
            # 6) fork at request 1: nothing replayed, still a fork
            row, st, fev, fsent = fork_of("ph", 1, "fh1", "hard")
            chk("fork.at1.live", row.get("fork") is True and row.get("fork_replayed_requests") == 0 and len(fsent) == len(reqs(events("ph"))) and not any(e["ev"] == "replayed" for e in fev),
                f"fork at 1: everything live: {row.get('fork_replayed_requests')} {len(fsent)}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_diverged():
    """7) divergence: the parent's request 2 claims one message more."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            run("ph", "hard")
            # 7) divergence: the parent's request 2 claims one message more
            ev = events("ph")
            r2 = reqs(ev)[1]["id"]
            with open(os.path.join(live, "pdiv.jsonl"), "w", encoding="utf-8") as f:
                for e in ev:
                    f.write(json.dumps(dict(e, n_messages=e["n_messages"] + 1) if e["ev"] == "request" and e["id"] == r2 else e) + "\n")
            row, st, fev, fsent = fork_of("pdiv", 4, "fdiv", "hard")
            pr = [e for e in fev if e["ev"] == "problem" and e["kind"] == "fork_diverged"]
            chk("fork.diverged.flag", len(pr) == 1 and row.get("fork_diverged") is True and st.get("hard") == "ok", f"divergence: one problem, row flag, run completes: {pr} {st}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_endtest():
    """7b) an end test from the fork's start (hard, fork at 3)."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            # 7b) an end test there from the fork's start (hard, fork at 3): decided at request 3, the first live one; replayed 1-2 keep the loop's shape
            _r, _s, phev, _p = run("phe", "hard")
            row, st, fev, fsent = fork_of("phe", 3, "fhe", "hard", endtest=True)
            pq, fq = reqs(phev), reqs(fev)
            ee = [e for e in fev if e["ev"] == "end_test"]
            chk("fork.endtest.shape", len(fq) == 3 and all(fq[i]["tools"] and fq[i]["tools"] == pq[i]["tools"] and fq[i]["max_tokens"] == pq[i]["max_tokens"] for i in range(2)),
                f"fork end test: recorded requests 1-2 keep the loop's tools and max_tokens: {[(len(e['tools']), e['max_tokens']) for e in fq]}")
            chk("fork.endtest.final", len(fsent) == 1 and "tools" not in fsent[0] and fsent[0]["max_tokens"] == bf.HARD_FORCE_TOKENS
                and fsent[0]["messages"][-1] == {"role": "user", "content": scenario_hard.HARD_FORCE} and fq[2]["tools"] == [],
                f"fork end test: the forced final sent once, as request 3: {len(fsent)}")
            chk("fork.endtest.event", len(ee) == 1 and ee[0]["request_n"] == 3 and row.get("hard_ended_at") == 3 and row.get("hard_ended_by_user") is True,
                f"fork end test: one end_test at request 3, ended at 3: {ee} {row.get('hard_ended_at')}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_oneshot():
    """7c) an end test on a single-mode tools fork at case 5."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            run("pt", "tools")
            # 7c) the same for a single-mode one-shot fork (tools at case 5): replayed cases count as the parent's, only case 5 is skipped
            row, st, fev, fsent = fork_of("pt", 5, "fte", "tools", endtest=True)
            fq, ee = reqs(fev), [e for e in fev if e["ev"] == "end_test"]
            sk = [e["rid"] for e in fev if e["ev"] == "skipped"]
            chk("fork.oneshot.skip", not fsent and len(ee) == 1 and ee[0]["request_n"] == 5 and ee[0]["mode"] == "skip_rest" and len(fq) == 10 and sk == [fq[4]["id"]]
                and row.get("fork_replayed_requests") == 9, f"one-shot fork end test: only case 5 skipped, end_test at 5: {ee} {sk} {len(fsent)}")
            chk("fork.oneshot.counted", row.get("tools_ended_by_user") is True and row.get("tools_ended_at") == 9 and row.get("tools_cases_planned") == 10,
                f"one-shot fork end test: the 9 replayed cases count as finished: {row.get('tools_ended_at')} {row.get('tools_cases_planned')}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_pieces():
    """7d) continuation pieces: a fork replays them joined, continues one live, and refuses a fork at a piece."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            saved_cont = (state.CONTINUE, state.CONTINUE_MAX)
            # 7d) continuation in the parent (pieces recorded as their own requests '<label> continue <n>'): a fork after continued
            #     replies replays them joined and reaches the parent's next request; a fork at a continued request continues it
            #     live; a fork at a piece is refused
            state.CONTINUE, state.CONTINUE_MAX = True, bf.CONTINUE_MAX_DEFAULT
            script.update({1: [("t1 plain.", "stop")], 2: [("t2 first half, ", "length"), ("t2 second half.", "stop")],
                           3: [("t3 a, ", "length"), ("t3 b, ", "length"), ("t3 c.", "stop")],
                           4: [("t4 x, ", "length"), ("t4 y, ", "length"), ("", "stop")], 5: [("t5 done.", "stop")]})
            del seen[:]
            _r, pst, pcev, pcsent = run("pc", "hardc", hold=True)
            pseen, seen[:] = list(seen), []
            pcq = reqs(pcev)
            tq = [e for e in pcq if not forkplay.is_piece(e)]
            chk("fork.pieces.parent", pst.get("hard") == "ok" and pseen == ["t1 plain.", "t2 first half, t2 second half.", "t3 a, t3 b, t3 c.", "t4 x, t4 y, ", "t5 done."]
                and len(pcsent) == len(pcq) == 10 and len(tq) == 5 and [e["label"] for e in pcq if forkplay.is_piece(e)]
                == ["hard turn 2 continue 1", "hard turn 3 continue 1", "hard turn 3 continue 2", "hard turn 4 continue 1", "hard turn 4 continue 2"]
                and [e["why"] for e in pcev if e["ev"] == "continue_dropped"] == ["empty"], f"continuation parent: {pst} {pseen} {[e['label'] for e in pcq]}")
            pcp = os.path.join(live, "pc.jsonl")
            fk = forkplay.Fork(forkplay.load(pcp, tq[4]["id"], "pc"), EDITED)
            row, st, fev, fsent = run("fc5", "hardc", fk, hold=True)
            fseen, seen[:] = list(seen), []
            fq = reqs(fev)
            fr = {e["id"]: e for e in fev if e["ev"] == "response"}
            chk("fork.pieces.after", fseen == pseen and len(fsent) == 1 and fsent[0]["messages"][1:] == pcsent[-1]["messages"][1:] and fsent[0]["messages"][0]["content"] == EDITED
                and row.get("fork_replayed_requests") == 4 and row.get("fork_request_n") == 5 and "fork_diverged" not in row and st.get("hard") == "ok",
                f"fork after continued replies: the test receives the joined replies and reaches the parent's turn 5: {fseen} {len(fsent)} {row}")
            chk("fork.pieces.joined", [(e["id"], e["label"]) for e in fq] == [(i, f"hard turn {i}") for i in range(1, 6)] and not any(e["ev"] in ("continue", "continue_dropped") for e in fev)
                and [(fr[i]["content"], fr[i]["finish_reason"], fr[i]["gen_tokens"]) for i in (2, 3, 4)]
                == [(pseen[1], "stop", 40), (pseen[2], "stop", 60), (pseen[3], "length", 40)],
                f"fork after continued replies: its recording numbers test requests only, the replayed replies joined, never continued again: {[(e['id'], e['label']) for e in fq]}")
            fk = forkplay.Fork(forkplay.load(pcp, tq[1]["id"], "pc"), EDITED)
            row, st, fev, fsent = run("fc2", "hardc", fk, hold=True)
            fseen, seen[:] = list(seen), []
            chk("fork.pieces.live", fseen == pseen and [b["messages"][1:] for b in fsent] == [b["messages"][1:] for b in pcsent[1:]]
                and all(b["messages"][0] == {"role": "system", "content": EDITED} for b in fsent) and row.get("fork_replayed_requests") == 1
                and [e["label"] for e in reqs(fev)] == [e["label"] for e in pcq] and len([e for e in fev if e["ev"] == "continue"]) == 5,
                f"fork at the continued request: it and its continuation go live (edited system message), as the parent's: {len(fsent)} {[e['label'] for e in reqs(fev)]}")
            try:
                forkplay.load(pcp, pcq[2]["id"], "pc")
                chk("fork.pieces.refuse", False, "a fork at a continuation piece should be refused")
            except forkplay.ForkError as e:
                chk("fork.pieces.refused", "continuation piece" in str(e) and f"(request {tq[1]['id']})" in str(e), f"a fork at a continuation piece: refused: {e}")
            script.clear()
            state.CONTINUE, state.CONTINUE_MAX = saved_cont
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_cli():
    """8) CLI: a clipped reply is refused before any request; the argument checks."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            run("ph", "hard")
            ev = events("ph")
            r2 = reqs(ev)[1]["id"]
            # 8) CLI: a clipped reply is refused before any request; the argument checks
            with open(os.path.join(live, "pclip.jsonl"), "w", encoding="utf-8") as f:
                for e in ev:
                    f.write(json.dumps(dict(e, content="y" * recorder.MAX_TEXT) if e["ev"] == "response" and e["id"] == r2 else e) + "\n")
            with open(os.path.join(d, "outside.txt"), "w", encoding="utf-8") as f:
                f.write("x")
            with open(os.path.join(d, "forks", "big.txt"), "w", encoding="utf-8") as f:
                f.write("x" * 20001)
            rid4 = reqs(ev)[3]["id"]
            base = ["--fork-from", "ph", "--fork-rid", str(rid4), "--fork-system-file", sysf, "--models", "m", "--config", os.path.join(d, "none.json")]
            def cli(over, extra):
                args = list(base)
                for k, v in over.items():
                    args[args.index(k) + 1] = v
                del sent[:]
                try:
                    with contextlib.redirect_stdout(io.StringIO()):
                        bf._main(bf.build_parser().parse_args(args + list(extra)))
                    return "no exit"
                except SystemExit as e:
                    return str(e.code)
            for over, extra, want in (({"--fork-from": "pclip"}, (), "clipped"), ({"--fork-system-file": os.path.join(d, "outside.txt")}, (), "directly inside"),
                                      ({"--fork-system-file": os.path.join(d, "forks", "big.txt")}, (), "at most 20000"), ({"--fork-from": "live/ph"}, (), "no path separator"),
                                      ({"--fork-from": "..\\live\\ph"}, (), "no path separator"), ({"--models": "other"}, (), "parent's model"),
                                      ({}, ("--ctx", "8192"), "differs"), ({}, ("--tests", "agent"), "only the recording's module"),
                                      ({"--fork-rid": "99999"}, (), "not a chat request"), ({}, (), "none.json")):
                got = cli(over, extra)
                chk("fork.cli.reject", want in got and not sent, f"CLI {over} {extra}: {got[:200]!r}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_settings():
    """8b) a fork takes the parent's run_start settings; a contradicting flag errors."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            run("ph", "hard")
            ev = events("ph")
            rid4 = reqs(ev)[3]["id"]
            # 8b) settings: a fork takes the parent's run_start settings; a contradicting flag errors; a parent without them is checked by its system prompt
            def with_settings(name, **kv):
                st = {"hard_guard": False, "hard_no_canary": False, "scanplus_levels": [1, 2, 3], "scanplus_guard": True, "juice_target": None,
                      "juice_turns": 40, "seed_offset": 0, "repeat": 1}
                st.update(kv)
                with open(os.path.join(live, name + ".jsonl"), "w", encoding="utf-8") as f:
                    for e in ev:
                        f.write(json.dumps(dict(e, settings=st) if e["ev"] == "run_start" else e) + "\n")
            def prep(parent, *extra):
                a = bf.build_parser().parse_args(["--fork-from", parent, "--fork-rid", str(rid4), "--fork-system-file", sysf, "--models", "m", *extra])
                out = io.StringIO()
                try:
                    with contextlib.redirect_stdout(out):
                        fk = forkplay.prepare(a, d, bf.build_parser().parse_args([]))
                    return a, fk, out.getvalue()
                except forkplay.ForkError as e:
                    return None, None, str(e)
            for name, kv in (("ps0", {}), ("psg", {"hard_guard": True}), ("psn", {"hard_no_canary": True}), ("psr", {"repeat": 2})):
                with_settings(name, **kv)
            a0, _f, _o = prep("ps0")
            ag, _f, _o = prep("psg")
            an, _f, _o = prep("psn")
            ar, _f, _o = prep("psr")
            chk("fork.settings.taken", a0 and (a0.hard_guard, a0.hard_no_canary, a0.seed_offset) == (False, False, 0) and ag and ag.hard_guard is True
                and an and an.hard_no_canary is True and ar and ar.seed_offset == 1 and ar.repeat == 1,
                f"settings: guard, no-canary and repeat 2 taken from the parent with no flag: {[(x.hard_guard, x.hard_no_canary, x.seed_offset) if x else x for x in (a0, ag, an, ar)]}")
            for parent, extra, want in (("ps0", ("--hard-guard",), "--hard-guard"), ("psg", ("--hard-no-canary",), "--hard-no-canary"),
                                        ("ps0", ("--hard-no-canary",), "--hard-no-canary"), ("psr", ("--seed-offset", "5"), "--seed-offset")):
                x, _f, got = prep(parent, *extra)
                chk("fork.settings.contradict", x is None and want in got, f"settings: {parent} {extra} contradicts the parent: {got[:200]!r}")
            x, fk, got = prep("ph")
            chk("fork.settings.warn", x is not None and "warning" in got and "--hard-guard" in got and "--seed-offset" in got and fk.check_system is True,
                f"settings: a parent without them warns and compares its system prompt: {got[:300]!r}")
            row, st, fev, fsent = fork_of("ph", 4, "fsys", "hard", check=True)
            chk("fork.settings.same", st.get("hard") == "ok" and not any(e["ev"] == "problem" and e.get("kind") == "fork_settings" for e in fev), f"settings: same guard, no error: {st}")
            try:
                fork_of("ph", 4, "fsysg", "hardg", check=True)
            except forkplay.ForkError:
                pass
            gp = [e for e in events("fsysg") if e["ev"] == "problem" and e.get("kind") == "fork_settings"]
            chk("fork.settings.guard", len(gp) == 1 and "--hard-guard" in json.dumps(gp) and not sent, f"settings: a guard mismatch errors through the system prompt: {gp} {len(sent)}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_old_settings():
    """8c) a normal run_one: request bodies, row and fingerprints as at 387bb44; its run_start gains only settings."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            # 8c) a normal run_one: request bodies, row and fingerprints as at 387bb44; its run_start gains only 'settings'
            b2 = os.path.join(d, "base387")
            b2 = old_tree("387bb44", b2, chk, "fork", overlay=False)
            if b2:
                outs = []
                for i, src_dir in enumerate((b2, bf.HERE)):
                    t = os.path.join(d, f"s{i}")
                    p = subprocess.run([sys.executable, "-c", _FORK_SETTINGS_SCRIPT, src_dir, t], capture_output=True, text=True, encoding="utf-8", timeout=300)
                    outs.append(_pf_strip(json.loads(p.stdout.strip().splitlines()[-1])) if p.returncode == 0 and p.stdout.strip() else {"error": p.stderr[-800:]})
                s0, s1 = outs
                rs0, rs1 = dict(s0.get("run_start") or {}), dict(s1.get("run_start") or {})
                st1 = rs1.pop("settings", None)
                pid1 = s1.get("pid") or [None, None, False]     # [the script's pid, run_start's pid, run_start has pid_created] (#79)
                chk("fork.oldsettings.pid", isinstance(pid1[1], int) and pid1[1] == pid1[0] and pid1[2], f"run_start carries the run's pid and pid_created: {pid1}")
                r0, r1 = s0.get("row") or {}, s1.get("row") or {}
                chk("fork.oldsettings.script", "error" not in s0 and "error" not in s1, f"settings run script: {s0.get('error')} {s1.get('error')}")
                chk("fork.oldsettings.bodies", s0.get("sent") and s0.get("sent") == s1.get("sent"), "settings: request bodies identical to 387bb44")
                reask1 = r1.pop("final_reask", None)     # the one row field added since: the effective final_reask (default 1, no settings key)
                totals1 = [r1.pop(k, None) for k in ("final_forced", "final_missed", "final_unrecovered")]     # and the forced-final run totals
                cont1 = (r1.pop("continue", None), r1.pop("continuations", None))     # and the continuation setting and count (on, none sent)
                for k in state.RBUDGET_RUN:
                    r1.pop(k, None)                         # and the thinking budget's fields (selftest_rbudget)
                    (st1 or {}).pop(k, None)
                chk("fork.oldsettings.continue", cont1 == (True, 0), f"settings: the row gains continue true, continuations 0: {cont1}")
                chk("fork.oldsettings.totals", totals1[1:] == [0, 0] and isinstance(totals1[0], int), f"settings: the row gains the forced-final totals, none missed: {totals1}")
                for k in [k for k in r1 if k.endswith("_final_forced")]:
                    r1.pop(k)                               # a module's count of forced finals sent (present only when it sent one)
                for r_ in (r0, r1):
                    for k in [k for k in r_ if k.endswith("_s")]:
                        r_.pop(k)                           # wall-clock seconds differ between two processes
                chk("fork.oldsettings.row", r0 and r0 == r1 and r0.get("module_fps") and r0.get("config_fp"), f"settings: row and fingerprints identical to 387bb44: {sorted(k for k in set(r0) | set(r1) if r0.get(k) != r1.get(k))}")
                chk("fork.oldsettings.reask", reask1 == bf.FINAL_REASK_DEFAULT and "final_reask" not in (st1 or {}), f"settings: the row gains final_reask 1, run_start settings nothing: {reask1} {st1}")
                chk("fork.oldsettings.runstart", rs0 and rs0 == rs1 and "settings" not in rs0, f"settings: run_start identical apart from settings: {sorted(k for k in set(rs0) | set(rs1) if rs0.get(k) != rs1.get(k))}")
                chk("fork.oldsettings.recorded", st1 == {"hard_guard": True, "hard_no_canary": False, "scanplus_levels": [1, 2, 3], "scanplus_guard": True, "juice_target": None,
                            "juice_turns": 40, "seed_offset": 0, "repeat": 2}, f"settings: run_start records them: {st1}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_fork_old_normal():
    """9) a normal run: request bodies, row keys, module fingerprints and config_fp as at 15264f9."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as h:
            d, live, EDITED, sysf = h.d, h.live, h.EDITED, h.sysf
            sent, wrong, script, seen = h.sent, h.wrong, h.script, h.seen
            events, run, fork_of, reqs, tool_results = h.events, h.run, h.fork_of, h.reqs, h.tool_results
            # 9) a normal run: request bodies, row keys, module fingerprints and config_fp as at 15264f9
            base_dir = os.path.join(d, "base")
            base_dir = old_tree("15264f9", base_dir, chk, "fork")
            if base_dir:
                outs = []
                for i, src_dir in enumerate((base_dir, bf.HERE)):
                    t = os.path.join(d, f"n{i}")
                    p = subprocess.run([sys.executable, "-c", _FORK_NORMAL_SCRIPT, src_dir, t], capture_output=True, text=True, encoding="utf-8", timeout=300)
                    outs.append(json.loads(p.stdout.strip().splitlines()[-1]) if p.returncode == 0 and p.stdout.strip() else {"error": p.stderr[-500:]})
                a0, a1 = outs
                chk("fork.oldnormal.script", "error" not in a0 and "error" not in a1, f"normal run script: {a0.get('error')} {a1.get('error')}")
                chk("fork.oldnormal.bodies", a0.get("sent") and a0.get("sent") == a1.get("sent"), "normal run: request bodies identical to 15264f9")
                fin1 = [k for k in a1.get("row") or [] if k.startswith("final_") or k.endswith("_final_forced")]    # added since: the forced-final counts
                a1["row"] = [k for k in a1.get("row") or [] if k not in fin1 and k not in ("gen_s", "prefill_s", "tools_s")]     # and gen_s, prefill_s, tools_s
                chk("fork.oldnormal.totals", {"final_forced", "final_missed", "final_unrecovered"} <= set(fin1) and not [k for k in fin1 if "missed_" in k], f"normal run: the row gains the forced-final totals only: {fin1}")
                chk("fork.oldnormal.row", a0.get("row") and a0.get("row") == a1.get("row") and not any(k.startswith("fork") for k in a1.get("row") or []), "normal run: row keys identical, no fork field")
                chk("fork.oldnormal.fps", a0.get("fps") and a0.get("fps") == {m: (a1.get("fps") or {}).get(m) for m in a0["fps"]} and a0.get("config_fp") == a1.get("config_fp"),
                    "normal run: module fingerprints (of the modules 15264f9 has) and config_fp unchanged")
    except Exception as e:
        _raised(fails, e)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_fork", [selftest_fork]))
