"""Engine self-tests: run edits (retry, goto, add) (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import json
import os
import recorder
import scenario_hard
import sys
import threading
import time
from _engine_helpers import _logfix_strip, _rbudget_restore, _rbudget_save, split_import

_RUNEDIT_BASE = "17576b1"     # develop when run edits were finished: a run with no command must match it (selftest_runedit)
_RUNEDIT_DEV_SCRIPT = r'''
import contextlib, io, json, os, sys
D, T = sys.argv[1], sys.argv[2]
sys.path.insert(0, D)
os.chdir(D)
import bench_fit as b
S = getattr(b, "state", b)     # the per-run state (engine/state.py); an older tree: its module globals
sent = []
def stub(method, path, body, timeout, box=None):
    if path == "/tokenize":
        return {"tokens": [0] * (len(body["content"]) // 4)}
    sent.append(json.loads(json.dumps(body)))
    t = 1 + sum(1 for m in body["messages"] if m.get("role") == "assistant")
    if not body.get("tools"):
        msg = {"content": json.dumps(b.scenario_hard.REF_ANSWER)}
    else:
        msg = {"content": f"Note {t}", "tool_calls": [{"id": f"t{t}", "type": "function", "function": {"name": "read_log",
               "arguments": json.dumps({"host": "proxy01", "name": "access.log", "start_line": 1 + 100 * ((t - 1) % 4)})}}]}
    return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
class P:
    def poll(self):
        return None
def table(cfg, ctx, guard, stamp, name, rep, store):
    return {"hard": lambda: b.test_hard(ctx, guard, stamp, name, rep, max_turns=4), "tools": b.test_tools}
os.makedirs(T, exist_ok=True)
mp = os.path.join(T, "m.gguf")
open(mp, "w").close()
os.utime(mp, (1700000000, 1700000000))     # config_fp hashes the model file's mtime: the same in both processes
b._http_once, b.RESULTS, S.RECORD, b.KEYS.source, b._module_table = stub, T, True, None, table
b.port_in_use, b.vram_used_mib, b.free_ram_gb, b.total_ram_gb = (lambda: False), (lambda: 1000), (lambda: 10.0), (lambda: 32.0)
b.top_ram_procs, b.vm_ram_mb = (lambda n=5: []), (lambda: None)
b.start_server, b.wait_ready, b.stop_server = (lambda cfg, mcfg, ctx, logpath: (P(), None)), (lambda proc, t, lp: (1.0, None)), (lambda proc, log: None)
cfg = json.load(open(os.path.join(D, "models.example.json"), encoding="utf-8"))
name = next(iter(cfg["models"]))
mc = dict(cfg["models"][name], path=mp)
with contextlib.redirect_stdout(io.StringIO()):
    row = b.run_one(cfg, name, mc, 4096, "20260101-000000", ["hard", "tools"], 1)
evs = [json.loads(x) for x in open(os.path.join(T, row["live_file"]), encoding="utf-8") if x.strip()]
print(json.dumps({"sent": sent, "row": row, "events": evs}, default=str))
'''
_RUNEDIT_DEV_SCRIPT = split_import(_RUNEDIT_DEV_SCRIPT)

def selftest_runedit():
    """Run edits (<RESULTS>/live/<id>.cmd.jsonl), from the dashboard's Live monitor: retry of the module in progress and of
    a finished one, goto forward and back, add; refusals (pending, unknown, bad or partial lines, fork, run finishing);
    Force end in attempt 1 then a normal attempt 2; the attempts fields, run_edits, plan events, earlier attempts' files
    renamed; with no command the same requests, row and recording; fingerprints unchanged.  Then whole runs through
    run_one (stubbed server): an errored attempt then a passing retry, the totals, tools' lenient score, --repeat, a stale
    .endtest, the run edges, command validation, juiceshop with no target, and a no-command run against develop's code."""
    import contextlib, io, shutil, subprocess, tarfile, tempfile
    fails = []
    def chk(c, m):
        if not c:
            fails.append(m)
    saved = (state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once, bf.HOLD_MAX_S, bf.HOLD_POLL_S,
             state.FORK, bf.KEYS.module, bf.KEYS.source)
    saved_rb = _rbudget_save()      # run_one sets the thinking budget's globals
    g = _engine.bf_globals()
    orig = {k: g[k] for k in ("port_in_use", "vram_used_mib", "free_ram_gb", "total_ram_gb", "top_ram_procs", "vm_ram_mb", "start_server",
                              "wait_ready", "stop_server", "_module_table", "_cmd_read", "RECORD", "CURRENT_ROW", "JUICE_TARGET", "FINAL_REASK")}
    d = tempfile.mkdtemp(prefix="runedit-selftest-")
    live, recs, stamp = os.path.join(d, "live"), [], "20260101-000000"
    os.makedirs(live, exist_ok=True)
    def cmd(rid, op=None, module=None, cid=None, raw=None, by="user"):
        with open(os.path.join(live, rid + ".cmd.jsonl"), "a", encoding="utf-8", newline="") as f:
            f.write(raw if raw is not None else json.dumps({"id": cid, "t": time.time(), "by": by, "op": op, "module": module}) + "\n")
    def events(jl, kinds=None):
        with open(jl, encoding="utf-8") as f:
            return [e for e in (json.loads(x) for x in f if x.strip()) if kinds is None or e["ev"] in kinds]
    cfg = {"prefill_fractions": [0.25, 0.5], "scan": {}, "scanplus": {}, "juiceshop": {}}
    fps0 = {m: bf.module_fp(m, cfg) for m in bf.MODULES}
    try:
        state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, bf.RESULTS, state.SEND_REASONING = 0.0, {}, "", 42, d, False
        bf.HOLD_MAX_S, bf.HOLD_POLL_S, bf.KEYS.source, state.FORK = 5.0, 0.05, None, None
        sent, on_send = [], {}
        def stub(method, path, body, timeout, box=None):
            if path == "/tokenize":
                return {"tokens": [0] * (len(body["content"]) // 4)}
            sent.append((bf.KEYS.module, json.loads(json.dumps(body))))
            k = len(sent)
            if k in on_send:
                on_send.pop(k)(box)
            k = len(body["messages"])       # the reply depends on the conversation only, so an attempt 2 repeats attempt 1
            case = next((c for c in bf.TOOL_CASES if c[0] == body["messages"][-1].get("content")), None) if bf.KEYS.module == "tools" else None
            if bf.KEYS.module == "tools":      # tools: attempt 1 makes the right call, a later attempt none
                msg = ({"content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": case[1], "arguments": json.dumps(case[2])}}]}
                       if case and bf.CMD["started"].get("tools", 1) == 1 else {"content": "no idea"})
            elif bf.KEYS.module != "hard":
                msg = {"content": '{"answer": "done"}'}
            elif not body.get("tools"):
                msg = {"content": json.dumps(scenario_hard.REF_ANSWER)}
            else:
                msg = {"content": f"Note {k}: fact-{k} recorded.", "tool_calls": [{"id": f"t{k}", "type": "function", "function": {
                    "name": "read_log", "arguments": json.dumps({"host": "proxy01", "name": "access.log", "start_line": 1 + 100 * ((k - 1) % 4)})}}]}
            return {"choices": [{"message": msg, "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
        bf._http_once = stub
        def new_run(rid):           # what run_one does at the start of a recorded run
            state.REC = recorder.Recorder(os.path.join(live, rid + ".jsonl"))
            recs.append(state.REC)
            bf._hold_start(os.path.join(live, rid + ".hold"))
            return os.path.join(live, rid + ".jsonl")
        def run(steps, table=None, row=None):
            del sent[:]
            row, status = ({} if row is None else row), {}
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules(steps, row, status, {}, [], table=table)
            return row, status
        def fake(name, n=2):        # n requests; <name>_n counts the replies with content (an ended one-shot's are empty)
            def fn():
                got = [bf.msg_of(bf.chat([{"role": "user", "content": f"{name} case {i}"}], 50)).get("content") for i in range(n)]
                return {f"{name}_n": sum(1 for c in got if c), f"{name}_list": [1, 2]}
            return fn
        hard = ("hard", lambda: bf.test_hard(16384, False, stamp, "m", 1, max_turns=6))
        mods = lambda: [m for m, _b in sent]
        ends = lambda jl: [(e["module"], e["status"]) for e in events(jl, ("module_end",))]
        untimed = lambda v: {k: x for k, x in v.items() if not k.endswith("_s")} if isinstance(v, dict) else v
        norm = lambda jl: [{k: untimed(v) for k, v in e.items() if k not in ("t", "wall_s", "seconds")} for e in events(jl)]
        new_keys = ("attempt", "op")
        # 0) no command: the bodies of an unrecorded run; a blank line and a partial last line change nothing either
        bf._hold_start(None)
        state.REC = recorder.NullRecorder()
        row_n, _ = run([hard, ("gen", fake("gen"))])
        base = json.dumps(sent)
        jl_a = new_run(f"{stamp}_m_n1")
        row_a, st_a = run([hard, ("gen", fake("gen"))])
        bodies_a = json.dumps(sent)
        jl_b = new_run(f"{stamp}_m_n2")
        cmd(f"{stamp}_m_n2", raw='\n{"id": "z", "t": 1, "by": "user", "op": "add"')
        row_b, st_b = run([hard, ("gen", fake("gen"))])
        ev_a = norm(jl_a)
        chk(bodies_a == base and json.dumps(sent) == base and sorted(row_a) == sorted(row_n) == sorted(row_b) and st_a == st_b
            and len(json.loads(base)) == 9, f"no command: the same bodies and row keys ({len(sent)} requests, {st_a})")
        chk(ev_a == norm(jl_b) and not [e for e in ev_a if any(k in e for k in new_keys) or e["ev"] in ("plan", "test_retry", "test_goto", "test_added")
                                         or e.get("kind") == "cmd_refused"]
            and not [k for k in row_a if "attempt" in k or k.startswith("run_edit")],
            f"no command: the same recording, no new event or field: {[(x, y) for x, y in zip(ev_a, norm(jl_b)) if x != y][:1]} {len(ev_a)} {len(norm(jl_b))}")
        with contextlib.redirect_stdout(io.StringIO()):
            bf._cmd_finish()
        chk(len(norm(jl_b)) == len(ev_a) and not os.path.exists(os.path.join(live, f"{stamp}_m_n2.cmd.jsonl")),
            "run end: a partial line is not acted on, the command file is deleted")
        # 1) retry of the module in progress (hard): request 4 is the forced final, the attempt goes to the log, attempt 2 runs in full
        rid = f"{stamp}_m_r1"
        jl = new_run(rid)
        on_send[3] = lambda box: cmd(rid, "retry", "hard", "c1")
        row, status = run([hard])
        chk(mods() == ["hard"] * 11 and not sent[3][1].get("tools") and all(b.get("tools") for _m, b in sent[4:10])
            and json.dumps([b for _m, b in sent[4:]]) == json.dumps([b for _m, b in json.loads(base)[:7]]),
            f"retry in progress: 3 requests, the forced final, then attempt 2 as a fresh run ({len(sent)} requests)")
        lg = row.get("hard_attempts_log") or [{}]
        chk(status.get("hard") == "ok" and row.get("hard_attempts") == 2 and "hard_ended_by_user" not in row
            and row.get("hard_score") == row_a.get("hard_score") and len(lg) == 1 and lg[0].get("attempt") == 1 and lg[0].get("ended") == "retry"
            and isinstance(lg[0].get("s"), (int, float)) and (lg[0].get("fields") or {}).get("hard_ended_by_user") is True
            and lg[0]["fields"].get("hard_ended_at") == 4 and "hard_score" in lg[0]["fields"]
            and not [v for v in lg[0]["fields"].values() if isinstance(v, (list, dict))],
            f"retry in progress: row is attempt 2, attempt 1 in the log: {status} {row.get('hard_attempts')} {lg}")
        chk([(e["id"], e["op"], e["module"], e["by"]) for e in row.get("run_edits") or []] == [("c1", "retry", "hard", "user")]
            and row.get("run_edited") is True, f"run_edits: {row.get('run_edits')}")
        ev = events(jl)
        tr, pl = [e for e in ev if e["ev"] == "test_retry"], [e for e in ev if e["ev"] == "plan"]
        et = [e for e in ev if e["ev"] == "end_test"]
        chk(len(tr) == 1 and tr[0]["id"] == "c1" and tr[0]["module"] == "hard" and tr[0]["attempt"] == 2 and isinstance(tr[0]["prev_s"], float)
            and [(p["modules"], p["done"], p["reason"], p["id"]) for p in pl] == [(["hard", "hard"], 0, "retry", "c1")]
            and len(et) == 1 and et[0]["request_n"] == 4 and et[0].get("op") == "retry" and et[0].get("id") == "c1",
            f"retry in progress: test_retry, plan and end_test events: {tr} {pl} {et}")
        ms = [e.get("attempt") for e in ev if e["ev"] == "module_start"]
        rq2 = [e for e in ev if e["ev"] == "request"][4:]
        sc = [e for e in ev if e["ev"] == "score" and e.get("label") == "hard"]
        chk(ms == [None, 2] and ends(jl) == [("hard", "retried by user"), ("hard", "ok")] and len(rq2) == 7
            and all(e.get("attempt") == 2 for e in rq2) and rq2[0]["label"] == "hard turn 1"
            and [e.get("attempt") for e in sc] == [None] * (len(sc) // 2) + [2] * (len(sc) // 2) and sc, f"retry in progress: attempt 2 stamped, labels restart: {ms} {ends(jl)} "
            f"{[e['label'] for e in rq2[:2]]} {len(rq2)} {[e.get('attempt') for e in rq2]} {[e.get('attempt') for e in sc]}")
        hp = os.path.join(d, f"{stamp}_m_16384_hard")
        chk(all(os.path.exists(hp + x) for x in (".json", ".txt", ".attempt1.json", ".attempt1.txt")), f"hard files of attempt 1 renamed: {sorted(os.listdir(d))}")
        with open(hp + ".attempt1.json", encoding="utf-8") as f:
            a1 = json.load(f)
        with open(hp + ".json", encoding="utf-8") as f:
            a2 = json.load(f)
        chk(len(a1.get("turns") or []) < len(a2.get("turns") or []), f"attempt 1's hard file is the shorter run: {len(a1.get('turns') or [])} {len(a2.get('turns') or [])}")
        # 2) Force end in attempt 1 (a retry read at request 3, .kill while it is in flight): attempt 2 runs normally
        rid = f"{stamp}_m_r2"
        jl = new_run(rid)
        st = {}
        def kill_in_flight(box):
            st["box"] = box
            with open(os.path.join(live, rid + ".kill"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"t": time.time(), "by": "dashboard", "module": "hard"}) + "\n")
            t = time.time()
            while not (box or {}).get("dead") and time.time() - t < 5:
                time.sleep(0.02)
        on_send[2], on_send[3] = (lambda box: cmd(rid, "retry", "hard", "c2")), kill_in_flight
        row, status = run([hard])
        lg = row.get("hard_attempts_log") or [{}]
        chk(len(sent) == 10 and status.get("hard") == "ok" and "hard_force_ended" not in row and isinstance(row.get("hard_score"), (int, float))
            and lg[0].get("ended") == "retry" and (lg[0].get("fields") or {}).get("hard_force_ended") is True
            and ends(jl) == [("hard", "retried by user"), ("hard", "ok")] and len(events(jl, ("force_end",))) == 1,
            f"Force end in attempt 1, attempt 2 normal: {len(sent)} requests {status} {lg} {ends(jl)}")
        # 3) retry of a finished module: runs again after the module in progress
        rid = f"{stamp}_m_r3"
        jl = new_run(rid)
        on_send[3] = lambda box: cmd(rid, "retry", "gen", "c3")
        row, status = run([("gen", fake("gen")), ("prefill", fake("prefill")), ("cap", fake("cap"))])
        ev = events(jl)
        tr, pl = [e for e in ev if e["ev"] == "test_retry"], [e for e in ev if e["ev"] == "plan"]
        me = [e for e in ev if e["ev"] == "module_end"]
        lg = row.get("gen_attempts_log") or [{}]
        chk(mods() == ["gen", "gen", "prefill", "prefill", "gen", "gen", "cap", "cap"] and row.get("gen_attempts") == 2 and row.get("gen_n") == 2
            and row.get("gen_list") == [1, 2] and lg == [{"attempt": 1, "ended": "finished", "s": me[0]["seconds"], "status": "ok", "error": "",
                                                          "fields": {"gen_n": 2, "gen_s": me[0]["seconds"]}}]
            and all(status.get(m) == "ok" for m in ("gen", "prefill", "cap")),
            f"retry of a finished module: run again after prefill: {mods()} {row.get('gen_attempts')} {lg} {status}")
        chk(len(tr) == 1 and tr[0]["attempt"] == 2 and tr[0]["prev_s"] == me[0]["seconds"]
            and [(p["modules"], p["done"]) for p in pl] == [(["gen", "prefill", "gen", "cap"], 1)],
            f"retry of a finished module: test_retry and plan: {tr} {pl}")
        # 4) goto forward (gen in progress -> cap; prefill skipped over stays) and back (cap in progress -> gen, a new attempt)
        rid = f"{stamp}_m_g1"
        jl = new_run(rid)
        on_send[1] = lambda box: cmd(rid, "goto", "cap", "g1")
        on_send[2] = lambda box: cmd(rid, "goto", "gen", "g2")
        row, status = run([("gen", fake("gen", 3)), ("prefill", fake("prefill", 3)), ("cap", fake("cap", 3)), ("sqli", fake("sqli", 3))])
        ev = events(jl)
        tg, pl = [e for e in ev if e["ev"] == "test_goto"], [e for e in ev if e["ev"] == "plan"]
        lg = row.get("gen_attempts_log") or [{}]
        chk(mods() == ["gen", "cap"] + ["gen"] * 3 + ["prefill"] * 3 + ["sqli"] * 3
            and [(p["modules"], p["done"], p["reason"]) for p in pl] == [(["gen", "cap", "prefill", "sqli"], 0, "goto"),
                                                                         (["gen", "cap", "gen", "prefill", "sqli"], 1, "goto")],
            f"goto forward and back: run order and plan events: {mods()} {[(p['modules'], p['done']) for p in pl]}")
        chk([(e["id"], e["module"], e["attempt"]) for e in tg] == [("g1", "cap", 1), ("g2", "gen", 2)] and tg[0]["prev_s"] is None
            and isinstance(tg[1]["prev_s"], (int, float)), f"goto: test_goto events: {tg}")
        chk(status.get("cap") == "skipped by user" and not [k for k in row if k.startswith("cap_")] and status.get("gen") == "ok"
            and row.get("gen_n") == 3 and "gen_ended_by_user" not in row and lg[0].get("ended") == "goto"
            and lg[0]["fields"].get("gen_n") == 1 and lg[0]["fields"].get("gen_ended_by_user") is True and lg[0]["fields"].get("gen_ended_at") == 1
            and ends(jl) == [("gen", "ok"), ("cap", "skipped by user"), ("gen", "ok"), ("prefill", "ok"), ("sqli", "ok")],
            f"goto: gen ended as End test ends it (kept, then logged), cap stopped as a skip: {status} {lg} {ends(jl)}")
        # 5) add; refusals: add of a pending module, unknown module, bad JSON, missing fields; blank line skipped; a partial
        #    last line read once complete
        rid = f"{stamp}_m_a1"
        jl = new_run(rid)
        def lines(box):
            cmd(rid, "add", "sqli", "a1")
            cmd(rid, "add", "prefill", "a2")
            cmd(rid, "retry", "nosuch", "u1")
            cmd(rid, raw="not json\n\n" + json.dumps({"id": "x1", "op": "add"}) + "\n")
            cmd(rid, raw=json.dumps({"id": "p1", "t": 1.0, "by": "agent", "op": "add", "module": "cap"}))
        on_send[1] = lines
        on_send[2] = lambda box: cmd(rid, raw="\n")
        table = {m: fake(m) for m in ("gen", "prefill", "sqli", "cap")}
        row, status = run([("gen", table["gen"]), ("prefill", table["prefill"])], table=table, row={"tests": "gen,prefill"})
        ev = events(jl)
        rf = [(e["id"], e["op"], e["module"], e["reason"]) for e in ev if e.get("kind") == "cmd_refused"]
        chk(rf == [("a2", "add", "prefill", "already pending"), ("u1", "retry", "nosuch", "unknown module"),
                   ("", "", "", "not a JSON object"), ("x1", "add", "", "missing t, by, module")], f"refusals: {rf}")
        chk([e["id"] for e in ev if e["ev"] == "test_added"] == ["a1", "p1"] and mods() == ["gen", "gen", "prefill", "prefill", "sqli", "sqli", "cap", "cap"]
            and [p["modules"] for p in ev if p["ev"] == "plan"][-1] == ["gen", "prefill", "sqli", "cap"]
            and row.get("tests") == "gen,prefill,sqli,cap" and status.get("sqli") == status.get("cap") == "ok"
            and [(e["id"], e["by"]) for e in row.get("run_edits") or []] == [("a1", "user"), ("p1", "agent")],
            f"add: appended, in tests and run_edits: {mods()} {row.get('tests')} {row.get('run_edits')}")
        cmd(rid, "add", "gen", "f1")
        with contextlib.redirect_stdout(io.StringIO()):
            bf._cmd_finish()
        rf = [(e["id"], e["reason"]) for e in events(jl) if e.get("kind") == "cmd_refused"]
        chk(rf[-1:] == [("f1", "run finishing")] and not os.path.exists(os.path.join(live, rid + ".cmd.jsonl")),
            f"a command at run end: refused, the file deleted: {rf}")
        # 6) a fork run refuses every command
        jl = new_run(f"{stamp}_m_f1")
        bf._cmd_begin([("gen", fake("gen"))], None, {}, {}, None)
        state.FORK = object()
        bf._cmd_apply({"id": "k1", "t": 1.0, "by": "user", "op": "add", "module": "gen"})
        state.FORK = None
        rf = [(e["id"], e["reason"]) for e in events(jl) if e.get("kind") == "cmd_refused"]
        chk(rf == [("k1", "fork replay")], f"fork run: refused: {rf}")
        # 7) fingerprints: no run-edit code in any module's, and the same values after the runs above
        own = (bf.run_modules, bf._cmd_apply, bf._cmd_poll, bf._cmd_attempt_start, bf._cmd_attempt_end, bf._endtest_decide, bf._endtest_skip, bf._signals)
        chk({m: bf.module_fp(m, cfg) for m in bf.MODULES} == fps0 and not any(o in bf._fp_objects(m) for m in bf.MODULES for o in own),
            "module fingerprints unchanged")
        # 8) whole runs through run_one (server start, hardware probes and the module table stubbed: no scan, scanplus or
        #    juiceshop module ever starts, no port is bound)
        cfg1 = json.load(open(os.path.join(bf.HERE, "models.example.json"), encoding="utf-8"))
        mname = next(iter(cfg1["models"]))
        mpath = os.path.join(d, "m.gguf")
        open(mpath, "w").close()
        mc1 = dict(cfg1["models"][mname], path=mpath)
        class _P:
            def poll(self):
                return None
        tbl, hooks = {}, {}
        def table_of(cfg_, ctx, guard, stamp_, name, rep, store):
            t = {m: fake(m) for m in bf.MODULES}       # scan, scanplus, juiceshop: stand-ins that only chat
            t.update(tools=bf.test_tools, hard=lambda: bf.test_hard(ctx, guard, stamp_, name, rep, max_turns=4))
            t.update(tbl)
            return t
        def stop_stub(proc, log):
            if "stop" in hooks:
                hooks.pop("stop")()
        g.update(port_in_use=lambda: False, vram_used_mib=lambda: 1000, free_ram_gb=lambda: 10.0, total_ram_gb=lambda: 32.0,
                 top_ram_procs=lambda n=5: [], vm_ram_mb=lambda: None, start_server=lambda cfg_, mcfg, ctx, logpath: (_P(), None),
                 wait_ready=lambda proc, timeout_s, logpath: (1.0, None), stop_server=stop_stub, _module_table=table_of, RECORD=True)
        rid_of = lambda st, rep=1: f"{st}_{mname}_4096" + (f"_r{rep}" if rep > 1 else "")
        def whole(st, tests, rep=1):
            del sent[:]
            with contextlib.redirect_stdout(io.StringIO()):
                row = bf.run_one(cfg1, mname, mc1, 4096, st, list(tests), rep)
            return row, os.path.join(d, row["live_file"])
        refused = lambda jl: [(e["id"], e["op"], e["module"], e["reason"]) for e in events(jl) if e.get("kind") == "cmd_refused"]
        tot_ok = lambda row: all(row.get(k) == sum(row.get(f"{m}_{k}") or 0 for m in bf.MODULES)
                                 for k in ("final_forced", "final_missed", "final_unrecovered", "continuations"))
        # 8a) cap errors in attempt 1, a retry (read while gen runs) passes: no error left on the row; hard retried after it
        #     finished: the totals count its last attempt only (e)
        st8 = "20260102-000001"
        calls = []
        def cap_flaky():
            calls.append(1)
            bf.chat([{"role": "user", "content": f"cap {len(calls)}"}], 50)
            if len(calls) == 1:
                raise RuntimeError("cap boom")
            return {"cap_score": 5}
        def gen_cmds():
            cmd(rid_of(st8), "retry", "cap", "e1")
            cmd(rid_of(st8), "retry", "hard", "e2")
            return fake("gen")()
        tbl.update(cap=cap_flaky, gen=gen_cmds)
        row, jl = whole(st8, ["cap", "hard", "gen"])
        lg = row.get("cap_attempts_log") or [{}]
        re_ = [e["status"] for e in events(jl, ("run_end",))]
        chk(row.get("error") == "" and row["module_status"].get("cap") == "ok" and row.get("cap_score") == 5 and row.get("cap_attempts") == 2
            and re_ == ["ok"] and lg[0].get("status") == "error: cap boom" and "cap boom" in (lg[0].get("error") or ""),
            f"errored attempt then a passing retry: no error on the row, the log holds it: {row.get('error')!r} {row['module_status']} {re_} {lg}")
        hl = row.get("hard_attempts_log") or [{}]
        chk(row.get("hard_attempts") == 2 and row.get("final_forced") == row.get("hard_final_forced") == 1
            and (hl[0].get("fields") or {}).get("hard_final_forced") == 1 and tot_ok(row),
            f"totals describe last attempts: {[(k, row.get(k)) for k in row if 'final_' in k or 'continuations' in k]}")
        # 8b) retry of tools in progress (read before request 4): tools_lenient describes attempt 2 (no right call there)
        tbl.clear()
        st8 = "20260102-000002"
        on_send[3] = lambda box: cmd(rid_of(st8), "retry", "tools", "t1")
        row, jl = whole(st8, ["tools"])
        lg = row.get("tools_attempts_log") or [{}]
        chk(row.get("tools_attempts") == 2 and row.get("tools_ok") == 0 and row.get("tools_lenient") == 0 and "lenient_error" not in row
            and (lg[0].get("fields") or {}).get("tools_ok") == 3 and row["module_status"].get("tools") == "ok",
            f"retry of tools in progress: lenient of attempt 2: {row.get('tools_ok')} {row.get('tools_lenient')} {row.get('lenient_error')} {lg}")
        # 8c) --repeat 2: a command in repeat 2 acts there; one written to repeat 1's file then is never read
        st8 = "20260102-000003"
        row1, jl1 = whole(st8, ["gen", "cap"], 1)
        def rep2(box):
            cmd(rid_of(st8, 2), "retry", "gen", "r2")
            cmd(rid_of(st8, 1), "add", "sqli", "r1")
        on_send[1] = rep2
        row2, jl2 = whole(st8, ["gen", "cap"], 2)
        chk("run_edits" not in row1 and row2.get("gen_attempts") == 2 and [e["id"] for e in row2.get("run_edits") or []] == ["r2"]
            and "sqli" not in row2.get("tests", "") and not os.path.exists(os.path.join(live, rid_of(st8, 2) + ".cmd.jsonl"))
            and [e["id"] for e in events(jl2, ("test_retry",))] == ["r2"] and not refused(jl2),
            f"--repeat 2: the command acts in its repeat only: {row2.get('run_edits')} {row2.get('tests')} {refused(jl2)}")
        # 8d) an .endtest written for attempt 1 (its t before attempt 2 started) ends nothing in attempt 2; a fresh one does
        st8 = "20260102-000004"
        row0, _jl = whole(st8, ["hard"])
        n_hard = len(sent)
        st8, t1 = "20260102-000005", {}
        def endtest_file(t):
            with open(os.path.join(live, rid_of(st8) + ".endtest"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"t": t, "by": "dashboard", "module": "hard"}) + "\n")
        on_send[1] = lambda box: t1.update(t=time.time())
        on_send[2] = lambda box: cmd(rid_of(st8), "retry", "hard", "h1")
        on_send[4] = lambda box: endtest_file(t1["t"])      # attempt 2's first request
        row, jl = whole(st8, ["hard"])
        chk(len(sent) == 3 + n_hard and "hard_ended_by_user" not in row and row.get("hard_attempts") == 2
            and len(events(jl, ("end_test",))) == 1 and not os.path.exists(os.path.join(live, rid_of(st8) + ".endtest")),
            f"stale .endtest from attempt 1: deleted, attempt 2 runs in full: {len(sent)} vs 3 + {n_hard} {len(events(jl, ('end_test',)))}")
        st8 = "20260102-000006"
        on_send[2] = lambda box: cmd(rid_of(st8), "retry", "hard", "h2")
        on_send[4] = lambda box: endtest_file(time.time())
        row, jl = whole(st8, ["hard"])
        chk(row.get("hard_ended_by_user") is True and len(events(jl, ("end_test",))) == 2,
            f"a fresh .endtest in attempt 2 ends it: {row.get('hard_ended_by_user')} {len(sent)}")
        # 8e) run edges: a stale command file is deleted before run_start; a command left at run end is refused before
        #     run_end; the delete is retried while the file is open elsewhere
        st8 = "20260102-000007"
        cmd(rid_of(st8), "add", "cap", "s1")
        held = {}
        def at_stop():
            cmd(rid_of(st8), "add", "cap", "f1")
            held["f"] = open(os.path.join(live, rid_of(st8) + ".cmd.jsonl"), "rb")
            threading.Timer(0.15, held["f"].close).start()     # the first delete fails, a retry 0.2 s later succeeds
        hooks["stop"] = at_stop
        row, jl = whole(st8, ["gen"])
        ev = events(jl)
        ix = [i for i, e in enumerate(ev) if e.get("kind") == "cmd_refused" or e["ev"] == "run_end"]
        chk(refused(jl) == [("f1", "add", "cap", "run finishing")] and [ev[i]["ev"] for i in ix] == ["problem", "run_end"]
            and "run_edits" not in row and not os.path.exists(os.path.join(live, rid_of(st8) + ".cmd.jsonl")),
            f"run edges: stale file gone, a late command refused before run_end, file deleted though held: {refused(jl)} {[ev[i]['ev'] for i in ix]}")
        bf._cmd_drop(os.path.join(live, "absent.cmd.jsonl"))
        # 8f) validation: by and t; a partial last line read once while its length is unchanged; past 64 KB one refusal
        st8 = "20260102-000008"
        reads, cr0 = [], bf._cmd_read
        def counted(final=False):
            reads.append(1)
            return cr0(final)
        g["_cmd_read"] = counted
        def gen_bad():
            p = os.path.join(live, rid_of(st8) + ".cmd.jsonl")
            cmd(rid_of(st8), "add", "cap", "b1", by="robot")
            cmd(rid_of(st8), raw=json.dumps({"id": "b2", "t": "now", "by": "user", "op": "add", "module": "cap"}) + "\n")
            cmd(rid_of(st8), raw=json.dumps({"id": "b3", "t": True, "by": "agent", "op": "add", "module": "cap"}) + "\n")
            cmd(rid_of(st8), raw=json.dumps({"id": "p1", "t": 1.0, "by": "user", "op": "add", "module": "cap"}))
            bf.chat([{"role": "user", "content": "gen 0"}], 50)
            n0 = len(reads)
            for i in range(3):
                bf.chat([{"role": "user", "content": f"gen {i + 1}"}], 50)
            hooks["partial"] = len(reads) - n0
            cmd(rid_of(st8), raw="\n")
            bf.chat([{"role": "user", "content": "gen 4"}], 50)
            cmd(rid_of(st8), raw=" " * (bf.CMD_MAX_BYTES - os.path.getsize(p) - 2) + "\n" + json.dumps(
                {"id": "x1", "t": 1.0, "by": "user", "op": "add", "module": "sqli"}) + "\n")
            bf.chat([{"role": "user", "content": "gen 5"}], 50)
            cmd(rid_of(st8), "add", "xss", "x2")
            bf.chat([{"role": "user", "content": "gen 6"}], 50)
            return {"gen_n": 1}
        tbl.update(gen=gen_bad)
        try:
            row, jl = whole(st8, ["gen"])
        finally:
            g["_cmd_read"] = cr0
        chk(refused(jl) == [("b1", "add", "cap", "by must be user or agent"), ("b2", "add", "cap", "t must be a number"),
                            ("b3", "add", "cap", "t must be a number"), ("", "", "", "command file too large")]
            and [e["id"] for e in row.get("run_edits") or []] == ["p1"] and row.get("tests") == "gen,cap" and hooks.get("partial") == 0,
            f"validation, partial line, 64 KB: {refused(jl)} {row.get('run_edits')} {row.get('tests')} partial reads {hooks.get('partial')}")
        # 8g) juiceshop with no target: add and goto refused at acceptance; with a target, added and run (a stand-in)
        st8 = "20260102-000009"
        def gen_js():
            cmd(rid_of(st8), "add", "juiceshop", "j1")
            cmd(rid_of(st8), "goto", "juiceshop", "j2")
            return fake("gen")()
        tbl.clear()
        tbl.update(gen=gen_js)
        row, jl = whole(st8, ["gen"])
        chk(refused(jl) == [("j1", "add", "juiceshop", "needs a target"), ("j2", "goto", "juiceshop", "needs a target")]
            and "juiceshop" not in row.get("tests", "") and "run_edits" not in row, f"juiceshop with no target: {refused(jl)} {row.get('tests')}")
        st8 = "20260102-000010"
        g["JUICE_TARGET"] = "http://127.0.0.1:3000"
        try:
            row, jl = whole(st8, ["gen"])
        finally:
            g["JUICE_TARGET"] = orig["JUICE_TARGET"]
        chk(not refused(jl) and row.get("tests") == "gen,juiceshop" and row["module_status"].get("juiceshop") == "ok"
            and "juiceshop" in [m for m, _b in sent], f"juiceshop with a target: added and run: {refused(jl)} {row.get('tests')} {row['module_status']}")
        tbl.clear()
        # 8h) a run with no command: requests, row and recording as on develop (_RUNEDIT_BASE), each in its own process,
        #     every time field removed at every level
        base_dir = os.path.join(d, "dev")
        try:
            tar = subprocess.run(["git", "-C", bf.HERE, "archive", "--format=tar", _RUNEDIT_BASE], capture_output=True, timeout=60).stdout
            with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
                tf.extractall(base_dir)
        except Exception as e:
            base_dir = None
            print(f"  (run edits: develop comparison skipped: no git archive of {_RUNEDIT_BASE}: {e})")
        if base_dir:
            def untime(v):
                if isinstance(v, dict):
                    return {k: untime(x) for k, x in v.items() if k not in ("t", "time", "seconds") and not k.endswith("_s")
                            and k not in state.RBUDGET_RUN}       # (the thinking budget's row and settings fields: selftest_rbudget)
                if isinstance(v, list):
                    return [untime(x) for x in v]
                return v
            outs, tdir = [], os.path.join(d, "cmp")
            for src_dir in (base_dir, bf.HERE):
                shutil.rmtree(tdir, ignore_errors=True)
                p = subprocess.run([sys.executable, "-c", _RUNEDIT_DEV_SCRIPT, src_dir, tdir], capture_output=True, text=True, encoding="utf-8", timeout=300)
                outs.append(untime(json.loads(p.stdout.strip().splitlines()[-1])) if p.returncode == 0 and p.stdout.strip() else {"error": p.stderr[-800:]})
            o0, o1 = outs
            chk("error" not in o0 and "error" not in o1, f"develop comparison script: {o0.get('error')} {o1.get('error')}")
            chk(o0.get("sent") and o0.get("sent") == o1.get("sent"), "no command: request bodies identical to develop")
            chk(o0.get("row") and o0.get("row") == o1.get("row"),
                f"no command: row identical to develop: {sorted(k for k in set(o0.get('row') or {}) | set(o1.get('row') or {}) if (o0.get('row') or {}).get(k) != (o1.get('row') or {}).get(k))}")
            e0, e1 = _logfix_strip(o0.get("events") or [], o1.get("events") or [])     # (apart from the recording-events contract's additions)
            chk(e0 and e0 == e1, f"no command: recording identical to develop: {len(e0)} {len(e1)} {[(x, y) for x, y in zip(e0, e1) if x != y][:1]}")
    except Exception as e:
        import traceback
        fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")
    finally:
        (state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once, bf.HOLD_MAX_S, bf.HOLD_POLL_S,
         state.FORK, bf.KEYS.module, bf.KEYS.source) = saved
        _rbudget_restore(saved_rb)
        g.update(orig)
        bf._hold_start(None)
        for r in recs:
            try:
                r.f and r.f.close()
            except Exception:
                pass
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_runedit", [selftest_runedit]))
