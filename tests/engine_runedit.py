"""Engine self-tests: run edits (retry, goto, add; drop, reorder, end_after) (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import json
import os
import recorder
import scenario_hard
import sys
import threading
import time
from _engine_helpers import old_tree, _logfix_strip, _pf_strip, _rbudget_restore, _rbudget_save, split_import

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
    sent.append({k: v for k, v in json.loads(json.dumps(body)).items() if k != "cache_prompt"})    # old trees sent False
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
        chk(ev_a == norm(jl_b) and not [e for e in ev_a if any(k in e for k in new_keys) or e["ev"] in ("test_retry", "test_goto", "test_added")
                                         or (e["ev"] == "plan" and (e.get("reason") != "start" or "id" in e)) or e.get("kind") == "cmd_refused"]
            and [(e["modules"], e["done"]) for e in ev_a if e["ev"] == "plan"] == [(["hard", "gen"], 0), (["hard", "gen"], 1)]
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
        tr, pl = [e for e in ev if e["ev"] == "test_retry"], [e for e in ev if e["ev"] == "plan" and e["reason"] != "start"]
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
        tr, pl = [e for e in ev if e["ev"] == "test_retry"], [e for e in ev if e["ev"] == "plan" and e["reason"] != "start"]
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
        tg, pl = [e for e in ev if e["ev"] == "test_goto"], [e for e in ev if e["ev"] == "plan" and e["reason"] != "start"]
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
        # 6b) drop and reorder (run-plan-edits.md): every refusal of the new ops but the mark's, moves (a no-op one too), a
        #     drop of a test not started, a pending retry dropped (the result kept), drop then add; plan reason start
        rfs = lambda jl: [(e["id"], e["op"], e["module"], e["reason"]) for e in events(jl) if e.get("kind") == "cmd_refused"]
        acks = lambda jl: [(e["modules"], e["done"], e["reason"], e["id"]) for e in events(jl, ("plan",)) if e["reason"] != "start"]
        starts = lambda jl: [(e["modules"][e["done"]], e["done"], "id" in e) for e in events(jl, ("plan",)) if e["reason"] == "start"]
        rid = f"{stamp}_m_d1"
        jl = new_run(rid)
        q = lambda **kw: cmd(rid, raw=json.dumps(dict({"t": 1.0, "by": "user"}, **kw)) + "\n")
        def d_first(box):
            q(id="n1", op="drop", module="gen")
            q(id="n2", op="reorder", module="gen", before=None)
            q(id="n3", op="reorder", module="sqli", before="gen")
            q(id="n4", op="drop", module="agent")
            q(id="n5", op="reorder", module="agent", before=None)
            q(id="n6", op="reorder", module="cap", before="agent")
            q(id="n7", op="reorder", module="cap", before="cap")
            q(id="n8", op="reorder", module="cap")
            q(id="n9", op="reorder", module="cap", before=5)
            q(id="na", op="end_after", module="gen", cancel="yes")
            q(id="nb", op="end_after", module="prefill")
            q(id="nc", op="end_after", module="gen", cancel=True)
            q(id="nd", op="drop", module="nosuch")
            q(id="d1", op="reorder", module="xss", before="prefill")
            q(id="d2", op="reorder", module="prefill", before=None)
            q(id="d3", op="reorder", module="cap", before="sqli")
            q(id="d4", op="drop", module="sqli")
        def d_cap(box):
            q(id="d5", op="retry", module="gen")
            q(id="d6", op="drop", module="gen")
            q(id="d7", op="add", module="sqli")
        on_send[1], on_send[5] = d_first, d_cap
        table = {m: fake(m) for m in ("gen", "prefill", "cap", "sqli", "xss", "agent")}
        row, status = run([(m, table[m]) for m in ("gen", "prefill", "cap", "sqli", "xss")], table=table, row={"tests": "gen,prefill,cap,sqli,xss"})
        ev = events(jl)
        chk(rfs(jl) == [("n1", "drop", "gen", "in progress"), ("n2", "reorder", "gen", "in progress"), ("n3", "reorder", "sqli", "in progress"),
                        ("n4", "drop", "agent", "not pending"), ("n5", "reorder", "agent", "not pending"),
                        ("n6", "reorder", "cap", "before is not pending"), ("n7", "reorder", "cap", "before is not pending"),
                        ("n8", "reorder", "cap", "missing before"), ("n9", "reorder", "cap", "before must be a module or null"),
                        ("na", "end_after", "gen", "cancel must be true or false"), ("nb", "end_after", "prefill", "not in progress"),
                        ("nc", "end_after", "gen", "not ending after this test"), ("nd", "drop", "nosuch", "unknown module")],
            f"drop, reorder, end_after: refusals: {rfs(jl)}")
        chk(mods() == ["gen", "gen", "xss", "xss", "cap", "cap", "prefill", "prefill", "sqli", "sqli"]
            and [{k: v for k, v in e.items() if k != "t"} for e in ev if e["ev"] == "test_moved"] == [
                {"ev": "test_moved", "id": "d1", "module": "xss", "before": "prefill"}, {"ev": "test_moved", "id": "d2", "module": "prefill", "before": None},
                {"ev": "test_moved", "id": "d3", "module": "cap", "before": "sqli"}]
            and [{k: v for k, v in e.items() if k != "t"} for e in ev if e["ev"] == "test_dropped"] == [
                {"ev": "test_dropped", "id": "d4", "module": "sqli"}, {"ev": "test_dropped", "id": "d6", "module": "gen"}],
            f"reorder and drop: run order, test_moved and test_dropped: {mods()} {[e for e in ev if e['ev'] in ('test_moved', 'test_dropped')]}")
        g5 = ["gen", "xss", "cap", "prefill"]
        chk(acks(jl) == [(["gen", "xss", "prefill", "cap", "sqli"], 0, "reorder", "d1"), (["gen", "xss", "cap", "sqli", "prefill"], 0, "reorder", "d2"),
                         (["gen", "xss", "cap", "sqli", "prefill"], 0, "reorder", "d3"), (g5, 0, "drop", "d4"),
                         (["gen", "xss", "cap", "gen", "prefill"], 2, "retry", "d5"), (g5, 2, "drop", "d6"), (g5 + ["sqli"], 2, "add", "d7")],
            f"reorder and drop: a plan event after each: {acks(jl)}")
        chk(starts(jl) == [("gen", 0, False), ("xss", 1, False), ("cap", 2, False), ("prefill", 3, False), ("sqli", 4, False)]
            and [ev[i + 1].get("module") for i, e in enumerate(ev) if e["ev"] == "plan" and e["reason"] == "start"] == ["gen", "xss", "cap", "prefill", "sqli"]
            and [ev[i + 1]["ev"] for i, e in enumerate(ev) if e["ev"] == "plan" and e["reason"] == "start"] == ["module_start"] * 5,
            f"plan reason start before each module_start, modules[done] the test starting, no id: {starts(jl)}")
        chk([(e["id"], e["op"], e.get("before", "-")) for e in row.get("run_edits") or []] == [
                ("d1", "reorder", "prefill"), ("d2", "reorder", None), ("d3", "reorder", "sqli"), ("d4", "drop", "-"), ("d5", "retry", "-"),
                ("d6", "drop", "-"), ("d7", "add", "-")] and not [e for e in row["run_edits"] if "cancel" in e] and row.get("run_edited") is True,
            f"reorder and drop: run_edits: {row.get('run_edits')}")
        chk(all(status.get(m) == "ok" for m in ("gen", "prefill", "cap", "sqli", "xss")) and row.get("gen_n") == 2 and "gen_attempts" not in row
            and "gen_attempts_log" not in row and [e["module"] for e in ev if e["ev"] == "module_start"].count("gen") == 1
            and row.get("sqli_n") == 2 and row.get("tests") == "gen,prefill,cap,sqli,xss",
            f"a dropped pending retry keeps gen's result; sqli dropped then added runs: {status} {row.get('gen_n')} {row.get('sqli_n')}")
        # 6c) end_after: refused commands while the mark is set, a retry of the marked test allowed (the mark stays), then
        #     the mark takes effect: what is pending dropped (why end_after), a last plan event; later commands: run finishing
        rid = f"{stamp}_m_e1"
        jl = new_run(rid)
        def e_mark(box):
            q(id="e1", op="end_after", module="prefill")
            q(id="m1", op="add", module="xss")
            q(id="m2", op="goto", module="cap")
            q(id="m3", op="drop", module="cap")
            q(id="m4", op="reorder", module="sqli", before="cap")
            q(id="m5", op="retry", module="gen")
            q(id="m6", op="end_after", module="prefill")
        on_send[3] = e_mark
        on_send[4] = lambda box: q(id="e2", op="retry", module="prefill")
        table = {m: fake(m, 3 if m == "prefill" else 2) for m in ("gen", "prefill", "cap", "sqli", "xss")}
        row, status = run([(m, table[m]) for m in ("gen", "prefill", "cap", "sqli")], table=table, row={"tests": "gen,prefill,cap,sqli"})
        ev = events(jl)
        chk(rfs(jl) == [("m1", "add", "xss", "run ending after this test"), ("m2", "goto", "cap", "run ending after this test"),
                        ("m3", "drop", "cap", "run ending after this test"), ("m4", "reorder", "sqli", "run ending after this test"),
                        ("m5", "retry", "gen", "run ending after this test"), ("m6", "end_after", "prefill", "already ending after this test")],
            f"end_after: refusals while the mark is set: {rfs(jl)}")
        i_end = max(i for i, e in enumerate(ev) if e["ev"] == "module_end")
        chk([(e["id"], e["module"], e["on"]) for e in ev if e["ev"] == "end_after"] == [("e1", "prefill", True)]
            and [(e["id"], e["module"], e.get("why")) for e in ev if e["ev"] == "test_dropped"] == [("e1", "cap", "end_after"), ("e1", "sqli", "end_after")]
            and [e["ev"] for e in ev[i_end + 1:]] == ["test_dropped", "test_dropped", "plan"]
            and acks(jl) == [(["gen", "prefill", "cap", "sqli"], 1, "end_after", "e1"), (["gen", "prefill", "prefill", "cap", "sqli"], 1, "retry", "e2"),
                             (["gen", "prefill", "prefill"], 3, "end_after", "e1")],
            f"end_after: set, retry of the marked test, then effect: {[e for e in ev if e['ev'] in ('end_after', 'test_dropped')]} {acks(jl)}")
        chk(ends(jl) == [("gen", "ok"), ("prefill", "retried by user"), ("prefill", "ok")] and status.get("cap") == status.get("sqli") == "dropped by user"
            and status.get("gen") == status.get("prefill") == "ok" and row.get("prefill_attempts") == 2
            and not [k for k in row if k.startswith(("cap_", "sqli_"))] and state.END_AFTER is True
            and [(e["id"], e["op"], "cancel" in e) for e in row.get("run_edits") or []] == [("e1", "end_after", False), ("e2", "retry", False)],
            f"end_after: the marked test ran again, the rest dropped by user, END_AFTER set: {ends(jl)} {status} {row.get('run_edits')}")
        q(id="z1", op="add", module="cap")
        with contextlib.redirect_stdout(io.StringIO()):
            bf._cmd_finish()
        chk(rfs(jl)[-1:] == [("z1", "add", "cap", "run finishing")], f"end_after: a command after it took effect: {rfs(jl)[-1:]}")
        # 6d) end_after cancelled: the mark set and removed, the run goes on
        rid = f"{stamp}_m_c1"
        jl = new_run(rid)
        def c_cmds(box):
            q(id="c1", op="end_after", module="gen")
            q(id="c3", op="end_after", module="prefill", cancel=True)
            q(id="c2", op="end_after", module="gen", cancel=True)
        on_send[1] = c_cmds
        row, status = run([("gen", fake("gen")), ("prefill", fake("prefill"))])
        ev = events(jl)
        chk([(e["id"], e["on"]) for e in ev if e["ev"] == "end_after"] == [("c1", True), ("c2", False)]
            and acks(jl) == [(["gen", "prefill"], 0, "end_after", "c1"), (["gen", "prefill"], 0, "end_after", "c2")]
            and rfs(jl) == [("c3", "end_after", "prefill", "not in progress")] and not [e for e in ev if e["ev"] == "test_dropped"]
            and [(e["id"], e.get("cancel")) for e in row.get("run_edits") or []] == [("c1", None), ("c2", True)]
            and ends(jl) == [("gen", "ok"), ("prefill", "ok")] and state.END_AFTER is False,
            f"end_after cancelled: {[e for e in ev if e['ev'] == 'end_after']} {acks(jl)} {rfs(jl)} {row.get('run_edits')} {ends(jl)}")
        # 6e) End test on the marked test: it ends now, then the run ends
        rid = f"{stamp}_m_h1"
        jl = new_run(rid)
        def h_cmds(box):
            q(id="h1", op="end_after", module="hard")
            with open(os.path.join(live, rid + ".endtest"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"t": time.time(), "by": "dashboard", "module": "hard"}) + "\n")
        on_send[1] = h_cmds
        row, status = run([hard, ("gen", fake("gen"))])
        ev = events(jl)
        chk(row.get("hard_ended_by_user") is True and status.get("hard") == "ok" and status.get("gen") == "dropped by user"
            and len(events(jl, ("end_test",))) == 1 and "gen" not in mods() and state.END_AFTER is True
            and [(e["id"], e["module"], e.get("why")) for e in ev if e["ev"] == "test_dropped"] == [("h1", "gen", "end_after")],
            f"End test under the mark: hard ended now, gen dropped: {row.get('hard_ended_by_user')} {status} {mods()}")
        # 6f) an owed restart (a retry of the test in progress, not started yet) is the test's only result left: drop of it
        #     refused 'restart pending' while another test runs and between tests, end_after on another test refused too
        def wrap(fn, pre=(), post=()):     # fn with command lines written at its first call's start (pre) and end (post)
            left = [list(pre), list(post)]
            def go():
                for kw in left[0]:
                    q(**kw)
                left[0] = []
                r = fn()
                for kw in left[1]:
                    q(**kw)
                left[1] = []
                return r
            return go
        L = lambda cid, op, mod, **kw: dict(kw, id=cid, op=op, module=mod)
        owed = {}
        for key, gpre, gpost, cpre in (("drop in cap", [L("o1", "retry", "gen"), L("o2", "goto", "cap")], [], [L("o3", "drop", "gen")]),
                                       ("drop between tests", [L("o1", "retry", "gen")], [L("o3", "drop", "gen")], []),
                                       ("end_after cap", [L("o1", "retry", "gen"), L("o2", "goto", "cap")], [], [L("o3", "end_after", "cap")])):
            rid = f"{stamp}_m_o{len(owed)}"
            jl = new_run(rid)
            row, status = run([("gen", wrap(fake("gen"), gpre, gpost)), ("cap", wrap(fake("cap"), cpre))])
            owed[key] = (rfs(jl), ends(jl), status, row.get("gen_n"), row.get("gen_attempts"), events(jl, ("test_dropped", "end_after")), state.END_AFTER)
        chk(all(v[0] == [("o3", k.split()[0], "gen" if k != "end_after cap" else "cap", "restart pending")] and v[2].get("gen") == "ok" and v[3] == 2
                    and v[4] == 2 and not v[5] and v[6] is False for k, v in owed.items())
            and owed["drop in cap"][1] == owed["end_after cap"][1] == [("gen", "retried by user"), ("cap", "ok"), ("gen", "ok")]
            and owed["drop between tests"][1] == [("gen", "retried by user"), ("gen", "ok"), ("cap", "ok")],
            f"owed restart: drop and end_after refused 'restart pending', gen's result on the row: {owed}")
        # 6g) a pending retry of a finished test can still be dropped; an owed restart can be moved
        rid = f"{stamp}_m_o9"
        jl = new_run(rid)
        row, status = run([("prefill", fake("prefill")), ("gen", wrap(fake("gen"), [L("p1", "retry", "gen"), L("p2", "retry", "prefill"), L("p3", "drop", "prefill")],
                                                                       [L("p4", "reorder", "gen", before=None)])), ("cap", fake("cap"))])
        chk(not rfs(jl) and [e["id"] for e in events(jl, ("test_dropped", "test_moved"))] == ["p3", "p4"]
            and ends(jl) == [("prefill", "ok"), ("gen", "retried by user"), ("cap", "ok"), ("gen", "ok")]
            and status.get("prefill") == "ok" and row.get("prefill_n") == 2 and "prefill_attempts" not in row and row.get("gen_n") == 2,
            f"drop of a finished test's pending retry, reorder of an owed restart: {rfs(jl)} {ends(jl)} {status}")
        # 6h) under the mark: another test retried while it runs (a restart owed after the mark was set, possible when
        #     goto placed it before the marked test's own restart): it runs before the mark takes effect
        rid = f"{stamp}_m_o8"
        jl = new_run(rid)
        row, status = run([("prefill", wrap(fake("prefill"), [L("x1", "retry", "prefill"), L("x2", "goto", "cap"), L("x3", "end_after", "prefill")])),
                           ("sqli", fake("sqli"))], table={"cap": wrap(fake("cap"), [L("x4", "retry", "cap")])})
        chk(not rfs(jl) and ends(jl) == [("prefill", "retried by user"), ("cap", "retried by user"), ("cap", "ok"), ("prefill", "ok")]
            and row.get("cap_n") == 2 and row.get("prefill_n") == 2 and status.get("sqli") == "dropped by user" and state.END_AFTER is True,
            f"a restart owed under the mark runs before it takes effect: {rfs(jl)} {ends(jl)} {status}")
        # 6i) a cancel and a retry of the marked test written during its last request: read as it ends, both honoured (the
        #     rest refused 'run finishing'); the mark's refusal comes before 'in progress'
        rid = f"{stamp}_m_l1"
        jl = new_run(rid)
        row, status = run([("gen", wrap(fake("gen"), [L("l1", "end_after", "gen"), L("l2", "drop", "gen"), L("l3", "reorder", "gen", before=None)],
                                        [L("l4", "end_after", "gen", cancel=True)])), ("cap", fake("cap"))])
        chk(rfs(jl) == [("l2", "drop", "gen", "run ending after this test"), ("l3", "reorder", "gen", "run ending after this test")]
            and [(e["id"], e["on"]) for e in events(jl, ("end_after",))] == [("l1", True), ("l4", False)] and not events(jl, ("test_dropped",))
            and ends(jl) == [("gen", "ok"), ("cap", "ok")] and state.END_AFTER is False,
            f"late cancel: honoured, the run carries on: {rfs(jl)} {events(jl, ('end_after',))} {ends(jl)}")
        rid = f"{stamp}_m_l2"
        jl = new_run(rid)
        row, status = run([("gen", wrap(fake("gen"), [L("r1", "end_after", "gen")], [L("r2", "drop", "cap"), L("r3", "retry", "gen"), L("r4", "drop", "cap")])),
                           ("cap", fake("cap"))])
        lg = row.get("gen_attempts_log") or [{}]
        chk(rfs(jl) == [("r2", "drop", "cap", "run finishing"), ("r4", "drop", "cap", "run ending after this test")]
            and [e["id"] for e in events(jl, ("test_retry",))] == ["r3"] and ends(jl) == [("gen", "ok"), ("gen", "ok")]
            and row.get("gen_attempts") == 2 and lg[0].get("ended") == "finished" and status.get("cap") == "dropped by user"
            and [(e["id"], e["module"], e.get("why")) for e in events(jl, ("test_dropped",))] == [("r1", "cap", "end_after")] and state.END_AFTER is True,
            f"late retry of the marked test: it runs again, then the mark takes effect: {rfs(jl)} {ends(jl)} {lg} {status}")
        # 6j) the run breaks off after the marked test (after() False: server lost): the mark never takes effect, but the
        #     run end stops the --repeat loop; no test_dropped event
        rid = f"{stamp}_m_b1"
        jl = new_run(rid)
        status = {}
        with contextlib.redirect_stdout(io.StringIO()):
            bf.run_modules([("gen", wrap(fake("gen"), [L("b1", "end_after", "gen")])), ("cap", fake("cap"))], {}, status, {}, [], after=lambda s: False)
        ea0 = state.END_AFTER
        with contextlib.redirect_stdout(io.StringIO()):
            bf._cmd_finish()
        chk(ea0 is False and state.END_AFTER is True and not events(jl, ("test_dropped",)) and ends(jl) == [("gen", "ok")] and "cap" not in status,
            f"run broken off with the mark set: END_AFTER at run end: {ea0} {state.END_AFTER} {ends(jl)} {status}")
        # 6k) Force end of the marked test: it ends, then the end-after drops
        rid = f"{stamp}_m_k1"
        jl = new_run(rid)
        on_send[1], on_send[2] = (lambda box: q(id="k1", op="end_after", module="hard")), kill_in_flight
        row, status = run([hard, ("gen", fake("gen"))])
        chk(status.get("hard") == "force-ended by user" and status.get("gen") == "dropped by user" and "gen" not in mods() and state.END_AFTER is True
            and [(e["id"], e["module"], e.get("why")) for e in events(jl, ("test_dropped",))] == [("k1", "gen", "end_after")],
            f"Force end under the mark: {status} {mods()} {events(jl, ('test_dropped',))}")
        # 6l) a drop read between tests (the next test, still pending), and end_after on the last test (nothing to drop)
        rid = f"{stamp}_m_k2"
        jl = new_run(rid)
        row, status = run([("gen", wrap(fake("gen"), [], [L("t1", "drop", "cap")])), ("cap", fake("cap")),
                           ("prefill", wrap(fake("prefill"), [L("t2", "end_after", "prefill")]))])
        chk(not rfs(jl) and status.get("cap") == "dropped by user" and ends(jl) == [("gen", "ok"), ("prefill", "ok")]
            and [(e["id"], e.get("why")) for e in events(jl, ("test_dropped",))] == [("t1", None)] and state.END_AFTER is True
            and acks(jl)[-1] == (["gen", "prefill"], 2, "end_after", "t2"),
            f"drop between tests, end_after on the last test: {rfs(jl)} {status} {ends(jl)} {acks(jl)}")
        # 7) fingerprints: no run-edit code in any module's, and the same values after the runs above
        own = (bf.run_modules, bf._cmd_apply, bf._cmd_poll, bf._cmd_attempt_start, bf._cmd_attempt_end, bf._endtest_decide, bf._endtest_skip, bf._signals,
               bf._cmd_next, bf._cmd_unplan, bf._cmd_end_after)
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
        # 8i) a whole run: drop of a test not started (out of tests, no fields, no module_start or module_end), end_after on
        #     the test in progress (the rest dropped by user); run_end ok, the row returned for saving
        st8 = "20260102-000011"
        def gen_w():
            cmd(rid_of(st8), "drop", "cap", "w1")
            cmd(rid_of(st8), "end_after", "gen", "w2")
            return fake("gen")()
        tbl.update(gen=gen_w)
        row, jl = whole(st8, ["gen", "cap", "sqli"])
        tbl.clear()
        ev = events(jl)
        chk(row.get("tests") == "gen" and row["module_status"] == {"gen": "ok", "cap": "dropped by user", "sqli": "dropped by user"}
            and not [k for k in row if k.startswith(("cap_", "sqli_"))] and [e["status"] for e in events(jl, ("run_end",))] == ["ok"]
            and [e["module"] for e in ev if e["ev"] in ("module_start", "module_end")] == ["gen", "gen"] and row.get("error") == ""
            and [(e["id"], e["module"], e.get("why")) for e in ev if e["ev"] == "test_dropped"] == [("w1", "cap", None), ("w2", "sqli", "end_after")]
            and [(e["id"], e["op"]) for e in row.get("run_edits") or []] == [("w1", "drop"), ("w2", "end_after")] and state.END_AFTER is True
            and isinstance(row.get("gen_n"), int) and not refused(jl),
            f"whole run: drop and end_after: {row.get('tests')} {row['module_status']} {[e['status'] for e in events(jl, ('run_end',))]} {refused(jl)}")
        # 8j) --repeat: _main stops its whole loop (ctx sizes, models, repeats) after the run whose end_after took effect
        #     (run_one stubbed: no server, no request; one 5 s pause between the two runs)
        calls, ro0, snap = [], g["run_one"], state.snapshot()
        def ro_stub(cfg_, n, mcfg, ctx, st, tests, rep, guard=False, skipped=()):
            calls.append((n, ctx, rep))
            state.END_AFTER = len(calls) == 2
            return {"time": "2026-01-02T00:00:00", "model": n, "ctx": ctx, "repeat": rep, "tests": ",".join(tests), "error": "", "module_status": {}}
        cfg_rep = os.path.join(d, "models.rep.json")
        with open(cfg_rep, "w", encoding="utf-8") as f:
            json.dump(dict(cfg1, models={"m1": dict(mc1, ctx=[4096, 8192]), "m2": dict(mc1, ctx=[4096])}), f)
        out = io.StringIO()
        try:
            g["run_one"] = ro_stub
            with contextlib.redirect_stdout(out):
                bf._main(bf.build_parser().parse_args(["--config", cfg_rep, "--tests", "gen", "--repeat", "3", "--rerun", "always", "--viz", "off", "--no-keys"]))
        finally:
            g["run_one"] = ro0
            state.restore(snap)
        chk(calls == [("m1", 4096, 1), ("m1", 8192, 1)] and out.getvalue().count("ended after a test by an end_after command") == 1,
            f"--repeat: no run after the one end_after ended: {calls} {out.getvalue()[-300:]!r}")
        # 8h) a run with no command: requests, row and recording as on develop (_RUNEDIT_BASE), each in its own process,
        #     every time field removed at every level
        base_dir = os.path.join(d, "dev")
        base_dir = old_tree(_RUNEDIT_BASE, base_dir, chk, "run edits", overlay=False)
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
                outs.append(_pf_strip(untime(json.loads(p.stdout.strip().splitlines()[-1]))) if p.returncode == 0 and p.stdout.strip() else {"error": p.stderr[-800:]})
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
