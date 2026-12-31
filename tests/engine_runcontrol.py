"""Engine self-tests: hold between requests, end test and force end (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import engine.request
import json
import os
import recorder
import sast_cases
import scan_test
import scanplus_test
import scenario_hard
import struct
import sys
import threading
import time
import types
from engine_chat_faults import _drive_faults

def selftest_endtest():
    """End test (<RESULTS>/live/<id>.endtest) and force end (.kill), from the dashboard's Live monitor: an ended multi-turn
    module sends its forced final instead of its next request (hard, agent, scan, scanplus per level), a tool call in that
    reply is stripped, the row is marked and scored; files naming other modules or left from an earlier run are deleted;
    an end test ends a hold; with no file nothing changes."""
    import contextlib, io, shutil, tempfile
    fails = []
    def chk(c, m):
        if not c:
            fails.append(m)
    saved = (state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once, bf.HOLD_MAX_S, bf.HOLD_POLL_S, bf.KEYS.module, bf.KEYS.source)
    d = tempfile.mkdtemp(prefix="endtest-selftest-")
    live, recs = os.path.join(d, "live"), []
    os.makedirs(live, exist_ok=True)
    def sig(ext, module, rid):
        with open(os.path.join(live, rid + ext), "w", encoding="utf-8") as f:
            f.write(json.dumps({"t": time.time(), "by": "dashboard", "module": module}) + "\n")
    def events(jl, kinds):
        with open(jl, encoding="utf-8") as f:
            return [e for e in (json.loads(x) for x in f if x.strip()) if e["ev"] in kinds]
    try:
        state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, bf.RESULTS, state.SEND_REASONING = 0.0, {}, "", 42, d, False
        bf.HOLD_MAX_S, bf.HOLD_POLL_S, bf.KEYS.source = 5.0, 0.05, None
        sent, on_send, st = [], {}, {"tc_forced": False}
        def stub(method, path, body, timeout, box=None):
            if path == "/tokenize":
                return {"tokens": [0] * (len(body["content"]) // 4)}
            sent.append(json.loads(json.dumps(body)))
            k = len(sent)
            if k in on_send:
                on_send.pop(k)(box)
            tc = [{"id": f"t{k}", "type": "function", "function": {
                "name": "read_log", "arguments": json.dumps({"host": "proxy01", "name": "access.log", "start_line": 1 + 100 * ((k - 1) % 4)})}}]
            if bf.KEYS.module == "tools" and st.get("tools_ans") is not None:      # 9): per case right / look-up first / no call
                i = next(j for j, c in enumerate(bf.TOOL_CASES, 1) if c[0] == body["messages"][1]["content"])
                _p, nm, ar = bf.TOOL_CASES[i - 1]
                how = "right" if body["messages"][-1]["role"] == "tool" else st["tools_ans"].get(i)
                if how == "lookup":
                    nm, ar = "list_logs", {"host": ar["host"]}
                msg = {"content": ""}
                if how:
                    msg["tool_calls"] = [{"id": f"t{k}", "type": "function", "function": {"name": nm, "arguments": json.dumps(ar)}}]
            elif bf.KEYS.module in (st.get("refs") or {}):                         # 9): the reference answer of each case
                msg = {"content": st["refs"][bf.KEYS.module].get(body["messages"][-1]["content"], "")}
            elif bf.KEYS.module != "hard":
                msg = {"content": '{"answer": "done"}'}
            elif not body.get("tools"):
                msg = {"content": json.dumps(scenario_hard.REF_ANSWER)}
                if st["tc_forced"]:
                    msg["tool_calls"] = tc
            else:
                msg = {"content": f"Note {k}: fact-{k} recorded.", "tool_calls": tc}
            return {"choices": [{"message": msg, "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                    **({"timings": {"prompt_n": 100, "prompt_per_second": 500.0, "predicted_n": 20, "predicted_per_second": 40.0 + k}}
                       if bf.KEYS.module in ("gen", "prefill") else {})}
        bf._http_once = stub
        def new_run(rid):           # what run_one does at the start of a recorded run
            state.REC = recorder.Recorder(os.path.join(live, rid + ".jsonl"))
            recs.append(state.REC)
            bf._hold_start(os.path.join(live, rid + ".hold"))
            return os.path.join(live, rid + ".jsonl")
        def run(steps):
            del sent[:]
            row, status = {}, {}
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules(steps, row, status, {}, [])
            return row, status
        hard = ("hard", lambda: bf.test_hard(16384, False, "20260101-000000", "m", 1, max_turns=6))
        forced_ok = lambda b, text, cap: ("tools" not in b and "tool_choice" not in b and b["max_tokens"] == cap
                                          and b["messages"][-1] == {"role": "user", "content": text})
        # 0) no file: the same bodies and row keys as an unrecorded run
        bf._hold_start(None)
        state.REC = recorder.NullRecorder()
        row_n, _ = run([hard])
        base = json.dumps(sent)
        jl = new_run("e0")
        row0, st0 = run([hard])
        chk(json.dumps(sent) == base and sorted(row0) == sorted(row_n) and st0.get("hard") == "ok" and len(sent) == 7
            and not events(jl, ("end_test", "force_end")), f"no file: bodies and row keys as unrecorded ({len(sent)} requests, {st0})")
        # 1) hard, .endtest made during request 3: request 4 is the forced final, the loop ends, row marked and scored
        jl = new_run("e1")
        on_send[3] = lambda box: sig(".endtest", "hard", "e1")
        row, status = run([hard])
        chk(len(sent) == 4 and json.dumps(sent[:3]) == json.dumps(json.loads(base)[:3])
            and forced_ok(sent[3], scenario_hard.HARD_FORCE, bf.HARD_FORCE_TOKENS), f"hard: request 4 is the forced final ({len(sent)} requests)")
        chk(status.get("hard") == "ok" and row.get("hard_ended_by_user") is True and row.get("hard_ended_at") == 4
            and isinstance(row.get("hard_score"), (int, float)) and row.get("hard_finished") is True,
            f"hard: row ok, ended at 4, scored: {status} {row.get('hard_ended_by_user')} {row.get('hard_ended_at')} {row.get('hard_score')}")
        ev, rq = events(jl, ("end_test",)), events(jl, ("request",))
        chk(len(ev) == 1 and ev[0]["module"] == "hard" and ev[0]["request_n"] == 4 and ev[0]["mode"] == "forced_final"
            and ev[0]["label"] == "hard turn 4", f"hard: one end_test event: {ev}")
        chk(len(rq) == 4 and rq[3]["tools"] == [] and rq[3]["max_tokens"] == bf.HARD_FORCE_TOKENS
            and scenario_hard.HARD_FORCE in json.dumps(rq[3]["new_messages"]), f"hard: the recorded request is the one sent: {rq[-1:]}")
        ff, al = events(jl, ("forced_final",)), events(jl, ("end_test", "request", "forced_final"))
        chk([e["label"] for e in rq] == ["hard turn 1", "hard turn 2", "hard turn 3", "hard final"] and [(e["id"], e["module"], e["why"]) for e in ff] == [(rq[3]["id"], "hard", "end_test")]
            and [e["ev"] for e in al[-3:]] == ["end_test", "request", "forced_final"] and "late" not in ff[0],
            f"hard: the end test's forced final labelled 'hard final', end_test / request / forced_final: {[e['label'] for e in rq]} {ff}")
        chk(not os.path.exists(os.path.join(live, "e1.endtest")), "hard: .endtest deleted when the module ends")
        # 1b) the ended row counts its forced final as the module's own at a turn cap of 3 does
        bf._hold_start(None)
        state.REC = recorder.NullRecorder()
        rc, _ = run([("hard", lambda: bf.test_hard(16384, False, "20260101-000000", "m", 1, max_turns=3))])
        ks = ("hard_turns", "hard_calls", "hard_invalid", "hard_forced_final", "hard_finished", "hard_prompt_tokens_total")
        chk([row.get(k) for k in ks] == [rc.get(k) for k in ks], f"hard: ended at 4 = turn cap 3: {[(k, row.get(k), rc.get(k)) for k in ks]}")
        # 2) the forced final's reply carries a tool call: stripped, the loop still ends
        jl = new_run("e2")
        st["tc_forced"], on_send[3] = True, (lambda box: sig(".endtest", "hard", "e2"))
        row, status = run([hard])
        st["tc_forced"] = False
        chk(len(sent) == 4 and status.get("hard") == "ok" and row.get("hard_finished") is True and row.get("hard_calls") == 3,
            f"hard: tool call in the forced reply stripped ({len(sent)} requests, calls {row.get('hard_calls')})")
        # 3) agent, scan, scanplus through chat() and http() with a recording
        for loop, text, rid in (("agent", bf.ENDTEST_FORCE, "a1"), ("scan", scan_test.SCAN_FORCE, "s1"), ("scanplus", scanplus_test.FORCE, "p1")):
            def plan(level, turn, forced, loop=loop, rid=rid):
                st["sig"] = (dict(bf.SIG["end"]), {k: list(v) for k, v in bf.SIG["labels"].items()})
                if level == 1 and turn == 3 and not forced:
                    sig(".endtest", loop, rid)
            _, out = _drive_faults(loop, plan, live=os.path.join(live, rid))
            bs, jl = _drive_faults.bodies, os.path.join(live, rid + ".jsonl")
            fb = [b for b in bs if not b.get("tools")]
            ev = events(jl, ("end_test",))
            if loop == "scanplus":
                chk(len(bs) == 6 and len(fb) == 3 and all(forced_ok(b, text, scanplus_test.FORCE_MAX_TOKENS) for b in fb)
                    and len(ev) == 3 and ev[0]["request_n"] == 4, f"scanplus: one forced final per level ({len(bs)} requests, {len(fb)} forced, {len(ev)} events)")
            else:
                cap = 3000 if loop == "scan" else bs[2]["max_tokens"]
                chk(len(bs) == 4 and fb == bs[3:] and forced_ok(bs[3], text, cap) and len(ev) == 1 and ev[0]["request_n"] == 4,
                    f"{loop}: request 4 is the forced final ({len(bs)} requests, {len(fb)} forced, {ev})")
            rq, ff = events(jl, ("request",)), events(jl, ("forced_final",))
            fids = [e["id"] for e in rq if not e["tools"]]
            chk(fids and [e["id"] for e in ff] == fids and all((e["module"], e["why"]) == (loop, "end_test") for e in ff)
                and all(e["label"] == f"{loop} final" for e in rq if e["id"] in fids) and not [e for e in rq if e["id"] not in fids and e["label"].endswith(" final")],
                f"{loop}: each end-test forced final labelled '{loop} final' with a forced_final end_test event: {[(e['id'], e['label']) for e in rq]} {ff}")
            if loop != "agent":     # the forced final counted as the module's own at a turn cap of 3 counts it
                ended, labs = st["sig"]
                if loop == "scanplus":      # labels as run_scanplus sets them (this driver calls chat() directly)
                    chk(len(labs.get(loop) or []) == 3, f"scanplus: one end_test label per level: {labs}")
                    labs = {loop: ["scanplus L1 turn 4", "scanplus L2 turn 1", "scanplus L3 turn 1"]}
                bf._endtest_counts(loop, out, ended.get(loop, 0), labs.get(loop) or [])
                _, cap = _drive_faults(loop, lambda *a: None, max_turns=3)
                ks = (["scan_turns", "scan_calls", "scan_invalid", "scan_forced_final", "scan_finished"] if loop == "scan" else
                      ["scanplus_l1_turns", "scanplus_l1_forced_final", "scanplus_forced_finals"])
                chk([out.get(k) for k in ks] == [cap.get(k) for k in ks] and (loop == "scan" or (out.get("scanplus_turns") == 3
                    and out.get("scanplus_l2_turns") == 0 and out.get("scanplus_l3_forced_final") is True)),
                    f"{loop}: ended at 4 = turn cap 3: {[(k, out.get(k), cap.get(k)) for k in ks]} turns {out.get('scanplus_turns')}")
        # 4) a file naming another module is deleted and changes nothing; a stale file is deleted at run start
        jl = new_run("e3")
        on_send[2] = lambda box: sig(".endtest", "agent", "e3")
        row, status = run([hard])
        chk(json.dumps(sent) == base and "hard_ended_by_user" not in row and not events(jl, ("end_test",))
            and not os.path.exists(os.path.join(live, "e3.endtest")), "another module's .endtest: deleted, no effect")
        sig(".endtest", "hard", "e4")
        new_run("e4")
        chk(not os.path.exists(os.path.join(live, "e4.endtest")), "stale .endtest deleted at run start")
        # 5) .endtest during a hold: the hold is released and request 3 is the forced final
        jl = new_run("e5")
        def hold_then_end(box):
            open(os.path.join(live, "e5.hold"), "w").close()
            threading.Timer(0.4, lambda: sig(".endtest", "hard", "e5")).start()
        on_send[2] = hold_then_end
        row, status = run([hard])
        ev = events(jl, ("hold", "release", "end_test"))
        chk(len(sent) == 3 and forced_ok(sent[2], scenario_hard.HARD_FORCE, bf.HARD_FORCE_TOKENS) and row.get("hard_ended_at") == 3
            and [e["ev"] for e in ev] == ["hold", "release", "end_test"] and ev[1]["auto"] is False and ev[2].get("late") is True,
            f"end test during a hold: released, then the forced final ({len(sent)} requests, {ev})")
        rq, ff = events(jl, ("request",)), events(jl, ("forced_final",))
        chk(len(rq) == 3 and rq[2]["label"] == "hard turn 3" and [(e["id"], e["why"], e.get("late")) for e in ff] == [(rq[2]["id"], "end_test", True)]
            and events(jl, ("end_test", "forced_final"))[-1]["ev"] == "forced_final",
            f"end test during a hold: the request was recorded before, so it keeps its label; forced_final late after end_test: {[e['label'] for e in rq]} {ff}")
        try:
            os.remove(os.path.join(live, "e5.hold"))
        except OSError:
            pass
        # 6) .kill naming hard made while request 3 is in flight: abandoned, force-ended, no score; the next module runs
        jl = new_run("k1")
        def kill_in_flight(box):
            st["box"] = box         # _abandon marks it dead on the main thread before ForceEnd propagates
            sig(".kill", "hard", "k1")
            t = time.time()
            while not (box or {}).get("dead") and time.time() - t < 5:
                time.sleep(0.02)
            st["abandoned"] = bool((box or {}).get("dead"))
        on_send[3], st["abandoned"], st["box"] = kill_in_flight, False, None
        row, status = run([hard, ("agent", lambda: bf.test_agent())])
        dead = bool((st["box"] or {}).get("dead"))
        ev = [(e["ev"], e.get("module"), e.get("status"), e.get("request_n")) for e in events(jl, ("force_end", "module_end"))]
        chk(dead and status.get("hard") == "force-ended by user" and row.get("hard_force_ended") is True
            and not any(k.startswith("hard_") and k != "hard_force_ended" for k in row),
            f"kill in flight: abandoned, force-ended, no hard fields: {dead} {status} {sorted(k for k in row if k.startswith('hard_'))}")
        chk(ev[:2] == [("force_end", "hard", None, 3), ("module_end", "hard", "force-ended by user", None)]
            and ev[2][1:3] == ("agent", "ok") and status.get("agent") == "ok" and any(k.startswith("agent_") for k in row)
            and not os.path.exists(os.path.join(live, "k1.kill")), f"kill in flight: events, next module ok: {ev} {status}")
        with open(os.path.join(d, "20260101-000000_m_16384_hard.json"), encoding="utf-8") as f:
            hj = json.load(f)
        chk(hj.get("force_ended") is True and hj.get("skipped") is True and "turns" in hj and "result" in hj,
            f"kill in flight: the hard file is marked force_ended, the rest kept: {sorted(hj)}")
        # 6a) the linger option _abandon packs: two u_shorts on Windows (4 bytes), two ints elsewhere (8), here and faked
        def linger(name=None):
            got, real = [], engine.request.os
            sock = types.SimpleNamespace(setsockopt=lambda level, opt, v: got.append(v), shutdown=lambda how: None)
            try:
                if name:
                    engine.request.os = types.SimpleNamespace(name=name)
                engine.request._abandon({"conn": types.SimpleNamespace(sock=sock, close=lambda: None)})
            finally:
                engine.request.os = real
            return got
        packed = (linger(), linger("nt"), linger("posix"))
        chk(packed == ([struct.pack("hh" if os.name == "nt" else "ii", 1, 0)], [struct.pack("hh", 1, 0)], [struct.pack("ii", 1, 0)])
            and [len(v[0]) for v in packed] == [4 if os.name == "nt" else 8, 4, 8], f"_abandon linger packing (here, nt, posix): {packed}")
        # 6b) an empty .kill (a writer not done yet) is left in place, no effect; rewritten naming hard, it force-ends hard
        jl = new_run("k3")
        on_send[2] = lambda box: open(os.path.join(live, "k3.kill"), "w").close()
        def kill_rewrite(box):
            st["k3_kept"] = os.path.exists(os.path.join(live, "k3.kill"))
            sig(".kill", "hard", "k3")
        on_send[3] = kill_rewrite
        row, status = run([hard])
        chk(st.get("k3_kept") is True and status.get("hard") == "force-ended by user" and len(sent) == 3,
            f"empty .kill kept, no effect; rewritten, force-ended: kept {st.get('k3_kept')} {status} {len(sent)} requests")
        # 7) one-shot module (tools), .kill between requests
        jl = new_run("k2")
        def fake_tools():
            for i in range(3):
                bf.chat([{"role": "user", "content": f"case {i}"}], 50)
                if i == 0:
                    sig(".kill", "tools", "k2")
            return {"tools_score": 3}
        row, status = run([("tools", fake_tools)])
        chk(len(sent) == 1 and status.get("tools") == "force-ended by user" and row.get("tools_force_ended") is True
            and "tools_score" not in row and len(events(jl, ("force_end",))) == 1, f"kill between one-shot requests: {len(sent)} {status} {row}")
        # 8) both files: .kill wins; .kill naming another module is deleted and ignored; a stale .kill is deleted
        jl = new_run("k3")
        on_send[2] = lambda box: (sig(".endtest", "hard", "k3"), sig(".kill", "hard", "k3"))
        row, status = run([hard])
        chk(status.get("hard") == "force-ended by user" and "hard_ended_by_user" not in row and not events(jl, ("end_test",))
            and not os.path.exists(os.path.join(live, "k3.endtest")) and not os.path.exists(os.path.join(live, "k3.kill")),
            f".kill wins over .endtest: {status}")
        jl = new_run("k4")
        on_send[2] = lambda box: sig(".kill", "agent", "k4")
        row, status = run([hard])
        chk(status.get("hard") == "ok" and json.dumps(sent) == base and not events(jl, ("force_end",))
            and not os.path.exists(os.path.join(live, "k4.kill")), f"another module's .kill: deleted, no effect: {status}")
        sig(".kill", "hard", "k5")
        new_run("k5")
        chk(not os.path.exists(os.path.join(live, "k5.kill")), "stale .kill deleted at run start")
        # 9) End test of a one-shot module: every later request answered empty without the model, the result rewritten to
        #    cover only the finished cases (all their requests answered by the model), no lenient score for it
        def run_s(steps, store):
            del sent[:]
            row, status = {}, {}
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules(steps, row, status, store, [])
            return row, status
        tools = ("tools", bf.test_tools)
        jl = new_run("o1")
        st["tools_ans"] = {1: "right", 2: "right", 3: None, 4: "right"}
        on_send[4] = lambda box: sig(".endtest", "tools", "o1")
        row, status = run([tools])
        ev, sk, rq = events(jl, ("end_test",)), events(jl, ("skipped",)), events(jl, ("request",))
        chk(len(sent) == 4 and status.get("tools") == "ok" and row.get("tools_total") == 4 and row.get("tools_ok") == 3
            and row.get("tools_reached") == 3 and row.get("tools_discovery") == 0
            and [f.get("prompt") for f in row.get("tool_fails") or []] == [bf.TOOL_CASES[2][0]]
            and row.get("tools_ended_by_user") is True and row.get("tools_ended_at") == 4 and row.get("tools_cases_planned") == 10,
            f"tools ended after case 4: scored over cases 1-4 ({len(sent)} sent, {status}, {row})")
        me = events(jl, ("module_end",))
        chk(len(me) == 1 and isinstance(row.get("tools_s"), float) and row["tools_s"] == me[0]["seconds"], f"tools_s equals module_end seconds: {row.get('tools_s')} {me}")
        i = bf.HIST_COLS.index("gen_s")
        chk({"gen_s", "prefill_s", "tools_s"} <= set(bf.HIST_COLS) and bf.HIST_COLS[i:i + 3] == ["gen_s", "prefill_s", "tools_s"]
            and bf.HIST_COLS[i + 3:i + 4] == ["reasonloop_score"], "history.csv keeps gen_s, prefill_s, tools_s together, then reasonloop")
        chk(len(ev) == 1 and ev[0]["mode"] == "skip_rest" and ev[0]["module"] == "tools" and ev[0]["request_n"] == 5
            and ev[0]["label"] == "tools 5" and len(sk) == 6 and [e["rid"] for e in sk] == [q["id"] for q in rq[4:]],
            f"tools: one end_test (skip_rest) and six skipped events: {ev} {sk}")
        row["live_file"] = os.path.join("live", "o1.jsonl")
        bf._add_lenient(row)
        chk("tools_lenient" not in row and "lenient_error" not in row, f"tools ended: no lenient score: {row.get('tools_lenient')} {row.get('lenient_error')}")
        jl = new_run("o2")
        st["tools_ans"] = {1: "right", 2: "right", 3: "right", 4: "lookup"}
        on_send[4] = lambda box: sig(".endtest", "tools", "o2")
        row, status = run([tools])
        st["tools_ans"] = None
        chk(len(sent) == 4 and status.get("tools") == "ok" and row.get("tools_ended_at") == 3 and row.get("tools_total") == 3
            and row.get("tools_ok") == 3 and row.get("tools_discovery") == 0 and not row.get("tool_fails")
            and len(events(jl, ("skipped",))) == 7, f"tools ended inside case 4's follow-up: case 4 not finished ({len(sent)} sent, {row})")
        cs = sast_cases.load("sqli")
        refs = sast_cases.reference_answers(cs, "sqli")
        st["refs"] = {"sqli": {sast_cases.build_prompt(c, "sqli"): refs[c["id"]] for c in cs}}
        jl, store = new_run("o3"), {}
        on_send[3] = lambda box: sig(".endtest", "sqli", "o3")
        row, status = run_s([("sqli", lambda: bf.test_code("sqli", store))], store)
        want, _d = sast_cases.score_set(cs[:3], {c["id"]: refs[c["id"]] for c in cs[:3]}, "sqli")
        full, _d = sast_cases.score_set(cs, {c["id"]: (refs[c["id"]] if i < 3 else "") for i, c in enumerate(cs)}, "sqli")
        own = ("sqli_s", "sqli_ended_by_user", "sqli_ended_at", "sqli_cases_planned")
        got = {k: v for k, v in row.items() if k.startswith("sqli_") and k not in own}
        chk(len(sent) == 3 and status.get("sqli") == "ok" and got == want and want != full and row.get("sqli_ended_at") == 3
            and row.get("sqli_cases_planned") == len(cs) and list((store.get("sqli") or {}).get("cases") or {}) == [c["id"] for c in cs[:3]]
            and all(store["sqli"]["metrics"].get(k) == v for k, v in want.items()),
            f"sqli ended after 3 cases: score_set over those 3 ({len(sent)} sent, {status}, {got} vs {want})")
        jl, store = new_run("o4"), {}
        sig(".endtest", "sqli", "o4")
        row, status = run_s([("sqli", lambda: bf.test_code("sqli", store))], store)
        st["refs"] = None
        chk(not sent and status.get("sqli") == "ok" and row.get("sqli_ended_by_user") is True and row.get("sqli_ended_at") == 0
            and not [k for k in row if k.startswith("sqli_") and k not in own] and "sqli" not in store,
            f"sqli ended before its first request: ok, nothing sent, no score ({len(sent)} sent, {status}, {row})")
        jl = new_run("o5")
        on_send[1] = lambda box: sig(".endtest", "gen", "o5")
        row, status = run([("gen", bf.test_gen)])
        chk(len(sent) == 1 and status.get("gen") == "ok" and row.get("gen_tps_all") == [41.0] and row.get("gen_tps") == 41.0
            and row.get("gen_ended_at") == 1 and row.get("gen_cases_planned") == len(bf.GEN_PROMPTS), f"gen ended after prompt 1: {len(sent)} {row}")
        me = events(jl, ("module_end",))
        chk(len(me) == 1 and isinstance(row.get("gen_s"), float) and row["gen_s"] == me[0]["seconds"], f"gen_s equals module_end seconds: {row.get('gen_s')} {me}")
        jl = new_run("o6")
        on_send[1] = lambda box: sig(".endtest", "prefill", "o6")
        row, status = run([("prefill", lambda: {"prefill": bf.test_prefill(4096, [0.25, 0.5, 0.8])})])
        chk(len(sent) == 1 and status.get("prefill") == "ok" and [e.get("frac") for e in row.get("prefill") or []] == [0.25]
            and row.get("prefill_ended_at") == 1 and row.get("prefill_cases_planned") == 3, f"prefill ended after depth 1: {len(sent)} {row}")
        me = events(jl, ("module_end",))
        chk(len(me) == 1 and isinstance(row.get("prefill_s"), float) and row["prefill_s"] == me[0]["seconds"], f"prefill_s equals module_end seconds: {row.get('prefill_s')} {me}")
        chk({"gen_ended_by_user", "prefill_ended_at", "tools_cases_planned", "xss_ended_at"} <= set(bf.HIST_COLS), "history.csv has the one-shot ended columns")
        want = ([f"{m}_force_ended" for m in bf.HOLD_MODULES + bf.ENDTEST_ONESHOT] + [f"{m}_held_s" for m in bf.HOLD_MODULES]
                + [f"{m}_{k}" for m in bf.HOLD_MODULES + bf.ENDTEST_ONESHOT for k in ("ended_by_user", "ended_at")]
                + [f"{m}_cases_planned" for m in bf.ENDTEST_ONESHOT])
        chk(not [k for k in want if k not in bf.HIST_COLS], f"history.csv misses {[k for k in want if k not in bf.HIST_COLS]}")
        # 10) signal_for reads files as the dashboard writes them (UTF-8, one JSON line, CRLF, temp name + os.replace)
        sw, got = {"t": 1.0, "by": "dashboard", "module": "hard"}, {}
        for kind in ("hold", "endtest", "kill"):
            tmp = os.path.join(live, f"sf.{kind}.tmp")
            with open(tmp, "wb") as f:
                f.write(json.dumps(sw).encode("utf-8") + b"\r\n")
            os.replace(tmp, os.path.join(live, f"sf.{kind}"))
            got[kind] = bf.signal_for(d, "sf", kind)
        chk(got == {k: sw for k in ("hold", "endtest", "kill")} and os.path.exists(os.path.join(live, "sf.kill")), f"signal_for: dashboard files: {got}")
        open(os.path.join(live, "sf.kill"), "w").close()
        open(os.path.join(live, "sf.hold"), "w").close()
        chk(bf.signal_for(d, "sf", "kill") is None and bf.signal_for(d, "sf", "hold") == {} and bf.signal_for(d, "nope", "endtest") is None
            and bf.signal_for(d, "../live/sf", "hold") is None and bf.signal_for(d, "sf", "other") is None
            and os.path.exists(os.path.join(live, "sf.kill")), "signal_for: unreadable None (hold {}), missing None, separator None, never deletes")
        chk({"hard_force_ended", "tools_force_ended", "juiceshop_force_ended"} <= set(bf.HIST_COLS), "history.csv has the force-ended columns")
        chk({"agent_ended_by_user", "hard_ended_at", "scan_ended_at", "scanplus_ended_by_user"} <= set(bf.HIST_COLS), "history.csv has the ended columns")
    except Exception as e:
        import traceback
        fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")
    finally:
        (state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once, bf.HOLD_MAX_S, bf.HOLD_POLL_S,
         bf.KEYS.module, bf.KEYS.source) = saved
        bf._hold_start(None)
        for r in recs:
            try:
                r.f and r.f.close()
            except Exception:
                pass
        shutil.rmtree(d, ignore_errors=True)
    return fails

def selftest_hold():
    """Hold between requests (<RESULTS>/live/<id>.hold): a held hard run waits before its next request, records hold and
    release, sends the same bodies and leaves the held time out of its seconds; maximum hold, other modules and paths,
    stale file, --no-record and Ctrl+C during a hold."""
    import contextlib, io, shutil, tempfile
    fails = []
    def chk(c, m):
        if not c:
            fails.append(m)
    saved = (state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once, bf.HOLD_MAX_S, bf.HOLD_POLL_S, bf.KEYS.module, bf.KEYS.source)
    d = tempfile.mkdtemp(prefix="hold-selftest-")
    live, recs = os.path.join(d, "live"), []
    try:
        state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, bf.RESULTS, state.SEND_REASONING = 0.0, {}, "", 42, d, False
        bf.HOLD_MAX_S, bf.HOLD_POLL_S, bf.KEYS.source = 5.0, 0.05, None
        sent, times, on_send = [], [], {}
        def plen(body):
            n = sum(len(m.get("content") or "") + len(json.dumps(m.get("tool_calls") or [])) for m in body["messages"])
            return (n + len(json.dumps(body.get("tools") or []))) // 4
        def stub(method, path, body, timeout, box=None):
            if path == "/tokenize":
                return {"tokens": [0] * (len(body["content"]) // 4)}
            sent.append(json.loads(json.dumps(body)))
            times.append(time.time())
            k = len(sent)
            if k in on_send:
                on_send.pop(k)()
            if not body.get("tools"):
                msg = {"content": json.dumps(scenario_hard.REF_ANSWER)}
            else:
                msg = {"content": f"Note {k}: fact-{k} recorded.", "tool_calls": [{"id": f"t{k}", "type": "function", "function": {
                    "name": "read_log", "arguments": json.dumps({"host": "proxy01", "name": "access.log", "start_line": 1 + 100 * ((k - 1) % 4)})}}]}
            return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": plen(body), "completion_tokens": 20}}
        bf._http_once = stub
        def new_run(rid):           # what run_one does at the start of a recorded run
            state.REC = recorder.Recorder(os.path.join(live, rid + ".jsonl"))
            recs.append(state.REC)
            bf._hold_start(os.path.join(live, rid + ".hold"))
            return os.path.join(live, rid + ".hold"), os.path.join(live, rid + ".jsonl")
        def events(jl, kinds=("hold", "release")):
            with open(jl, encoding="utf-8") as f:
                return [e for e in (json.loads(x) for x in f if x.strip()) if e["ev"] in kinds]
        def hard_run():
            del sent[:], times[:]
            row, status, errs = {}, {}, []
            t = time.time()
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules([("hard", lambda: bf.test_hard(16384, False, "20260101-000000", "m", 1, max_turns=4))], row, status, {}, errs)
            return row, time.time() - t, status
        chat_req = lambda: bf.http("POST", "/v1/chat/completions", {"messages": [{"role": "user", "content": "x"}], "max_tokens": 5})
        def timed(fn):
            t = time.time()
            fn()
            return time.time() - t
        # 1) a run that is never held: no new field
        hold, jl = new_run("r1")
        row0, wall0, st0 = hard_run()
        base = json.dumps(sent)
        chk(st0.get("hard") == "ok" and "hard_held_s" not in row0 and len(sent) >= 4 and not events(jl),
            f"unheld run: ok, no held field, no hold event: {st0} {len(sent)}")
        # 2) a hold made after request 2 and deleted 1 s later delays request 3
        hold, jl = new_run("r2")
        def make_hold():
            open(hold, "w").close()
            threading.Timer(1.0, lambda: os.path.exists(hold) and os.remove(hold)).start()
        on_send[2] = make_hold
        row1, wall1, st1 = hard_run()
        chk(json.dumps(sent) == base, "held run: request bodies identical to the unheld run")
        rs = events(jl, ("response",))
        chk(len(rs) == len(sent) and max(e["wall_s"] for e in rs) < 0.5, f"held run: response wall_s leaves the hold out: {[e['wall_s'] for e in rs]}")
        chk(len(times) >= 3 and times[2] - times[1] >= 0.9, f"held run: request 3 waits for the file to go: {[round(t - times[0], 2) for t in times]}")
        ev = events(jl)
        chk(len(ev) == 2 and ev[0]["ev"] == "hold" and ev[0]["module"] == "hard" and ev[0]["request_n"] == 3 and ev[0]["label"] == "hard turn 3"
            and ev[1]["ev"] == "release" and ev[1]["held_s"] > 0 and ev[1]["auto"] is False and ev[1]["request_n"] == 3,
            f"held run: hold then release events: {ev}")
        held = row1.get("hard_held_s") or 0
        chk(held >= 0.9 and isinstance(row1.get("hard_s"), (int, float)) and row1["hard_s"] < wall1 - 0.8
            and abs(wall1 - row1["hard_s"] - held) < 0.5, f"held run: hard_held_s {held}, hard_s {row1.get('hard_s')}, wall {wall1:.2f}")
        me = events(jl, ("module_end",))
        chk(me and me[-1]["seconds"] < wall1 - 0.8, f"held run: module_end seconds exclude the hold: {me}")
        # 3) maximum hold: auto release, the same file holds nothing more, a re-made file holds again
        hold, jl = new_run("r3")
        bf.HOLD_MAX_S, bf.KEYS.module = 0.3, "hard"
        open(hold, "w").close()
        t1, t2 = timed(chat_req), timed(chat_req)
        ev = events(jl)
        chk(t1 >= 0.3 and t2 < 0.2 and [e["ev"] for e in ev] == ["hold", "release"] and ev[1]["auto"] is True,
            f"max hold: auto release, then not held again by the same file: {t1:.2f} {t2:.2f} {ev}")
        os.remove(hold)
        chat_req()
        open(hold, "w").close()
        t3 = timed(chat_req)
        chk(t3 >= 0.3 and len(events(jl)) == 4, f"max hold: a file deleted and made again holds again: {t3:.2f}")
        # 4) a one-shot module and /tokenize never wait
        state.HOLD["stuck"] = None
        n0 = len(events(jl))
        bf.KEYS.module = "tools"
        t4 = timed(chat_req)
        bf.KEYS.module = "hard"
        t5 = timed(lambda: bf.http("POST", "/tokenize", {"content": "abcd"}))
        chk(t4 < 0.2 and t5 < 0.2 and len(events(jl)) == n0, f"tools and /tokenize ignore the hold file: {t4:.2f} {t5:.2f}")
        # 5) a stale hold file at run start is deleted and holds nothing; --no-record never holds
        chk(os.path.exists(hold), "stale: hold file present before the run starts")
        hold2, jl = new_run("r3")
        chk(not os.path.exists(hold2) and timed(chat_req) < 0.2 and not events(jl)[n0:], "stale: hold file deleted at run start, nothing held")
        # run_one itself: a stale .hold at the recording path is gone once the run has started, and the hold is cleared when it returns
        g = _engine.bf_globals()
        sk = ("port_in_use", "vram_used_mib", "free_ram_gb", "total_ram_gb", "top_ram_procs", "vm_ram_mb", "start_server", "wait_ready", "stop_server", "_module_table")
        g0 = {k: g[k] for k in sk}
        snap = (state.RECORD, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.TEMP_SET, state.FINAL_REASK,
                state.RBUDGET_ADD, state.RBUDGET_CTX, state.RBUDGET_RUN, state.REC, state.FORK, bf.KEYS.module)
        mpath = os.path.join(d, "m-hold.gguf")
        open(mpath, "w").close()
        hcfg = {"llama_server": os.path.join(d, "srv.exe"), "base_args": [], "models": {}, "prefill_fractions": [0.25]}
        hstamp, hname, hctx = "20260103-000001", "holdm", 4096
        hrel = f"live/{hstamp}_{hname}_{hctx}.jsonl"          # the same join run_one uses for the recording's .hold
        hpath = os.path.join(d, hrel[:-len(".jsonl")] + ".hold")
        open(hpath, "w").close()
        seen = {}
        class _P:
            def poll(self):
                return None
        def probe():
            seen["gone"] = not os.path.exists(hpath)
            seen["during"] = state.HOLD_PATH
            return {}
        def table_of(cfg_, ctx, guard, stamp_, name, rep, store):
            t = {m: (lambda: {}) for m in bf.MODULES}
            t["gen"] = probe
            return t
        g.update(port_in_use=lambda: False, vram_used_mib=lambda: 1000, free_ram_gb=lambda: 10.0, total_ram_gb=lambda: 32.0,
                 top_ram_procs=lambda n=5: [], vm_ram_mb=lambda: None, start_server=lambda cfg_, mcfg, ctx, logpath: (_P(), None),
                 wait_ready=lambda proc, timeout_s, logpath: (1.0, None), stop_server=lambda proc, log: None, _module_table=table_of, RECORD=True)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_one(hcfg, hname, {"path": mpath, "args": []}, hctx, hstamp, ["gen"], 1)
        finally:
            g.update(g0)
            (state.RECORD, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.TEMP_SET, state.FINAL_REASK,
             state.RBUDGET_ADD, state.RBUDGET_CTX, state.RBUDGET_RUN, state.REC, state.FORK, bf.KEYS.module) = snap
        chk(seen.get("gone") is True and seen.get("during") == hpath and state.HOLD_PATH is None, "run_one starts and ends the hold")
        bf._hold_start(None)
        open(hold2, "w").close()
        chk(timed(chat_req) < 0.2, "no recording (--no-record): no hold")
        # 6) Ctrl+C during a hold propagates and records the release
        hold, jl = new_run("r6")
        bf.HOLD_MAX_S = 5.0
        open(hold, "w").close()
        def boom():
            raise KeyboardInterrupt()
        bf.KEYS.poll, got = boom, None
        try:
            chat_req()
        except KeyboardInterrupt:
            got = True
        finally:
            del bf.KEYS.poll
        ev = events(jl)
        chk(got and [e["ev"] for e in ev] == ["hold", "release"] and "held_s" in ev[1] and ev[1]["auto"] is False,
            f"Ctrl+C during a hold: propagates, release recorded: {got} {ev}")
        # direct: held seconds come out of scanplus's own and level seconds, and out of juiceshop's seconds
        state.HOLD.update(held={"scanplus": 10.0, "juiceshop": 5.0}, parts={2: 6.0, 3: 4.0})
        res = {"scanplus_s": 100, "scan_s": 100, "scanplus_l1_s": 20, "scanplus_l2_s": 40, "scanplus_l3_s": 30}
        bf._hold_adjust("scanplus", res, ({}, {}))
        chk(res == {"scanplus_s": 90, "scan_s": 90, "scanplus_l1_s": 20, "scanplus_l2_s": 34, "scanplus_l3_s": 26, "scanplus_held_s": 10},
            f"scanplus: held time out of its seconds and the held levels' seconds: {res}")
        res = {"juice_s": 50, "scan_s": 50, "juiceshop_score": 3}
        bf._hold_adjust("juiceshop", res, ({}, {}))
        chk(res == {"juice_s": 45, "scan_s": 45, "juiceshop_score": 3, "juiceshop_held_s": 5}, f"juiceshop: held time out of its seconds: {res}")
    except Exception as e:
        import traceback
        fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")
    finally:
        (state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once, bf.HOLD_MAX_S, bf.HOLD_POLL_S,
         bf.KEYS.module, bf.KEYS.source) = saved
        bf._hold_start(None)
        for r in recs:
            try:
                r.f and r.f.close()
            except Exception:
                pass
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_runcontrol", [selftest_hold, selftest_endtest]))
