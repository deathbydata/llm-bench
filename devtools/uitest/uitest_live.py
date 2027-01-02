"""Live monitor playback (playhead, transport bar, scrubber, keyboard) in ONE headless Edge instance on temp recordings.
Asserts on DOM text and attributes only.  Run: uv run --no-project python devtools/uitest/uitest_live.py"""
import json, os, re, shutil, subprocess, sys, tempfile, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))     # the worktree root: dashboard.py and friends
import dashboard
import uihelp
from uitest import WS, ok, fails, passes, EVENTS

DBG = uihelp.free_port()      # a free debug port per run
FIN, ACT = "20260101-100000_alpha_4096", "20260102-100000_beta_4096"
FEED = "20260103-100000_gamma_4096"
SCR = "20251231-100000_kappa_4096"
CONT = "20260107-100000_eta_4096"
EMP = "20260110-100000_kappa2_4096"
EVN = "20260109-100000_iota_4096"
RSN = "20260108-100000_theta_4096"
R6 = ("six thousand chars of thinking " * 300)[:5960] + "END-SIX-THOUSAND-MARK-ZZZ-0123456789ab"[:40].ljust(40, "x")
R20 = ("w" * 19960) + "END-TWENTY-THOUSAND-MARK-ZZZ-01234567"[:40].ljust(40, "x")


def turn(rid, module, label, t, tool=False, dt=0.5, system=None, attempt=None):
    nm = [{"role": "system", "content": system}] if system else []
    at = {"attempt": attempt} if attempt and attempt >= 2 else {}      # the recorder writes attempt only from the second one on
    ev = [{"t": t, "ev": "request", "id": rid, "module": module, "label": label, "n_messages": 2, "new_messages": nm, "max_tokens": 512},
          {"t": t + dt, "ev": "response", "id": rid, "content": None if tool else "answer " + label, "prompt_tokens": 400 + rid, "gen_tokens": 30 + rid, "tg_tps": 20.0 + rid, "pp_tps": 300.0,
           "wall_s": 1.5, "finish_reason": "tool_calls" if tool else "stop", "tool_calls": [{"name": "read_file", "arguments": "{}"}] if tool else []}]
    if tool:
        ev.append({"t": t + 2 * dt, "ev": "tool_result", "id": rid, "result": "file contents", "flags": []})
    for e in ev:
        e.update(at)
    return ev


CHK = lambda ok_: [{"id": "a", "name": "a", "ok": True}, {"id": "b", "name": "b", "ok": ok_}]
RET, OLD, FORK = "20260104-100000_delta_4096", "20260105-100000_eps_4096", "20260106-100000_zeta_4096"


def retry_rec(res):
    """gen done; tools attempt 1 ended by a retry (accepted, id c1); a refused goto (c2); tools attempt 2 running; sast still queued.  Plan: gen, tools, tools, sast (2 done)."""
    b = time.time() - 40
    ev = [{"t": b, "ev": "run_start", "v": 1, "model": "delta", "ctx": 4096, "stamp": "s4", "tests": ["gen", "tools", "sast"],
           "plans": {"gen": [2, "cases", True], "tools": [4, "cases", True], "sast": [3, "cases", True]}}]
    ev.append({"t": b + 1, "ev": "module_start", "module": "gen", "total": 2, "unit": "cases", "bounded": True})
    for i in (1, 2):
        ev += turn(i, "gen", f"gen c{i}", b + 1 + i, dt=0.2)
        ev.append({"t": b + 2 + i, "ev": "score", "module": "gen", "label": f"gen c{i}", "checks": CHK(True), "detail": None})
    ev.append({"t": b + 8, "ev": "module_end", "module": "gen", "status": "ok", "headline": "gen ok", "seconds": 7.0})
    ev.append({"t": b + 9, "ev": "module_start", "module": "tools", "total": 4, "unit": "cases", "bounded": True})
    ev += turn(3, "tools", "tools t1", b + 10, dt=0.2)
    ev.append({"t": b + 11, "ev": "score", "module": "tools", "label": "tools t1", "checks": CHK(True), "detail": None})
    ev += turn(4, "tools", "tools t2", b + 12, dt=0.2)
    ev.append({"t": b + 14, "ev": "module_end", "module": "tools", "status": "ended", "headline": "retried", "seconds": 5.0})
    ev.append({"t": b + 14.5, "ev": "test_retry", "id": "c1", "module": "tools", "attempt": 2, "prev_s": 5.0})
    ev.append({"t": b + 14.6, "ev": "plan", "modules": ["gen", "tools", "tools", "sast"], "done": 2, "reason": "retry", "id": "c1"})
    ev.append({"t": b + 14.7, "ev": "problem", "kind": "cmd_refused", "id": "c2", "op": "goto", "module": "hard", "reason": "already pending"})
    ev.append({"t": b + 14.75, "ev": "problem", "kind": "cmd_refused", "id": "", "op": "", "module": "", "reason": "command file too large"})
    ev.append({"t": b + 14.2, "ev": "end_test", "mode": "end_test", "module": "tools", "op": "retry", "id": "c1"})
    ev.append({"t": b + 15, "ev": "module_start", "module": "tools", "attempt": 2, "total": 4, "unit": "cases", "bounded": True})
    ev += turn(5, "tools", "tools t1", b + 16, dt=0.2, attempt=2)
    ev.append({"t": b + 17, "ev": "score", "module": "tools", "label": "tools t1", "attempt": 2, "checks": CHK(False), "detail": None})
    write(res, RET, ev)
    with open(os.path.join(res, "live", RET + ".cmd.jsonl"), "w") as f:
        for c in ({"id": "c1", "t": b + 14.4, "by": "user", "op": "retry", "module": "tools"}, {"id": "c2", "t": b + 14.5, "by": "agent", "op": "goto", "module": "hard"}):
            f.write(json.dumps(c) + "\n")
    now = time.time()      # an old-style recording (no attempt, no plan) and a fork replay
    write(res, OLD, [{"t": now - 10, "ev": "run_start", "v": 1, "model": "eps", "ctx": 4096, "stamp": "s5", "tests": ["gen"], "plans": {"gen": [5, "cases", True]}},
                     {"t": now - 9, "ev": "module_start", "module": "gen", "total": 5, "unit": "cases", "bounded": True}] + turn(1, "gen", "gen c1", now - 8, dt=0.2))
    write(res, FORK, [{"t": now - 10, "ev": "run_start", "v": 1, "model": "zeta", "ctx": 4096, "stamp": "s6", "tests": ["alpha"], "plans": {"alpha": [5, "turns", False]},
                       "fork": {"of": FIN, "request_n": 2, "mode": "replay"}}, {"t": now - 9, "ev": "module_start", "module": "alpha", "total": 5, "unit": "turns", "bounded": False}] + turn(1, "alpha", "alpha q01", now - 8, dt=0.2, system="You are the alpha agent."))


PLN = "20260111-100000_lambda_4096"


def plan_rec(res):
    """gen done, tools running, sast / cap / hard pending, scan dropped before it ran.  Plan: gen, tools, sast, cap, hard (1 done)."""
    b = time.time() - 30
    ev = [{"t": b, "ev": "run_start", "v": 1, "model": "lambda", "ctx": 4096, "stamp": "s7", "tests": ["gen", "tools", "sast", "cap", "hard", "scan"],
           "plans": {k: [2, "cases", True] for k in ("gen", "tools", "sast", "cap", "hard", "scan")}},
          {"t": b + 1, "ev": "module_start", "module": "gen", "total": 2, "unit": "cases", "bounded": True}]
    ev += turn(1, "gen", "gen c1", b + 2, dt=0.2)
    ev.append({"t": b + 5, "ev": "module_end", "module": "gen", "status": "ok", "headline": "gen ok", "seconds": 4.0})
    ev.append({"t": b + 6, "ev": "module_start", "module": "tools", "total": 2, "unit": "cases", "bounded": True})
    ev += turn(2, "tools", "tools t1", b + 7, dt=0.2)
    ev.append({"t": b + 8, "ev": "test_dropped", "id": "d0", "module": "scan"})
    ev.append({"t": b + 8.1, "ev": "plan", "modules": ["gen", "tools", "sast", "cap", "hard"], "done": 1, "reason": "drop", "id": "d0"})
    write(res, PLN, ev)


def write(res, name, evs, mode="w"):
    with open(os.path.join(res, "live", name + ".jsonl"), mode) as f:
        f.write("".join(json.dumps(e) + "\n" for e in evs))


def finished(res):
    t0 = time.time() - 5000
    ev = [{"t": t0, "ev": "run_start", "v": 1, "model": "alpha", "ctx": 4096, "stamp": "s", "tests": ["alpha", "beta"], "plans": {"alpha": [8, "turns", False], "beta": [6, "turns", False]}}]
    t, rid = t0 + 1, 0
    for mod, n in (("alpha", 8), ("beta", 6)):
        ev.append({"t": t, "ev": "module_start", "module": mod, "total": n, "unit": "turns", "bounded": False}); t += 0.5
        for i in range(1, n + 1):
            rid += 1
            ev += turn(rid, mod, f"{mod} q{i:02d}", t, tool=i % 3 == 0, system="You are the alpha agent." if mod == "alpha" and i == 1 else None)
            if mod == "beta" and i == 6: ev.pop()      # like scanplus: a tool call with no tool_result event; the scrubber still marks it
            t += 3.0 if rid == 6 else 1.6
            if mod == "alpha" and i == 5:
                ev.append({"t": t, "ev": "problem", "kind": "no-tool-call", "module": mod, "label": f"{mod} q{i:02d}", "text": "the model answered without calling a tool"}); t += 0.5
        ev.append({"t": t, "ev": "module_end", "module": mod, "status": "ok", "headline": "done", "seconds": 12.0}); t += 0.5
    ev.append({"t": t, "ev": "run_end", "status": "ok"})
    write(res, FIN, ev)
    return len(ev)


def feed_rec(res):
    """alpha (3 turns), gen (6 one-shot cases, one failing), beta listed in run_start but never started"""
    t0 = time.time() - 4000
    ev = [{"t": t0, "ev": "run_start", "v": 1, "model": "gamma", "ctx": 4096, "stamp": "s3", "tests": ["alpha", "gen", "beta"], "plans": {"alpha": [3, "turns", False], "gen": [6, "cases", True], "beta": [4, "turns", False]}}]
    t, rid, mid = t0 + 1, 0, None
    ev.append({"t": t, "ev": "module_start", "module": "alpha", "total": 3, "unit": "turns", "bounded": False}); t += 0.5
    for i in range(1, 4):
        rid += 1; ev += turn(rid, "alpha", f"alpha q{i:02d}", t); t += 1.6
    ev.append({"t": t, "ev": "final_reask", "module": "alpha", "n": 2}); t += 0.3
    ev.append({"t": t, "ev": "final_missed", "module": "alpha", "kind": "no_json"}); t += 0.3
    ev.append({"t": t, "ev": "module_end", "module": "alpha", "status": "ok", "headline": "alpha fine", "seconds": 5.0}); t += 0.5
    ev.append({"t": t, "ev": "module_start", "module": "gen", "total": 6, "unit": "cases", "bounded": True}); t += 0.5
    for i in range(1, 7):
        rid += 1; ev += turn(rid, "gen", f"gen c{i}", t); t += 1.0
        ev.append({"t": t, "ev": "score", "module": "gen", "label": f"gen c{i}", "checks": [{"id": "a", "name": "a", "ok": True}, {"id": "b", "name": "b", "ok": i != 4}], "detail": None}); t += 0.3
        if i == 3:
            mid = len(ev)
    ev.append({"t": t, "ev": "problem", "kind": "slow", "module": "gen", "label": "gen c6", "text": "case was slow"}); t += 0.3
    ev.append({"t": t, "ev": "module_end", "module": "gen", "status": "ok", "headline": "5 of 6 pass", "seconds": 9.0}); t += 0.5
    ev.append({"t": t, "ev": "run_end", "status": "ok"})
    write(res, FEED, ev)
    return len(ev), mid


def scr_rec(res):
    """hard (10 checks, all failed), agent (finished, 4/4 from the whole-row event), sast (running, 5 files, 3 requests, two scored: one pass, one 1/2)"""
    t0 = time.time() - 6000
    ev = [{"t": t0, "ev": "run_start", "v": 1, "model": "kappa", "ctx": 4096, "stamp": "s7", "tests": ["hard", "agent", "sast"], "plans": {"hard": [1, "turns", False], "agent": [1, "turns", False], "sast": [5, "files", True]}}]
    t = t0 + 1
    ev.append({"t": t, "ev": "module_start", "module": "hard", "total": 1, "unit": "turns", "bounded": False}); t += 0.5
    ev += turn(1, "hard", "hard turn 1", t); t += 1.6
    ev.append({"t": t, "ev": "score", "module": "hard", "label": "hard", "checks": [{"id": f"f{i}", "name": f"f{i}", "ok": False} for i in range(10)], "detail": None}); t += 0.2
    ev.append({"t": t, "ev": "module_end", "module": "hard", "status": "ok", "headline": "hard done", "seconds": 3.0}); t += 0.5
    ev.append({"t": t, "ev": "module_start", "module": "agent", "total": 1, "unit": "turns", "bounded": False}); t += 0.5
    ev += turn(2, "agent", "agent turn 1", t); t += 1.6
    ev.append({"t": t, "ev": "module_end", "module": "agent", "status": "ok", "headline": "agent done", "seconds": 3.0}); t += 0.3
    ev.append({"t": t, "ev": "score", "module": "agent", "label": "agent", "checks": None, "detail": {"agent_score": 4}}); t += 0.5
    ev.append({"t": t, "ev": "module_start", "module": "sast", "total": 5, "unit": "files", "bounded": True}); t += 0.5
    for i in (1, 2, 3):
        ev += turn(2 + i, "sast", f"sast g{i}", t); t += 1.0
        if i < 3:
            ev.append({"t": t, "ev": "score", "module": "sast", "label": f"sast g{i}", "checks": [{"id": "a", "name": "a", "ok": True}] + ([{"id": "b", "name": "b", "ok": False}] if i == 2 else []), "detail": None}); t += 0.3
    write(res, SCR, ev)
    os.utime(os.path.join(res, "live", SCR + ".jsonl"), (t0, t0))


def cont_rec(res):
    """alpha: turn 1 cut off and continued (a 'continue 1' request), a dropped continuation, turn 2 after the continuation, one problem"""
    t0 = time.time() - 3000
    ev = [{"t": t0, "ev": "run_start", "v": 1, "model": "eta", "ctx": 4096, "stamp": "s7", "tests": ["alpha"], "plans": {"alpha": [2, "turns", False]}},
          {"t": t0 + 1, "ev": "module_start", "module": "alpha", "total": 2, "unit": "turns", "bounded": False}]
    ev += turn(1, "alpha", "alpha q01", t0 + 2, system="You are the alpha agent.")
    ev.append({"t": t0 + 3, "ev": "continue", "module": "alpha", "n": 2})
    ev += turn(2, "alpha", "alpha q01 continue 2", t0 + 3.2)
    ev.append({"t": t0 + 4, "ev": "continue_dropped", "module": "alpha", "n": 3, "why": "no overlap"})
    ev += turn(3, "alpha", "alpha q02", t0 + 5)
    ev.append({"t": t0 + 6, "ev": "problem", "kind": "slow", "module": "alpha", "label": "alpha q02", "text": "turn was slow"})
    ev.append({"t": t0 + 7, "ev": "module_end", "module": "alpha", "status": "ok", "headline": "alpha fine", "seconds": 6.0})
    ev.append({"t": t0 + 8, "ev": "run_end", "status": "ok"})
    write(res, CONT, ev)


def events_rec(res):
    """scanplus (unit 'passes x turns', 6): turn 1, a compaction then turn 2, a forced final (turn cap) with a re-ask piece, module end, then 5 per-finding score
    events after it.  agent: a request turned into the forced final by End test.  tools (unit cases, 3): two case scores and one error-case score after the end."""
    t0 = time.time() - 2000
    ev = [{"t": t0, "ev": "run_start", "v": 1, "model": "iota", "ctx": 4096, "stamp": "s9", "tests": ["scanplus", "agent", "tools"],
           "plans": {"scanplus": [6, "passes x turns", False], "agent": [16, "turns", False], "tools": [3, "cases", True]}},
          {"t": t0 + 1, "ev": "module_start", "module": "scanplus", "total": 6, "unit": "passes x turns", "bounded": False}]
    ev += turn(1, "scanplus", "scanplus L1 turn 1", t0 + 2, tool=True, dt=0.2)
    ev.append({"t": t0 + 4.9, "ev": "compact", "id": 2, "module": "scanplus", "changed": [{"index": 3, "role": "tool", "before_len": 900, "after_len": 40, "content": "x"}], "n_changed": 2, "chars_before": 12000, "chars_after": 3400})
    ev += turn(2, "scanplus", "scanplus L1 turn 2", t0 + 5, dt=0.2)
    ev += turn(3, "scanplus", "scanplus L1 final", t0 + 6, dt=0.2)
    ev.append({"t": t0 + 6.5, "ev": "forced_final", "id": 3, "module": "scanplus", "why": "turn_cap"})
    ev += turn(4, "scanplus", "scanplus L1 final re-ask 1", t0 + 7, dt=0.2)
    ev.append({"t": t0 + 8, "ev": "problem", "kind": "no_answer", "module": "scanplus", "text": "no final answer"})
    ev.append({"t": t0 + 9, "ev": "module_end", "module": "scanplus", "status": "ok", "headline": "scanplus done", "seconds": 8.0})
    for i in range(5):
        ev.append({"t": t0 + 10 + i * 0.1, "ev": "score", "module": "scanplus", "label": f"scanplus L1 item{i}", "checks": CHK(True), "detail": None})
    ev.append({"t": t0 + 11, "ev": "module_start", "module": "agent", "total": 16, "unit": "turns", "bounded": False})
    ev += turn(5, "agent", "agent final", t0 + 12, dt=0.2)
    ev.append({"t": t0 + 12.1, "ev": "end_test", "mode": "end_test", "module": "agent"})
    ev.append({"t": t0 + 12.3, "ev": "forced_final", "id": 5, "module": "agent", "why": "end_test"})
    ev.append({"t": t0 + 13, "ev": "module_end", "module": "agent", "status": "ok", "headline": "agent done", "seconds": 2.0})
    ev.append({"t": t0 + 14, "ev": "module_start", "module": "tools", "total": 3, "unit": "cases", "bounded": True})
    for i in (1, 2):
        ev += turn(5 + i, "tools", f"tools t{i}", t0 + 15 + i, dt=0.2)
        ev.append({"t": t0 + 15.5 + i, "ev": "score", "module": "tools", "label": f"tools t{i}", "checks": CHK(True), "detail": None})
    ev.append({"t": t0 + 20, "ev": "module_end", "module": "tools", "status": "ok", "headline": "tools done", "seconds": 5.0})
    ev.append({"t": t0 + 20.1, "ev": "score", "module": "tools", "label": "tools 3", "checks": [{"id": "called", "name": "error: boom", "ok": False}], "detail": None})
    ev.append({"t": t0 + 21, "ev": "run_end", "status": "ok"})
    write(res, EVN, ev)


def reason_rec(res):
    """three requests: reasoning of 6,000 chars, exactly 20,000 chars (the recorder cap), and a short one"""
    t0 = time.time() - 30
    ev = [{"t": t0, "ev": "run_start", "v": 1, "model": "theta", "ctx": 4096, "stamp": "s8", "tests": ["alpha"], "plans": {"alpha": [3, "turns", False]}},
          {"t": t0 + 1, "ev": "module_start", "module": "alpha", "total": 3, "unit": "turns", "bounded": False}]
    for i, r in enumerate((R6, R20), 1):
        te = turn(i, "alpha", f"alpha q{i:02d}", t0 + 2 + 3 * i)
        te[1]["reasoning"] = r
        ev += te
    write(res, RSN, ev)


def empty_rec(res):
    """alpha: turn 1 gets an empty reply, sent again once ('empty retry 1'), then turn 2; the run started three days ago and has ended"""
    t0 = time.time() - 3 * 86400
    ev = [{"t": t0, "ev": "run_start", "v": 1, "model": "kappa2", "ctx": 4096, "stamp": "s9", "tests": ["alpha"], "plans": {"alpha": [2, "turns", False]}},
          {"t": t0 + 1, "ev": "module_start", "module": "alpha", "total": 2, "unit": "turns", "bounded": False}]
    ev += turn(1, "alpha", "alpha q01", t0 + 2, system="You are the alpha agent.")
    ev.append({"t": t0 + 3, "ev": "empty_retry", "module": "alpha", "n": 1})
    ev += turn(2, "alpha", "alpha q01 empty retry 1", t0 + 3.2)
    ev += turn(3, "alpha", "alpha q02", t0 + 5)
    ev.append({"t": t0 + 7, "ev": "module_end", "module": "alpha", "status": "ok", "headline": "alpha fine", "seconds": 6.0})
    ev.append({"t": t0 + 8, "ev": "run_end", "status": "ok"})
    write(res, EMP, ev)


def main():
    hard = threading.Timer(600, lambda: (print("HARD TIMEOUT 600 s"), summary(), os._exit(2))); hard.daemon = True; hard.start()
    # The fixtures that must count as running (ACT, OLD, FORK, RET, RSN) have no run_end, and the server calls a file active only while its last event is younger than
    # LIVE_ACTIVE_S (120 s).  On a busy machine the test reaches them later than that, so they went inactive and their pages looked different.  One hour keeps them
    # active for the whole run and still leaves SCR (last event 6000 s old, deliberately not active) inactive.
    dashboard.LIVE_ACTIVE_S = 3600
    tmp = tempfile.mkdtemp(prefix="dash-live-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(os.path.join(res, "live"))
    nfin = finished(res)
    nfeed, midfeed = feed_rec(res)
    cont_rec(res)
    empty_rec(res)
    scr_rec(res)
    reason_rec(res)
    events_rec(res)
    now = time.time()
    act_ev = [{"t": now - 20, "ev": "run_start", "v": 1, "model": "beta", "ctx": 4096, "stamp": "s2", "tests": ["alpha"], "plans": {"alpha": [20, "turns", False]}},
              {"t": now - 19, "ev": "module_start", "module": "alpha", "total": 20, "unit": "turns", "bounded": False}]
    for i in range(1, 4):
        act_ev += turn(i, "alpha", f"alpha q{i:02d}", now - 18 + 3 * i, tool=i == 2, dt=0.3)
    write(res, ACT, act_ev)
    ro = dashboard.Control(res, False, os.path.join(tmp, "none.json")); ro.port_busy = lambda port=dashboard.BENCH_PORT: False
    srv = dashboard.make_server(res, 0, ctl=ro)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = uihelp.start_edge(tmp, DBG, "1500,1100")
    try:
        ws = uihelp.connect(WS, DBG)
        ws.call("Emulation.setDeviceMetricsOverride", width=1500, height=1100, deviceScaleFactor=1, mobile=False)

        def ev(js, secs=20):
            """Evaluate; a read of an element that is not there yet (the page is still loading or re-rendering) is retried for up to `secs` s before it counts as an error."""
            t0 = time.time()
            while True:
                r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
                if "exceptionDetails" not in r:
                    return r["result"].get("value")
                if time.time() - t0 > secs:
                    raise RuntimeError(json.dumps(r["exceptionDetails"])[:600])
                time.sleep(0.25)

        def until(js, secs=30):
            t0 = time.time()
            while time.time() - t0 < secs:
                r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
                if "exceptionDetails" not in r and r["result"].get("value"):
                    return True
                time.sleep(0.25)
            return False

        def goto(url, wait):
            """Navigate and wait until the page is loaded (Bench defined) and `wait` holds on two polls 0.5 s apart; one fresh navigation if it never does."""
            ready = "!!window.Bench && !!document.querySelector('#main') && (" + wait + ")"
            for attempt in range(2):
                n0 = len(EVENTS)
                ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
                ws.call("Page.navigate", url=url); ws.call("Page.bringToFront")
                good = until(ready) and (time.sleep(0.5) or until(ready, 10))
                threw = [i for i in range(n0, len(EVENTS)) if EVENTS[i].get("method") == "Runtime.exceptionThrown"]
                if threw and attempt == 0:      # a script of this load threw (a page script that depends on an earlier one that did not load): load once more; the dropped load is named
                    print("  page load threw, loading it again:", url, [(EVENTS[i]["params"]["exceptionDetails"].get("url") or "")[-40:] for i in threw][:5], flush=True)
                    for i in reversed(threw):
                        del EVENTS[i]
                    continue
                if good:
                    return True
            try:      # name what the page looked like, so a failure shows its cause
                print("  goto failed:", url, ws.call("Runtime.evaluate", expression="JSON.stringify([document.readyState, !!window.Bench, location.hash, (document.querySelector('#main') || {}).innerText.slice(0, 200), window.__errs])", returnByValue=True)["result"].get("value"), flush=True)
            except Exception as e:
                print("  goto failed:", url, repr(e)[:200], flush=True)
            return False

        Q = lambda sel: f"document.querySelector('{sel}')"
        pos = lambda: ev(Q(".pb-pos") + ".textContent")
        state = lambda: ev(Q(".pb-state") + ".textContent")
        now_i = lambda: int(ev(Q(".pb-track") + ".getAttribute('aria-valuenow')"))
        max_i = lambda: int(ev(Q(".pb-track") + ".getAttribute('aria-valuemax')"))
        cards = lambda: ev("document.querySelectorAll('.col-main .card').length")
        reqs = lambda: ev("[...document.querySelectorAll('.stat')].find((e) => e.querySelector('.label').textContent === 'requests').querySelector('.v').textContent.trim()")
        hnum = lambda lab: ev("(() => { const e = [...document.querySelectorAll('.nums > div')].find((x) => x.querySelector('.label').textContent === " + json.dumps(lab) + "); return e ? e.querySelector('b').textContent : null; })()")
        elapsed = lambda: ev("[...document.querySelectorAll('.nums > div')].find((e) => e.querySelector('.label').textContent === 'elapsed').querySelector('b').textContent")
        act = lambda a: (ev(Q(f"[data-act={a}]") + ".click()"), time.sleep(0.25))
        key = lambda k, shift=False, target="document.body": (ev(f"{target}.dispatchEvent(new KeyboardEvent('keydown', {{ key: {json.dumps(k)}, shiftKey: {str(shift).lower()}, bubbles: true, cancelable: true }}))"), time.sleep(0.25))
        mouse = lambda typ, x, y: ws.call("Input.dispatchMouseEvent", type=typ, x=x, y=y, button="left", buttons=1 if typ != "mouseReleased" else 0, clickCount=1)
        box = lambda: ev("(() => { const r = document.querySelector('.pb-track').getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; })()")
        turn_of = lambda: int(pos().split()[1])

        # ---------------- a finished recording
        ok(goto(base + f"/#tab=live&lf={FIN}", "!!document.querySelector('.pb-track') && /turn/.test(document.querySelector('.pb-pos').textContent)"), "finished: page loads with the transport bar")
        acts = ev("[...document.querySelectorAll('.pbar button[data-act]')].map((b) => b.dataset.act)")
        ok(acts == ["first", "prevturn", "back", "play", "fwd", "nextturn", "live"], f"bar: seven buttons in order: {acts}")
        ok(ev("[...document.querySelectorAll('.pbar button')].every((b) => b.tagName === 'BUTTON' && b.getAttribute('aria-label') && b.title)"), "bar: every button has an aria-label and a title")
        ok(ev("[...document.querySelectorAll('.pbar [data-speed]')].map((b) => b.textContent)") == ["1×", "2×", "4×", "8×"]
           and ev("document.querySelectorAll('.pbar [data-speed][aria-pressed=true]').length") == 1, "bar: speed 1x 2x 4x 8x, one pressed")
        ok(ev(Q("[data-act=prevturn]") + ".title").endswith("(Shift+Left)") and ev(Q("[data-act=play]") + ".title").startswith("Play"), "bar: titles name their shortcut")
        sl = ev("(() => { const s = document.querySelector('.pb-track'); return [s.getAttribute('role'), s.tabIndex, s.getAttribute('aria-valuemin'), s.getAttribute('aria-valuemax'), s.getAttribute('aria-valuenow'), s.getAttribute('aria-valuetext')]; })()")
        ok(sl[0] == "slider" and sl[1] == 0 and sl[2] == "0" and int(sl[3]) == nfin - 1 and int(sl[4]) == nfin - 1 and "turn 14 of 14" in sl[5], f"scrubber: slider role, one position per event, text value: {sl}")
        ok(state() == "ENDED" and pos().startswith("turn 14 of 14") and "into the run" in pos(), f"finished: opens as ENDED at the last turn: {state()} / {pos()}")
        ok(ev("document.querySelectorAll('.sys-strip').length") == 14 and ev("[...document.querySelectorAll('.sys-strip .label')].filter((e) => e.textContent === 'SYSTEM v1').length") == 8
           and ev("[...document.querySelectorAll('.sys-strip .label')].filter((e) => e.textContent === 'SYSTEM none').length") == 6, "finished: SYSTEM v1 strips (system message) and SYSTEM none strips (no system message), one per turn")
        ok(cards() == 14 and reqs().startswith("14"), f"finished: 14 cards and 14 requests at the end: {cards()} {reqs()}")
        ok(ev(Q("[data-act=live]") + ".disabled") is True and ev("document.querySelectorAll('.pb-past').length") == 0 and ev("document.querySelectorAll('.card.pb-cur').length") == 0, "finished: no past treatment at the end")
        end_el = elapsed(); end_hero = ev(Q(".hero") + ".innerText")
        # markers
        mk = ev("(() => { const c = (k) => [...document.querySelectorAll('.pb-mark.' + k)]; return { turn: c('turn').length, tool: c('tool').length, problem: c('problem').map((e) => e.title), mod: c('mod').map((e) => [e.title, e.textContent]),"
                " allTitled: [...document.querySelectorAll('.pb-mark')].every((e) => e.title) }; })()")
        ok(mk["turn"] == 14 and mk["tool"] == 4 and mk["allTitled"], f"markers: 14 turn ticks, 4 tool calls, all with titles: {mk['turn']} {mk['tool']}")
        ok(len(mk["problem"]) == 1 and "[!]" in mk["problem"][0] and "no-tool-call" in mk["problem"][0], f"markers: the problem marker has a title: {mk['problem']}")
        ok([m[1] for m in mk["mod"]] == ["alpha", "beta"] and all("module" in m[0] for m in mk["mod"]), f"markers: module boundaries labelled with the module name: {mk['mod']}")
        # buttons
        act("prevturn")
        ok(pos().startswith("turn 13 of 14") and state() == "REPLAY" and cards() == 13, f"prev turn: turn 13, REPLAY, 13 cards: {pos()} {state()} {cards()}")
        ok(ev("document.querySelectorAll('.pb-past').length") == 1 and ev("document.querySelectorAll('.card.pb-cur').length") == 1 and "REPLAY" in ev(Q(".hero") + ".innerText"),
           "replay: past treatment, current-turn outline and REPLAY in the hero")
        ok(ev("document.querySelector('.stats').classList.contains('nog')") is False, "replay: gauges shown for the playhead state")
        act("first")
        ok(pos().startswith("turn 0 of 14") and now_i() == 0 and cards() == 0 and ev(Q("[data-act=first]") + ".disabled") is True, f"first: position 0, no cards: {pos()}")
        act("nextturn")
        ok(pos().startswith("turn 1 of 14") and cards() == 1, f"next turn: turn 1: {pos()}")
        i0 = now_i(); act("fwd"); i1 = now_i(); act("fwd"); act("back")
        ok(i1 == i0 + 1 and now_i() == i0 + 1, f"step forward / back move one event: {i0} {i1} {now_i()}")
        act("live")
        ok(state() == "ENDED" and pos().startswith("turn 14 of 14") and now_i() == nfin - 1 and ev("document.querySelectorAll('.pb-past').length") == 0, f"go to end returns to ENDED: {state()} {pos()}")
        # scrubbing
        x, y, w, hh = box()
        mouse("mousePressed", x + w * 0.5, y + hh / 2); mouse("mouseReleased", x + w * 0.5, y + hh / 2); time.sleep(0.4)
        mid = now_i(); k = turn_of()
        ok(abs(mid - (nfin - 1) / 2) <= 3 and 0 < k < 14 and state() == "REPLAY", f"scrub: click in the middle lands mid-recording: event {mid} of {nfin - 1}, {pos()}")
        ok(0 < cards() < 14 and cards() == k and not reqs().startswith("14") and elapsed() != end_el and ev(Q(".hero") + ".innerText") != end_hero,
           f"scrub: fewer cards, other requests and elapsed than at the end: {cards()} {reqs()} {elapsed()} vs {end_el}")
        mouse("mousePressed", x + w * 0.2, y + hh / 2); mouse("mouseMoved", x + w * 0.45, y + hh / 2); mouse("mouseMoved", x + w * 0.7, y + hh / 2); mouse("mouseReleased", x + w * 0.7, y + hh / 2); time.sleep(0.5)
        ok(abs(now_i() - 0.7 * (nfin - 1)) <= 4 and state() == "REPLAY", f"scrub: dragging follows the pointer: {now_i()} of {nfin - 1}")
        # keyboard
        key("Home"); ok(now_i() == 0, "keys: Home goes to the first event")
        key("ArrowRight"); ok(now_i() == 1, "keys: right arrow steps one event")
        key("ArrowRight", shift=True); ok(pos().startswith("turn 1 of 14") and now_i() > 1, f"keys: shift+right goes to the next turn: {pos()}")
        key("ArrowLeft"); key("ArrowLeft", shift=True); ok(pos().startswith("turn 0 of 14") or now_i() == 0, f"keys: shift+left goes to the previous turn: {pos()}")
        key("3"); ok(ev(Q("[data-speed=\"4\"]") + ".getAttribute('aria-pressed')") == "true", "keys: 3 selects 4x")
        key("2"); ok(ev(Q("[data-speed=\"2\"]") + ".getAttribute('aria-pressed')") == "true", "keys: 2 selects 2x")
        i = now_i(); key(" ", target=Q("select")); ok(now_i() == i and ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Play", "keys: ignored while focus is in a form field")
        key(" "); ok(ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Pause", "keys: space starts playing")
        key(" "); ok(ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Play", "keys: space pauses")
        key("End"); ok(state() == "ENDED", "keys: End goes to the end")
        key("Home"); key("L"); ok(state() == "ENDED" and now_i() == nfin - 1, "keys: L goes live")
        # play at 8x
        key("Home"); key("4"); i = now_i()
        ev(Q("[data-act=play]") + ".click()")
        ok(until(f"+document.querySelector('.pb-track').getAttribute('aria-valuenow') > {i + 3}", 5) and state() == "REPLAY", "play 8x: the playhead advances")
        ok(ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Pause", "play: the button turns into pause")
        ok(until("document.querySelector('.pb-state').textContent === 'ENDED'", 40) and ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Play" and pos().startswith("turn 14 of 14"),
           f"play 8x: stops at the end as ENDED: {state()} {pos()}")
        ev(Q("[data-act=play]") + ".click()")                       # play again from the end: replays from the start
        ok(until("+document.querySelector('.pb-track').getAttribute('aria-valuenow') < 40", 5) and state() == "REPLAY", "play at the end replays from the start")
        act("live")

        # ---------------- the feed: a header per test, one-shot rows, waiting tests
        ok(goto(base + f"/#tab=live&lf={FEED}", "document.querySelectorAll('.col-main .feed-sec').length === 3"), "feed: page loads with three test headers")
        sec = lambda n: ev(f"(() => {{ const e = document.querySelector('.feed-sec[data-test={n}]'); return e ? [e.textContent, e.className] : null; }})()")
        a_, g_, b_ = sec("alpha"), sec("gen"), sec("beta")
        ok("3 / 3 turns" in a_[0] and "alpha fine" in a_[0] and "0:05" in a_[0], f"feed: alpha header progress, time and headline: {a_}")
        ok("6 / 6 cases" in g_[0] and "5 of 6 pass" in g_[0] and "0:09" in g_[0] and "show 6 cases" in g_[0], f"feed: gen header progress, headline and toggle: {g_}")
        ok("0 / 4 turns" in b_[0] and "waiting" in b_[0] and "fs-waiting" in b_[1], f"feed: the test that never started is a dim waiting header: {b_}")
        order = ev("[...document.querySelectorAll('.col-main .feed-sec')].map((e) => e.dataset.test)")
        ok(order == ["gen", "alpha", "beta"], f"feed: started tests newest first, waiting last: {order}")
        fl = ev("[...document.querySelectorAll('.col-main .feed-row[data-final]')].map((e) => e.textContent)")
        ok(fl == ["No final answer: no_json", "Re-asking for the final answer (2)"], f"feed: final_reask and final_missed events render as feed lines: {fl}")
        ok(ev("document.querySelectorAll('.col-main .feed-row:not(.prob)').length") == 0 and cards() == 3, f"feed: finished one-shot test is collapsed, turn cards stay: {cards()}")
        ev("document.querySelector('.feed-sec[data-test=gen] button').click()"); time.sleep(0.4)
        rows = ev("[...document.querySelectorAll('.col-main .feed-row:not(.prob)')].map((e) => [e.dataset.case, e.querySelector('.fr-res').textContent, e.querySelector('.fr-res').className, e.className])")
        ok(len(rows) == 6 and sum(1 for r in rows if "bad" in r[2]) == 1 and sum(1 for r in rows if "good" in r[2]) == 5 and any(r[0] == "gen c4" and r[1] == "1/2" for r in rows)
           and any(r[0] == "gen c1" and r[1] == "2/2" for r in rows) and all(r[3] == "feed-row" for r in rows), f"feed: six case rows with the result text coloured, not the row: {rows}")
        ok(ev("document.querySelectorAll('.col-main .feed-row.prob:not([data-final])').length") == 1 and "show" not in sec("gen")[0] and "hide 6" in sec("gen")[0] or "hide cases" in sec("gen")[0], "feed: toggle shows the rows and the problem row")
        ev("document.querySelector('.feed-row button').click()"); time.sleep(0.4)
        ok(cards() == 4, f"feed: a row expands into its card: {cards()}")
        ev("document.querySelector('.feed-row button').click()"); ev("document.querySelector('.feed-sec[data-test=gen] button').click()"); time.sleep(0.4)
        ok(ev("document.querySelectorAll('.col-main .feed-row:not(.prob)').length") == 0 and "show 6 cases" in sec("gen")[0] and cards() == 3, "feed: toggle collapses again")
        x, y, w, hh = box()
        mouse("mousePressed", x + w * (midfeed / (nfeed - 1)), y + hh / 2); mouse("mouseReleased", x + w * (midfeed / (nfeed - 1)), y + hh / 2); time.sleep(0.5)
        g_ = sec("gen")
        nrows = ev("document.querySelectorAll('.col-main .feed-row:not(.prob)').length")
        ok(bool(re.search(r"[1-5] / 6 cases", g_[0])) and "5 of 6 pass" not in g_[0] and "fs-running" in g_[1] and 1 <= nrows <= 5 and "0 / 4 turns" in sec("beta")[0], f"feed: scrubbing to the middle shows the earlier progress, running test expanded: {g_} rows={nrows}")


        # ---------------- result text, header scores, folding and the feed toggle
        ok(goto(base + f"/#tab=live&lf={SCR}", "document.querySelectorAll('.col-main .feed-sec').length === 3"), "score feed: page loads with three headers")
        hdr = lambda n: ev(f"(() => {{ const e = document.querySelector('.feed-sec[data-test={n}]'); const s = e.querySelector('.fs-sc'), b = e.querySelector('.fs-pass'); return [s.hidden ? '' : s.textContent, s.className, !b.hidden]; }})()")
        ok(hdr("hard") == ["0/10", "fs-sc sc-bad", False], f"score feed: zero is red, no badge when not full marks: {hdr('hard')}")
        ok(hdr("agent") == ["4/4", "fs-sc sc-ok", True], f"score feed: finished at full marks is green with the PASS badge: {hdr('agent')}")
        ok(hdr("sast") == ["1/5", "fs-sc sc-ok", False], f"score feed: a running section shows its running total, green above zero, no badge: {hdr('sast')}")
        until("document.querySelectorAll('.col-main .feed-row:not(.prob)').length === 3 && [...document.querySelectorAll('.col-main .feed-row:not(.prob) .fr-res')].map((e) => e.textContent).join() === ',1/2,pass'", 10)      # rows and their result text drawn (the goto only waits for the headers)
        sr = ev("[...document.querySelectorAll('.col-main .feed-row:not(.prob)')].map((e) => [e.dataset.case, e.querySelector('.fr-res').textContent, e.querySelector('.fr-res').className, getComputedStyle(e.querySelector('.fr-res')).color !== getComputedStyle(e.querySelector('.fr-lbl')).color])")
        ok([r[:3] for r in sr] == [["sast g3", "", "fr-res good"], ["sast g2", "1/2", "fr-res bad"], ["sast g1", "pass", "fr-res good"]] and sr[1][3] and sr[2][3], f"score feed: result text per row, unscored row shows none: {sr}")
        ok(ev("document.querySelector('.feed-sec[data-test=sast] .fs-fold').getAttribute('aria-expanded')") == "true", "score feed: fold button reports expanded")
        ev("document.querySelector('.feed-sec[data-test=sast] .fs-fold').click()"); time.sleep(0.4)
        ok(ev("document.querySelectorAll('.col-main .feed-row').length") == 0 and ev("document.querySelector('.feed-sec[data-test=sast] .fs-fold').getAttribute('aria-expanded')") == "false", "score feed: folding hides the rows, header stays")
        time.sleep(2.6)
        ok(ev("document.querySelectorAll('.col-main .feed-row').length") == 0, "score feed: the fold survives a poll")
        ok(goto(base + f"/#tab=live&lf={SCR}", "document.querySelectorAll('.col-main .feed-sec').length === 3") and ev("document.querySelectorAll('.col-main .feed-row').length") == 0, "score feed: the fold is remembered after a reload")
        ev("document.querySelector('.feed-sec[data-test=sast] .fs-fold').click()"); time.sleep(0.4)
        ok(ev("document.querySelectorAll('.col-main .feed-row').length") == 3, "score feed: unfolding shows the rows again")
        tg_ = "document.querySelector('.feed-sec[data-test=sast] .fs-feed')"
        ok(ev(tg_ + ".textContent") == "full feed" and ev("document.querySelectorAll('.feed-sec .fs-feed').length") == 1 and ev("document.querySelector('.col-main .feed-sec').dataset.test") == "sast", "score feed: one feed button in the newest header, default minimal")
        c0 = cards()
        ev(tg_ + ".click()"); time.sleep(0.4)
        ok(ev(tg_ + ".textContent") == "minimal" and ev("document.querySelectorAll('.col-main .feed-row:not(.prob)').length") == 0 and cards() == c0 + 3, f"score feed: full feed shows every request as a card, no rows: {cards()} vs {c0}")
        ok(goto(base + f"/#tab=live&lf={SCR}", "document.querySelectorAll('.col-main .feed-sec').length === 3") and ev(tg_ + ".textContent") == "minimal" and cards() == c0 + 3, "score feed: the choice is remembered after a reload")
        ev(tg_ + ".click()"); time.sleep(0.4)
        ok(ev(tg_ + ".textContent") == "full feed" and ev("document.querySelectorAll('.col-main .feed-row:not(.prob)').length") == 3 and cards() == c0, "score feed: toggled back to minimal")

        # ---------------- an active recording that grows while the page is open
        ok(goto(base + f"/#tab=live&lf={ACT}", "/turn/.test((document.querySelector('.pb-pos') || {}).textContent || '')"), "active: page loads")
        ok(state() == "LIVE" and pos().startswith("turn 3 of 3") and cards() == 3 and ev(Q("[data-act=live]") + ".disabled") is True, f"active: LIVE at the tail: {state()} {pos()} {cards()}")
        ok(ev(Q("[data-act=play]") + ".title") == "Pause the view (the run itself keeps going) (Space)", f"active: pause says the run keeps going: {ev(Q('[data-act=play]') + '.title')}")
        n0 = max_i()
        write(res, ACT, turn(4, "alpha", "alpha q04", time.time(), dt=0.2), "a")
        ok(until("/turn 4 of 4/.test(document.querySelector('.pb-pos').textContent)", 10) and state() == "LIVE" and cards() == 4 and max_i() > n0, f"active: an appended turn appears while LIVE: {pos()} {cards()}")
        ev(Q("[data-act=play]") + ".click()"); time.sleep(0.3)             # pause the view
        el0, p0 = elapsed(), pos()
        ok(state() == "REPLAY" and ev(Q("[data-act=play]") + ".getAttribute('aria-label')") == "Play" and ev("document.querySelectorAll('.col-main .spin').length") == 0, f"pause: view held, REPLAY, no spinners: {state()}")
        n1 = max_i()
        write(res, ACT, turn(5, "alpha", "alpha q05", time.time(), tool=True, dt=0.2) + turn(6, "alpha", "alpha q06", time.time() + 1, dt=0.2), "a")
        ok(until("/2 turns behind/.test(document.querySelector('[data-act=live]').textContent)", 10), f"pause: the behind count grows: {ev(Q('[data-act=live]') + '.textContent')!r}")
        ok(max_i() > n1 and pos().startswith("turn 4 of 6") and p0.startswith("turn 4 of") and cards() == 4 and elapsed() == el0 and state() == "REPLAY", f"pause: scrubber keeps growing, view and elapsed do not move: {pos()} {cards()} {elapsed()} vs {el0}")
        act("live")
        ok(state() == "LIVE" and pos().startswith("turn 6 of 6") and cards() == 6 and ev(Q("[data-act=live]") + ".textContent").strip() == "▶|", f"go live catches up: {state()} {pos()} {cards()}")
        key(" "); ok(state() == "REPLAY", "keys: space pauses the view of an active run")
        key("End"); ok(state() == "LIVE", "keys: End returns to live")

        # ---------------- retried tests, run commands and the Commands list (a server with control on)
        retry_rec(res)
        cfgp = os.path.join(tmp, "models.json")
        json.dump({"llama_server": "llama-server", "base_args": [], "models": {}}, open(cfgp, "w"))
        cctl = dashboard.Control(res, True, cfgp, queue_path=os.path.join(tmp, "q.json")); cctl.port_busy = lambda port=dashboard.BENCH_PORT: False
        srv2 = dashboard.make_server(res, 0, ctl=cctl)
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        base2 = f"http://127.0.0.1:{srv2.server_address[1]}"
        ws.call("Page.bringToFront")
        tests_num = "[...document.querySelectorAll('.nums > div')].find((e) => e.querySelector('.label').textContent === 'tests').querySelector('b').textContent"
        ok(goto(base2 + f"/#tab=live&lf={OLD}", "document.querySelectorAll('.pipeline .chip').length === 1"), "old-style: page loads on the control server")
        ok(until("!document.querySelector('[data-cmd=retry-current]').disabled", 10) and ev("document.querySelectorAll('.pipeline .tag:not([hidden])').length") == 0 and ev(Q(".rc-cmds") + ".hidden") is True
           and ev(tests_num) == "0 of 1" and ev("document.querySelectorAll('.feed-sec').length") == 1 and ev("document.querySelectorAll('.tile-act:not([hidden])').length") == 0,
           "old-style: no attempt tags, no commands list, progress 0 of 1, one section, no per-test buttons while it runs")
        ok(goto(base2 + f"/#tab=live&lf={RET}", "document.querySelectorAll('.feed-sec[data-test=tools]').length === 2"), "retried: tools has two feed sections")
        tile = lambda n: ev(f"(() => {{ const t = [...document.querySelectorAll('.pipeline .chip')].find((c) => c.querySelector('.nm b').textContent === '{n}'); return t ? [t.querySelector('.cnt').textContent, t.querySelector('.nm .tag').textContent, t.querySelector('.nm .tag').hidden] : null; }})()")
        tt = tile("tools")
        ok(tt and tt[0].startswith("1/4") and tt[1] == "attempt 2" and tt[2] is False and tile("gen")[1] == "" and tile("gen")[0].startswith("2/2"), f"retried: the tools tile shows attempt 2 counts, not the sum: {tt} {tile('gen')}")
        secs = ev("[...document.querySelectorAll('.col-main .feed-sec')].map((e) => [e.dataset.test, e.dataset.attempt, e.textContent])")
        ok([x[:2] for x in secs] == [["tools", "2"], ["tools", "1"], ["gen", "1"], ["sast", "1"]] and "attempt 1 (retried, not scored)" in secs[1][2] and "show 2 cases" in secs[1][2] and "retried" not in secs[0][2],
           f"retried: latest attempt first, earlier attempt collapsed and labelled: {[(x[0], x[1], x[2][:90]) for x in secs]}")
        rows = lambda: ev("[...document.querySelectorAll('.col-main .feed-row:not(.prob)')].map((e) => [e.dataset.case, e.querySelector('.fr-res').textContent])")
        ok(rows() == [["tools t1", "1/2"]], f"retried: the current attempt's row uses its own score: {rows()}")
        ev("document.querySelector('.feed-sec[data-attempt=\"1\"][data-test=tools] button').click()"); time.sleep(0.4)
        ok(rows() == [["tools t1", "1/2"], ["tools t2", ""], ["tools t1", "2/2"]], f"retried: the earlier attempt keeps its own score: {rows()}")
        ev("document.querySelector('.feed-sec[data-attempt=\"1\"][data-test=tools] button').click()")
        ok(ev(tests_num) == "2 of 4", f"retried: progress follows the plan: {ev(tests_num)}")
        marks = ev("[...document.querySelectorAll('.pb-mark.mod')].map((e) => e.textContent)")
        ok(marks == ["gen", "tools", "tools (2)"], f"retried: playback markers label the repeat: {marks}")
        ok(until("!document.querySelector('[data-cmd=retry-current]').disabled", 10), "retried: Retry test is enabled on a live run with control")
        ev("window.__ask = []; window.__posts = []; window.confirm = (m) => { window.__ask.push(m); return true; }; window.__of = window.fetch; window.fetch = (u, o) => { if (String(u).includes('test-cmd')) window.__posts.push(o.body); return window.__of(u, o); }")
        cmds = lambda: ev("[...document.querySelectorAll('.rc-cmds li')].map((e) => [e.dataset.state, e.textContent])")
        ok(until("document.querySelectorAll('.rc-cmds li').length === 2", 10) and [c[0] for c in cmds()] == ["accepted", "refused"] and "already waiting to run" in cmds()[1][1] and "retry tools" in cmds()[0][1] and ev("document.querySelectorAll('.rc-cmds .rc-hint').length") == 1 and "too large" in ev("document.querySelector('.rc-cmds .rc-hint').textContent") and ev("document.querySelector('.rc-cmds').firstChild.nextSibling.matches('.rc-hint')"),
           f"commands: accepted and refused with its reason: {cmds()}")
        ev("document.querySelector('.feed-sec[data-attempt=\"1\"][data-test=tools] button').click()"); time.sleep(0.4)
        ok("ended for a retry" in ev("document.querySelector('.col-main').textContent"), "end_test with op retry reads ended for a retry")
        ev("document.querySelector('.feed-sec[data-attempt=\"1\"][data-test=tools] button').click()"); time.sleep(0.3)
        ev(Q("[data-cmd=retry-current]") + ".click()")
        ok(until("window.__posts.length === 1", 10) and json.loads(ev("window.__posts[0]")) == {"recording": RET, "op": "retry", "module": "tools"} and ev("window.__ask[0]") == "Restart tools from its beginning? The current attempt is kept in the recording but not scored.",
           f"retry: posts the command after the confirm: {ev('window.__posts')} {ev('window.__ask')}")
        ok(until("document.querySelectorAll('.rc-cmds li').length === 3", 10) and cmds()[2][0] == "waiting" and "waiting for the harness" in cmds()[2][1], f"retry: the new command waits for the harness: {cmds()}")
        cl = [json.loads(x) for x in open(os.path.join(res, "live", RET + ".cmd.jsonl")).read().splitlines()]
        write(res, RET, [{"t": time.time(), "ev": "test_retry", "id": cl[-1]["id"], "module": "tools", "attempt": 3, "prev_s": 2.0}], "a")
        ok(until("[...document.querySelectorAll('.rc-cmds li')].map((e) => e.dataset.state).join() === 'accepted,refused,accepted'", 12), f"retry: an acknowledgement event turns it accepted: {cmds()}")
        with open(os.path.join(res, "live", RET + ".cmd.jsonl"), "a") as f:
            f.write(json.dumps({"id": "c9", "t": time.time() - 100, "by": "user", "op": "goto", "module": "sast"}) + "\n")
        ok(until("/has not answered yet.*never answers/.test(([...document.querySelectorAll('.rc-cmds .rc-hint')].pop() || {}).textContent || '')", 12), "commands: a command unanswered for over 60 s shows the harness hint")
        import bench_fit
        opts = ev("[...document.querySelectorAll('.rc-add select option')].map((e) => e.value)")
        ok(opts == [m_ for m_ in bench_fit.MODULES if m_ not in ("tools", "sast")], f"add: the picker lists only tests not pending: {opts}")
        ev("document.querySelector('.rc-add select').value = 'cap'")
        ev(Q("[data-cmd=add]") + ".click()")
        ok(until("window.__posts.length === 2", 10) and json.loads(ev("window.__posts[1]")) == {"recording": RET, "op": "add", "module": "cap"}, f"add: posts the chosen test: {ev('window.__posts')}")
        ok(until("document.querySelectorAll('.rc-cmds li').length === 5", 10), 'add: the command list shows it')
        vis = ev("[...document.querySelectorAll('.tile-act:not([hidden])')].map((e) => e.closest('.chip').querySelector('.nm b').textContent)")
        ok(vis == ["gen"], f"per test: Run again and Go to appear only on finished tests: {vis}")
        ev("document.querySelector('.tile-act [data-cmd=goto]').click()")
        ok(until("window.__posts.length === 3", 10) and json.loads(ev("window.__posts[2]")) == {"recording": RET, "op": "goto", "module": "gen"} and "ended now" in str(ev("window.__ask[window.__ask.length - 1]")), f"go to: posts goto and the confirm says the current test is ended: {ev('window.__ask')} {ev('window.__posts.length')} {ev('JSON.stringify([...document.querySelectorAll(".tile-act button")].map((b) => [b.disabled, b.title, b.hidden]))')}")
        ok(until("document.querySelectorAll('.rc-cmds li').length === 6", 10), 'go to: the command list shows it')
        ev("document.querySelector('.tile-act [data-cmd=retry]').click()")
        ok(until("window.__posts.length === 4", 10) and json.loads(ev("window.__posts[3]")) == {"recording": RET, "op": "retry", "module": "gen"}, "run again: posts a retry of the finished test")
        ok(until("document.querySelectorAll('.rc-cmds li').length === 7", 10), 'run again: the command list shows it')
        write(res, RET, [{"t": time.time(), "ev": "plan", "modules": ["gen", "tools", "tools", "sast", "gen"], "done": 2, "reason": "add", "id": "cx"}], "a")
        ok(until("document.querySelector('.tile-act [data-cmd=retry]').disabled", 12), "run again: disabled for a finished test that is already pending in the plan")
        ev("window.fetch = (u, o) => (String(u).includes('test-cmd') ? Promise.resolve(new Response(JSON.stringify({error: 'tools is already pending in this run'}), { status: 409 })) : window.__of(u, o))")
        ev(Q("[data-cmd=retry-current]") + ".click()")
        ok(until("/already pending/.test(document.querySelector('.rc-strip .rc-msg').textContent)", 10), f"error: a refused post shows inline: {ev(Q('.rc-strip .rc-msg') + '.textContent')!r}")
        ok(goto(base2 + f"/#tab=live&lf={FIN}", "document.querySelectorAll('.pipeline .chip').length === 2") and ev(Q(".rc-strip") + ".hidden") is True and ev("document.querySelectorAll('.tile-act:not([hidden])').length") == 0, "finished run: run controls and per-test buttons are hidden")
        ok(goto(base2 + f"/#tab=live&lf={FORK}", "document.querySelectorAll('.pipeline .chip').length === 1") and until("document.querySelector('.rc-hint') && /fork/.test(document.querySelector('.rc-hint').textContent)", 10)
           and ev(Q("[data-cmd=retry-current]") + ".disabled") is True and ev(Q("[data-cmd=add]") + ".disabled") is True and "fork" in ev(Q("[data-cmd=add]") + ".title"), "fork replay: retry and add are disabled with the reason")
        ok(until("document.querySelector('.col-main .sys-editor .fork-why') && /itself a fork replay/.test(document.querySelector('.col-main .sys-editor .fork-why').textContent)", 10), "fork replay: the editor says it is a fork replay")

        # ---------------- drop, reorder and end after this test
        plan_rec(res)
        ok(goto(base2 + f"/#tab=live&lf={PLN}", "document.querySelectorAll('.pipeline .chip').length === 6") and until("!document.querySelector('[data-cmd=retry-current]').disabled", 10), "plan edits: page loads with control")
        names = lambda sel: ev(f"[...document.querySelectorAll('{sel}')].map((e) => e.closest('.chip').querySelector('.nm b').textContent)")
        vis = lambda cmd: names(f".tile-pact:not([hidden]) [data-cmd={cmd}]")
        tile_el = lambda n: f"[...document.querySelectorAll('.pipeline .chip')].find((c) => c.querySelector('.nm b').textContent === '{n}')"
        tbtn = lambda n, cmd: tile_el(n) + f".querySelector('[data-cmd={cmd}]')"
        order = lambda: ev("[...document.querySelectorAll('.pipeline .chip')].map((c) => c.querySelector('.nm b').textContent).join()")
        ok(vis("drop") == ["sast", "cap", "hard"] and vis("earlier") == ["sast", "cap", "hard"], f"drop: Drop and the move buttons show only on pending tiles: {vis('drop')}")
        ok("dropped" in ev(tile_el("scan") + ".textContent") and "dropped" in ev(tile_el("scan") + ".className"), "drop: a test dropped before it ran shows dropped")
        ev("window.__posts = []; window.__of = window.fetch; window.fetch = (u, o) => { if (String(u).includes('test-cmd')) window.__posts.push(o.body); return window.__of(u, o); }")
        posts = lambda: [json.loads(x) for x in ev("window.__posts")]
        ok(until(tbtn("cap", "drop") + ".disabled === false", 15), "drop: the button is enabled once control is known")
        ev(tbtn("cap", "drop") + ".click()")
        ok(until("window.__posts.length === 1", 10) and posts() == [{"recording": PLN, "op": "drop", "module": "cap"}], f"drop: posts the drop of that test: {posts()}")
        settle = lambda n: until(f"document.querySelectorAll('.rc-cmds li').length === {n}", 12)      # the post is over and the list shows it, so the next command is not ignored as busy
        ok(settle(1), "drop: the command list shows it")
        cl = lambda: [json.loads(x) for x in open(os.path.join(res, "live", PLN + ".cmd.jsonl")).read().splitlines()]
        write(res, PLN, [{"t": time.time(), "ev": "test_dropped", "id": cl()[0]["id"], "module": "cap"},
                         {"t": time.time(), "ev": "plan", "modules": ["gen", "tools", "sast", "hard"], "done": 1, "reason": "drop", "id": cl()[0]["id"]}], "a")
        ok(until("document.querySelector('.rc-cmds li').dataset.state === 'accepted'", 12) and vis("drop") == ["sast", "hard"] and "dropped" in ev(tile_el("cap") + ".textContent"), f"drop: acknowledged, the tile reads dropped and loses its buttons: {vis('drop')}")
        # reorder by the buttons and keys
        ok(ev(tbtn("sast", "earlier") + ".disabled") is True and ev(tbtn("hard", "later") + ".disabled") is True and ev(tbtn("sast", "later") + ".disabled") is False, "reorder: no move past the ends")
        ev(tbtn("sast", "later") + ".click()")
        ok(until("window.__posts.length === 2", 10) and posts()[1] == {"recording": PLN, "op": "reorder", "module": "sast", "before": None}, f"reorder: Later on the first of two moves it to the end: {posts()[1:]}")
        settle(2)
        ev(tbtn("hard", "earlier") + ".click()")
        ok(until("window.__posts.length === 3", 10) and posts()[2] == {"recording": PLN, "op": "reorder", "module": "hard", "before": "sast"}, f"reorder: Earlier puts it before the previous pending test: {posts()[2:]}")
        settle(3)
        ev(tile_el("sast") + ".dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', altKey: true, bubbles: true }))")
        ok(until("window.__posts.length === 4", 10) and posts()[3] == {"recording": PLN, "op": "reorder", "module": "sast", "before": None}, f"reorder: Alt+Right on a focused tile moves it later: {posts()[3:]}")
        settle(4)
        ok(order() == "gen,tools,sast,cap,hard,scan", f"reorder: the tiles do not move before a plan event: {order()}")
        # reorder by drag: nothing is sent while moving, one command when the drag ends
        drag = lambda src, dst, frac: ev(f"""(() => {{ const s = {tile_el(src)}, d = {tile_el(dst)}, r = d.getBoundingClientRect(); const f = (t, el, x) => el.dispatchEvent(new DragEvent(t, {{ bubbles: true, cancelable: true, clientX: x, clientY: r.top + 2 }}));
          f('dragstart', s, 0); f('dragover', d, r.left + r.width * {frac}); f('dragover', d, r.left + r.width * {frac}); const n = window.__posts.length; f('drop', d, r.left + 1); f('dragend', s, 0); return [n, window.__posts.length, s.draggable]; }})()""")
        n0 = ev("window.__posts.length")
        r_ = drag("hard", "sast", 0.2)
        ok(until(f"window.__posts.length === {n0 + 1}", 10) and r_[0] == n0 and posts()[-1] == {"recording": PLN, "op": "reorder", "module": "hard", "before": "sast"}, f"drag: nothing while moving, one reorder at the end of the drag, to the module dropped in front of: {r_} {posts()[-1]}")
        settle(5)
        r_ = drag("sast", "hard", 0.8)
        ok(until(f"window.__posts.length === {n0 + 2}", 10) and posts()[-1] == {"recording": PLN, "op": "reorder", "module": "sast", "before": None}, f"drag: dropped on the right half of the last pending tile moves it to the end: {r_} {posts()[-1]}")
        settle(6)
        n1 = ev("window.__posts.length")
        r_ = drag("sast", "hard", 0.2)
        time.sleep(0.4)
        ok(ev("window.__posts.length") == n1, f"drag: a drop that changes nothing sends nothing: {r_}")
        r_ = drag("hard", "gen", 0.2)
        time.sleep(0.4)
        ok(ev("window.__posts.length") == n1, f"drag: a drop on a tile that is not pending sends nothing: {r_}")
        ok(ev(tile_el("gen") + ".draggable") is False and ev(tile_el("tools") + ".draggable") is False and ev(tile_el("hard") + ".draggable") is True, "drag: only pending tiles can be dragged")
        ids = [c["id"] for c in cl()]
        write(res, PLN, [{"t": time.time(), "ev": "test_moved", "id": ids[1], "module": "sast", "before": None},
                         {"t": time.time(), "ev": "plan", "modules": ["gen", "tools", "hard", "sast"], "done": 1, "reason": "reorder", "id": ids[1]}], "a")
        ok(until("[...document.querySelectorAll('.pipeline .chip')].map((c) => c.querySelector('.nm b').textContent).join() === 'gen,tools,hard,cap,sast,scan'", 12), f"reorder: the tiles follow the plan event (a dropped tile keeps its place): {order()}")
        # a refusal shows with its reason; a later event with the same id does not turn it into an accept
        write(res, PLN, [{"t": time.time(), "ev": "problem", "kind": "cmd_refused", "id": ids[2], "op": "reorder", "module": "hard", "reason": "before is not pending"}], "a")
        rowt = lambda i: ev(f"(() => {{ const e = document.querySelectorAll('.rc-cmds li')[{i}]; return e ? [e.dataset.state, e.textContent] : null; }})()")
        ok(until("(document.querySelectorAll('.rc-cmds li')[2] || {dataset: {}}).dataset.state === 'refused'", 12) and "not waiting to run" in rowt(2)[1] and "reorder hard" in rowt(2)[1], f"refusal: shown with its reason: {rowt(2)}")
        # end after this test
        eb = "document.querySelector('[data-cmd=end-after]')"
        ok(ev(eb + ".textContent") == "End after this test" and ev(eb + ".disabled") is False, "end after: enabled while a test runs")
        n2 = ev("window.__posts.length")
        ev(eb + ".click()")
        ok(until(f"window.__posts.length === {n2 + 1}", 10) and posts()[-1] == {"recording": PLN, "op": "end_after", "module": "tools"}, f"end after: posts the test in progress: {posts()[-1]}")
        settle(7)
        eid = cl()[-1]["id"]
        write(res, PLN, [{"t": time.time(), "ev": "end_after", "id": eid, "module": "tools", "on": True},
                         {"t": time.time(), "ev": "plan", "modules": ["gen", "tools", "hard", "sast"], "done": 1, "reason": "end_after", "id": eid}], "a")
        ok(until(eb + ".textContent === 'Ending after this test - cancel'", 12) and ev(eb + ".getAttribute('aria-pressed')") == "true", "end after: the mark reads Ending after this test - cancel")
        offs = ev("[...document.querySelectorAll('.pipeline .tile-act:not([hidden]) button, .pipeline .tile-pact:not([hidden]) button')].map((b) => [b.disabled, b.title])")
        ok(offs and all(d and "ends after the current test" in t for d, t in offs) and ev(tile_el("hard") + ".draggable") is False, f"end after: Drop, moves, Go to and Run again are disabled with the reason: {offs}")
        ev(tbtn("hard", "drop") + ".click()")
        time.sleep(0.3)
        ok(ev("window.__posts.length") == n2 + 1, "end after: a disabled Drop sends nothing")
        ev(eb + ".click()")
        ok(until(f"window.__posts.length === {n2 + 2}", 10) and posts()[-1] == {"recording": PLN, "op": "end_after", "module": "tools", "cancel": True}, f"end after: cancel posts cancel true: {posts()[-1]}")
        settle(8)
        eid2 = cl()[-1]["id"]
        write(res, PLN, [{"t": time.time(), "ev": "end_after", "id": eid2, "module": "tools", "on": False}], "a")
        ok(until(eb + ".textContent === 'End after this test'", 12) and until(tbtn("hard", "drop") + ".disabled === false", 5), "end after: cancelled, the controls are back")
        # a queued restart of the test in progress: the name means the running test, so its tile has no Drop / move and is not draggable
        write(res, PLN, [{"t": time.time(), "ev": "plan", "modules": ["gen", "tools", "hard", "sast", "tools"], "done": 1, "reason": "retry"}], "a")
        ok(until(tbtn("sast", "later") + ".disabled === true", 12), "running restart: the plan with a queued restart is applied (sast is now the last pending tile)")
        ok(ev(tile_el("tools") + ".querySelector('.tile-pact').hidden") is True and ev(tile_el("tools") + ".draggable") is False and ev(tbtn("hard", "earlier") + ".disabled") is True and ev(tbtn("hard", "later") + ".disabled") is False, "running restart: the running test's tile has no Drop / Earlier / Later and is not draggable; the others still do")
        write(res, PLN, [{"t": time.time(), "ev": "module_end", "module": "tools", "status": "ok", "headline": "tools ok", "seconds": 3.0}], "a")
        ok(until(eb + ".disabled === true", 12) and "no test is running" in ev(eb + ".title") and ev(eb + ".textContent") == "End after this test", f"end after: after the test in progress ends the button is disabled with 'no test is running' in its title: {ev(eb + '.title')!r}")

        # ---------------- continued replies
        cctl.fork_caps = lambda: []        # a server without the capability: the old rule (no fork after a continued reply)
        ok(goto(base2 + f"/#tab=live&lf={CONT}", "document.querySelectorAll('.col-main .card').length === 3"), "continue: page loads with three request cards")
        fl = ev("[...document.querySelectorAll('.col-main .feed-row[data-final]')].map((e) => e.textContent)")
        ok(sorted(fl) == ["Continuation dropped: no overlap", "Reply cut off: continuing (2)"], f"continue: both events render as feed lines: {fl}")
        ok(ev("document.querySelectorAll('.col-main .feed-row.prob:not([data-final])').length") == 1, "continue: the continue events are not problems (one problem row)")
        ok("2 / 2 turns" in ev("document.querySelector('.feed-sec[data-test=alpha]').textContent"), "continue: the section counts turns, not continued requests")
        tags = ev("[...document.querySelectorAll('.col-main .card')].map((c) => [c.querySelector('b').textContent, !!c.querySelector('.cont-tag')])")
        ok(tags == [["alpha q02", False], ["alpha q01 continue 2", True], ["alpha q01", False]], f"continue: only the continued request has the continued tag: {tags}")
        ok(ev("(() => { const e = [...document.querySelectorAll('.tiles .stat')].find((x) => /requests/.test(x.textContent)); return e ? e.querySelector('.v').textContent : ''; })()").startswith("2 "), "continue: the requests tile counts turns")
        forks = ev("[...document.querySelectorAll('.col-main .sys-editor .btn')].filter((b) => /^Fork from/.test(b.textContent)).map((b) => [b.textContent, b.disabled, b.title])")
        ok(forks[0][:2] == ["Fork from turn 2", True] and forks[0][2].startswith("Forking is not available from this turn") and forks[1] == ["Fork from turn 1", True, "Change the prompt text first."], f"continue: fork disabled after a continued reply, tooltip kept: {forks}")
        WHY = "(n) => [...document.querySelectorAll('.col-main .sys-editor')].find((e) => [...e.querySelectorAll('.btn')].some((b) => b.textContent === 'Fork from turn ' + n)).querySelector('.fork-why')"
        wt = lambda n: ev(f"(({WHY})({n})).textContent")
        ok("a fork cannot replay that yet" in wt(2) and "The last turn you can fork from here is turn 1." in wt(2) and ev(f"(({WHY})(2)).getAttribute('role')") == "status" and ev(f"(({WHY})(2)).hidden") is False, f"continue: visible reason and last forkable turn: {wt(2)!r}")
        ok(wt(1) == "Change the prompt text first.", f"continue: unchanged prompt reason before editing: {wt(1)!r}")
        TA = "(n) => [...document.querySelectorAll('.col-main .sys-editor')].find((e) => [...e.querySelectorAll('.btn')].some((b) => b.textContent === 'Fork from turn ' + n)).querySelector('textarea')"
        ev(f"(() => {{ const t = ({TA})(1); t.value += ' edited'; t.dispatchEvent(new Event('input')); }})()")
        ok(ev(f"(({WHY})(1)).hidden") is True and ev(f"(({WHY})(1)).textContent") == "" and ev("[...document.querySelectorAll('.col-main .sys-editor .btn')].find((b) => b.textContent === 'Fork from turn 1').disabled") is False, "continue: reason disappears and Fork enables after an edit")
        ev(f"(() => {{ const t = ({TA})(1); t.value = 'x'.repeat(20001); t.dispatchEvent(new Event('input')); }})()")
        ok("too long (20,001 of 20,000" in wt(1), f"continue: too-long reason: {wt(1)!r}")
        ev(f"(() => {{ const t = ({TA})(2); t.value += ' more'; t.dispatchEvent(new Event('input')); }})()")
        ok(ev(f"(({TA})(2)).readOnly") is False and ev(f"(({TA})(2)).disabled") is False and ev("[...document.querySelectorAll('.col-main .sys-editor')].filter((e) => [...e.querySelectorAll('.btn')].some((b) => b.textContent === 'Copy')).length") == 2 and "a fork cannot replay" in wt(2), "continue: disabled Fork keeps an editable textarea and a Copy button")

        # fork_after_continue present: a fork after a continued reply is allowed, a continuation piece is still not a fork point
        cctl.fork_caps = lambda: ["fork_after_continue"]
        ok(goto(base2 + f"/#tab=live&lf={CONT}", "document.querySelectorAll('.col-main .card').length === 3"), "continue+cap: page loads")
        ok(until("window.Bench && [...document.querySelectorAll('.col-main .sys-editor .btn')].some((b) => b.textContent === 'Fork from turn 2' && b.title === 'Change the prompt text first.')", 10), "continue+cap: turn 2 (after the continued reply) is no longer refused for that reason")
        forks = ev("[...document.querySelectorAll('.col-main .sys-editor .btn')].filter((b) => /^Fork from/.test(b.textContent)).map((b) => b.textContent)")
        ok(forks == ["Fork from turn 2", "Fork from turn 1"], f"continue+cap: the continuation piece has no fork point: {forks}")
        ev(f"(() => {{ const t = ({TA})(2); t.value += ' edited'; t.dispatchEvent(new Event('input')); }})()")
        ok(ev(f"(({WHY})(2)).hidden") is True and ev("[...document.querySelectorAll('.col-main .sys-editor .btn')].find((b) => b.textContent === 'Fork from turn 2').disabled") is False, "continue+cap: Fork from turn 2 enables after an edit")

        # ---------------- the run's test pack: the green pill and its dialog
        PACK, PILL = "20260107-100000_mu_4096", "document.querySelector('.hero .suitepill')"
        write(res, PACK, [{"t": time.time() - 9000, "ev": "run_start", "v": 1, "model": "mu", "ctx": 4096, "stamp": "s10", "tests": ["alpha"], "plans": {"alpha": [1, "turns", False]},
                           "settings": {"suite": "agentic", "suite_v": "3a", "suite_dev": True}}, {"t": time.time() - 8990, "ev": "run_end", "status": "ok"}])
        ok(goto(base + f"/#tab=live&lf={PACK}", f"{PILL} && {PILL}.textContent === 'AGENTIC 3A DEV' && {PILL}.title.startsWith('Agentic suite v3a')"), f"pack pill: names the pack, its title the first sentence: {ev(PILL + ' && ' + PILL + '.textContent')}")
        ev(f"{PILL}.focus(); {PILL}.click()")
        ok(until("!!document.querySelector('.suitedlg[open]')", 8), "pack pill: clicking opens the dialog")
        txt = ev("document.querySelector('.suitedlg').textContent")
        ok("v3 plus the cut-off guard" in txt and "cutoff_guard" in txt and ev("[...document.querySelectorAll('.suite-chain b')].map((b) => b.textContent)") == ["agentic 3", "agentic 2", "agentic 1", "baseline"] and "The tests as shipped" in txt,
           f"pack dialog: summary, settings and the base chain: {ev(chr(39).join(['[...document.querySelectorAll(', '.suite-chain b', ')].map((b) => b.textContent)']))}")
        for kind in ("keyDown", "keyUp"):
            ws.call("Input.dispatchKeyEvent", type=kind, key="Escape", code="Escape", windowsVirtualKeyCode=27)
        ok(until(f"!document.querySelector('.suitedlg') && document.activeElement === {PILL}", 8), "pack dialog: Esc closes it and focus returns to the pill")
        ok(goto(base + f"/#tab=live&lf={FIN}", f"{PILL} && {PILL}.textContent === 'BASELINE'"), "pack pill: a run without a pack shows BASELINE")

        # ---------------- hard stop and RELAUNCH on a live run (the control calls are stubbed in the page)
        write(res, ACT, turn(7, "alpha", "alpha q07", time.time(), dt=0.2), "a")
        STUB = r"""(() => { window.__posts = []; window.__fail = ''; window.__ask = []; window.confirm = (m) => { window.__ask.push(m); return true; };
          window.__queue = { items: [{ id: 'q1', args: ['--models', 'beta', '--ctx', '4096', '--tests', 'alpha,beta'] }] }; window.__calls = { calls: [{ id: 'c1', start: { argv: ['--models', 'beta', '--ctx=4096', '--tests', 'alpha'] } }] };
          window.__info = { control: true, token: 't', models: [], tests: ['alpha'], active: null, queue: { running: null, running_items: [] }, fork_caps: [] };
          window.__stored = []; const si = Storage.prototype.setItem; Storage.prototype.setItem = function (k, v) { window.__stored.push([k, v]); return si.call(this, k, v); };
          const of = window.fetch; window.fetch = (u, o) => { u = String(u);
            if (/\/api\/queue$/.test(u)) return Promise.resolve(new Response(JSON.stringify(window.__queue), { status: 200 }));
            if (/\/api\/calls$/.test(u)) return Promise.resolve(new Response(JSON.stringify(window.__calls), { status: 200 }));
            if (u.includes('/api/control/info')) return Promise.resolve(new Response(JSON.stringify(window.__info), { status: 200 }));
            if (o && o.method === 'POST' && /\/api\/control\/(queue\/(pause|cancel)|stop)$/.test(u)) { window.__posts.push(u.replace(/^.*\/api\/control\//, '')); window.__body = JSON.parse(o.body || '{}');
              const bad = window.__fail && u.endsWith(window.__fail); return Promise.resolve(new Response(JSON.stringify(bad ? { error: 'boom' } : { message: 'stopped it' }), { status: bad ? 500 : 200 })); }
            return of(u, o); }; })()"""
        ok(goto(base2 + f"/#tab=live&lf={ACT}", "!!document.querySelector('[data-cmd=hard-stop]')"), "hard stop: page loads")
        ev(STUB)
        HS = Q("[data-cmd=hard-stop]"); MSG = "document.querySelector('.rc-msg').textContent"
        ok(until(f"!{HS}.hidden && {HS}.disabled && /started outside the dashboard; it can only be ended test by test/.test(document.querySelector('.hs-why').textContent) && !document.querySelector('.hs-why').hidden", 12), "hard stop: a terminal-started run shows the button disabled with the reason")
        ev("window.__info.active = 'c1'; window.__info.queue.running = 'q1'; window.__info.queue.running_items = [{ id: 'q1' }]; window.__info.t = 0")
        ev("window.__info = Object.assign({}, window.__info)")
        ok(until(f"!{HS}.disabled && document.querySelector('.hs-why').hidden", 14), "hard stop: a queue item enables the button, the reason is hidden")
        ev(HS + ".click()")
        ok(until("window.__posts.length === 1 && /the running item was cancelled/.test(document.querySelector('.rc-msg').textContent)", 10) and ev("window.__posts") == ["queue/cancel"] and ev("window.__body.id") == "q1" and ev("window.__ask") == ["Stop the whole run now? beta at 4096 (alpha, beta)."],
           f"hard stop: the queue item is cancelled by id, no pause, after the confirm: {ev('window.__posts')} {ev('window.__ask')} {ev(MSG)!r}")
        ev("window.__posts = []; window.__fail = 'queue/cancel'")
        ev(HS + ".click()")
        ok(until("window.__posts.length === 1 && /the cancel failed \\(boom\\)/.test(document.querySelector('.rc-msg').textContent)", 10), f"hard stop: a failed cancel is reported: {ev(MSG)!r}")
        ev("window.__posts = []; window.__fail = ''; window.__info.queue.running = null; window.__info.queue.running_items = []")
        ok(until(f"!{HS}.disabled && {HS}.title === 'End the whole run now'", 14), "hard stop: a dashboard launch keeps the button enabled")
        ev(HS + ".click()")
        ok(until("window.__posts.length === 1 && /stopped it/.test(document.querySelector('.rc-msg').textContent)", 10) and ev("window.__posts") == ["stop"], f"hard stop: a dashboard launch is ended with stop: {ev('window.__posts')}")
        ev("window.__ask = []; window.__info.active = 'c1'; window.__info.queue.running = null; window.__info.queue.running_items = []"); ev("window.__info = Object.assign({}, window.__info)")
        ev("window.__posts = []; window.__calls.calls[0].start.argv = ['--models', 'beta', '--ctx', '4096', '--tests', 'alpha']")
        ok(until(f"!{HS}.disabled", 14), "hard stop: a dashboard launch on the same model and ctx stays enabled")
        ev(HS + ".click()")
        ok(until("window.__posts.length === 1", 10) and ev("window.__ask") == ["Stop the whole run now? beta at 4096 (alpha)."], f"hard stop: the launch confirm names model, ctx and tests: {ev('window.__ask')}")
        # the queue runs another model: the button is disabled with the reason, nothing is posted
        ev("window.__posts = []; window.__ask = []; window.__info.queue.running = 'q1'; window.__info.queue.running_items = [{ id: 'q1' }]; window.__queue.items[0].args = ['--models', 'other', '--ctx', '4096', '--tests', 'alpha']")
        ev("window.__info = Object.assign({}, window.__info)")
        ok(until(f"{HS}.disabled && !document.querySelector('.hs-why').hidden && document.querySelector('.hs-why').textContent === 'the run on screen is not the one the queue is running'", 14), "hard stop: a different model disables the button with the reason")
        ev(HS + ".click()"); time.sleep(0.5)
        ok(ev("window.__posts") == [] and ev("window.__ask") == [], "hard stop: a disabled button posts nothing and asks nothing")
        ev("window.__queue.items[0].args = ['--models', 'beta', '--ctx', '8192', '--tests', 'alpha']"); ev("window.__info = Object.assign({}, window.__info)")
        ok(until(f"{HS}.disabled && /not the one the queue is running/.test(document.querySelector('.hs-why').textContent)", 14), "hard stop: a different ctx disables the button with the reason")
        # data missing: the queue item cannot be found, so today's behaviour holds and the confirm names only what is known
        ev("window.__queue.items = []"); ev("window.__info = Object.assign({}, window.__info)")
        ok(until(f"!{HS}.disabled && document.querySelector('.hs-why').hidden", 14), "hard stop: no queue item data falls back to an enabled button")
        ev(HS + ".click()")
        ok(until("window.__ask.length === 1", 10) and ev("window.__ask") == ["Stop the whole run now?"], f"hard stop: fallback confirm: {ev('window.__ask')}")
        ev("window.__info.queue.running = null; window.__info.queue.running_items = []"); ev("window.__info = Object.assign({}, window.__info)")
        ok(ev("[...document.querySelectorAll('.rc-strip .btn')].map((b) => b.textContent).filter((t) => /^(End test|Force end)/.test(t)).length") == 2, "hard stop: End test and Force end are still there")
        ev("[...document.querySelectorAll('.hero button.badge.ok')].find((b) => b.textContent === 'RELAUNCH').click()")
        ok(until("location.hash.includes('tab=launch')", 8), f"relaunch: opens the Launch page: {ev('location.hash')}")
        ok(["launchCmd", "llmbench --models beta --ctx 4096 --tests alpha"] in ev("window.__stored"), f"relaunch: a run without a result row hands over its command: {ev('window.__stored')}")
        # several queue items: the target is the one whose process wrote the recording on screen
        PIDR = "20260103-100000_beta_4096"
        write(res, PIDR, [{"t": time.time(), "ev": "run_start", "v": 1, "model": "beta", "ctx": 4096, "stamp": "s8", "tests": ["alpha"], "plans": {"alpha": [20, "turns", False]}, "pid": 4242, "pid_created": 77},
                          {"t": time.time(), "ev": "module_start", "module": "alpha", "total": 20, "unit": "turns", "bounded": False}] + turn(1, "alpha", "alpha q01", time.time(), dt=0.2))
        ok(goto(base2 + f"/#tab=live&lf={PIDR}", "!!document.querySelector('[data-cmd=hard-stop]')"), "hard stop owner: page loads")
        ev(STUB)
        ev("window.__info.queue.running = 'q0'; window.__info.queue.running_items = [{ id: 'q0', pid: 1, proc_created: 1 }, { id: 'q1', pid: 4242, proc_created: 77 }]")
        ok(until(f"!{HS}.hidden && !{HS}.disabled", 14), "hard stop owner: enabled when a running item owns the recording")
        ev(HS + ".click()")
        ok(until("window.__posts.length === 1", 10) and ev("window.__posts") == ["queue/cancel"] and ev("window.__body.id") == "q1", f"hard stop owner: the owner's id is cancelled, no pause: {ev('window.__posts')} {ev('window.__body')}")
        ev("window.__info.queue.running_items = [{ id: 'q0', pid: 1, proc_created: 1 }]; window.__info = Object.assign({}, window.__info)")
        ok(until(f"{HS}.disabled && /not the one the queue is running/.test(document.querySelector('.hs-why').textContent)", 14), "hard stop owner: no running item owns the recording: disabled with the reason")
        ok(goto(base2 + f"/#tab=live&lf={FIN}", "document.querySelectorAll('.col-main .card').length > 0") and ev("document.querySelector('.rc-strip').hidden") is True and ev(HS + ".hidden") is True and ev("[...document.querySelectorAll('.hero button.badge.ok')].some((b) => b.textContent === 'RELAUNCH')") is True,
           "hard stop: a finished recording has no button; RELAUNCH is still offered")

        # srv2 stays up: the sections below navigate to base2, and a closed server refuses every new connection (only Edge's kept-alive ones still worked)

        # ---------------- reasoning blocks expand in full
        ok(goto(base + f"/#tab=live&lf={RSN}", "document.querySelectorAll('.col-main .card').length === 2"), "reasoning: page loads with two request cards")
        RB = "(l) => [...document.querySelectorAll('.col-main .card')].find((c) => c.querySelector('b').textContent === l).querySelector('.reason')"
        info = lambda l: ev(f"(() => {{ const r = ({RB})('{l}'), pre = r.querySelector('pre'), b = r.querySelector('button'); return [pre.textContent.length, b ? b.textContent : null, r.textContent.includes('stored text was cut at 20,000 characters')]; }})()")
        a6, a20 = info("alpha q01"), info("alpha q02")
        ok(a6[0] < 1000 and a6[1] == "Show all (6,000 characters)" and a6[2] is False, f"reasoning: 6,000-char text is collapsed with the toggle and count: {a6}")
        ok(a20[0] < 1000 and a20[1] == "Show all (20,000 characters)" and a20[2] is True, f"reasoning: 20,000-char text is collapsed, shows the cap note: {a20}")
        ev(f"({RB})('alpha q01').querySelector('button').click()")
        full = ev(f"(() => {{ const t = ({RB})('alpha q01').querySelector('pre').textContent; return [t.length, t.slice(-40)]; }})()")
        ok(full == [6000, R6[-40:]], f"reasoning: expanding shows the whole text (length and last 40 chars): {full[0]}")
        ev(f"({RB})('alpha q02').querySelector('button').click()")
        full2 = ev(f"(() => {{ const t = ({RB})('alpha q02').querySelector('pre').textContent; return [t.length, t.slice(-40)]; }})()")
        ok(full2 == [20000, R20[-40:]], f"reasoning: 20,000-char text expands in full: {full2[0]}")
        ok(info("alpha q01")[2] is False, "reasoning: the cap note does not show on the 6,000-char text")
        t1 = time.time() - 5
        write(res, RSN, turn(3, "alpha", "alpha q03", t1), mode="a")
        ok(until("document.querySelectorAll('.col-main .card').length === 3", 15), "reasoning: the next feed poll appends a third card")
        time.sleep(2.5)
        full3 = ev(f"(() => {{ const t = ({RB})('alpha q01').querySelector('pre').textContent; return t.length; }})()")
        ok(full3 == 6000 and ev(f"({RB})('alpha q01').querySelector('button').textContent") == "Show less", f"reasoning: stays expanded after the feed grew: {full3}")

        # ---------------- empty-reply retries
        cctl.fork_caps = lambda: []
        EMPTY_PAGE = "document.querySelectorAll('.col-main .card').length === 3"
        ok(goto(base2 + f"/#tab=live&lf={EMP}", EMPTY_PAGE), "empty retry: page loads with three request cards")
        tags = ev("[...document.querySelectorAll('.col-main .card')].map((c) => [c.querySelector('b').textContent, !!c.querySelector('.cont-tag')])")
        ok(tags == [["alpha q02", False], ["alpha q01 empty retry 1", True], ["alpha q01", False]], f"empty retry: the retry request is a continued piece: {tags}")
        ok("2 / 2 turns" in ev("document.querySelector('.feed-sec[data-test=alpha]').textContent"), "empty retry: the section counts turns, not retry requests")
        ok(ev("[...document.querySelectorAll('.col-main .turn-note')].map((e) => e.textContent)") == ["empty reply sent again (retry 1): alpha"], "empty retry: the event shows as a quiet note")
        ok(ev("[...document.querySelectorAll('.pb-mark.ctl')].map((e) => e.title)") == ["empty reply sent again (retry 1): alpha"], "empty retry: the scrubber marks it")
        forks = ev("[...document.querySelectorAll('.col-main .sys-editor .btn')].filter((b) => /^Fork from/.test(b.textContent)).map((b) => [b.textContent, b.disabled, b.title])")
        ok(len(forks) == 2 and forks[0][:2] == ["Fork from turn 2", True] and forks[0][2].startswith("Forking is not available from this turn") and "empty" in forks[0][2] and forks[1] == ["Fork from turn 1", True, "Change the prompt text first."], f"empty retry: no fork after an empty retry without the capability, retry piece not a fork point: {forks}")
        cctl.fork_caps = lambda: ["fork_after_empty_retry"]
        ok(goto(base2 + f"/#tab=live&lf={EMP}", EMPTY_PAGE) and until("[...document.querySelectorAll('.col-main .sys-editor .btn')].some((b) => b.textContent === 'Fork from turn 2' && b.title === 'Change the prompt text first.')", 10), "empty retry: with the capability turn 2 is not refused for that reason")

        # ---------------- run start and end times
        TIME = r"^\d\d:\d\d:\d\d$"
        DATED = r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$"
        # a recording that started before local midnight is "another day" to the page, which then rightly shows the date (cont_rec starts 3000 s back)
        def SAME(name):
            with open(os.path.join(res, "live", name + ".jsonl")) as f:
                return TIME if time.localtime(json.loads(f.readline())["t"])[:3] == time.localtime()[:3] else DATED
        ok(goto(base2 + f"/#tab=live&lf={EMP}", EMPTY_PAGE) and re.match(DATED, hnum("started") or "") and re.match(DATED, hnum("ended") or ""), f"times: a run from another day shows the date: {hnum('started')!r} {hnum('ended')!r}")
        ok(goto(base2 + f"/#tab=live&lf={CONT}", "document.querySelectorAll('.col-main .card').length === 3") and re.match(SAME(CONT), hnum("started") or "") and re.match(SAME(CONT), hnum("ended") or ""), f"times: a run from today shows the time only: {hnum('started')!r} {hnum('ended')!r}")
        ok(goto(base2 + f"/#tab=live&lf={ACT}", "document.querySelectorAll('.col-main .card').length >= 3") and re.match(SAME(ACT), hnum("started") or "") and hnum("ended") is None, f"times: a running run shows start only: {hnum('started')!r} {hnum('ended')!r}")

        # ---------------- run file picker: previous and next
        ok(goto(base2 + f"/#tab=live&lf={CONT}", "document.querySelectorAll('.col-main .card').length === 3"), "picker: page loads")
        SEL = "document.querySelector('select[aria-label=\"run file\"]')"
        PV, NX = "document.querySelector('.run-pick button[aria-label=\"previous run file\"]')", "document.querySelector('.run-pick button[aria-label=\"next run file\"]')"
        ok(not ev("/polls every 2 s/.test(document.querySelector('.toolbar').textContent)") and ev(f"!!{PV}.title && !!{NX}.title"), "picker: the polling text is gone, the step buttons have titles")
        n_opt = ev(f"{SEL}.options.length"); i0 = ev(f"{SEL}.selectedIndex")
        ok(n_opt >= 3 and ev(f"{PV}.disabled") == (i0 == 0) and ev(f"{NX}.disabled") == (i0 == n_opt - 1), f"picker: buttons are enabled by position: {i0} of {n_opt}")
        want = ev(f"{SEL}.options[{i0 - 1}].value") if i0 > 0 else None
        ev(f"{PV}.click()"); time.sleep(0.5)
        ok(want and ev(f"{SEL}.value") == want and f"lf={want}" in ev("location.hash") and ev(f"{SEL}.selectedIndex") == i0 - 1, f"picker: previous picks the entry above like the select does: {ev(f'{SEL}.value')} / {want}")
        ev(f"{NX}.click()"); time.sleep(0.5)
        ok(ev(f"{SEL}.selectedIndex") == i0 and f"lf={CONT}" in ev("location.hash"), "picker: next steps back down")
        ev(f"(() => {{ const s = {SEL}; s.selectedIndex = 0; s.dispatchEvent(new Event('change')); }})()"); time.sleep(0.5)
        ok(ev(f"{PV}.disabled") is True and ev(f"{NX}.disabled") is False, "picker: previous is disabled at the first entry")
        ev(f"(() => {{ const s = {SEL}; s.selectedIndex = s.options.length - 1; s.dispatchEvent(new Event('change')); }})()"); time.sleep(0.5)
        ok(ev(f"{NX}.disabled") is True and ev(f"{PV}.disabled") is False, "picker: next is disabled at the last entry")

        # ---------------- fork consent tick box (the fork route is stubbed in the page)
        cctl.fork_caps = lambda: ["fork_after_continue"]
        ok(goto(base2 + f"/#tab=live&lf={CONT}", "document.querySelectorAll('.col-main .card').length === 3") and until("window.Bench && [...document.querySelectorAll('.col-main .sys-editor .btn')].some((b) => b.textContent === 'Fork from turn 1')", 10), "consent: page loads")
        ev("""(() => { window.__fb = []; window.__fresp = []; window.__nohost = false; window.__fmode = 'consent'; window.confirm = () => true; const of = window.fetch;
          window.fetch = (u, o) => { if (String(u).includes('/api/control/fork')) { window.__fb.push(JSON.parse(o.body));
            const body = window.__fmode === 'consent' ? Object.assign({ error: 'The endpoint is remote. Tick the confirmation to send this fork.' }, window.__nohost ? {} : { remote_host: 'api.example.com' }) : { id: 'f1' };
            window.__fresp.push(body); return Promise.resolve(new Response(JSON.stringify(body), { status: window.__fmode === 'consent' ? 400 : 200 })); }
            return of(u, o); }; })()""")
        ED = "[...document.querySelectorAll('.col-main .sys-editor')].find((e) => [...e.querySelectorAll('.btn')].some((b) => b.textContent === 'Fork from turn 1'))"
        ev(f"(() => {{ const e = {ED}, t = e.querySelector('textarea'); t.value += ' edited'; t.dispatchEvent(new Event('input')); }})()")
        REM = f"({ED}).querySelector('label.fork-remote')"
        SEND = f"[...({ED}).querySelectorAll('.btn')].find((b) => b.textContent === 'Fork from turn 1')"
        ok(ev(f"{REM}.hidden") is True, "consent: the tick box is hidden before any error")
        ev(f"{SEND}.click()")
        ok(until(f"{REM}.hidden === false", 10) and ev("window.__fb.length") == 1 and ev("'allow_remote' in window.__fb[0] || 'remote_host' in window.__fb[0]") is False, f"consent: shown after the consent error, first send had no allow_remote: {ev('JSON.stringify(window.__fb)')}")
        ok(ev("window.__fresp[0].remote_host") == "api.example.com" and "Tick the confirmation" in ev("window.__fresp[0].error"), f"consent: the stubbed consent error carries remote_host: {ev('JSON.stringify(window.__fresp[0])')}")
        ev(f"{REM}.querySelector('input').click()")
        ev(f"{SEND}.click()")
        ok(until("window.__fb.length === 2", 10) and ev("window.__fb[1].allow_remote") is True, f"consent: a ticked box adds allow_remote: true: {ev('JSON.stringify(window.__fb[1])')}")
        ok(ev("window.__fb[1].remote_host") == "api.example.com", f"consent: the ticked send carries both allow_remote and the remote_host from the error: {ev('JSON.stringify(window.__fb[1])')}")
        ok(until(f"{REM}.querySelector('input').checked === false", 10), "consent: the box is cleared after the send")
        ev("window.__fmode = 'ok'")
        ev(f"{SEND}.click()")
        ok(until("window.__fb.length === 3", 10) and ev("'allow_remote' in window.__fb[2] || 'remote_host' in window.__fb[2]") is False, f"consent: the next unticked send has neither allow_remote nor remote_host: {ev('JSON.stringify(window.__fb[2])')}")

        # consent box fixes: a request that throws, Cancel, [edit] and Copy
        ev("""(() => { window.__tb = []; const f2 = window.fetch;
          window.fetch = (u, o) => { if (String(u).includes('/api/control/fork') && window.__fmode === 'throw') { window.__tb.push(JSON.parse(o.body)); return Promise.reject(new Error('boom')); } return f2(u, o); }; })()""")
        BOXIN = f"{REM}.querySelector('input')"
        IDLE = f"!/sending[.][.][.]/.test(({ED}).textContent)"
        show_box = lambda: (until(IDLE, 10), ev("window.__fmode = 'consent'"), ev(f"{SEND}.click()"), until(f"{REM}.hidden === false && {IDLE}", 10))
        ev("window.__fmode = 'consent'"); n0 = ev("window.__fb.length")
        ev(f"{SEND}.click()")
        ok(until(f"{REM}.hidden === false && window.__fb.length === {n0 + 1}", 10), "consent throw: the box is visible again after a consent error")
        ev(f"{BOXIN}.click()"); ev("window.__fmode = 'throw'")
        ev(f"{SEND}.click()")
        ok(until("window.__tb.length === 1", 10) and ev("window.__tb[0].allow_remote") is True, f"consent throw: the tick was sent once: {ev('JSON.stringify(window.__tb)')}")
        ok(until(f"{BOXIN}.checked === false && {REM}.hidden === true", 10) and "request failed" in ev(f"({ED}).textContent"), "consent throw: a request that throws leaves the box unticked and hidden")
        ev("window.__fmode = 'consent'"); show_box(); ev(f"{BOXIN}.click()")
        ok(ev(f"{BOXIN}.checked") is True, "consent cancel: the box is ticked before Cancel")
        ev(f"[...({ED}).querySelectorAll('.btn')].find((b) => b.textContent === 'Cancel').click()")
        ok(ev(f"{BOXIN}.checked") is False and ev(f"{REM}.hidden") is True, "consent cancel: Cancel clears and hides the box")
        ev("window.__nohost = true"); show_box(); ev(f"{BOXIN}.click()"); nb = ev("window.__fb.length")
        ev(f"{SEND}.click()")
        ok(until(f"window.__fb.length === {nb + 1}", 10) and ev(f"window.__fb[{nb}].allow_remote") is True and ev(f"'remote_host' in window.__fb[{nb}]") is False,
           f"consent cancel: after Cancel and a fresh error without remote_host, no stale host is sent: {ev('JSON.stringify(window.__fb[window.__fb.length - 1])')}")
        ev("window.__nohost = false"); until(IDLE, 10); show_box(); ev(f"{BOXIN}.click()")
        EDIT = f"({ED}).closest('.sys-wrap').querySelector('.sys-strip .link:last-child')"
        ev(f"{EDIT}.click()")
        ok(ev(f"{BOXIN}.checked") is False and ev(f"{REM}.hidden") is True and ev(f"({ED}).hidden") is False, "consent edit: opening the editor with [edit] clears and hides the box")
        show_box()
        ev(f"[...({ED}).querySelectorAll('.btn')].find((b) => b.textContent === 'Copy').click()")
        ok(until(f"[...({ED}).querySelectorAll('.rc-msg')].some((e) => /^(copied|copy failed)/.test(e.textContent))", 10) and "Tick the confirmation" in ev(f"({ED}).textContent") and ev(f"{REM}.hidden") is False, "consent copy: Copy shows its result and keeps the hosted-endpoint notice and the box")

        # ---------------- saved prompts in the fork editor: Save as... and Load saved (the prompts routes are stubbed in the page)
        cctl.fork_caps = lambda: []        # turn 2 of CONT cannot be forked here; its editor must still save and load
        ok(goto(base2 + f"/#tab=live&lf={CONT}", "document.querySelectorAll('.col-main .card').length === 3") and until("[...document.querySelectorAll('.col-main .sys-editor .btn')].some((b) => b.textContent === 'Fork from turn 2')", 10), "saved prompts: page loads")
        ev("""(() => { window.__sv = []; window.__sget = []; window.__smode = 'ok'; window.__inj = 0; const of = window.fetch;
          const LIST = { prompts: [{ name: 'Alpha', versions: 2, latest: 3, latest_t: 't', latest_note: 'tighter', latest_chars: 5, first_t: 't', bytes: 1 },
                                   { name: 'Beta <img src=x onerror="window.__inj++">', versions: 1, latest: 1, latest_t: 't', latest_note: '<img src=x onerror="window.__inj++">', latest_chars: 5, first_t: 't', bytes: 1 }],
                 count: 2, total_bytes: 1, trash_bytes: 0, skipped: [], limits: { name_max: 60, text_max: 20000, note_max: 200 } };
          const VERS = (n) => ({ name: n, next_version: 4, bytes: 1, versions: n === 'Alpha' ? [{ n: 1, text: 'alpha one', note: 'first', t: '2026-12-01T10:00:00Z', saved_by: 'user' }, { n: 3, text: 'alpha three', note: '<img src=x onerror="window.__inj++">', t: '2026-12-02T10:00:00Z', saved_by: 'user' }]
                                                                  : [{ n: 1, text: 'beta text', note: '', t: '2026-12-01T10:00:00Z', saved_by: 'user' }] });
          window.fetch = (u, o) => { u = String(u); const R = (b, s) => Promise.resolve(new Response(JSON.stringify(b), { status: s || 200 }));
            if (u.includes('/api/control/prompts/save')) { window.__sv.push(JSON.parse(o.body)); return window.__smode === 'ok' ? R({ name: JSON.parse(o.body).name, version: 4, created: false, versions: 3 }) : R({ error: 'name taken as Alpha <b>x</b>' }, 400); }
            if (/\\/api\\/prompts(\\?|$)/.test(u)) return R(LIST);
            if (u.includes('/api/prompts/')) { window.__sget.push(u); return R(VERS(decodeURIComponent(u.split('/api/prompts/')[1].split('?')[0]))); }
            return of(u, o); }; })()""")
        ED2 = "[...document.querySelectorAll('.col-main .sys-editor')].find((e) => [...e.querySelectorAll('.btn')].some((b) => b.textContent === 'Fork from turn 2'))"
        LNK = lambda t: f"[...({ED2}).querySelectorAll('.link')].find((b) => b.textContent === '{t}')"
        TA2 = f"({ED2}).querySelector('textarea')"
        REM2 = f"({ED2}).querySelector('label.fork-remote')"
        FORK2 = f"[...({ED2}).querySelectorAll('.btn')].find((b) => b.textContent === 'Fork from turn 2')"
        SB = f"({ED2}).querySelector('.sys-save')"
        LB = f"({ED2}).querySelector('.sys-load')"
        SMSG = f"{SB}.querySelector('.sys-smsg')"
        SHINT = f"{SB}.querySelector('.sys-shint')"
        ORIG = ev(f"{TA2}.value")
        setv = lambda v: ev(f"(() => {{ const t = {TA2}; t.value = {json.dumps(v)}; t.dispatchEvent(new Event('input')); }})()")
        setname = lambda v: ev(f"(() => {{ const i = {SB}.querySelector('.sys-sname'); i.value = {json.dumps(v)}; i.dispatchEvent(new Event('input')); }})()")
        ok(ev(f"{LNK('Save as...')}.disabled") is False and ev(f"{FORK2}.disabled") is True and "Forking is not available" in ev(f"{FORK2}.title"), "saved prompts: on an unforkable turn Fork stays disabled with its reason and Save as is enabled")
        setv("my edited prompt \U0001F600")
        ok("18 / 20000" in ev(f"({ED2}).textContent"), f"saved prompts: the counter counts code points: {ev(f'({ED2}).textContent')[:200]}")
        ev(f"{LNK('Save as...')}.click()")
        ok(until(f"!{SB}.hidden", 5), "saved prompts: Save as opens the inline form")
        setname("Alpha")
        ok(until(f"/adds version 4/.test({SHINT}.textContent)", 5), f"saved prompts: an existing name says it adds a version: {ev(SHINT + '.textContent')}")
        setname("alpha")
        ok("taken as" in ev(f"{SHINT}.textContent"), "saved prompts: a different-case name is called out")
        setname("Fresh one")
        ok(ev(f"{SHINT}.textContent") == "new prompt", "saved prompts: a new name says new prompt")
        setname("Alpha")
        ev(f"(() => {{ {SB}.querySelector('.sys-snote').value = '<img src=x onerror=\"window.__inj++\"> n'; }})()")
        rem0 = ev(f"[{REM2}.hidden, {REM2}.querySelector('input').checked]")
        ev(f"{SB}.querySelector('.link').click()")
        ok(until("window.__sv.length === 1", 10), "saved prompts: Save posts")
        b = ev("window.__sv[0]")
        ok(b["name"] == "Alpha" and b["text"] == "my edited prompt \U0001F600" and b["note"].endswith(" n") and "saved_by" not in b, f"saved prompts: name, text and note posted: {b}")
        src = b.get("source", {})
        ok(src.get("recording") == CONT and src.get("rid") == 3 and src.get("module") == "alpha" and src.get("attempt") == 1 and src.get("model") == "eta"
           and type(src["rid"]) is int and type(src["attempt"]) is int and set(src) == {"recording", "rid", "module", "attempt", "model"}, f"saved prompts: source fields and types: {src}")
        ok(until(f"/saved Alpha v4/.test({SMSG}.textContent)", 10) and ev(f"{SMSG}.querySelector('a').getAttribute('href')") == "#tab=prompts&p=Alpha&v=4", f"saved prompts: success text and link: {ev(SMSG + '.textContent')}")
        ev("window.__smode = 'err'")
        ev(f"{SB}.querySelector('.link').click()")
        ok(until(f"{SMSG}.textContent === 'name taken as Alpha <b>x</b>' && !{SMSG}.querySelector('b')", 10), "saved prompts: a 400 shows the server's text inline, as text")
        setv(ORIG); ev(f"{SB}.querySelector('.link').click()")
        ok(until("window.__sv.length === 3", 10) and ev("window.__sv[2].text") == ORIG, "saved prompts: the unchanged text can be saved too, while Fork stays disabled")
        ok(ev(f"{FORK2}.disabled") is True and ev(f"[{REM2}.hidden, {REM2}.querySelector('input').checked]") == rem0, "saved prompts: saving did not touch the consent box or enable Fork")
        # Load saved
        setv(ORIG)
        ev(f"{LNK('Load saved')}.click()")
        ok(until(f"!{LB}.hidden && {LB}.querySelectorAll('.sys-prow').length === 2", 10), "saved prompts: Load saved lists the saved prompts")
        ev(f"(() => {{ const f = {LB}.querySelector('.sys-lfilter'); f.value = 'alp'; f.dispatchEvent(new Event('input')); }})()")
        ok(ev(f"[...{LB}.querySelectorAll('.sys-prow')].map((r) => r.querySelector('.link').textContent)") == ["Alpha"], "saved prompts: the filter narrows the list")
        ev(f"{LB}.querySelector('.sys-prow .link').click()")
        ok(until(f"{LB}.querySelectorAll('.sys-pver').length === 2", 10) and ev(f"[...{LB}.querySelectorAll('.sys-pver .link')].map((b) => b.textContent)") == ["v3", "v1"], "saved prompts: versions show newest first")
        ok("first" in ev(f"{LB}.textContent") and "2026-12-01 10:00:00Z" in ev(f"{LB}.textContent") and ev("window.__inj") == 0 and ev(f"{LB}.querySelector('img')") is None, "saved prompts: note and time shown, a note with markup is text")
        ev(f"{LB}.querySelectorAll('.sys-pver .link')[1].click()")
        ok(until(f"{TA2}.value === 'alpha one'", 10) and ev(f"{LB}.hidden") is True and ev(f"{FORK2}.disabled") is True, "saved prompts: with no edits a version loads at once (Fork stays disabled on this turn)")
        # unsaved edits: confirm first
        setv("my unsaved edit")
        ev(f"{LNK('Load saved')}.click()")
        ok(until(f"!{LB}.hidden && {LB}.querySelectorAll('.sys-prow').length >= 1", 10), "saved prompts: picker reopens (the filter text is kept)")
        ev(f"{LB}.querySelector('.sys-prow .link').click()")
        ok(until(f"{LB}.querySelectorAll('.sys-pver').length === 2", 10), "saved prompts: versions listed again")
        ev(f"{LB}.querySelector('.sys-pver .link').click()")
        ok(until(f"/Replace the edits/.test({LB}.textContent)", 5) and ev(f"{TA2}.value") == "my unsaved edit", "saved prompts: unsaved edits are kept until the inline confirm")
        ev(f"[...{LB}.querySelectorAll('.link')].find((b) => b.textContent === 'Keep my edits').click()")
        ok(ev(f"{TA2}.value") == "my unsaved edit" and "Replace the edits" not in ev(f"{LB}.textContent"), "saved prompts: Keep my edits keeps them")
        ev(f"{LB}.querySelector('.sys-pver .link').click()")
        ev(f"[...{LB}.querySelectorAll('.link')].find((b) => b.textContent === 'Replace').click()")
        ok(until(f"{TA2}.value === 'alpha three'", 5) and len(ev("window.__sget")) == 2 and len(ev("window.__sv")) == 3, "saved prompts: Replace puts the text in the editor; loading sent nothing")
        # hostile names render as text
        ev(f"{LNK('Load saved')}.click()")
        ev(f"(() => {{ const f = {LB}.querySelector('.sys-lfilter'); f.value = ''; f.dispatchEvent(new Event('input')); }})()")
        ok(until(f"{LB}.querySelectorAll('.sys-prow').length === 2", 10) and "onerror" in ev(f"{LB}.textContent") and ev(f"{LB}.querySelector('img')") is None and ev("window.__inj") == 0, "saved prompts: a name and note with <img onerror> render as text and nothing runs")
        ok(ev(f"[{REM2}.hidden, {REM2}.querySelector('input').checked]") == rem0, "saved prompts: loading did not change the consent box")
        # a server without control: Save as is disabled with its reason, Load saved stays enabled
        ok(goto(base + f"/#tab=live&lf={CONT}", "document.querySelectorAll('.col-main .card').length === 3") and until(f"!!{LNK('Save as...')}", 10), "saved prompts: read-only server page loads")
        ok(until(f"{LNK('Save as...')}.disabled === true", 10) and "--control" in ev(f"{LNK('Save as...')}.title") and ev(f"{LNK('Load saved')}.disabled") is False, "saved prompts: without control Save as is disabled with the reason; Load saved stays enabled")

        # ---------------- test card popover (tiles of the pipeline strip)
        TILE = lambda n: f"[...document.querySelectorAll('.pipeline .chip')].find((e) => e.querySelector('.nm b').textContent === '{n}')"
        POPQ = "document.querySelector('.k-pop-back:not([hidden]) .k-pop')"
        ROW = lambda lab: f"[...document.querySelectorAll('.k-pop .k-pop-row')].find((r) => r.querySelector('.k-pop-l').textContent === '{lab}').querySelector('.k-pop-v')"
        PBTN = lambda txt: f"[...document.querySelectorAll('.k-pop .k-act')].find((b) => b.textContent === '{txt}')"
        ok(goto(base + f"/#tab=live&lf={EVN}", "document.querySelectorAll('.pipeline .chip').length === 3 && document.querySelectorAll('.col-main .card').length === 5"), "popover: page loads with three tiles")
        ok(ev(f"{POPQ}") is None and ev(f"{TILE('tools')}.getAttribute('tabindex')") == "0", "popover: closed at start; tiles are focusable")
        ev(f"{TILE('tools')}.click()")
        ok(until(f"!!{POPQ}", 5) and ev(f"{POPQ}.getAttribute('role')") == "dialog" and ev(f"{POPQ}.getAttribute('aria-label')") == "test card", "popover: a click on a tile opens the dialog")
        ok(ev(f"{POPQ}.contains(document.activeElement)"), "popover: focus moves into it on open")
        hd = ev(f"{POPQ}.querySelector('.k-pop-head').textContent")
        ok("[ok]" in hd and "tools" in hd and "ok" in hd and "2/3 cases" in hd, f"popover: header has glyph, name, state word and plan line: {hd}")
        sc = ev(f"[...{ROW('score')}.querySelectorAll('span')].filter((s) => s.className.startsWith('k-') && s.className !== 'k-dim').map((s) => [s.className, s.textContent])")
        ok(["k-ok", "score 2/3"] in sc and ["k-ok", "tools t1 2/2"] in sc and ["k-zero", "tools 3 0/1"] in sc, f"popover: score parts as result text, red only at zero: {sc}")
        ok(ev(f"{ROW('started')}.textContent") != "-" and ev(f"{ROW('ended')}.textContent") != "-" and ev(f"{ROW('took')}.textContent") == "0:05", f"popover: times: {ev(ROW('started') + '.textContent')} / {ev(ROW('ended') + '.textContent')} / {ev(ROW('took') + '.textContent')}")
        ok(ev(f"{ROW('requests')}.textContent") == "2" and ev(f"{ROW('tool calls')}.textContent") == "0" and "in " in ev(f"{ROW('tokens')}.textContent") and ev(f"{ROW('problems')}.textContent") == "none", "popover: counts")
        ev(f"{PBTN('close')}.click()")
        ok(ev(f"{POPQ}") is None and ev(f"document.activeElement === {TILE('tools')}"), "popover: the close link closes it and focus returns to the card")
        ev(f"{TILE('tools')}.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Enter', bubbles: true, cancelable: true }}))")
        ok(until(f"!!{POPQ}", 5), "popover: Enter on a focused card opens it")
        key("Escape", target="document.activeElement")
        ok(ev(f"{POPQ}") is None and ev(f"document.activeElement === {TILE('tools')}"), "popover: Escape closes it and focus returns to the card")
        ev(f"{TILE('tools')}.dispatchEvent(new KeyboardEvent('keydown', {{ key: ' ', bubbles: true, cancelable: true }}))")
        ok(until(f"!!{POPQ}", 5) and "playing" not in state().lower(), "popover: Space opens it without starting playback")
        mouse("mousePressed", 5, 5); mouse("mouseReleased", 5, 5)
        ok(until(f"!{POPQ}", 5), "popover: a click outside closes it")
        ev(f"(() => {{ const t = {TILE('tools')}, b = document.createElement('button'); t.appendChild(b); b.click(); b.remove(); }})()"); time.sleep(0.3)
        ok(ev(f"{POPQ}") is None, "popover: a click on a link or button inside the card does not open it")
        ev(f"{TILE('tools')}.click()")
        ok(until(f"!!{POPQ}", 5) and ev(f"{PBTN('Open in inspector')}.disabled") is False, "popover: Open in inspector is enabled with turns")
        ev(f"{PBTN('Open in inspector')}.click()")
        ok(until("/tab=inspect/.test(location.hash)", 5) and f"lf={EVN}" in ev("location.hash") and "rq=6" in ev("location.hash") and ev(f"{POPQ}") is None, f"popover: Open in inspector goes to the first request of the test: {ev('location.hash')}")
        # speed-only test, a test that has not started, and the 0-turn inspector link (the retry recording has gen done and sast queued)
        ok(goto(base + f"/#tab=live&lf={RET}", "document.querySelectorAll('.pipeline .chip').length === 3"), "popover: retry recording loads")
        ev(f"{TILE('gen')}.click()")
        ok(until(f"!!{POPQ}", 5) and "tok/s" in ev(f"{ROW('score')}.textContent") and ev(f"{ROW('score')}.querySelectorAll('.k-ok, .k-zero, .k-fail').length") == 0, f"popover: speed-only test shows figures with no colour: {ev(ROW('score') + '.textContent')}")
        ev(f"{PBTN('close')}.click()")
        ev(f"{TILE('sast')}.click()")
        ok(until(f"!!{POPQ}", 5) and ev(f"{ROW('score')}.textContent") == "not started", "popover: a test with nothing yet says not started")
        ok(ev(f"{PBTN('Open in inspector')}.disabled") is True and "0 turns" in ev(f"{PBTN('Open in inspector')}.title") and ev(f"{PBTN('Run again')}.disabled") is True and ev(f"{PBTN('Go to')}.disabled") is True, "popover: at 0 turns Open in inspector is disabled with a reason; Run again and Go to follow the card")
        ev(f"{PBTN('close')}.click()")
        # open while the run goes on: it stays open and updates in place across a poll
        ok(goto(base + f"/#tab=live&lf={ACT}", "document.querySelectorAll('.pipeline .chip').length === 1 && document.querySelectorAll('.col-main .card').length >= 3"), "popover: active run loads")
        ev(f"{TILE('alpha')}.click()")
        ok(until(f"!!{POPQ}", 5), "popover: opens on a running test")
        ev(f"(() => {{ window.__popKeep = {POPQ}; {POPQ}.setAttribute('data-keep', '1'); }})()")
        r0 = int(ev(f"{ROW('requests')}.textContent"))
        hd = ev(f"{POPQ}.querySelector('.k-pop-head').textContent")
        ok("[>]" in hd and "running" in hd and "turn" in hd, f"popover: running header: {hd}")
        write(res, ACT, turn(60, "alpha", "alpha q60", time.time(), dt=0.2), "a")
        ok(until(f"parseInt({ROW('requests')}.textContent) > {r0}", 15), "popover: the request count updates across a poll")
        ok(ev(f"{POPQ} === window.__popKeep && {POPQ}.contains(document.activeElement)"), "popover: stays open, same node, focus kept, while the run goes on")
        ev("window.__t1 = " + ROW('took') + ".textContent")
        ok(until(f"{ROW('took')}.textContent !== window.__t1", 15), "popover: the time so far updates in place")
        ws.call("Emulation.setDeviceMetricsOverride", width=1280, height=720, deviceScaleFactor=1, mobile=False); time.sleep(0.4)
        ok(ev(f"(() => {{ const r = {POPQ}.getBoundingClientRect(); return r.top >= 0 && r.bottom <= 720 && r.left >= 0 && r.right <= 1280; }})()"), "popover: fits a 1280x720 window")
        ws.call("Emulation.setDeviceMetricsOverride", width=1500, height=1100, deviceScaleFactor=1, mobile=False)
        key("Escape", target="document.activeElement")

        # ---------------- compaction, forced-final and verdict events
        ok(goto(base + f"/#tab=live&lf={EVN}", "document.querySelectorAll('.col-main .card').length === 5"), "events: page loads with five cards for scanplus, agent")
        sec = lambda n: ev(f"document.querySelector('.feed-sec[data-test={n}]').textContent")
        ok("3 / 6" in sec("scanplus"), f"events: scanplus counts its 3 turns (not the 5 per-finding scores after the module): {sec('scanplus')[:80]}")
        ok("1 / 16" in sec("agent") and "3 / 3" in sec("tools"), f"events: agent counts turns; tools (cases) counts its 3 scored cases: {sec('agent')[:60]} {sec('tools')[:60]}")
        notes = ev("[...document.querySelectorAll('.col-main .turn-note')].map((e) => e.textContent)")
        ok(sorted(notes) == ["context compacted: 2 tool results, 12,000 -> 3,400 chars", "forced final (End test)", "forced final (turn cap)", "test ended by user (end test): agent"], f"events: compact and forced-final note lines: {notes}")
        order = ev("[...document.querySelectorAll('.col-main .card, .col-main .turn-note')].map((e) => e.classList.contains('card') ? e.querySelector('b').textContent : e.textContent)")
        i_c, i_2 = order.index("context compacted: 2 tool results, 12,000 -> 3,400 chars"), order.index("scanplus L1 turn 2")
        ok(i_c == i_2 + 1, f"events: the compaction note sits with the request it precedes (older side of its card): {order}")
        ok("scanplus L1 final re-ask 1" in order and len([o for o in order if o.startswith("scanplus L1")]) == 4, f"events: the re-ask piece is its own card: {order}")
        ok(ev("[...document.querySelectorAll('.col-main .card')].filter((c) => /re-ask/.test(c.querySelector('b').textContent)).length") == 1 and "3 / 6" in sec("scanplus"), "events: a re-ask piece is not counted as a turn")
        mkt = ev("[...document.querySelectorAll('.pb-mark.ctl')].map((e) => e.title)")
        ok(sorted(mkt) == ["context compacted: 2 tool results, 12,000 -> 3,400 chars", "forced final (End test)", "forced final (turn cap)", "test ended by user (end test): agent"], f"events: scrub strip marks compact and forced_final: {mkt}")
        ok(ev("document.querySelectorAll('.col-main .feed-row.prob').length") >= 1 and "no_answer" in ev("document.querySelector('.col-main').textContent"), "events: the no_answer problem shows in the feed")

        # ---------------- the running strip (#241): a results folder of its own, one active run, then two, then a newer third
        res3 = os.path.join(tmp, "res3"); os.makedirs(os.path.join(res3, "live"))
        def running(name, model, ago):
            t = time.time() - ago
            write(res3, name, [{"t": t, "ev": "run_start", "v": 1, "model": model, "ctx": 4096, "stamp": model, "tests": ["alpha"]},
                               {"t": t + 0.1, "ev": "module_start", "module": "alpha", "total": 3, "unit": "turns", "bounded": False}, *turn(1, "alpha", "alpha q01", t + 0.2)])
        running("s-one", "one", 90)
        srv3 = dashboard.make_server(res3, 0, ctl=ro); threading.Thread(target=srv3.serve_forever, daemon=True).start()
        BTNS = "[...document.querySelectorAll('.run-strip button')]"
        shown = lambda: ev("document.querySelector('select[aria-label=\"run file\"]').value")
        ok(goto(f"http://127.0.0.1:{srv3.server_address[1]}/#tab=live", "!!document.querySelector('.hero h1')"), "strip: page loads")
        time.sleep(2.5)
        ok(ev("document.querySelector('.run-strip').childElementCount") == 0 and shown() == "s-one", "strip: one active run gives no strip")
        running("s-two", "two", 60)
        ok(until(f"{BTNS}.length === 2", 15), "strip: two active runs give two buttons")
        txt = ev(f"{BTNS}.map((b) => b.textContent)")
        ok(txt[0].startswith("one") and "alpha" in txt[0] and re.search(r"\d:\d\d$", txt[0]) and txt[1].startswith("two"), f"strip: model, test and elapsed time: {txt}")
        ev(f"{BTNS}[0].click()")
        ok(until("document.querySelector('.hero h1').textContent.startsWith('one')", 10) and shown() == "s-one" and ev(f"{BTNS}.map((b) => b.getAttribute('aria-pressed')).join()") == "true,false", "strip: a click switches and marks the shown run")
        running("s-zed", "zed", 1)
        ok(until(f"{BTNS}.length === 3", 15) and (time.sleep(2.5) or shown() == "s-one"), "strip: the pick holds when a newer run starts")
        srv3.shutdown(); srv3.server_close()
        ws.call("Page.navigate", url="about:blank")

        errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
        ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
    except OSError as e:      # the debug socket dropped: say whether the browser process itself had gone
        print(f"  browser connection lost ({e!r:.80}); Edge process exit code: {edge.poll()}", flush=True)
        raise
    finally:
        edge.kill()
        for sv in (srv, locals().get('srv2')):
            if sv:
                sv.shutdown(); sv.server_close()
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    return 1 if fails else 0


def summary():
    print(f"\nLIVE UI TEST {'FAILED (%d)' % len(fails) if fails else 'OK'}  ({passes[0]} passed)" + "".join(f"\n  failed: {m[:160]}" for m in fails), flush=True)


if __name__ == "__main__":
    try:
        code = main()
    except BaseException as e:
        import traceback; traceback.print_exc(); ok(False, f"test crashed: {type(e).__name__}: {e}"); code = 1
    summary()
    sys.stdout.flush()
    os._exit(code)
