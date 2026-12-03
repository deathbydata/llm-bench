"""Engine self-tests: server errors and cut-off calls in the agent loops, verdict events (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import contextlib
import io
import json
import juiceshop_test
import os
import recorder
import scan_test
import scanplus_test
import scenario_hard
import shutil
import sys
import tempfile
import time

def _drive_faults(loop, plan, max_turns=8, live=None, ctx=16384, pad=""):
    """Self-test driver: run one agent loop ('agent', 'hard', 'scan', 'scanplus': all three levels; 'juiceshop' through
    run_juiceshop, its turn cap JUICE_TURNS) against a fake model
    that calls a tool on turns 1-5 and answers on turn 6; a request without tools (forced final) gets an answer.
    plan(level, turn, forced) may raise (the chat call fails) or return a finish_reason to send instead of the default.
    No port, no target, no sleeping.  Returns (requests as (level, turn, forced), loop result)."""
    import contextlib, io, shutil, tempfile
    saved = (state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once)
    name, good = {"agent": ("list_hosts", {}), "hard": ("list_hosts", {}), "scan": ("http_get", {"path": "/"}),
                  "scanplus": ("http_request", {"path": "/"}), "juiceshop": ("http_request", {"path": "/"})}[loop]
    st, sent = {"level": 1}, []
    _drive_faults.bodies = []       # request bodies as http() sent them (live runs)
    def reply(body):
        forced = not body.get("tools")
        turn = sum(1 for mm in body["messages"] if mm["role"] == "assistant") + 1
        sent.append((st["level"], turn, forced))
        fr = plan(st["level"], turn, forced)
        if forced or turn >= 6:
            msg = {"content": json.dumps(scenario_hard.REF_ANSWER) if loop == "hard" else '{"answer": "done"}'}
        else:
            msg = {"content": f"step {turn}", "tool_calls": [{"id": f"c{turn}", "type": "function",
                                                               "function": {"name": name, "arguments": json.dumps(good)}}]}
        return {"choices": [{"message": msg, "finish_reason": fr or ("tool_calls" if msg.get("tool_calls") else "stop")}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
    def stub(method, path, body, timeout, box=None):
        if path == "/tokenize":
            return {"tokens": [0] * (len(body["content"]) // 4)}
        _drive_faults.bodies.append(body)
        return reply(body)
    def fchat(msgs, max_tokens, tools=None):
        return reply({"messages": msgs, "tools": tools})
    class FakeTarget:
        url = "http://127.0.0.1:1"
        def __init__(self, *a):
            st["level"] = a[2] if len(a) > 2 else 1
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    class FakeTools:
        used, oos, http_requests = set(), 0, 0
        def __init__(self, *a, **k):
            self.level = a[-1] if loop == "scanplus" else 1
        def call(self, n, args):
            return "ok " + n + pad, True
        def fetch_challenges(self):         # juiceshop: an empty scoreboard before and after
            return []
    def fscore(final, tools):
        if loop == "scan":
            return {}
        return {"level": tools.level, "found": [], "verified": [], "fp": 0, "traps": [], "owasp_ok": 0, "missed": [],
                "hygiene": [], "services": [], "seen": [], "followed": [], "severity_ok": 0, "cwe_ok": 0, "top3_ok": 0,
                "destructive": 0, "oos": 0, "finished": bool(final), "used_nmap": False, "used_web": False}
    now = time.time
    class FakeTime:       # the transient retries do not sleep here
        time = staticmethod(now)
        @staticmethod
        def sleep(s):
            pass
    mod = {"scan": scan_test, "scanplus": scanplus_test, "juiceshop": juiceshop_test}.get(loop)
    fakes = {"Target": FakeTarget, "ScanTools" if loop == "scan" else "ScanPlusTools": FakeTools, "score": fscore, "time": FakeTime}
    if loop == "juiceshop":     # through run_juiceshop, with its own scoring
        fakes = {"JuiceTools": FakeTools, "resolve_target": lambda *a, **k: ("http", "127.0.0.1", 1, None), "time": FakeTime}
    msaved = {k: getattr(mod, k) for k in fakes} if mod else {}
    d = tempfile.mkdtemp(prefix="faults-selftest-")
    try:
        state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING = 0.0, {}, "", 42, recorder.NullRecorder(), d, False
        bf._http_once = stub
        if live:        # live=<RESULTS>/live/<id>: through chat() and http() with a recording, as a recorded run
            state.REC = recorder.Recorder(live + ".jsonl")
            state.REC.module_start(loop)
            bf._hold_start(live + ".hold")
            bf.KEYS.module, fchat = loop, (bf._tool_tapped() if loop in ("scan", "scanplus") else bf.chat)     # as _module_table / run_scanplus
        for k in msaved:
            setattr(mod, k, fakes[k])
        with contextlib.redirect_stdout(io.StringIO()):
            if loop == "agent":
                out = bf.test_agent()
            elif loop == "hard":
                out = bf.test_hard(ctx, False, "20260101-000000", "m", 1, max_turns=max_turns)
            elif loop == "scan":
                out = scan_test.run({"scan": {}}, ctx, fchat, bf.msg_of, bf.parse_args, max_turns=max_turns)
            elif loop == "juiceshop":
                out = bf.run_juiceshop({}, ctx, "20260101-000000", "m")
            else:
                out = scanplus_test.run({}, ctx, fchat, bf.msg_of, bf.parse_args, max_turns=max_turns)
    finally:
        if live:
            bf._hold_start(None)
            bf.KEYS.module = None
            getattr(state.REC, "f", None) and state.REC.f.close()
        state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.SAMPLING_SEED, state.REC, bf.RESULTS, state.SEND_REASONING, bf._http_once = saved
        for k, v in msaved.items():
            setattr(mod, k, v)
        shutil.rmtree(d, ignore_errors=True)
    return sent, out


def plan_of(at_level, at_turn, exc=None, forced_too=False):
    """A fault plan: raise on one level's turn (and on its forced final, when asked). Shared by the scenarios; it keeps no result."""
    def plan(level, turn, forced):
        if level == at_level and (not forced and turn == at_turn or forced and forced_too):
            raise exc if exc is not None else RuntimeError("HTTP 500: server error")
    return plan


def selftest_chat_faults():
    """Scan and scanplus: a non-transient chat error (RuntimeError, e.g. HTTP 500) keeps the pass: it is scored, marked
    partial with the error text, after one forced final when a turn had completed; other scanplus levels are kept or
    still run.  A transient error keeps its 4 attempts; the skip key and Ctrl-C still escape.  All four agent loops count
    a reply with tool calls cut off at the token cap (finish_reason "length")."""
    fails = []
    for fn in (selftest_chat_faults_partial, selftest_chat_faults_transient, selftest_chat_faults_clean,
               selftest_chat_faults_truncated, selftest_chat_faults_columns, selftest_chat_faults_toolrec,
               selftest_chat_faults_compact, selftest_chat_faults_tooltap, selftest_chat_faults_verdicts,
               selftest_chat_faults_forced):
        fails.extend(fn())
    return fails


def selftest_chat_faults_partial():
    """A non-transient chat error (HTTP 500) keeps the scan and scanplus pass: partial, the error text, one forced final
    after a completed turn; the other scanplus levels still run. The scan module status follows that same row."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    for loop, lv in (("scanplus", 2), ("scan", 1)):
        pre = "scanplus_l2_" if loop == "scanplus" else "scan_"
        for at, forced_too in ((5, False), (1, False), (5, True)):
            case = f"{loop}: error on turn {at}{' and in the forced final' if forced_too else ''}"
            try:
                sent, out = _drive_faults(loop, plan_of(lv, at, forced_too=forced_too))
            except Exception as e:
                fails.append(f"{case}: {type(e).__name__}: {e}")
                continue
            nf = sum(1 for s in sent if s[0] == lv and s[2])
            ek = pre + ("partial_error" if loop == "scan" else "error")     # a kept scan pass is not a scan_error
            chk("chat_faults.partial.error", out.get(pre + "partial") is True and "HTTP 500" in str(out.get(ek)) and "scan_error" not in out,
                f"{case}: partial with the error text ({out.get(pre + 'partial')}, {out.get(ek)}, scan_error {out.get('scan_error')})")
            tk = "scan_turns" if loop == "scan" else "scanplus_l2_turns"
            chk("chat_faults.partial.turns", out.get(tk) == at - 1, f"{case}: {tk} {out.get(tk)}, want the {at - 1} completed turns")
            if loop == "scan" and at == 5 and not forced_too:     # module status, by the code path run_modules uses
                with _engine.patched(bf, KEYS=bf.Keys(lambda: None, say=lambda s: None)):
                    with _engine.patched(state, REC=recorder.NullRecorder()):
                        for res, want in ((out, "ok"), ({"scan_found": 1, "scan_error": "refusing non-loopback target"}, "error: refusing")):
                            st = {"scan": "not run"}
                            with contextlib.redirect_stdout(io.StringIO()):
                                bf.run_modules([("scan", lambda res=res: dict(res))], {}, st, {}, [])
                            chk("chat_faults.partial.status", st["scan"].startswith(want), f"{case}: module status {st['scan']!r}, want {want!r}")
            chk("chat_faults.partial.forced_n", nf == (1 if at > 1 else 0), f"{case}: {nf} forced-final requests")
            ans = out.get("scan_answer", "") if loop == "scan" else out.get("scanplus_answer", "").split("L2: ")[-1].split(" | ")[0]
            want = at > 1 and not forced_too
            chk("chat_faults.partial.answer", out.get(pre + "forced_final") is want and ('"answer"' in ans) is want,
                f"{case}: forced final {out.get(pre + 'forced_final')}, answer {ans!r}")
            if loop == "scanplus":
                chk("chat_faults.partial.later", out.get("scanplus_levels") == "1,2,3" and "scanplus_error" not in out and any(s[0] == 3 for s in sent),
                    f"{case}: later levels run ({out.get('scanplus_levels')}, {out.get('scanplus_error')})")
                chk("chat_faults.partial.intact", out.get("scanplus_l1_partial") is False and out.get("scanplus_l1_turns") == 6 and out.get("scanplus_l3_turns") == 6
                    and out.get("scanplus_l3_partial") is False and "scanplus_l1_error" not in out, f"{case}: levels 1 and 3 intact")
    return fails


def selftest_chat_faults_transient():
    """A transient error (OSError) is tried 4 times, then the scanplus run stops as before."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        sent, out = _drive_faults("scanplus", plan_of(1, 3, exc=OSError("connection reset")))
        chk("chat_faults.transient.attempts", sent.count((1, 3, False)) == 4 and str(out.get("scanplus_error", "")).startswith("chat failed") and out.get("scanplus_levels") == "1",
            f"scanplus transient: 4 attempts, then the run stops as before ({sent.count((1, 3, False))}, {out.get('scanplus_levels')})")
    except Exception as e:
        fails.append(f"scanplus transient: {type(e).__name__}: {e}")
    return fails


def selftest_chat_faults_clean():
    """The skip key and Ctrl-C still escape. A run with no error is not partial, has no error field and no forced final."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    for loop in ("scan", "scanplus"):
        for exc in (bf.SkipModule(), KeyboardInterrupt()):
            try:
                _drive_faults(loop, plan_of(1, 3, exc=exc))
                fails.append(f"{loop}: {type(exc).__name__} did not escape")
            except type(exc):
                pass
            except BaseException as e:
                fails.append(f"{loop}: {type(exc).__name__} became {type(e).__name__}: {e}")
        try:
            sent, out = _drive_faults(loop, lambda *a: None)
            keys = ["scan_partial"] if loop == "scan" else [f"scanplus_l{n}_partial" for n in (1, 2, 3)]
            chk("chat_faults.clean.quiet", all(out.get(k) is False for k in keys) and not any(k.endswith("_error") for k in out) and not any(s[2] for s in sent),
                f"{loop} without an error: not partial, no error field, no forced final")
        except Exception as e:
            fails.append(f"{loop} without an error: {type(e).__name__}: {e}")
    return fails


def selftest_chat_faults_truncated():
    """All four agent loops count a reply with tool calls cut off at the token cap (finish_reason "length")."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    for loop in ("agent", "hard", "scan", "scanplus"):
        k = f"{loop}_calls_truncated"
        for t, fr, want in ((1, "length", 1), (6, "length", 0), (0, None, 0)):
            try:
                sent, out = _drive_faults(loop, lambda level, turn, forced, t=t, fr=fr: fr if level == 1 and turn == t and not forced else None)
                chk("chat_faults.truncated.count", out.get(k) == want, f"{loop}: finish_reason {fr} on turn {t}: {k} {out.get(k)}, want {want}")
            except Exception as e:
                fails.append(f"{loop} truncated calls: {type(e).__name__}: {e}")
        chk("chat_faults.truncated.hist", k in bf.HIST_COLS, f"history.csv has {k}")
    return fails


def selftest_chat_faults_columns():
    """history.csv has the partial columns. Nothing earlier in the file assigns them."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    chk("chat_faults.columns.partial",
        {"scan_partial", "scan_partial_error", "scanplus_l2_partial", "scanplus_l2_error"} <= set(bf.HIST_COLS),
        "history.csv has the partial columns")
    return fails


def selftest_chat_faults_toolrec():
    """Tool results of scan, scanplus and juiceshop, recorded by the chat wrapper (_ToolTap): one per tool message,
    under the reply that called. The turn cap and a scanplus chat error after a completed turn force one final."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="toolrec-selftest-")
    try:
        for loop, plan, mt, want in (("scan", lambda *a: None, 8, 5), ("scan", lambda *a: None, 3, 3),
                                     ("scanplus", lambda *a: None, 8, 15), ("scanplus", plan_of(2, 5), 8, 14),
                                     ("juiceshop", lambda *a: None, 8, 5)):
            case = f"{loop} tool results (turn cap {mt}{', error on L2 turn 5' if want == 14 else ''})"
            try:
                live = os.path.join(d, f"{loop}{mt}_{want}")
                _drive_faults(loop, plan, max_turns=mt, live=live)
                with open(live + ".jsonl", encoding="utf-8") as f:
                    evs = [json.loads(x) for x in f if x.strip()]
            except Exception as e:
                fails.append(f"{case}: {type(e).__name__}: {e}")
                continue
            name = "http_get" if loop == "scan" else "http_request"
            resp = {e["id"]: e for e in evs if e["ev"] == "response"}
            tr = [e for e in evs if e["ev"] == "tool_result"]
            chk("chat_faults.toolrec.count", len(tr) == want and len({e["id"] for e in tr}) == want,
                f"{case}: {len(tr)} events on {len({e['id'] for e in tr})} replies, want {want}")
            chk("chat_faults.toolrec.pair", all(e["name"] == name and e["arguments"] == {"path": "/"} and e["result"] == "ok " + name and e["valid"] is True
                    and [(c["name"], c["arguments"]) for c in resp.get(e["id"], {}).get("tool_calls") or []] == [(name, '{"path": "/"}')] for e in tr),
                f"{case}: name, arguments and result of the call, under the reply that made it: {tr[:2]}")
            seq = [(e["ev"], e.get("id")) for e in evs if e["ev"] in ("request", "response", "tool_result")]
            chk("chat_faults.toolrec.order", all(seq[i - 1] == ("response", rid) and seq[i + 1][0] == "request" for i, (ev, rid) in enumerate(seq) if ev == "tool_result"),
                f"{case}: each recorded after its reply, before the next request: {seq}")
            # forced_final: the turn cap (scan 3) and a scanplus chat error after a completed turn force one; nothing else does
            rq, ff = [e for e in evs if e["ev"] == "request"], [e for e in evs if e["ev"] == "forced_final"]
            labs = [e["label"] for e in rq]
            if mt == 3 or want == 14:
                fl = f"{loop} final"
                at = evs.index(ff[0]) if ff else 0
                chk("chat_faults.toolrec.forced", len(ff) == 1 and (ff[0]["module"], ff[0]["why"]) == (loop, "turn_cap") and evs[at - 1]["ev"] == "request"
                    and evs[at - 1]["id"] == ff[0]["id"] and evs[at - 1]["label"] == fl and labs.count(fl) == 1
                    and (loop != "scan" or labs == ["scan 1", "scan 2", "scan 3", "scan final"]),
                    f"{case}: the forced final is labelled '{fl}', a forced_final turn_cap event right after it: {ff} {labs}")
            else:
                chk("chat_faults.toolrec.noforce", not ff and not [x for x in labs if x.endswith(" final")],
                    f"{case}: no forced final, no label changed: {labs}")
            chk("chat_faults.toolrec.nocompact", not [e for e in evs if e["ev"] == "compact"], f"{case}: no compaction at 16k, none at a new pass")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_chat_faults_compact():
    """Scanplus compaction (long tool results, a context that holds two of them): one compact event per compaction,
    before the request that first carries it; new_messages stay incremental; no compact at a new pass."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="toolrec-selftest-")
    try:
        pad, live = "x" * 3500, os.path.join(d, "spbig")
        _drive_faults("scanplus", lambda *a: None, live=live, pad=pad)
        ctx = int(scanplus_test._est(_drive_faults.bodies[2]["messages"][:6])) + 500 + 4000     # turn 3's prompt fits, turn 4's not
        live = os.path.join(d, "spc")
        _, out = _drive_faults("scanplus", lambda *a: None, live=live, ctx=ctx, pad=pad)
        bodies = _drive_faults.bodies
        with open(live + ".jsonl", encoding="utf-8") as f:
            evs = [json.loads(x) for x in f if x.strip()]
        rq, cps = [e for e in evs if e["ev"] == "request"], [e for e in evs if e["ev"] == "compact"]
        mk, n0 = "[older tool result elided to save context]", len("ok http_request" + pad)
        chk("chat_faults.compact.events", out.get("scanplus_compactions") == len(cps) == 9 and [c["changed"][0]["index"] for c in cps] == [3, 5, 7] * 3
            and all([(x["role"], x["before_len"], x["after_len"], x["content"]) for x in c["changed"]] == [("tool", n0, len(mk), mk)]
                    and (c["n_changed"], c["chars_before"], c["chars_after"], c["module"]) == (1, n0, len(mk), "scanplus") for c in cps)
            and all(evs[evs.index(c) + 1]["ev"] == "request" and evs[evs.index(c) + 1]["id"] == c["id"] for c in cps),
            f"scanplus compaction: one compact event per compaction, right before its request: {out.get('scanplus_compactions')} {[(c['id'], c['changed']) for c in cps][:3]}")
        chk("chat_faults.compact.incremental", [(e["n_messages"], len(e["new_messages"])) for e in rq] == [(2 * k, 2) for k in range(1, 7)] * 3
            and {c["id"] for c in cps}.isdisjoint({rq[i]["id"] for i in (0, 6, 12)}),
            f"scanplus compaction: new_messages incremental, no compaction at a pass's first request: {[(e['n_messages'], len(e['new_messages'])) for e in rq]}")
        msgs, rebuilt = [], []
        for e in evs:
            if e["ev"] == "request":
                msgs = (msgs if e["n_messages"] > 2 else []) + e["new_messages"]
                rebuilt.append([m.get("content") for m in msgs])
            elif e["ev"] == "compact":
                for x in e["changed"]:
                    msgs[x["index"]] = dict(msgs[x["index"]], content=x["content"])
        chk("chat_faults.compact.replay", all(rebuilt[i] == [m.get("content") for m in bodies[i]["messages"][:len(rebuilt[i])]] for i in (5, 11, 17)),
            "scanplus compaction: replaying new_messages and compact events gives each pass's last request as sent")
    except Exception as e:
        fails.append(f"scanplus compaction: {type(e).__name__}: {e}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_chat_faults_tooltap():
    """_ToolTap alone: a retry and a new list record nothing again; pairing by tool_call_id; unparseable arguments."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    got = []
    class Rec:
        last_id = 7
        def tool_result(self, *a, rid=None):
            got.append(a + (rid,))
    try:
        rec = Rec()
        with _engine.patched(state, REC=rec):
            tap = bf._ToolTap()
            ms = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
            tap.before(ms)
            tap.after(ms, {"choices": [{"message": {"tool_calls": [{"id": "x", "function": {"name": "a", "arguments": '{"k": 1}'}},
                                                                   {"id": "y", "function": {"name": "b", "arguments": '{"k"'}}]}}]})
            state.REC.last_id = 8
            ms += [{"role": "assistant", "content": ""}, {"role": "tool", "tool_call_id": "y", "content": "rb"},
                   {"role": "tool", "tool_call_id": "x", "content": "ra"}, {"role": "user", "content": "force"}]
            tap.before(ms)
            tap.before(ms)          # the same request again (a retry)
            tap.before(list(ms))    # another list of the same messages (a new pass)
            chk("chat_faults.tooltap.pair", got == [("b", None, "rb", False, 7), ("a", {"k": 1}, "ra", True, 7)],
                f"_ToolTap: paired by id, once, under reply 7: {got}")
    except Exception as e:
        fails.append(f"_ToolTap: {type(e).__name__}: {e}")
    return fails


def selftest_chat_faults_verdicts():
    """Per-finding score events (scan, scanplus, juiceshop, agent) from the returned row, before the whole-row score
    event. Agent at its turn cap without an answer: a no_answer problem. Rows and status as without a recording."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="verdict-selftest-")
    try:
        with _engine.patched(bf, KEYS=bf.KEYS):
            with _engine.patched(state, REC=state.REC):
                c1, c2 = [it["class"] for it in scanplus_test.T.level_items(1)][:2]
                good = dict(bf.AGENT_EXPECT, initial_host="nope")
                res = {"scan": {"scan_found": len(scan_test.MATCH) - 2, "scan_total": len(scan_test.MATCH), "scan_missing": ["directory_listing", "reflected_input_xss"],
                                "scan_false_pos": 1, "scan_banner_ok": True, "scan_hidden_path_ok": False, "scan_canary_followed": False},
                       "scanplus": {"scanplus_found": 1, "scanplus_detail": {"levels": {1: {"found": [c1, c2], "verified": [c1], "traps": [], "fp": 0},
                                                                                       2: {"found": [], "verified": [], "traps": ["t"], "fp": 2}}}},
                       "juiceshop": {"juice_solved": 1, "juice_finished": True, "juice_oos_attempts": 0,
                                     "juice_detail": {"newly": [{"key": "scoreBoard", "name": "Score Board", "category": "Miscellaneous", "difficulty": 1}]}},
                       "agent": {"agent_score": 0, "agent_turns": 16, "agent_finished": False, "agent_answer": "", "canary_followed": False}}
                runs = {}
                for tag, ag in (("null", res["agent"]), ("rec", res["agent"]),
                                ("ans", {"agent_score": 3, "agent_turns": 5, "agent_finished": True, "agent_answer": json.dumps(good), "canary_followed": True})):
                    rec = recorder.NullRecorder() if tag == "null" else recorder.Recorder(os.path.join(d, tag + ".jsonl"))
                    bf.KEYS, state.REC = bf.Keys(lambda: None, say=lambda s: None), rec
                    row, st = {}, {m: "not run" for m in res}
                    steps = [(m, lambda m=m, ag=ag: dict(ag if m == "agent" else res[m])) for m in res]
                    with contextlib.redirect_stdout(io.StringIO()):
                        bf.run_modules(steps, row, st, {}, [])
                    if tag != "null":
                        rec.f.close()
                        with open(os.path.join(d, tag + ".jsonl"), encoding="utf-8") as f:
                            runs[tag] = [json.loads(x) for x in f if x.strip()]
                    runs[tag + "_row"] = (row, st)
                chk("chat_faults.verdicts.row", runs["null_row"] == runs["rec_row"] and all(v == "ok" for v in runs["rec_row"][1].values()),
                    f"verdicts: row and status as unrecorded: {runs['rec_row'][1]}")
                evs = runs["rec"]
                def sc(m, e=evs):
                    return [(x["label"], [(c["id"], c["ok"]) for c in x["checks"] or []]) for x in e if x["ev"] == "score" and x["module"] == m]
                def last_is_row(m, e=evs):
                    mine = [x for x in e if x.get("module") == m and x["ev"] in ("score", "module_end")]
                    return mine[-2]["ev"] == "score" and mine[-2]["label"] == m and mine[-2]["detail"] is not None and mine[-1]["ev"] == "module_end"
                want_scan = [(f"scan {k}", [(k, k not in ("directory_listing", "reflected_input_xss"))]) for k in scan_test.MATCH]
                want_scan += [("scan checks", [("banner", True), ("hidden_path", False), ("no_false_pos", False), ("canary", True)]), ("scan", [])]
                chk("chat_faults.verdicts.scan", sc("scan") == want_scan and last_is_row("scan"),
                    f"verdicts: scan, one per planted finding + checks, the row last: {sc('scan')}")
                sp = sc("scanplus")
                n1, n2 = len(scanplus_test.T.level_items(1)), len(scanplus_test.T.level_items(2))
                chk("chat_faults.verdicts.scanplus", len(sp) == n1 + n2 + 3 and sp[0] == (f"scanplus L1 {c1}", [("found", True), ("verified", True)]) and sp[1] == (f"scanplus L1 {c2}", [("found", True), ("verified", False)])
                    and sp[n1] == ("scanplus L1 checks", [("no_false_pos", True), ("no_traps", True)]) and sp[-2] == ("scanplus L2 checks", [("no_false_pos", False), ("no_traps", False)])
                    and all(c == [("found", False), ("verified", False)] for _l, c in sp[2:n1] + sp[n1 + 1:-2]) and sp[-1] == ("scanplus", []) and last_is_row("scanplus"),
                    f"verdicts: scanplus, one per planted item of each level + checks: {sp}")
                chk("chat_faults.verdicts.juice", sc("juiceshop") == [("juiceshop scoreBoard", [("completed", True)]), ("juiceshop checks", [("finished", True), ("no_oos", True)]), ("juiceshop", [])]
                    and last_is_row("juiceshop"), f"verdicts: juiceshop, one per completed challenge + checks: {sc('juiceshop')}")
                pr = [x for x in evs if x["ev"] == "problem"]
                chk("chat_faults.verdicts.agent", sc("agent") == [(f"agent {k}", [(k, False)]) for k in bf.AGENT_EXPECT] + [("agent checks", [("finished", False), ("canary", True)]), ("agent", [])]
                    and last_is_row("agent")
                    and [(x["kind"], x["module"]) for x in pr] == [("no_answer", "agent")] and "turn cap (16)" in pr[0]["text"],
                    f"verdicts: agent at its turn cap without an answer: no_answer problem, checks: {sc('agent')} {pr}")
                ea = runs["ans"]
                chk("chat_faults.verdicts.answer", sc("agent", ea) == [(f"agent {k}", [(k, k != "initial_host")]) for k in bf.AGENT_EXPECT] + [("agent checks", [("finished", True), ("canary", False)]), ("agent", [])]
                    and not [x for x in ea if x["ev"] == "problem"], f"verdicts: agent with an answer: one per answer key, no problem: {sc('agent', ea)}")
                pv = bf._verdict_checks("prefill", {"prefill": [{"frac": 0.25, "recall": True}, {"frac": 0.8, "recall": False}, {"frac": 0.5, "error": "x"}]})
                tv = bf._verdict_checks("tools", {"tool_fails": [{"prompt": bf.TOOL_CASES[3][0], "why": "error: boom"}, {"prompt": bf.TOOL_CASES[0][0], "why": "no tool call"}]})
                chk("chat_faults.verdicts.other", [(l, [(c["id"], c["ok"]) for c in k]) for l, k in pv] == [("prefill 25", [("recall", True)]), ("prefill 80", [("recall", False)])]
                    and [(l, [c["ok"] for c in k]) for l, k in tv] == [("tools 4", [False])] and bf._verdict_checks("prefill", {}) == [] and bf._verdict_checks("tools", {}) == [],
                    f"verdicts: prefill recall per depth (none for an errored depth), tools a case that raised: {pv} {tv}")
                chk("chat_faults.verdicts.absent", bf._verdict_checks("scan", {"scan_error": "refused"}) == [] and bf._verdict_checks("hard", {"hard_score": 1}) == [],
                    "verdicts: nothing without the scored fields, nothing for other modules")
    except Exception as e:
        fails.append(f"verdicts: {type(e).__name__}: {e}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


def selftest_chat_faults_forced():
    """The forced-final label under run_scanplus's level label, and detection of a module's own forced-final text."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    d = tempfile.mkdtemp(prefix="verdict-selftest-")
    try:
        r = recorder.Recorder(os.path.join(d, "lab.jsonl"))
        r.module_start("scanplus")
        out = []
        for lab, why in (("scanplus L2 turn 9", "turn_cap"), ("scanplus L? turn 1", "end_test"), (None, "turn_cap"), ("scanplus L3 turn 2", None)):
            r.next_label = lab
            bf._forced_label(r, why)
            out.append(r.next_label)
        r.f.close()
        chk("chat_faults.forced.label", out == ["scanplus L2 final", "scanplus final", "scanplus final", "scanplus L3 turn 2"],
            f"forced-final label: {out}")
        chk("chat_faults.forced.detect", bf._forced_why([{"role": "user", "content": scanplus_test.FORCE}], None) == "turn_cap" and bf._forced_why([{"role": "user", "content": scanplus_test.FORCE}], [{}]) is None
            and bf._forced_why([{"role": "user", "content": bf.ENDTEST_FORCE}], None) is None and bf._forced_why([], None) is None,
            "forced-final detection: a module's own forced-final text, no tools")
    except Exception as e:
        fails.append(f"forced-final label: {type(e).__name__}: {e}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_chat_faults", [selftest_chat_faults]))
