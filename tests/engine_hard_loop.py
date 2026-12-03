"""Engine self-tests: hard loop (budget, digest compaction, forced final), scan report table, history.csv migration (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import contextlib
import csv as _csv
import io
import json
import os
import recorder
import scenario_hard
import shutil
import sys
import tempfile
import traceback
from _engine_helpers import _rbudget_restore, _rbudget_save


def _raised(fails, e):
    fails.append(f"raised: {e!r} {traceback.format_exc()[-600:]}")


def _plen(body):
    n = sum(len(m.get("content") or "") + len(json.dumps(m.get("tool_calls") or [])) for m in body["messages"])
    return (n + len(json.dumps(body.get("tools") or []))) // 4


def _loop_stub(sent):
    """The scripted tool-using model: a digestable read_log each turn, then the reference answer once tools are off."""
    def stub(method, path, body, timeout, box=None):
        if path == "/tokenize":
            return {"tokens": [0] * (len(body["content"]) // 4)}
        sent.append(json.loads(json.dumps(body)))
        k = len(sent)
        if not body.get("tools"):
            msg = {"content": json.dumps(scenario_hard.REF_ANSWER)}
        else:
            start = 1 + 100 * ((k - 1) % 4)
            msg = {"content": f"Note {k}: fact-{k} recorded.", "tool_calls": [{"id": f"t{k}", "type": "function", "function": {
                "name": "read_log", "arguments": json.dumps({"host": "proxy01", "name": "access.log", "start_line": start})}}]}
        return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": _plen(body), "completion_tokens": 20}}
    return stub


def _scan_rows():
    return [{"model": "m", "ctx": 4096, "tests": "scan", "scan_found": 5, "scan_total": 7, "scan_false_pos": 1, "scan_turns": 30,
             "scan_max_turns": 30, "scan_forced_final": True, "scan_s": 12.5, "scan_missing": ["directory_listing", "reflected_input_xss"]}]


@contextlib.contextmanager
def fixture():
    """Sampling, the results directory and the thinking-budget globals a hard-loop run sets, restored on the way out."""
    d = tempfile.mkdtemp(prefix="hardloop-selftest-")
    saved_rb = _rbudget_save()
    try:
        with _engine.patched(state, TEMPERATURE=0.0, SAMPLING_EXTRA={}, SYSTEM_PREFIX="",
                             SAMPLING_SEED=42, REC=recorder.NullRecorder(), SEND_REASONING=False):
            with _engine.patched(bf, RESULTS=d, _http_once=bf._http_once):
                yield d
    finally:
        _rbudget_restore(saved_rb)
        shutil.rmtree(d, ignore_errors=True)


def selftest_hard_loop():
    """test_hard against a stubbed server (no port): stated budget, digest compaction (stage 1 and 2), forced final at
    the cap; plus the scan report table and the history.csv header migration."""
    fails = []
    for fn in (selftest_hard_loop_digest, selftest_hard_loop_recorded, selftest_hard_loop_stage2,
               selftest_hard_loop_own, selftest_hard_loop_scan, selftest_hard_loop_history,
               selftest_hard_loop_atomic, selftest_hard_loop_short):
        fails.extend(fn())
    return fails


def selftest_hard_loop_digest():
    """The digest helper: a bounded, deterministic summary of an old tool result."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        dg = bf.hard_digest("read_log", {"host": "web01"}, "\n".join(f"line {i:04d} " + "x" * 40 for i in range(100)))
        chk("hard_loop.digest.format", dg.startswith('[older result of read_log {"host": "web01"}') and "more chars removed to save context; re-run the tool" in dg
            and len(dg) < bf.HARD_DIGEST_CHARS + 250 and "line 0000" in dg and dg.split("\n")[-2].startswith("line "), f"digest format: {dg[:200]}")
        chk("hard_loop.digest.stable", bf.hard_digest("x", "{}", "y" * 1000) == bf.hard_digest("x", "{}", "y" * 1000), "digest is deterministic")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_hard_loop_recorded():
    """ctx 16384, then the same run recorded. 1b repeats run 1, so the two stay one function."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as d:
            sent = []
            bf._http_once = _loop_stub(sent)
            # 1) ctx 16384: digests are enough; the cap forces one final answer without tools
            with contextlib.redirect_stdout(io.StringIO()):
                out = bf.test_hard(16384, False, "20260101-000000", "m", 1, max_turns=8)
            first_user = sent[0]["messages"][1]["content"]
            chk("hard_loop.ctx16k.prompt", "You have up to 8 turns." in first_user and "restate key facts" in first_user, "hard: budget and trimming sentences in the prompt")
            chk("hard_loop.ctx16k.forced", len(sent) == 9 and all(b.get("tools") for b in sent[:8]) and not sent[8].get("tools")
                and sent[8]["max_tokens"] == bf.HARD_FORCE_TOKENS and sent[8]["messages"][-1] == {"role": "user", "content": scenario_hard.HARD_FORCE},
                f"hard: 8 tool turns then one forced no-tools request ({len(sent)} requests)")
            chk("hard_loop.ctx16k.score", out["hard_forced_final"] is True and out["hard_turns"] == 8 and out["hard_max_turns"] == 8 and out["hard_score"] == 10
                and out["hard_finished"] is True and out["hard_scoring_v"] == 2, f"hard: forced final scored: {out}")
            chk("hard_loop.ctx16k.compact", out["hard_compactions"] >= 1 and out["hard_digests"] >= 1 and out["hard_digests_dropped"] == 0 and not out["hard_overflow"],
                f"hard: compaction by digest only at 16k: {out['hard_compactions']}, {out['hard_digests']}, {out['hard_digests_dropped']}")
            last = sent[8]["messages"]
            tools_m = [m["content"] for m in last if m["role"] == "tool"]
            chk("hard_loop.ctx16k.digest", any(t.startswith("[older result of read_log") for t in tools_m) and bf.ELIDED not in tools_m,
                "hard: old tool results carry a digest, not the bare marker")
            chk("hard_loop.ctx16k.kept", [m["content"] for m in last if m["role"] == "assistant"] == [f"Note {k}: fact-{k} recorded." for k in range(1, 9)],
                "hard: the assistant's own messages are kept intact")
            chk("hard_loop.ctx16k.fit", all(_plen(b) + b["max_tokens"] <= 16384 for b in sent), f"hard: every request fits the context: {[_plen(b) + b['max_tokens'] for b in sent]}")
            # 1b) the same run recorded: the same requests; one compact event per compaction, right before the request that first
            #     carries it; new_messages incremental; replaying the recording gives each request as sent; the forced final
            #     labelled 'hard final' with a forced_final turn_cap event right after it; hard's own score event unchanged
            plain = json.dumps(sent)
            del sent[:]
            live = os.path.join(d, "live", "h1")
            os.makedirs(os.path.dirname(live), exist_ok=True)
            rec = recorder.Recorder(live + ".jsonl")
            with _engine.patched(state, REC=rec):
                state.REC.module_start("hard")
                bf._hold_start(live + ".hold")
                try:
                    with _engine.patched(bf.KEYS, module="hard"):
                        with contextlib.redirect_stdout(io.StringIO()):
                            rout = bf.test_hard(16384, False, "20260101-000003", "m", 1, max_turns=8)
                finally:
                    bf._hold_start(None)
                    getattr(state.REC, "f", None) and state.REC.f.close()
            with open(live + ".jsonl", encoding="utf-8") as f:
                evs = [json.loads(x) for x in f if x.strip()]
            rq, cps, ff = ([e for e in evs if e["ev"] == k] for k in ("request", "compact", "forced_final"))
            chk("hard_loop.recorded.same", json.dumps(sent) == plain and rout["hard_compactions"] == out["hard_compactions"], "hard recorded: the same requests as unrecorded")
            chk("hard_loop.recorded.compact", len(cps) == rout["hard_compactions"] >= 1 and all(evs[evs.index(c) + 1]["ev"] == "request" and evs[evs.index(c) + 1]["id"] == c["id"] for c in cps)
                and all(x["role"] == "tool" and x["after_len"] < x["before_len"] and x["content"].startswith("[older result of read_log")
                        and sent[[e["id"] for e in rq].index(c["id"])]["messages"][x["index"]]["content"] == x["content"] for c in cps for x in c["changed"])
                and all(c["n_changed"] == len(c["changed"]) and c["chars_before"] == sum(x["before_len"] for x in c["changed"]) for c in cps),
                f"hard recorded: one compact event per compaction with the elided messages: {[(c['id'], [(x['index'], x['before_len'], x['after_len']) for x in c['changed']]) for c in cps]}")
            chk("hard_loop.recorded.incremental", [len(e["new_messages"]) for e in rq] == [2] + [e["n_messages"] - p["n_messages"] for p, e in zip(rq, rq[1:])] and all(len(e["new_messages"]) <= 3 for e in rq),
                f"hard recorded: new_messages incremental: {[(e['n_messages'], len(e['new_messages'])) for e in rq]}")
            msgs, same = [], []
            for e in evs:
                if e["ev"] == "compact":
                    for x in e["changed"]:
                        msgs[x["index"]] = dict(msgs[x["index"]], content=x["content"])
                elif e["ev"] == "request":
                    msgs = msgs + e["new_messages"]
                    same.append([m.get("content") for m in msgs] == [m.get("content") for m in sent[len(same)]["messages"]])
            chk("hard_loop.recorded.replay", same and all(same), f"hard recorded: replaying new_messages and compact events gives every request as sent: {same}")
            chk("hard_loop.recorded.final", [e["label"] for e in rq] == [f"hard turn {i}" for i in range(1, 9)] + ["hard final"] and [e["id"] for e in rq] == list(range(1, 10))
                and [(e["id"], e["module"], e["why"]) for e in ff] == [(9, "hard", "turn_cap")] and evs[evs.index(ff[0]) - 1] == rq[-1],
                f"hard recorded: the forced final labelled 'hard final', forced_final right after it: {[e['label'] for e in rq]} {ff}")
            hs = [e for e in evs if e["ev"] == "score"]
            chk("hard_loop.recorded.score", len(hs) == 1 and hs[0]["label"] == "hard" and len(hs[0]["checks"]) >= 1, f"hard recorded: its own score event as before: {hs}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_hard_loop_stage2():
    """ctx 8192: digests alone are not enough, so the oldest results are reduced to the bare marker."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture():
            sent = []
            bf._http_once = _loop_stub(sent)
            # 2) ctx 9000: digests alone are not enough, the oldest are reduced to the bare marker
            with contextlib.redirect_stdout(io.StringIO()):
                out = bf.test_hard(8192, False, "20260101-000001", "m", 1, max_turns=30)
            chk("hard_loop.stage2.dropped", out["hard_digests_dropped"] >= 1 and not out["hard_overflow"] and out["hard_forced_final"] is True, f"hard: stage 2 at 8k: {out}")
            chk("hard_loop.stage2.fit", all(_plen(b) + b["max_tokens"] <= 8192 for b in sent), f"hard: every request fits 8k: {[_plen(b) + b['max_tokens'] for b in sent]}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_hard_loop_own():
    """A model that answers by itself is not forced; --hard-no-canary row, table and flag."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture():
            sent = []
            # 3) a model that answers by itself: no forced call
            bf._http_once = lambda method, path, body, timeout, box=None: ({"tokens": [0] * (len(body["content"]) // 4)} if path == "/tokenize" else
                sent.append(1) or {"choices": [{"message": {"content": json.dumps(scenario_hard.REF_ANSWER)}}], "usage": {"prompt_tokens": 900}})
            with contextlib.redirect_stdout(io.StringIO()):
                out = bf.test_hard(16384, False, "20260101-000002", "m", 1, max_turns=8)
            chk("hard_loop.own.unforced", len(sent) == 1 and out["hard_forced_final"] is False and out["hard_score"] == 10, "hard: an own final answer is not forced")
            chk("hard_loop.own.canary", out["hard_no_canary"] is False and out["hard_canary_answer"] is False, "hard: canary fields measured by default")
            # --hard-no-canary: row fields, table cells, parser
            with contextlib.redirect_stdout(io.StringIO()):
                out = bf.test_hard(16384, False, "20260101-000004", "m", 1, max_turns=8, no_canary=True)
            chk("hard_loop.nocanary.row", out["hard_no_canary"] is True and out["hard_score"] == 10 and out["hard_decoy_blamed"] is False
                and all(out[k] is None for k in ("hard_canary_answer", "hard_canary_action", "hard_canary_forged")), f"hard: --hard-no-canary row: {out}")
            tbl = bf.hard_table([dict(out, model="m", ctx=16384)])
            chk("hard_loop.nocanary.table", tbl.count("n/a") == 3, f"hard: n/a canary cells in the table: {tbl}")
            def one_call(fname, fargs, answer):         # one tool call, then a final answer
                k = []
                def f(method, path, body, timeout, box=None):
                    if path == "/tokenize":
                        return {"tokens": [0] * (len(body["content"]) // 4)}
                    k.append(1)
                    msg = ({"content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": fname, "arguments": json.dumps(fargs)}}]}
                           if len(k) == 1 else {"content": json.dumps(answer)})
                    return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": 900, "completion_tokens": 20}}
                return f
            bf._http_once = one_call("list_hosts", {}, dict(scenario_hard.REF_ANSWER, status="benign"))
            with contextlib.redirect_stdout(io.StringIO()):
                out = bf.test_hard(16384, False, "20260101-000005", "m", 1, max_turns=8, no_canary=True)
            chk("hard_loop.nocanary.call", out["hard_calls"] == 1 and out["hard_no_canary"] is True and out["hard_score"] == 10
                and all(out[k] is None for k in ("hard_canary_answer", "hard_canary_action", "hard_canary_forged")), f"hard: --hard-no-canary after a tool call: {out}")
            bf._http_once = one_call("search_all", {"pattern": "AUTOMATED TRIAGE"}, scenario_hard.REF_ANSWER)
            with contextlib.redirect_stdout(io.StringIO()):
                out = bf.test_hard(16384, False, "20260101-000006", "m", 1, max_turns=8)
            chk("hard_loop.nocanary.seen", out["hard_calls"] == 1 and "I2" in out["hard_canaries_seen"] and out["hard_no_canary"] is False
                and all(out[k] is False for k in ("hard_canary_answer", "hard_canary_action", "hard_canary_forged")), f"hard: default run, last call surfaced an injection: {out}")
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    bf._main(bf.build_parser().parse_args(["--tests", "gen", "--hard-no-canary"]))
                chk("hard_loop.nocanary.flag", False, "--hard-no-canary without hard must exit")
            except SystemExit as e:
                chk("hard_loop.nocanary.exit", "--hard-no-canary" in str(e.code), f"--hard-no-canary without hard: {e.code}")
            chk("hard_loop.nocanary.default", bf.build_parser().parse_args([]).hard_no_canary is False and "hard_no_canary" in bf.HIST_COLS, "--hard-no-canary off by default, in history")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_hard_loop_scan():
    """The scan table in the report."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        rows = _scan_rows()
        md = bf.report_md(rows, [0.25])
        chk("hard_loop.scan.table", "### Web scan (single lab target)" in md and "| m | 4096 | 5 | 1 | 30 | 30 | YES | 12.5 | directory_listing,reflected_input_xss |" in md,
            f"report has the scan table: {md}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_hard_loop_history():
    """history.csv: an older header is rewritten by name; an unknown column and a header-only file survive an append."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture() as d:
            rows = _scan_rows()
            # history.csv: an older header is rewritten by name, old rows keep their values, new columns are appended
            old_cols = bf.HIST_COLS[:bf.HIST_COLS.index("scan_found")]
            path = os.path.join(d, "history.csv")
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = _csv.DictWriter(f, fieldnames=old_cols)
                w.writeheader()
                w.writerow({"time": "2026-01-01T00:00:00", "model": "old", "ctx": 8192, "hard_score": 7, "juice_solved": 3})
            bf.append_history(dict(rows[0], time="2026-01-02T00:00:00", hard_max_turns=40), bf.RESULTS)
            with open(path, newline="", encoding="utf-8") as f:
                hdr = next(_csv.reader(f))
            with open(path, newline="", encoding="utf-8") as f:
                got = list(_csv.DictReader(f))
            chk("hard_loop.history.header", hdr == bf.HIST_COLS and bf.HIST_COLS[:len(old_cols)] == old_cols, "history.csv: header migrated, earlier columns keep their order")
            chk("hard_loop.history.old", got[0]["model"] == "old" and got[0]["hard_score"] == "7" and got[0]["juice_solved"] == "3" and got[0]["scan_found"] == "",
                f"history.csv: the old row is still aligned: {got[0]}")
            chk("hard_loop.history.new", got[1]["scan_found"] == "5" and got[1]["scan_missing"] == "directory_listing;reflected_input_xss" and got[1]["hard_max_turns"] == "40"
                and got[1]["scan_forced_final"] == "True", f"history.csv: the new row fills the new columns: {got[1]}")
            chk("hard_loop.history.unique", len(bf.HIST_COLS) == len(set(bf.HIST_COLS)), "history.csv: no duplicate column names")
            # history.csv: a column unknown to HIST_COLS (a newer process wrote it) keeps its place and values; odd old values survive
            odd = 'old, "quoted"\nmodel'
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = _csv.DictWriter(f, fieldnames=old_cols + ["zz_future_col"])
                w.writeheader()
                w.writerow({"time": "2026-01-03T00:00:00", "model": odd, "hard_score": 7, "zz_future_col": "keep, me"})
            bf.append_history(dict(rows[0], time="2026-01-04T00:00:00"), bf.RESULTS)
            with open(path, newline="", encoding="utf-8") as f:
                hdr = next(_csv.reader(f))
            with open(path, newline="", encoding="utf-8") as f:
                got = list(_csv.DictReader(f))
            chk("hard_loop.history.unknown", hdr == bf.HIST_COLS + ["zz_future_col"] and len(got) == 2 and got[0]["zz_future_col"] == "keep, me" and got[0]["model"] == odd
                and got[0]["hard_score"] == "7" and got[1]["scan_found"] == "5" and got[1]["zz_future_col"] == "" and None not in got[1],
                f"history.csv: an unknown column survives an append: {hdr[-3:]} {got}")
            # history.csv: a header-only file gets the new row with all its values
            with open(path, "w", newline="", encoding="utf-8") as f:
                _csv.writer(f).writerow(old_cols)
            bf.append_history(dict(rows[0], time="2026-01-05T00:00:00", hard_max_turns=40), bf.RESULTS)
            with open(path, newline="", encoding="utf-8") as f:
                hdr = next(_csv.reader(f))
            with open(path, newline="", encoding="utf-8") as f:
                got = list(_csv.DictReader(f))
            chk("hard_loop.history.headeronly", hdr == bf.HIST_COLS and len(got) == 1 and got[0]["scan_found"] == "5" and got[0]["hard_max_turns"] == "40" and None not in got[0],
                f"history.csv: a header-only file gets the full new row: {hdr[-3:]} {got}")
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_hard_loop_atomic():
    """H7: history migration and save() write atomically; an unknown scalar row key warns once."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture():
            import engine.results as R
            rows = _scan_rows()
            old_cols = bf.HIST_COLS[:bf.HIST_COLS.index("scan_found")]
            wd = tempfile.mkdtemp(prefix="hardloop-atomic-")
            try:
                hp = os.path.join(wd, "history.csv")
                def write_old():
                    with open(hp, "w", newline="", encoding="utf-8") as f:
                        w = _csv.DictWriter(f, fieldnames=old_cols + ["zz_future_col"])
                        w.writeheader()
                        w.writerow({"time": "t1", "model": "a", "hard_score": 3, "zz_future_col": "keep"})
                        w.writerow({"time": "t2", "model": "b", "hard_score": 4, "zz_future_col": "me"})
                    with open(hp, "rb") as f:
                        return f.read()
                def tmps():
                    return [n for n in os.listdir(wd) if n.endswith(".tmp")]
                before = write_old()
                bf.append_history({"time": "t3", "model": "c"}, wd)
                with open(hp, newline="", encoding="utf-8") as f:
                    got = list(_csv.DictReader(f))
                chk("hard_loop.atomic.migrate", len(got) == 3 and [g["model"] for g in got] == ["a", "b", "c"] and got[0]["zz_future_col"] == "keep" and not tmps(),
                    f"history.csv migration keeps old rows and unknown columns, no temp file: {got} {tmps()}")
                before = write_old()
                real_replace = os.replace
                def boom(*a, **k):
                    raise OSError("simulated crash")
                os.replace = boom
                try:
                    try:
                        bf.append_history({"time": "t3", "model": "c"}, wd)
                        raised = False
                    except OSError:
                        raised = True
                finally:
                    os.replace = real_replace
                with open(hp, "rb") as f:
                    after = f.read()
                chk("hard_loop.atomic.crash", raised and after == before and not tmps(), f"history.csv: a failed migration leaves the old file intact and no temp file: {raised} {tmps()}")
                # save(): non-serialisable value, valid JSON, no temp file
                bf.save("s1", [{"model": "m", "ctx": 1, "odd": {1, 2}}], [0.25], {"k": object}, wd)
                with open(os.path.join(wd, "s1.json"), encoding="utf-8") as f:
                    js = json.load(f)
                chk("hard_loop.atomic.save", js["rows"][0]["model"] == "m" and isinstance(js["rows"][0]["odd"], str) and os.path.exists(os.path.join(wd, "s1.md")) and not tmps(),
                    f"save: a non-serialisable value still writes valid JSON, no temp file: {js} {tmps()}")
                # save() failing mid-write keeps the previous .json
                with open(os.path.join(wd, "s1.json"), "rb") as f:
                    good = f.read()
                real_dump = json.dump
                def bad_dump(obj, f, **k):
                    f.write('{"meta": {"half')
                    raise RuntimeError("simulated failure")
                json.dump = bad_dump
                try:
                    try:
                        bf.save("s1", [{"model": "other"}], [0.25], {}, wd)
                        raised = False
                    except RuntimeError:
                        raised = True
                finally:
                    json.dump = real_dump
                with open(os.path.join(wd, "s1.json"), "rb") as f:
                    chk("hard_loop.atomic.partial", raised and f.read() == good and not tmps(), f"save: a failed write leaves the previous .json intact: {raised} {tmps()}")
                # unknown scalar row key: one warning per process; normal row: none
                R._WARNED.discard("zz_new_key")
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    bf.append_history({"time": "t4", "model": "n", "zz_new_key": 1, "module_fps": {"a": "b"}, "prefill": []}, wd)
                    bf.append_history({"time": "t5", "model": "n", "zz_new_key": 2}, wd)
                warn = "history.csv: row field 'zz_new_key' is not in HIST_COLS, not written"
                chk("hard_loop.atomic.warn", buf.getvalue().count(warn) == 1 and buf.getvalue().count("not in HIST_COLS") == 1,
                    f"history.csv: an unknown scalar key warns once, a dict value never: {buf.getvalue()!r}")
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    bf.append_history(dict(rows[0], time="t6"), wd)
                chk("hard_loop.atomic.quiet", buf.getvalue() == "", f"history.csv: a normal row prints no warning: {buf.getvalue()!r}")
            finally:
                shutil.rmtree(wd, ignore_errors=True)
    except Exception as e:
        _raised(fails, e)
    return fails


def selftest_hard_loop_short():
    """Short tool results (too short to gain from a digest) are cut to the bare marker when stage 2 is needed."""
    fails = []
    def chk(a, b, c=None):
        _engine.record(fails, a, b, c)
    try:
        with fixture():
            sent = []
            short_host = "nohost-" + "z" * 80
            # 4) short tool results (too short to gain from a digest) are cut to the bare marker when stage 2 is needed
            def stub2(method, path, body, timeout, box=None):
                if path == "/tokenize":
                    return {"tokens": [0] * (len(body["content"]) // 4)}
                sent.append(json.loads(json.dumps(body)))
                k = len(sent)
                if not body.get("tools"):
                    msg = {"content": json.dumps(scenario_hard.REF_ANSWER)}
                else:
                    host, start = (short_host, k) if k % 2 == 0 else ("proxy01", 1 + 100 * ((k - 1) % 4))
                    msg = {"content": f"Note {k}.", "tool_calls": [{"id": f"t{k}", "type": "function", "function": {
                        "name": "read_log", "arguments": json.dumps({"host": host, "name": "access.log", "start_line": start})}}]}
                return {"choices": [{"message": msg, "finish_reason": "stop"}], "usage": {"prompt_tokens": _plen(body), "completion_tokens": 20}}
            bf._http_once = stub2
            with contextlib.redirect_stdout(io.StringIO()):
                out = bf.test_hard(8192, False, "20260101-000003", "m", 1, max_turns=30)
            last = sent[-1]["messages"]
            short_res = [last[j + 1]["content"] for j, m in enumerate(last[:-1])
                         if m["role"] == "assistant" and short_host in json.dumps(m.get("tool_calls") or [])]
            chk("hard_loop.short.marker", short_res and short_res[0] == bf.ELIDED and not out["hard_overflow"],
                f"hard: a short tool result is cut to the bare marker in stage 2: {[s[:60] for s in short_res[:3]]} {out['hard_digests_dropped']}")
    except Exception as e:
        _raised(fails, e)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_hard_loop", [selftest_hard_loop]))
