"""engine_qset.py - the question sets (modules/qset_test.py, #205) against invented questions and a stub llama-server.

  uv run --no-project python bench_fit.py --selftest-qset     (or this file alone)

Scorers and answer reading; a whole run through run_one (request bodies, counts, row, events, files); too-long questions; End
test between questions; missing, changed and broken set files; --qset-full; fingerprints; forks; the totals.  The importer's
tests are in engine_qset_import.py."""
import contextlib
import csv
import hashlib
import http.server
import io
import json
import os
import shutil
import sys
import tempfile
import threading

import _engine
from _engine import bf, state
from engine_qset_import import selftest_qset_import

import forkplay
import qset_test as Q
import scores

MC = ["A. red", "B. green", "C. blue", "D. grey"]


def _q(i, scorer, answer, prompt=None, topic="t1", sample=True, options=None):
    return {"id": i, "topic": topic, "prompt": prompt or f"Invented question {i}?", "scorer": scorer, "answer": answer, "sample": sample,
            "options": options if options else MC if scorer.startswith("mcq") else None}


def _install(d, name, qs):
    raw = "".join(json.dumps(q, ensure_ascii=False, sort_keys=True) + "\n" for q in qs).encode("utf-8")
    with open(os.path.join(d, name + ".jsonl"), "wb") as f:
        f.write(raw)
    with open(os.path.join(d, name + ".meta.json"), "w", encoding="utf-8") as f:
        json.dump({"set": name, "questions": len(qs), "sample_n": sum(q["sample"] for q in qs), "sha256": hashlib.sha256(raw).hexdigest()}, f)


def _checker():
    fails = []

    def chk(name, cond, detail=""):
        if not cond:
            fails.append(f"{name}: {detail}")
    return fails, chk


def selftest_qset_scoring():
    """Reading an answer line, each scorer, and a set's row fields."""
    fails, chk = _checker()
    for text, want in (("think\nANSWER: B", "B"), ("**ANSWER: B**", "B**"), ("**Answer:** B", "B"), ("ANSWER: A\nno wait\nFinal answer: C", "C"),
                       ("ANSWER:\n\n  D", "D"), ("so the ANSWER: B", "B"), ("the answer is B", None), ("", None), (None, None), ("ANSWER:", None), ("ANSWER: \\boxed{A}", "A")):
        chk("qset.answer_text", Q.answer_text(text) == want, f"{text!r}: {Q.answer_text(text)!r}")
    for v, want in (("B", "B"), ("b", "B"), ("A, C", "AC"), ("(A) and (C)", "AC"), ("ACD", "ACD"), ('["A","B"]', "AB"), ("B. green", "B"), ("A. red, C. blue", "AC"),
                    ("B**", "B"), ("Options A and D.", "AD"), ("E", None), ("A, Z", None), ("<letter>", None), ("green", None), ("none of them", None)):
        got = Q.read_letters(v, MC)
        chk("qset.read_letters", ("".join(sorted(got)) if got else None) == want, f"{v!r}: {got}")
    for v, want in (("true", True), ("False.", False), ("**TRUE**", True), ("true (no escaping)", True), ("true, there is no check", True), ("FALSE: it is not", False),
                    ("not true", None), ("no", None), ("yes", None), ("truely", None), ("maybe", None), ("", None)):
        chk(f"qset.read_bool.{v}", Q.read_bool(v) is want, f"{v!r}: {Q.read_bool(v)}")
    s = lambda q, line: Q.score_item(q, "ANSWER: " + line)
    # each case its own check: (the ANSWER text, the key, right?, the letters read)
    for i, (line, key, ok, read) in enumerate((
            ("A. red, C", "A", False, "AC"), ("A: red, C: blue", "A", False, "AC"), ("A - red, C - blue", "A", False, "AC"), ("A\nC", "A", False, "AC"),
            ("A, B. green", "B", False, "AB"), ("B (green)", "B", True, "B"), ("B green", "B", True, "B"), ("ac", "AC", True, "AC"),
            ("A (red), C (blue)", "AC", True, "AC"), ("A, C", "AC", True, "AC"), ("AC", "AC", True, "AC"), ("(A) and (C)", "AC", True, "AC"), ("A", "AC", False, "A"),
            # beyond the list: names in full over two lines, a letter that is no option, a cluster beside a letter, markdown, a drive or an abbreviation is no letter
            ("A. red\nC. blue\n\nB is wrong", "AC", True, "AC"), ("B, E", "B", False, None), ("AC, D", "D", False, "ACD"), ("**B. GREEN**", "B", True, "B"),
            ("B, e.g. C:\\x", "B", True, "B"), ("B, the option(s) that fit", "B", True, "B"), ("green", "B", False, None),
            ("A. red, C:cerise", "A", False, "AC"), ("A=red, C=blue", "AC", True, "AC")), 1):
        for kind in ("mcq_multi", "mcq_single"):
            r = s(_q("r", kind, list(key) if kind == "mcq_multi" else key), line)
            chk(f"qset.letters.{i}.{kind}", len(key) > 1 and kind == "mcq_single" or r["ok"] is ok and (r["given"] and "".join(r["given"])) == read, f"{line!r} against {key}: {r}")
    # a lower-case letter in a sentence is a word; lower-case letters are an answer only when nothing else is there
    ten = [f"{x}. option {x * 3}" for x in "ABCDEFGHIJ"]
    for line, key, options, ok, read in (("B, because it is a loader", "B", MC, True, "B"), ("A and C, as a loader and a dropper", "AC", MC, True, "AC"),
                                         ("C and D, as a loader and a dropper", "CD", MC, True, "CD"), ("b, because it is a loader", "B", MC, False, None),
                                         ("a", "A", MC, True, "A"), ("b, c", "BC", MC, True, "BC"), ("a and c", "AC", MC, True, "AC"), ("(a) and (c)", "AC", MC, True, "AC"),
                                         ("I think B", "B", ten, False, "BI")):       # the last: a known limit, "I" is an option letter there
        r = s(_q("r", "mcq_multi", list(key), options=options), line)
        chk(f"qset.letters.case.{line}", r["ok"] is ok and (r["given"] and "".join(r["given"])) == read, f"{line!r} against {key}: {r}")
    chk("qset.letters.jaccard", s(_q("r", "mcq_multi", ["A", "C"]), "A")["jaccard"] == 0.5, "one of two letters")
    single, multi = _q("s", "mcq_single", "B"), _q("m", "mcq_multi", ["A", "C"])
    # a reply cut at the token cap: read only when something follows the complete answer
    boolq, exq = _q("b", "bool", True), _q("e", "exact", "44")
    for q, text, given in ((multi, "ANSWER: A,", None), (multi, "ANSWER: A", None), (multi, "ANSWER: A, C", None), (multi, "ANSWER: A,\n", None), (multi, "ANSWER: A and", None),
                           (multi, "ANSWER: A. red", None), (multi, "ANSWER: A. re", None), (multi, "ANSWER: A\nC", None), (multi, "ANSWER: A, C\n", ["A", "C"]),
                           (multi, "ANSWER: A, C\n\nThis is", ["A", "C"]), (multi, "ANSWER: A, C since both", ["A", "C"]), (single, "ANSWER: B. green\n", ["B"]), (multi, "I think that", None), (multi, "", None),
                           (boolq, "ANSWER: true", None), (boolq, "ANSWER: tru", None), (boolq, "ANSWER: true\n", True), (boolq, "ANSWER: true, there is", True),
                           (exq, "ANSWER: 44", None), (exq, "ANSWER: 44\n", "44"), (exq, "ANSWER:\n44", None)):
        r = Q.score_item(q, text, cut=True)
        chk(f"qset.cut.{q['scorer']}.{text!r}", r["given"] == given and r["parsed"] is (given is not None) and r.get("cut", False) is (given is None), r)
    chk("qset.cut.stop", "cut" not in Q.score_item(multi, "ANSWER: A,") and "cut" not in Q.score_item(multi, "none"), "a reply that ended by itself is never counted as cut")
    own = ["A. eval", "B. C", "C. both A and B", "D. A and B"]     # options whose text holds option letters
    for v, want in (("B. C", "B"), ("C. both A and B", "C"), ("D. A and B", "D"), ("A and B", "AB"), ("C", "C")):
        chk(f"qset.letters.own.{v}", Q.read_letters(v, own) == set(want), Q.read_letters(v, own))
    chk("qset.single", s(single, "B")["ok"] and not s(single, "A")["ok"] and not s(single, "A, B")["ok"] and s(single, "A, B")["parsed"] and "jaccard" not in s(single, "B"), "exact letter")
    chk("qset.multi", s(multi, "C, A")["ok"] and s(multi, "A, C")["jaccard"] == 1 and not s(multi, "A")["ok"] and s(multi, "A")["jaccard"] == 0.5
        and s(multi, "A, B, C")["jaccard"] == 0.6667 and Q.score_item(multi, "no line")["jaccard"] == 0, "exact set, overlap beside it")
    for want, line, ok in (("flag{Ab_1}", "`flag{Ab_1}`", True), ("flag{Ab_1}", "flag{ab_1}", False), ("D37E7895", "0xd37e7895", True), ("44", "<xml>44</xml>", True), ("44", "45", False),
                           ("The cat  sat.", "The cat sat", True), ("[(ann, 10.0.0.1)]", "[('ann','10.0.0.1')]", True), ("MD5,abC", "MD5, abC", True), ("MD5,abC", "MD5, abc", False),
                           ("0xD37E7895", "d37e7895", True), ("0xD37E7895", "0Xd37e7895", True), ("D37E7895", "d37e7896", False), ("0xD37E", "0xd37e", False), ("D37E789G", "d37e789g", False)):
        chk(f"qset.exact.{want}.{line}", s(_q("e", "exact", want), line)["ok"] is ok, f"{want!r} against {line!r}")
    item = lambda ans, ok, parsed=True, st="asked", **k: dict({"id": "i", "topic": "t", "scorer": "bool", "answer": ans, "state": st, "ok": ok, "parsed": parsed}, **k)
    # 4 true: 3 found; 4 false: 1 false alarm, 1 unreadable (wrong as well): TPR 0.75, FPR 0.5
    r = Q.aggregate("owaspj", [item(True, True)] * 3 + [item(True, False)] + [item(False, True)] * 2 + [item(False, False), item(False, False, False)] + [item(True, None, st="too_long")])
    chk("qset.bool.rate", (r["owaspj_score"], r["owaspj_tpr"], r["owaspj_fpr"], r["owaspj_acc"], r["owaspj_n"], r["owaspj_unparsed"], r["owaspj_too_long"]) == (25.0, 0.75, 0.5, 62.5, 8, 1, 1), r)
    r = Q.aggregate("owaspj", [item(True, True)] * 5 + [item(False, False)] * 5)
    chk("qset.bool.always_true", r["owaspj_score"] == 0 and r["owaspj_acc"] == 50, f"always true scores 0: {r}")
    r = Q.aggregate("owaspj", [item(True, False), item(False, False)])
    chk("qset.bool.floor", r["owaspj_score"] == 0 and r["owaspj_fpr"] == 1, f"never below 0: {r}")
    chk("qset.bool.one_class", "owaspj_score" not in Q.aggregate("owaspj", [item(True, True)]), "no rate without false cases")
    chk("qset.empty", "owaspj_score" not in Q.aggregate("owaspj", [item(True, None, st="too_long")]), "nothing asked: no score")
    return fails


@contextlib.contextmanager
def _lab():
    """Temp set and results folders and a stub llama-server: box["reply"](n, body) gives the text of chat request n."""
    d = tempfile.mkdtemp(prefix="qset-selftest-")
    box = {"sent": [], "reply": lambda n, body: "ANSWER: B", "tok": 0, "status": {}, "cut": (), "on_tok": None}      # cut: the requests whose reply ends at the token cap

    class H(http.server.BaseHTTPRequestHandler):
        def _out(self, obj, code=200):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._out({"default_generation_settings": {"n_ctx": 32768}, "total_slots": 1, "model_path": "stub.gguf", "build_info": "b1"})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            if self.path.endswith("/tokenize"):
                box["tok"] += 1
                if box["on_tok"]:
                    box["on_tok"]()
                return self._out({"tokens": [0] * (len(body["content"]) // 4)})
            box["sent"].append(body)
            n = len(box["sent"])
            if n in box["status"]:
                return self._out({"error": {"message": box["status"][n][1]}}, box["status"][n][0])
            self._out({"choices": [{"message": {"role": "assistant", "content": box["reply"](n, body)}, "finish_reason": "length" if n in box["cut"] else "stop"}],
                       "usage": {"prompt_tokens": 9, "completion_tokens": 5}, "timings": {"prompt_n": 9, "predicted_n": 5, "predicted_per_second": 10.0, "prompt_per_second": 10.0}})

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    saved, res, sets = state.snapshot(), os.path.join(d, "results"), os.path.join(d, "qsets")
    os.makedirs(res)
    os.makedirs(sets)
    entry = {"endpoint": f"http://127.0.0.1:{srv.server_address[1]}/v1", "api_model": "stub", "server": "llama", "ctx": [8192],
             "sampling": {"temperature": 0.3, "top_k": 40}}
    cfg = {"prefill_fractions": [0.5], "models": {"m": entry}}

    def go(stamp, tests, ctx=8192, **over):
        box["sent"], box["tok"] = [], 0
        with contextlib.redirect_stdout(io.StringIO()) as out:
            row = bf.run_one(cfg, "m", dict(entry, **over), ctx, stamp, tests, 1)
        box["out"] = out.getvalue()
        with open(os.path.join(res, "live", f"{stamp}_m_{ctx}.jsonl"), encoding="utf-8") as f:
            box["ev"] = [json.loads(x) for x in f if x.strip()]
        return row
    try:
        with _engine.patched(bf, RESULTS=res, REMOTE_SLEEP=lambda s: None), _engine.patched(Q, QSET_DIR=sets):
            state.SAMPLING_SEED, state.FORK, state.SUITE, state.RECORD, state.QSET_FULL = 42, None, None, True, False
            yield {"box": box, "go": go, "sets": sets, "results": res, "cfg": cfg}
    finally:
        srv.shutdown()
        srv.server_close()
        state.restore(saved)
        bf.set_remote(None)
        shutil.rmtree(d, ignore_errors=True)


def selftest_qset_run():
    """A set through run_one and a stub server: requests, counts, row, events, files, run controls, forks."""
    fails, chk = _checker()
    with _lab() as lab:
        box, go = lab["box"], lab["go"]
        qs = [_q("q1", "mcq_multi", ["A", "B"]), _q("q2", "mcq_multi", ["B"], topic="t2"), _q("q3", "mcq_multi", ["C"], prompt="long " * 8000),
              _q("q4", "mcq_multi", ["D"], topic="t2"), _q("q5", "mcq_multi", ["A"], sample=False)]
        _install(lab["sets"], "socmal", qs)
        ans = {1: "Reasons.\nANSWER: A, B", 2: "I do not know", 3: "ANSWER: A, D"}
        box["reply"] = lambda n, body: ans.get(n, "ANSWER: A")
        row = go("20260101-000001", ["socmal"])
        g = lambda k: row.get("socmal_" + k)
        chk("qset.run.counts", (g("n"), g("correct"), g("unparsed"), g("too_long"), g("score"), g("jaccard"), g("partial"), g("full")) == (3, 1, 1, 1, 33.3, 0.5, False, False), row)
        chk("qset.run.status", row["module_status"] == {"socmal": "ok"} and not row["error"] and isinstance(g("s"), float) and g("topics") == {"t1": [1, 1], "t2": [0, 2]}, row)
        b = box["sent"][0]
        chk("qset.run.body", len(box["sent"]) == 3 and "tools" not in b and b["max_tokens"] == 1024 and b["temperature"] == 0.3 and b["top_k"] == 40 and b["seed"] == 42
            and len(b["messages"]) == 1 and "response_format" not in b, b)
        text = b["messages"][0]["content"]
        chk("qset.run.prompt", text.startswith("Invented question q1?\n\nOptions:\nA. red\nB. green") and text.endswith("ANSWER: <letters>"), text)
        chk("qset.run.tokenize", box["tok"] == 1, f"only the question that may not fit is counted by the server: {box['tok']}")
        lab_of = [e.get("label") for e in box["ev"] if e["ev"] == "request"]
        sc = [e for e in box["ev"] if e["ev"] == "score" and e["label"] != "socmal"]
        ms = next(e for e in box["ev"] if e["ev"] == "module_start")
        chk("qset.run.events", lab_of == ["socmal q1", "socmal q2", "socmal q4"] and [e["checks"][0]["ok"] for e in sc] == [True, False, False] and (ms["total"], ms["unit"]) == (4, "questions"), (lab_of, sc, ms))
        with open(os.path.join(lab["results"], "20260101-000001_m_8192_sast.json"), encoding="utf-8") as f:
            det = json.load(f)["sets"]["socmal"]
        chk("qset.run.detail", list(det["cases"]) == ["q1", "q2", "q4"] and det["cases"]["q1"]["raw_answer"] == ans[1] and [i["state"] for i in det["items"]] == ["asked", "asked", "too_long", "asked"], det)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            bf.append_history(row, lab["results"])
        with open(os.path.join(lab["results"], "history.csv"), encoding="utf-8", newline="") as f:
            h = list(csv.DictReader(f))[0]
        chk("qset.run.history", (h["socmal_score"], h["socmal_n"], h["socmal_too_long"], h["socmal_unparsed"]) == ("33.3", "3", "1", "1") and "not in HIST_COLS" not in out.getvalue(), out.getvalue())
        md = bf.report_md([row], [0.5])
        chk("qset.run.report", "### Question sets" in md and "1 not sent" in md and "1/3" in md, md)
        base = {"model": "m", "ctx": 8192, "module_status": {"tools": "ok"}, "tools_ok": 9, "tools_total": 10}
        both = dict(base, **{k: v for k, v in row.items() if k.startswith("socmal_")}, module_status={"tools": "ok", "socmal": "ok"})
        chk("qset.run.totals", scores.score_row(both, scores.load_scoring()[0]) == scores.score_row(base, scores.load_scoring()[0]), f"feeds no total: {scores.score_row(both, scores.load_scoring()[0])}")

        # send-reasoning, a system prefix and the thinking budget act as on any other one-shot test
        state.SEND_REASONING, state.RBUDGET_GLOBAL, state.RBUDGET = True, True, 2048
        row = go("20260101-000002", ["socmal"], system_prefix="Be brief.")
        state.SEND_REASONING, state.RBUDGET_GLOBAL = False, False
        b = box["sent"][1]
        chk("qset.run.request_layer", b.get("reasoning_budget_tokens") == 2048 and b["max_tokens"] == 1024 + 2048 and [m["role"] for m in b["messages"]] == ["system", "user"]
            and "Be brief." in b["messages"][0]["content"], b)
        # the thinking budget near a full context: the stub counts a token per 4 characters.  Room for all of it: sent whole;
        # less: shrunk as on any other test, never under 1,024; not even that: too long, not sent
        budget = lambda: [(b["max_tokens"], b.get("reasoning_budget_tokens")) for b in box["sent"]]
        def sized(*tokens):     # questions whose prompt, as the harness estimates it, has that many tokens (9 = one message)
            pad = len(Q.build_prompt(_q("x", "mcq_single", "B", prompt="w"))) - 1
            _install(lab["sets"], "seven", [_q(f"s{i}", "mcq_single", "B", prompt="w" * (4 * (t - 9) - pad)) for i, t in enumerate(tokens)])
        full = 8192 - 1024 - 512       # the context less the reply limit and the request layer's margin
        sized(full - 4096, full - 4095, full - 1024, full - 1023)
        state.RBUDGET_GLOBAL, state.RBUDGET = True, 4096
        row = go("20260101-000011", ["seven"])
        chk("qset.budget.shrinks", budget() == [(1024 + 4096, 4096), (1024 + 4095, 4095), (1024 + 1024, 1024)] and (row["seven_n"], row["seven_too_long"]) == (3, 1), (budget(), row.get("seven_too_long")))
        chk("qset.budget.fits", all(m + t <= 8192 for (m, _b), t in zip(budget(), (full - 4096, full - 4095, full - 1024))), "prompt, reply and thinking fit the context")
        sized(full - 1023, 8192 - 1024 - 64, 8192 - 1024 - 63)
        state.RBUDGET = 0
        row = go("20260101-000012", ["seven"])
        chk("qset.budget.zero", budget() == [(1024, 0)] * 2 and row["seven_too_long"] == 1, ("a budget of 0 needs no room", budget(), row.get("seven_too_long")))
        state.RBUDGET_GLOBAL = False
        row = go("20260101-000013", ["seven"])
        chk("qset.budget.off", budget() == [(1024, None)] * 2 and row["seven_too_long"] == 1, ("the global budget off: no thinking allowance is granted", budget(), row.get("seven_too_long")))
        # a local model: the same body function, the same limits (bf.http's _budget_body with REMOTE None)
        with _engine.patched(state, RBUDGET_ADD=4096, RBUDGET_CTX=8192, REMOTE=None), _engine.patched(bf, _http_once=lambda m, p, b=None, t=0: {"tokens": [0] * (len(b["content"]) // 4)}):
            bf.KEYS.module = "seven"
            msg = lambda t: [{"role": "user", "content": "w" * (4 * (t - 9))}]
            got = [bf._budget_body("POST", "/v1/chat/completions", {"messages": msg(t), "max_tokens": 1024})["max_tokens"] for t in (full - 4096, full - 1024)]
            chk("qset.budget.local", got == [1024 + 4096, 2048] and bf._budget_fits(8192, msg(full - 1024), 1024, 64) and not bf._budget_fits(8192, msg(full - 1023), 1024, 64), got)

        state.FORCE_JSON = True
        go("20260101-000003", ["socmal"])
        state.FORCE_JSON = False
        chk("qset.run.force_json", all("response_format" not in b for b in box["sent"]), "--force-json does not touch the answer line")

        # a reply cut at the token cap is not continued (continuation is on by default) and counted unless its answer is complete
        with _engine.patched(state, CONTINUE=True, CONTINUE_MAX=6):
            cuts = {1: "Reasons.\nANSWER: A, B\n\nBecause", 2: "ANSWER: B,", 3: "ANSWER: D"}
            box["reply"], box["cut"] = (lambda n, body: cuts.get(n, "more")), (1, 2)
            row = go("20260101-000010", ["socmal"])
        box["reply"], box["cut"] = (lambda n, body: ans.get(n, "ANSWER: A")), ()
        g = lambda k: row.get("socmal_" + k)
        chk("qset.cut.run", len(box["sent"]) == 3 and not row.get("continuations") and not any(len(b["messages"]) > 1 for b in box["sent"]), (len(box["sent"]), row.get("continuations")))
        chk("qset.cut.row", (g("n"), g("correct"), g("unparsed"), g("cut"), g("score")) == (3, 2, 1, 1, 66.7) and "socmal_cut" in bf.HIST_COLS, row)

        # a failed request: left out of the score, partial, the module's status is an error; the server's context error is too long
        box["status"] = {1: (400, "bad request"), 2: (400, "the request exceeds the available context size")}
        row = go("20260101-000004", ["socmal"])
        box["status"] = {}
        g = lambda k: row.get("socmal_" + k)
        chk("qset.run.error", (g("n"), g("errors"), g("too_long"), g("partial")) == (1, 1, 2, True) and "q1" in g("partial_error") and row["module_status"]["socmal"].startswith("error"), row)
        with _engine.patched(Q, MAX_ERRORS=2):
            box["status"] = {n: (400, "bad") for n in range(1, 9)}
            row = go("20260101-000005", ["socmal"])
            box["status"] = {}
        chk("qset.run.error_stop", len(box["sent"]) == 2 and "2 not sent" in row["socmal_partial_error"] and "socmal_score" not in row, row)

        # End test after the first question: scored over it alone and marked partial; the next module still runs
        _install(lab["sets"], "dfirmcq", [_q("d1", "mcq_single", "B")])
        def ending(n, body):
            if n == 1:
                with open(os.path.join(lab["results"], "live", "20260101-000006_m_8192.endtest"), "w", encoding="utf-8") as f:
                    f.write(json.dumps({"t": 1.0, "by": "dashboard", "module": "socmal"}) + "\n")
                return ans[1]
            return "ANSWER: B"
        box["reply"] = ending
        row = go("20260101-000006", ["dfirmcq", "socmal"][::-1])
        g = lambda k: row.get("socmal_" + k)
        chk("qset.end.row", (g("n"), g("correct"), g("score"), g("partial"), g("ended_by_user"), g("ended_at"), g("too_long")) == (1, 1, 100.0, True, True, 1, 0), row)
        chk("qset.end.next", len(box["sent"]) == 2 and row.get("dfirmcq_score") == 100.0 and row["dfirmcq_partial"] is False, (len(box["sent"]), row.get("dfirmcq_score")))
        chk("qset.end.headline", "(partial)" in bf.headline("socmal", row), bf.headline("socmal", row))

        # ended before any answer (while the first, too-long question was counted): no score, but the row still says sample or
        # full, so a relaunch keeps --qset-full
        _install(lab["sets"], "socmal", [qs[2], qs[0]])
        for full in (True, False):
            stamp = f"20260101-00002{int(full)}"
            def end_now(stamp=stamp):
                with open(os.path.join(lab["results"], "live", f"{stamp}_m_8192.endtest"), "w", encoding="utf-8") as f:
                    f.write(json.dumps({"t": 1.0, "by": "dashboard", "module": "socmal"}) + "\n")
            state.QSET_FULL, box["on_tok"] = full, end_now
            row = go(stamp, ["socmal"])
            chk(f"qset.end.none.{full}", not box["sent"] and row.get("socmal_ended_at") == 0 and row.get("socmal_partial") is True and "socmal_score" not in row and row.get("socmal_full") is full, row)
        state.QSET_FULL, box["on_tok"] = False, None
        _install(lab["sets"], "socmal", qs)

        # --qset-full: every question, recorded for a fork
        box["reply"] = lambda n, body: ans.get(n, "ANSWER: A")
        state.QSET_FULL = True
        row = go("20260101-000007", ["socmal"])
        st = next(e for e in box["ev"] if e["ev"] == "run_start")["settings"]
        chk("qset.full.run", len(box["sent"]) == 4 and row["socmal_n"] == 4 and row["socmal_full"] is True and st.get("qset_full") is True, row)
        state.QSET_FULL = False
        go("20260101-000008", ["dfirmcq"])
        chk("qset.full.unset", "qset_full" not in next(e for e in box["ev"] if e["ev"] == "run_start")["settings"], "not recorded when off")
        # a fork from the second question: the parent's switch is taken, the first question is replayed, the rest go live
        dflt = bf.build_parser().parse_args([])
        with open(os.path.join(lab["results"], "live", "20260101-000007_m_8192.jsonl"), encoding="utf-8") as f:
            rid = [e["id"] for e in map(json.loads, f) if e["ev"] == "request"][1]
        sysf = os.path.join(lab["results"], "forks", "system.txt")
        os.makedirs(os.path.dirname(sysf))
        with open(sysf, "w", encoding="utf-8") as f:
            f.write("Answer with care.")
        a = bf.build_parser().parse_args(["--fork-from", "20260101-000007_m_8192", "--fork-rid", str(rid), "--fork-system-file", sysf, "--models", "m"])
        fk = forkplay.prepare(a, lab["results"], dflt)
        chk("qset.fork.settings", a.qset_full is True and a.tests == "socmal", (a.qset_full, a.tests))
        state.FORK, state.QSET_FULL = fk, True
        row = go("20260101-000009", ["socmal"])
        state.FORK, state.QSET_FULL = None, False
        chk("qset.fork.run", len(box["sent"]) < 4 and not row.get("fork_diverged") and row["module_status"]["socmal"] in ("ok", "skipped by user"), (len(box["sent"]), row))
        b = bf.build_parser().parse_args([])
        forkplay.take_settings(b, {"qset_full": True}, "gen", dflt)
        chk("qset.fork.other", b.qset_full is False, "a fork of another module does not take it")
    return fails


def selftest_qset_files():
    """Selection, installed / missing / changed set files, fingerprints and the command line."""
    fails, chk = _checker()
    chk("qset.select", all(m in bf.MODULES and m not in v for m in Q.SETS for v in bf.ALIASES.values()) and bf.select_modules(tests="seven,gen") == ["gen", "seven"], bf.ALIASES)
    import dashboard, modules_store
    chk("qset.registries", set(Q.SETS) <= set(dashboard.MODULE_ORDER) & set(dashboard.ONESHOT_MODULES) & set(modules_store.BUILTINS) & set(forkplay.SINGLE) and list(Q.SETS) == list(dashboard.QSET_LABELS)
        and "--qset-full" in dashboard.ALLOWED_FLAGS, "every list of test names has the six sets")
    with _lab() as lab:
        d = lab["sets"]
        two = [_q("a", "exact", "x"), _q("b", "exact", "y", sample=False)]
        _install(d, "dfirctf", two)
        fp = lambda m="dfirctf": bf.module_fp(m, lab["cfg"])
        f0, others = fp(), {m: fp(m) for m in bf.MODULES if m != "dfirctf"}
        state.QSET_FULL = True
        chk("qset.fp.full", fp() != f0 and all(fp(m) == v for m, v in others.items() if m not in Q.SETS), "--qset-full changes the sets' fingerprints only")
        state.QSET_FULL = False
        _install(d, "dfirctf", [dict(two[0], answer="z"), two[1]])
        chk("qset.fp.file", fp() != f0 and all(fp(m) == v for m, v in others.items()), "a changed set file changes that set's fingerprint only")
        _install(d, "dfirctf", two)
        chk("qset.fp.same", fp() == f0, "the same file: the same fingerprint")

        def setup(*args):
            a = bf.build_parser().parse_args(list(args))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                try:
                    return bf.qset_setup(a, bf.select_modules(a.tests)), out.getvalue(), None
                except SystemExit as e:
                    return None, out.getvalue(), e.code
        got, out, _c = setup("--tests", "gen,seven,dfirctf")
        chk("qset.missing", got == ["gen", "dfirctf"] and "seven: not installed" in out, (got, out))
        got, out, code = setup("--tests", "seven")
        chk("qset.missing.all", got is None and code == 0 and "seven: not installed" in out, (got, out, code))
        chk("qset.full.flag", "needs a question set" in str(setup("--tests", "gen", "--qset-full")[2]) and setup("--tests", "dfirctf", "--qset-full")[0] == ["dfirctf"] and state.QSET_FULL is True, "--qset-full")
        state.QSET_FULL = False
        with open(os.path.join(d, "dfirctf.jsonl"), "ab") as f:
            f.write(b"\n")
        chk("qset.changed", "does not match" in str(setup("--tests", "dfirctf")[2]), setup("--tests", "dfirctf"))
        _install(d, "dfirctf", [dict(two[0], scorer="other")])
        chk("qset.broken", "cannot read" in str(setup("--tests", "dfirctf")[2]), setup("--tests", "dfirctf"))
        chk("qset.sample", [q["id"] for q in (_install(d, "dfirctf", two), Q.load("dfirctf"))[1]] == ["a"] and len(Q.load("dfirctf", True)) == 2, "sample and full")
    return fails


SELFTESTS = [selftest_qset_import, selftest_qset_scoring, selftest_qset_run, selftest_qset_files]

if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_qset", SELFTESTS))
