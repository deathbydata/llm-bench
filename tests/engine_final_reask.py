"""Engine self-tests: final re-ask of a forced final without an answer (moved from bench_fit.py)."""
import _engine
from _engine import bf, state
import inspect
import json
import os
import recorder
import scan_test
import scanplus_test
import scenario_hard
import sys

def selftest_final_reask():
    """A model entry's "final_reask" (default 1): http() re-asks a forced final (no tools, a module's forced-final text last)
    whose reply holds no answer (no JSON object, or only a tool call written as text); 0 = unchanged; other requests never;
    recording, row count, config_fp (the default hashes as before the setting existed) and value check."""
    import contextlib, io, shutil, tempfile
    fails = []
    def chk(c, m):
        if not c:
            fails.append(m)
    saved = (state.FINAL_REASK, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.REC, bf._http_once, state.FORK, bf.KEYS.module, bf.KEYS.source)
    d = tempfile.mkdtemp(prefix="reask-selftest-")
    recs = []
    try:
        state.SAMPLING_EXTRA, state.FORK, bf.KEYS.source, bf.KEYS.module, state.REC = {"top_p": 0.9}, None, None, "hard", recorder.NullRecorder()
        bf._hold_start(None)
        sent, replies = [], []
        def stub(method, path, body, timeout, box=None):
            sent.append(json.loads(json.dumps(body)))
            x = replies.pop(0)
            if isinstance(x, BaseException):
                raise x
            return {"choices": [{"message": x if isinstance(x, dict) else {"role": "assistant", "content": x}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 5}}
        bf._http_once = stub
        BAD = "<tool_call><function=read_log><parameter=host>web01</parameter></function></tool_call>"
        GOOD = 'Final answer: {"attacker_ip": "203.0.113.77"}'
        def ask(setting, rs, last=None, **kw):
            state.FINAL_REASK = setting
            del sent[:]
            replies[:] = rs
            bf.FINAL_REASK_N.clear()
            bf.FINAL_STATS.clear()
            body = dict({"messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "task"},
                                      {"role": "user", "content": last or scenario_hard.HARD_FORCE}], "max_tokens": 4000}, **kw)
            return bf.http("POST", "/v1/chat/completions", body)["choices"][0]["message"]["content"], body
        # 1) setting 0: unchanged
        got, body = ask(0, [BAD])
        chk(got == BAD and len(sent) == 1 and not bf.FINAL_REASK_N, f"setting 0: reply returned unchanged, one request: {len(sent)}")
        chk(bf.FINAL_STATS == {"hard": {"forced": 1, "missed": 1, "unrecovered": 1, "kinds": ["tool_call_text"]}}, f"setting 0: the miss is counted, unrecovered: {bf.FINAL_STATS}")
        # 1b) the misses are tracked with every setting: kinds as in cap, recovered or not, nothing for a valid first reply
        got, body = ask(1, [BAD, GOOD])
        chk(bf.FINAL_STATS == {"hard": {"forced": 1, "missed": 1, "unrecovered": 0, "kinds": ["tool_call_text"]}}, f"setting 1 recovered: missed 1, unrecovered 0: {bf.FINAL_STATS}")
        got, body = ask(1, [GOOD])
        chk(bf.FINAL_STATS == {"hard": {"forced": 1, "missed": 0, "unrecovered": 0, "kinds": []}}, f"a valid first reply: forced 1, missed 0: {bf.FINAL_STATS}")
        got, body = ask(0, [GOOD])
        chk(bf.FINAL_STATS["hard"]["forced"] == 1 and not bf.FINAL_STATS["hard"]["missed"], f"setting 0, a valid reply: forced 1, missed 0: {bf.FINAL_STATS}")
        got, body = ask(0, [BAD], last="Continue.")
        chk(not bf.FINAL_STATS and len(sent) == 1, f"setting 0: a request that is no forced final is not counted: {bf.FINAL_STATS}")
        for rep, kind in (("", "empty"), ("notes only", "no_json"), ('{"name": "read_log", "arguments": {"host": "a"}}', "tool_call_text")):
            got, body = ask(0, [rep])
            chk(bf.FINAL_STATS["hard"]["kinds"] == [kind], f"miss kind {kind}: {bf.FINAL_STATS}")
        chk(bf._final_miss_kind({"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [{"id": "c"}]}}]}) == "tool_call_api"
            and bf._final_miss_kind({}) == "empty", "miss kind: tool_call_api for a reply with tool_calls, empty for no message")
        # 1c) row fields through run_modules: per module and the run totals, with final_reask 0 and 1, across two modules
        def fin(text, rs):
            def fn():
                bf.KEYS.module = fn.mod
                return {fn.mod + "_final": bf.msg_of(bf.http("POST", "/v1/chat/completions", {"messages": [{"role": "user", "content": text}], "max_tokens": 4000}))["content"]}
            return fn
        def two(setting, rs, texts):
            state.FINAL_REASK = setting
            bf.FINAL_REASK_N.clear()
            bf.FINAL_STATS.clear()
            del sent[:]
            replies[:] = rs
            steps = []
            for mod, text in zip(("hard", "scan"), texts):
                f = fin(text, rs)
                f.mod = mod
                steps.append((mod, f))
            row, status = {}, {}
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules(steps, row, status, {}, [])
            bf.KEYS.module = "hard"
            return row
        row = two(1, [BAD, GOOD, "", "notes"], (scenario_hard.HARD_FORCE, scan_test.SCAN_FORCE))
        chk({k: v for k, v in row.items() if "final_" in k} == {
            "hard_final_forced": 1, "hard_final_missed": 1, "hard_final_missed_kinds": ["tool_call_text"], "hard_final_reasks": 1,
            "scan_final_forced": 1, "scan_final_missed": 1, "scan_final_missed_kinds": ["empty"], "scan_final_unrecovered": 1, "scan_final_reasks": 1,
            "final_forced": 2, "final_missed": 2, "final_unrecovered": 1}, f"two modules, setting 1: fields and totals add up: {row}")
        line = bf.final_missed_line(dict(row, model="m", ctx=4096))
        md = bf.report_md([dict(row, model="m", ctx=4096, tests="hard,scan", error="")], [])
        chk(line == "m ctx=4096: forced final ignored: hard 1 (tool_call_text), scan 1 (empty), re-asked 2, unrecovered 1" and line in md.split("\n"),
            f"report: one line for the misses: {line!r}")
        row = two(0, [BAD, GOOD], (scenario_hard.HARD_FORCE, scan_test.SCAN_FORCE))
        chk({k: v for k, v in row.items() if "final_" in k} == {
            "hard_final_forced": 1, "hard_final_missed": 1, "hard_final_missed_kinds": ["tool_call_text"], "hard_final_unrecovered": 1,
            "scan_final_forced": 1, "final_forced": 2, "final_missed": 1, "final_unrecovered": 1} and len(sent) == 2,
            f"two modules, setting 0: counted without a re-ask: {row}")
        row = two(1, ["a", "b"], ("Continue.", "Go on."))
        chk({k: v for k, v in row.items() if "final_" in k} == {"final_forced": 0, "final_missed": 0, "final_unrecovered": 0}
            and "forced final ignored" not in bf.report_md([dict(row, model="m", ctx=4096, tests="hard,scan", error="")], []),
            f"no forced final: the three totals are 0, no other field, no report line: {row}")
        chk({"final_reask", "final_forced", "final_missed", "final_unrecovered"} <= set(bf.HIST_COLS), "history.csv has the forced-final columns")
        # 2) setting 2: tool-call text, then JSON
        got, body = ask(2, [BAD, GOOD, "never"])
        extra = [{"role": "assistant", "content": BAD}, {"role": "user", "content": bf.FINAL_REASK_PROMPT}]
        chk(len(sent) == 2 and got == GOOD and bf.FINAL_REASK_N == {"hard": 1}, f"setting 2: two requests, the JSON reply returned, count 1: {len(sent)} {bf.FINAL_REASK_N}")
        chk(len(sent) == 2 and sent[1]["messages"] == sent[0]["messages"] + extra and len(body["messages"]) == 3
            and {k: v for k, v in sent[1].items() if k != "messages"} == {k: v for k, v in sent[0].items() if k != "messages"}
            and sent[0]["top_p"] == 0.9 and "tools" not in sent[1], "setting 2: the re-ask is the same body plus the two messages; the caller's list untouched")
        # 3) the FIRST reply is returned, unchanged, when no re-ask answers (never worse than without the re-ask)
        got, body = ask(1, [BAD, "notes only", "never"])
        chk(len(sent) == 2 and got == BAD and bf.FINAL_REASK_N == {"hard": 1} and bf.FINAL_STATS["hard"]["unrecovered"] == 1,
            f"setting 1, both bad: two requests, the first reply returned, unrecovered 1: {len(sent)} {got!r} {bf.FINAL_STATS}")
        got, body = ask(2, [BAD, "", "third"])
        chk(len(sent) == 3 and got == BAD and bf.FINAL_REASK_N == {"hard": 2} and sent[2]["messages"][-2:] == [{"role": "assistant", "content": bf.FINAL_REASK_EMPTY}, extra[1]]
            and len(sent[2]["messages"]) == 7 and bf.FINAL_STATS["hard"]["unrecovered"] == 1, f"setting 2, all bad: three requests, the first reply returned: {len(sent)} {got!r}")
        got, body = ask(2, [BAD, "notes", GOOD])
        chk(len(sent) == 3 and got == GOOD and bf.FINAL_STATS["hard"]["unrecovered"] == 0, f"setting 2, the second re-ask answers: it is returned: {got!r}")
        # 3b) an empty (or blank) first reply: the re-ask's assistant message is FINAL_REASK_EMPTY, never an empty turn
        for empty in ("", "  \n"):
            got, body = ask(1, [empty, GOOD])
            chk(len(sent) == 2 and got == GOOD and sent[1]["messages"][-2:] == [{"role": "assistant", "content": "(no reply text)"}, extra[1]]
                and all(m["content"].strip() for m in sent[1]["messages"]), f"empty first reply {empty!r}: the re-ask carries '(no reply text)': {sent[1]['messages'][-2:]}")
        got, body = ask(1, ["", "notes"])
        chk(got == "" and bf.FINAL_STATS["hard"] == {"forced": 1, "missed": 1, "unrecovered": 1, "kinds": ["empty"]}, f"empty then no answer: the empty first reply is returned: {got!r}")
        # 3c) a re-ask that fails never raises out of http(): the first reply, unrecovered 1, a problem noted; a user's stop does
        with contextlib.redirect_stdout(io.StringIO()):
            got, body = ask(1, [BAD, RuntimeError("HTTP 500: boom")])
        chk(len(sent) == 2 and got == BAD and bf.FINAL_STATS["hard"] == {"forced": 1, "missed": 1, "unrecovered": 1, "kinds": ["tool_call_text"]} and bf.FINAL_REASK_N == {"hard": 1},
            f"re-ask HTTP 500: the first reply returned, unrecovered 1, no exception: {got!r} {bf.FINAL_STATS}")
        with contextlib.redirect_stdout(io.StringIO()):
            got, body = ask(2, [BAD, "notes", RuntimeError("HTTP 400: the request exceeds the available context size")])
        chk(len(sent) == 3 and got == BAD and bf.FINAL_STATS["hard"]["unrecovered"] == 1, f"second re-ask fails: the first reply returned: {got!r} {bf.FINAL_STATS}")
        for stop in (bf.SkipModule("hard"), bf.ForceEnd("hard"), KeyboardInterrupt()):
            try:
                ask(1, [BAD, stop])
                chk(False, f"a re-ask ended by {type(stop).__name__} must raise it")
            except BaseException as e:
                chk(e is stop and bf.FINAL_STATS["hard"]["unrecovered"] == 1, f"a user's stop during the re-ask propagates: {e!r}")
        # 3d) forced counts replies received: a forced final whose request failed and is sent again by the test counts once
        def retry(setting, rs):
            try:
                ask(setting, rs)
            except RuntimeError:
                pass
            keep = (dict(bf.FINAL_STATS.get("hard") or {}), dict(bf.FINAL_REASK_N))
            replies[:] = rs[1:]
            del sent[:]
            got = bf.http("POST", "/v1/chat/completions", {"messages": [{"role": "user", "content": scenario_hard.HARD_FORCE}], "max_tokens": 4000})["choices"][0]["message"]["content"]
            return got, keep
        got, keep = retry(1, [RuntimeError("HTTP 400: exceeds the available context size"), GOOD])
        chk(keep == ({}, {}) and got == GOOD and bf.FINAL_STATS["hard"] == {"forced": 1, "missed": 0, "unrecovered": 0, "kinds": []},
            f"a failed forced final is not counted; its retry counts once: {keep} {bf.FINAL_STATS}")
        got, keep = retry(1, [RuntimeError("HTTP 500: x"), BAD, GOOD])
        chk(got == GOOD and bf.FINAL_STATS["hard"] == {"forced": 1, "missed": 1, "unrecovered": 0, "kinds": ["tool_call_text"]} and bf.FINAL_REASK_N == {"hard": 1},
            f"a failed forced final, then a miss recovered on the retry: forced 1, missed 1: {bf.FINAL_STATS}")
        # 4) never: another last message, tools present, an answer at once; the scan and scanplus texts do trigger
        got, body = ask(2, [BAD], last="Continue.")
        chk(len(sent) == 1 and got == BAD, "a no-tools request that is not a forced final is not re-asked")
        got, body = ask(2, [BAD, GOOD], tools=[{"type": "function", "function": {"name": "read_log"}}])
        chk(len(sent) == 2 and got == GOOD and bf.FINAL_STATS["hard"]["forced"] == 0 and bf.FINAL_STATS["hard"]["natural_missed"] == 1,
            f"a request with tools is no forced final (its reply without tool calls is a natural final, re-asked as one): {bf.FINAL_STATS}")
        got, body = ask(2, [GOOD])
        chk(len(sent) == 1 and got == GOOD and not bf.FINAL_REASK_N, "a forced final with a JSON object is not re-asked")
        for text in (scan_test.SCAN_FORCE, scanplus_test.FORCE):
            got, body = ask(1, [BAD, GOOD], last=text, tools=[])
            chk(len(sent) == 2 and got == GOOD, "the scan and scanplus forced-final texts are re-asked too")
        # 4b) a tool call written as JSON text is no answer; an object with an answer key, or any other object, is one
        calls = ('<tool_call>\n{"name": "read_log", "arguments": {"host": "web01", "name": "access.log"}}\n</tool_call>',
                 '{"name": "search_all", "parameters": {"pattern": "powershell"}}',
                 'I will check one more log.\n```json\n{"name": "list_logs", "arguments": {}}\n```',
                 '{"name": "read_log", "arguments": {"host": "a"}} {"name": "list_logs", "arguments": {"host": "b"}}', BAD)
        for c in calls:
            got, body = ask(1, [c, GOOD])
            chk(len(sent) == 2 and got == GOOD and sent[1]["messages"][-2] == {"role": "assistant", "content": c}, f"a tool call as text is re-asked: {c[:40]!r} {len(sent)}")
        answers = ('{"name": "x", "arguments": {}, "c2_ip": "192.0.2.44"}', '{"findings": [{"class": "sqli", "evidence": {"name": "q", "parameters": 1}}], "server_banner": null}',
                   '{"name": "read_log", "arguments": {"host": "a"}}\nFinal: {"initial_vector": "phishing", "lateral_targets": ["dc01"]}',
                   '{"name": "web01"}', '{"services": [{"port": 80, "name": "http"}], "findings": [', GOOD)
        for c in answers:
            got, body = ask(2, [c, "never"])
            chk(len(sent) == 1 and got == c and not bf.FINAL_REASK_N, f"a reply with an answer object is not re-asked: {c[:40]!r} {len(sent)}")
        # 4b2) an answer wrapped in a tool call (arguments/parameters at any depth, an "answer" object, a JSON string) is an
        #      answer the scorers read: not re-asked, not a miss
        hard_ans = {"initial_vector": "phishing", "patient_zero_host": "ws-hr-07", "c2_ip": "198.51.100.23"}
        plus_ans = {"findings": [{"port": 8081, "path": "/search", "class": "sqli"}], "services": [{"port": 8081, "name": "http"}]}
        wrapped = [("hard", '<tool_call>{"name":"final_answer","arguments":' + json.dumps(hard_ans) + '}</tool_call>'),
                   ("hard", json.dumps({"name": "submit", "parameters": {"answer": hard_ans}})),
                   ("scanplus", json.dumps({"name": "report", "arguments": {"findings": plus_ans["findings"]}})),
                   ("scanplus", json.dumps({"name": "report", "arguments": {"result": {"answer": plus_ans}}})),
                   ("hard", json.dumps({"name": "final_answer", "arguments": json.dumps(hard_ans)})),
                   ("scan", json.dumps({"name": "report", "parameters": {"vulnerabilities": [], "server_banner": None}}))]
        for mod, c in wrapped:
            bf.KEYS.module = mod
            got, body = ask(2, [c, "never"], last={"hard": scenario_hard.HARD_FORCE, "scan": scan_test.SCAN_FORCE, "scanplus": scanplus_test.FORCE}[mod])
            chk(len(sent) == 1 and got == c and not bf.FINAL_REASK_N and bf.FINAL_STATS == {mod: {"forced": 1, "missed": 0, "unrecovered": 0, "kinds": []}},
                f"an answer wrapped in a tool call is not re-asked: {c[:50]!r} {len(sent)} {bf.FINAL_STATS}")
        bf.KEYS.module = "hard"
        chk(scenario_hard.extract_hard_json(wrapped[0][1])[0] == hard_ans and scenario_hard.extract_hard_json(wrapped[1][1])[0] == hard_ans
            and scanplus_test.parse_answer(wrapped[2][1]) == {"findings": plus_ans["findings"]}, "the scorers read the wrapped answers of these replies")
        got, body = ask(1, ['{"vulnerabilities": []}', "never"], last=scan_test.SCAN_FORCE)
        chk(len(sent) == 1 and "vulnerabilities" in bf._final_answer_keys() and not bf._final_tool_call({"name": "x", "arguments": {}, "vulnerabilities": []}),
            "scan's vulnerabilities is an answer key")
        # 4c) the default (a model entry without the field) is 1: one re-ask, no more
        bf.activate_profile({"path": os.path.join(d, "m.gguf"), "ctx": [4096]})
        del sent[:]
        replies[:] = [calls[0], BAD, "never"]
        bf.FINAL_REASK_N.clear()
        dflt = state.FINAL_REASK
        got = bf.http("POST", "/v1/chat/completions", {"messages": [{"role": "user", "content": scenario_hard.HARD_FORCE}], "max_tokens": 4000})["choices"][0]["message"]["content"]
        chk(dflt == 1 == bf.FINAL_REASK_DEFAULT and len(sent) == 2 and got == calls[0] and bf.FINAL_REASK_N == {"hard": 1}, f"default: on, one re-ask: {dflt} {len(sent)}")
        state.SAMPLING_EXTRA = {"top_p": 0.9}
        # 5) a recording: both requests and both replies are events, one final_reask event; the row gets the module's count
        state.REC = recorder.Recorder(os.path.join(d, "live", "r1.jsonl"))
        recs.append(state.REC)
        bf._hold_start(os.path.join(d, "live", "r1.hold"))
        state.FINAL_REASK, state.SYSTEM_PREFIX, state.TEMPERATURE = 2, "", 0.0
        del sent[:]
        replies[:] = [BAD, GOOD]
        msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "task"}, {"role": "user", "content": scenario_hard.HARD_FORCE}]
        row, status = {}, {}
        with contextlib.redirect_stdout(io.StringIO()):
            bf.run_modules([("hard", lambda: {"hard_final": bf.msg_of(bf.chat(msgs, 4000))["content"]})], row, status, {}, [])
        with open(os.path.join(d, "live", "r1.jsonl"), encoding="utf-8") as f:
            evs = [json.loads(x) for x in f if x.strip()]
        rq, rs, fe = ([e for e in evs if e["ev"] == k] for k in ("request", "response", "final_reask"))
        chk(row.get("hard_final") == GOOD and row.get("hard_final_reasks") == 1 and len(sent) == 2 and status.get("hard") == "ok",
            f"recorded run: the test gets the JSON reply, row count 1: {row} {status}")
        chk([e["id"] for e in rq] == [1, 2] and [(e["id"], e["content"]) for e in rs] == [(1, BAD), (2, GOOD)] and rq[1]["new_messages"] == extra
            and rq[1]["label"].endswith("re-ask 1") and rq[1]["tools"] == [] and [(e["module"], e["n"]) for e in fe] == [("hard", 1)],
            f"recorded run: request/response per prompt, one final_reask event: {[(e['ev'], e.get('id')) for e in evs]}")
        order = [(e["ev"], e.get("id", e.get("n"))) for e in evs if e["ev"] in ("request", "response", "final_reask")]
        chk(order == [("request", 1), ("response", 1), ("final_reask", 1), ("request", 2), ("response", 2)],
            f"recorded run: the final_reask event comes after the first reply's response, right before the re-ask: {order}")
        chk(not bf.FINAL_REASK_DONE and len(msgs) == 3, "recorded run: nothing left to drop")
        chk([(e["module"], e["kind"]) for e in evs if e["ev"] == "final_missed"] == [("hard", "tool_call_text")] and row.get("hard_final_missed") == 1
            and row.get("hard_final_missed_kinds") == ["tool_call_text"] and "hard_final_unrecovered" not in row
            and (row.get("final_forced"), row.get("final_missed"), row.get("final_unrecovered")) == (1, 1, 0),
            f"recorded run: one final_missed event, the row's miss fields: {row}")
        # 5b) recorded, the re-ask no better / failing: chat() gets the first reply; every reply recorded once; a problem event
        for rs, want in (([BAD, "notes"], [(3, BAD), (4, "notes")]), ([BAD, RuntimeError("HTTP 500: boom")], [(5, BAD)])):
            state.FINAL_REASK = 1
            del sent[:]
            replies[:] = rs
            with contextlib.redirect_stdout(io.StringIO()):
                got = bf.msg_of(bf.chat(msgs, 4000))["content"]
            with open(os.path.join(d, "live", "r1.jsonl"), encoding="utf-8") as f:
                evs2 = [json.loads(x) for x in f if x.strip()]
            new = [(e["id"], e["content"]) for e in evs2 if e["ev"] == "response" and e["id"] >= want[0][0]]
            chk(got == BAD and len(sent) == 2 and new == want and not bf.FINAL_REASK_DONE, f"recorded, re-ask without an answer: the first reply to the test, replies recorded once: {got!r} {new}")
        pr = [e for e in evs2 if e["ev"] == "problem"]
        chk([e["kind"] for e in pr] == ["final_reask_error"] and "HTTP 500" in pr[0]["text"] and pr[0]["request"] == 6, f"recorded: a failed re-ask is a final_reask_error problem: {pr}")
        state.FINAL_REASK = 2
        # an end test's module is not re-asked
        bf.SIG["end"]["hard"], bf.KEYS.module = 3, "hard"
        del sent[:]
        replies[:] = [BAD, GOOD]
        chk(bf.msg_of(bf.http("POST", "/v1/chat/completions", {"messages": msgs, "max_tokens": 4000}))["content"] == BAD and len(sent) == 1,
            "a module ended by the user is not re-asked")
        bf.SIG["end"].clear()
        # 5c) one request through empty-retry, continue and final-reask. Empty-retry requires tools and final-reask
        #     refuses them: the retry's send drops tools on the shared body, so the same request is continued and re-asked.
        #     The stub drops tools only so that one request reaches all three stages; a real request cannot.
        stage_saved = (state.EMPTY_RETRIES, state.CONTINUE, state.CONTINUE_MAX, state.FINAL_REASK, bf._http_once, state.REC)
        try:
            state.EMPTY_RETRIES, state.CONTINUE, state.CONTINUE_MAX, state.FINAL_REASK = 1, True, 1, 1
            state.TEMPERATURE = 1.0      # chat() sends it: a retry at temperature 0 is skipped (#157)
            state.REC = recorder.Recorder(os.path.join(d, "live", "rstage.jsonl"))
            recs.append(state.REC)
            bf._hold_start(os.path.join(d, "live", "rstage.hold"))
            tools = [{"type": "function", "function": {"name": "read_log", "parameters": {"type": "object", "properties": {}}}}]
            stage_sent = []
            def stage_stub(method, path, body, timeout, box=None):
                stage_sent.append(json.loads(json.dumps(body)))
                if len(stage_sent) == 2:     # the empty-reply retry: later stages of this same request see no tools
                    body.pop("tools", None)
                    body.pop("tool_choice", None)
                x = replies.pop(0)
                if isinstance(x, BaseException):
                    raise x
                content, fin = x if isinstance(x, tuple) else (x, "stop")
                return {"choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": fin}],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 5}}
            bf._http_once = stage_stub
            replies[:] = ["", ("half", "length"), (" tail", "stop"), GOOD]
            stage_msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "task"},
                          {"role": "user", "content": scenario_hard.HARD_FORCE}]
            got_stage = {}
            def stage_step():
                got_stage["c"] = bf.msg_of(bf.chat(stage_msgs, 4000, tools=tools))["content"]
                got_stage["n"] = state.REC.n.get("hard")
                return {"hard_x": 1}
            row_s, status_s = {}, {}
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules([("hard", stage_step)], row_s, status_s, {}, [])
            with open(os.path.join(d, "live", "rstage.jsonl"), encoding="utf-8") as f:
                evs_s = [json.loads(x) for x in f if x.strip()]
            rq_s = [e for e in evs_s if e["ev"] == "request"]
            rs_s = [e for e in evs_s if e["ev"] == "response"]
            lab_s = {e["id"]: e["label"] for e in rq_s}
            kinds = [(e["ev"], e.get("n"), e.get("module"), e.get("kind")) for e in evs_s
                     if e["ev"] in ("empty_retry", "continue", "final_missed", "final_reask")]
            chk(got_stage["c"] == GOOD and status_s.get("hard") == "ok" and len(stage_sent) == 4 and got_stage["n"] == 2
                and not bf.FINAL_REASK_DONE and not bf.EMPTY_REDIRECT,
                f"one request, three stages: the re-ask's answer, counter kept by the re-ask only: {got_stage} {status_s} {len(stage_sent)}")
            chk(lab_s == {1: "hard turn 1", 2: "hard turn 1 empty retry 1", 3: "hard turn 1 continue 1", 4: "hard turn 1 re-ask 1"},
                f"one request, three stages: labels: {lab_s}")
            chk([e["id"] for e in rq_s] == [1, 2, 3, 4] and [(e["id"], e["content"]) for e in rs_s] == [
                (1, ""), (2, "half"), (3, " tail"), (4, GOOD)],
                f"one request, three stages: ids and one response each: {[(e['id'], e['content']) for e in rs_s]}")
            chk(kinds == [("empty_retry", 1, "hard", None), ("continue", 1, "hard", None), ("final_missed", None, "hard", "no_json"), ("final_reask", 1, "hard", None)],
                f"one request, three stages: events: {kinds}")
            order = [(e["ev"], e.get("id", e.get("n"))) for e in evs_s if e["ev"] in ("request", "response", "empty_retry", "continue", "final_reask")]
            chk(order == [("request", 1), ("response", 1), ("empty_retry", 1), ("request", 2), ("response", 2), ("continue", 1),
                          ("request", 3), ("response", 3), ("final_reask", 1), ("request", 4), ("response", 4)],
                f"one request, three stages: each stage event after the previous reply's response, before its request: {order}")
            chk(all("tools" in b for b in stage_sent[:2]) and all("tools" not in b for b in stage_sent[2:])
                and stage_sent[2]["messages"][-1]["content"] == bf.CONTINUE_PROMPT
                and stage_sent[3]["messages"][-1]["content"] == bf.FINAL_REASK_PROMPT
                and [e.get("tools") for e in rq_s] == [["read_log"], ["read_log"], [], []],
                f"one request, three stages: tools drop on the retry, then continue and re-ask: {[e.get('tools') for e in rq_s]}")
            chk(rq_s[1]["new_messages"] == [] and rq_s[3]["new_messages"] == [
                {"role": "assistant", "content": "half tail"}, {"role": "user", "content": bf.FINAL_REASK_PROMPT}]
                and row_s.get("hard_empty_retries") == 1 and row_s.get("hard_continuations") == 1 and row_s.get("hard_final_reasks") == 1,
                f"one request, three stages: retry records nothing new; the re-ask records the joined reply: {rq_s[3].get('new_messages')} {row_s}")
        finally:
            state.EMPTY_RETRIES, state.CONTINUE, state.CONTINUE_MAX, state.FINAL_REASK, bf._http_once, state.REC = stage_saved
            bf._hold_start(os.path.join(d, "live", "r1.hold"))
        chk("natural" not in fe[0] and all("natural" not in e for e in evs if e["ev"] == "final_missed"),
            "recorded run: a forced final's final_missed and final_reask events carry no natural flag")
        # 5d) a natural final (#124): a reply without API tool calls to a request with tools in hard, scan or scanplus ends
        #     the module's loop as its final answer; without an answer it is counted apart and re-asked like a forced one
        TOOLS = [{"type": "function", "function": {"name": "http_get", "parameters": {"type": "object", "properties": {}}}}]
        GEMMA = '<|channel>call:http_get{path:<|"|>/admin<|"|>}<channel|>'
        def nat(setting, rs, mod="hard", **kw):
            bf.KEYS.module = mod
            try:
                return ask(setting, rs, last="Tool result: 200 OK", tools=TOOLS, tool_choice="auto", **kw)
            finally:
                bf.KEYS.module = "hard"
        def nst(missed, unrec, kinds, natural=1):
            return {"forced": 0, "missed": 0, "unrecovered": 0, "kinds": [], "natural": natural, "natural_missed": missed,
                    "natural_unrecovered": unrec, "natural_kinds": kinds}
        n_saved = (state.REC, state.EMPTY_RETRIES)
        state.REC, state.EMPTY_RETRIES = recorder.NullRecorder(), 0
        try:
            got, body = nat(1, [BAD, GOOD])
            nextra = [{"role": "assistant", "content": BAD}, {"role": "user", "content": bf.FINAL_REASK_PROMPT}]
            chk(len(sent) == 2 and got == GOOD and bf.FINAL_REASK_N == {"hard": 1} and bf.FINAL_STATS == {"hard": nst(1, 0, ["tool_call_text"])},
                f"natural final, tool-call text: re-asked, the re-ask's JSON returned: {len(sent)} {got!r} {bf.FINAL_STATS}")
            chk(len(sent) == 2 and sent[1]["messages"] == sent[0]["messages"] + nextra and "tools" in sent[0] and "tools" not in sent[1]
                and "tool_choice" not in sent[1] and {k: v for k, v in sent[1].items() if k != "messages"}
                == {k: v for k, v in sent[0].items() if k not in ("messages", "tools", "tool_choice")} and body.get("tools") == TOOLS,
                "natural final: the re-ask is the same body without tools plus the two messages; the caller's body untouched")
            for mod in ("scan", "scanplus"):
                got, body = nat(1, [GEMMA, GOOD], mod=mod)
                chk(len(sent) == 2 and got == GOOD and bf.FINAL_STATS == {mod: nst(1, 0, ["no_json"])},
                    f"natural final without JSON ({mod}, Gemma tool-call text): re-asked: {len(sent)} {bf.FINAL_STATS}")
            got, body = nat(1, ["I think the scan is done.", "still no json"])
            chk(len(sent) == 2 and got == "I think the scan is done." and bf.FINAL_STATS == {"hard": nst(1, 1, ["no_json"])},
                f"natural final, no JSON, the re-ask no better: the first reply returned, unrecovered 1: {got!r} {bf.FINAL_STATS}")
            got, body = nat(2, [GOOD, "never"])
            chk(len(sent) == 1 and got == GOOD and not bf.FINAL_REASK_N and bf.FINAL_STATS == {"hard": nst(0, 0, [])},
                f"natural final with an answer: not re-asked, counted as a natural final only: {bf.FINAL_STATS}")
            got, body = nat(2, [{"role": "assistant", "content": BAD, "tool_calls": [{"id": "c1", "type": "function",
                                 "function": {"name": "http_get", "arguments": "{}"}}]}, "never"])
            chk(len(sent) == 1 and got == BAD and not bf.FINAL_REASK_N and not bf.FINAL_STATS,
                f"a reply with API tool calls is never re-asked nor counted: {len(sent)} {bf.FINAL_STATS}")
            got, body = nat(0, [BAD, GOOD])
            chk(len(sent) == 1 and got == BAD and not bf.FINAL_REASK_N and bf.FINAL_STATS == {"hard": nst(1, 1, ["tool_call_text"])},
                f"final_reask 0: a natural miss is counted, not re-asked: {len(sent)} {bf.FINAL_STATS}")
            # 5e) an empty final (#157): still empty after the empty retries (here off), it is a natural miss of kind "empty",
            #     re-asked without tools for lenient scoring only: the test always gets the empty first reply
            eextra = [{"role": "assistant", "content": bf.FINAL_REASK_EMPTY}, {"role": "user", "content": bf.FINAL_REASK_PROMPT}]
            for mod in ("hard", "scan", "scanplus"):
                got, body = nat(1, ["", GOOD], mod=mod)
                chk(len(sent) == 2 and got == "" and bf.FINAL_REASK_N == {mod: 1} and bf.FINAL_STATS == {mod: nst(1, 0, ["empty"])}
                    and sent[1]["messages"] == sent[0]["messages"] + eextra and "tools" not in sent[1] and "tool_choice" not in sent[1]
                    and {k: v for k, v in sent[1].items() if k != "messages"} == {k: v for k, v in sent[0].items() if k not in ("messages", "tools", "tool_choice")},
                    f"empty final ({mod}): re-asked without tools, recovered, the test still gets the empty reply: {len(sent)} {got!r} {bf.FINAL_STATS}")
            got, body = nat(1, [{"role": "assistant", "content": None, "reasoning_content": "loop loop loop"}, GOOD], mod="scanplus")
            chk(len(sent) == 2 and got is None and bf.FINAL_STATS == {"scanplus": nst(1, 0, ["empty"])}, f"empty final, reasoning only: re-asked, the test gets it unchanged: {got!r} {bf.FINAL_STATS}")
            got, body = nat(2, ["", "still nothing", GOOD])
            chk(len(sent) == 3 and got == "" and bf.FINAL_STATS == {"hard": nst(1, 0, ["empty"])}, f"empty final, final_reask 2: two re-asks, recovered, the empty reply returned: {len(sent)} {bf.FINAL_STATS}")
            got, body = nat(1, ["", "no json here"])
            chk(len(sent) == 2 and got == "" and bf.FINAL_STATS == {"hard": nst(1, 1, ["empty"])}, f"empty final, re-ask without an answer: unrecovered 1: {bf.FINAL_STATS}")
            got, body = nat(0, ["", GOOD])
            chk(len(sent) == 1 and got == "" and not bf.FINAL_REASK_N and bf.FINAL_STATS == {"hard": nst(1, 1, ["empty"])}, f"empty final, final_reask 0: counted, not re-asked: {bf.FINAL_STATS}")
            with contextlib.redirect_stdout(io.StringIO()):
                got, body = nat(1, ["", RuntimeError("HTTP 500: boom")])
            chk(len(sent) == 2 and got == "" and bf.FINAL_STATS == {"hard": nst(1, 1, ["empty"])}, f"empty final, re-ask HTTP 500: the empty reply, unrecovered 1: {bf.FINAL_STATS}")
            for stop in (bf.SkipModule("hard"), bf.ForceEnd("hard"), KeyboardInterrupt()):
                try:
                    nat(1, ["", stop])
                    chk(False, f"empty-final re-ask ended by {type(stop).__name__} must raise it")
                except BaseException as e:
                    chk(e is stop and bf.FINAL_STATS == {"hard": nst(1, 1, ["empty"])} and not bf.FINAL_REASK_DONE, f"a user's stop during an empty-final re-ask propagates: {e!r} {bf.FINAL_STATS}")
            for mod in ("agent", "juiceshop", "tools"):
                got, body = nat(2, ["", GOOD], mod=mod)
                chk(len(sent) == 1 and got == "" and not bf.FINAL_STATS, f"{mod}: an empty reply is no empty final: {len(sent)} {bf.FINAL_STATS}")
            got, body = ask(1, ["", GOOD], last="Tool result: 200 OK")     # a request without tools, no forced-final prompt
            chk(len(sent) == 1 and got == "" and not bf.FINAL_STATS, f"no tools offered: no empty-final re-ask: {len(sent)} {bf.FINAL_STATS}")
            f_saved = (state.FORCE_JSON, state.SEND_REASONING, state.SYSTEM_PREFIX)
            state.FORCE_JSON, state.SEND_REASONING, state.SYSTEM_PREFIX = True, True, "PFX"
            try:
                got, body = nat(1, ["", GOOD], mod="scanplus")
                chk(len(sent) == 2 and got == "" and all("response_format" not in b for b in sent) and sent[1]["messages"][-2:] == eextra,
                    f"--force-json (scanplus is no force-json set), --send-reasoning, a prefix: the same empty-final re-ask: {sent[-1:]}")
            finally:
                state.FORCE_JSON, state.SEND_REASONING, state.SYSTEM_PREFIX = f_saved
            state.EMPTY_RETRIES = 1
            got, body = nat(1, ["", "", GOOD], temperature=1.0)
            chk(len(sent) == 3 and got == "" and bf.EMPTY_N.get("hard") and "tools" in sent[1] and "tools" not in sent[2] and bf.FINAL_STATS == {"hard": nst(1, 0, ["empty"])},
                f"empty, retried (temperature 1), still empty: then re-asked as an empty final: {len(sent)} {bf.FINAL_STATS}")
            bf.EMPTY_N.clear()
            got, body = nat(1, ["", GOOD], temperature=0)
            chk(len(sent) == 2 and got == "" and not bf.EMPTY_N and "tools" not in sent[1] and bf.FINAL_STATS == {"hard": nst(1, 0, ["empty"])},
                f"empty at temperature 0: no retry, straight to the empty-final re-ask: {len(sent)} {bf.EMPTY_N} {bf.FINAL_STATS}")
            state.EMPTY_RETRIES = 0
            state.EMPTY_RETRIES = 1
            got, body = nat(1, ["", "notes only", GOOD])
            chk(len(sent) == 3 and got == GOOD and bf.EMPTY_N.get("hard") and bf.FINAL_STATS == {"hard": nst(1, 0, ["no_json"])},
                f"empty, retried, then a natural miss: the retry's reply is re-asked once: {len(sent)} {bf.FINAL_STATS}")
            state.EMPTY_RETRIES = 0
            for mod in ("agent", "tools", "cap", "sast"):
                got, body = nat(2, [BAD, GOOD], mod=mod)
                chk(len(sent) == 1 and got == BAD and not bf.FINAL_STATS and not bf.FINAL_REASK_N, f"{mod}: no natural-final re-ask")
            with contextlib.redirect_stdout(io.StringIO()):
                got, body = nat(1, [BAD, RuntimeError("HTTP 500: boom")])
            chk(len(sent) == 2 and got == BAD and bf.FINAL_STATS == {"hard": nst(1, 1, ["tool_call_text"])},
                f"natural re-ask HTTP 500: the first reply, unrecovered 1, no exception: {bf.FINAL_STATS}")
            # row fields: natural misses apart from the forced ones; a run with only answered natural finals adds nothing
            def nrow(setting, rs):
                state.FINAL_REASK = setting
                bf.FINAL_REASK_N.clear()
                bf.FINAL_STATS.clear()
                del sent[:]
                replies[:] = rs
                def step(mod):
                    def fn():
                        bf.KEYS.module = mod
                        return {mod + "_final": bf.msg_of(bf.http("POST", "/v1/chat/completions", {"messages": [{"role": "user", "content": "go"}],
                                                                                                    "max_tokens": 3000, "tools": TOOLS}))["content"]}
                    return fn
                row, status = {}, {}
                with contextlib.redirect_stdout(io.StringIO()):
                    bf.run_modules([("hard", step("hard")), ("scan", step("scan"))], row, status, {}, [])
                bf.KEYS.module = "hard"
                return row
            row = nrow(1, [BAD, GOOD, "notes", "more notes"])
            chk({k: v for k, v in row.items() if "final_" in k} == {
                "hard_natural_final_missed": 1, "hard_natural_final_missed_kinds": ["tool_call_text"], "hard_final_reasks": 1,
                "scan_natural_final_missed": 1, "scan_natural_final_missed_kinds": ["no_json"], "scan_natural_final_unrecovered": 1, "scan_final_reasks": 1,
                "final_forced": 0, "final_missed": 0, "final_unrecovered": 0} and (row.get("hard_final"), row.get("scan_final")) == (GOOD, "notes"),
                f"natural finals: row fields per module, the test gets the re-ask's answer or its first reply: {row}")
            hd = os.path.join(d, "hist")
            os.makedirs(hd, exist_ok=True)
            sys.modules[bf.append_history.__module__]._WARNED.difference_update(k for k in row if "natural" in k)   # (warns once per process)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                bf.append_history(dict({k: v for k, v in row.items() if "final_" in k}, time="t1", model="m"), hd)
            chk("not in HIST_COLS" not in buf.getvalue(), f"history.csv: natural-final fields are skipped without a warning: {buf.getvalue()!r}")
            line = bf.final_missed_line(dict(row, model="m", ctx=4096, final_missed=1, hard_final_missed=1, hard_final_missed_kinds=["empty"]))
            chk(line.startswith("m ctx=4096: forced final ignored: hard 1 (empty), re-asked ") and "natural" not in line,
                f"report: natural misses are not listed as forced finals ignored: {line!r}")
            row = nrow(1, [GOOD, GOOD])
            chk({k: v for k, v in row.items() if "final_" in k} == {"final_forced": 0, "final_missed": 0, "final_unrecovered": 0} and len(sent) == 2,
                f"answered natural finals only: no natural field, as before: {row}")
            # recorded: labels '<label> final re-ask <n>', natural flags on the events, every reply recorded once
            state.REC = recorder.Recorder(os.path.join(d, "live", "rnat.jsonl"))
            recs.append(state.REC)
            bf._hold_start(os.path.join(d, "live", "rnat.hold"))
            state.FINAL_REASK = 1
            del sent[:]
            replies[:] = [BAD, GOOD]
            nmsgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "task"}]
            row, status = {}, {}
            with contextlib.redirect_stdout(io.StringIO()):
                bf.run_modules([("hard", lambda: {"hard_final": bf.msg_of(bf.chat(nmsgs, 3000, tools=TOOLS))["content"]})], row, status, {}, [])
            with open(os.path.join(d, "live", "rnat.jsonl"), encoding="utf-8") as f:
                nevs = [json.loads(x) for x in f if x.strip()]
            nrq = [e for e in nevs if e["ev"] == "request"]
            chk(row.get("hard_final") == GOOD and [(e["id"], e["label"]) for e in nrq] == [(1, "hard turn 1"), (2, "hard turn 1 final re-ask 1")]
                and nrq[1]["tools"] == [] and nrq[0]["tools"] == ["http_get"] and nrq[1]["new_messages"] == nextra
                and [(e["id"], e["content"]) for e in nevs if e["ev"] == "response"] == [(1, BAD), (2, GOOD)] and not bf.FINAL_REASK_DONE,
                f"recorded natural re-ask: labels, tools off, one response each: {[(e['ev'], e.get('id'), e.get('label')) for e in nevs]}")
            chk([(e["ev"], e.get("kind"), e.get("n"), e.get("natural")) for e in nevs if e["ev"] in ("final_missed", "final_reask")]
                == [("final_missed", "tool_call_text", None, True), ("final_reask", None, 1, True)]
                and row.get("hard_natural_final_missed") == 1 and "hard_final_missed" not in row,
                f"recorded natural re-ask: final_missed and final_reask events with natural: true: {row}")
            # recorded empty final (#157): events with lenient_only, labels, every reply once, the test gets the empty reply,
            # empty_retry_skipped at temperature 0, and a fork after the re-ask is refused (forkplay: any final_reask event)
            import forkplay
            def erec(name, rs, temp, retries):
                state.REC = recorder.Recorder(os.path.join(d, "live", name + ".jsonl"))
                recs.append(state.REC)
                bf._hold_start(os.path.join(d, "live", name + ".hold"))
                state.FINAL_REASK, state.EMPTY_RETRIES, t_saved, state.TEMPERATURE = 1, retries, state.TEMPERATURE, temp
                del sent[:]
                replies[:] = rs
                bf.FINAL_REASK_N.clear()
                bf.FINAL_STATS.clear()
                row, status = {}, {}
                def mod():
                    a = bf.msg_of(bf.chat(nmsgs, 3000, tools=TOOLS))["content"]
                    bf.chat(nmsgs + [{"role": "user", "content": "next level"}], 3000, tools=TOOLS)
                    return {"hard_final": a}
                try:
                    with contextlib.redirect_stdout(io.StringIO()):
                        bf.run_modules([("hard", mod)], row, status, {}, [])
                finally:
                    state.EMPTY_RETRIES, state.TEMPERATURE = 0, t_saved
                with open(os.path.join(d, "live", name + ".jsonl"), encoding="utf-8") as f:
                    return row, [json.loads(x) for x in f if x.strip()]
            row, evs = erec("remp", ["", GOOD, GOOD], 0.0, 1)     # (the next request: an answer, no re-ask)
            rq = [(e["id"], e["label"]) for e in evs if e["ev"] == "request"]
            chk(row.get("hard_final") == "" and rq == [(1, "hard turn 1"), (2, "hard turn 1 final re-ask 1"), (3, "hard turn 3")]    # (a re-ask keeps its bump)
                and [(e["id"], e["content"]) for e in evs if e["ev"] == "response"] == [(1, ""), (2, GOOD), (3, GOOD)] and not bf.FINAL_REASK_DONE
                and row.get("hard_natural_final_missed_kinds") == ["empty"] and "hard_natural_final_unrecovered" not in row and row.get("hard_final_reasks") == 1,
                f"recorded empty final at temperature 0: labels, one response each, the test got the empty reply: {rq} {row}")
            chk([{k: v for k, v in e.items() if k not in ("t", "ts", "attempt")} for e in evs if e["ev"] in ("final_missed", "final_reask", "empty_retry_skipped", "empty_retry")]
                == [{"ev": "empty_retry_skipped", "module": "hard", "why": "temperature 0"},
                    {"ev": "final_missed", "module": "hard", "kind": "empty", "natural": True, "lenient_only": True},
                    {"ev": "final_reask", "module": "hard", "n": 1, "natural": True, "lenient_only": True}],
                f"recorded empty final: empty_retry_skipped, then final_missed and final_reask with lenient_only: {[e for e in evs if e['ev'] not in ('request', 'response')]}")
            fk = []
            for rid in (1, 3):
                try:
                    fk.append(forkplay.load(os.path.join(d, "live", "remp.jsonl"), rid).k)
                except forkplay.ForkError as e:
                    fk.append("a final re-ask (forced or natural) before this point" in str(e))
            chk(fk == [1, True], f"fork: before the empty-final re-ask allowed, after it refused: {fk}")
            row, evs = erec("rret", ["", "", GOOD, GOOD], 1.0, 1)
            rq = [(e["id"], e["label"]) for e in evs if e["ev"] == "request"]
            chk(row.get("hard_final") == "" and rq == [(1, "hard turn 1"), (2, "hard turn 1 empty retry 1"), (3, "hard turn 1 final re-ask 1"), (4, "hard turn 3")]
                and [(e["id"], e["content"]) for e in evs if e["ev"] == "response"] == [(1, ""), (2, ""), (3, GOOD), (4, GOOD)]
                and not bf.FINAL_REASK_DONE and not bf.EMPTY_REDIRECT and not any(e["ev"] == "empty_retry_skipped" for e in evs),
                f"recorded empty final after a retry (temperature 1): labels, one response each: {rq}")
            bf.SIG["end"]["hard"] = 2
            with contextlib.redirect_stdout(io.StringIO()):
                got, body = nat(2, [BAD, GOOD])
            bf.SIG["end"].clear()
            chk(len(sent) == 1 and got == BAD and not bf.FINAL_STATS, "a module ended by the user: no natural-final re-ask")
            bf.SIG["end"]["scanplus"] = 2
            with contextlib.redirect_stdout(io.StringIO()):
                got, body = nat(2, ["", GOOD], mod="scanplus")
            bf.SIG["end"].clear()
            chk(len(sent) == 1 and got == "" and not bf.FINAL_STATS, "a module ended by the user: no empty-final re-ask")
        finally:
            state.REC, state.EMPTY_RETRIES = n_saved
            bf.SIG["end"].clear()
            bf.KEYS.module = "hard"
            bf._hold_start(os.path.join(d, "live", "r1.hold"))
        # 6) config_fp, the value check, where it is set
        cfg = {"llama_server": os.path.join(d, "srv.exe"), "base_args": [], "models": {}}
        plain = {"path": os.path.join(d, "m.gguf"), "ctx": [4096]}
        fp0 = bf.config_fp(cfg, plain, 4096)
        src = inspect.getsource(bf.config_fp)      # the formula before the setting existed: config_fp without its final_reask lines
        a, b = src.index("    try:\n        reask ="), src.index("    return _fp(d)")
        ns = {}
        exec(src[:a] + src[b:], vars(_engine.home_of("config_fp")), ns)
        old_fp = ns["config_fp"]
        remote = {"endpoint": "https://api.example.com/v1", "api_model": "m", "ctx": [4096]}
        chk("final_reask" not in src[:a] + src[b:] and old_fp(cfg, plain, 4096) == fp0 and old_fp(cfg, remote, 4096) == bf.config_fp(cfg, remote, 4096)
            and old_fp(cfg, dict(plain, sampling={"top_p": 0.8}), 4096) == bf.config_fp(cfg, dict(plain, sampling={"top_p": 0.8}), 4096),
            "config_fp: an entry without final_reask hashes exactly as before the setting existed (no key)")
        chk(bf.config_fp(cfg, dict(plain, final_reask=1), 4096) == fp0 and bf.config_fp(cfg, dict(plain, final_reask=None), 4096) == fp0,
            "config_fp: unchanged with final_reask absent, null or 1")
        chk(len({fp0, bf.config_fp(cfg, dict(plain, final_reask=0), 4096), bf.config_fp(cfg, dict(plain, final_reask=2), 4096)}) == 3,
            "config_fp: differs with final_reask 0 and 2, per value")
        def bad(v):
            try:
                bf.check_final_reask(v)
            except ValueError:
                return True
            return False
        chk(all(bad(v) for v in (3, -1, "1", True, 1.0, [1])) and [bf.check_final_reask(v) for v in (None, 0, 1, 2)] == [1, 0, 1, 2],
            "final_reask: only integers 0..2 pass")
        bf.activate_profile(dict(plain, final_reask=2))
        on = (state.FINAL_REASK, bf.run_settings(False, 1).get("final_reask"))
        bf.activate_profile(dict(plain, final_reask=0))
        off = (state.FINAL_REASK, bf.run_settings(False, 1).get("final_reask"))
        bf.activate_profile(plain)
        chk(on == (2, 2) and off == (0, 0) and state.FINAL_REASK == 1 and "final_reask" not in bf.run_settings(False, 1),
            "activate_profile sets it per model; a model without it runs with 1 and adds no settings key")
    except Exception as e:
        import traceback
        fails.append(f"raised {e!r}: {traceback.format_exc()[-600:]}")
    finally:
        state.FINAL_REASK, state.TEMPERATURE, state.SAMPLING_EXTRA, state.SYSTEM_PREFIX, state.REC, bf._http_once, state.FORK, bf.KEYS.module, bf.KEYS.source = saved
        bf._hold_start(None)
        for r in recs:
            try:
                r.f and r.f.close()
            except Exception:
                pass
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    sys.exit(_engine.run_tests("engine_final_reask", [selftest_final_reask]))
