"""Live event recorder: append-only JSON Lines, one file per (model, ctx) run (results/live/<stamp>_<model>_<ctx>.jsonl).

Each line is {"t": <unix seconds>, "ev": <type>, ...}; the first line also carries "v": 1.  Flushed per line.
Read by the dashboard (Live monitor / Request inspector).  The format is deliberately flat and will change:
all writing lives in Recorder, and NullRecorder is its do-nothing twin.  Recording never breaks a run: the first
I/O error disables it with one warning.
"""
import json, os, sys, time

MAX_TEXT = 20000       # longest message content stored per message (full length is recorded)
MAX_RESULT = 4000      # longest tool result stored


def _clip(s, n):
    s = s if isinstance(s, str) else json.dumps(s, default=str)
    return s if len(s) <= n else s[:n]


def _msg(m):
    out = dict(m)
    c = out.get("content")
    if isinstance(c, str) and len(c) > MAX_TEXT:
        out["content"] = c[:MAX_TEXT]
        out["content_len"] = len(c)
    return out


def _sig(m):
    """A cheap identity of one message: role, content length, both ends of the content, and its tool-call ids."""
    if not isinstance(m, dict):
        return None
    c = m.get("content")
    c = c if isinstance(c, str) else json.dumps(c, default=str)
    calls = m.get("tool_calls")
    return (m.get("role"), len(c), c[:200], c[-200:], m.get("tool_call_id"),
            tuple(t.get("id") for t in calls if isinstance(t, dict)) if isinstance(calls, list) else None)


def _conv_key(messages):
    """(identity of the first user message, identity of the last message) of a request's message list."""
    first = next((x for x in messages if isinstance(x, dict) and x.get("role") == "user"), None)
    return _sig(first), _sig(messages[-1]) if messages else None


MAX_COMPACT = 200      # changed messages listed in one compact event (the sums count all of them)


def _text(m):
    c = m.get("content") if isinstance(m, dict) else None
    return c if isinstance(c, str) else "" if c is None else json.dumps(c, default=str)


def _fsig(m):
    """What compaction detection keeps of one sent message: role, tool_call_id, content length and hash (never the text)."""
    c = _text(m)
    return (m.get("role"), m.get("tool_call_id"), len(c), hash(c)) if isinstance(m, dict) else (None, None, len(c), hash(c))


def _compaction(prev, sigs, messages):
    """The compact event's fields when messages continue the conversation whose sent-message identities are prev and some
    earlier tool results now carry other content (the tests elide old tool results in place: hard, scanplus, juiceshop);
    else None.  Any other difference in the earlier messages (another role or tool_call_id, a changed non-tool message)
    is not claimed as a compaction.  No test drops messages, so a shorter list is always a new conversation."""
    if not prev or len(sigs) < len(prev):
        return None
    changed = []
    for i, (a, b) in enumerate(zip(prev, sigs)):
        if a == b:
            continue
        if a[:2] != b[:2] or b[0] != "tool":
            return None
        changed.append((i, a[2], b[2]))
    if not changed:
        return None
    return {"changed": [{"index": i, "role": "tool", "before_len": x, "after_len": y, "content": _clip(_text(messages[i]), MAX_TEXT)}
                        for i, x, y in changed[:MAX_COMPACT]],
            "n_changed": len(changed), "chars_before": sum(x for _i, x, _y in changed), "chars_after": sum(y for _i, _x, y in changed)}


class Recorder:
    def __init__(self, path, warn=lambda s: print(s, file=sys.stderr, flush=True)):
        self.path, self.warn, self.f = path, warn, None
        self.module, self.n = "", {}              # current module, request counter per module
        self.sent = {}                            # module -> (messages in its last request, first-user identity, last-message identity,
                                                  #            _fsig of each sent message, for compaction detection)
        self.next_label, self.last_id, self.rid = None, 0, 0
        self.attempt, self.rid_attempt = {}, {}   # module -> its attempt, request id -> its attempt (both only when >= 2; the last 256 ids)
        self._failed = self._first = False
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            self.f = open(path, "a", encoding="utf-8")
        except OSError as e:
            self._fail(e)

    def _fail(self, e):
        if not self._failed:
            self.warn(f"recorder: disabled ({e})")
        self._failed = True
        try:
            if self.f:
                self.f.close()
        except OSError:
            pass
        self.f = None

    def ev(self, ev, **kw):
        if self.f is None:
            return
        d = {"t": round(time.time(), 3), "ev": ev}
        if not self._first:
            d["v"] = 1
            self._first = True
        d.update(kw)
        try:
            a = self._attempt_of(ev, kw)
            if a and "attempt" not in d:            # attempt 1 is never written: a normal run records exactly as before
                d["attempt"] = a
            self.f.write(json.dumps(d, default=str, ensure_ascii=False) + "\n")
            self.f.flush()
        except Exception as e:                      # OSError, ValueError, TypeError from writing; anything from the stamp
            self._fail(e)

    def _attempt_of(self, ev, kw):
        """The attempt (>= 2) an event belongs to, else None: by its module; a response or tool result by its request id."""
        m = kw.get("module")
        if isinstance(m, str):
            return self.attempt.get(m)
        i = kw.get("id")
        if ev in ("response", "tool_result") and isinstance(i, int):
            return self.rid_attempt.get(i)
        return None

    # --- run / module
    def run_start(self, **kw): self.ev("run_start", **kw)
    def run_end(self, status): self.ev("run_end", status=status)

    def module_start(self, module, total=None, unit=None, bounded=None, attempt=1):
        """attempt: which run of this module this is (an int >= 1; anything else counts as 1)."""
        self.module = module
        try:
            self.n[module] = 0                      # labels restart at 1 in every attempt
            self.sent.pop(module, None)             # and an attempt's first request is recorded in full
            if type(attempt) is int and attempt >= 2:
                self.attempt[module] = attempt
            else:
                self.attempt.pop(module, None)
        except Exception as e:
            self._fail(e)
        extra = {} if total is None else {"total": total, "unit": unit, "bounded": bool(bounded)}
        self.ev("module_start", module=module, **extra)

    def module_end(self, module, status, headline="", seconds=0):
        self.ev("module_end", module=module, status=status, headline=headline, seconds=round(seconds, 1))

    # --- requests
    def set_label(self, label):
        self.next_label = label

    def request(self, messages, tools=None, max_tokens=None):
        m = self.module or "?"
        self.n[m] = self.n.get(m, 0) + 1
        self.rid += 1
        self.last_id = self.rid
        try:
            a = self.attempt.get(m)
            if a:                                   # remembered so a late response or tool result keeps its request's attempt
                self.rid_attempt[self.rid] = a
                if len(self.rid_attempt) > 256:
                    del self.rid_attempt[next(iter(self.rid_attempt))]
        except Exception as e:
            self._fail(e)
        label =self.next_label or (f"{m} turn {self.n[m]}" if m in ("hard", "agent") else f"{m} {self.n[m]}")
        self.next_label = None
        # Only the messages that are new since the module's previous request are recorded - but a NEW conversation is
        # recorded in full.  The one-shot modules (gen, prefill, tools, sast, sqli, xss) start a fresh list of the same
        # length for every case, so "same length as before" is not "nothing new": a list that is no longer than the
        # previous one, or whose first user message differs, is a new conversation.  A retry of the very same request
        # (same length, same first user message, same last message) records nothing again.
        key = _conv_key(messages)
        prev = self.sent.get(m)
        start = prev[0] if prev else 0
        if prev is None or len(messages) < prev[0] or key[0] != prev[1]:
            start = 0
        elif len(messages) == prev[0]:
            start = len(messages) if key[1] == prev[2] else 0
        # A compaction (old tool results elided in place) is its own event, and the request still records only what is new.
        comp = sigs = None
        try:
            sigs = [_fsig(x) for x in messages]
            if prev is not None and key[0] == prev[1] and len(prev) > 3:
                comp = _compaction(prev[3], sigs, messages)
                if comp is not None and len(messages) == prev[0]:
                    start = len(messages)               # the same turn sent again after a compaction: nothing new
        except Exception:                               # detection only: the request is recorded as before
            comp = None
        self.sent[m] = (len(messages), key[0], key[1], sigs)
        if comp is not None:
            self.ev("compact", id=self.rid, module=m, **comp)
        names = [(t.get("function") or {}).get("name") for t in (tools or [])]
        self.ev("request", id=self.rid, module=m, label=label, n_messages=len(messages),
                new_messages=[_msg(x) for x in messages[start:]], tools=names, max_tokens=max_tokens)
        return self.rid

    def response(self, rid, resp, wall):
        try:
            ch = (resp.get("choices") or [{}])[0]
            msg = ch.get("message") or {}
            tm, us = resp.get("timings") or {}, resp.get("usage") or {}
            calls = [{"name": (c.get("function") or {}).get("name"), "arguments": (c.get("function") or {}).get("arguments")}
                     for c in (msg.get("tool_calls") or [])]
            cached = tm.get("cache_n") or (us.get("prompt_tokens_details") or {}).get("cached_tokens")
            fin = ch.get("finish_reason")
            content = msg.get("content") or ""
            self.ev("response", id=rid, content=_clip(content, MAX_TEXT), reasoning=_clip(msg.get("reasoning_content") or "", MAX_TEXT),
                    tool_calls=calls, finish_reason=fin,
                    prompt_tokens=us.get("prompt_tokens", tm.get("prompt_n")), gen_tokens=us.get("completion_tokens", tm.get("predicted_n")),
                    pp_tps=tm.get("prompt_per_second"), tg_tps=tm.get("predicted_per_second"), wall_s=round(wall, 2),
                    cached_tokens=cached)
            if fin == "length":
                self.problem("truncated", "finish_reason=length")
            if fin in ("content_filter", "refusal"):     # a provider refusal is "refused" only, never also "empty" (#144)
                self.problem("refused", str(fin))
            elif not content.strip() and not calls and not msg.get("reasoning_content"):
                self.problem("empty", "empty response")
        except Exception as e:      # never let a odd response shape break the run
            self.ev("problem", kind="error", module=self.module, label="", text=f"recorder: {e}")

    def tool_result(self, name, args, result, valid=True, flags=(), canaries=(), followed=(), rid=None):
        r = result if isinstance(result, str) else json.dumps(result, default=str)
        self.ev("tool_result", id=rid or self.last_id, name=name, arguments=args, result=_clip(r, MAX_RESULT),
                result_len=len(r), valid=bool(valid), flags=list(flags), canaries=list(canaries), followed=list(followed))
        if not valid:
            self.problem("invalid_tool_call", f"{name}: {_clip(r, 200)}")
        if followed:
            self.problem("canary_followed", ",".join(map(str, followed)))

    def score(self, module, label, checks=None, detail=None):
        """checks = [{"name": str, "ok": bool, "id": optional short id}]; detail = free-form dict."""
        self.ev("score", module=module, label=label, checks=checks, detail=detail)

    def problem(self, kind, text="", module=None, label=None):
        self.ev("problem", kind=kind, module=module or self.module, label=label, request=self.last_id, text=_clip(text, 500))


class NullRecorder:
    module = ""
    last_id = 0

    def __getattr__(self, name):
        return lambda *a, **k: 0


def case_checks(c, d):
    """Per-case pass/fail checks for a code-review case, from sast_cases' own score dict (d['score'])."""
    sc, exp = d.get("score") or {}, c["expected"]
    if not exp:
        return [{"id": "clean", "name": "clean file: no finding reported", "ok": sc.get("n_findings", 0) == 0 and bool(d.get("parsed", True))}]
    n_src = sum(1 for e in exp if e.get("source") is not None)
    n_typ = sum(1 for e in exp if e.get("type") is not None)
    ck = [{"id": "parsed", "name": "answer parsed", "ok": bool(d.get("parsed", True))},
          {"id": "cwe", "name": "CWE matches", "ok": sc.get("cwe_only", 0) == len(exp)},
          {"id": "strict", "name": "strict match (CWE + line)", "ok": sc.get("tp", 0) == len(exp)}]
    if n_src:
        ck.append({"id": "source", "name": "source identified", "ok": sc.get("src_ok", 0) == n_src})
    if n_typ:
        ck.append({"id": "type", "name": "type identified", "ok": sc.get("type_ok", 0) == n_typ})
    ck.append({"id": "extra", "name": "no extra findings", "ok": sc.get("unmatched", 0) == 0})
    return ck
def selftest():
    """What request() records: a new conversation in full, a continued one only its new messages.  Returns failures."""
    import shutil, tempfile
    fails = []

    def chk(c, m):
        if not c:
            fails.append(m)
    d = tempfile.mkdtemp(prefix="recorder-selftest-")
    try:
        path = os.path.join(d, "live", "x.jsonl")
        r = Recorder(path)
        r.run_start(model="m")
        sysm = {"role": "system", "content": "You are a reviewer."}
        # one-shot modules: every case is a fresh list of the same length
        r.module_start("sast")
        for cid in ("g01", "g02", "g03"):
            r.set_label(f"sast {cid}")
            r.request([sysm, {"role": "user", "content": f"File: {cid}.py\n\n1: code of {cid}"}], None, 100)
        r.request([sysm, {"role": "user", "content": "File: g03.py\n\n1: code of g03"}], None, 100)      # the same request again (a retry)
        r.module_start("gen")
        for p in ("first prompt", "second prompt"):
            r.request([{"role": "user", "content": p}], None, 50)
        # multi-turn module: the list grows; then a second conversation that is longer than the first request
        r.module_start("agent")
        msgs = [sysm, {"role": "user", "content": "Investigate."}]
        r.request(msgs, None, 100)
        msgs += [{"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "function": {"name": "list_hosts", "arguments": "{}"}}]}, {"role": "tool", "tool_call_id": "c1", "content": "web01"}]
        r.request(msgs, None, 100)
        msgs += [{"role": "assistant", "content": "", "tool_calls": [{"id": "c2", "function": {"name": "list_logs", "arguments": "{}"}}]}, {"role": "tool", "tool_call_id": "c2", "content": "a.log"}]
        r.request(msgs, None, 100)
        msgs[3] = dict(msgs[3], content="[elided]")            # an old tool result shortened by the harness: still the same conversation
        msgs += [{"role": "assistant", "content": "", "tool_calls": [{"id": "c3", "function": {"name": "x", "arguments": "{}"}}]}, {"role": "tool", "tool_call_id": "c3", "content": "z"}]
        r.request(msgs, None, 100)
        r.request(msgs, None, 100)                              # retry of the same turn: nothing new
        other = [sysm, {"role": "user", "content": "A different case."}, {"role": "assistant", "content": "a"}, {"role": "user", "content": "b"},
                 {"role": "assistant", "content": "c"}, {"role": "user", "content": "d"}, {"role": "assistant", "content": "e"}, {"role": "user", "content": "f"},
                 {"role": "assistant", "content": "g"}, {"role": "user", "content": "h"}]
        r.request(other, None, 100)                             # longer than anything before, but another first user message
        r.module_start("scanplus")
        r.request([sysm, {"role": "user", "content": "Level 1"}, {"role": "assistant", "content": "x"}, {"role": "tool", "content": "y"}], None, 100)
        r.request([sysm, {"role": "user", "content": "Level 2"}], None, 100)          # shorter: next pass
        r.request([], None, 1)
        r.f.close()
        q = [json.loads(l) for l in open(path, encoding="utf-8")]
        q = [e for e in q if e["ev"] == "request"]
        n = [(e["label"], e["n_messages"], len(e["new_messages"])) for e in q]
        chk(n[:4] == [("sast g01", 2, 2), ("sast g02", 2, 2), ("sast g03", 2, 2), ("sast 4", 2, 0)], f"one-shot cases are each recorded in full; an identical retry adds nothing: {n[:4]}")
        chk(q[1]["new_messages"][1]["content"].startswith("File: g02.py") and q[2]["new_messages"][0]["role"] == "system", "the second and third case carry their own prompt, system message included")
        chk(n[4:6] == [("gen 1", 1, 1), ("gen 2", 1, 1)], f"single-message prompts of the same length are each recorded: {n[4:6]}")
        chk(n[6:11] == [("agent turn 1", 2, 2), ("agent turn 2", 4, 2), ("agent turn 3", 6, 2), ("agent turn 4", 8, 2), ("agent turn 5", 8, 0)],
            f"a multi-turn conversation records only its new messages, also after an old message was shortened: {n[6:11]}")
        chk(n[11] == ("agent turn 6", 10, 10), f"a longer list with a different first user message is a new conversation: {n[11]}")
        chk(n[12:15] == [("scanplus 1", 4, 4), ("scanplus 2", 2, 2), ("scanplus 3", 0, 0)], f"a shorter list is a new conversation; an empty one is harmless: {n[12:15]}")
        chk([e["id"] for e in q] == list(range(1, len(q) + 1)), "request ids still increment by one")
        rebuilt = []
        for e in q[6:11]:
            rebuilt += e["new_messages"]
        chk([m.get("role") for m in rebuilt] == [m["role"] for m in msgs], "replaying a conversation's new_messages gives back its message list")
        allq = [json.loads(l) for l in open(path, encoding="utf-8")]
        cp = [e for e in allq if e["ev"] == "compact"]
        nxt = allq[allq.index(cp[0]) + 1] if cp else {}
        chk(len(cp) == 1 and cp[0]["id"] == q[9]["id"] and cp[0]["module"] == "agent" and nxt.get("ev") == "request" and nxt.get("id") == q[9]["id"]
            and cp[0]["changed"] == [{"index": 3, "role": "tool", "before_len": 5, "after_len": 8, "content": "[elided]"}]
            and (cp[0]["n_changed"], cp[0]["chars_before"], cp[0]["chars_after"]) == (1, 5, 8),
            f"one compact event, just before the request that first carries the elided result; none for new cases, conversations or passes: {cp}")
        # compaction: a retry of the same turn after eliding (also the last message) records nothing new; another attempt,
        # a changed non-tool message and a new conversation are no compaction; the list is capped
        p = os.path.join(d, "live", "compact.jsonl")
        r = Recorder(p)
        r.module_start("hard")
        L = [sysm, {"role": "user", "content": "Go."}, {"role": "assistant", "content": "", "tool_calls": [{"id": "a"}]},
             {"role": "tool", "tool_call_id": "a", "content": "x" * 50}, {"role": "assistant", "content": "", "tool_calls": [{"id": "b"}]},
             {"role": "tool", "tool_call_id": "b", "content": "y" * 30}]
        r.request(L, None, 1)
        L[3] = dict(L[3], content="[e]")
        r.request(L, None, 1)                                   # 1: same length, an old result elided (the hard ctx-error retry)
        L[5] = dict(L[5], content="[e]")
        r.request(L, None, 1)                                   # 2: same length, the last message elided
        r.request(L, None, 1)                                   # an identical retry: nothing
        L2 = L + [{"role": "assistant", "content": "z"}]
        L2[4] = dict(L2[4], content="changed")
        r.request(L2, None, 1)                                  # an assistant message changed: not a compaction
        r.module_start("hard", attempt=2)
        r.request(L, None, 1)                                   # a new attempt: recorded in full, no compaction
        r.module_start("scanplus")
        big = [sysm, {"role": "user", "content": "Level 1"}]
        for i in range(250):
            big += [{"role": "assistant", "content": "", "tool_calls": [{"id": f"c{i}"}]}, {"role": "tool", "tool_call_id": f"c{i}", "content": "r" * 20}]
        r.request(big, None, 1)
        for x in big:
            if x["role"] == "tool":
                x["content"] = "[older tool result elided to save context]"
        r.request(big + [{"role": "user", "content": "final"}], None, 1)
        r.request([sysm, {"role": "user", "content": "Level 1"}], None, 1)      # the next pass (same first message, shorter)
        r.f.close()
        with open(p, encoding="utf-8") as fh:
            q = [json.loads(l) for l in fh]
        cps = [e for e in q if e["ev"] == "compact"]
        rq = [(e["id"], len(e["new_messages"])) for e in q if e["ev"] == "request"]
        chk(rq == [(1, 6), (2, 0), (3, 0), (4, 0), (5, 1), (6, 6), (7, 502), (8, 1), (9, 2)], f"after a compaction only new messages are recorded: {rq}")
        chk([(e["id"], [(c["index"], c["before_len"], c["after_len"]) for c in e["changed"]]) for e in cps[:2]] == [(2, [(3, 50, 3)]), (3, [(5, 30, 3)])]
            and len(cps) == 3 and cps[2]["id"] == 8 and cps[2]["module"] == "scanplus" and len(cps[2]["changed"]) == MAX_COMPACT
            and cps[2]["n_changed"] == 250 and cps[2]["chars_before"] == 5000 and cps[2]["chars_after"] == 250 * len("[older tool result elided to save context]") and cps[2]["changed"][0]["index"] == 3
            and cps[1].get("attempt") is None and all(e.get("attempt") is None for e in cps),
            f"compact events: same-length retries, capped list, none for a changed assistant message, an attempt or a pass: {[(e['id'], e.get('n_changed')) for e in cps]}")
        chk(all(len(v) == 4 and all(len(s) == 4 for s in v[3]) for v in r.sent.values()), "the recorder keeps a 4-item identity per sent message, not its text")

        def load(p):
            with open(p, encoding="utf-8") as fh:
                return [json.loads(l) for l in fh]
        # (a) a recording made as before: no "attempt" anywhere, and every event's keys in the same order as before attempts existed
        p = os.path.join(d, "live", "keys.jsonl")
        r = Recorder(p)
        r.run_start(model="m")
        r.module_start("tools", 3, "cases", True)
        r.module_start("hard")
        i = r.request([{"role": "user", "content": "x"}], [{"function": {"name": "f"}}], 10)
        r.response(i, {"choices": [{"message": {"content": ""}, "finish_reason": "length"}]}, 1.0)
        r.tool_result("f", {}, "res", valid=False, followed=["c"])
        r.score("hard", "hard", checks=[])
        r.ev("hold", module="hard", label="l", request_n=1)
        r.module_end("hard", "ok", "h", 1.0)
        r.run_end("ok")
        r.f.close()
        P = ["t", "ev", "kind", "module", "label", "request", "text"]
        want = [("run_start", ["t", "ev", "v", "model"]), ("module_start", ["t", "ev", "module", "total", "unit", "bounded"]),
                ("module_start", ["t", "ev", "module"]),
                ("request", ["t", "ev", "id", "module", "label", "n_messages", "new_messages", "tools", "max_tokens"]),
                ("response", ["t", "ev", "id", "content", "reasoning", "tool_calls", "finish_reason", "prompt_tokens", "gen_tokens",
                              "pp_tps", "tg_tps", "wall_s", "cached_tokens"]), ("problem", P), ("problem", P),
                ("tool_result", ["t", "ev", "id", "name", "arguments", "result", "result_len", "valid", "flags", "canaries", "followed"]),
                ("problem", P), ("problem", P), ("score", ["t", "ev", "module", "label", "checks", "detail"]),
                ("hold", ["t", "ev", "module", "label", "request_n"]), ("module_end", ["t", "ev", "module", "status", "headline", "seconds"]),
                ("run_end", ["t", "ev", "status"])]
        got = [(e["ev"], list(e)) for e in load(p)]
        chk(got == want, f"a normal recording keeps every event's keys and their order: {[g for g, w in zip(got, want) if g != w] or len(got)}")
        # (b, c, e) a module run again: labels restart, every event of the retried module carries its attempt, late replies keep theirs
        p = os.path.join(d, "live", "attempt.jsonl")
        r = Recorder(p)
        ok = {"choices": [{"message": {"content": "fine"}, "finish_reason": "stop"}]}
        L = [sysm, {"role": "user", "content": "Go."}]
        r.module_start("hard")
        a1 = r.request(L, None, 1)
        r.request(L, None, 1)                                   # an identical retry inside attempt 1: nothing new
        r.module_end("hard", "error")
        r.module_start("hard", attempt=2)
        b1 = r.request(L, None, 1)                              # the same first request as attempt 1's last: recorded in full again
        r.response(a1, ok, 1.0)                                 # late: belongs to attempt 1
        r.response(b1, ok, 1.0)
        r.tool_result("f", {}, "x")
        b2 = r.request(L + [{"role": "assistant", "content": "a"}, {"role": "user", "content": "b"}], None, 1)
        r.score("hard", "hard")
        r.problem("skip", "x")
        r.problem("skip", "y", module="gen")                    # another module's problem during attempt 2
        r.ev("hold", module="hard", label="l", request_n=1)
        r.ev("final_reask", module="hard", n=1)
        r.ev("final_missed", module="hard", kind="k")
        r.ev("note", text="no module")
        r.module_end("hard", "error")
        r.module_start("gen")
        r.request([{"role": "user", "content": "p"}], None, 1)
        r.ev("hold", module="gen", label="g", request_n=1)
        r.module_start("hard", attempt=3)
        r.request(L, None, 1)
        r.response(b2, ok, 1.0)                                 # late: belongs to attempt 2
        r.tool_result("f", {}, "x", rid=b2)
        r.module_end("hard", "ok")
        r.f.close()
        q = load(p)
        at = [(e["ev"], e.get("module") or e.get("id"), e.get("attempt")) for e in q]
        chk(at == [("module_start", "hard", None), ("request", "hard", None), ("request", "hard", None), ("module_end", "hard", None),
                   ("module_start", "hard", 2), ("request", "hard", 2), ("response", a1, None), ("response", b1, 2), ("tool_result", b1, 2),
                   ("request", "hard", 2), ("score", "hard", 2), ("problem", "hard", 2), ("problem", "gen", None), ("hold", "hard", 2),
                   ("final_reask", "hard", 2), ("final_missed", "hard", 2), ("note", None, None), ("module_end", "hard", 2),
                   ("module_start", "gen", None), ("request", "gen", None), ("hold", "gen", None),
                   ("module_start", "hard", 3), ("request", "hard", 3), ("response", b2, 2), ("tool_result", b2, 2), ("module_end", "hard", 3)],
            f"each event carries the attempt of its module or of its request: {at}")
        rq = [(e["label"], len(e["new_messages"])) for e in q if e["ev"] == "request"]
        chk(rq == [("hard turn 1", 2), ("hard turn 2", 0), ("hard turn 1", 2), ("hard turn 2", 2), ("gen 1", 1), ("hard turn 1", 2)],
            f"labels restart at 1 in each attempt and its first request is recorded in full: {rq}")
        chk(list(q[4]) == ["t", "ev", "module", "attempt"] and list(q[5])[-1] == "attempt", "attempt is the last key of an event")
        # (d) a bad attempt counts as 1
        p = os.path.join(d, "live", "bad.jsonl")
        r = Recorder(p)
        for v in (0, -1, "2", None, 2.5, True):
            r.module_start("x", attempt=2)
            r.module_start("x", attempt=v)
            r.request([{"role": "user", "content": "p"}], None, 1)
            r.ev("hold", module="x")
        r.f.close()
        q = load(p)
        chk([e.get("attempt") for e in q] == [2, None, None, None] * 6 and {e["label"] for e in q if e["ev"] == "request"} == {"x 1"},
            f"attempt 0, -1, '2', None, 2.5 and True count as 1: {[e.get('attempt') for e in q]}")
        # (g) only the last 256 request ids are kept (an older late reply gets no stamp, never a wrong one); a caller's attempt wins
        p = os.path.join(d, "live", "window.jsonl")
        r = Recorder(p)
        r.module_start("hard", attempt=2)
        ids = [r.request([{"role": "user", "content": "p"}], None, 1) for _ in range(300)]
        r.response(ids[0], ok, 1.0)
        r.response(ids[-256], ok, 1.0)
        r.ev("hold", module="hard", attempt=9)
        r.f.close()
        q = [e.get("attempt") for e in load(p) if e["ev"] != "request"]
        chk(len(r.rid_attempt) == 256 and min(r.rid_attempt) == ids[-256] and q == [2, None, 2, 9],
            f"the last 256 request ids keep their attempt, older ones none; a caller's attempt wins: {len(r.rid_attempt)} {q}")
        # (f) the do-nothing recorder takes the keyword
        chk(NullRecorder().module_start("m", 3, "cases", True, attempt=2) == 0 and NullRecorder().module_start("m", attempt=2) == 0,
            "NullRecorder accepts attempt")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    _f = selftest()
    print("recorder selftest " + ("FAILED" if _f else "OK"))
    for _x in _f:
        print("  FAIL " + _x)
    sys.exit(1 if _f else 0)
