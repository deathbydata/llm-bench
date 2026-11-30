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


class Recorder:
    def __init__(self, path, warn=lambda s: print(s, file=sys.stderr, flush=True)):
        self.path, self.warn, self.f = path, warn, None
        self.module, self.n = "", {}              # current module, request counter per module
        self.sent = {}                            # module -> (messages in its last request, first-user identity, last-message identity)
        self.next_label, self.last_id, self.rid = None, 0, 0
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
            self.f.write(json.dumps(d, default=str, ensure_ascii=False) + "\n")
            self.f.flush()
        except (OSError, ValueError, TypeError) as e:
            self._fail(e)

    # --- run / module
    def run_start(self, **kw): self.ev("run_start", **kw)
    def run_end(self, status): self.ev("run_end", status=status)

    def module_start(self, module, total=None, unit=None, bounded=None):
        self.module = module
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
        label = self.next_label or (f"{m} turn {self.n[m]}" if m in ("hard", "agent") else f"{m} {self.n[m]}")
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
        self.sent[m] = (len(messages), key[0], key[1])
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
            if not content.strip() and not calls and not msg.get("reasoning_content"):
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
