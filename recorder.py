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


class Recorder:
    def __init__(self, path, warn=lambda s: print(s, file=sys.stderr, flush=True)):
        self.path, self.warn, self.f = path, warn, None
        self.module, self.n = "", {}              # current module, request counter per module
        self.sent = {}                            # module -> number of messages already recorded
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
        start = self.sent.get(m, 0)
        if start > len(messages):
            start = 0
        self.sent[m] = len(messages)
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
