"""engine/request.py - the request path and the run control that no fingerprint covers.

  http()            one request: sampling extras, --force-json, a fork's replay, the hold and End test signals, the send
                    loop with its retries and the key/kill polls, then empty-reply retry, continuation and forced-final
                    re-ask (_empty_retry, _continue, _final_reask; their recorder bookkeeping is _RecStage); a hosted
                    endpoint (set_remote, _remote_request)
  thinking budget   the per-request limit added to max_tokens (_budget_body, _rec_request, rbudget_setup)
  settings          load_settings, continue_setup, empty_setup, rbudget_setup (settings.json)
  run control       hold (live/<id>.hold), End test and force end (.endtest, .kill; SIG, _SigRecorder), run edits
                    (retry / goto / add, live/<id>.cmd.jsonl; CMD)
  profile           the per-model profile: sampling, system prefix, --send-reasoning (_profiled wraps chat), and the
                    response helpers msg_of / timings; _ToolTap records the tool results of scan, scanplus and juiceshop

Moved out of bench_fit.py (structure only); bench_fit re-imports every name, so bench_fit.http, bench_fit.SIG etc. still
exist and are these same objects (the containers SIG, CMD, CONTINUE_N, EMPTY_N, FINAL_REASK_N, ... live here, once).
Code here looks names up in this module: a stub meant for it goes on engine.request (tests/_engine.py patches a name in
every module that holds it).  Three names of the fingerprinted block are read here (parse_args, TOOL_CASES,
HARD_FORCE_TOKENS): the module that holds that block hands them over with bind_core(globals()) at import.  It has no
import of bench_fit."""
import glob
import http.client as http_client
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import cap_test
import qset_test
import recorder
import sast_cases
import scan_test
import scanplus_test
import scenario_hard
from suites import submit

from engine.state import state, CONTINUE_DEFAULT, CONTINUE_MAX_DEFAULT, EMPTY_RETRIES_DEFAULT, EMPTY_RETRY_RESEED_DEFAULT, FINAL_REASK_DEFAULT, RBUDGET_DEFAULT
from engine.server import BASE
from engine.fingerprints import HERE, ForceEnd, KEYS, _CmdStop, check_effort, effort_of, temp_set

# The fingerprinted block's names read here; bind_core sets them (the first module that calls it is the one used).
parse_args = TOOL_CASES = HARD_FORCE_TOKENS = None
CORE_NAMES = ("parse_args", "TOOL_CASES", "HARD_FORCE_TOKENS")


def bind_core(g):
    """Take parse_args, TOOL_CASES and HARD_FORCE_TOKENS from the globals of the module that holds the fingerprinted block."""
    if parse_args is None:
        globals().update({k: g[k] for k in CORE_NAMES})

RESULTS = os.environ.get("LLMBENCH_RESULTS") or os.path.join(HERE, "results")   # the dashboard sets the env var for runs it launches
HTTP_TIMEOUT = 1800
SAMPLING_KEYS = ("temperature", "top_p", "top_k", "min_p", "repeat_penalty", "presence_penalty", "frequency_penalty")     # a model entry's optional "sampling" object; new keys only at the end
# presence/frequency_penalty: 0..2 on purpose (OpenAI allows -2..2; negative values reward repetition, not wanted here)
SAMPLING_RANGE = {"temperature": (0, 2), "top_p": (0, 1), "top_k": (0, 1000), "min_p": (0, 1), "repeat_penalty": (0, 3),
                  "presence_penalty": (0, 2), "frequency_penalty": (0, 2)}
PREFIX_MAX = 4000        # longest "system_prefix" of a model entry, in characters
FORCE_JSON_SETS = ("sast", "sqli", "xss", "reasonloop")
FINAL_REASK_MAX = 2      # most re-asks of a forced final whose reply holds no answer (state.FINAL_REASK, a model entry's "final_reask")
PARALLEL_TOOL_CALLS = None   # a model entry's "parallel_tool_calls" (True/False), set per model by activate_profile(); sent in every
                             # chat request that offers tools (_http_send); None = never sent (llama-server then uses the template's own caps)
FINAL_REASK_PROMPT = ("That reply was not the final answer. Tools are no longer available and no further searching is possible. "
                      "Reply now with only the final JSON answer in the required format, using what you have already found.")
FINAL_REASK_EMPTY = "(no reply text)"     # the assistant message of a re-ask when the reply had no content (never an empty assistant turn)
FINAL_REASK_N = {}       # module -> extra prompts sent in this run (row field <module>_final_reasks)
FINAL_STATS = {}         # module -> {"forced", "missed", "unrecovered", "kinds"}: this run's forced finals and those whose first reply held no answer
                         # (+ "natural", "natural_missed", "natural_unrecovered", "natural_kinds" once the module had a natural final: _final_reask)
NATURAL_FINAL_MODULES = ("hard", "scan", "scanplus")    # their tool loops take a reply without API tool calls as the final answer
FINAL_REASK_DONE = set() # request ids whose response http() recorded itself; chat()'s own response call for them is dropped
CONTINUE_MAX_LIMIT = 12
CONTINUE_PROMPT = "Continue exactly where you stopped. Do not repeat anything."
CONTINUE_N = {}          # module -> continuation requests sent in this run (row field <module>_continuations)
CONTINUE_SKIP = ("gen", "prefill", "cap") + tuple(qset_test.SETS)    # modules whose replies are never continued (speed tests; cap counts its own prompts; a question set scores a cut reply itself)
EMPTY_RETRIES_LIMIT = 5
SEED_WRAP = 2 ** 32 - 1     # empty_retry_reseed: seed + i stays in 0..2^32-2 (llama.cpp's seeds; 2^32-1 and -1 mean random)
EMPTY_MODULES = ("agent", "hard", "scan", "scanplus", "juiceshop")    # the multi-turn tool loops an empty reply ends
EMPTY_N = {}             # module -> empty-reply retries sent in this run (row field <module>_empty_retries)
REFUSED_N = {}           # module -> chat replies refused by the provider's content filter in this run (row field <module>_refused)
REFUSAL_REASONS = ("content_filter", "refusal")   # a first choice's finish_reason that marks a provider refusal (#144)
CUTOFF_GUARD = False     # the suite setting "cutoff_guard" (#141), set at run start (engine/cli.py suite_run_settings); off = nothing changes
SUBMIT = False           # the suite setting "submit" (#187), set at run start (engine/cli.py suite_run_settings); off = nothing changes
SUBMIT_REASK_PROMPT = ("Nothing has been recorded in the knowledge base yet, and only what is recorded there counts. The other tools are no "
                       "longer available. Record your results now by calling {names}, using what you have already found.")
SUBMIT_OUT = {"r": None}    # the reply the test gets in place of the raw one chat() recorded (_submit_hand, taken by _submit_reply)
CUTOFF_MODULES = EMPTY_MODULES    # the multi-turn tool loops the cut-off guard watches
CUTOFF_ERROR = "ERROR: arguments are not valid JSON"     # the tool loops' answer to a call whose arguments do not parse
CUTOFF_TEXT = ("ERROR: your tool call was cut off at the token limit after {n} characters, so its arguments are incomplete. "
               "Send a shorter, complete call.")
CUTOFF_LOOP_TEXT = " The arguments end in {unit!r} repeated many times."
CUTOFF_UNIT_MAX = 20     # characters of the repeated unit quoted in CUTOFF_LOOP_TEXT
LOOP_STOP_AFTER = 2      # looped cut-off replies in a row that end the module (as End test; scanplus: the level)
CUTOFF = {}              # module -> {"calls": {call id: replacement text}, "done": ids recorded as a cutoff problem, "streak": n}
LOOP_END = set()         # modules the cut-off guard ended (and the user did not); _endtest_decide takes them as an End test
LOOP_STOPPED_N = {}      # module -> times the cut-off guard ended it (scanplus: a level) in this run (row field <module>_loop_stopped)
SETTINGS_PATH = os.path.join(HERE, "settings.json")   # the global settings file (optional, untracked); load_settings() reads it
SETTINGS_MAX_BYTES = 64 * 1024   # a larger settings.json is not read (the defaults), as in the dashboard
RBUDGET_GLOBAL_DEFAULT = True   # settings.json "reasoning_budget_global": the global thinking budget replaces a local entry's --reasoning-budget
RBUDGET_LIMIT = 32768
RBUDGET_SKIP = ("gen", "prefill")   # speed tests: their max_tokens is sent as it is
RBUDGET_ROOM_MIN = 1024         # context room below this: thinking limit min(budget, 1024), max_tokens the test's own
RBUDGET_MARGIN = 512            # tokens of the context kept free besides the prompt, the reply limit and the thinking limit
RBUDGET_TOK_TIMEOUT = 60        # the prompt estimate's /tokenize call (_rbudget_prompt)
_RBUDGET_SLOT = {"key": None, "val": None}     # _rec_request's per-request result, taken by _budget_body for the same body (one estimate per request)
REASON_TRIM_N = {}       # module -> --send-reasoning requests sent with the oldest reasoning left off to fit the context (#178; row field <module>_reasoning_trimmed)
CTXFULL_N = {}           # module -> context-full empty replies sent again without the older reasoning (#178; row field <module>_ctx_full_retries)
CTXFULL_MARGIN = 64      # a reply whose prompt + generated tokens come this close to the context filled it (_ctx_full)

# ----------------------------------------------------------------- HTTP helpers

def findings_schema(setname):
    """JSON schema of the answer sast_cases.build_prompt asks for: {"findings":[{cwe, line, description (+source for sqli,
    +type for xss)}]}.  Values are not constrained (any CWE string, any type string), so a model can still be wrong.
    reasonloop uses one schema for its three files: source and type are allowed and not required."""
    item = {"cwe": {"type": "string"}, "line": {"type": "integer"}, "description": {"type": "string"}}
    required = ["cwe", "line", "description"]
    if setname == "sqli":
        item["source"] = {"type": "string"}
        required.append("source")
    elif setname == "xss":
        item["type"] = {"type": "string"}
        required.append("type")
    elif setname == "reasonloop":
        item["source"] = {"type": "string"}
        item["type"] = {"type": "string"}
    return {"type": "object", "required": ["findings"],
            "properties": {"findings": {"type": "array", "items": {"type": "object", "properties": item, "required": required}}}}

def http(method, path, body=None, timeout=HTTP_TIMEOUT):
    """One request, run in a daemon worker thread while the main thread waits in 0.25 s joins, so Ctrl+C
    (KeyboardInterrupt) is handled at once instead of after the (up to 30 min) socket timeout.
    A failure to connect or to send the request (urllib.error.URLError: the server never received it, so
    nothing was generated and no result can change) is retried up to HTTP_RETRIES times with a short backoff.
    A local server's reply lost to a connection reset (_RESET_ERRORS) is retried too, but only RESET_RETRIES times (a reset
    can come after minutes of generation): the server's generation for it is discarded and nothing was recorded as a reply.
    Any exception that leaves here carries .bench_req ("POST /tokenize") so callers can name the request."""
    if state.SAMPLING_EXTRA and body is not None and path == "/v1/chat/completions":
        body = dict(body, **state.SAMPLING_EXTRA)     # only the parameters that are set (flag or model profile); see profile_of()
    if state.FORCE_JSON and body is not None and path == "/v1/chat/completions" and KEYS.module in FORCE_JSON_SETS:
        body = dict(body, response_format={"type": "json_schema",
                                           "json_schema": {"name": "findings", "schema": findings_schema(KEYS.module)}})
    if state.FORK is not None and body is not None and path == "/v1/chat/completions":
        kb = _submit_kb()       # submit (#187): was the request replayed next a forced final of the parent (its cap's or an end test's)?
        rp = state.FORK.replays_next(getattr(state.REC, "module", None)) if kb is not None else None
        body, replay = state.FORK.route(body, state.REC)    # a fork: edited system message; a replayed reply skips the server and the hold
        if replay is not None:
            SIG["pending"] = None               # a replayed request is never ended
            _cutoff_seen(replay, body, live=False)      # cutoff_guard: the parent's rewrite again, never a loop stop
            if kb is not None and (_submit_only(body.get("tools")) or (rp or {}).get("forced")):
                return _submit_forced(kb, replay)       # its submit calls are merged again, as in the parent
            return replay
    if SIG["skip"] is not None and path == "/v1/chat/completions":     # (after a fork's route, so its player counts it)
        return _skip_reply()                    # a one-shot module's request after an end test: not sent (recording only)
    if state.REMOTE is not None and path == "/tokenize" and not _remote_llama():
        return {"tokens": [0] * (int(len((body or {}).get("content") or "") / 3.5) + 1)}     # remote: conservative estimate, no request
    forced = False
    if path == "/v1/chat/completions":
        body, forced = _signals(body)   # hold wait, or an end test's forced final (recording only); else body unchanged
    t0 = time.time()
    r = _http_send(method, path, body, timeout)
    if forced:
        return _endtest_reply(r)
    if method == "POST" and path == "/v1/chat/completions" and body is not None:
        r, t0, sb = _ctx_full_retry(r, body, timeout, t0)     # #178: a context-full empty reply is sent again once, older reasoning left off
        if sb is None:
            r, t0 = _empty_retry(r, body, timeout, t0)     # an empty reply to a request with tools is sent again (settings.json "empty_retries")
        else:
            body = sb               # the later stages build on the body sent last
        r, cont = _continue(r, body, timeout, t0)     # a reply cut at max_tokens is continued and joined (settings.json "continue")
        r = _final_reask(r, body, timeout, t0, cont)     # a forced or natural final without an answer is counted and, with "final_reask" > 0, asked again
        _cutoff_seen(r, body)       # cutoff_guard (#141): a tool call cut at the cap is explained next request; two looped end the module
    return r

def _http_send(method, path, body, timeout):
    """http()'s sending loop: the request in a worker thread, the key and kill polls, the retries.  Returns the response.
    The per-request thinking limit is set here, once per call (_budget_body): every retry sends the same body, and a
    continuation piece or re-ask is built from the test's own body and computed from it, so nothing is added twice."""
    if PARALLEL_TOOL_CALLS is not None and body is not None and path == "/v1/chat/completions" and body.get("tools"):
        body = dict(body, parallel_tool_calls=PARALLEL_TOOL_CALLS)     # a request without tools (re-ask, forced final) never gets it
    if state.EFFORT and body is not None and path == "/v1/chat/completions":
        body = dict(body, chat_template_kwargs=dict(body.get("chat_template_kwargs") or {}, **effort_kwargs(state.EFFORT)))
    body = _budget_body(method, path, body)
    attempt = rattempt = resets = 0
    while True:
        box = {}
        def work():
            try:
                box["r"] = _http_once(method, path, body, timeout, box)
            except BaseException as e:
                box["e"] = e
        th = threading.Thread(target=work, daemon=True)
        th.start()
        try:
            while th.is_alive():
                th.join(0.25)
                KEYS.poll()         # 's' twice raises SkipModule here (only while a module runs on a terminal)
                _kill_check()       # Force end (<id>.kill) raises ForceEnd here: the same abandon and exit
        except BaseException:       # SkipModule or Ctrl+C: drop the connection so the server cancels the generation
            _abandon(box)
            raise
        if "e" not in box:
            if path == "/v1/chat/completions" and _refusal(box["r"]):
                REFUSED_N[KEYS.module] = REFUSED_N.get(KEYS.module, 0) + 1     # every live refused reply, once (#144)
            return box["r"]
        e = box["e"]
        reset = state.REMOTE is None and isinstance(e, _RESET_ERRORS)
        if attempt < HTTP_RETRIES and (isinstance(e, urllib.error.URLError) and not isinstance(e, urllib.error.HTTPError)
                                       or reset and resets < RESET_RETRIES):
            attempt += 1
            resets += reset
            HTTP_STATS["retries"] += 1
            what = "connection reset after the request was sent" if reset else "connection failed"
            state.R.say(f"{method} {path}: {what} ({str(e)[:80]}); retry {attempt}/{HTTP_RETRIES}")
            state.REC.problem("retry", f"{method} {path}: " + (f"{what} ({str(e)[:120]})" if reset else str(e)[:120])
                              + f" (retry {attempt}/{HTTP_RETRIES})")
            time.sleep(HTTP_BACKOFF[min(attempt, len(HTTP_BACKOFF)) - 1])
            continue
        if isinstance(e, RemoteHTTPError) and (e.status == 429 or e.status >= 500) and rattempt < REMOTE_RETRIES:
            rattempt += 1
            HTTP_STATS["retries"] += 1
            wait = min(REMOTE_WAIT_CAP, e.retry_after if e.retry_after is not None else 2.0 ** rattempt)
            state.R.say(f"{method} {path}: HTTP {e.status} from the remote endpoint; retry {rattempt}/{REMOTE_RETRIES} in {wait:g} s")
            state.REC.problem("retry", f"{method} {path}: {str(e)[:120]} (retry {rattempt}/{REMOTE_RETRIES})")
            REMOTE_SLEEP(wait)
            continue
        attempt += rattempt
        try:
            e.bench_req = f"{method} {path}" + (f" (after {attempt} retries)" if attempt else "")
        except Exception:
            pass
        raise e

def effort_kwargs(effort):
    """The chat_template_kwargs of a thinking effort.  "off" is enable_thinking false: some llama.cpp builds answer
    reasoning_effort "off" with HTTP 500."""
    return {"enable_thinking": False} if effort == "off" else {"reasoning_effort": effort}

def effort_refusal(mcfg, effort):
    """Why a run of this entry cannot send the thinking effort, '' when it can (or there is none to send)."""
    if not effort or not mcfg.get("endpoint"):
        return ""
    if mcfg.get("server") != "llama":
        return (f"thinking effort \"{effort}\" works only with a llama-server (a local model, or an endpoint entry with \"server\": \"llama\"): "
                "each hosted API has its own field for it.  Drop --effort and the entry's \"effort\", or pass --effort default")
    if "chat_template_kwargs" in (mcfg.get("drop_fields") or []):
        return f"thinking effort \"{effort}\" is sent in chat_template_kwargs, which this entry's \"drop_fields\" removes"
    return ""

def _rbudget_on(method, path, body):
    """True for a request that gets the per-request thinking limit: a chat body to a llama-server (local or "server": "llama") with RBUDGET_ADD set
    (run_one: the global on, or a fork of a parent that had it), not a tune run, not gen or prefill."""
    return (state.RBUDGET_ADD is not None and not state.TUNE_RUN and (state.REMOTE is None or _remote_llama()) and method == "POST" and path == "/v1/chat/completions"
            and isinstance(body, dict) and KEYS.module not in RBUDGET_SKIP)

def _rbudget_key(messages, tools, max_tokens):
    return json.dumps([messages, tools or None, max_tokens], ensure_ascii=False, default=str)

def _rbudget_prompt(body, enough=None, ask=True):
    """Estimated prompt tokens of a chat body: its messages' text, tool calls and reasoning, and the tools schema, + 8 a
    message and + 20 with tools (as test_hard counts) + 1.  When the UTF-8 length (more than the tokens) is at most
    'enough' that is returned without asking the server; else one /tokenize call, straight to _http_once (no recording,
    no counter, no retry); any failure, or ask False (a hosted endpoint: _fit_reasoning), = characters / 3.5."""
    msgs = body.get("messages") or []
    parts = []
    for m in msgs:
        if not isinstance(m, dict):
            parts.append(str(m))
            continue
        c = m.get("content")
        parts.append(c if isinstance(c, str) else "" if c is None else json.dumps(c, ensure_ascii=False, default=str))
        if m.get("tool_calls"):
            parts.append(json.dumps(m["tool_calls"], ensure_ascii=False, default=str))
        if isinstance(m.get("reasoning_content"), str):
            parts.append(m["reasoning_content"])
    if body.get("tools"):
        parts.append(json.dumps(body["tools"], ensure_ascii=False, default=str))
    text = "\n".join(parts)
    over = 8 * len(msgs) + (20 if body.get("tools") else 0) + 1
    upper = len(text.encode("utf-8")) + over
    if enough is not None and upper <= enough:
        return upper
    try:
        if not ask:
            raise ValueError("no /tokenize")
        return len(_http_once("POST", "/tokenize", {"content": text}, RBUDGET_TOK_TIMEOUT)["tokens"]) + over
    except Exception:
        return int(len(text) / 3.5) + 1 + over

def _budget_req(body):
    """(thinking limit, max_tokens to send) for a chat body that _rbudget_on passes; None without an integer max_tokens.
    room = RBUDGET_CTX - prompt estimate - the body's max_tokens - RBUDGET_MARGIN; room >= RBUDGET_ROOM_MIN: the limit is
    min(budget, room) and max_tokens + it; else (or RBUDGET_CTX unknown) min(budget, 1024) and max_tokens as it is.
    A budget of 0: (0, max_tokens)."""
    mt = body.get("max_tokens")
    if isinstance(mt, bool) or not isinstance(mt, int):
        return None
    b = max(0, state.RBUDGET_ADD)
    if b == 0:
        return 0, mt
    ctx = state.RBUDGET_CTX
    if isinstance(ctx, int) and not isinstance(ctx, bool) and ctx > 0:
        room = ctx - _rbudget_prompt(body, ctx - mt - RBUDGET_MARGIN - max(b, RBUDGET_ROOM_MIN)) - mt - RBUDGET_MARGIN
        if room >= RBUDGET_ROOM_MIN:
            return min(b, room), mt + min(b, room)
    return min(b, RBUDGET_ROOM_MIN), mt

def _budget_fits(ctx, messages, max_tokens, margin):
    """True when a chat request without tools has room in ctx for its prompt (as sent, system prefix included), max_tokens and
    min(budget, RBUDGET_ROOM_MIN) tokens to think, with the margin _budget_req keeps.
    A request that gets no thinking limit (or a budget of 0): the prompt, max_tokens and margin fit.  Used by the question sets,
    which leave a question out instead of sending it with no room to think (engine/runner.py run_qset)."""
    body = {"messages": with_prefix(messages), "max_tokens": max_tokens}
    if _rbudget_on("POST", "/v1/chat/completions", body) and state.RBUDGET_ADD > 0:
        limit = ctx - max_tokens - RBUDGET_MARGIN - min(state.RBUDGET_ADD, RBUDGET_ROOM_MIN)
        return _rbudget_prompt(body, limit) <= limit
    limit = ctx - max_tokens - margin
    return _rbudget_prompt(body, limit, ask=state.REMOTE is None or _remote_llama()) <= limit

def _budget_body(method, path, body):
    """A chat request's body as sent: for a request _rbudget_on passes, reasoning_budget_tokens = the per-request thinking
    limit and max_tokens raised by it when the context has room (_budget_req; the result _rec_request computed for the same
    body is taken, so the prompt is estimated once a request).  Called once per request (_http_send, before its retries); a
    continuation piece or re-ask is computed from its own body; a fork's replayed request and a skipped one never get here."""
    if not _rbudget_on(method, path, body):
        return body
    key = _rbudget_key(body.get("messages"), body.get("tools"), body.get("max_tokens"))
    got = _RBUDGET_SLOT["val"] if _RBUDGET_SLOT["key"] == key else _budget_req(body)
    _RBUDGET_SLOT.update(key=None, val=None)
    if got is None:
        return body
    return dict(body, reasoning_budget_tokens=got[0], max_tokens=got[1])

def _rec_request(inner, messages, tools, max_tokens, sent=True):
    """inner.request(...) (the recorder under _SigRecorder), its request event with reasoning_budget_sent and, when it
    differs from the test's own (recorded as max_tokens, unchanged), max_tokens_sent: what _budget_body will send for this
    request (computed here once, with a fork's system message as it is sent, and kept for _budget_body); and with
    chat_template_kwargs when a thinking effort is sent (_http_send).
    sent=False: a request that is not sent."""
    extra = {"chat_template_kwargs": effort_kwargs(state.EFFORT)} if sent and state.EFFORT else {}
    if sent and _rbudget_on("POST", "/v1/chat/completions", {}):
        fp = sys.modules.get("forkplay")
        msgs = (fp.with_system(messages, state.FORK.system) if state.FORK is not None and fp is not None
                and isinstance(getattr(state.FORK, "system", None), str) else messages)
        got = _budget_req(dict({"messages": msgs, "max_tokens": max_tokens}, **({"tools": tools} if tools else {})))
        _RBUDGET_SLOT.update(key=_rbudget_key(msgs, tools, max_tokens), val=got)
        if got is not None:
            extra["reasoning_budget_sent"] = got[0]
            if got[1] != max_tokens:
                extra["max_tokens_sent"] = got[1]
    if not extra or not isinstance(inner, recorder.Recorder):
        return inner.request(messages, tools, max_tokens)
    d = inner.__dict__              # shared by the recorder wrappers: Recorder.request's self.ev finds this one first
    had, prev = "ev" in d, d.get("ev")
    def ev(name, **kw):
        if name == "request":
            kw.update(extra)
        return prev(name, **kw) if had else recorder.Recorder.ev(inner, name, **kw)
    d["ev"] = ev
    try:
        return inner.request(messages, tools, max_tokens)
    finally:
        if had:
            d["ev"] = prev
        else:
            d.pop("ev", None)

class _RecStage:
    """The recorder bookkeeping shared by the reply stages (_empty_retry, _continue, _final_reask), next to _rec_request.
    At the start: whether a recording is on (sig), the first request's id (chat() holds it: REC.last_id), the label base
    (base=True: the held label without a trailing " empty retry <n>", so a retry's label does not stick; base=False:
    none yet, _final_reask fills it at its first re-ask, final_base()) and the recorder's per-module counters (restore()
    puts them back; _final_reask never calls it, so a re-ask keeps the request counter).  Per extra request: reply()
    records the previous reply, request() the stage event and, with a recording, the request '<base> <suffix> <i>'.
    failed() is the stage's failure message and problem.  The stages keep their own logic and side channels
    (FINAL_REASK_DONE, EMPTY_REDIRECT, their counts, _kill_check).
    Not _SigRecorder.request: a continuation, retry or re-ask decides no end test and takes no fork step."""
    def __init__(self, m, event, suffix, what, kept, problem, base=True):
        self.m, self.event, self.suffix, self.what, self.kept, self.problem = m, event, suffix, what, kept, problem
        self.sig = isinstance(state.REC, _SigRecorder)
        self.first = state.REC.last_id if self.sig else None
        self.label = (_EMPTY_LABEL.sub("", _hold_label() or str(m)) if self.sig else None) if base else None
        self.sent = getattr(state.REC, "sent", None) if self.sig else None    # the recorder's last-request key of this module (new_messages)
        self.skey = getattr(state.REC, "module", None) or "?"
        self.sent0 = self.sent.get(self.skey) if isinstance(self.sent, dict) else None
        self.nreq = getattr(state.REC, "n", None) if self.sig else None       # the recorder's request counter of this module (default labels)
        self.nreq0 = self.nreq.get(self.skey) if isinstance(self.nreq, dict) else None
        self.extra = {}     # more fields of the stage event (a natural final's re-ask: natural=True)

    def final_base(self):
        """_final_reask's label base: the continued request's label, else the held label, else '<module> final'."""
        self.label = self.label or _hold_label() or f"{self.m} final"

    def reply(self, rid, r, t0, held):
        """Records reply r to request rid, sent at t0.  + held: t0 was taken after the hold, and response() takes it out."""
        state.REC.response(rid, r, time.time() - t0 + held)

    def request(self, n, i, messages, tools, max_tokens, seed=None):
        """The stage event {module, n} (+ seed: the seed this request sends when the stage varies it), then (a recording)
        extra request i under its own label; its id, else None."""
        state.REC.ev(self.event, module=self.m, n=n, **({"seed": seed} if seed is not None else {}), **self.extra)
        if not self.sig:
            return None
        state.REC.set_label(f"{self.label} {self.suffix} {i}")
        return _rec_request(state.REC._sig_inner, messages, tools, max_tokens)

    def restore(self):
        """The recorder's counters as at the start: the conversation goes on from the test request, and the stage's
        requests do not count, so the next request gets the label it would have had."""
        if self.sent0 is not None:
            self.sent[self.skey] = self.sent0
        if self.nreq0 is not None:
            self.nreq[self.skey] = self.nreq0

    def failed(self, e):
        """A stage's extra request failed (any Exception): say so and record a problem; never raises."""
        try:
            state.R.say(f"{self.m}: {self.what} failed ({req_label(e)[:120]}); {self.kept}")
            state.REC.problem(self.problem, req_label(e))
        except Exception:
            pass

def check_final_reask(v):
    """A model entry's "final_reask" value: absent/None = FINAL_REASK_DEFAULT (1), else an integer 0..FINAL_REASK_MAX;
    ValueError otherwise."""
    if v is None:
        return FINAL_REASK_DEFAULT
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= FINAL_REASK_MAX:
        raise ValueError(f"final_reask must be an integer from 0 to {FINAL_REASK_MAX}")
    return v

def check_parallel_tool_calls(v):
    """A model entry's "parallel_tool_calls" value: absent/None = None (not sent), else true or false; ValueError otherwise."""
    if v is None or isinstance(v, bool):
        return v
    raise ValueError("parallel_tool_calls must be true or false")

# The suite setting "submit" (#187, docs/contracts/submit-tool.md): the answer of hard, scan and scanplus is what the model
# recorded through the submit tools (suites/submit.py), not its text.  Active only while _submit_kb() has a store.  A forced
# final (turn cap, End test) offers only the submit tools; the reply is recorded as it came, its calls are merged into the
# store, and the frozen loop gets a copy without them whose content is the serialised store (SUBMIT_OUT).
def _submit_kb():
    """The running module's knowledge base (suites.submit.current()) when the run and the module have submit on, else None."""
    return submit.current() if SUBMIT and submit.active() else None

def _submit_only(tools):
    """True when a request's tools are the submit tools alone: a forced final or a re-ask, no turn of the tool loop."""
    kb = _submit_kb()
    return bool(tools) and kb is not None and all((t.get("function") or {}).get("name") in submit.NAMES[kb.module] for t in tools)

def _loop_tools(tools):
    """True when a request offers the test's own tools (a tool-loop turn); submit off: any tools."""
    return bool(tools) and not _submit_only(tools)

def _submit_calls(kb, r):
    """The submit tool calls of chat reply r."""
    try:
        return [tc for tc in r["choices"][0]["message"].get("tool_calls") or []
                if isinstance(tc, dict) and (tc.get("function") or {}).get("name") in submit.NAMES[kb.module]]
    except Exception:
        return []

def _submit_merge(kb, r):
    """Merge reply r's submit calls into kb, one by one; r is not changed.  A call that cannot be read counts as invalid."""
    for tc in _submit_calls(kb, r):
        n = kb.invalid
        try:
            submit.merge_calls(kb, [tc])
        except Exception:           # e.g. JSON nested past the parser's limit
            kb.invalid = n + 1

def _submit_text(kb, r):
    """Keep reply r's text as the model's final text (<module>_text_final, submit_row): the first one that is not blank."""
    if not getattr(kb, "text", ""):
        kb.text = _final_content(r).strip()

def _submit_hand(kb, r):
    """The test gets a copy of reply r with its tool calls taken out and the serialised store as content; returns r, which
    chat() records as it came."""
    try:
        ch = dict(r["choices"][0])
        ch["message"] = dict({k: v for k, v in ch["message"].items() if k != "tool_calls"}, content=kb.serialise())
        if ch.get("finish_reason") == "tool_calls":
            ch["finish_reason"] = "stop"
        SUBMIT_OUT["r"] = dict(r, choices=[ch] + list(r["choices"][1:]))
    except (KeyError, IndexError, TypeError, AttributeError):
        pass
    return r

def _submit_forced(kb, r):
    """A forced final's reply that is never re-asked (an end test's, a fork's replay): text kept, calls merged, handed over."""
    _submit_text(kb, r)
    _submit_merge(kb, r)
    return _submit_hand(kb, r)

def _submit_reply(kb, r):
    """The chat wrapper (_profiled), after chat() recorded reply r: what the test gets.  A tool-loop reply goes on as it is,
    its submit calls whose arguments do not parse counted (kb.malformed): the frozen loop answers those itself and counts
    them in <module>_calls and <module>_invalid, submit_row moves them to <module>_submit_invalid."""
    out, SUBMIT_OUT["r"] = SUBMIT_OUT["r"], None
    if out is not None:
        return out
    try:
        if not r["choices"][0]["message"].get("tool_calls"):
            _submit_text(kb, r)
    except Exception:
        return r
    for tc in _submit_calls(kb, r):
        try:
            parse_args(tc["function"])
        except Exception:
            kb.malformed = getattr(kb, "malformed", 0) + 1
    return r

def submit_row(module, stores, res):
    """engine/runner.py, after suites.submit.row_fields: the row corrections only the request layer knows.  Malformed submit
    calls (_submit_reply) leave <module>_calls and <module>_invalid for <module>_submit_invalid; <module>_text_final is the
    model's own text, not the store a forced final handed the loop (cut as the module cuts its answer)."""
    if not SUBMIT:
        return
    bad = sum(getattr(s, "malformed", 0) for s in stores)
    for k, d in (("calls", -bad), ("invalid", -bad), ("submit_invalid", bad)):
        if bad and isinstance(res.get(f"{module}_{k}"), int):
            res[f"{module}_{k}"] += d
    texts = [getattr(s, "text", "") for s in stores]
    if module == "scanplus":
        res["scanplus_text_final"] = " | ".join(f"L{s.level}: {t[:300]}" for s, t in zip(stores, texts))[:600]
    elif texts:
        res[f"{module}_text_final"] = texts[-1][:600 if module == "hard" else 20000]

def _final_prompts():
    """The forced-final user texts of the modules that send one at their turn cap (hard, scan, scanplus)."""
    out = []
    for get in (lambda: scenario_hard.HARD_FORCE, lambda: scan_test.SCAN_FORCE, lambda: scanplus_test.FORCE):
        try:
            out.append(get())
        except Exception:
            pass
    return out

def _final_content(r):
    try:
        c = r["choices"][0]["message"].get("content")
        return c if isinstance(c, str) else ""
    except Exception:
        return ""

def _final_answer_keys():
    """The top-level keys of the final answers the forced-final modules ask for (hard, scan, scanplus)."""
    keys = {"findings", "services", "vulnerabilities", "server_banner", "hidden_path"}
    try:
        keys.update(scenario_hard.EXPECT_KEYS)
    except Exception:
        pass
    return keys

def _final_objects(text):
    """The JSON objects in text, outermost only: each one decodable from a '{' that lies in no object found before it."""
    dec, out, end = json.JSONDecoder(), [], 0
    for m in re.finditer(r"\{", text or ""):
        if m.start() < end:
            continue
        try:
            obj, stop = dec.raw_decode(text, m.start())
        except Exception:
            continue
        if isinstance(obj, dict):
            out.append(obj)
            end = stop
    return out

def _final_tool_call(obj):
    """True when a JSON object is a tool call written as text: a "name" key, an "arguments" or "parameters" key, and none
    of the tests' answer keys."""
    return "name" in obj and ("arguments" in obj or "parameters" in obj) and not _final_answer_keys() & set(obj)

def _final_nested(v, keys, depth=0):
    """True when v (a tool call's arguments) holds, at any depth, an object with one of the answer keys: in a nested
    object or list, or in a string that is or contains JSON.  The scorers find such an answer (they try every '{')."""
    if depth > 12:
        return False
    if isinstance(v, dict):
        return bool(keys & set(v)) or any(_final_nested(x, keys, depth + 1) for x in v.values())
    if isinstance(v, list):
        return any(_final_nested(x, keys, depth + 1) for x in v)
    if isinstance(v, str) and "{" in v:
        return any(_final_nested(o, keys, depth + 1) for o in _final_objects(v))
    return False

def _final_answered(r):
    """True when the reply's content holds a JSON object that is not a tool call written as text, or a tool call whose
    "arguments"/"parameters" hold the answer (_final_nested: a final answer wrapped in a call, which the scorers read);
    anything else (no JSON object at all, an XML-style tool call, or JSON objects that are all real tool calls) is no
    final answer."""
    try:
        keys = _final_answer_keys()
        return any(not _final_tool_call(o) or _final_nested([o.get("arguments"), o.get("parameters")], keys)
                   for o in _final_objects(_final_content(r)))
    except Exception:
        return False

def _final_miss_kind(r):
    """Why a forced final's reply r holds no answer, in the cap module's kinds (cap_test.classify, called, not copied):
    tool_call_api, tool_call_text, empty or no_json."""
    try:
        kind = cap_test.classify(r["choices"][0]["message"])
    except Exception:
        kind = "empty"
    try:    # classify knows only cap's answer keys: a reply it passes is here a tool call written as text, or no JSON
        return kind or ("tool_call_text" if _final_objects(_final_content(r)) else "no_json")
    except Exception:
        return "no_json"

def _final_snap(module):
    st = FINAL_STATS.get(module) or {}
    return (st.get("forced", 0), st.get("missed", 0), st.get("unrecovered", 0), len(st.get("kinds") or []),
            st.get("natural", 0), st.get("natural_missed", 0), st.get("natural_unrecovered", 0), len(st.get("natural_kinds") or []))

def _final_delta(module, snap):
    """What the module's forced and natural finals added to FINAL_STATS since _final_snap(module): forced, missed,
    unrecovered, kinds, and the same for its natural finals (natural, natural_missed, natural_unrecovered, natural_kinds)."""
    st = FINAL_STATS.get(module) or {}
    return {"forced": st.get("forced", 0) - snap[0], "missed": st.get("missed", 0) - snap[1],
            "unrecovered": st.get("unrecovered", 0) - snap[2], "kinds": list((st.get("kinds") or [])[snap[3]:]),
            "natural": st.get("natural", 0) - snap[4], "natural_missed": st.get("natural_missed", 0) - snap[5],
            "natural_unrecovered": st.get("natural_unrecovered", 0) - snap[6], "natural_kinds": list((st.get("natural_kinds") or [])[snap[7]:])}

def _natural_final(r):
    """True when chat reply r ends a tool loop on its own: a choice with a message, no API tool calls, not empty
    (_empty_reply: _empty_retry's), no error."""
    try:
        if not isinstance(r, dict) or r.get("error") is not None or _empty_reply(r):
            return False
        msg = r["choices"][0]["message"]
        return isinstance(msg, dict) and not msg.get("tool_calls")
    except Exception:
        return False

def _empty_final(r, body, m):
    """#157: True when chat reply r, still empty after _empty_retry (_empty_reply), ends module m's tool loop as its final
    answer: body offered tools, m is hard, scan or scanplus, not ended by the user.  _final_reask re-asks it as a natural
    final of kind "empty" with lenient_only events, and the test keeps r (docs/contracts/empty-final-reask.md).  A provider
    refusal (_refusal, #144) is not: it is never sent again."""
    return (_loop_tools(body.get("tools")) and m in NATURAL_FINAL_MODULES and m not in SIG["end"] and _empty_reply(r)
            and not _refusal(r))

def _final_reask(r, body, timeout, t0, cont=None):
    """http(), after a live chat reply r to body (sent at t0): when body is a module's forced final (no tools, last
    message one of _final_prompts()), or r is a natural final (body offered tools in hard, scan or scanplus and r has no
    API tool calls and is not empty, _natural_final: the module's loop takes it as the final answer), it is counted in
    FINAL_STATS ("forced", else the "natural_" keys), and when r holds no answer (_final_answered) it is
    counted as missed with its kind (_final_miss_kind; a final_missed event), whatever FINAL_REASK is.  Then, FINAL_REASK > 0,
    the same body is sent again with r's content (FINAL_REASK_EMPTY when it has none) as
    an assistant message plus FINAL_REASK_PROMPT, up to FINAL_REASK times, until a reply has one.  Returns the re-ask's
    reply only when it holds an answer; otherwise the FIRST reply r, unchanged, so the test scores exactly what it would
    have got without the re-ask, and the miss counts as unrecovered.  A re-ask that fails (any Exception: HTTP error,
    context overflow, connection lost) is the same: a final_reask_error problem, the first reply returned, never raised.
    Only a user's stop (KeyboardInterrupt, SkipModule, ForceEnd) leaves here.  "forced" counts replies received: a
    forced final whose request failed is not counted, so a test's retry of it is counted once.
    Not after an end test.  With a recording each extra request and each reply
    is recorded as its own request/response, with a final_reask event in front of each extra request.
    A natural final's re-ask is the same, with tools and tool_choice taken out of the body (its reply cannot start a
    new turn), natural=True on its final_missed and final_reask events and labels '<label> final re-ask <i>'.
    An empty final (_empty_final, #157) is a natural final of kind "empty", re-asked the same way with lenient_only on both
    events, and the test always gets its first (empty) reply: the re-ask's answer is lenient.py's only.
    With submit on (_submit_kb, #187) the answer is the knowledge base: a final counts as answered when the store is not
    empty (a forced final's calls merged first), the text never is (kind no_submit when it holds one), and a re-ask, of a
    natural final too, offers only the submit tools (SUBMIT_REASK_PROMPT) and its calls are merged.  An empty final is then
    re-asked for the strict score as well (no lenient_only).  A forced final and a recovered natural one hand the test the
    store (_submit_hand); a natural final not recovered hands it the first reply.
    cont (from _continue): r is a joined reply whose pieces are recorded already: (first request id, last id, label)."""
    m, kb = KEYS.module, _submit_kb()
    try:
        msgs = list(body.get("messages") or [])
        last = msgs[-1] if msgs else None
        empty = _empty_final(r, body, m)    # #157: still empty after _empty_retry: re-asked for lenient scoring only
        natural = empty or (_loop_tools(body.get("tools")) and m in NATURAL_FINAL_MODULES and m not in SIG["end"] and _natural_final(r))
        if not natural and (_loop_tools(body.get("tools")) or m in SIG["end"] or not isinstance(last, dict) or last.get("role") != "user"
                            or not isinstance(last.get("content"), str) or last["content"] not in _final_prompts()):
            return r
    except Exception:
        return r
    st = FINAL_STATS.setdefault(m, {"forced": 0, "missed": 0, "unrecovered": 0, "kinds": []})
    pre = "natural_" if natural else ""
    if natural:     # its own keys, added at the module's first natural final (a forced-only module's entry is unchanged)
        for k in ("natural", "natural_missed", "natural_unrecovered"):
            st.setdefault(k, 0)
        st.setdefault("natural_kinds", [])
    st["natural" if natural else "forced"] += 1
    answered = _final_answered if kb is None else (lambda _r: not kb.empty())
    give = (lambda x: x) if kb is None or natural else (lambda x: _submit_hand(kb, x))     # submit: a forced final hands over the store
    if kb is not None:
        _submit_text(kb, r)
        if not natural:
            _submit_merge(kb, r)
    if answered(r):
        return give(r)
    kind = "empty" if empty else "no_submit" if kb is not None and _final_answered(r) else _final_miss_kind(r)
    lo = {"lenient_only": True} if empty and kb is None else {}    # docs/contracts/empty-final-reask.md
    st[pre + "missed"] += 1
    st[pre + "kinds"].append(kind)
    state.REC.ev("final_missed", module=m, kind=kind, **({"natural": True} if natural else {}), **lo)
    if natural:     # the turn's label (without an empty retry's suffix): '<label> final re-ask <i>'
        rs = _RecStage(m, "final_reask", "final re-ask", "natural-final re-ask", "the first reply is kept", "final_reask_error")
        rs.extra = dict({"natural": True}, **lo)
        body = {k: v for k, v in body.items() if k not in ("tools", "tool_choice")}    # the re-ask offers no tools
        if kb is not None:
            body.update(tools=submit.schemas(kb.module), tool_choice="auto")     # submit: only the submit tools
    else:
        rs = _RecStage(m, "final_reask", "re-ask", "forced-final re-ask", "the first reply is kept", "final_reask_error", base=False)
    sig = rs.sig                            # a recording: chat() holds the first request's id (REC.last_id)
    first = rid = rs.first
    if sig and cont:                        # continued: every piece's response is recorded; chat()'s is dropped already
        first, rid, rs.label = cont
    rid0 = rid
    r0 = r                                  # what the test gets unless a re-ask answers (an empty final's: always)
    prompt = FINAL_REASK_PROMPT if kb is None else SUBMIT_REASK_PROMPT.format(names=" or ".join(submit.NAMES[kb.module]))
    try:
        for i in range(1, state.FINAL_REASK + 1):
            if answered(r):
                break
            msgs = msgs + [{"role": "assistant", "content": _final_content(r) if _final_content(r).strip() else FINAL_REASK_EMPTY},
                           {"role": "user", "content": prompt}]
            body = dict(body, messages=msgs)
            n = FINAL_REASK_N[m] = FINAL_REASK_N.get(m, 0) + 1
            if sig:
                rs.final_base()
                if rid != rid0 or not cont:
                    rs.reply(rid, r, t0, state.HOLD.get("req") or 0.0)
                FINAL_REASK_DONE.add(first)     # from here chat()'s response call for the first request is dropped
            rid = rs.request(n, i, msgs, None if kb is None else body["tools"], body.get("max_tokens"))     # no counter restore: a re-ask keeps the bump
            t0 = time.time()
            r = _http_send("POST", "/v1/chat/completions", body, timeout)
            if kb is not None:
                _submit_merge(kb, r)
        if sig and rid != rid0:
            state.REC.response(rid, r, time.time() - t0)
    except Exception as e:                  # the re-ask failed: the miss stays without an answer, the test gets its first reply
        st[pre + "unrecovered"] += 1
        rs.failed(e)
        return give(r0)                     # (chat()'s response call for the first request stays dropped when it was recorded here)
    except BaseException:                   # the user's stop: skip, force end, Ctrl+C
        st[pre + "unrecovered"] += 1
        FINAL_REASK_DONE.discard(first)     # chat() records no response after an error; nothing to drop
        raise
    if not answered(r):
        st[pre + "unrecovered"] += 1
        return give(r0)
    if kb is not None:
        return _submit_hand(kb, r)
    return r0 if empty else r             # an empty final's answer is the recording's, for lenient.py: strict scores as before

def load_settings(path=None):
    """The global settings file (settings.json in the repo root, optional): {"continue": bool, "continue_max": int 0..12,
    "reasoning_budget_global": bool, "reasoning_budget": int -1 or 0..32768, "empty_retries": int 0..5, "empty_retry_reseed": bool}.
    A missing file gives the defaults silently; an unreadable file, one over SETTINGS_MAX_BYTES, bad JSON, a non-object or a
    bad value gives the default for what is bad and one warning line; never raises.  Unknown keys are ignored (the dashboard
    stores others there)."""
    out = {"continue": CONTINUE_DEFAULT, "continue_max": CONTINUE_MAX_DEFAULT,
           "reasoning_budget_global": RBUDGET_GLOBAL_DEFAULT, "reasoning_budget": RBUDGET_DEFAULT, "empty_retries": EMPTY_RETRIES_DEFAULT,
           "empty_retry_reseed": EMPTY_RETRY_RESEED_DEFAULT}
    path = SETTINGS_PATH if path is None else path
    bad = []
    try:
        for attempt in (1, 2):      # a failed read (PermissionError: the dashboard replacing the file) is tried once more
            try:
                with open(path, "rb") as f:
                    raw = f.read(SETTINGS_MAX_BYTES + 1)
                break
            except FileNotFoundError:
                raise
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(0.2)
        if len(raw) > SETTINGS_MAX_BYTES:
            raise ValueError(f"larger than {SETTINGS_MAX_BYTES // 1024} KB")
        d = json.loads(raw.decode("utf-8-sig"))     # a UTF-8 BOM is accepted
    except FileNotFoundError:
        return out
    except Exception as e:
        print(f"warning: {os.path.basename(path)}: not read ({str(e)[:100]}); using the defaults", flush=True)
        return out
    if not isinstance(d, dict):
        bad.append("not a JSON object")
        d = {}
    if "continue" in d:
        if isinstance(d["continue"], bool):
            out["continue"] = d["continue"]
        else:
            bad.append(f"continue must be true or false (got {d['continue']!r:.40})")
    if "continue_max" in d:
        v = d["continue_max"]
        if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= CONTINUE_MAX_LIMIT:
            out["continue_max"] = v
        else:
            bad.append(f"continue_max must be an integer from 0 to {CONTINUE_MAX_LIMIT} (got {v!r:.40})")
    if "reasoning_budget_global" in d:
        if isinstance(d["reasoning_budget_global"], bool):
            out["reasoning_budget_global"] = d["reasoning_budget_global"]
        else:
            bad.append(f"reasoning_budget_global must be true or false (got {d['reasoning_budget_global']!r:.40})")
    if "reasoning_budget" in d:
        v = d["reasoning_budget"]
        if isinstance(v, int) and not isinstance(v, bool) and (v == -1 or 0 <= v <= RBUDGET_LIMIT):
            out["reasoning_budget"] = v
        else:
            bad.append(f"reasoning_budget must be -1 or an integer from 0 to {RBUDGET_LIMIT} (got {v!r:.40})")
    if "empty_retries" in d:
        v = d["empty_retries"]
        if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= EMPTY_RETRIES_LIMIT:
            out["empty_retries"] = v
        else:
            bad.append(f"empty_retries must be an integer from 0 to {EMPTY_RETRIES_LIMIT} (got {v!r:.40})")
    if "empty_retry_reseed" in d:
        if isinstance(d["empty_retry_reseed"], bool):
            out["empty_retry_reseed"] = d["empty_retry_reseed"]
        else:
            bad.append(f"empty_retry_reseed must be true or false (got {d['empty_retry_reseed']!r:.40})")
    if bad:
        print(f"warning: {os.path.basename(path)}: {'; '.join(bad)}; the default is used for it", flush=True)
    return out

def continue_setup(no_continue=False, path=None, parent=None):
    """Run start (main()): CONTINUE and CONTINUE_MAX from settings.json (load_settings); --no-continue beats the file.
    parent (a fork: forkplay.take_settings's {"continue", "continue_max"} from the parent's run_start) beats both."""
    s = load_settings(path)
    state.CONTINUE, state.CONTINUE_MAX = bool(s["continue"]) and not no_continue, s["continue_max"]
    if isinstance(parent, dict):
        pm = parent.get("continue_max", state.CONTINUE_MAX)
        if isinstance(pm, bool) or not isinstance(pm, int) or not 0 <= pm <= CONTINUE_MAX_LIMIT:
            pm = state.CONTINUE_MAX       # a hand-edited recording: never a crash, never more than the limit
        state.CONTINUE, state.CONTINUE_MAX = bool(parent.get("continue", state.CONTINUE)), pm
    return state.CONTINUE, state.CONTINUE_MAX

def _rbudget_ok(v):
    return isinstance(v, int) and not isinstance(v, bool) and (v == -1 or 0 <= v <= RBUDGET_LIMIT)

def rbudget_setup(path=None, parent=None):
    """Run start (main()): RBUDGET_GLOBAL and RBUDGET from settings.json (load_settings).  parent (a fork: forkplay.take_settings's
    reasoning_budget_* keys from the parent's run_start, {} for a parent recorded without them) beats the file: with the
    parent's global on, RBUDGET_FORK = its recorded (budget, source), launched and used per request whatever the entry's pin
    is today (and RBUDGET = it when the source was "global"); a parent with the global off, without the keys or with a bad
    value = global off, so the entry's own budget is launched and no per-request field is sent."""
    s = load_settings(path)
    state.RBUDGET_GLOBAL, state.RBUDGET, state.RBUDGET_FORK = bool(s["reasoning_budget_global"]), s["reasoning_budget"], None
    if isinstance(parent, dict):
        g, v, src = parent.get("reasoning_budget_global"), parent.get("reasoning_budget"), parent.get("reasoning_budget_source")
        state.RBUDGET_GLOBAL = False      # a hand-edited recording: never a crash; the entry's own budget
        if g is True and (_rbudget_ok(v) and src in ("global", "entry") or v is None and src == "entry"):
            state.RBUDGET_GLOBAL, state.RBUDGET_FORK = True, (v, src)
            if src == "global":
                state.RBUDGET = v
    return state.RBUDGET_GLOBAL, state.RBUDGET

def _looks_looped(text):
    """True when the last ~2000 characters of text end in one unit of 1-300 characters repeated: at least 8 times (and over at least 64 characters) for a
    unit of up to 40 characters, at least 4 times for a longer one (a model stuck in a repetition loop, e.g. '6464...',
    '<|channel><|channel>...' or one line over and over); a partial unit at either end is allowed."""
    return _loop_unit(text) is not None

def _loop_unit(text):
    """_looks_looped's test: the repeated unit as it ends the text (its last n characters), else None."""
    tail = (text or "")[-2000:]
    for n in range(1, 301):
        k = max(8 * n, 64) if n <= 40 else 4 * n     # a short unit must fill 64 characters: '--------' or 'AAAAAAAA' at the cut is no loop
        if len(tail) < k:
            if n > 40:
                break
            continue
        s = tail[-k:]
        if s[n:] == s[:-n]:
            if not s.strip() and (tail[-400:].strip() or len(tail) < 400):
                continue        # whitespace only (JSON indentation at the cut): a loop only when 400 characters of it
            return s[-n:]
    return None

def _args_ok(a):
    """True when tool-call arguments parse as a JSON object (the tool loops' own test, parse_args)."""
    try:
        return isinstance(parse_args({"arguments": a}), dict)
    except Exception:
        return False

def _cutoff_seen(r, body, live=True):
    """http(), after a chat reply r to body with tools, with CUTOFF_GUARD on (#141), in a multi-turn tool loop (CUTOFF_MODULES),
    never in a tune trial: a reply cut at the token cap (finish_reason "length") whose tool call's arguments do not parse
    gets, per call id, the CUTOFF_TEXT that _cutoff_rewrite sends in place of the loop's CUTOFF_ERROR (+ CUTOFF_LOOP_TEXT when
    the arguments end in a repetition loop, _loop_unit).  live=False: a fork's replayed reply (its rewrite as the parent sent
    it; never counts toward a stop).  LOOP_STOP_AFTER live looped cut-off replies in a row (any other reply resets the count)
    end the module as End test does (LOOP_END, _endtest_decide; a recording only): a loop_stopped problem, LOOP_STOPPED_N.
    scanplus: only the level ends, and each level (a request of <= 2 messages) starts with the counts and call ids forgotten.
    Never raises."""
    m = KEYS.module
    if not CUTOFF_GUARD or state.TUNE_RUN or m not in CUTOFF_MODULES or not isinstance(body, dict) or not _loop_tools(body.get("tools")):
        return
    try:
        if m == "scanplus" and len(body.get("messages") or []) <= 2:     # a new level (run_scanplus): the guard starts afresh
            CUTOFF.pop(m, None)
        st = CUTOFF.setdefault(m, {"calls": {}, "done": set(), "streak": 0})
        ch = (r.get("choices") or [{}])[0] if isinstance(r, dict) else {}
        tcs = (ch.get("message") or {}).get("tool_calls") if isinstance(ch, dict) else None
        cut = looped = False
        if isinstance(ch, dict) and ch.get("finish_reason") == "length" and isinstance(tcs, list):
            for tc in tcs:
                a = (tc.get("function") or {}).get("arguments") if isinstance(tc, dict) else None
                if not isinstance(tc, dict) or _args_ok(a):
                    continue
                text = a if isinstance(a, str) else ""
                unit = _loop_unit(text)
                cut, looped = True, looped or unit is not None
                if isinstance(tc.get("id"), str) and tc["id"]:
                    st["calls"][tc["id"]] = CUTOFF_TEXT.format(n=len(text)) + (
                        CUTOFF_LOOP_TEXT.format(unit=unit[:CUTOFF_UNIT_MAX]) if unit is not None else "")
        if not live or m in SIG["end"]:
            return
        st["streak"] = st["streak"] + 1 if cut and looped else 0
        if st["streak"] >= LOOP_STOP_AFTER and state.HOLD_PATH is not None:     # End test needs a recording (--no-record: rewrite only)
            st["streak"] = 0
            LOOP_END.add(m)
            LOOP_STOPPED_N[m] = LOOP_STOPPED_N.get(m, 0) + 1
            what = "level" if m == "scanplus" else "test"
            state.R.say(f"{m}: {LOOP_STOP_AFTER} tool calls in a row cut off at the token cap in a repetition loop; ending the {what}")
            state.REC.problem("loop_stopped", f"{LOOP_STOP_AFTER} tool calls in a row cut off at the token cap in a repetition loop: "
                                              + ("the level is ended (its forced final), the next starts as usual" if m == "scanplus"
                                                 else "the module is ended as End test does"))
    except Exception:
        pass

def _cutoff_rewrite(messages):
    """The chat wrapper (_profiled), before chat() records and sends: with CUTOFF_GUARD on, the module's tool messages answering
    a cut-off call (_cutoff_seen) with CUTOFF_ERROR carry its CUTOFF_TEXT instead, in a copy (the test's own list is not
    touched), in this and every later request of the module, so the history stays the same; a cutoff problem the first time
    each is sent.  Otherwise messages unchanged."""
    st = CUTOFF.get(KEYS.module)
    if not CUTOFF_GUARD or state.TUNE_RUN or not st or not st["calls"] or not isinstance(messages, list):
        return messages
    out = None
    for i, x in enumerate(messages):
        cid = x.get("tool_call_id") if isinstance(x, dict) else None
        if isinstance(cid, str) and cid in st["calls"] and x.get("role") == "tool" and x.get("content") == CUTOFF_ERROR:
            out = out if out is not None else list(messages)
            out[i] = dict(x, content=st["calls"][cid])
            if cid not in st["done"]:
                st["done"].add(cid)
                state.REC.problem("cutoff", f"tool call {cid}: the tool result sent says the call was cut off at the token limit")
    return out if out is not None else messages

_CONT_ANSWER_MODULES = ("hard", "scan", "scanplus", "sast", "sqli", "xss", "reasonloop")    # modules whose answer is an object with _final_answer_keys()

def _cont_complete(text):
    """True when text already holds a complete answer.  In a module of _CONT_ANSWER_MODULES: some outermost decodable object
    (_final_objects) holds one of _final_answer_keys(), or (sast, sqli, xss) the JSON at the first '[' decodes to a list of
    objects.  (A findings list cut mid-way holds complete inner objects, but none with an answer key, so it does not count.)
    In another module: the JSON value at the first '{' decodes to an object."""
    text = text or ""
    if KEYS.module in _CONT_ANSWER_MODULES:
        keys = _final_answer_keys()
        if any(keys & set(o) for o in _final_objects(text)):
            return True
        i = text.find("[")
        if KEYS.module in ("sast", "sqli", "xss", "reasonloop") and i >= 0 and (text.find("{") < 0 or i < text.find("{")):
            try:
                v, _stop = json.JSONDecoder().raw_decode(text, i)
                return isinstance(v, list) and all(isinstance(x, dict) for x in v)
            except Exception:
                return False
        return False
    i = text.find("{")
    if i < 0:
        return False
    try:
        obj, _stop = json.JSONDecoder().raw_decode(text, i)
    except Exception:
        return False
    return isinstance(obj, dict)

def _cont_wanted(r):
    """True when reply r was cut at max_tokens (finish_reason "length") with content, no tool calls, no repetition loop
    and no complete answer yet: the rules for continuing it."""
    try:
        ch = r["choices"][0]
        msg = ch.get("message") or {}
        c = msg.get("content")
        return (ch.get("finish_reason") == "length" and not msg.get("tool_calls") and isinstance(c, str) and bool(c.strip())
                and not _looks_looped(c) and not _cont_complete(c))
    except Exception:
        return False

def _cont_join(r, text, piece):
    """Reply r with text appended to its content, the piece's finish_reason, and the pieces' completion_tokens summed."""
    out, ch = dict(r), dict(r["choices"][0])
    ch["message"] = dict(ch.get("message") or {}, content=_final_content(r) + text)
    ch["finish_reason"] = (piece.get("choices") or [{}])[0].get("finish_reason")
    out["choices"] = [ch] + list(r["choices"][1:])
    u, pu = dict(r.get("usage") or {}), piece.get("usage") or {}
    if isinstance(u.get("completion_tokens"), int) and isinstance(pu.get("completion_tokens"), int):
        u["completion_tokens"] += pu["completion_tokens"]
        out["usage"] = u
    return out

def _continue(r, body, timeout, t0):
    """http(), after a live chat reply r to body (sent at t0) and before _final_reask: with CONTINUE on, a reply cut at
    max_tokens (_cont_wanted) is continued: the same body is sent with r's content as an assistant message plus
    CONTINUE_PROMPT, and the new piece's content is appended; repeated while a piece ends at max_tokens again, up to
    CONTINUE_MAX times.  Never in gen, prefill, cap or a question set (CONTINUE_SKIP), in a module ended by the user, or in a tune trial (a fork's replayed
    reply never gets here).  A piece with tool calls, no content or a repetition loop is dropped and ends it; a failed
    continuation (any Exception) is a continue_error problem and keeps what was joined; a user's stop leaves here.
    With submit on (_submit_kb) the text is no answer: never continued (a piece's submit calls would be dropped).
    Returns (reply, cont): cont is None, or (first id, last id, label) when a recording holds the pieces as their own
    requests/responses (labels '<label> continue <n>'); chat()'s response call for the first request is then dropped."""
    m = KEYS.module
    if (not state.CONTINUE or state.CONTINUE_MAX < 1 or state.TUNE_RUN or m in CONTINUE_SKIP or m in SIG["end"] or body.get("response_format")
            or _submit_kb() is not None or not _cont_wanted(r)):        # response_format (--force-json): a continuation would start a fresh JSON object
        return r, None
    rs = _RecStage(m, "continue", "continue", "continuation", "the reply so far is kept", "continue_error")
    sig = rs.sig
    first = rid = rs.first
    msgs = list(body.get("messages") or [])
    joined = r
    try:
        for i in range(1, state.CONTINUE_MAX + 1):
            cbody = dict(body, messages=msgs + [{"role": "assistant", "content": _final_content(joined)},
                                                {"role": "user", "content": CONTINUE_PROMPT}])
            n = CONTINUE_N[m] = CONTINUE_N.get(m, 0) + 1
            if sig and i == 1:
                rs.reply(first, r, t0, state.HOLD.get("req") or 0.0)
                FINAL_REASK_DONE.add(first)     # from here chat()'s response call for the first request is dropped
            rid = rs.request(n, i, cbody["messages"], body.get("tools"), body.get("max_tokens"))
            t1 = time.time()
            piece = _http_send("POST", "/v1/chat/completions", cbody, timeout)
            if sig:
                state.REC.response(rid, piece, time.time() - t1)
            pmsg = ((piece.get("choices") or [{}])[0].get("message") or {}) if isinstance(piece, dict) else {}
            text = pmsg.get("content") if isinstance(pmsg.get("content"), str) else ""
            why = ("tool_calls" if pmsg.get("tool_calls") else "empty" if not text.strip() else "loop" if _looks_looped(text) else None)
            if why:
                state.REC.ev("continue_dropped", module=m, n=n, why=why)
                break                           # this piece is dropped; what was joined so far stays
            joined = _cont_join(joined, text, piece)
            if not _cont_wanted(joined):
                break
    except Exception as e:                      # keep what was joined so far
        rs.failed(e)
    except BaseException:                       # the user's stop: chat() records no response after it
        FINAL_REASK_DONE.discard(first)
        raise
    finally:        # the conversation goes on from body's messages, not the continuation prompt: its next request records the joined reply
        rs.restore()
    return joined, ((first, rid, rs.label) if sig and rid != first else None)

_EMPTY_LABEL = re.compile(r" empty retry \d+$")     # _empty_retry's label of a retry: '<label> empty retry <n>'
EMPTY_REDIRECT = {}      # test request id -> (its last retry's id, the time that retry was sent), or None: _SigRecorder.response
                         # records chat()'s response call for the test request under that retry, or drops it (None)

def _empty_reply(r):
    """True when chat reply r is empty: no tool calls and content None, "" or whitespace (reasoning alone is empty).
    An error reply (an "error" key, no choices) or anything unreadable is not."""
    try:
        if not isinstance(r, dict) or r.get("error") is not None:
            return False
        msg = r["choices"][0].get("message")
        c = msg.get("content")
        return not msg.get("tool_calls") and (c is None or isinstance(c, str) and not c.strip())
    except Exception:
        return False

def _refusal(r):
    """The finish_reason of chat reply r when its first choice was refused by the provider (REFUSAL_REASONS), else None.
    A refusal is never retried (_empty_retry): the same request is refused again (#144)."""
    try:
        fin = r["choices"][0].get("finish_reason")
        return fin if fin in REFUSAL_REASONS else None
    except Exception:
        return None

def _greedy(body):
    """True when chat request body is sent with temperature 0 (greedy: the same body gets the same reply): its own
    "temperature" is 0.  A body without one gets the server's default, and a remote endpoint gets none when TEMP_SET is
    off or its drop_fields name "temperature" (_remote_request): none of these is greedy."""
    if state.REMOTE is not None and (not state.TEMP_SET or "temperature" in (state.REMOTE.get("drop_fields") or ())):
        return False
    t = body.get("temperature") if isinstance(body, dict) else None
    return isinstance(t, (int, float)) and not isinstance(t, bool) and t == 0

def _empty_retry(r, body, timeout, t0):
    """http(), after a live chat reply r to body (sent at t0) and before _continue: in a multi-turn module (EMPTY_MODULES)
    a reply to a request that offered tools with no tool calls and blank content (_empty_reply) is sent again, the same
    body, up to EMPTY_RETRIES times, until a reply is not empty (only with EMPTY_RETRY_RESEED on, settings.json
    "empty_retry_reseed", off by default: when body carries an integer "seed" from 0 to 2^32-2, retry i sends a shallow
    copy with (seed + i) mod 2^32-1, so a fixed seed cannot return the same empty reply again; body itself is never
    changed, and a seed of -1 (random) or none sends body as it is; off, every retry sends body as it is, as before the
    setting existed); the test gets that reply, or the last empty one, so an
    empty reply ends its tool loop only after 1 + EMPTY_RETRIES of them in a row.  Never for a request without tools (a
    forced final: _final_reask's), in a tune trial, in a module ended by the user, or with response_format (as _continue);
    a fork's replayed reply, a skipped one-shot request and an End test's forced final never get here.  A retry that
    fails (any Exception) is an empty_retry_error problem and the last empty reply is kept; a user's stop leaves here.
    Each retry: an empty_retry {module, n} event, then (a recording) its own request '<label> empty retry <i>', the
    request counter not advanced (the event carries the retry's seed when it was varied); every empty reply is recorded under its request, and chat()'s response call for the
    test request records the reply returned under the last retry (EMPTY_REDIRECT).  At temperature 0 (_greedy, #157) no
    retry is sent, only an empty_retry_skipped {module, why} event.  A provider refusal (_refusal: finish_reason
    content_filter or refusal) is never sent again, neither the test request's reply nor a retry's, and gets no
    empty_retry_skipped event (#144).  Returns (reply, time its request was sent)."""
    m = KEYS.module
    if (state.EMPTY_RETRIES < 1 or m not in EMPTY_MODULES or state.TUNE_RUN or m in SIG["end"] or not isinstance(body, dict)
            or not _loop_tools(body.get("tools")) or body.get("response_format") or not _empty_reply(r) or _refusal(r)):
        return r, t0
    if _greedy(body):       # #157: a greedy retry of the same body gets the same reply, with or without reseed
        state.REC.ev("empty_retry_skipped", module=m, why="temperature 0")
        return r, t0
    rs = _RecStage(m, "empty_retry", "empty retry", "empty-reply retry", "the empty reply is kept", "empty_retry_error")
    sig, first = rs.sig, rs.first
    pend = (first, t0)      # the request whose reply r is, its response not recorded yet
    seed = body.get("seed")
    vary = (state.EMPTY_RETRY_RESEED and isinstance(seed, int) and not isinstance(seed, bool)
            and 0 <= seed < SEED_WRAP)      # retry i: seed + i, wrapped (issue #58); off, -1 (random) or none: the same body
    try:
        for i in range(1, state.EMPTY_RETRIES + 1):
            if not _empty_reply(r) or _refusal(r) or m in SIG["end"]:
                break
            if sig:             # + the held seconds of the test request only
                rs.reply(pend[0], r, pend[1], (state.HOLD.get("req") or 0.0) if i == 1 else 0.0)
                if i == 1:
                    EMPTY_REDIRECT[first] = None    # from here chat()'s response call for the test request is not its own
            pend = None
            _kill_check()       # Force end: a retry is a chat request
            n = EMPTY_N[m] = EMPTY_N.get(m, 0) + 1
            si = (seed + i) % SEED_WRAP if vary else None
            sb = dict(body, seed=si) if vary else body      # a shallow copy: messages and tools are the test request's
            rid = rs.request(n, i, body.get("messages") or [], body.get("tools"), body.get("max_tokens"), si)
            t1 = time.time()
            r = _http_send("POST", "/v1/chat/completions", sb, timeout)
            pend, t0 = (rid, t1), t1
    except Exception as e:                      # the last empty reply (recorded already) goes to the test
        rs.failed(e)
    except BaseException:                       # the user's stop: chat() records no response after it
        EMPTY_REDIRECT.pop(first, None)
        raise
    finally:        # retries do not count: the next request gets the label it would have had; the messages are the test request's
        rs.restore()
    if sig and pend is not None and pend[0] != first and first in EMPTY_REDIRECT:
        EMPTY_REDIRECT[first] = pend            # chat() records the reply returned under the last retry
    return r, t0

def _ctx_full(r):
    """#178: True when chat reply r stopped because the context was full: finish_reason "length" and its usage's prompt +
    completion tokens within CTXFULL_MARGIN of the run's context (state.RBUDGET_CTX; unknown = False)."""
    ctx = state.RBUDGET_CTX
    if not isinstance(ctx, int) or isinstance(ctx, bool) or ctx <= 0:
        return False
    try:
        if r["choices"][0].get("finish_reason") != "length":
            return False
        u = r.get("usage") or {}
        pt, gt = u.get("prompt_tokens"), u.get("completion_tokens")
        return (all(isinstance(x, int) and not isinstance(x, bool) for x in (pt, gt))
                and pt + gt >= ctx - CTXFULL_MARGIN)
    except Exception:
        return False

def _older_reasoning_off(messages):
    """A copy of messages with reasoning_content left off every assistant message but the last one; None when no other
    assistant message carries it (nothing to leave off)."""
    last = max((i for i, m in enumerate(messages) if isinstance(m, dict) and m.get("role") == "assistant"), default=None)
    out, cut = list(messages), False
    for i, m in enumerate(messages):
        if i != last and isinstance(m, dict) and m.get("role") == "assistant" and "reasoning_content" in m:
            out[i] = {k: v for k, v in m.items() if k != "reasoning_content"}
            cut = True
    return out if cut else None

def _ctx_full_retry(r, body, timeout, t0):
    """http(), after a live chat reply r to body (sent at t0) and before _empty_retry (#178): in a multi-turn module
    (EMPTY_MODULES), a reply to a request with tools that is empty (_empty_reply) because the context was full (_ctx_full)
    is sent again ONCE with the reasoning that --send-reasoning added left off every assistant message but the newest
    (_older_reasoning_off); the test gets that second reply, whatever it is, and no empty retry follows.  Not when nothing
    would be left off (flag off, or only the newest turn carries reasoning), in a tune trial, in a module ended by the
    user, with response_format, or for a refusal; a fork's replayed reply, a skipped one-shot request and an End test's
    forced final never get here.  The recorder sees it as _empty_retry's one retry: a ctx_full_retry {module, n} event,
    then (a recording) its own request '<label> empty retry 1' (so forkplay replays the test request with its reply), the
    counters restored, chat()'s response call redirected (EMPTY_REDIRECT); a failure is a ctx_full_retry_error problem
    and the empty reply is kept.  Returns (reply, time its request was sent, the body sent again or None)."""
    m = KEYS.module
    if (m not in EMPTY_MODULES or state.TUNE_RUN or m in SIG["end"] or not isinstance(body, dict) or not _loop_tools(body.get("tools"))
            or body.get("response_format") or not _empty_reply(r) or _refusal(r) or not _ctx_full(r)):
        return r, t0, None
    msgs = _older_reasoning_off(body.get("messages") or [])
    if msgs is None:
        return r, t0, None
    sb = dict(body, messages=msgs)
    rs = _RecStage(m, "ctx_full_retry", "empty retry", "context-full retry", "the empty reply is kept", "ctx_full_retry_error")
    first, pend = rs.first, None
    try:
        if rs.sig:              # the test request's empty reply, + its held seconds
            rs.reply(first, r, t0, state.HOLD.get("req") or 0.0)
            EMPTY_REDIRECT[first] = None        # from here chat()'s response call for the test request is not its own
        _kill_check()           # Force end: the retry is a chat request
        n = CTXFULL_N[m] = CTXFULL_N.get(m, 0) + 1
        rid = rs.request(n, 1, msgs, body.get("tools"), body.get("max_tokens"))
        t1 = time.time()
        r = _http_send("POST", "/v1/chat/completions", sb, timeout)
        pend, t0 = (rid, t1), t1
    except Exception as e:                      # the empty reply (recorded already) goes to the test
        rs.failed(e)
    except BaseException:                       # the user's stop: chat() records no response after it
        EMPTY_REDIRECT.pop(first, None)
        raise
    finally:        # the retry does not count: the next request gets the label it would have had
        rs.restore()
    if rs.sig and pend is not None and pend[0] != first and first in EMPTY_REDIRECT:
        EMPTY_REDIRECT[first] = pend            # chat() records the reply returned under the retry
    return r, t0, sb

def empty_setup(path=None, parent=None):
    """Run start (main()): EMPTY_RETRIES and EMPTY_RETRY_RESEED from settings.json (load_settings).  parent = a fork (main
    passes a dict for every fork: forkplay.take_settings's {"empty_retries", "empty_retry_reseed"} from the parent's run_start
    settings, empty_retries when recorded, empty_retry_reseed always; {} for a parent that recorded no settings) beats it, key by
    key.  A fork never takes today's settings.json empty_retries: a parent with no valid recorded value ran with the default
    (EMPTY_RETRIES_DEFAULT; run_settings records it only when not the default).  empty_retry_reseed: the parent's when a bool,
    else settings.json's.  None (not a fork) = settings.json.  Returns EMPTY_RETRIES."""
    s = load_settings(path)
    state.EMPTY_RETRIES, state.EMPTY_RETRY_RESEED = s["empty_retries"], s["empty_retry_reseed"]
    if isinstance(parent, dict):
        v = parent.get("empty_retries")
        ok = isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= EMPTY_RETRIES_LIMIT
        state.EMPTY_RETRIES = v if ok else EMPTY_RETRIES_DEFAULT       # none recorded, or a hand-edited recording's bad value: the default
    if isinstance(parent, dict) and isinstance(parent.get("empty_retry_reseed"), bool):
        state.EMPTY_RETRY_RESEED = parent["empty_retry_reseed"]
    return state.EMPTY_RETRIES

HTTP_RETRIES = 3
RESET_RETRIES = 1                  # of those, at most this many for a local connection reset (_RESET_ERRORS)
HTTP_BACKOFF = (0.5, 1.5, 3.0)     # seconds slept before retry 1, 2, 3
_RESET_ERRORS = (ConnectionResetError, ConnectionAbortedError, http_client.RemoteDisconnected)    # raw from getresponse/read: retried for a local server only
HTTP_STATS = {"retries": 0}        # connection retries so far (diagnostic only)

# Remote target: a hosted OpenAI-style endpoint instead of the harness's own llama-server.  None = local (unchanged).
# While set, http() sends chat requests to <endpoint>/chat/completions (see _remote_request) and answers /tokenize locally.
# "server": "llama" (#195): the endpoint is a llama-server started elsewhere.  REMOTE_DROP is then sent, and /tokenize and
# /props go to that server's root (the endpoint without a trailing /v1), with the same key.
REMOTE_DROP = ("cache_prompt", "top_k", "min_p", "repeat_penalty")     # llama-server-only body fields
REMOTE_RETRIES = 5                 # retries of HTTP 429 / 5xx from the remote endpoint
REMOTE_WAIT_CAP = 60.0             # seconds: longest single wait (Retry-After or backoff)

def set_remote(cfg):
    """Set the remote target, or clear it with None.  cfg keys: endpoint ("https://host/v1", required), api_model
    (required), api_key_env (name of the env var holding the key; absent = no Authorization header),
    max_tokens_field (default "max_tokens"), drop_fields (extra body fields to remove), server ("llama" or absent).
    Only the env var NAME is stored: the key is read at each request and never kept, logged or put into an error."""
    if cfg is None:
        state.REMOTE = None
        return
    ep = str(cfg["endpoint"]).rstrip("/")
    u = urllib.parse.urlsplit(ep)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError(f"remote endpoint must be an http(s) URL: {ep!r}")
    state.REMOTE = {"endpoint": ep, "api_model": str(cfg["api_model"]), "api_key_env": cfg.get("api_key_env") or None,
              "max_tokens_field": cfg.get("max_tokens_field") or "max_tokens", "drop_fields": tuple(cfg.get("drop_fields") or ()),
              "server": cfg.get("server")}

def _remote_llama():
    """True while requests go to a llama-server on another machine (an endpoint entry with "server": "llama")."""
    return state.REMOTE is not None and state.REMOTE.get("server") == "llama"

def _remote_wait(seconds):
    """Sleep between remote retries in short slices so the skip key keeps working.  Replaced in the self-test."""
    end = time.time() + seconds
    while time.time() < end:
        time.sleep(min(0.25, max(0.0, end - time.time())))
        KEYS.poll()

REMOTE_SLEEP = _remote_wait

# Hold between requests: the dashboard creates <RESULTS>/live/<recording id>.hold to pause a run before its next chat
# request and deletes it to release the run.  Only the multi-turn modules wait, and the request body never changes.
HOLD_MAX_S = None                  # None = a hold never ends by itself (the user's rule); a number = seconds, then auto release (self-test only)
HOLD_POLL_S = 0.5                  # seconds between looks at the hold file while held
HOLD_MODULES = ("agent", "hard", "scan", "scanplus", "juiceshop")
HOLD_SECS = {"agent": ("agent_s",), "hard": ("hard_s",), "scan": ("scan_s",), "scanplus": ("scanplus_s", "scan_s"),
             "juiceshop": ("juice_s", "scan_s")}     # a module's own seconds fields, held time taken out of them

def _hold_start(path):
    """Start of a run: set the hold file (None = no recording, no hold), zero the counters, delete a stale file."""
    state.HOLD_PATH, state.HOLD = path, {"n": {}, "held": {}, "parts": {}, "total": 0.0, "stuck": None}
    if path:
        try:
            os.remove(path)
        except OSError:
            pass
    _sig_start()                    # this recording's .endtest file: stale one deleted, recorder wrapped

def _hold_end():
    """End of a run: no more holds.  HOLD keeps its totals for the caller's run_s."""
    state.HOLD_PATH = None

def _hold_sig(path):
    try:
        st = os.stat(path)
        return (st.st_ino, st.st_ctime_ns)
    except OSError:
        return None

def _hold_label():
    """The recorder's current label: a pending set_label, else the label of the request just recorded."""
    lab = getattr(state.REC, "next_label", None) if isinstance(state.REC, recorder.Recorder) else None
    if lab or not isinstance(state.REC, recorder.Recorder):
        return lab
    try:
        with open(state.REC.path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - (1 << 20)))
            for line in reversed(f.read().splitlines()):
                if b'"ev": "request"' in line:
                    return json.loads(line).get("label")
    except Exception:
        pass
    return None

def _hold_check():
    """Before a chat request: wait while the hold file exists (multi-turn modules only), polling the keys as a
    request in flight does.  After HOLD_MAX_S the run goes on and the same file is ignored until it is re-made."""
    m, path = KEYS.module, state.HOLD_PATH
    if path is None or m not in HOLD_MODULES:
        return
    n = state.HOLD["n"][m] = state.HOLD["n"].get(m, 0) + 1
    sig = _hold_sig(path)
    if sig is None or sig != state.HOLD["stuck"]:
        state.HOLD["stuck"] = None
    if sig is None or state.HOLD["stuck"] is not None:
        return
    label = _hold_label()
    state.REC.ev("hold", module=m, label=label, request_n=n)
    t0, auto = time.time(), False
    try:
        while os.path.exists(path):
            if HOLD_MAX_S is not None and time.time() - t0 >= HOLD_MAX_S:
                auto, state.HOLD["stuck"] = True, sig
                break
            time.sleep(HOLD_POLL_S)
            KEYS.poll()         # 's' twice raises SkipModule here, Ctrl+C KeyboardInterrupt, as during a request
            _kill_check()       # Force end wins over a hold and an end test (release recorded)
            if _sig_named(".endtest", m):     # End test wins over a hold: the hold ends (release recorded), the forced final goes
                break
    finally:
        sec = time.time() - t0
        state.HOLD["held"][m] = state.HOLD["held"].get(m, 0.0) + sec
        state.HOLD["total"] += sec
        state.HOLD["req"] = state.HOLD.get("req", 0.0) + sec
        p = (label or "").split()
        if m == "scanplus" and len(p) > 1 and p[0] == "scanplus" and p[1][1:].isdigit():
            state.HOLD["parts"][int(p[1][1:])] = state.HOLD["parts"].get(int(p[1][1:]), 0.0) + sec
        state.REC.ev("release", module=m, label=label, request_n=n, held_s=round(sec, 1), auto=auto)

def _hold_snap():
    return dict(state.HOLD["held"]), dict(state.HOLD["parts"])

def _hold_since(sname, snap):
    return state.HOLD["held"].get(sname, 0.0) - snap[0].get(sname, 0.0)

def _hold_adjust(sname, res, snap):
    """A held module: set <module>_held_s and take the held seconds out of its own seconds fields (never below 0)."""
    held = _hold_since(sname, snap)
    if held <= 0 or not isinstance(res, dict):
        return
    res[f"{sname}_held_s"] = round(held, 1)
    num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)
    for k in HOLD_SECS.get(sname, ()):
        if num(res.get(k)):
            res[k] = round(max(0.0, res[k] - held), 1)
    if sname == "scanplus":
        for lv, sec in state.HOLD["parts"].items():
            dl, k = sec - snap[1].get(lv, 0.0), f"scanplus_l{lv}_s"
            if dl > 0 and num(res.get(k)):
                res[k] = round(max(0.0, res[k] - dl), 1)

# End test (the dashboard's Live monitor): <RESULTS>/live/<recording id>.endtest asks the running multi-turn module for its
# final answer now.  The request the loop was about to send becomes that module's forced final (its messages plus the
# module's forced-final text, no tools, the forced-final cap) and a reply with tool calls anyway has them stripped, so the
# loop ends and is scored as usual.  The file holds {"t", "by", "module"} and acts only while that module runs; a file
# naming another module is deleted; an unreadable, empty or half-written one is left and read again at the next check.
# Only with a recording (HOLD_PATH set): otherwise nothing changes.
ENDTEST_FORCE = ("Stop now. Do not call any more tools. Reply with ONLY your final answer in the required format, "
                 "using what you have found so far.")
SIG = {"end": {}, "pending": None, "killed": None,  # end: module -> request_n it was ended at; pending: forced final decided
       "skip": None, "skipped": set(), "cases": {}, "checks": {}, "labels": {}}  # at record time; killed: the module force-ended (.kill)
# labels: module -> the labels of its end_test events (scanplus: one per level), for _endtest_counts.
# One-shot modules (End test, mode skip_rest): from the end on, each request is recorded but answered at once with an empty
# reply (no model; skip: its request id, pending for http(); skipped: ids so answered, for the 'skipped' event); cases:
# module -> {label: every request of that case answered by the model}; checks: label -> the case's recorded score checks.
# run_modules then rewrites the module's result over the finished cases only (_endtest_oneshot).
ENDTEST_ONESHOT = ("gen", "prefill", "tools", "sast", "sqli", "xss", "reasonloop") + tuple(qset_test.SETS)

def _sig_path(ext):
    return state.HOLD_PATH[:-len(".hold")] + ext if state.HOLD_PATH else None

def _sig_drop(path):
    try:
        os.remove(path)
    except OSError:
        pass

def _sig_parse(path):
    """(found, dict) of a signal file, as the harness and signal_for() read it: (False, None) when missing; (True, None)
    when unreadable, empty, half-written or not a JSON object; else (True, the dict).  Never deletes, never raises."""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.loads(f.readline())
    except FileNotFoundError:
        return False, None
    except Exception:
        return True, None
    return True, (d if isinstance(d, dict) else None)

def _sig_who(ext):
    """(path, module the file names) of <id><ext>; (None, None) with no recording or no file; module '' = unreadable."""
    path = _sig_path(ext)
    if path is None or not os.path.exists(path):
        return None, None
    found, d = _sig_parse(path)
    if not found:
        return None, None
    if d is not None and _cmd_sig_stale(d):     # written for an earlier attempt of a retried module: deleted, ignored
        _sig_drop(path)
        return None, None
    return path, (str(d.get("module") or "") if d is not None else "")

def _sig_named(ext, m):
    """True when <id><ext> names module m.  A file that parses and names another module is deleted; one that is
    unreadable, empty or half-written (or names no module) is left in place and read again at the next check."""
    path, who = _sig_who(ext)
    if path is None or not who:
        return False
    if not m or who != m:
        _sig_drop(path)
        return False
    return True

def signal_for(results_dir, recording_id, kind):
    """The parsed signal file <results_dir>/live/<recording_id>.<kind> (kind 'hold', 'endtest' or 'kill'), read by the
    harness's own parsing (_sig_parse): None when missing or unreadable; for 'hold' an existing file gives its dict or {}.
    Never deletes, never raises; a recording id with a path separator (or a drive colon) gives None."""
    try:
        rid = str(recording_id)
        if kind not in ("hold", "endtest", "kill") or not rid or any(c in rid for c in "/\\:") or rid in (".", ".."):
            return None
        found, d = _sig_parse(os.path.join(results_dir, "live", f"{rid}.{kind}"))
        if not found:
            return None
        return {} if d is None and kind == "hold" else d
    except Exception:
        return None

def _sig_start():
    """Run start (from _hold_start): forget earlier signals, delete stale files, wrap the recorder (recording only)."""
    SIG.update(end={}, pending=None, killed=None, skip=None, skipped=set(), cases={}, checks={}, labels={})
    FINAL_REASK_N.clear()
    FINAL_STATS.clear()
    FINAL_REASK_DONE.clear()
    CONTINUE_N.clear()
    EMPTY_N.clear()
    EMPTY_REDIRECT.clear()
    CUTOFF.clear()
    LOOP_END.clear()
    LOOP_STOPPED_N.clear()
    REASON_TRIM_N.clear()
    CTXFULL_N.clear()
    _REASONING.update(module=None, n=0, first=None, turns={})   # --send-reasoning memory does not survive a run
    for ext in (".endtest", ".kill"):
        if _sig_path(ext):
            _sig_drop(_sig_path(ext))
    _cmd_reset()                    # run edits: state forgotten (run_one deletes a stale command file before run_start)
    if state.HOLD_PATH and isinstance(state.REC, recorder.Recorder) and not isinstance(state.REC, _SigRecorder):
        state.REC = _SigRecorder(state.REC)

def _sig_module_end(m):
    """Module end (run_modules): delete the files that name it and forget its end test."""
    for ext in (".endtest", ".kill"):
        path, who = _sig_who(ext)
        if path and who == m:
            _sig_drop(path)
    SIG["end"].pop(m, None)
    SIG["cases"].pop(m, None)
    SIG["labels"].pop(m, None)
    SIG.update(pending=None, skip=None, skipped=set(), checks={})
    if SIG["killed"] == m:
        SIG["killed"] = None
    _REASONING.update(module=None, n=0, first=None, turns={})   # --send-reasoning memory does not survive a module or its next attempt
    CUTOFF.pop(m, None)             # cutoff_guard: the module's cut-off calls and its loop stop end with the attempt
    LOOP_END.discard(m)

def _sig_n():
    """The running module's request number as the recorder counts it (the request being or just recorded)."""
    return (getattr(state.REC, "n", None) or {}).get(getattr(state.REC, "module", None) or "?", 0)

def _endtest_force(m, max_tokens):
    """(forced-final user text, max_tokens) of module m, as its own loop sends one at the turn cap."""
    if m == "hard":
        return scenario_hard.HARD_FORCE, HARD_FORCE_TOKENS
    if m == "scan":
        return scan_test.SCAN_FORCE, 3000           # what scan_test.run's forced final passes
    if m == "scanplus":
        return scanplus_test.FORCE, scanplus_test.FORCE_MAX_TOKENS
    return ENDTEST_FORCE, max_tokens                # agent, juiceshop: no forced-final text of their own; the loop's cap

def _endtest_decide(messages, max_tokens, late=False):
    """The forced final ({text, max_tokens, messages}) when an end test applies to this request, else None.  Decided as
    the recorder logs the request (so the record is the request really sent), or late, in http() after a hold."""
    m = KEYS.module
    if state.HOLD_PATH is None or m not in HOLD_MODULES:
        return None
    if m in LOOP_END and (_cmd_ends(m) or _sig_named(".endtest", m)):     # cutoff_guard (#141): the user's own End test too
        LOOP_END.discard(m)
    elif m in LOOP_END and m == "scanplus" and len(messages) <= 2:      # a loop stop ended only its level: the next runs as usual
        LOOP_END.discard(m)
        SIG["end"].pop(m, None)
    first = m not in SIG["end"]
    cmd = _cmd_ends(m) if first else None       # a retry or goto ends the module in progress as End test does
    if first and (SIG["killed"] == m or _sig_named(".kill", m) or not (cmd or _sig_named(".endtest", m) or m in LOOP_END)):     # Force end wins
        return None
    n = _sig_n() + (0 if late else 1)
    if first:
        SIG["end"][m] = n
    if first or (m == "scanplus" and len(messages) <= 2):       # scanplus: also each later level's first request
        label = _hold_label() if late else (getattr(state.REC, "next_label", None) or (f"{m} turn {n}" if m in ("hard", "agent") else f"{m} {n}"))
        state.REC.ev("end_test", module=m, label=label, request_n=n, mode="forced_final", **({"late": True} if late else {}),
               **_cmd_tag(_cmd_ends(m)))
        SIG["labels"].setdefault(m, []).append(label)
    text, cap = _endtest_force(m, max_tokens)
    return {"text": text, "max_tokens": cap, "messages": list(messages) + [{"role": "user", "content": text}]}

def _endtest_by_user(m):
    """run_modules: True when module m was ended by the user (End test, a run edit), so the row is marked ended_by_user; False
    when only the cut-off guard ended it (LOOP_END, #141) or it was not ended."""
    if m not in SIG["end"]:
        return False
    if m not in LOOP_END:
        return True
    path, who = _sig_who(".endtest")
    return bool(_cmd_ends(m) or (path and who == m))

# forced_final event (docs/contracts/recording-events.md): a request that is a module's forced final is labelled
# '<module> final' ('scanplus L<n> final' under run_scanplus's level label) and followed by {ev: "forced_final", id, module,
# why}: "turn_cap" when the test's own messages end with its forced-final text (_final_prompts: hard, scan, scanplus, at the
# cap or after a scan/scanplus chat error), "end_test" when End test (or a run edit) made it.  Recording only.
def _forced_why(messages, tools):
    """'turn_cap' when a chat request is a module's own forced final (no tools, or the submit tools alone; last message one of
    _final_prompts()), else None."""
    try:
        last = messages[-1] if messages else None
        if (not _loop_tools(tools) and isinstance(last, dict) and last.get("role") == "user" and isinstance(last.get("content"), str)
                and last["content"] in _final_prompts()):
            return "turn_cap"
    except Exception:
        pass
    return None

def _forced_label(rec, why):
    """Before a forced final is recorded (why set): the label it will get, '<module> final' or 'scanplus L<n> final'."""
    if not why:
        return
    try:
        m = getattr(rec, "module", "") or "?"
        p = str(getattr(rec, "next_label", None) or "").split()
        level = m == "scanplus" and len(p) >= 2 and p[0] == "scanplus" and re.fullmatch(r"L\d+", p[1])
        rec.next_label = f"scanplus {p[1]} final" if level else f"{m} final"
    except Exception:
        pass

def _forced_note(rec, rid, why, **kw):
    """After the forced final's request event: its forced_final event.  Never raises."""
    try:
        if why and rid:
            rec.ev("forced_final", id=rid, module=getattr(rec, "module", "") or "?", why=why, **kw)
    except Exception:
        pass

class _SigRecorder(recorder.Recorder):
    """The run's recorder (same state, shared __dict__, as forkplay.ForkRecorder; wraps it too) that decides an end test
    as the request is logged, so the request recorded is the forced final really sent."""
    def __init__(self, inner):
        self.__dict__ = inner.__dict__
        self._sig_inner = inner

    def request(self, messages, tools=None, max_tokens=None):
        state.HOLD["req"] = 0.0           # held seconds of this request (_hold_check), taken out of its response wall
        m = KEYS.module
        _cmd_poll(m=m)              # run edits (retry, goto, add) before the end test of this request is decided
        _cmd_stop_check(m)
        rp = state.FORK.replays_next(getattr(self, "module", None)) if state.FORK is not None else None
        if rp is not None:      # a fork's replayed request: no end test decided or recorded here; the first live request decides
            SIG["pending"] = SIG["skip"] = None
            if state.HOLD_PATH is not None and m in ENDTEST_ONESHOT:     # its case counts as finished exactly as the parent's did
                label = self.next_label or f"{m} {_sig_n() + 1}"
                cases = SIG["cases"].setdefault(m, {})
                cases[label] = cases.get(label, True) and not rp.get("skipped")
            why = None if m in ENDTEST_ONESHOT else _forced_why(messages, tools)     # the test's own forced final, replayed
            _forced_label(self, why)
            rid = self._sig_inner.request(messages, tools, max_tokens)
            _forced_note(self, rid, why)
            return rid
        if state.HOLD_PATH is not None and m in ENDTEST_ONESHOT:     # one-shot: recorded as asked; skipped from an end test on
            label = self.next_label or f"{m} {_sig_n() + 1}"
            skip = _endtest_skip(m, label)
            rid = _rec_request(self._sig_inner, messages, tools, max_tokens, sent=not skip)
            cases = SIG["cases"].setdefault(m, {})
            cases[label] = cases.get(label, True) and not skip
            SIG["skip"] = rid if skip else None
            return rid
        f = SIG["pending"] = _endtest_decide(messages, max_tokens)
        why = _forced_why(messages, tools) or ("end_test" if f is not None else None)     # (after the end_test event's label)
        if f is not None:
            kb = _submit_kb()
            messages, tools, max_tokens = f["messages"], None if kb is None else submit.schemas(kb.module), f["max_tokens"]
        _forced_label(self, why)
        rid = _rec_request(self._sig_inner, messages, tools, max_tokens)
        _forced_note(self, rid, why)
        return rid

    def response(self, rid, resp, wall):
        if rid in EMPTY_REDIRECT:           # an empty reply retried (_empty_retry): every empty reply is recorded already
            to = EMPTY_REDIRECT.pop(rid)
            if to is None:                  # a failed retry: the test got the last empty reply, recorded under its request
                return None
            rid, wall = to[0], time.time() - to[1]      # the reply returned, under the last retry, timed from its sending
        if rid in FINAL_REASK_DONE:
            FINAL_REASK_DONE.discard(rid)   # http() re-asked this forced final and recorded every reply itself (_final_reask)
            return None
        h, state.HOLD["req"] = state.HOLD.get("req") or 0.0, 0.0
        if h > 0 and isinstance(wall, (int, float)):
            wall = max(0.0, wall - h)       # chat() timed the hold too; the release event has held_s
        out = self._sig_inner.response(rid, resp, wall)
        if rid in SIG["skipped"]:
            SIG["skipped"].discard(rid)
            self.ev("skipped", rid=rid)
        return out

    def score(self, module, label, checks=None, detail=None):
        if module in ENDTEST_ONESHOT and label != module:
            SIG["checks"][label] = checks
        return self._sig_inner.score(module, label, checks=checks, detail=detail)

def _endtest_skip(m, label):
    """True when one-shot module m's request (label) is answered without the model: the module was ended earlier, or a
    .endtest naming it is there now (then end_test is recorded once).  Force end wins, as for the multi-turn modules."""
    if m in SIG["end"]:
        return True
    cmd = _cmd_ends(m)              # a retry or goto ends the module in progress as End test does
    if SIG["killed"] == m or _sig_named(".kill", m) or not (cmd or _sig_named(".endtest", m)):
        return False
    n = SIG["end"][m] = _sig_n() + 1
    state.REC.ev("end_test", module=m, label=label, request_n=n, mode="skip_rest", **_cmd_tag(cmd))
    return True

def _skip_reply():
    """http(): the empty reply of a one-shot request skipped after an end test (no model, zero usage and speeds)."""
    _kill_check()
    rid, SIG["skip"] = SIG["skip"], None
    SIG["skipped"].add(rid)
    return {"choices": [{"index": 0, "message": {"role": "assistant", "content": ""}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            "timings": {"prompt_n": 0, "prompt_ms": 0.0, "prompt_per_second": 0.0,
                        "predicted_n": 0, "predicted_ms": 0.0, "predicted_per_second": 0.0}}

def _endtest_oneshot(m, res, store):
    """run_modules, after an ended one-shot module returns: its result over the finished cases only (every request of the
    case answered by the model), marked ended_by_user / ended_at (finished cases) / cases_planned.  No finished case: no
    score fields."""
    cases = SIG["cases"].get(m) or {}
    done = [lab for lab, ok in cases.items() if ok]
    res = dict(res)
    if m == "gen":
        if not done:        # skipped prompts have no speed, so gen_tps_all already holds the finished prompts only
            res.pop("gen_tps", None)
            res.pop("gen_tps_all", None)
    elif m == "prefill":
        if done:            # one request per depth, in order: the finished depths come first
            res["prefill"] = list(res.get("prefill") or [])[:len(done)]
        else:
            res.pop("prefill", None)
    elif m == "tools":
        all_fails = res.get("tool_fails") or []
        for k in ("tools_ok", "tools_total", "tools_reached", "tools_discovery", "tool_fails"):
            res.pop(k, None)
        if done:
            ok = reached = disc = 0
            for lab in done:
                ch = {c.get("id"): c.get("ok") for c in (SIG["checks"].get(lab) or [])}
                match = bool(ch.get("called") and ch.get("tool") and ch.get("args"))
                ok, reached, disc = ok + match, reached + bool(match or ch.get("reached")), disc + ("reached" in ch)
            prompts = {TOOL_CASES[int(lab.split()[-1]) - 1][0] for lab in done}
            fails = [f for f in all_fails if f.get("prompt") in prompts]
            res.update(tools_ok=ok, tools_total=len(done), tools_reached=reached, tools_discovery=disc, tool_fails=fails)
    elif m == "reasonloop":    # the three copied cases: score again over the finished ones only
        import reasonloop_test
        st = store.get(m) or {}
        secs = res.get(f"{m}_s")
        for k in [k for k in res if k.startswith(m + "_")]:
            res.pop(k)
        ids = {lab[len(m) + 1:] for lab in done}
        cs = [(o, c) for o, c in reasonloop_test.cases() if str(c["id"]) in ids]
        if cs:
            got = st.get("cases") or {}
            mm, det = reasonloop_test.aggregate(cs, {c["id"]: {
                "content": (got.get(c["id"]) or {}).get("raw_answer") or "",
                "reasoning": (got.get(c["id"]) or {}).get("reasoning") or "",
                "wall_s": (got.get(c["id"]) or {}).get("wall_s"),
                "gen_tokens": (got.get(c["id"]) or {}).get("gen_tokens"),
                "finish_reason": (got.get(c["id"]) or {}).get("finish_reason")} for _o, c in cs})
            res.update(mm)
            errs = {k: v for k, v in (st.get("errors") or {}).items() if k in {c["id"] for _o, c in cs}}
            st["metrics"] = dict(mm)
            st["cases"] = {c["id"]: dict(got.get(c["id"]) or {}, **det[c["id"]]) for _o, c in cs}
            st["errors"] = errs
            store[m] = st
            res[f"{m}_partial"] = bool(errs)
            if errs:
                res[f"{m}_partial_error"] = "; ".join(f"{k}: {v}" for k, v in errs.items())[:300]
        else:
            store.pop(m, None)
        if secs is not None:
            res[f"{m}_s"] = secs
    elif m in qset_test.SETS:      # a question set: scored over the questions answered before the end, marked partial
        st, ids = store.get(m) or {}, {lab[len(m) + 1:] for lab in done}
        secs = res.get(f"{m}_s")
        for k in [k for k in res if k.startswith(m + "_")]:
            res.pop(k)
        if ids:
            mm, kept = qset_test.finished_only(m, st.get("items") or [], ids, state.QSET_FULL)
            res.update(mm)
            store[m] = {"metrics": dict(mm), "items": kept, "cases": {i: c for i, c in (st.get("cases") or {}).items() if i in ids},
                        "errors": {i["id"]: i["error"] for i in kept if i["state"] == "error"}}
        else:
            store.pop(m, None)
            res.update({f"{m}_partial": True, f"{m}_full": bool(state.QSET_FULL)})      # _full: a relaunch keeps --qset-full
        if secs is not None:
            res[f"{m}_s"] = secs
    else:                   # sast, sqli, xss: score_set again over the finished cases and their answers
        st = store.get(m) or {}
        secs = res.get(f"{m}_s")
        for k in [k for k in res if k.startswith(m + "_")]:
            res.pop(k)
        ids = {lab[len(m) + 1:] for lab in done}
        cs = [c for c in sast_cases.load(m) if str(c["id"]) in ids]
        if cs:
            got = st.get("cases") or {}
            mm, det = sast_cases.score_set(cs, {c["id"]: (got.get(c["id"]) or {}).get("raw_answer") or "" for c in cs}, m)
            res.update(mm)
            st["metrics"] = dict(mm, **{f"{m}_s": secs})
            st["cases"] = {c["id"]: dict(got.get(c["id"]) or {}, **det[c["id"]]) for c in cs}
            st["errors"] = {k: v for k, v in (st.get("errors") or {}).items() if k in st["cases"]}
        else:
            store.pop(m, None)
        if secs is not None:
            res[f"{m}_s"] = secs
    res.update({f"{m}_ended_by_user": True, f"{m}_ended_at": len(done), f"{m}_cases_planned": len(cases)})
    return res

def _endtest_counts(sname, res, at, labels):
    """run_modules, after End test ended multi-turn module sname at request `at` (labels: its end_test labels): the request
    sent as the forced final went through the loop as a turn with an own final answer.  Count it as the module's own forced
    final at the turn cap does: not a turn, <module>_forced_final set (hard, scan: when it answered; scanplus: per level)."""
    num = lambda v: isinstance(v, int) and not isinstance(v, bool)
    if sname == "hard":
        t, mx = res.get("hard_turns"), res.get("hard_max_turns") or 0
        if num(t) and t > 0 and not res.get("hard_forced_final") and (res.get("hard_finished") or at <= mx or t < mx):
            res["hard_turns"], res["hard_forced_final"] = t - 1, bool(res.get("hard_finished"))
    elif sname == "scan":
        t, mx = res.get("scan_turns"), res.get("scan_max_turns") or 0
        if num(t) and t > 0 and not res.get("scan_partial") and at <= mx:     # at > mx: the end came at its own forced final
            res["scan_turns"], res["scan_forced_final"] = t - 1, bool(res.get("scan_finished"))
    elif sname == "scanplus":
        mx = res.get("scanplus_max_turns") or 0
        for lab in labels:          # 'scanplus L<n> turn <k>' (run_scanplus); k > mx: that level's own forced final
            p = str(lab).split()
            if len(p) != 4 or p[0] != "scanplus" or p[2] != "turn" or not p[1][1:].isdigit() or not p[3].isdigit():
                continue
            lv, k = int(p[1][1:]), int(p[3])
            t = res.get(f"scanplus_l{lv}_turns")
            if num(t) and t > 0 and k <= mx and not res.get(f"scanplus_l{lv}_partial"):
                res[f"scanplus_l{lv}_turns"], res[f"scanplus_l{lv}_forced_final"] = t - 1, True
        lvs = [n for n in range(1, 10) if num(res.get(f"scanplus_l{n}_turns"))]
        if lvs and "scanplus_turns" in res:
            res["scanplus_turns"] = sum(res[f"scanplus_l{n}_turns"] for n in lvs)
        if lvs and "scanplus_forced_finals" in res:
            res["scanplus_forced_finals"] = sum(1 for n in lvs if res.get(f"scanplus_l{n}_forced_final"))
    return res

def _hard_file_force_ended(t_mod):
    """run_modules, after a force-ended hard module: its per-run file (<stamp>_<model>_<ctx>_hard[_r<n>].json, written by
    test_hard's skip path during this module, so "skipped": true) gets "force_ended": true, written back atomically."""
    try:
        fs = [f for f in glob.glob(os.path.join(RESULTS, "*_hard.json")) + glob.glob(os.path.join(RESULTS, "*_hard_r*.json"))
              if os.path.getmtime(f) >= t_mod - 0.1]
        if not fs:
            return
        path = max(fs, key=os.path.getmtime)
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict) or not d.get("skipped") or "turns" not in d:
            return
        d["force_ended"] = True
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=1)
        os.replace(tmp, path)
    except Exception:
        pass

def _signals(body):
    """http(), before a chat request: an end test (decided as the request was recorded, or now when one came during a
    hold) replaces the body with the module's forced final; else the hold check.  Returns (body, forced)."""
    _kill_check()
    f, SIG["pending"] = SIG["pending"], None
    if f is None:
        h0 = state.HOLD["total"]
        _hold_check()
        if state.HOLD["total"] != h0:     # released from a hold: run edits written during it (the hold kept its priority) act now
            _cmd_poll()
            _cmd_stop_check(KEYS.module)
        f = _endtest_decide(body.get("messages") or [], body.get("max_tokens"), late=True)
        if f is not None and not _forced_why(body.get("messages") or [], body.get("tools")):     # recorded already, with its own label
            _forced_note(state.REC, getattr(state.REC, "last_id", 0), "end_test", late=True)
    if f is None:
        return body, False
    b = {k: v for k, v in body.items() if k not in ("tools", "tool_choice")}
    b.update(messages=list(body.get("messages") or []) + [{"role": "user", "content": f["text"]}], max_tokens=f["max_tokens"])
    kb = _submit_kb()
    if kb is not None:          # submit (#187): the forced final offers the submit tools alone
        b.update(tools=submit.schemas(kb.module), tool_choice="auto")
    return b, True

def _endtest_reply(r):
    """A forced final's reply with any tool calls stripped (content kept), so the loop takes it as its final answer.
    With submit on its submit calls are merged first, and chat() records the reply as it came (_submit_forced)."""
    kb = _submit_kb()
    if kb is not None:
        return _submit_forced(kb, r)
    try:
        ch = r["choices"][0]
        if ch["message"].get("tool_calls"):
            ch["message"].pop("tool_calls")
            if ch.get("finish_reason") == "tool_calls":
                ch["finish_reason"] = "stop"
    except (KeyError, IndexError, TypeError, AttributeError):
        pass
    return r

def _kill_check():
    """Force end (the dashboard's Live monitor): <RESULTS>/live/<recording id>.kill naming the running module, any module.
    Records force_end once and raises ForceEnd; polled before each chat request, while a request is in flight (http()
    then abandons the connection, as the skip key does, so llama-server cancels the generation) and while held.  After
    it, any further request of that module raises again.  Only with a recording."""
    m = KEYS.module
    if state.HOLD_PATH is None or m is None:
        return
    if SIG["killed"] != m:
        if not _sig_named(".kill", m):
            return
        SIG["killed"] = m
        _sig_drop(_sig_path(".kill"))
        state.REC.ev("force_end", module=m, label=_hold_label(), request_n=_sig_n())
    raise ForceEnd(m)

# Run edits (the dashboard's Live monitor): <RESULTS>/live/<recording id>.cmd.jsonl, append-only, written by the dashboard
# only, one JSON object a line: {"id", "t", "by": "user"|"agent", "op": "retry"|"goto"|"add", "module"}.  Read where hold
# and End test are checked (each chat request as it is recorded, after a hold, between modules); a partial last line is
# left for the next read.  retry M: M in progress ends this attempt as End test ends a module (the attempt's result goes
# to <M>_attempts_log, not to the row) and runs again next; M finished runs again after the module in progress.  goto M:
# the module in progress ends as End test ends it (its result kept) and M runs next.  add M: M at the end of the plan.
# A module End test cannot end (cap) leaves at its next request by the skip path (_CmdStop: no result).  Every command is
# acknowledged by an event carrying its id (test_retry, test_goto, test_added; problem cmd_refused) and every accepted one
# by a plan event.  Hold and Force end keep their priority.  Only with a recording, never in a fork run.
# docs/contracts/run-plan-edits.md adds: drop M (its first pending entry leaves the plan; never started: 'dropped by user',
# out of the row's tests), reorder M before N (or to the end, before null), end_after M (a mark on the run while M, the
# test in progress, runs: when M's attempt ends without a retry restarting it, every pending entry is dropped, the run
# finishes the normal way and state.END_AFTER stops the --repeat loop; cancel: true removes it).  Acknowledged by
# test_dropped, test_moved, end_after.  And a plan event (reason "start", no id) at every test start.
CMD_OPS = ("retry", "goto", "add", "drop", "reorder", "end_after")
CMD_FIELDS = ("id", "t", "by", "op", "module")
CMD_SIDECARS = {"hard": ("_hard.json", "_hard.txt", "_hard_r*.json", "_hard_r*.txt"), "scanplus": ("_scanplus.txt",),
                "juiceshop": ("_juiceshop.txt",)}      # a module's own files, renamed <name>.attempt<N><ext> before its next attempt
CMD = {}

def _cmd_reset():
    """Run start (_sig_start): no plan, no command read yet."""
    CMD.clear()
    CMD.update(on=False, pos=0, plan=[], done=0, cur=None, fns={}, started={}, secs={}, tstart={}, last_end={}, keys={},
               log={}, ending=None, row=None, status=None, fp=None, edits=[], added=[], t0=None, hsnap=None, st0=None,
               k0=set(), store_att={}, errs=None, e0=0, errs_of={}, st_end={}, tot={}, seen=-1, big=False, mark=None, due=False)
    state.END_AFTER = False         # set by _cmd_end_after; read by the --repeat loop in _main after run_one

_cmd_reset()

CMD_MAX_BYTES = 64 * 1024           # the most of a command file the harness reads (the dashboard writes at most this)
CMD_RETRY = (3, 0.2)                # the final open and the delete: tries and seconds apart on PermissionError

def _cmd_path():
    return _sig_path(".cmd.jsonl")

def _cmd_drop(path):
    """Delete the command file: absent is fine; a PermissionError (the dashboard has it open a moment) is retried."""
    if not path:
        return
    for i in range(CMD_RETRY[0]):
        try:
            os.remove(path)
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if i + 1 < CMD_RETRY[0]:
                time.sleep(CMD_RETRY[1])
        except OSError:
            return

def _cmd_sig_stale(d):
    """An .endtest/.kill file (dict d) written before the attempt in progress started, in attempt 2 or later of a module:
    it was meant for an earlier attempt (the files carry no attempt), so _sig_who deletes and ignores it."""
    m, t0, t = CMD.get("cur"), CMD.get("t0"), d.get("t")
    return (m is not None and t0 is not None and CMD["started"].get(m, 0) >= 2 and isinstance(t, (int, float))
            and not isinstance(t, bool) and t < t0)

def _cmd_read(final=False):
    """(the command lines appended since the last read, parsed (None = not JSON), blank lines left out; True when the
    file has grown past CMD_MAX_BYTES, read no further).  A last line without its newline yet is not consumed.  final:
    the run's last read, the open retried on PermissionError."""
    path = _cmd_path()
    if path is None:
        return [], False
    data = None
    for i in range(CMD_RETRY[0] if final else 1):
        try:
            with open(path, "rb") as f:
                f.seek(CMD["pos"])
                data = f.read(max(0, CMD_MAX_BYTES - CMD["pos"]))
                CMD["seen"] = os.fstat(f.fileno()).st_size
            break
        except PermissionError:     # the dashboard has it open a moment: at run end try again, else at the next check
            if final and i + 1 < CMD_RETRY[0]:
                time.sleep(CMD_RETRY[1])
        except OSError:             # missing
            return [], False
    if data is None:
        return [], False
    big = CMD["seen"] > CMD_MAX_BYTES
    end = data.rfind(b"\n")
    if end < 0:
        return [], big
    CMD["pos"] += end + 1
    out = []
    for raw in data[:end].split(b"\n"):
        raw = raw.strip()
        if not raw:
            continue
        try:
            out.append(json.loads(raw.decode("utf-8-sig")))
        except Exception:
            out.append(None)
    return out, big

def _cmd_poll(final=False, m=None):
    """Read and apply the new commands (a recording only, while run_modules runs); final: the run is finishing, every
    command still unread is refused.  m: the module about to send a request; while its hold file exists nothing is read
    (the hold keeps its priority: _signals reads after the release).  No new bytes (or only the same partial last line,
    or the file past CMD_MAX_BYTES): one stat, nothing else."""
    if state.HOLD_PATH is None or not (CMD["on"] or final) or CMD["big"]:
        return
    try:
        size = os.path.getsize(_cmd_path())
        if size <= CMD["pos"] or size == CMD["seen"]:
            return
    except OSError:
        return
    if m in HOLD_MODULES and os.path.exists(state.HOLD_PATH):
        return
    lines, big = _cmd_read(final)
    for d in lines:
        _cmd_apply(d, final)
    if big:
        CMD["big"] = True
        state.REC.ev("problem", kind="cmd_refused", id="", op="", module="", reason="command file too large")

def _cmd_ends(m):
    """The command ({op, id, module}) ending module m's attempt in progress, else None."""
    e = CMD.get("ending")
    return e if e and e["module"] == m and CMD.get("cur") == m else None

def _cmd_tag(cmd):
    """The end_test event's extra fields when a command ended the module."""
    return {"op": cmd["op"], "id": cmd["id"]} if cmd else {}

def _cmd_stop_check(m):
    """Before a request: a module End test cannot end (cap), ended by a retry or goto, leaves now."""
    if m is not None and m not in HOLD_MODULES and m not in ENDTEST_ONESHOT and _cmd_ends(m):
        raise _CmdStop(m)

def _cmd_elapsed():
    """Seconds of the attempt in progress, held time left out."""
    if CMD["t0"] is None or CMD["cur"] is None:
        return None
    return round(max(0.0, time.time() - CMD["t0"] - _hold_since(CMD["cur"], CMD["hsnap"] or ({}, {}))), 1)

def _cmd_apply(d, final=False):
    """One command line: refused (problem cmd_refused) or applied to the plan and acknowledged."""
    ok = isinstance(d, dict)
    cid = d.get("id") if ok and isinstance(d.get("id"), str) else ""
    op, m = (d.get("op"), d.get("module")) if ok else (None, None)
    def refuse(why):
        state.REC.ev("problem", kind="cmd_refused", id=cid, op=op if isinstance(op, str) else "",
               module=m if isinstance(m, str) else "", reason=why)
    if not ok:
        return refuse("not a JSON object")
    miss = [k for k in CMD_FIELDS if k not in d]
    if miss:
        return refuse("missing " + ", ".join(miss))
    if not isinstance(d["id"], str) or not isinstance(m, str) or not m:
        return refuse("id and module must be strings")
    if op not in CMD_OPS:
        return refuse("unknown op")
    if d["by"] not in ("user", "agent"):
        return refuse("by must be user or agent")
    if not isinstance(d["t"], (int, float)) or isinstance(d["t"], bool):
        return refuse("t must be a number")
    if state.FORK is not None:
        return refuse("fork replay")
    mark = CMD["mark"]
    late = (CMD["due"] and mark is not None and m == mark["module"]       # read as the marked test has just ended:
            and (op == "retry" or (op == "end_after" and d.get("cancel") is True)))     # only its retry or cancel still counts
    if final or not CMD["on"] or (CMD["due"] and not late):
        return refuse("run finishing")
    if m not in CMD["fns"]:
        return refuse("unknown module")
    if m == "juiceshop" and op in ("add", "goto") and not state.JUICE_TARGET:
        return refuse("needs a target")
    if op == "reorder" and "before" not in d:
        return refuse("missing before")
    bef, cancel = d.get("before"), d.get("cancel", False)
    if op == "reorder" and bef is not None and not isinstance(bef, str):
        return refuse("before must be a module or null")
    if op == "end_after" and not isinstance(cancel, bool):
        return refuse("cancel must be true or false")
    plan, done, cur, end = CMD["plan"], CMD["done"], CMD["cur"], CMD["ending"]
    i0 = done + (1 if cur is not None else 0)       # the first pending entry
    pending = plan[i0:]
    nxt = CMD["started"].get(m, 0) + 1
    if mark is not None and (op in ("add", "goto", "drop", "reorder") or (op == "retry" and m != cur and m in plan[:done] and not late)):
        return refuse("run ending after this test")
    if op == "retry":
        if m == cur:
            if end and end["op"] == "retry":
                return refuse("already ending for a retry")
            CMD["ending"] = {"op": "retry", "id": cid, "module": m}
            prev = _cmd_elapsed()
        elif m in plan[:done]:
            if m in pending:
                return refuse("already pending")
            prev = CMD["secs"].get(m)
        else:
            return refuse("not run yet")
        plan.insert(i0, m)
        if late:
            CMD["due"] = False      # the marked test runs again; the mark stays and takes effect after that attempt
        state.REC.ev("test_retry", id=cid, module=m, attempt=nxt, prev_s=prev)
    elif op == "goto":
        if m == cur:
            return refuse("in progress")
        if m in pending:
            del plan[i0 + pending.index(m)]
        plan.insert(i0, m)
        if cur is not None and end is None:
            CMD["ending"] = {"op": "goto", "id": cid, "module": cur}
        state.REC.ev("test_goto", id=cid, module=m, attempt=nxt, prev_s=CMD["secs"].get(m))
    elif op == "add":
        if m in pending:
            return refuse("already pending")
        plan.append(m)
        state.REC.ev("test_added", id=cid, module=m)
    elif op == "drop":
        if m == cur:
            return refuse("in progress")
        if m not in pending:
            return refuse("not pending")
        if CMD["last_end"].get(m) == "retry":       # an owed restart: m's last attempt ended for a retry, its result is in
            return refuse("restart pending")        # the attempts log and this restart is the only result m still gets
        _cmd_unplan(i0 + pending.index(m))
        state.REC.ev("test_dropped", id=cid, module=m)
    elif op == "reorder":
        if m == cur or (bef is not None and bef == cur):
            return refuse("in progress")
        if m not in pending:
            return refuse("not pending")
        if bef is not None and (bef == m or bef not in pending):
            return refuse("before is not pending")
        del plan[i0 + pending.index(m)]
        plan.insert(len(plan) if bef is None else i0 + plan[i0:].index(bef), m)
        state.REC.ev("test_moved", id=cid, module=m, before=bef)
    elif cancel:
        if mark is None:
            return refuse("not ending after this test")
        if m != mark["module"]:
            return refuse("not in progress")
        CMD["mark"], CMD["due"] = None, False
        state.REC.ev("end_after", id=cid, module=m, on=False)
    else:
        if mark is not None:
            return refuse("already ending after this test")
        if m != cur:
            return refuse("not in progress")
        if any(x != m and CMD["last_end"].get(x) == "retry" for x in pending):     # another test's owed restart: the mark
            return refuse("restart pending")                                    # would drop the only result it still gets
        CMD["mark"] = {"id": cid, "module": m}
        state.REC.ev("end_after", id=cid, module=m, on=True)
    ed = {"t": d.get("t"), "op": op, "module": m, "id": cid, "by": d.get("by")}
    if op == "reorder":
        ed["before"] = bef
    if op == "end_after" and cancel:
        ed["cancel"] = True
    CMD["edits"].append(ed)
    row = CMD["row"]
    if row is not None:
        row["run_edits"], row["run_edited"] = CMD["edits"], True
        if op in ("retry", "goto", "add"):
            _cmd_include(m)
    state.REC.ev("plan", modules=list(plan), done=done, reason=op, id=cid)

def _cmd_unplan(i):
    """Plan entry i leaves the plan (drop, end_after); returns its module.  A module that never started in this run and
    has no other entry left becomes 'dropped by user' (no fields; left out of the row's tests at run end)."""
    m = CMD["plan"].pop(i)
    if not CMD["started"].get(m) and m not in CMD["plan"] and CMD["status"] is not None:
        CMD["status"][m] = "dropped by user"
    return m

def _cmd_end_after():
    """_cmd_next, between tests: the end_after mark takes effect (its module's attempt ended, no retry restarting it).
    Every pending entry dropped (test_dropped why end_after each), a plan event holding what ran, no command read after
    it (they are refused 'run finishing' at run end), and state.END_AFTER set for the --repeat loop."""
    mk, CMD["mark"] = CMD["mark"], None
    while len(CMD["plan"]) > CMD["done"]:
        state.REC.ev("test_dropped", id=mk["id"], module=_cmd_unplan(CMD["done"]), why="end_after")
    state.REC.ev("plan", modules=list(CMD["plan"]), done=CMD["done"], reason="end_after", id=mk["id"])
    CMD["on"] = False
    state.END_AFTER = True

def _cmd_include(m):
    """A module now in the plan: in the row's tests and module_status ('not run'), with its fingerprint."""
    row, status = CMD["row"], CMD["status"]
    ts = [x for x in str(row.get("tests") or "").split(",") if x]
    if m not in ts:
        row["tests"] = ",".join(ts + [m])
        if m not in CMD["added"]:
            CMD["added"].append(m)
    if status is not None and (m not in status or status[m] == "dropped by user"):
        status[m] = "not run"
    fps = row.get("module_fps")
    if isinstance(fps, dict) and m not in fps and CMD["fp"] is not None:
        try:
            fps[m] = CMD["fp"](m)
        except Exception:
            pass

def _cmd_begin(steps, table, row, status, fp, errs=None):
    """run_modules start: the plan is the steps; table (name -> function) names the modules a command may add; errs is
    run_modules' error list (an earlier attempt's entries are moved to its attempts log)."""
    pos, seen = CMD["pos"], CMD["seen"]
    _cmd_reset()
    CMD.update(pos=pos, seen=seen, on=state.HOLD_PATH is not None, plan=[s for s, _f in steps], fns=dict(table or {}), row=row, status=status,
               fp=fp, errs=errs)
    CMD["fns"].update(steps)

def _cmd_next():
    """run_modules, between modules: the commands so far, then (module, function, attempt) to run next; None = done."""
    CMD["cur"] = None
    mk = CMD["mark"]
    CMD["due"] = mk is not None and CMD["last_end"].get(mk["module"]) != "retry"     # its module has ended: the commands
    _cmd_poll()                     # read now count only as a cancel or a retry of it (_cmd_apply), the rest 'run finishing'
    if CMD["mark"] is not None and CMD["due"]:
        _cmd_end_after()            # end_after: its module has ended; nothing more runs, nothing more is read
    CMD["due"] = False
    if CMD["done"] >= len(CMD["plan"]):
        CMD["on"] = False           # the run is finishing: later commands are refused (_cmd_finish)
        return None
    m = CMD["plan"][CMD["done"]]
    CMD["cur"] = m
    att = CMD["started"][m] = CMD["started"].get(m, 0) + 1
    if CMD["on"] and state.FORK is None:        # a recording, not a fork: modules[done] is the test starting
        state.REC.ev("plan", modules=list(CMD["plan"]), done=CMD["done"], reason="start")
    return m, CMD["fns"][m], att

def _cmd_log(m, n, ended, row):
    """Attempt n of m into <m>_attempts_log: its scalar fields, taken off the row; its status and errors (taken out of
    run_modules' error list, so row["error"] describes last attempts only); its forced-final and continuation counts
    taken back out of the run totals."""
    keys = CMD["keys"].pop(m, {})
    fields = {}
    for k, v in keys.items():
        if k in row and row[k] == v:
            row.pop(k)
        if v is None or isinstance(v, (str, int, float, bool)):
            fields[k] = v
    err, errs = CMD["errs_of"].pop(m, []), CMD["errs"]
    if errs is not None:
        for x in err:
            i = next((i for i, y in enumerate(errs) if y is x), None)
            if i is not None:
                del errs[i]
    for k, v in (CMD["tot"].pop(m, None) or {}).items():
        if v:
            row[k] = (row.get(k) or 0) - v
    lg = CMD["log"].setdefault(m, [])
    lg.append({"attempt": n, "ended": ended, "s": CMD["secs"].get(m), "status": CMD["st_end"].pop(m, None) or "",
               "error": "; ".join(err), "fields": fields})
    row[f"{m}_attempts_log"] = lg

def _cmd_rename_sidecars(m, n):
    """Before attempt n + 1 of m: its own files written since attempt n started become <name>.attempt<n><ext>."""
    t0 = CMD["tstart"].get(m)
    if t0 is None or not state.HOLD_PATH:
        return
    stamp = os.path.basename(state.HOLD_PATH).split("_")[0]
    for pat in CMD_SIDECARS.get(m, ()):
        for f in glob.glob(os.path.join(RESULTS, glob.escape(stamp) + "_*" + pat)):
            if ".attempt" in os.path.basename(f):
                continue
            try:
                if os.path.getmtime(f) < t0 - 1.0:
                    continue
                root, ext = os.path.splitext(f)
                os.replace(f, f"{root}.attempt{n}{ext}")
            except OSError:
                pass

def _cmd_attempt_start(m, att, row, status, store, t0, hsnap):
    """run_modules, as an attempt starts.  Attempt >= 2: the previous attempt's fields go to the attempts log (unless a
    retry already moved them), its files and sast/sqli/xss set are kept apart, and the module's signal state and the
    request layer's counters start over, so an End test or Force end of an earlier attempt ends nothing now."""
    CMD.update(t0=t0, hsnap=hsnap, st0=status.get(m), ending=None)
    if att >= 2:
        if m in CMD["keys"]:
            _cmd_log(m, att - 1, CMD["last_end"].get(m, "finished"), row)
        _cmd_rename_sidecars(m, att - 1)
        if m in store:
            CMD["store_att"].setdefault(att - 1, {})[m] = store.pop(m)
        _sig_module_end(m)
        FINAL_REASK_N.pop(m, None)
        FINAL_STATS.pop(m, None)
        state.HOLD["n"].pop(m, None)
        row[f"{m}_attempts"] = att
    CMD["tstart"][m] = t0
    CMD["k0"] = set(row)
    CMD["e0"] = len(CMD["errs"]) if CMD["errs"] is not None else 0

def _cmd_attempt_end(m, row, status, res, sec, tot=None):
    """run_modules, as an attempt ends (before module_end): the fields it put on the row, its status, its errors and its
    share of the run totals (tot) are remembered; an attempt ended for a retry moves them to the attempts log and gives
    its status back.  Returns module_end's status for that attempt ('retried by user'), else None."""
    if CMD["cur"] != m:
        return None
    skip = {"final_forced", "final_missed", "final_unrecovered", "continuations", "empty_retries", "tests", "run_edits", "run_edited",
            f"{m}_attempts", f"{m}_attempts_log"}
    k0 = CMD["k0"]
    CMD["keys"][m] = {k: row[k] for k in row if k not in skip and (k not in k0 or (isinstance(res, dict) and k in res))}
    CMD["secs"][m] = round(sec, 1)
    CMD["errs_of"][m] = list(CMD["errs"][CMD["e0"]:]) if CMD["errs"] is not None else []
    CMD["st_end"][m] = status.get(m)
    CMD["tot"][m] = dict(tot or {})
    end = _cmd_ends(m)
    CMD.update(ending=None, cur=None, done=CMD["done"] + 1)
    CMD["last_end"][m] = end["op"] if end else "finished"
    if end is None or end["op"] != "retry":
        return None
    _cmd_log(m, CMD["started"][m], "retry", row)
    if CMD["st0"] is None:
        status.pop(m, None)
    else:
        status[m] = CMD["st0"]
    return "retried by user"

def _cmd_finish():
    """Run end (run_one, before run_end): the command file read once more and what is left refused ('run finishing'),
    then the file deleted (the open and the delete retried on PermissionError, absence tolerated).  A mark still set (the
    run broke off before it took effect, e.g. the server died) still stops the --repeat loop."""
    CMD["on"] = False
    if CMD["mark"] is not None:
        state.END_AFTER = True
    if state.HOLD_PATH is None:
        return
    try:
        _cmd_poll(final=True)
    except Exception:
        pass
    _cmd_drop(_cmd_path())

def _cmd_drop_stale(rec_path):
    """Run start (run_one, before run_start): the command file of the recording at rec_path left from an earlier run."""
    _cmd_drop(rec_path[:-len(".jsonl")] + ".cmd.jsonl")

def _cmd_row_end(row, status, tests):
    """Run end (run_one, after the tests string is rebuilt): modules added by a command stay in it."""
    extra = [m for m in CMD["added"] if m not in tests]
    if not extra:
        return
    for m in extra:
        if status.get(m) == "not run":
            status[m] = "error: not run" + (f" ({row['error'][:120]})" if row.get("error") else "")
    row["tests"] = ",".join(m for m in list(tests) + extra if status.get(m) not in ("skipped by user", "force-ended by user", "dropped by user")) or "none"

def _cmd_sast_attempts(path, name, ctx):
    """After the run's sast json (path) is written: the sets of earlier attempts, in <name>.attempt<N>.json beside it."""
    root, ext = os.path.splitext(path)
    for n, sets in sorted(CMD["store_att"].items()):
        try:
            with open(f"{root}.attempt{n}{ext}", "w", encoding="utf-8") as f:
                json.dump({"model": name, "ctx": ctx, "sets": sets}, f, indent=1)
        except OSError:
            pass

def req_label(e):
    """'POST /tokenize: <error>' for an exception raised by http(), else 'TypeName: <error>'."""
    return f"{getattr(e, 'bench_req', None) or type(e).__name__}: {e}"

def _http_once(method, path, body, timeout, box=None):
    """One request over http.client (not urllib), so that the main thread holds the connection object and can
    close it (_abandon).  Errors keep their earlier shape: URLError for connect/send failures, RuntimeError
    "HTTP <code>: <body>" for an error status."""
    remote = state.REMOTE is not None and (path == "/v1/chat/completions" or path in ("/tokenize", "/props") and _remote_llama())
    headers, key = {"Content-Type": "application/json", "Connection": "close"}, None
    if remote:
        u, path, headers, body, key = _remote_request(body, path)     # raises before any request when the key is missing
    else:
        u = urllib.parse.urlsplit(BASE)
    data = json.dumps(body).encode() if body is not None else None
    conn = (http_client.HTTPSConnection if u.scheme == "https" else http_client.HTTPConnection)(u.hostname, u.port, timeout=timeout)
    if box is not None:
        box["conn"] = conn
    try:
        try:
            conn.connect()
            if box is not None and box.get("dead"):
                raise OSError("request abandoned")
            conn.request(method, path, body=data, headers=headers)
        except OSError as e:
            raise urllib.error.URLError(e)      # the server never received the request
        r = conn.getresponse()
        text = r.read().decode("utf-8", "replace")
        if r.status >= 400:
            if remote:
                raise _remote_error(r, text, u.hostname, key)
            raise RuntimeError(f"HTTP {r.status}: {text[:300]}")
        return json.loads(text)
    except Exception as e:
        if key and key in str(e):       # defence in depth: no exception text leaves here with the key in it
            msg = str(getattr(e, "reason", e)).replace(key, "***")
            if isinstance(e, urllib.error.URLError) and not isinstance(e, urllib.error.HTTPError):
                raise urllib.error.URLError(msg) from None      # still a connect/send failure, still retried
            raise RuntimeError(f"{type(e).__name__}: {msg}") from None
        raise
    finally:
        conn.close()

class RemoteHTTPError(RuntimeError):
    """An error status from the remote endpoint: "HTTP <code> from <host>: ...", with .status and .retry_after (s or None)."""
    def __init__(self, msg, status, retry_after=None):
        super().__init__(msg)
        self.status, self.retry_after = status, retry_after

def _remote_request(body, path="/v1/chat/completions"):
    """(url parts, path, headers, body) of a chat request to REMOTE, plus the key (only for scrubbing error text).
    Another path (/tokenize, /props: "server": "llama" only) goes to the server root with the body as it is.
    Raises RuntimeError naming the env var when it is missing or empty; the key itself goes into the header only."""
    rc = state.REMOTE
    u = urllib.parse.urlsplit(rc["endpoint"])
    key = None
    if rc["api_key_env"]:
        key = os.environ.get(rc["api_key_env"]) or ""
        if not key.strip():
            raise RuntimeError(f"remote endpoint {u.hostname}: env var {rc['api_key_env']} is missing or empty")
        if key != key.strip() or not key.isascii() or not key.isprintable():    # else http.client puts the key in its ValueError
            raise RuntimeError(f"remote endpoint {u.hostname}: env var {rc['api_key_env']} value has whitespace or control characters")
    headers = {"Content-Type": "application/json", "Connection": "close"}
    if key:
        headers["Authorization"] = "Bearer " + key
    if path != "/v1/chat/completions":
        return u, u.path.rstrip("/").removesuffix("/v1") + path, headers, body, key
    drop = set(() if _remote_llama() else REMOTE_DROP) | set(rc["drop_fields"])
    if not state.TEMP_SET:          # temperature not set (--temp, entry profile): sent to a remote endpoint only when it is
        drop.add("temperature")
    b = {"model": rc["api_model"]}
    b.update((k, v) for k, v in (body or {}).items() if k not in drop and k != "model")
    if rc["max_tokens_field"] != "max_tokens" and "max_tokens" in b:
        b[rc["max_tokens_field"]] = b.pop("max_tokens")
    return u, u.path.rstrip("/") + "/chat/completions", headers, b, key

def _remote_error(r, text, host, key):
    """RemoteHTTPError for an error status; the response text is never shown for 401/403 and the key is scrubbed from the rest."""
    if r.status in (401, 403):
        env = state.REMOTE["api_key_env"]
        why = f"the key in env var {env} was refused" if env else "no API key is configured (api_key_env unset)"
        return RemoteHTTPError(f"HTTP {r.status} from {host}: {why}", r.status)
    wait = None
    ra = r.getheader("Retry-After")
    if ra:
        try:
            wait = max(0.0, float(ra))
        except ValueError:
            try:
                import email.utils
                wait = max(0.0, email.utils.parsedate_to_datetime(ra).timestamp() - time.time())
            except (TypeError, ValueError, IndexError):
                wait = None
    shown = (text.replace(key, "***") if key else text)[:300]      # scrub before cutting, so no key prefix survives
    return RemoteHTTPError(f"HTTP {r.status} from {host}: {shown}", r.status, wait)

def _abandon(box):
    """Close an in-flight request's connection from the main thread: shutdown() takes effect at once even
    though the worker thread is blocked reading, and linger 0 makes the close a reset, so llama-server sees
    the client gone and cancels the generation instead of holding the only slot."""
    box["dead"] = True
    conn = box.get("conn")
    sock = getattr(conn, "sock", None)
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if os.name == "nt" else "ii", 1, 0))
        except OSError:
            pass
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        if conn is not None:
            conn.close()
    except Exception:
        pass

# ----------------------------------------------------------------- per-model profile (sampling, system prefix)

def with_prefix(messages):
    """The messages as sent: SYSTEM_PREFIX + blank line in front of the first message when it is a system message,
    else a new system message.  Works on a copy (the modules reuse their lists across turns); no prefix = same list."""
    if not state.SYSTEM_PREFIX:
        return messages
    first = messages[0] if messages else None
    if isinstance(first, dict) and first.get("role") == "system" and isinstance(first.get("content"), str):
        return [dict(first, content=state.SYSTEM_PREFIX + "\n\n" + first["content"])] + list(messages[1:])
    return [{"role": "system", "content": state.SYSTEM_PREFIX}] + list(messages)

def _profiled(inner):
    """Wrap chat() so that every module (including scan/scanplus/juiceshop, which are handed chat) sends the prefix and
    the recorder logs the messages actually sent.  A wrapper instead of an edit inside chat() on purpose: the module
    fingerprints hash chat's source (inspect.getsource follows __wrapped__), so earlier results keep matching.
    With submit on (_submit_kb) a module's forced final offers the submit tools, and the test gets _submit_reply's reply."""
    import functools
    @functools.wraps(inner)
    def chat(messages, max_tokens, tools=None, cache_prompt=False):
        # cache_prompt is forced True: the fingerprinted callers cannot be changed, and reuse does not change the messages sent.
        # The speed tests (gen, prefill) keep the caller's flag: a cached prompt would falsify prefill's prompt-read speed.
        cache = cache_prompt or KEYS.module not in RBUDGET_SKIP
        sent = _cutoff_rewrite(messages)    # cutoff_guard (#141): a cut-off call's tool message explained; else messages itself
        kb = _submit_kb()
        if kb is not None:
            SUBMIT_OUT["r"] = None
            if _forced_why(messages, tools):
                tools = submit.schemas(kb.module)
        if not state.SEND_REASONING:
            resp = inner(with_prefix(sent), max_tokens, tools=tools, cache_prompt=cache)
            return resp if kb is None else _submit_reply(kb, resp)
        resp = inner(with_prefix(_fit_reasoning(with_reasoning(sent), sent, max_tokens, tools)), max_tokens, tools=tools, cache_prompt=cache)
        if kb is not None:
            resp = _submit_reply(kb, resp)
        remember_reasoning(messages, resp)
        return resp
    return chat

def _fit_reasoning(withr, plain, max_tokens, tools):
    """#178: the messages with remembered reasoning (withr, from with_reasoning(plain)) as sent: when the prompt they make
    (with the system prefix and the tools; _rbudget_prompt, one /tokenize call only when its byte count does not fit; a
    hosted endpoint: characters / 3.5) leaves less than max_tokens + RBUDGET_MARGIN free in the run's context
    (state.RBUDGET_CTX), the reasoning is left off the oldest assistant turns first until the estimate fits (each turn's
    share estimated from its bytes at the prompt's own tokens-per-byte), the newest kept longest; REASON_TRIM_N counts the
    request.  Fits, nothing remembered, or the context unknown: withr itself (the body as before)."""
    ctx = state.RBUDGET_CTX
    if (not isinstance(ctx, int) or isinstance(ctx, bool) or ctx <= 0 or not isinstance(max_tokens, int)
            or isinstance(max_tokens, bool) or all(a is b for a, b in zip(withr, plain))):
        return withr
    limit = ctx - max_tokens - RBUDGET_MARGIN
    body = dict({"messages": with_prefix(withr)}, **({"tools": tools} if tools else {}))
    est = _rbudget_prompt(body, limit, ask=state.REMOTE is None or _remote_llama())
    if est <= limit:
        return withr
    ratio = est / max(1, _rbudget_prompt(body, float("inf")))      # tokens per byte (the upper bound counts bytes)
    out = list(withr)
    for i, m in enumerate(withr):
        if est <= limit:
            break
        if m is plain[i]:
            continue            # no reasoning added at this position
        est -= int(len(str(m.get("reasoning_content") or "").encode("utf-8")) * ratio) + 1
        out[i] = plain[i]
    REASON_TRIM_N[KEYS.module] = REASON_TRIM_N.get(KEYS.module, 0) + 1      # (est > limit: at least the oldest was left off)
    return out

# --send-reasoning.  The multi-turn tests rebuild every assistant turn from content and tool_calls only, so the server
# never sees the model's earlier reasoning.  With the flag on, the wrapper keeps each response's reasoning_content and adds
# it (field "reasoning_content", the name llama.cpp's /v1/chat/completions parser and the chat templates read) to that
# same assistant message in the COPY sent with later requests of the same conversation.  A turn is identified by its
# position in the caller's list AND by its content plus tool-call ids, so an empty-content tool-call turn is matched
# safely and nothing is attached to a message the caller changed.  The memory is cleared at run start (_sig_start) and at
# module end (_sig_module_end), so a later run or a later attempt of the same module starts empty.  with_reasoning also
# resets it when the module name changes, the list is shorter than the previous request, or the first user message differs.
# A reply with no reasoning drops the remembered entry at that position, so a later request does not reuse it.
_REASONING = {"module": None, "n": 0, "first": None, "turns": {}}

def _key_args(a):
    """Tool-call arguments as the turn key holds them: unchanged when they parse as a JSON object, else "{}" (what
    history_tool_calls puts in the history copy), so a turn with cut-off arguments still matches its own reasoning."""
    try:
        ok = isinstance(parse_args({"arguments": a}), dict)        # the same test history_tool_calls makes
    except Exception:
        ok = False
    return a if ok else "{}"

def _turn_key(m):
    return json.dumps([m.get("content") or "", [[tc.get("id"), (tc.get("function") or {}).get("name"), _key_args((tc.get("function") or {}).get("arguments"))]
                                                  for tc in m.get("tool_calls") or [] if isinstance(tc, dict)]], sort_keys=True, default=str)

def _first_user(messages):
    return next((m.get("content") for m in messages if isinstance(m, dict) and m.get("role") == "user"), None)

def with_reasoning(messages):
    """The caller's messages with remembered reasoning added to the assistant turns it belongs to (a copy; the caller's
    list and dicts are not touched).  Resets the memory when this is another module or another conversation."""
    st = _REASONING
    if st["module"] != KEYS.module or len(messages) < st["n"] or _first_user(messages) != st["first"]:
        st.update(module=KEYS.module, n=0, first=_first_user(messages), turns={})
    st["n"] = len(messages)
    if not st["turns"]:
        return messages
    out = list(messages)
    for i, m in enumerate(messages):
        t = st["turns"].get(i)
        if t and isinstance(m, dict) and m.get("role") == "assistant" and "reasoning_content" not in m and t[0] == _turn_key(m):
            out[i] = dict(m, reasoning_content=t[1])
    return out

def remember_reasoning(messages, resp):
    """Keep the reasoning of the response just received, for the assistant turn the caller is about to append.
    A reply with no reasoning forgets that position, so an earlier reply's reasoning is not sent later."""
    try:
        m = resp["choices"][0]["message"]
        r = m.get("reasoning_content")
        pos = len(messages)
        if isinstance(r, str) and r.strip():
            _REASONING["turns"][pos] = (_turn_key({"content": m.get("content") or "", "tool_calls": m.get("tool_calls") or []}), r)
        else:
            _REASONING["turns"].pop(pos, None)
    except (KeyError, IndexError, TypeError, AttributeError):
        pass

def check_sampling(d):
    """A "sampling" object checked against SAMPLING_KEYS / SAMPLING_RANGE: returns a copy in SAMPLING_KEYS order without
    null values (top_k as int); ValueError names the problem.  Shared with the dashboard."""
    if not isinstance(d, dict):
        raise ValueError("sampling must be an object")
    for k in d:
        if k not in SAMPLING_KEYS:
            raise ValueError(f"unknown sampling key '{k}'; valid: {', '.join(SAMPLING_KEYS)}")
    out = {}
    for k in SAMPLING_KEYS:
        v, (lo, hi) = d.get(k), SAMPLING_RANGE[k]
        if v is None:
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
            raise ValueError(f"{k} must be a number from {lo} to {hi}")
        if k == "top_k" and v != int(v):
            raise ValueError("top_k must be an integer from 0 to 1000")
        out[k] = int(v) if k == "top_k" else v
    return out

def check_prefix(s):
    """A "system_prefix" value: a string of at most PREFIX_MAX characters without NUL; ValueError otherwise."""
    if not isinstance(s, str):
        raise ValueError("system_prefix must be a string")
    if len(s) > PREFIX_MAX or "\0" in s:
        raise ValueError(f"system_prefix must be at most {PREFIX_MAX} characters and contain no NUL")
    return s

def profile_of(mcfg):
    """(sampling, prefix, used) for one model entry.  Per value: explicit flag > the entry's "sampling" (unless
    --no-profile) > the default (temperature 0, the others None = not sent).  used = the entry's profile was applied."""
    prof = {} if state.NO_PROFILE else (mcfg.get("sampling") or {})
    eff = {k: state.CLI_SAMPLING[k] if state.CLI_SAMPLING.get(k) is not None else prof.get(k) for k in SAMPLING_KEYS}
    eff = {k: None if v is None else int(v) if k == "top_k" else float(v) for k, v in eff.items()}
    if eff["temperature"] is None:
        eff["temperature"] = 0.0
    prefix = "" if state.NO_PROFILE else (mcfg.get("system_prefix") or "")
    return eff, prefix, bool(not state.NO_PROFILE and (mcfg.get("sampling") or mcfg.get("system_prefix")))

def activate_profile(mcfg):
    """Make one model entry's effective settings the ones chat() sends; returns profile_of(mcfg)."""
    global PARALLEL_TOOL_CALLS
    state.FINAL_REASK = check_final_reask(mcfg.get("final_reask"))     # not part of the profile: --no-profile leaves it on
    PARALLEL_TOOL_CALLS = check_parallel_tool_calls(mcfg.get("parallel_tool_calls"))     # likewise not part of the profile
    eff, prefix, used = profile_of(mcfg)
    state.TEMPERATURE = eff["temperature"]
    state.TEMP_SET = temp_set(mcfg)     # False: a remote endpoint gets no temperature (_remote_request); local requests unchanged
    state.SAMPLING_EXTRA = {k: eff[k] for k in SAMPLING_KEYS[1:] if eff[k] is not None}
    state.SYSTEM_PREFIX = prefix
    state.EFFORT = effort_of(mcfg)
    return eff, prefix, used

def sampling_text(eff):
    return ", ".join(f"{k} {eff[k]:g}" for k in SAMPLING_KEYS if eff.get(k) is not None)

def msg_of(resp):
    return resp["choices"][0]["message"]

def timings(resp):
    t = resp.get("timings") or {}
    u = resp.get("usage") or {}
    return {"prompt_n": t.get("prompt_n", u.get("prompt_tokens")),
            "pp": t.get("prompt_per_second"),
            "gen_n": t.get("predicted_n", u.get("completion_tokens")),
            "tg": t.get("predicted_per_second")}

class _ToolTap:
    """scan, scanplus and juiceshop record no tool results themselves (their files are fingerprinted whole and cannot import
    bench_fit), so their chat wrapper does: after(messages, resp) keeps a reply's tool calls, the id of the request it
    answered (REC.last_id: a reply with tool calls is never continued, and a final re-ask, forced or natural, only follows a reply without them) and the
    test's message list; before(messages), ahead of the next request on that same list object, records the tool messages
    the test appended behind that reply's assistant message as tool_result events with that id, then forgets them.  So a
    retried request, a later turn, a final re-ask or a new pass (a new list) never records one twice or under another
    reply.  Name and arguments come from the reply's own call (by tool_call_id, else by position), parsed as the test
    parses them; valid is False only when they do not parse to an object.  Results after a conversation's last request
    (none normally: the final reply calls no tools) are not recorded.  Never raises."""
    def __init__(self):
        self.p = None       # (message list, index of the reply's assistant message, request id, the reply's tool calls)

    def before(self, messages):
        p, self.p = self.p, None
        try:
            if p is None or messages is not p[0] or len(messages) <= p[1] or (messages[p[1]] or {}).get("role") != "assistant":
                return
            _, n, rid, tcs = p
            used = set()
            for k, tm in enumerate(messages[n + 1:]):
                if not isinstance(tm, dict) or tm.get("role") != "tool":
                    break
                j = next((i for i, tc in enumerate(tcs) if i not in used and tc.get("id") and tc.get("id") == tm.get("tool_call_id")),
                         k if k < len(tcs) and k not in used else None)
                if j is None:
                    continue
                used.add(j)
                fn = tcs[j].get("function") or {}
                try:
                    pargs = parse_args(fn)
                except Exception:
                    pargs = None
                state.REC.tool_result(fn.get("name", ""), pargs, tm.get("content"), isinstance(pargs, dict), rid=rid)
        except Exception:
            pass

    def after(self, messages, resp):
        try:
            tcs = [tc for tc in (msg_of(resp).get("tool_calls") or []) if isinstance(tc, dict)]
            if tcs and isinstance(messages, list):
                self.p = (messages, len(messages), getattr(state.REC, "last_id", None), tcs)
        except Exception:
            pass
