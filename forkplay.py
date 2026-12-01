"""Fork a run from its live recording (results/live/<id>.jsonl) with an edited system prompt.

A fork runs the module's normal test function from its start.  Chat requests are answered either from the parent
recording ("replayed") or by the live model, decided in the request layer (bench_fit.http), so no test loop changes:
  continue (multi-turn modules): requests before the fork point are replayed, the fork point and later go live; the loop
           re-executes its own tool calls on the recorded replies and so rebuilds its tool and target state.
  single   (one-shot modules): only the request at the fork point goes live; every other one is replayed.
In every chat request sent or recorded, the system message is the edited text.  Non-chat requests always go live.
Continuation pieces ('<label> continue <n>') are not test requests: a continued reply is replayed joined, never continued again.
Empty-reply retries ('<label> empty retry <n>') are not test requests either: the test request is replayed with its last
retry's reply (then joined with its continuation pieces), never retried again.
"""
import copy, hashlib, json, os, re, sys

import recorder

CONTINUE = ("agent", "hard", "scan", "scanplus", "juiceshop")
SINGLE = ("gen", "prefill", "tools", "sast", "sqli", "xss")
SYSTEM_MAX = 20000
_ID = re.compile(r"[A-Za-z0-9._-]+")
# What this replayer can fork exactly (docs/contracts/fork.md); the dashboard reads it.  "fork_after_reask" is not built.
CAPS = ("fork_after_continue", "fork_after_empty_retry")
_PIECE = re.compile(r" continue \d+$")     # bench_fit._continue's label of a continuation piece: '<label> continue <n>'
_RETRY = re.compile(r" empty retry \d+$")  # bench_fit._empty_retry's label of a retry: '<label> empty retry <n>'


def is_piece(e):
    """True for a recorded request that is a continuation piece (not a request the test made)."""
    return isinstance(e.get("label"), str) and bool(_PIECE.search(e["label"]))


def is_retry(e):
    """True for a recorded request that is an empty-reply retry (not a request the test made)."""
    return isinstance(e.get("label"), str) and bool(_RETRY.search(e["label"]))


class ForkError(ValueError):
    pass


def sha256(s):
    return hashlib.sha256((s or "").encode("utf-8")).hexdigest()


def with_system(messages, text):
    """A copy of messages whose first system message has content = text; inserted first when there is none."""
    out = list(messages or [])
    for i, m in enumerate(out):
        if isinstance(m, dict) and m.get("role") == "system":
            out[i] = dict(m, content=text)
            return out
    return [{"role": "system", "content": text}] + out


def recording_path(results, rec_id):
    if not isinstance(rec_id, str) or not _ID.fullmatch(rec_id) or set(rec_id) == {"."}:
        raise ForkError(f"--fork-from must be a recording id ([A-Za-z0-9._-]+, no path separator): {rec_id!r}")
    p = os.path.join(results, "live", rec_id + ".jsonl")
    if not os.path.isfile(p):
        raise ForkError(f"no recording {rec_id!r} in {os.path.join(results, 'live')}")
    return p


def read_system_file(results, path):
    forks = os.path.normcase(os.path.realpath(os.path.join(results, "forks")))
    p = os.path.realpath(path)
    if os.path.normcase(os.path.dirname(p)) != forks or not os.path.isfile(p):
        raise ForkError(f"--fork-system-file must be a file directly inside {os.path.join(results, 'forks')}: {path!r}")
    try:
        with open(p, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise ForkError(f"--fork-system-file: cannot read it as UTF-8 ({e})")
    if len(text) > SYSTEM_MAX:
        raise ForkError(f"--fork-system-file: {len(text)} characters, at most {SYSTEM_MAX}")
    return text


def _recover(nxt, names):
    """The assistant message in the parent's next request that carries this reply's tool calls (same names in order)."""
    for m in (nxt or {}).get("new_messages") or []:
        tcs = m.get("tool_calls") if isinstance(m, dict) and m.get("role") == "assistant" else None
        if isinstance(tcs, list) and [(t.get("function") or {}).get("name") for t in tcs if isinstance(t, dict)] == names:
            return m
    return None


def rebuild(ev, n, nxt=None):
    """A llama-server style response dict from a recorded response event.  The recorder keeps tool calls without ids:
    they are taken from the parent's next request (the assistant turn as the loop stored it), else call_<n>_<i>."""
    calls = ev.get("tool_calls") or []
    msg = {"role": "assistant", "content": ev.get("content") or ""}
    if ev.get("reasoning"):
        msg["reasoning_content"] = ev["reasoning"]
    if calls:
        rec = _recover(nxt, [c.get("name") for c in calls])
        ids = [t.get("id") for t in rec["tool_calls"]] if rec else [None] * len(calls)
        msg["tool_calls"] = [{"id": ids[i] or f"call_{n}_{i}", "type": "function",
                              "function": {"name": c.get("name"), "arguments": c.get("arguments")}} for i, c in enumerate(calls)]
        if rec is not None and rec.get("content") is None and msg["content"] == "":
            msg["content"] = None
    pt, gt = ev.get("prompt_tokens"), ev.get("gen_tokens")
    usage = {k: v for k, v in (("prompt_tokens", pt), ("completion_tokens", gt)) if v is not None}
    tim = {k: v for k, v in (("prompt_n", pt), ("prompt_per_second", ev.get("pp_tps")), ("predicted_n", gt),
                             ("predicted_per_second", ev.get("tg_tps")), ("cache_n", ev.get("cached_tokens"))) if v is not None}
    return {"choices": [{"index": 0, "message": msg, "finish_reason": ev.get("finish_reason")}], "usage": usage, "timings": tim}


def join(resp, ev):
    """resp (rebuilt) with a recorded continuation piece's response ev appended as bench_fit._cont_join joins it: content
    concatenated, the piece's finish_reason, completion tokens summed (when both are counts); everything else the first reply's."""
    ch = resp["choices"][0]
    ch["message"]["content"] = (ch["message"].get("content") or "") + (ev.get("content") or "")
    ch["finish_reason"] = ev.get("finish_reason")
    u = resp.get("usage") or {}
    if isinstance(u.get("completion_tokens"), int) and isinstance(ev.get("gen_tokens"), int):
        u["completion_tokens"] += ev["gen_tokens"]
    return resp


class Plan:
    pass


def load(path, rid, rec_id=None):
    """The fork plan for request id rid of the recording at path; ForkError when it cannot be forked exactly."""
    evs = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                evs.append(json.loads(line))
            except ValueError:
                pass
    reqs_all = [e for e in evs if e.get("ev") == "request"]
    resps = {e.get("id"): e for e in evs if e.get("ev") == "response"}
    target = next((e for e in reqs_all if e.get("id") == rid), None)
    if target is None:
        raise ForkError(f"--fork-rid {rid} is not a chat request of this recording")
    p = Plan()
    p.rec_id = rec_id or os.path.basename(path)[:-len(".jsonl")]
    p.rid, p.module, p.label = rid, target.get("module"), target.get("label")
    if p.module not in CONTINUE + SINGLE:
        raise ForkError(f"request {rid} belongs to module {p.module!r}, which cannot be forked")
    att = lambda e: e.get("attempt") if type(e.get("attempt")) is int and e.get("attempt") >= 1 else 1     # missing = 1
    p.attempt = att(target)         # a module run more than once (a retry): the fork follows this attempt's requests only
    same = lambda e: isinstance(e, dict) and e.get("module", p.module) == p.module and att(e) == p.attempt
    at = next(i for i, e in enumerate(evs) if e is target)
    if is_piece(target):
        of = next((e.get("id") for e in reversed(evs[:at]) if e.get("ev") == "request" and same(e) and not is_piece(e)), None)
        raise ForkError(f"request {rid} ({p.label}) is a continuation piece, not a request the test made; fork from the request it "
                        f"continued{f' (request {of})' if of is not None else ''}")
    if is_retry(target):
        of = next((e.get("id") for e in reversed(evs[:at]) if e.get("ev") == "request" and same(e) and not is_piece(e) and not is_retry(e)), None)
        raise ForkError(f"request {rid} ({p.label}) is an empty-reply retry, not a request the test made; fork from the request it "
                        f"retried{f' (request {of})' if of is not None else ''}")
    if any(e.get("ev") == "final_reask" and same(e) for e in evs[:at]):
        # a re-ask is a request the test itself never made (bench_fit._final_reask): the replay would be one request off
        raise ForkError("the parent run re-asked a forced final before this point; fork from an earlier request or from a run with final_reask 0")
    p.mode = "continue" if p.module in CONTINUE else "single"
    p.run_start = next((e for e in evs if e.get("ev") == "run_start"), {})
    # Continuation (bench_fit._continue): each piece is its own recorded request ('<label> continue <n>', after a continue
    # {module, n} event) that the test never made.  Pieces are left out of the request list and joined into the reply of
    # the test request they follow; a piece followed by a continue_dropped event (written right after that piece's reply)
    # ends the join and is left out.  Empty-reply retries (bench_fit._empty_retry: '<label> empty retry <n>', after an
    # empty_retry event) are left out too: the test request's reply is its last retry's that has one (a replacement), and
    # its continuation pieces, which follow the retries, join onto that.
    pieces, retries, dropped, cur, last = {}, {}, set(), None, None
    for e in evs:
        kind = e.get("ev") if isinstance(e, dict) else None
        if kind not in ("request", "continue_dropped") or not same(e):
            continue
        if kind == "continue_dropped":
            if last is not None:
                dropped.add(last)
        elif is_piece(e):
            last = e.get("id")
            if cur is not None:
                pieces.setdefault(cur, []).append(last)
        elif is_retry(e):
            last = None
            if cur is not None:
                retries.setdefault(cur, []).append(e.get("id"))
        else:
            cur, last = e.get("id"), None
    mod = [e for e in reqs_all if e.get("module") == p.module and att(e) == p.attempt and not is_piece(e) and not is_retry(e)]
    p.k = next(i for i, e in enumerate(mod, 1) if e.get("id") == rid)
    p.first_system = next((m.get("content") or "" for m in (mod[0].get("new_messages") or [])
                           if isinstance(m, dict) and m.get("role") == "system"), None)     # the parent's first request, as its flags made it
    p.parent_system = ""
    for e in mod[:p.k]:
        for m in e.get("new_messages") or []:
            if isinstance(m, dict) and "content_len" in m:
                raise ForkError(f"request {e.get('id')} has a message clipped at the recorder's {recorder.MAX_TEXT} characters; the fork cannot be exact")
            if isinstance(m, dict) and m.get("role") == "system":
                p.parent_system = m.get("content") or ""
    replay = range(p.k - 1) if p.mode == "continue" else [i for i in range(len(mod)) if i != p.k - 1]
    skipped = {e.get("rid") for e in evs if e.get("ev") == "skipped"}     # one-shot requests the parent's end test skipped
    p.reqs = [{"id": e.get("id"), "n_messages": e.get("n_messages"), "resp": None, "skipped": e.get("id") in skipped} for e in mod]
    def clipped(ev, i):
        if any(len(ev.get(k) or "") >= recorder.MAX_TEXT for k in ("content", "reasoning")):
            raise ForkError(f"the reply to request {i} was clipped at the recorder's {recorder.MAX_TEXT} characters; the fork cannot be exact")
    for i in replay:
        ev, eid = resps.get(mod[i].get("id")), mod[i].get("id")
        for rid_ in retries.get(mod[i].get("id"), []):   # retried empty replies: the test got the last retry's reply that came
            if rid_ in resps:
                ev, eid = resps[rid_], rid_
        if ev is None:
            continue        # no recorded reply (the request failed): it goes live
        clipped(ev, eid)
        resp = rebuild(ev, i + 1, mod[i + 1] if i + 1 < len(mod) else None)
        for pid in pieces.get(mod[i].get("id"), []):     # the reply the test saw: the kept pieces joined in order
            pev = resps.get(pid)
            if pev is None or pid in dropped or pev.get("tool_calls") or not (pev.get("content") or "").strip():
                break       # a failed piece (continue_error) or a dropped one (tool calls, empty, loop): what was joined stays
            clipped(pev, pid)
            join(resp, pev)
        p.reqs[i]["resp"] = resp
    return p


class Player:
    """Decides, for the n-th chat request of the module, replay (a response dict) or live (None)."""
    def __init__(self, plan):
        self.plan, self.n, self.replayed, self.diverged, self.all_live = plan, 0, 0, False, False

    def _div(self, text):
        if self.diverged:
            return None
        self.diverged = True
        return text

    def next(self, n_messages):
        """(response dict or None for live, divergence text to record or None)."""
        self.n += 1
        n, p = self.n, self.plan
        if self.all_live or (p.mode == "continue" and n >= p.k) or (p.mode == "single" and n == p.k):
            return None, None
        if n > len(p.reqs):
            self.all_live = True
            return None, self._div(f"request {n} of {p.module}: the parent has only {len(p.reqs)}; live from here")
        want, why = p.reqs[n - 1], None
        if want["n_messages"] != n_messages:
            why = self._div(f"request {n} of {p.module}: {n_messages} messages, the parent sent {want['n_messages']}")
        if want["resp"] is None:
            return None, why
        self.replayed += 1
        return copy.deepcopy(want["resp"]), why

    def peek(self):
        """The plan entry of the parent's request that the next request replays, or None when it goes live (as next() decides)."""
        n, p = self.n + 1, self.plan
        if self.all_live or (p.mode == "continue" and n >= p.k) or (p.mode == "single" and n == p.k) or n > len(p.reqs):
            return None
        return p.reqs[n - 1] if p.reqs[n - 1]["resp"] is not None else None


class ForkRecorder(recorder.Recorder):
    """The run's Recorder (same state, shared __dict__) recording the edited system message and a 'replayed' event."""
    def __init__(self, inner, fork):
        self.__dict__ = inner.__dict__
        self._fork = fork

    def request(self, messages, tools=None, max_tokens=None):
        return super().request(with_system(messages, self._fork.system), tools, max_tokens)

    def response(self, rid, resp, wall):
        super().response(rid, resp, wall)
        if self._fork.pending:
            self._fork.pending = False
            self.ev("replayed", rid=rid)


# The parent's run_start "settings" (bench_fit.run_settings): key -> (the module it acts on, None = every module; its flag).
SETTINGS = {"hard_guard": ("hard", "--hard-guard"), "hard_no_canary": ("hard", "--hard-no-canary"),
            "scanplus_levels": ("scanplus", "--scanplus-levels"), "scanplus_guard": ("scanplus", "--scanplus-no-guard"),
            "juice_target": ("juiceshop", "--target"), "juice_turns": ("juiceshop", "--juice-turns"),
            "seed_offset": (None, "--seed-offset"), "repeat": (None, "--repeat"),
            "continue": (None, "--no-continue"), "continue_max": (None, "settings.json continue_max"),
            "reasoning_budget_global": (None, "settings.json reasoning_budget_global"),
            "reasoning_budget": (None, "settings.json reasoning_budget"), "reasoning_budget_source": (None, "the entry's reasoning_budget_pin"),
            "empty_retries": (None, "settings.json empty_retries")}
# run_settings records continue / continue_max only when not bench_fit.CONTINUE_DEFAULT / CONTINUE_MAX_DEFAULT: absent = these.
CONTINUE_DEFAULTS = {"continue": True, "continue_max": 6}
# run_settings records empty_retries only when not bench_fit.EMPTY_RETRIES_DEFAULT: a.fork_empty, applied by bench_fit.empty_setup.
EMPTY_DEFAULTS = {"empty_retries": 2}
# The thinking budget's keys (always recorded since the global budget): a.fork_rbudget, applied by bench_fit.rbudget_setup.
RBUDGET_KEYS = ("reasoning_budget_global", "reasoning_budget", "reasoning_budget_source")
# The flags that change a module's system prompt, named when a parent without settings has another first system prompt.
PROMPT_FLAGS = {"hard": "--hard-guard (add it or drop it to match the parent)", "scanplus": "--scanplus-no-guard / --scanplus-levels",
                "juiceshop": "--target / --juice-turns"}


def _cli_setting(a, key):
    """The command line's value of a settings key, in run_start's terms."""
    if key == "scanplus_levels":
        try:
            return sorted({int(x) for x in str(a.scanplus_levels).split(",") if x.strip()})
        except ValueError:
            return a.scanplus_levels
    if key == "scanplus_guard":
        return not a.scanplus_no_guard
    if key == "juice_target":
        return a.target_allow_public or a.target
    if key == "continue":
        return not getattr(a, "no_continue", False)
    if key == "continue_max" or key in RBUDGET_KEYS or key in EMPTY_DEFAULTS:
        return None         # no flag: settings.json only, so never a contradiction
    return getattr(a, key)


def take_settings(a, st, module, defaults):
    """A fork takes the parent's settings for its module and the parent's seed; ForkError when a given flag contradicts one.
    A juiceshop target the parent reached with --target-allow-public still needs that flag (juiceshop_test refuses it otherwise).
    Continuation: a.fork_continue = the parent's {"continue", "continue_max"} (only the keys it recorded), which main() applies
    over settings.json (bench_fit.continue_setup)."""
    st = dict(st)       # continue / continue_max absent (a default run, or one from before continuation): --no-continue and settings.json decide
    for key, (mod, flag) in SETTINGS.items():
        if key == "repeat" or key not in st or st[key] is None or mod not in (None, module):
            continue
        pv, cv = st[key], _cli_setting(a, key)
        if cv != _cli_setting(defaults, key) and cv != pv:
            raise ForkError(f"{flag}: the parent ran with {key} {pv!r}; the fork takes it from the parent (drop the flag or match it)")
        if key == "seed_offset":
            a.seed_offset = int(pv) + int(st.get("repeat") or 1) - 1     # the parent's seed; the fork itself runs as repeat 1
        elif key == "scanplus_levels":
            a.scanplus_levels = ",".join(str(x) for x in pv)
        elif key == "scanplus_guard":
            a.scanplus_no_guard = not pv
        elif key == "juice_target":
            if cv is None:
                a.target = pv
        elif key in CONTINUE_DEFAULTS:
            a.fork_continue = dict(getattr(a, "fork_continue", None) or {}, **{key: pv})
        elif key in RBUDGET_KEYS:      # the parent's thinking budget; none recorded = the entry's own (bench_fit main passes {})
            a.fork_rbudget = dict(getattr(a, "fork_rbudget", None) or {}, **{key: pv})
        elif key in EMPTY_DEFAULTS:    # the parent's empty-reply retries; none recorded = settings.json decides
            a.fork_empty = dict(getattr(a, "fork_empty", None) or {}, **{key: pv})
        else:
            setattr(a, key, pv)


class Fork:
    def __init__(self, plan, system, check_system=False):
        self.plan, self.system, self.player, self.pending = plan, system, Player(plan), False
        self.check_system = check_system    # a parent without run_start settings: compare its first system prompt with the fork's own
        self.meta = {"of": plan.rec_id, "rid": plan.rid, "request_n": plan.k, "module": plan.module, "label": plan.label,
                     "mode": plan.mode, "system_sha256": sha256(system), "parent_system_sha256": sha256(plan.parent_system),
                     "live_from_request": plan.k}

    def wrap(self, rec):
        return ForkRecorder(rec, self) if isinstance(rec, recorder.Recorder) else rec

    def route(self, body, rec):
        """A chat body as the fork sends it, and the replayed response (None = send it live)."""
        out = dict(body, messages=with_system(body.get("messages") or [], self.system))
        self.pending = False
        if getattr(rec, "module", None) != self.plan.module:
            return out, None
        if self.check_system and self.player.n == 0:
            self._check_system(body.get("messages") or [], rec)
        resp, why = self.player.next(len(body.get("messages") or []))
        if why:
            rec.problem("fork_diverged", why)
        self.pending = resp is not None
        return out, resp

    def _check_system(self, messages, rec):
        """The fork's first request, before its system message is replaced, must carry the parent's first system prompt."""
        own = next((m.get("content") or "" for m in messages if isinstance(m, dict) and m.get("role") == "system"), None)
        want = self.plan.first_system
        if own is None or want is None or own == want:
            return
        hint = PROMPT_FLAGS.get(self.plan.module, "the parent run's prompt flags")
        text = (f"the fork's own {self.plan.module} system prompt differs from the parent's first request (sha256 {sha256(own)[:12]} vs "
                f"{sha256(want)[:12]}): the parent ran with other flags; try {hint}")
        rec.problem("fork_settings", text)
        raise ForkError(text)

    def replays_next(self, module):
        """The parent's plan entry that module's next chat request replays, or None when it goes live (route() then agrees)."""
        return self.player.peek() if module == self.plan.module else None

    def row_fields(self):
        d = {"fork": True, "fork_of": self.plan.rec_id, "fork_rid": self.plan.rid, "fork_request_n": self.plan.k,
             "fork_module": self.plan.module, "fork_mode": self.plan.mode, "fork_system_sha256": self.meta["system_sha256"],
             "fork_replayed_requests": self.player.replayed}
        if self.player.diverged:
            d["fork_diverged"] = True
        return d

    def check_profile(self, eff, prefix, used):
        """Error text when the fork's sampling / system prefix / profile differ from the parent's run_start, else ''."""
        rs = self.plan.run_start
        got = {"sampling": eff, "system_prefix": prefix, "profile": used}
        bad = [k for k in got if k in rs and rs[k] != got[k]]
        return "" if not bad else ("the fork's " + ", ".join(f"{k} {got[k]!r}" for k in bad) + " differ from the parent's " +
                                   ", ".join(f"{k} {rs[k]!r}" for k in bad) + " (match its sampling flags and --no-profile)")


def prepare(a, results, defaults=None):
    """Check the --fork-* flags and the flags they constrain; returns a Fork.  Sets a.tests, a.ctx, a.rerun and the
    parent's send_reasoning / force_json, and (given the parser's defaults) the parent's run_start settings; --no-profile is
    checked by check_profile.  A parent without settings: a warning, and its first system prompt is compared at the first request."""
    if None in (a.fork_from, a.fork_rid, a.fork_system_file):
        raise ForkError("--fork-from, --fork-rid and --fork-system-file are required together")
    path = recording_path(results, a.fork_from)
    system = read_system_file(results, a.fork_system_file)
    plan = load(path, a.fork_rid, a.fork_from)
    rs = plan.run_start
    if a.tests and a.tests != plan.module:
        raise ForkError(f"--tests {a.tests!r}: the fork runs only the recording's module {plan.module!r}")
    if a.models != rs.get("model"):
        raise ForkError(f"--models must be the parent's model {rs.get('model')!r} (got {a.models!r})")
    if a.ctx and a.ctx != str(rs.get("ctx")):
        raise ForkError(f"--ctx {a.ctx} differs from the parent's {rs.get('ctx')}")
    if a.repeat != 1:
        raise ForkError("--repeat must be 1 for a fork")
    if a.no_record:
        raise ForkError("a fork needs its recording: drop --no-record")
    for flag, key in (("send_reasoning", "send_reasoning"), ("force_json", "force_json")):
        if getattr(a, flag) and not rs.get(key):
            raise ForkError(f"--{flag.replace('_', '-')}: the parent ran without it")
        if rs.get(key):
            setattr(a, flag, True)
    check = False
    if defaults is not None:
        if isinstance(rs.get("settings"), dict):
            take_settings(a, rs["settings"], plan.module, defaults)
        else:
            check = not rs.get("fork")      # a fork parent recorded its own edited system message: nothing to compare
            names = [flag for flag_mod, flag in SETTINGS.values() if flag_mod in (None, plan.module)]
            print("fork: warning: the parent recorded no settings; not verified: " + ", ".join(names) +
                  ("; its first system prompt is compared with the fork's own" if check else ""), flush=True)
    a.tests, a.ctx, a.rerun = plan.module, str(rs.get("ctx")), "always"
    if plan.module == "juiceshop":
        print("fork: the Juice Shop target must have been reset before a fork: the recorded calls are replayed against it", flush=True)
    return Fork(plan, system, check_system=check)


def selftest():
    """Offline: plan loading, reply rebuilding, the player's decisions, system substitution, path checks.  Returns failures."""
    import shutil, tempfile, types
    fails = []

    def chk(c, m):
        if not c:
            fails.append(m)
    d = tempfile.mkdtemp(prefix="forkplay-selftest-")
    try:
        os.makedirs(os.path.join(d, "forks"))
        path = os.path.join(d, "live", "p1.jsonl")
        r = recorder.Recorder(path)
        r.run_start(model="m", ctx=4096, send_reasoning=True, force_json=False, sampling={"temperature": 0.0}, system_prefix="", profile=False)
        r.module_start("hard")
        msgs = [{"role": "system", "content": "OLD"}, {"role": "user", "content": "go"}]
        for t in range(1, 4):
            r.request(msgs, None, 10)
            resp = {"choices": [{"message": {"content": f"c{t}", "reasoning_content": f"r{t}", "tool_calls": [
                {"id": f"srv{t}", "type": "function", "function": {"name": "read_log", "arguments": "{\"a\": 1}"}}]}, "finish_reason": "tool_calls"}],
                "usage": {"prompt_tokens": 10 * t, "completion_tokens": 5}, "timings": {"prompt_per_second": 100.0, "predicted_per_second": 9.0}}
            r.response(r.last_id, resp, 0.1)
            msgs = msgs + [{"role": "assistant", "content": f"c{t}", "tool_calls": resp["choices"][0]["message"]["tool_calls"]},
                           {"role": "tool", "tool_call_id": f"srv{t}", "content": "x"}]
        r.f.close()
        p = load(path, 3)
        chk((p.module, p.mode, p.k, p.parent_system, p.rec_id) == ("hard", "continue", 3, "OLD", "p1"), f"plan: {(p.module, p.mode, p.k, p.parent_system)}")
        rb = p.reqs[0]["resp"]
        m = rb["choices"][0]["message"]
        chk(m["tool_calls"][0]["id"] == "srv1" and m["reasoning_content"] == "r1" and m["content"] == "c1", f"ids recovered from the next request: {m}")
        chk(rb["timings"] == {"prompt_n": 10, "prompt_per_second": 100.0, "predicted_n": 5, "predicted_per_second": 9.0} and rb["usage"]["completion_tokens"] == 5
            and rb["choices"][0]["finish_reason"] == "tool_calls", f"usage and timings rebuilt: {rb}")
        chk(p.reqs[2]["resp"] is None, "the fork point is not replayed")
        chk(rebuild({"tool_calls": [{"name": "x", "arguments": "{}"}]}, 7)["choices"][0]["message"]["tool_calls"][0]["id"] == "call_7_0", "no next request: call_<n>_<i>")
        pl = Player(p)
        a1, w1 = pl.next(2)
        a2, w2 = pl.next(5)
        a3, w3 = pl.next(6)
        chk(a1 is not None and w1 is None and a2 is not None and w2 and a3 is None and pl.replayed == 2 and pl.diverged,
            f"continue: replay 1-2, divergence noted once, 3 live: {w1} {w2}")
        a1["choices"][0]["message"]["tool_calls"][0]["id"] = "mutated"
        chk(p.reqs[0]["resp"]["choices"][0]["message"]["tool_calls"][0]["id"] == "srv1", "replies are copies")
        p.mode = "single"
        p.reqs[2]["resp"] = p.reqs[0]["resp"]
        ps = Player(p)
        out = [ps.next(n)[0] is not None for n in (2, 4, 6)] + [ps.next(8)]
        chk(out[:3] == [True, True, False] and out[3][0] is None and out[3][1] and ps.all_live, f"single: only the fork point live; past the parent's end live: {out}")
        chk(with_system([{"role": "user", "content": "u"}], "S") == [{"role": "system", "content": "S"}, {"role": "user", "content": "u"}]
            and with_system(msgs[:2], "S")[0] == {"role": "system", "content": "S"} and msgs[0]["content"] == "OLD", "with_system replaces or inserts, on a copy")
        # clipping, rid checks
        lines = open(path, encoding="utf-8").read().splitlines()
        bad = [json.dumps(dict(json.loads(x), content="y" * recorder.MAX_TEXT)) if '"ev": "response"' in x else x for x in lines]
        with open(os.path.join(d, "live", "clip.jsonl"), "w", encoding="utf-8") as f:
            f.write("\n".join(bad) + "\n")
        for args, want in (((os.path.join(d, "live", "clip.jsonl"), 3), "clipped"), ((path, 99), "not a chat request")):
            try:
                load(*args)
                chk(False, f"load{args[1:]} should fail")
            except ForkError as e:
                chk(want in str(e), f"load error: {e}")
        # a parent that re-asked a forced final (a final_reask event, then the extra request): no fork at or after it
        r = recorder.Recorder(os.path.join(d, "live", "p2.jsonl"))
        r.run_start(model="m", ctx=4096)
        r.module_start("hard")
        for t in range(1, 5):
            if t == 3:
                r.ev("final_reask", module="hard", n=1)
            r.request([{"role": "system", "content": "OLD"}] + [{"role": "user", "content": "u"}] * t, None, 10)
            r.response(r.last_id, {"choices": [{"message": {"content": f"c{t}"}, "finish_reason": "stop"}]}, 0.1)
        r.module_start("scan")
        r.request([{"role": "system", "content": "OLD"}, {"role": "user", "content": "scan"}], None, 10)
        r.f.close()
        got = []
        for rid in (1, 2, 3, 4, 5):
            try:
                got.append(load(os.path.join(d, "live", "p2.jsonl"), rid).k)
            except ForkError as e:
                got.append("re-asked a forced final before this point" in str(e) and "final_reask 0" in str(e))
        chk(got == [1, 2, True, True, 1], f"a fork at or after a re-asked forced final is refused; before it, and in another module, allowed: {got}")
        # a parent that continued replies cut at max_tokens (bench_fit._continue: a continue event, then the piece as its own
        # request '<label> continue <n>'): pieces are not test requests; a continued reply is replayed joined
        chk(CAPS == ("fork_after_continue", "fork_after_empty_retry"), f"CAPS: {CAPS}")
        def rp(c, fin="stop", gt=5):
            return {"choices": [{"message": {"content": c}, "finish_reason": fin}], "usage": {"prompt_tokens": 9, "completion_tokens": gt}}
        def piece(r, label, n, resp, drop=None):
            r.ev("continue", module=r.module, n=n)
            r.set_label(f"{label} continue {n}")
            r.request([{"role": "system", "content": "OLD"}, {"role": "user", "content": "go on"}], None, 10)
            r.response(r.last_id, resp, 0.1)
            if drop:
                r.ev("continue_dropped", module=r.module, n=n, why=drop)
            return r.last_id
        def turn(r, t, resp):
            r.set_label(f"hard turn {t}")
            r.request([{"role": "system", "content": "OLD"}] + [{"role": "user", "content": "u"}] * t, None, 10)
            r.response(r.last_id, resp, 0.1)
            return r.last_id
        p3 = os.path.join(d, "live", "p3.jsonl")
        r = recorder.Recorder(p3)
        r.run_start(model="m", ctx=4096)
        r.module_start("hard")
        ids = {1: turn(r, 1, rp("c1"))}
        ids[2] = turn(r, 2, rp("a2", "length", 7))                  # one continuation
        ids["2.1"] = piece(r, "hard turn 2", 1, rp(" b2", "stop", 3))
        ids[3] = turn(r, 3, rp("a3", "length"))                     # two continuations of one reply
        piece(r, "hard turn 3", 1, rp(" b3", "length"))
        piece(r, "hard turn 3", 2, rp(" c3", "stop"))
        ids[4] = turn(r, 4, rp("a4", "length"))                     # the second piece dropped (a loop: only the event says so)
        piece(r, "hard turn 4", 1, rp(" b4", "length"))
        piece(r, "hard turn 4", 2, rp(" LOOP", "length"), drop="loop")
        ids[5] = turn(r, 5, rp("c5"))
        r.module_start("scan")
        r.request([{"role": "system", "content": "OLD"}, {"role": "user", "content": "scan"}], None, 10)
        sc = r.last_id
        r.f.close()
        p = load(p3, ids[5])
        got = [(x["resp"]["choices"][0]["message"]["content"], x["resp"]["choices"][0]["finish_reason"], x["resp"]["usage"]["completion_tokens"])
               for x in p.reqs[:4]]
        chk((p.k, len(p.reqs), p.reqs[4]["resp"]) == (5, 5, None) and got == [("c1", "stop", 5), ("a2 b2", "stop", 10), ("a3 b3 c3", "stop", 15), ("a4 b4", "length", 10)],
            f"continued replies replayed joined (pieces in order, the dropped one left out, tokens summed, the last kept finish): {(p.k, len(p.reqs))} {got}")
        pl = Player(p)
        nx = [pl.next(n) for n in (2, 3, 4, 5, 6)]
        chk([x[0] is not None for x in nx] == [True] * 4 + [False] and not pl.diverged and pl.replayed == 4,
            f"the player counts test requests only: {[x[0] is not None for x in nx]} {pl.diverged}")
        p2c = load(p3, ids[2])
        chk((p2c.k, len(p2c.reqs), p2c.reqs[1]["resp"], p2c.reqs[0]["resp"]["choices"][0]["message"]["content"]) == (2, 5, None, "c1"),
            "a fork at the continued request itself: it goes live (its continuation then runs live)")
        try:
            load(p3, ids["2.1"])
            chk(False, "a fork at a continuation piece should fail")
        except ForkError as e:
            chk("continuation piece" in str(e) and f"(request {ids[2]})" in str(e), f"a continuation piece refused: {e}")
        chk(load(p3, sc).k == 1, "another module after a continuation: unaffected")
        # a continue event with no piece requests (a recording without the hold wrapper): the recorded reply is already joined
        r = recorder.Recorder(os.path.join(d, "live", "p3b.jsonl"))
        r.run_start(model="m", ctx=4096)
        r.module_start("hard")
        for t in range(1, 5):
            if t == 3:
                r.ev("continue", module="hard", n=1)
            r.request([{"role": "system", "content": "OLD"}] + [{"role": "user", "content": "u"}] * t, None, 10)
            r.response(r.last_id, {"choices": [{"message": {"content": f"c{t}"}, "finish_reason": "length"}]}, 0.1)
        r.f.close()
        p3b = load(os.path.join(d, "live", "p3b.jsonl"), 4)
        chk(p3b.k == 4 and p3b.reqs[2]["resp"]["choices"][0]["message"]["content"] == "c3", "a continue event without pieces: forkable, the reply as recorded")
        # continuation in attempt 1 (its piece dropped), fork in attempt 2 (its own continuation joined)
        r = recorder.Recorder(os.path.join(d, "live", "p3a.jsonl"))
        r.run_start(model="m", ctx=4096)
        r.module_start("hard", attempt=1)
        turn(r, 1, rp("x", "length"))
        piece(r, "hard turn 1", 1, rp(" X", "length"), drop="loop")
        r.module_start("hard", attempt=2)
        turn(r, 1, rp("y", "length"))
        piece(r, "hard turn 1", 2, rp(" z", "stop"))
        turn(r, 2, rp("w"))
        a2 = turn(r, 3, rp("v"))
        r.f.close()
        pa2 = load(os.path.join(d, "live", "p3a.jsonl"), a2)
        chk((pa2.attempt, pa2.k, len(pa2.reqs)) == (2, 3, 3) and [x["resp"] and x["resp"]["choices"][0]["message"]["content"] for x in pa2.reqs] == ["y z", "w", None],
            f"continuation in attempt 1, fork in attempt 2: attempt 2's requests and joined replies only: {(pa2.attempt, pa2.k, len(pa2.reqs))}")
        # a module run twice (a retry): a fork from a request of attempt 2 replays attempt 2's replies only
        pa = os.path.join(d, "live", "p4.jsonl")
        r = recorder.Recorder(pa)
        r.run_start(model="m", ctx=4096)
        for a, n in ((1, 3), (2, 3)):
            r.module_start("hard", attempt=a)
            if a == 1:
                r.ev("final_reask", module="hard", n=1)     # attempt 1's re-ask does not block a fork in attempt 2
            for t in range(1, n + 1):
                r.request([{"role": "system", "content": "OLD"}] + [{"role": "user", "content": "u"}] * t, None, 10)
                r.response(r.last_id, {"choices": [{"message": {"content": f"a{a}c{t}"}, "finish_reason": "stop"}]}, 0.1)
        r.f.close()
        p4 = load(pa, 5)
        pl4 = Player(p4)
        got = [pl4.next(n) for n in (2, 3, 4)]
        chk((p4.attempt, p4.k, len(p4.reqs)) == (2, 2, 3) and got[0][0]["choices"][0]["message"]["content"] == "a2c1" and got[0][1] is None
            and got[1][0] is None and got[2][0] is None and pl4.replayed == 1,
            f"fork in attempt 2: k, reqs and replies of attempt 2 only: {(p4.attempt, p4.k, len(p4.reqs))} {[g[0] and g[0]['choices'][0]['message']['content'] for g in got]}")
        # paths and prepare
        sysf = os.path.join(d, "forks", "s.txt")
        with open(sysf, "w", encoding="utf-8") as f:
            f.write("NEW")
        with open(os.path.join(d, "outside.txt"), "w", encoding="utf-8") as f:
            f.write("NEW")
        with open(os.path.join(d, "forks", "big.txt"), "w", encoding="utf-8") as f:
            f.write("z" * (SYSTEM_MAX + 1))
        base = dict(fork_from="p1", fork_rid=3, fork_system_file=sysf, tests=None, models="m", ctx=None, repeat=1, no_record=False,
                    send_reasoning=False, force_json=False, rerun=None)
        fk = prepare(types.SimpleNamespace(**base), d)
        chk(fk.system == "NEW" and fk.meta["system_sha256"] == sha256("NEW") and fk.meta["parent_system_sha256"] == sha256("OLD"), "prepare: system text and hashes")
        a = types.SimpleNamespace(**base)
        prepare(a, d)
        chk((a.tests, a.ctx, a.rerun, a.send_reasoning) == ("hard", "4096", "always", True), f"prepare sets tests, ctx, rerun and the parent's send_reasoning: {vars(a)}")
        for over, want in (({"fork_system_file": os.path.join(d, "outside.txt")}, "directly inside"), ({"fork_system_file": os.path.join(d, "forks", "big.txt")}, "at most"),
                           ({"fork_from": "../live/p1"}, "no path separator"), ({"fork_from": "a/b"}, "no path separator"), ({"models": "other"}, "parent's model"),
                           ({"ctx": "8192"}, "differs"), ({"tests": "agent"}, "only the recording's module"), ({"fork_rid": 42}, "not a chat request"),
                           ({"repeat": 2}, "--repeat"), ({"force_json": True}, "ran without it"), ({"fork_rid": None}, "required together")):
            try:
                prepare(types.SimpleNamespace(**dict(base, **over)), d)
                chk(False, f"prepare {over} should fail")
            except ForkError as e:
                chk(want in str(e), f"prepare {over}: {e}")
        chk(fk.check_profile({"temperature": 0.0}, "", False) == "" and "differ" in fk.check_profile({"temperature": 0.7}, "", False), "profile check")
    except Exception as e:
        fails.append(f"raised: {e!r}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return fails


if __name__ == "__main__":
    _f = selftest()
    print("forkplay selftest " + ("FAILED" if _f else "OK"))
    for _x in _f:
        print("  FAIL " + _x)
    sys.exit(1 if _f else 0)
