"""Alerts and updates for the dashboard's bell (docs/contracts/alerts.md): what is detected, kept and served.

Stands alone on purpose: it imports nothing of the dashboard, bench_fit or engine.  Its inputs are functions the dashboard
hands to Monitor (the gateway's log files, the queue's items, the lanes' models, the thresholds, a clock).

A trigger is one function marked @trigger(<type>, <source>) plus one entry in THRESHOLDS.  It only decides; Store folds
repeats, caps, saves and dismisses.  Prompt and reply text never goes into an event: only names, numbers and times.
Self-test: uv run --no-project python tests/alerts_selftest.py"""
import collections
import datetime
import json
import math
import os
import re
import sys
import threading
import time
import uuid

# the one settings block: settings.json's object "alerts", in this shape, overrides single values (seconds unless named otherwise)
THRESHOLDS = {
    "runaway": {"running_s": 180, "output_tokens": 8192},
    "client_gone": {"count": 3, "window_s": 300},
    "time_limit": {"duration_s": 590},
    "empty_answer": {},
    "agent_start": {"active_s": 600},       # an agent counts as active this long after its last call
    "queue": {},
    "model_change": {},
}
# planned triggers with no data source yet: type -> what is missing (docs/contracts/alerts.md)
LEFT_OUT = {
    "pool_full": "the use of a lane's context pool is not read anywhere",
    "slow_first": "the time to first token is only known when the call ends",
    "slow_tokens": "tokens per second per slot is only an estimate per finished call",
    "lane_trouble": "a restart between two health checks is not seen",
    "unit_finish": "the ledger has no pass counts",
    "framework_run": "the call records have no run id, so a framework run's start, resume and finish are not seen",
}
KEEP = 500                  # events kept
KEEP_REFS = 200             # calls remembered per event, so that one call never counts twice
EVIDENCE = 8                # evidence lines per event
FILES = 2                   # newest day files followed: a call can start on one UTC day and end on the next
INTERVAL_S = 15.0           # between two passes
LANES_EVERY_S = 60.0        # between two looks at the lanes' models
CATCH_UP_S = 86400          # calls older than this are not reported after the dashboard was off
RUNNING_MAX_S = 3600        # a call "started" longer ago than this lost its end line (its writer was stopped) ...
LOG_SILENT_S = 1800         # ... and so did every open call of a log silent this long (docs/contracts/prompt-stream.md)
QUEUE_ACTIVE = ("starting", "running")
QUEUE_DONE = ("ok", "failed", "timed_out", "cancelled", "skipped", "interrupted")
LAN_HIDDEN = ("model_change", "run_start", "run_resume", "run_finish")    # as /api/lanes and /api/queue: not for a locked remote device


def thresholds(override=None):
    """THRESHOLDS with the valid values of `override` (numbers above 0 of known names); anything else is ignored."""
    out = {t: dict(v) for t, v in THRESHOLDS.items()}
    for t, vals in (override.items() if isinstance(override, dict) else ()):
        for k, v in (vals.items() if t in out and isinstance(vals, dict) else ()):
            if k in out[t] and _num(v) is not None and v > 0:
                out[t][k] = v
    return out


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else None


def _text(v, n=120):
    """A name from a record as one short line that can be saved and sent (no half surrogate pair), or None."""
    if not isinstance(v, str) or not v.strip():
        return None
    return " ".join(v.encode("utf-8", "replace").decode("utf-8").split())[:n]


def _epoch(v):
    try:
        d = datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)).timestamp()
    except (ValueError, AttributeError, OverflowError, OSError):
        return None


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _said_nothing(messages):
    """True when a reply holds no text and no tool call (reasoning alone is no answer).  A writer leaves an empty field out."""
    for m in messages if isinstance(messages, list) else []:
        for p in (m.get("parts") if isinstance(m, dict) and isinstance(m.get("parts"), list) else []):
            if not isinstance(p, dict) or p.get("type") == "reasoning":
                continue
            if p.get("type") != "text" or str(p.get("content") or "").strip():
                return False
    return True


def call_of(e, log):
    """A prompt-stream record as the few fields the triggers read, or None when it is not a call record."""
    if not isinstance(e, dict) or not isinstance(e.get("span_id"), str) or e.get("status") not in ("started", "ok", "error"):
        return None
    a = e["attributes"] if isinstance(e.get("attributes"), dict) else {}
    start, end, ms = _epoch(e.get("start_time")), _epoch(e.get("end_time")), _num(a.get("lab.duration_ms"))
    fin = a.get("gen_ai.response.finish_reasons")
    err = _text(a.get("error.type"))
    return {"id": e["span_id"][:64], "log": log, "status": e["status"], "chat": a.get("gen_ai.operation.name") == "chat",
            "start": start, "end": end, "duration": ms / 1000 if ms is not None else end - start if end and start else None,
            "route": _text(a.get("lab.route")), "lane": _text(a.get("lab.lane")), "model": _text(a.get("gen_ai.request.model")),
            "caller": _text(a.get("lab.caller")), "agent": _text(a.get("gen_ai.conversation.id")),
            "finish": [x for x in map(_text, fin if isinstance(fin, list) else []) if x],
            "output": _num(a.get("gen_ai.usage.output_tokens")), "error": err,
            # before the first piece of a stream the gateway gives its own error, whose message starts with 499
            "gone": err in ("client_gone", "499") or bool(re.match(r"(?:\w+: *)?499\b", str(e.get("error_message") or ""))),
            "empty": _said_nothing(a.get("gen_ai.output.messages"))}


# ---------------------------------------------------------------- triggers
TRIGGERS = []       # (type, source, function)


def trigger(kind, source):
    """source "call": fn(call, mem, limits) for each record; "open": fn(call, now, limits) for each call still running, on
    each pass; "queue": fn(before, item, now) for each queue item; "lane": fn(lane, before, model, now) for each lane whose
    model was read.  Each returns an event or None.  `mem` is the trigger's own memory."""
    assert kind in THRESHOLDS, kind

    def add(fn):
        TRIGGERS.append((kind, source, fn))
        return fn
    return add


def _event(typ, severity, title, number, t, fold, ref, evidence, focus, lane=None, model=None, caller=None, route=None, update_only=False):
    """fold: repeats with the same type and fold are one row; ref: what happened, never counted twice."""
    return {"kind": "update" if severity == "mint" else "alert", "type": typ, "severity": severity, "title": title, "lane": lane, "model": model,
            "caller": caller, "route": route, "number": number, "t": t, "fold": [str(x or "") for x in fold], "ref": ref,
            "evidence": [_text(x, 240) for x in evidence if _text(x, 240)][:EVIDENCE], "focus": focus, "update_only": update_only}


def _call_event(typ, severity, title, number, c, t, evidence, fold=None, **kw):
    lines = [f"Route: {c['route']}" if c["route"] else "", f"Started: {iso(c['start'])}" if c["start"] else "", *evidence]
    return _event(typ, severity, title, number, t, fold or (c["lane"], c["route"]), c["id"], lines, {"page": "tap", "query": {"tp": c["log"]}},
                  c["lane"], c["model"], c["caller"], c["route"], **kw)


def _secs(v):
    return f"{v:,.0f} s"


@trigger("runaway", "open")
def runaway_open(c, now, limits):
    if c["chat"] and now - c["start"] > limits["running_s"]:
        ran = _secs(now - c["start"])
        return _call_event("runaway", "red", "Runaway generation", f"{ran}, still generating", c, now, [f"Duration when seen: {ran}, no end yet"])


@trigger("runaway", "call")
def runaway_end(c, mem, limits):
    if c["status"] == "started" or not c["chat"]:
        return None
    cut = "length" in c["finish"] and (c["output"] or 0) >= limits["output_tokens"]
    tokens = f"{c['output']:,} output tokens" if c["output"] is not None else ""
    ran = f"after {_secs(c['duration'])}" if c["duration"] is not None else ""
    number = f"{tokens}, stopped at the token limit" if cut else ", ".join(x for x in (f"ended {ran}".strip(), tokens) if x)
    return _call_event("runaway", "red", "Runaway generation", number, c, c["end"],
                       [f"Ended {ran}".strip(), f"Output: {tokens}" if tokens else "", f"Finish reason: {', '.join(c['finish']) or c['error'] or 'none'}"],
                       update_only=not cut)       # an end below the limit only completes the row its running call already has


@trigger("client_gone", "call")
def client_gone(c, mem, limits):
    if c["status"] != "error" or not c["gone"]:
        return None
    seen = mem.setdefault(c["route"], collections.deque(maxlen=10000))
    if c["id"] not in [i for _, i in seen]:
        seen.append((c["end"], c["id"]))
    while seen and c["end"] - seen[0][0] > limits["window_s"]:
        seen.popleft()
    if len(seen) >= limits["count"]:
        within = f"{limits['window_s'] / 60:g} min"
        return _call_event("client_gone", "amber", "Client gave up", f"{len(seen)} disconnects in {within}", c, c["end"],
                           [f"Disconnects on this route within {within}: {len(seen)}",
                            f"Last call ran {_secs(c['duration'])}" if c["duration"] is not None else ""], fold=(c["route"],))


@trigger("time_limit", "call")
def time_limit(c, mem, limits):
    if c["status"] == "error" and c["duration"] is not None and c["duration"] >= limits["duration_s"]:
        return _call_event("time_limit", "amber", "Call hit the time limit", _secs(c["duration"]), c, c["end"],
                           [f"Duration: {_secs(c['duration'])}", f"Error: {c['error'] or 'unknown'}"])


@trigger("empty_answer", "call")
def empty_answer(c, mem, limits):
    if c["status"] == "ok" and c["chat"] and c["empty"] and "tool_calls" not in c["finish"]:
        tokens = f"{c['output']:,} output tokens" if c["output"] is not None else None
        return _call_event("empty_answer", "amber", "Empty answer", f"{tokens}, no text and no tool call" if tokens else "no text and no tool call", c, c["end"],
                           [f"Output: {tokens}" if tokens else "", f"Finish reason: {', '.join(c['finish']) or 'none'}"])


@trigger("agent_start", "call")
def agent_start(c, mem, limits):
    if not c["chat"] or not c["agent"]:
        return None
    t, seen = c["end"] or c["start"], mem.setdefault(c["route"], {})
    new = c["agent"] not in seen
    seen[c["agent"]] = max(t, seen.get(c["agent"], t))
    if new:
        n = sum(1 for last in seen.values() if t - last <= limits["active_s"])
        return _call_event("agent_start", "mint", "New agent started", f"{n} agent{'' if n == 1 else 's'} active", c, t,
                           [f"Active on this route in the last {limits['active_s'] / 60:g} min: {n}"], fold=(c["route"], c["caller"]))


def _arg(args, *names):
    args = [str(x) for x in args] if isinstance(args, list) else []
    for i, x in enumerate(args):
        k, eq, v = x.partition("=")
        if k in names:
            return _text(v if eq else args[i + 1] if i + 1 < len(args) else None)
    return None


@trigger("queue", "queue")
def queue_item(before, it, now):
    """before: (state, attempts) at the last look; (None, 0) for an item not seen until now."""
    state, n = it.get("state"), it.get("attempts") or 0
    began, ended = _num(it.get("started_t")), _num(it.get("ended_t"))
    if state in QUEUE_ACTIVE and (before[0] not in QUEUE_ACTIVE or n != before[1]):
        typ, title = ("run_resume", "Benchmark resumed") if n > 1 else ("run_start", "Benchmark started")
        number, t = f"attempt {n}" if n > 1 else "", began or now
    elif state in QUEUE_DONE and before[0] not in QUEUE_DONE:
        typ, title = "run_finish", "Benchmark finished"
        ran = f" in {(ended - began) / 60:,.0f} min" if began and ended and ended >= began else ""
        number, t = str(state).replace("_", " ") + ran, ended or now
    else:
        return None
    tests = _arg(it.get("args"), "--tests", "--suite")
    return _event(typ, "mint", title, number or None, t, (it["id"],), f"{it['id']}:{n}:{typ}",
                  [f"Tests: {tests}" if tests else "", f"Result: {number}" if typ == "run_finish" else "",
                   f"Reason: {it.get('error') or it.get('reason')}" if typ == "run_finish" and (it.get("error") or it.get("reason")) else "",
                   f"Attempt: {n}" if n else ""],
                  {"page": "queue", "query": {}}, model=_arg(it.get("args"), "--models", "--model"), caller="llm-bench")


@trigger("model_change", "lane")
def model_change(lane, before, model, now):
    if before is not None and model != before:
        return _event("model_change", "mint", "Lane model changed", f"replaced {before}", now, (lane, model), f"{lane}:{now}",
                      [f"Before: {before}", f"Now: {model}"], {"page": "queue", "query": {}}, lane=lane, model=model)


# ---------------------------------------------------------------- storage
class Store:
    """At most KEEP events with their dismissed state, and how far the sources were read, in one JSON file."""
    FIELDS = {"id": str, "kind": str, "type": str, "severity": str, "title": str, "time": str, "last_time": str, "count": int, "evidence": list,
              "dismissed": bool, "fold": list, "refs": list}
    OPTIONAL = {"lane": str, "model": str, "caller": str, "route": str, "number": str, "focus": dict}

    def __init__(self, path):
        self.path, self.lock = path, threading.RLock()
        self.saving = threading.Lock()      # one writer at a time; taken before self.lock, which is never held during file work
        self.seq, self.events, self.seen, self.dirty = 0, [], {}, False
        try:
            with open(path, encoding="utf-8") as f:
                d = json.load(f)
            self.seq = d["seq"] if type(d["seq"]) is int else 0
            self.events = [e for e in d["events"] if self._valid(e)][-KEEP:]
            self.seen = d["seen"] if isinstance(d["seen"], dict) else {}
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            self.seq, self.events, self.seen = 0, [], {}      # missing or damaged: start empty

    @classmethod
    def _valid(cls, e):
        return (isinstance(e, dict) and all(type(e.get(k)) is t for k, t in cls.FIELDS.items()) and _epoch(e["last_time"]) is not None
                and all(k in e and (e[k] is None or type(e[k]) is t) for k, t in cls.OPTIONAL.items()))

    def add(self, ev):
        """Put one trigger's event in: a new row, one more of an open row, or (the same ref again) only fresher text."""
        ev = dict(ev)
        t, ref, only = iso(ev.pop("t")), ev.pop("ref"), ev.pop("update_only")
        with self.lock:
            same = [e for e in self.events if e["type"] == ev["type"]]
            row = next((e for e in same if ref in e["refs"]), None)     # whatever its fold: a start line can lack the lane its end line has
            if row is not None:
                if row["refs"][-1] != ref or (row["number"], row["evidence"]) == (ev["number"], ev["evidence"]):
                    return              # nothing new, or a later repeat already speaks for the row
            elif only:
                return
            else:
                row = next((e for e in same if e["fold"] == ev["fold"] and not e["dismissed"]), None)
                if row is None:
                    row = {"id": uuid.uuid4().hex[:16], "time": t, "last_time": t, "count": 0, "dismissed": False, "refs": []}
                    self.events.append(row)
                row["count"] += 1
                row["refs"] = [*row["refs"], ref][-KEEP_REFS:]
            row.update(ev, time=min(row["time"], t), last_time=max(row["last_time"], t))
            self.events.sort(key=lambda e: e["last_time"])
            del self.events[:-KEEP]
            self.seq += 1
            self.dirty = True

    def view(self, dismissed=False, hide=()):
        """The GET /api/alerts answer; `hide`: types left out altogether."""
        with self.lock:
            evs = [e for e in reversed(self.events) if e["type"] not in hide]
            open_ = [e for e in evs if not e["dismissed"]]
            return {"seq": self.seq, "events": [{k: v for k, v in e.items() if k not in ("fold", "refs")} for e in (evs if dismissed else open_)],
                    "unreviewed": {"alerts": sum(e["kind"] == "alert" for e in open_), "updates": sum(e["kind"] == "update" for e in open_)}}

    def dismiss(self, ids):
        """How many events this dismissed; an OSError (nothing saved) leaves them as they were."""
        with self.lock:
            hit = [e for e in self.events if e["id"] in set(ids) and not e["dismissed"]]
            for e in hit:
                e["dismissed"] = True
            self.seq += bool(hit)
        if hit:
            try:
                self.save()
            except OSError:
                with self.lock:
                    for e in hit:
                        e["dismissed"] = False
                    self.seq += 1
                    self.dirty = True
                raise
        return len(hit)

    def save(self):
        with self.saving:
            with self.lock:         # a request never waits for the disk
                data = json.dumps({"v": 1, "seq": self.seq, "seen": self.seen, "events": self.events})
                self.dirty = False
            tmp = f"{self.path}.tmp{os.getpid()}"
            try:
                os.makedirs(os.path.dirname(self.path), exist_ok=True)
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                for i in range(5):
                    try:
                        os.replace(tmp, self.path)
                        break
                    except PermissionError:         # Windows: a virus scanner or an editor has it open for a moment
                        if i == 4:
                            raise
                        time.sleep(0.05)
            except BaseException:
                self.dirty = True
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                raise


def dismiss_reply(store, body):
    """POST /api/alerts/dismiss {ids}: (http code, json)."""
    ids = body.get("ids")
    if set(body) - {"ids"}:
        return 400, {"error": "unknown field (only ids is accepted)"}
    if not isinstance(ids, list) or len(ids) > KEEP or not all(isinstance(x, str) and len(x) <= 80 for x in ids):
        return 400, {"error": f"ids must be a list of at most {KEEP} id strings"}
    try:
        return 200, {"ok": True, "dismissed": store.dismiss(ids)}
    except OSError:
        return 500, {"error": "could not save the dismissed alerts (a disk error on the machine running the dashboard)"}


# ---------------------------------------------------------------- the periodic pass
class Monitor:
    """step() is one pass: read what is new in each source, run the triggers, save when something changed.
    sources: {"logs": () -> {log id: path} of the gateway's day files, "queue": () -> its items or None, "lanes": () -> {lane:
    model or None} or None, "settings": () -> the "alerts" settings or None}.  One that raises is skipped for that pass."""

    def __init__(self, store, sources, clock=time.time):
        self.store, self.sources, self.clock = store, sources, clock
        self.at = {}            # log id -> [bytes read, bytes of it that are history: they only fill the memory]
        self.open = {}          # span id -> the call still running
        self.mem = {t: {} for t in THRESHOLDS}
        self.log_t = 0.0        # when a followed log last grew
        self.lanes_t = None
        self._said, self._stop, self._thread = set(), threading.Event(), None

    def start(self):
        self._thread = threading.Thread(target=self._loop, name="alerts", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            self._guard(self.step)
            self._stop.wait(INTERVAL_S)

    def _guard(self, fn, *a):
        """fn's answer, or None when it raised; each fault is printed once."""
        try:
            return fn(*a)
        except Exception as e:
            key = f"{type(e).__name__}: {e}"[:300]
            if key not in self._said and len(self._said) < 50:
                self._said.add(key)
                print(f"[dashboard] alerts: {key}", file=sys.stderr, flush=True)

    def step(self):
        now, limits = self.clock(), thresholds(self._guard(self.sources["settings"]))
        self._guard(self._logs, now, limits)
        self._guard(self._queue, now)
        now = self.clock()          # the logs can have taken long
        if self.lanes_t is None or not 0 <= now - self.lanes_t < LANES_EVERY_S:
            self.lanes_t = now
            self._guard(self._lanes, now)
        if self.store.dirty:
            self.store.save()

    def _run(self, source, *a, limits=None, emit=True):
        for typ, src, fn in TRIGGERS:
            if src == source:
                ev = fn(*a, *([self.mem[typ]] if source == "call" else []), *([limits[typ]] if limits else []))
                if ev and emit:
                    self.store.add(ev)

    def _seen(self, key, value):
        with self.store.lock:       # a dismissal may be saving
            if self.store.seen.get(key) != value:
                self.store.seen[key] = value
                self.store.dirty = True

    def _logs(self, now, limits):
        files = self.sources["logs"]() or {}
        ids = sorted(files)[-FILES:]
        if not ids:
            return
        saved = self.store.seen.get("logs")
        for lid in ids:
            self._guard(self._read, lid, files[lid], saved, now, limits)
        for lid in set(self.at) - set(ids):
            del self.at[lid]
        if now - self.log_t <= LOG_SILENT_S:
            for c in list(self.open.values()):
                if now - c["start"] > RUNNING_MAX_S:
                    del self.open[c["id"]]
                else:
                    self._run("open", c, now, limits=limits)
        at = {lid: v[0] for lid, v in self.at.items()}
        if saved is None or self.store.dirty:       # lines that gave no event give none again, so they need no save of their own
            self._seen("logs", at)

    def _read(self, lid, path, saved, now, limits):
        st = os.stat(path)
        self.log_t = max(self.log_t, st.st_mtime)
        if lid not in self.at:                  # the first ever look reports nothing old; later ones carry on where the last run stopped
            n = saved.get(lid, 0) if isinstance(saved, dict) else st.st_size
            self.at[lid] = [0, n if type(n) is int else st.st_size]
        at = self.at[lid]
        if st.st_size < at[0]:                  # rewritten: all of it is history
            at[:] = [0, st.st_size]
        if st.st_size == at[0]:
            return
        with open(path, "rb") as f:
            f.seek(at[0])
            for line in f:
                if not line.endswith(b"\n"):    # the writer is mid-write
                    break
                new, at[0] = at[0] >= at[1], at[0] + len(line)
                try:
                    c = call_of(json.loads(line), lid)
                except (ValueError, RecursionError):
                    continue
                if c is None or c["start"] is None or (c["status"] != "started" and c["end"] is None):
                    continue
                if c["status"] == "started":
                    self.open[c["id"]] = c
                else:
                    self.open.pop(c["id"], None)
                self._run("call", c, limits=limits, emit=new and now - (c["end"] or c["start"]) <= CATCH_UP_S)

    def _queue(self, now):
        items = self.sources["queue"]()
        if items is None:
            return
        before, after = self.store.seen.get("queue"), {}
        for it in items:
            if isinstance(before, dict):        # else the first ever look: nothing to compare with
                b = before.get(it["id"])
                self._run("queue", tuple(b) if isinstance(b, list) and len(b) == 2 else (None, 0), it, now)
            after[it["id"]] = [it.get("state"), it.get("attempts") or 0]
        self._seen("queue", after)

    def _lanes(self, now):
        lanes = self.sources["lanes"]()
        if lanes is None:
            return
        before = self.store.seen.get("lanes")
        before, after = before if isinstance(before, dict) else {}, {}
        for lane, model in lanes.items():
            lane, model = _text(lane), _text(model, 200)
            if model is None:                   # not answering now: the last known model still stands
                model = before.get(lane)
            else:
                self._run("lane", lane, before.get(lane), model, now)
            if model is not None:
                after[lane] = model
        self._seen("lanes", after)
