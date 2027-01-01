"""ARTEX tasks from their export files (docs/contracts/agent-monitor-artex-export.md), in the contract's shapes.
Read-only; a missing or half-written file gives the empty value."""
import datetime
import json
import math
import os
import time

from agent_monitor.plugins import claimed

SCHEMA = 1
MAX_BYTES = 20 * 1024 * 1024
NEAR = 120              # seconds between a conversation's first call and its row in calls.json, at most
MAX_CALLS = 2000        # the exporter keeps the newest; a full list may lack older ones
MAX_ADDRESSES, MAX_ADDRESS = 16, 200
ACTS = frozenset({"Bash"})     # the tools that act on the target, by whole name
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugin.json"), encoding="utf-8") as _f:
    CALLERS = frozenset(json.load(_f)["callers"])

RUN_STATUS = ("running", "ended", "failed", "interrupted")
AGENT_STATUS = ("running", "waiting", "done", "failed", "stopped")
LEVELS = ("critical", "error", "warning", "note")
POINT_STATE = ("untested", "clean", "vulnerable", "blocked")
# plan.json holds ARTEX's own words; any other one is `todo`, and the word stays in `raw`
STEP_STATE = {"open": "todo", "blocked": "todo", "running": "active", "done": "done", "confirmed": "done"}


class Run(dict):
    """A run as runs() lists it.  The folder is kept off the dict, so it is never sent, and a run
    made from anything else (a request, say) has none and reads nothing."""
    folder = None
    exported = None


def _dict(v):
    return v if isinstance(v, dict) else {}


def _str(v):
    if v is None or v == "":
        return None
    try:
        return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    except RecursionError:
        return None


def _num(v):
    return v if type(v) is int or type(v) is float and math.isfinite(v) else None


def _keep(**fields):
    """A field the export lacks is left out."""
    return {k: v for k, v in fields.items() if v is not None}


def _linked(path):
    return os.path.islink(path) or getattr(os.path, "isjunction", lambda p: False)(path)       # new in 3.12


def _load(folder, name):
    if not folder:
        return None
    try:
        path = os.path.join(folder, name)
        if _linked(folder) or _linked(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as f:
            return json.loads(f.read(MAX_BYTES).decode("utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


def _rows(run, name, key):
    rows = _dict(_load(getattr(run, "folder", None), name)).get(key)
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _epoch(v):
    try:
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v) if math.isfinite(v) else None
        t = datetime.datetime.fromisoformat(v)
        return (t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)).timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _word(row, field, words, fallback):
    """(the base's word, ARTEX's own).  A word the base does not have gives the fallback and is kept as ARTEX's."""
    said = _str(row.get(field))
    return (said, _str(row.get("raw"))) if said in words else (fallback, _str(row.get("raw")) or said)


def _folders(root):
    try:
        return [(e.name, e.path) for e in os.scandir(root) if e.is_dir()] if root else []
    except (OSError, TypeError, ValueError):
        return []


def _run(name, folder):
    task = _dict(_load(folder, "task.json"))
    if type(task.get("schema")) is not int or task["schema"] != SCHEMA:
        return None
    status, raw = _word(task, "status", RUN_STATUS, "ended" if task.get("ended") else "interrupted")
    run = Run(_keep(id=name, name=_str(task.get("name")) or name, target=_str(task.get("target")), status=status, raw=raw,
                    started=_str(task.get("started")), ended=_str(task.get("ended"))))
    run.folder, run.exported = folder, task.get("exported")
    said = task.get("addresses")
    run.addresses = tuple(dict.fromkeys(v for v in (said if isinstance(said, list) else ()) if isinstance(v, str) and len(v) <= MAX_ADDRESS))[:MAX_ADDRESSES]
    return run


def addresses(run):
    return getattr(run, "addresses", ())


def touch_args(name, args):
    """The arguments of a tool that acts on the target; None for one that only names it (a report) or is not known."""
    return args if isinstance(name, str) and name in ACTS else None


def runs(root):
    found = [r for r in (_run(*f) for f in _folders(root)) if r is not None]
    for r in found:     # over without saying when: it ends at its last export
        if r.get("status") != "running" and not r.get("ended") and _str(r.exported):
            r["ended"] = r.exported
    return sorted(found, key=lambda r: (_epoch(r.get("started")) or 0, r["id"]), reverse=True)


def _span(run):
    """(start, end) of a task; None for one that is not known.  A task that stopped without saying when ends at its last export."""
    if run.get("status") == "running":
        end = time.time() + 60
    else:
        end = _epoch(run["ended"] if "ended" in run else run.exported)
    return _epoch(run.get("started")), end


def _same(v, n):
    """The same number, however it is written: 500, 500.0 or "500"."""
    try:
        return v == n or float(v) == n
    except (TypeError, ValueError, OverflowError):
        return False


def _candidates(folder, first, counts):
    """The rows of calls.json that may be this call; None when the file cannot tell."""
    calls = _dict(_load(folder, "calls.json")).get("calls")
    if not isinstance(calls, list):
        return None
    found, times = [], []
    for row in map(_dict, calls):
        at = _epoch(row.get("time"))
        times.append(at)
        if not all(_same(row.get(k), n) for k, n in counts.items()):
            continue
        if at is None:                  # the same counts at no known time
            return None
        if abs(at - first) <= NEAR:
            if any(type(row[k]) is not int for k in counts):        # malformed: neither a match nor ruled out
                return None
            found.append(row)
    if len(calls) >= MAX_CALLS and min((t for t in times if t is not None), default=math.inf) > first - NEAR:
        return None                     # a second row may have been cut off
    return found


def _rival(name, folder, first, counts):
    """That other task may own the call too: it was on, or may have been, and has such a row or cannot tell."""
    other, rows = _run(name, folder), _candidates(folder, first, counts)
    if other is None:                   # not a task the monitor can read: only its calls.json speaks for it
        return bool(rows) or rows is None and os.path.lexists(os.path.join(folder, "calls.json"))
    began, end = _span(other)
    if began is not None and first < began or end is not None and first > end:
        return False
    return rows is None or bool(rows)


def match(run, conversation):
    """The role whose row in calls.json is the conversation's first call with token counts (those before it failed): equal counts, close in
    time, the only one.  No guess: else None."""
    conversation = _dict(conversation)
    folder, caller, used = getattr(run, "folder", None), conversation.get("caller"), _dict(conversation.get("first_usage"))
    counts = {k: used.get(k) for k in ("input_tokens", "output_tokens")}
    if not folder or not claimed(caller, CALLERS):
        return None
    if any(type(n) is not int or n < 0 for n in counts.values()) or not any(counts.values()):       # 0 and 0 is a failed call
        return None
    first, (began, end) = _epoch(conversation.get("first_time")), _span(run)
    used_at = _epoch(conversation["first_usage_time"]) if "first_usage_time" in conversation else first
    if None in (first, used_at, began, end) or not (began <= first <= end and began <= used_at <= end):
        return None
    rows = _candidates(folder, used_at, counts)
    if rows is None or len(rows) != 1:
        return None
    agent = _str(rows[0].get("agent"))
    if agent not in {a["id"] for a in tree(run)["agents"]}:
        return None
    mine = os.path.basename(folder)
    if any(_rival(name, path, used_at, counts) for name, path in _folders(os.path.dirname(folder)) if name != mine):
        return None
    return agent


def tree(run):
    """One agent per role: ARTEX does not tell two workers apart, nor who started whom."""
    agents = {}
    for a in _rows(run, "agents.json", "agents"):
        aid = _str(a.get("id"))
        if aid and aid not in agents:
            status, raw = _word(a, "status", AGENT_STATUS, "waiting")
            agents[aid] = _keep(id=aid, name=_str(a.get("name")) or _str(a.get("role")) or aid, status=status, raw=raw,
                                task=_str(a.get("task")), error=_str(a.get("error")))
    return {"agents": list(agents.values()), "flags": []}


def findings(run):
    out = []
    for i, f in enumerate(_rows(run, "findings.json", "findings")):
        level, raw = _word(f, "level", LEVELS, "note")
        out.append(_keep(id=_str(f.get("id")) or f"finding:{i}", rule=_str(f.get("rule")), level=level, raw=raw, title=_str(f.get("title")),
                         location=_str(f.get("location")), agent=_str(f.get("agent")), time=_str(f.get("time"))))
    return out


def surface(run):
    points, links = [], []
    for p in _rows(run, "surface.json", "points"):
        label = _str(p.get("label"))
        if label:
            state, raw = _word(p, "state", POINT_STATE, "untested")
            points.append(_keep(id=_str(p.get("id")) or label, label=label, kind=_str(p.get("kind")), state=state, raw=raw,
                                depth=_num(p.get("depth"))))
    for k in _rows(run, "surface.json", "links"):
        agent, point = _str(k.get("agent")), _str(k.get("point"))
        if agent and point:
            links.append(_keep(agent=agent, point=point, recorded=True, time=_str(k.get("time"))))
    return {"points": points, "links": links}


def usage(run):
    u = _dict(_load(getattr(run, "folder", None), "usage.json"))
    return _keep(**{k: _num(u.get(k)) for k in ("requests", "input_tokens", "output_tokens", "cached_tokens")})


def plan(run):
    todos = []
    for i, t in enumerate(_rows(run, "plan.json", "todos")):
        raw = _str(t.get("status"))
        todos.append(_keep(id=_str(t.get("id")) or f"step:{i}", agent=_str(t.get("agent")), title=_str(t.get("title")),
                           status=STEP_STATE.get(raw, "todo"), raw=raw, updated=_str(t.get("updated"))))
    return {"todos": todos, "extras": []}
