"""Strix run folders in the contract's shapes.  Read-only; a missing or half-written file gives the empty value."""
import datetime
import json
import os
import re
import time

MAX_BYTES = 20 * 1024 * 1024
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugin.json"), encoding="utf-8") as _f:
    CALLERS = frozenset(json.load(_f)["callers"])

# Strix's own words; an unknown one gives the fallback at its use and stays in `raw`
RUN_STATUS = {"running": "running", "completed": "ended", "interrupted": "interrupted", "failed": "failed"}
AGENT_STATUS = {"running": "running", "completed": "done", "stopped": "stopped", "failed": "failed", "crashed": "failed"}
TODO_STATE = {"pending": "todo", "in_progress": "active", "done": "done"}
OUTCOMES = {"reported": "vulnerable", "no_issue_found": "clean", "ruled_out": "clean", "needs_follow_up": "untested"}
WORST_FIRST = ("vulnerable", "follow_up", "clean", "untested")      # a surface tried several times shows the first of these
FLAGS = (("budget_stopped", "Budget used up", "stop"), ("reserve_stopped", "Reserve reached", "stop"),
         ("budget_paused", "Paused on budget", "warn"), ("operator_paused", "Paused by operator", "warn"))


class Run(dict):
    """A run as runs() lists it.  The folder is kept off the dict, so it is never sent, and a run
    made from anything else (a request, say) has none and reads nothing."""
    folder = None


def _dict(v):
    return v if isinstance(v, dict) else {}


def _list(v):
    return v if isinstance(v, list) else []


def _key(v):
    return re.sub(r"[\s-]+", "_", v.strip().lower()) if isinstance(v, str) else ""


def _keep(**fields):
    """A field the framework lacks is left out."""
    return {k: v for k, v in fields.items() if v is not None}


def _str(v):
    if v is None or v == "":
        return None
    try:
        return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    except RecursionError:
        return None


def _load(folder, *parts):
    if not folder:
        return None
    try:
        path = folder
        for part in ("", *parts):           # a link could lead out of the run folder
            path = os.path.join(path, part) if part else path
            if os.path.islink(path) or getattr(os.path, "isjunction", lambda p: False)(path):   # new in 3.12
                return None
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as f:
            return json.loads(f.read(MAX_BYTES).decode("utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


def _state(run, name):
    return _dict(_load(getattr(run, "folder", None), ".state", name))


def _epoch(v):
    try:
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v)
        t = datetime.datetime.fromisoformat(v)
        return (t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)).timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _target(info):
    for item in _list(info):
        if isinstance(item, str):
            return item
        item = _dict(item)
        for v in (item.get("original"), *_dict(item.get("details")).values()):
            if isinstance(v, str) and v:
                return v
    return None


def runs(root):
    found = []
    try:
        entries = list(os.scandir(root)) if root else []
    except (OSError, TypeError, ValueError):
        return []
    for entry in entries:
        meta = _load(entry.path, "run.json")
        if not isinstance(meta, dict):
            continue
        raw = _str(meta.get("status"))
        status = RUN_STATUS.get(_key(raw)) or ("ended" if meta.get("end_time") else "interrupted")
        run = Run(_keep(id=entry.name, name=_str(meta.get("run_name")) or entry.name, target=_target(meta.get("targets_info")),
                        mode=_str(meta.get("scan_mode")), status=status, raw=raw,
                        started=_str(meta.get("start_time")), ended=_str(meta.get("end_time"))))
        run.folder = entry.path
        began = _epoch(run.get("started"))
        if began is None:
            try:
                began = os.path.getmtime(os.path.join(entry.path, "run.json"))
            except OSError:
                began = 0
        found.append((began, entry.name, run))
    return [run for *_, run in sorted(found, key=lambda t: t[:2], reverse=True)]


def _window(run):
    began, end = _epoch(run.get("started")), _epoch(run.get("ended"))
    if end is None:
        if run.get("status") == "running":
            end = time.time() + 60
        else:                       # ended without saying when: the last write of run.json
            try:
                end = os.path.getmtime(os.path.join(run.folder, "run.json"))
            except OSError:
                return began, None
    return began, end


def match(run, conversation):
    if not getattr(run, "folder", None) or _dict(conversation).get("caller") not in CALLERS:
        return None
    began, end = _window(run)
    first = _epoch(conversation.get("first_time"))
    record = conversation.get("first_record")
    if None in (began, end, first, record) or not began <= first <= end:
        return None
    text = record if isinstance(record, str) else json.dumps(record, ensure_ascii=False)
    # a whole word (an escaped line break or tab may stand before it), and not the start of a UUID
    words = set(re.findall(r"(?:(?<![0-9a-zA-Z])|(?<=\\[nrt]))[0-9a-f]{8}(?![0-9a-zA-Z]|-[0-9a-f]{4}-)", text))
    hits = [a["id"] for a in tree(run)["agents"] if a["id"] in words]
    return hits[0] if len(hits) == 1 else None


def tree(run):
    data = _state(run, "agents.json")
    statuses, names, parents, meta, pending, errors, waits = (
        _dict(data.get(k)) for k in ("statuses", "names", "parent_of", "metadata", "pending_counts", "errors", "wait_kinds"))
    agents = []
    for aid in {**statuses, **names, **parents}:
        m, raw, skills = _dict(meta.get(aid)), _str(statuses.get(aid)), None
        if isinstance(m.get("skills"), list):
            skills = [s for s in map(_str, m["skills"]) if s]
        elif isinstance(m.get("skills"), str):
            skills = [s.strip() for s in m["skills"].split(",") if s.strip()]
        status = AGENT_STATUS.get(_key(raw), "waiting")
        if status == "running" and waits.get(aid):          # Strix has no word for waiting
            status = "waiting"
        agents.append(_keep(id=aid, parent=_str(parents.get(aid)), name=_str(names.get(aid)),
                            status=status, raw=raw, task=_str(m.get("task")),
                            skills=skills, pending=pending.get(aid), error=_str(errors.get(aid))))
    return {"agents": agents, "flags": [{"key": k, "label": label, "level": level} for k, label, level in FLAGS if data.get(k)]}


def notes(run):
    out = []
    for nid, n in _state(run, "notes.json").items():
        if isinstance(n, dict):
            tags = [s for s in map(_str, _list(n.get("tags"))) if s]
            out.append(_keep(id=nid, title=_str(n.get("title")), text=_str(n.get("content")), category=_str(n.get("category")),
                             tags=tags, agent=_str(n.get("agent_id")), created=_str(n.get("created_at")),
                             updated=_str(n.get("updated_at"))))
    return out


def plan(run):
    todos = []
    for aid, mine in _state(run, "todos.json").items():
        for tid, t in _dict(mine).items():
            if isinstance(t, dict):
                raw = _str(t.get("status"))
                todos.append(_keep(id=tid, agent=aid, title=_str(t.get("title")), priority=_str(t.get("priority")),
                                   status=TODO_STATE.get(_key(raw), "todo"), raw=raw, updated=_str(t.get("updated_at"))))
    extras = []
    for target, model in _state(run, "threat_models.json").items():
        fields = model if isinstance(model, dict) else {"model": model} if isinstance(model, str) else {}
        rows = [{"label": k, "value": _str(v)} for k, v in fields.items() if _str(v) is not None]
        if rows:
            extras.append({"title": f"Threat model: {target}", "rows": rows})
    return {"todos": todos, "extras": extras}


def surface(run):
    points, ranks, links = {}, {}, []
    for row in _state(run, "coverage.json").values():
        row = _dict(row)
        label = _str(row.get("surface"))
        if not label:
            continue
        raw = _str(row.get("outcome"))
        state = OUTCOMES.get(_key(raw), "untested")
        rank = WORST_FIRST.index("follow_up" if _key(raw) == "needs_follow_up" else state)    # an open follow-up beats clean
        if label not in points or rank < ranks[label]:
            ranks[label] = rank
            points[label] = _keep(id=label, label=label, kind=_str(row.get("risk_area")), state=state, raw=raw,
                                  evidence=_str(row.get("evidence")))
        if _str(row.get("agent_id")):
            links.append(_keep(agent=_str(row["agent_id"]), point=label, recorded=True,
                               time=_str(row.get("updated_at") or row.get("created_at"))))
    return {"points": list(points.values()), "links": links}


def _location(result):
    first = _dict(next(iter(_list(result.get("locations"))), None))
    physical = _dict(first.get("physicalLocation"))
    uri = _str(_dict(physical.get("artifactLocation")).get("uri"))
    if uri:
        line = _dict(physical.get("region")).get("startLine")
        return f"{uri}:{line}" if line else uri
    logical = _dict(next(iter(_list(first.get("logicalLocations"))), None))
    return _str(logical.get("fullyQualifiedName") or logical.get("name"))


def findings(run):
    """SARIF results with a real level; Strix also exports its clean coverage rows, as level `none`."""
    out, ids = [], {}
    for a in tree(run)["agents"]:
        ids.setdefault(a.get("name"), []).append(a["id"])
    for sarif_run in _list(_dict(_load(getattr(run, "folder", None), "findings.sarif")).get("runs")):
        for r in _list(_dict(sarif_run).get("results")):
            if not isinstance(r, dict):
                continue
            level = _key(r.get("level")) or ("warning" if r.get("kind") in (None, "fail") else "none")     # SARIF's defaults
            if level not in ("error", "warning", "note"):
                continue
            props, rule = _dict(_dict(r.get("properties")).get("strix")), _str(r.get("ruleId"))
            by = _str(props.get("recorded_by"))
            named = ids.get(by, ()) if by else ()               # an agent's name, when only one has it, becomes its id
            out.append(_keep(id=_str(r.get("guid")) or f"{rule or 'finding'}:{len(out)}", rule=rule,
                             level=level, title=_str(_dict(r.get("message")).get("text")),
                             location=_str(props.get("surface")) or _location(r), agent=named[0] if len(named) == 1 else by))
    return out


def usage(run):
    u = _dict(_dict(_load(getattr(run, "folder", None), "run.json")).get("llm_usage"))
    cached = u.get("cached_tokens")
    if cached is None:
        details = u.get("input_tokens_details")
        details = _dict(details[0] if isinstance(details, list) and details else details)
        cached = details.get("cached_tokens")
    found = {"requests": u.get("requests"), "input_tokens": u.get("input_tokens"),
             "output_tokens": u.get("output_tokens"), "cached_tokens": cached}
    return {k: v for k, v in found.items() if type(v) in (int, float)}
