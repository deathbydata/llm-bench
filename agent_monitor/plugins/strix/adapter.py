"""Strix run folders in the contract's shapes.  Read-only; a missing or half-written file gives the empty value."""
import contextlib
import datetime
import json
import os
import re
import sqlite3
import stat
import time
import urllib.parse

from agent_monitor.plugins import claimed

MAX_BYTES = 20 * 1024 * 1024
STALE = 1800            # seconds without a write in its folder after which a run that says "running" was cut off
STARTING = 600          # seconds a run without agents may still be about to write its root
READ_SECONDS = 2        # the whole read of agents.db
MAX_ROWS = 100_000      # rows taken from a query of it
MAX_VALUE = 8 * 1024 * 1024     # length of one value of it
NEAR = 200              # characters between two parts of a sub-agent's identity block, at most
WORD = re.compile(r"(?:(?<![0-9a-zA-Z])|(?<=\\[nrt]))[0-9a-f]{8}(?![0-9a-zA-Z]|-[0-9a-f]{4}-)")
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugin.json"), encoding="utf-8") as _f:
    CALLERS = frozenset(json.load(_f)["callers"])

# Strix's own words; an unknown one gives the fallback at its use and stays in `raw`
RUN_STATUS = {"running": "running", "completed": "ended", "interrupted": "interrupted", "failed": "failed"}
AGENT_STATUS = {"running": "running", "completed": "done", "stopped": "stopped", "failed": "failed", "crashed": "failed"}
TODO_STATE = {"pending": "todo", "in_progress": "active", "done": "done"}
OUTCOMES = {"reported": "vulnerable", "no_issue_found": "clean", "ruled_out": "clean", "needs_follow_up": "follow_up"}
WORST_FIRST = ("vulnerable", "follow_up", "clean", "untested")      # a surface tried several times shows the first of these
# the tools that execute or browse, by their whole name: any other makes no touch (docs/contracts/agent-monitor-plugin.md, "Touches")
ACTS = re.compile(r"(?:terminal|shell|bash|python|browser)(?:_(?:execute|exec|run|action|command))?|(?:execute|exec|run)_(?:terminal|shell|bash|python|code|command)"
                  r"|write_stdin|browser_(?:navigate|goto|open|click|type|fill|press|evaluate|new_tab)|(?:send|repeat|http|proxy)_request")
FLAGS = (("budget_stopped", "Budget used up", "stop"), ("reserve_stopped", "Reserve reached", "stop"),
         ("budget_paused", "Paused on budget", "warn"), ("operator_paused", "Paused by operator", "warn"))


class Run(dict):
    """A run as runs() lists it.  The folder is kept off the dict, so it is never sent, and a run
    made from anything else (a request, say) has none and reads nothing."""
    folder = None
    addresses = ()          # the target's address in each spelling: Strix writes a loopback one again for its container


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


def _path(folder, *parts):
    """The path of a file of the run; None when it is missing, too large or behind a link."""
    if not folder:
        return None
    path = folder
    for part in ("", *parts):           # a link could lead out of the run folder
        path = os.path.join(path, part) if part else path
        if os.path.islink(path) or getattr(os.path, "isjunction", lambda p: False)(path):   # new in 3.12
            return None
    return path if os.path.isfile(path) and os.path.getsize(path) <= MAX_BYTES else None


def _load(folder, *parts):
    try:
        path = _path(folder, *parts)
        if path is None:
            return None
        with open(path, "rb") as f:
            return json.loads(f.read(MAX_BYTES).decode("utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None


def _state(run, name):
    return _dict(_load(getattr(run, "folder", None), ".state", name))


def _parsed(v):
    try:
        return _dict(json.loads(v))
    except (TypeError, ValueError, RecursionError):
        return {}


def _read_db(path):
    """(session ids, the oldest first; {agent: its create_agent call and output}; [(stopped agent, cascade)])"""
    path = os.path.abspath(path).replace(os.sep, "/")
    # `immutable`: no lock and no -shm file.  Three slashes before a drive, four before a UNC host: SQLite takes no host in a URI.
    uri = "file://" + ("" if path.startswith("/") else "/") + urllib.parse.quote(path) + "?mode=ro&immutable=1"
    with contextlib.closing(sqlite3.connect(uri, uri=True)) as con:
        end = time.monotonic() + READ_SECONDS
        con.set_progress_handler(lambda: time.monotonic() > end, 100)
        if hasattr(con, "setlimit"):        # new in 3.11
            con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_VALUE)
        con.execute("PRAGMA trusted_schema=OFF")
        plain = {name for name, sql in con.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table'") if str(sql).startswith("CREATE TABLE ")}
        if not {"agent_sessions", "agent_messages"} <= plain:       # no view, no virtual table
            raise sqlite3.DatabaseError("agents.db lacks the expected tables")
        con.text_factory = lambda b: b.decode("utf-8", "replace")
        found = con.execute("SELECT session_id FROM agent_sessions ORDER BY created_at, rowid").fetchmany(MAX_ROWS)
        sessions = [s for s, in found if isinstance(s, str) and s]
        rows = con.execute("SELECT session_id, message_data FROM agent_messages WHERE message_data LIKE '%function_call%' AND (message_data LIKE"
                           " '%create_agent%' OR message_data LIKE '%stop_agent%' OR message_data LIKE '%agent_id%') ORDER BY id").fetchmany(MAX_ROWS)
    calls, created, stops = {}, {}, []
    for session, text in rows:              # an output does not name its tool: its call does
        m = _parsed(text)
        key = session, _str(m.get("call_id"))
        if m.get("type") == "function_call":
            calls[key] = m.get("name"), _parsed(m.get("arguments"))
        elif m.get("type") == "function_call_output" and key in calls:
            (tool, args), out = calls[key], _parsed(m.get("output"))
            if out.get("success") is not True:
                continue
            if tool == "create_agent" and _str(out.get("agent_id")):
                created[_str(out["agent_id"])] = args, out
            elif tool == "stop_agent" and _str(out.get("target_agent_id")):
                stops.append((_str(out["target_agent_id"]), out.get("cascade") is True))
    return sessions, created, stops


_DB = {}        # run folder: ((size, mtime) of its agents.db, what _read_db gave; None when it failed)


def _agents(run):
    """agents.json; until Strix has written it, the same shape from agents.db.  While the run is running, agents.db also
    gives the agents the file does not list yet (Strix rewrites it late)."""
    folder = getattr(run, "folder", None)
    data = _load(folder, ".state", "agents.json")
    if not isinstance(data, dict):
        return _db_agents(run)
    if run.get("status") != "running":
        return data
    db, have = _db_agents(run, root_name=False), _dict(data.get("statuses"))
    new = [aid for aid in db.get("statuses", ()) if aid not in have]
    if not new:
        return data
    return {**data, **{part: {**_dict(data.get(part)), **{aid: db[part][aid] for aid in new if aid in db[part]}} for part in db}}


def _db_agents(run, root_name=True):
    folder = getattr(run, "folder", None)
    try:
        path = _path(folder, ".state", "agents.db")
        if path is None:
            return {}
        stat = os.stat(path)
        seen, kept = (stat.st_size, stat.st_mtime_ns), _DB.get(folder)
        if not kept or kept[0] != seen:
            kept = _DB[folder] = seen, None         # stays so when the read fails
            kept = _DB[folder] = seen, _read_db(path)
    except (OSError, ValueError, sqlite3.Error):
        return {}
    if kept[1] is None:
        return {}
    sessions, created, stops = kept[1]
    names = {aid: _str(out.get("name")) for aid, (_, out) in created.items()}
    parents = {aid: _str(out.get("parent_id")) for aid, (_, out) in created.items()}
    root = next((s for s in sessions if s not in created), None)
    if root and root_name:
        names[root] = "Root Agent"
    running = run.get("status") == "running"
    statuses = dict.fromkeys([*sessions, *created], "running" if running else "completed")
    todo, done = list(stops) if running else [], set()
    while todo:
        aid, cascade = item = todo.pop()
        if item not in done:
            done.add(item)
            if aid in statuses:
                statuses[aid] = "stopped"
            if cascade:
                todo += [(child, True) for child, parent in parents.items() if parent == aid]
    return {"statuses": statuses, "names": names, "parent_of": parents,
            "metadata": {aid: {k: args[k] for k in ("task", "skills") if k in args} for aid, (args, _) in created.items()}}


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


def _addresses(info):
    """The first target's address as given and as Strix rewrote it."""
    for item in _list(info):
        details = _dict(_dict(item).get("details"))
        found = [v for v in (item if isinstance(item, str) else _dict(item).get("original"), *details.values()) if isinstance(v, str) and v]
        if found:
            return tuple(dict.fromkeys(v for i, v in enumerate(found) if not i or "://" in v))
    return ()


def addresses(run):
    return getattr(run, "addresses", ())


def touch_args(name, args):
    """The arguments of a tool that acts on the target; None for one that only names it (a note, a report) or is not known."""
    return args if isinstance(name, str) and ACTS.fullmatch(name) else None


def _last_write(folder):
    try:
        return max((e.stat().st_mtime for e in os.scandir(folder)), default=None)
    except OSError:
        return None


_KEPT = {}      # runs folder -> {folder name: (size and time of run.json, the run, its addresses, its start)}, runs that are over only


def _signature(entry):
    """(size, time) of the folder's run.json; None for none, and for a link."""
    if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():      # new in 3.12
        return None
    try:
        st = os.lstat(os.path.join(entry.path, "run.json"))
    except OSError:
        return None
    return (st.st_size, st.st_mtime_ns) if stat.S_ISREG(st.st_mode) else None


def runs(root):
    found = []
    try:
        entries = list(os.scandir(root)) if root else []
    except (OSError, TypeError, ValueError):
        return []
    had, kept = _KEPT.get(root, {}), {}
    for entry in entries:
        sig = _signature(entry)
        old = had.get(entry.name)
        if sig is not None and old and old[0] == sig:
            kept[entry.name] = old
            run = Run(old[1])           # a copy: the caller may change it
            run.folder, run.addresses = entry.path, old[2]
            found.append((old[3], entry.name, run))
            continue
        meta = _load(entry.path, "run.json")
        if not isinstance(meta, dict):
            continue
        raw = _str(meta.get("status"))
        status = RUN_STATUS.get(_key(raw)) or ("ended" if meta.get("end_time") else "interrupted")
        run = Run(_keep(id=entry.name, name=_str(meta.get("run_name")) or entry.name, target=_target(meta.get("targets_info")),
                        mode=_str(meta.get("scan_mode")), status=status, raw=raw,
                        started=_str(meta.get("start_time")), ended=_str(meta.get("end_time"))))
        run.folder, run.addresses = entry.path, _addresses(meta.get("targets_info"))
        if status == "running":             # a killed Strix never rewrites run.json: go by the folder's last write
            last = _last_write(entry.path)
            if last is not None and time.time() - last > STALE:
                run["status"] = "interrupted"
        if run["status"] != "running" and not run.get("ended"):     # over without saying when: the last write in the folder
            last = _last_write(entry.path)
            if last is not None:
                run["ended"] = datetime.datetime.fromtimestamp(last, datetime.timezone.utc).isoformat(timespec="seconds")
        began = _epoch(run.get("started"))
        if began is None:
            try:
                began = os.path.getmtime(os.path.join(entry.path, "run.json"))
            except OSError:
                began = 0
        found.append((began, entry.name, run))
        if sig is not None and status != "running" and _str(meta.get("end_time")):
            kept[entry.name] = sig, dict(run), run.addresses, began
    _KEPT[root] = kept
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


def _holds(run, when):
    began, end = _window(run)
    return None not in (began, end) and began <= when <= end


def _words(v):
    """What may be an agent id: 8 hex digits, a whole word (an escaped line break or tab may stand before it), not the start of a UUID."""
    return {m.group() for m in WORD.finditer(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False))}


def _opening(record):
    """(the record up to its first user message, that message's text).  What follows it may name agents started later."""
    if isinstance(record, str):
        return record, record
    messages = _list(_dict(record).get("messages"))
    at = next((i for i, m in enumerate(messages) if _dict(m).get("role") == "user"), None)
    if at is None:
        return None
    said = messages[at].get("parts", messages[at].get("content"))
    if isinstance(said, list):
        said = [p.get("content") if isinstance(p, dict) and p.get("type") == "text" else None for p in said]
        said = "".join(said) if all(isinstance(t, str) for t in said) else None
    return [record.get("system"), messages[:at + 1]], said if isinstance(said, str) else ""


def _root(agents, opening):
    """The root, when this opening is its task and names no agent."""
    roots = [a for a in agents.values() if "parent" not in a]
    task = roots[0].get("task", "").strip() if len(roots) == 1 else ""
    return roots[0]["id"] if task and opening[1].strip() == task and not _words(opening[0]) & agents.keys() else None


def _above(agents, aid):
    """The agent's ancestors, its parent first; none when they form a ring."""
    line, at = [], agents[aid].get("parent")
    while at is not None:
        if at == aid or at in line:
            return []
        line.append(at)
        at = agents.get(at, {}).get("parent")
    return line


def _signed(agents, text, cut):
    """[(agent, ids not in this run just before its own)] of the agents whose identity block ends this text: own id, parent's id, perhaps
    further ancestors' in order, own task, each close to the next.  What comes before the block is inherited context.
    `cut`: the text is only the end of the message."""
    text, found = text.strip(), []
    words = list(WORD.finditer(text))
    for aid, agent in agents.items():
        task = agent.get("task", "").strip()
        if not task or not text.endswith(task):
            continue
        starts = len(text) - len(task)
        own = next((i for i in reversed(range(len(words))) if words[i].group() == aid and words[i].start() < starts), None)
        if own is None:
            continue
        if not cut and set(re.findall("[0-9a-fA-F]{8,}", text)) == {aid}:
            found.append((aid, set()))      # it names this agent and nobody else: the parent may be missing
            continue
        block = [w for w in words[own:] if w.start() < starts]
        above, ids = _above(agents, aid), [w.group() for w in block[1:]]
        rest = iter(above)
        if not above or ids[:1] != above[:1] or not all(i in rest for i in ids):
            continue
        if any(b - a.end() > NEAR for a, b in zip(block, [w.start() for w in block[1:]] + [starts])):
            continue
        at = block[0].start()
        if cut and at < NEAR + 9:           # an id that near could be cut off
            continue
        before = {w.group() for w in words[:own] if w.end() >= at - NEAR}
        # The block may be a child's, which was given its parent's task.  An agent without a parent so far may be one.
        if any(agents[i].get("parent", aid) == aid for i in before & agents.keys() - {aid, *above}):
            continue
        # A word of an ancestor's task (often quoted there) is older than this agent, so it is not the id of a child of it.
        found.append((aid, before - agents.keys() - _words([agents.get(i, {}).get("task", "") for i in above])))
    return found


def _rival(other, theirs, first, opening, aid):
    """That other run (its agents: `theirs`) was on and has this agent id too, or, with no id (the root's task alone), may own the task."""
    began, end = _window(other)
    if began is not None and first < began or end is not None and first > end:
        return False
    if aid:
        return aid in theirs
    if _words(opening[0]) & theirs.keys():
        return True
    if not theirs:
        return began is None or time.time() - began < STARTING
    return any(a.get("task", "").strip() in ("", opening[1].strip()) for a in theirs.values() if "parent" not in a)


def match(run, conversation):
    """A sub-agent's first message ends in its identity block; the root's is its task and names nobody.  No guess: else None."""
    if not getattr(run, "folder", None) or not claimed(_dict(conversation).get("caller"), CALLERS):
        return None
    first, opening = _epoch(conversation.get("first_time")), _opening(conversation.get("first_record"))
    if first is None or opening is None or not _holds(run, first):
        return None
    agents, tail = {a["id"]: a for a in tree(run)["agents"]}, conversation.get("first_user_tail")
    root = _root(agents, opening) if tail is None else None
    signed = [(root, set())] if root else _signed(agents, opening[1] if tail is None else tail, tail is not None)
    if len(signed) != 1:
        return None
    (aid, strangers), = signed
    for other in runs(os.path.dirname(run.folder)):         # as they are now: one may have started since `run` was listed
        if other.folder != run.folder:
            theirs = {a["id"]: a for a in tree(other)["agents"]}
            if _rival(other, theirs, first, opening, None if root else aid):
                return None
            strangers -= theirs.keys()
    return None if strangers else aid       # an id no run has may be the own id of a sub-agent not written so far


def tree(run):
    data = _agents(run)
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
        if run.get("status") != "running" and status in ("running", "waiting"):     # nothing runs in a run that is over
            status = "stopped"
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
        rank = WORST_FIRST.index(state)    # an open follow-up beats clean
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
