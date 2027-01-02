"""Self-test of the plugin loader and adapters on synthetic run folders: python -m agent_monitor.tests.selftest_plugins"""
import contextlib
import datetime
import json
import shutil
import os
import sqlite3
import sys
import tempfile
import time
import traceback
from unittest import mock

from .. import plugins

A, B, C, D, E, F = "0a1b2c3d", "1b2c3d4e", "2c3d4e5f", "3d4e5f60", "4e5f6071", "5f607182"


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))


def make_run(root, rid, status="running", start="2026-01-02T03:00:00+00:00", end=None):
    d = os.path.join(root, rid)
    write(os.path.join(d, "run.json"), {
        "run_name": rid, "status": status, "start_time": start, "end_time": end, "scan_mode": "quick",
        "targets_info": [{"type": "web_application", "details": {"target_url": "http://target.example"}, "original": "target.example"}],
        "llm_usage": {"requests": 3, "input_tokens": 100, "output_tokens": 20, "total_tokens": 120,
                      "input_tokens_details": [{"cache_write_tokens": 0, "cached_tokens": 40}], "output_tokens_details": [{"reasoning_tokens": 5}],
                      "agents": [{"requests": 3, "input_tokens": 100}]}})
    write(os.path.join(d, ".state", "agents.json"), {
        "statuses": {A: "running", B: "completed", C: "crashed", D: "running", E: "stopped", F: "failed"},
        "names": {A: "root", B: "two", C: "three", D: "four", E: "five", F: "six"}, "wait_kinds": {D: "message"},
        "parent_of": {A: None, B: A, C: A}, "metadata": {B: {"task": "look", "skills": ["x"]}},
        "pending_counts": {A: 2}, "errors": {C: "boom"}, "budget_stopped": False, "operator_paused": True})
    write(os.path.join(d, ".state", "notes.json"), {"n1": {
        "title": "t", "content": "body", "category": "wiki", "tags": ["a"], "agent_id": B, "agent_name": "two",
        "created_at": "c", "updated_at": "u"}})
    write(os.path.join(d, ".state", "todos.json"), {B: {"t1": {
        "title": "do", "description": "how", "priority": "high", "status": "in_progress", "created_at": "c", "updated_at": "u", "completed_at": None}}})
    write(os.path.join(d, ".state", "threat_models.json"), {"target": {"summary": "s", "assets": ["a"]}})
    write(os.path.join(d, ".state", "coverage.json"), {
        "1": {"surface": "/login", "risk_area": "auth", "outcome": "no_issue_found", "evidence": "e1", "agent_id": B, "agent_name": "two", "created_at": "c1"},
        "2": {"surface": "/login", "risk_area": "sqli", "outcome": "reported", "evidence": "e2", "agent_id": C, "agent_name": "three", "created_at": "c2"},
        "3": {"surface": "/search", "risk_area": "xss", "outcome": "needs_follow_up", "agent_id": B, "agent_name": "two", "created_at": "c3"},
        "4": {"surface": "/help", "risk_area": "xss", "outcome": "ruled_out", "agent_id": B, "agent_name": "two", "created_at": "c4"},
        "5": {"surface": "/about", "risk_area": "xss", "outcome": "no_issue_found", "agent_id": B, "agent_name": "two", "created_at": "c5"}})

    def result(rule, level, surface, by, outcome):
        return {"ruleId": rule, "ruleIndex": 0, "kind": "fail" if level != "none" else "pass", "level": level, "message": {"text": f"about {rule}"},
                "locations": [{"logicalLocations": [{"fullyQualifiedName": "logical"}]}],
                "properties": {"strix": {"coverage_outcome": outcome, "risk_area": "x", "surface": surface, "recorded_by": by, "source": "coverage"}}}

    write(os.path.join(d, "findings.sarif"), {"version": "2.1.0", "runs": [{"results": [
        result("R0", "none", "/about", B, "no_issue_found"), result("R1", "error", "/login", C, "reported"),
        result("R2", "note", "/search", "two", "reported"), {"ruleId": "R3", "kind": "pass", "message": {"text": "no level"}},
        {"ruleId": "R4", "level": "warning", "message": {"text": "plain"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 4}}}]}]}]})
    return d


def manifest(name, **changes):
    return {"contract": 1, "name": name, "title": name, "callers": [name], "capabilities": [], "views": ["feed"], **changes}


def table(ok, name, rows):
    """One check over (label, condition) rows; a failure names the rows that failed."""
    bad = [label for label, cond in rows if not cond]
    ok(not bad, name + (": " + "; ".join(bad) if bad else ""))


def test_manifests(ok, tmp):
    listed = {p["name"]: p for p in plugins.plugins()}
    ok(set(listed) >= {"stream", "strix"} and not listed["stream"]["error"] and not listed["strix"]["error"], "built-in plugins load")
    good = manifest("good")
    ok(plugins.validate(good, "good") is None, "good manifest")
    table(ok, "bad manifests", [(label, plugins.validate(bad, bad["name"])) for bad, label in (
        ({**good, "extra": 1}, "bad key"), ({**good, "contract": 2}, "higher contract"),
        ({**good, "name": "Bad_Name"}, "bad name"), ({**good, "capabilities": ["nope"]}, "bad capability"),
        ({**good, "views": ["nope"]}, "bad view"),
        ({**good, "capabilities": ["tree"], "runs_setting": "/a/path"}, "path as runs_setting"))])

    folder = os.path.join(tmp, "plugins")
    withcaps = {"capabilities": ["tree"], "runs_setting": "x_dir"}
    write(os.path.join(folder, "broken", "plugin.json"), manifest("broken", **withcaps))
    write(os.path.join(folder, "broken", "adapter.py"), "def (:\n")
    write(os.path.join(folder, "junk", "plugin.json"), "{not json")
    write(os.path.join(folder, "raises", "plugin.json"), manifest("raises", **withcaps))
    write(os.path.join(folder, "raises", "adapter.py"),
          "def runs(root): return []\ndef match(run, c): return None\ndef tree(run): raise KeyError('secret')\n")
    write(os.path.join(folder, "levels", "plugin.json"), manifest("levels", capabilities=["findings"], runs_setting="x_dir"))
    write(os.path.join(folder, "levels", "adapter.py"), "def runs(root): return []\ndef match(run, c): return None\ndef findings(run): return run\n")
    listed = {p["name"]: p for p in plugins.plugins(folder)}
    ok(listed["broken"]["error"] and listed["junk"]["error"] and not listed["raises"]["error"], "broken plugin listed and skipped")
    ok(plugins.for_caller("broken", folder) == "stream" and plugins.for_caller("raises", folder) == "raises", "broken plugin claims nothing")
    ok(plugins.call("raises", "tree", None, folder=folder) == {"agents": [], "flags": []}, "raising adapter gives empty")
    err = {p["name"]: p for p in plugins.plugins(folder)}["raises"]["errors"].get("tree", "")
    ok("KeyError" in err and "secret" not in err, "error recorded without content")
    ok(plugins.for_caller("strix") == "strix", "strix claims its caller")
    ok(all(plugins.for_caller(c) == "stream" for c in ("web", "bugtrace", None)), "unclaimed callers go to stream")
    ok(plugins.for_caller("site2-strix") == "strix" and plugins.for_caller("site2-artex") == "artex", "a caller with a place in front goes to the plugin")
    ok(plugins.for_caller("strix-site2") == "strix" and plugins.for_caller("artex-site2-x") == "artex", "a caller with an addition behind goes to the plugin")
    ok(plugins.for_caller("artex-strix") == "strix", "an ending wins over a beginning")
    ok(all(plugins.for_caller(c) == "stream" for c in ("strixx", "strixx-site2", "x-strix-site2", "site2strix", "-", "", None, 5, ["strix"])), "a near miss goes to stream")
    claims = os.path.join(tmp, "claims")
    for name, claimed in (("a", "strix"), ("b", "site2-strix"), ("c", "x-site2-strix")):
        write(os.path.join(claims, name, "plugin.json"), manifest(name, callers=[claimed]))
    table(ok, "which claim wins", [
        ("exact over an ending", plugins.for_caller("site2-strix", claims) == "b"),
        ("the longest ending", plugins.for_caller("y-x-site2-strix", claims) == "c" and plugins.for_caller("y-site2-strix", claims) == "b")])

    evil = "<img src=x onerror=1>"
    got = lambda *rows: [(f.get("id"), f["level"], f.get("raw")) for f in plugins.call("levels", "findings", list(rows), folder=folder)]
    row = lambda i, level, **more: {"id": i, "level": level, **more}
    table(ok, "finding levels", [
        ("critical is accepted and comes first, the rest by level and else in the adapter's order",
         got(row(1, "note"), row(2, "error"), row(3, "critical"), row(4, "warning"), row(5, "error"), row(6, "critical"))
         == [(3, "critical", None), (6, "critical", None), (2, "error", None), (5, "error", None), (4, "warning", None), (1, "note", None)]),
        ("an unknown level is refused: a note, its word kept", got(row(1, "Critical"), row(2, "error"), row(3, evil)) == [(2, "error", None), (1, "note", "Critical"), (3, "note", evil)]),
        ("no level, or one that is no word", got(row(1, None), {"id": 2}, row(3, ["critical"]), row(4, 9)) == [(i, "note", None) for i in (1, 2, 3, 4)]),
        ("the framework's own word goes through as it is", got(row(1, "critical", raw=evil), row(2, "odd", raw="P1")) == [(1, "critical", evil), (2, "note", "P1")]),
        ("what is no finding is left out", got("x", None, row(1, "error")) == [(1, "error", None)] and plugins.call("levels", "findings", None, folder=folder) == [])])

    looks = os.path.join(tmp, "looks")
    write(os.path.join(looks, "old", "plugin.json"), manifest("old", views=["orbit", "target", "feed"], default_view="orbit"))
    write(os.path.join(looks, "old", "theme.css"), "x")
    write(os.path.join(looks, "bare", "plugin.json"), manifest("bare", views=["feed"]))
    write(os.path.join(looks, "lost", "plugin.json"), manifest("lost", views=["feed"], default_view="graph"))
    listed = {p["name"]: p for p in plugins.plugins(looks)}
    ok(listed["old"].get("views") == ["target", "feed"] and listed["old"].get("default_view") == "target", "the view's old name is read as target")
    ok(listed["lost"]["error"], "a default view that is not among the views")
    ok({p["name"] for p in plugins.plugins()} == {"artex", "strix", "stream"}, "a normal start serves the shipped plugins only")


def test_shapes(ok, tmp):
    root = os.path.join(tmp, "runs")
    make_run(root, "old_1", status="completed", start="2026-01-01T00:00:00+00:00", end="2026-01-01T01:00:00+00:00")
    make_run(root, "new_2")
    os.makedirs(os.path.join(root, "not-a-run"))
    runs = plugins.call("strix", "runs", root)
    table(ok, "runs shape", [
        ("runs newest first", [r["id"] for r in runs] == ["new_2", "old_1"]),
        ("run target", runs[1]["target"] == "target.example"),
        ("run shape, no folder in it", set(runs[1]) == {"id", "name", "target", "mode", "status", "raw", "started", "ended"})])
    ok([r["status"] for r in runs] == ["running", "ended"] and runs[1]["raw"] == "completed", "run status mapping")
    old = time.time() - 1800 - 60
    for name in os.listdir(runs[0].folder):
        os.utime(os.path.join(runs[0].folder, name), (old, old))
    cut = plugins.call("strix", "runs", root)[0]
    ok(cut["status"] == "interrupted" and cut["raw"] == "running" and cut.get("ended"), "a running run with no write for half an hour is interrupted")
    dead = {a["id"]: a for a in plugins.call("strix", "tree", cut)["agents"]}
    ok([(dead[i]["status"], dead[i]["raw"]) for i in (A, D, B)] == [("stopped", "running"), ("stopped", "running"), ("done", "completed")],
       "an interrupted run's running and waiting agents read stopped")
    over = os.path.join(tmp, "no-end")
    make_run(over, "done_1", status="completed")
    write(os.path.join(over, "artex", "task_1", "task.json"), {"schema": 1, "status": "ended", "exported": "2026-01-02T04:00:00Z"})
    ok(plugins.call("strix", "runs", over)[0].get("ended"), "an ended Strix run without an end time gets one")
    ok(plugins.call("artex", "runs", os.path.join(over, "artex"))[0].get("ended") == "2026-01-02T04:00:00Z",
       "an ended ARTEX run without an end time gets its last export")
    for name in os.listdir(runs[0].folder):
        os.utime(os.path.join(runs[0].folder, name))
    run = runs[0]
    get = lambda cap: plugins.call("strix", cap, run)

    t = get("tree")
    by = {a["id"]: a for a in t["agents"]}
    ok([by[i]["status"] for i in (A, B, C, E, F)] == ["running", "done", "failed", "stopped", "failed"] and by[C]["raw"] == "crashed", "agent status mapping")
    ok(by[D]["status"] == "waiting" and by[D]["raw"] == "running", "a running agent with a wait kind is waiting")
    table(ok, "tree shape", [
        ("agent shape", by[B] == {"id": B, "parent": A, "name": "two", "status": "done", "raw": "completed", "task": "look", "skills": ["x"]}),
        ("optional agent fields", "parent" not in by[A] and by[A]["pending"] == 2 and by[C]["error"] == "boom"),
        ("flags", t["flags"] == [{"key": "operator_paused", "label": "Paused by operator", "level": "warn"}])])
    table(ok, "notes shape", [("notes shape", get("notes") == [{"id": "n1", "title": "t", "text": "body", "category": "wiki", "tags": ["a"], "agent": B,
                                                               "created": "c", "updated": "u"}])])
    p = get("plan")
    table(ok, "plan shape", [
        ("todo shape", p["todos"] == [{"id": "t1", "agent": B, "title": "do", "priority": "high", "status": "active", "raw": "in_progress",
                                       "updated": "u"}]),
        ("plan extras", p["extras"] == [{"title": "Threat model: target", "rows": [{"label": "summary", "value": "s"},
                                                                                    {"label": "assets", "value": '["a"]'}]}])])
    f = get("findings")
    ok([x["rule"] for x in f] == ["R1", "R4", "R2"], "a result without a real level is not a finding, and the worst level is first")
    table(ok, "findings shape", [
        ("findings shape", f[0] == {"id": "R1:0", "rule": "R1", "level": "error", "title": "about R1", "location": "/login", "agent": C}),
        ("a finding recorded under an agent's name gets its id", f[-1].get("agent") == B),
        ("a finding without Strix properties", f[1]["location"] == "app.py:4" and "agent" not in f[1])])
    s = get("surface")
    table(ok, "surface shape", [
        ("one point a surface, outcomes mapped", [(x["label"], x["state"]) for x in s["points"]] == [
            ("/login", "vulnerable"), ("/search", "follow_up"), ("/help", "clean"), ("/about", "clean")]),
        ("the outcome word is kept", s["points"][1]["raw"] == "needs_follow_up"),
        ("point shape", s["points"][0]["evidence"] == "e2" and "depth" not in s["points"][0]),
        ("a link a row", len(s["links"]) == 5 and s["links"][0] == {"agent": B, "point": "/login", "recorded": True, "time": "c1"})])
    table(ok, "usage shape", [("usage shape", get("usage") == {"requests": 3, "input_tokens": 100, "output_tokens": 20, "cached_tokens": 40})])

    def conv(text, caller="strix", when="2026-01-02T03:05:00Z"):
        return plugins.call("strix", "match", run, {"id": "c", "caller": caller, "first_record": text, "first_time": when})

    ok(conv({"messages": [{"role": "user", "content": f"your id:\n{B}\tlook"}]}) == B, "match hit after a line break in a record object")
    ok(all(conv(t) is None for t in (f"{B}{C} look", f"ab{B} look", f"{B}-1111-4222-8333-444455556666 look", f"{B.upper()} look")), "match only a whole id")
    ok(conv(f"{B} look", caller="web") is None, "match only for a claimed caller")
    table(ok, "match basics", [
        ("match hit", conv(f"you are agent {B}, look") == B),
        ("match hit for a caller with a place in front", conv(f"you are agent {B}, look", caller="site2-strix") == B),
        ("match hit in a record object", conv({"messages": [{"role": "user", "content": f"id {B}: look"}]}) == B),
        ("match miss", conv("no id here") is None and conv(f"x{B}0 look") is None),
        ("match ambiguous", conv(f"{B} and {C} look") is None),
        ("match before the window", conv(f"{B} look", when="2026-01-01T00:00:00Z") is None),
        ("match after the window", plugins.call("strix", "match", runs[1], {"caller": "strix", "first_record": f"{B} look", "first_time": "2026-01-01T02:00:00Z"}) is None)])

    empties = {c: plugins.EMPTY[c] for c in ("tree", "notes", "plan", "findings", "surface", "usage")}
    table(ok, "a run not from runs() reads nothing", [
        (f"{forged!r:.30}", all(plugins.call("strix", c, forged) == v for c, v in empties.items()))
        for forged in ("new_2", "../new_2", {"id": "new_2"}, {"id": "../new_2", "folder": run.folder})])

    files = [os.path.join(run.folder, ".state", n) for n in
             ("agents.json", "notes.json", "todos.json", "threat_models.json", "coverage.json")]
    files += [os.path.join(run.folder, "findings.sarif")]
    rows = []
    for label, content in (("empty", ""), ("truncated", '{"a": {"b": '), ("wrong type", "[1, 2]"), ("wrong inside", '{"runs": 1, "statuses": 2}'), ("missing", None)):
        for path in files:
            if content is None:
                os.remove(path)
            else:
                write(path, content)
        got = {c: get(c) for c in empties if c != "usage"}
        rows.append((label, all(got[c] == empties[c] for c in got)))
    table(ok, "broken run files give empty", rows)
    ok(not {p["name"]: p for p in plugins.plugins()}["strix"]["errors"], "no adapter errors")
    rows = []
    for content in ("", '{"status": "run'):
        write(os.path.join(run.folder, "run.json"), content)
        rows.append((repr(content), get("usage") == {} and [r["id"] for r in plugins.call("strix", "runs", root)] == ["old_1"]))
    table(ok, "bad run.json", rows)
    nested = make_run(root, "nested_3")
    rows = []
    for depth in (10_000, 200_000):         # loads but cannot be written back; does not load
        write(os.path.join(nested, "run.json"), '{"run_name": ' + "[" * depth + "]" * depth + "}")
        rows.append((f"{depth} deep", "old_1" in [r["id"] for r in plugins.call("strix", "runs", root)]))
    table(ok, "one deeply nested run does not hide the others", rows)
    ok(conv(f"{B} look", when=10 ** 400) is None and not {p["name"]: p for p in plugins.plugins()}["strix"]["errors"], "a time out of range")
    with open(os.path.join(nested, ".state", "notes.json"), "a", encoding="utf-8") as f:
        f.write(" " * (20 * 1024 * 1024))
    write(os.path.join(nested, "run.json"), {"status": "running"})
    big = next(r for r in plugins.call("strix", "runs", root) if r["id"] == "nested_3")
    ok(plugins.call("strix", "notes", big) == [] and plugins.call("strix", "tree", big)["agents"], "a file over the limit is skipped")
    real = os.path.islink
    rows = []
    for part, cap in (("nested_3", "runs"), (".state", "tree"), ("agents.json", "tree")):       # links need a privilege on Windows
        with mock.patch("os.path.islink", lambda path: os.path.basename(path) == part or real(path)):
            got = plugins.call("strix", cap, root if cap == "runs" else big)
        rows.append((part, "nested_3" not in [r["id"] for r in got] if cap == "runs" else not got["agents"]))
    table(ok, "a link is not followed", rows)
    ok(plugins.call("strix", "runs", os.path.join(tmp, "nowhere")) == [] and plugins.call("strix", "runs", None) == [], "no run folder")


def test_kept_runs(ok, tmp):
    """The run.json of a run that is over is read once."""
    root = os.path.join(tmp, "kept")
    for rid in ("a", "b"):
        make_run(root, rid, status="completed", end="2026-01-02T03:10:00+00:00")
    make_run(root, "live")
    make_run(root, "no-end", status="completed")

    def look():
        real, opened = open, []

        def watch(path, *a, **kw):
            if str(path).endswith("run.json"):
                opened.append(os.path.basename(os.path.dirname(str(path))))
            return real(path, *a, **kw)

        with mock.patch("builtins.open", watch):
            return {r["id"]: r for r in plugins.call("strix", "runs", root)}, sorted(opened)

    first, _ = look()
    first["a"]["status"] = "changed by the caller"
    got, opened = look()
    ok(opened == ["live", "no-end"], f"kept: only a running run and one without an end are read again ({opened})")
    ok(got["a"]["status"] == "ended" and got["a"].folder and got["a"].addresses == got["live"].addresses, "kept: a fresh copy, with its folder and addresses")
    write(os.path.join(root, "a", "run.json"), {"run_name": "a", "status": "failed", "end_time": "2026-01-02T03:20:00+00:00"})
    got, opened = look()
    ok("a" in opened and got["a"]["status"] == "failed", "kept: a changed run.json is read")
    shutil.rmtree(os.path.join(root, "b"))
    ok("b" not in look()[0] and "b" not in sys.modules[type(got["a"]).__module__]._KEPT[root], "kept: a folder that is gone is forgotten")


def test_match(ok, tmp):
    """The shape of a real run: a sub-agent's first message ends in its id, its parent's and its task; the root's is its task alone."""
    root, task = os.path.join(tmp, "match"), "Test the shop.\n\nReport what you find."

    def tree(rid, parents, tasks, **kw):
        write(os.path.join(make_run(root, rid, **kw), ".state", "agents.json"), {
            "statuses": dict.fromkeys(parents, "running"), "names": {a: f"agent {a[0]}" for a in parents}, "parent_of": parents,
            "metadata": {a: {"task": t} for a, t in tasks.items()}})

    def said(*texts, role="user"):
        return [{"role": role, "parts": [{"type": "text", "content": t}]} for t in texts]

    def conv(messages, rid="now", when="2026-01-02T03:00:02Z", system="You are an agent.", tail=None):
        """What the monitor gets: the first run that takes the conversation (`rid`: that run alone)."""
        c = {"id": "c", "caller": "strix", "first_time": when,
             "first_record": {"system": [{"type": "text", "content": system}], "messages": said(system, role="system") + messages}}
        if tail is not None:
            c["first_user_tail"] = tail
        return next((a for r in plugins.call("strix", "runs", root) if rid in (None, r["id"])
                     for a in [plugins.call("strix", "match", r, c)] if a), None)

    def sub(own, *line, task="look at the login"):
        return said(f"You are agent six ({own}).\n" + "".join(f"Above you: {i}\n" for i in line) + f"Your task:\n{task}")

    family = {A: None, B: A, C: B, D: A}
    tasks = {A: task, B: "look at the login", C: "try the form", D: "look at the login"}
    tree("now", family, tasks)
    ok(conv(sub(B, A)) == B and conv(sub(D, A)) == D, "own id, parent id and task: the sub-agent, also with a sibling's task")
    ok(conv(sub(C, B, A, task="try the form")) == C and conv(sub(C, B, task="try the form")) == C, "a grandchild with its line's ids")
    ok(conv(sub(C, A, task="try the form")) is None and conv(sub(C, A, B, task="try the form")) is None, "a grandchild without its parent's id, or its line out of order")
    ok(conv(sub(B, D)) is None and conv(sub(C, B, D)) is None and conv(sub(C, D, A, task="try the form")) is None, "ids that are not one line")
    ok(conv(sub(B, A) + said(f"started {C}", role="assistant")) == B, "an id after the first user message does not count")
    ok(conv(said("hello") + said(f"started {B}", role="assistant")) is None, "an id in a later message only")
    ok(conv(said(task)) == A and conv(said(f"\n{task} \n")) == A, "the root by its task")
    ok(conv(said(task) + said(f"started {B}", role="assistant")) == A, "the root when its first record holds more")
    ok(conv(said(task + "\nSummarise the above.")) is None and conv(said("Summarise: " + task)) is None and conv(said(task[:14])) is None,
       "a longer or shorter message is not the root's task")
    ok(conv(said("Summarise this.", task)) is None and conv(said(task, role="assistant")) is None, "the task elsewhere than in the first user message")
    ok(conv([{"role": "user", "parts": said(task)[0]["parts"] + [{"type": "blob"}]}]) is None, "a task with something beside it")
    ok(all(conv(said(t), when="2026-01-02T02:59:58Z") is None for t in (task, "x" * 5000)), "a call from before the run")
    ok(conv(said("x" * 5000)) is None, "a one-call helper during the run")
    ok(conv(sub("99999999", A)) is None and conv(sub("99999999", B, A, task="other")) is None, "an own id not listed yet: not its parent")
    ok(conv(said(f"You are 99999999, above you {A}, whose task is:\n{task}\nYour task: other")) is None, "an own id not listed yet, beside the parent's task")
    ok(conv(said(f"Rate the last report of {B} for {A}")) is None, "an agent's ids without its task")
    ok(conv(said(f"Rate the report of {B}")) is None and conv(said(f"Rate the report of {B}: look at the login, then the form")) is None, "a helper naming one agent")
    ok(conv(said(f"You are {B}. look at the login")) == B and conv(said(f"You are {B}, not deadbeef. look at the login")) is None, "without the parent's id: only when no other id is there")
    ok(conv(sub(C, B, A)) is None, "a child given its parent's task")
    ok(all(conv(said(f"You are {x}, above you {B}. look at the login")) is None for x in ("0123456789abcdef", "DEADBEEF", "deadbeef-1111-4222-8333-444455556666")),
       "without the parent's id: not beside a longer or upper-case hex word")

    # the measured shape: a short message, and one that inherits its siblings' context (only its last 32 KB reach the adapter)
    def block(own, parent, do):
        return f"You are agent six ({own}), a sub-agent.  Your parent is {parent}." + " Report to it when you are done.".ljust(85) + do

    short = f"The scan's task:\n{task}\n".ljust(270, ".")
    ok(conv(said(short + block(B, A, tasks[B]))) == B, "a short sub-agent message that quotes the root's task")
    tree("now", {**family, E: A}, {**tasks, E: "check the session cookie. " * 14})
    siblings = "".join(f"\n[{i}] {'page text ' * 40}{block(*x)} deadbeef {'more ' * 80}" for i, x in enumerate([(B, A, tasks[B]), (D, A, tasks[D])] * 100))
    whole = (siblings + block(E, A, "check the session cookie. " * 14)).rjust(200000, "-")
    head = said(whole[:65536] + " [cut by the monitor]")
    ok(conv(head, tail=whole[-32768:]) == E and conv(said(whole)) == E, "inherited context: the block at the end decides")
    ok(conv(head) is None and conv(head, tail="") is None and conv(head, tail=whole[-32768:-30]) is None, "inherited context, the end cut off")
    ok(conv(said(siblings + block(D, A, tasks[D]))) == D and conv(said(siblings + block("99999999", A, tasks[D]))) is None, "inherited context, the task of a sibling")
    ok(conv(said(siblings + block(C, B, tasks[C]))) == C and conv(said(siblings + block(C, A, tasks[C]))) is None, "inherited context, a grandchild")
    ok(conv(said(siblings + f"Rate the report of {B}")) is None and conv(said(siblings + tasks[B])) is None, "inherited context, a helper")
    ok(conv(head, tail=block(E, A, "check the session cookie. " * 14)) is None, "an end that starts at the own id")
    ok(conv(said(siblings + block(E, A, "." * 200 + "check the session cookie. " * 14))) is None, "a block that is not close together")
    tree("now", {**family, "99999999": None}, tasks)
    ok(conv(sub("99999999", B, A)) is None, "an own id listed without its parent so far, given the task of its parent")
    tree("now", family, {A: task, B: "diff deadbeef, build 20260102"})
    ok(conv(sub(B, A, task="diff deadbeef, build 20260102")) == B, "words like an id in the agent's own task")
    ok(conv(sub("99999999", B, A, task="diff deadbeef, build 20260102")) is None, "its task given again to an agent not listed yet")

    dated = "Test the shop, build 20260102"
    tree("now", family, {**tasks, A: dated})
    ok(conv(said(f"The scan's task:\n{dated}\n" + block(B, A, tasks[B]))) == B, "a word like an id in the root's task, quoted just before the own id")
    ok(conv(said(f"The scan's task:\n{dated}\n" + block("99999999", A, tasks[B]))) is None
       and conv(said(f"The scan's task:\n{dated}\n99999999 " + block(B, A, tasks[B]))) is None, "an own id not listed yet still blocks beside it")

    tree("now", {**family, E: None}, {**tasks, E: "other"})
    ok(conv(said(task)) is None and conv(sub(B, A)) == B, "two parentless agents: no root, the others as before")
    tree("now", {A: B, B: A}, {A: "look at the login"})
    ok(conv(sub(A, B)) is None, "parents in a ring")
    tree("now", {A: None}, {})
    ok(conv(said("")) is None and conv(said("hi")) is None, "a root without a task")

    tree("now", family, tasks)
    tree("then", {F: None, E: F}, {F: task, E: tasks[B]}, status="completed", start="2026-01-01T03:00:00+00:00", end="2026-01-01T04:00:00+00:00")
    both = said(f"{E} {F}, after that {B} {A}: look at the login")
    ok(conv(both, None) == B and conv(both, None, "2026-01-01T03:00:02Z") is None, "ids of two runs: those at the end")
    ok(conv(both, None, "2026-01-01T12:00:00Z") is None, "ids of two runs, neither on")
    ok(conv(said(task), None) == A and conv(said(task), None, "2026-01-01T03:00:02Z") == F, "one task in two runs: the run that was on")
    tree("then", {A: None, B: A}, {A: task}, start="2026-01-02T02:00:00+00:00")
    ok(conv(sub(B, A), None) is None and conv(said(task), None) is None, "two runs on at once, with the same ids or task: no match")
    tree("then", {F: None, E: F}, {F: task, E: tasks[B]}, start="2026-01-02T02:00:00+00:00")
    ok(conv(sub(B, A), None) == B and conv(sub(E, F), None) == E, "two runs on at once, the ids of one")

    # the root of a run that is only starting has the task of another one that is on
    tree("then", {F: None}, {F: "another task"}, start="2026-01-02T02:00:00+00:00")
    ok(conv(said(task), None) == A, "another run on at once, with another task")
    tree("then", {F: None}, {}, start="2026-01-02T02:00:00+00:00")
    ok(conv(said(task), None) is None, "another run on at once, its root's task not known")
    tree("then", {F: None}, {F: task}, start=None)
    ok(conv(said(task), None) is None, "the same task in a run that does not say when it started")
    tree("then", {}, {}, start="2026-01-02T02:00:00+00:00")
    ok(conv(said(task), None) == A, "an old run that never had an agent is no rival")
    now = datetime.datetime.now(datetime.timezone.utc)
    tree("then", {}, {}, start=(now - datetime.timedelta(seconds=5)).isoformat())
    ok(conv(said(task), None, now.isoformat()) is None and conv(sub(B, A), None, now.isoformat()) == B, "a run that has no agents yet may own the task, not the ids")
    shutil.rmtree(os.path.join(root, "then"))
    listed = plugins.call("strix", "runs", root)
    tree("then", {F: None}, {F: task}, start=(now - datetime.timedelta(seconds=5)).isoformat())
    ok(plugins.call("strix", "match", listed[0], {"caller": "strix", "first_time": now.isoformat(), "first_record": {"messages": said(task)}}) is None,
       "a run that started since the listing counts")


def write_db(folder, sessions, calls, tables=True):
    """agents.db as Strix writes it, in WAL mode.  calls: (session, tool, arguments, output)."""
    path = os.path.join(folder, ".state", "agents.db")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE other (x)")
    if tables:
        con.execute("CREATE TABLE agent_sessions (session_id TEXT PRIMARY KEY, created_at TIMESTAMP, updated_at TIMESTAMP)")
        con.execute("CREATE TABLE agent_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, message_data TEXT, created_at TIMESTAMP)")
        con.executemany("INSERT INTO agent_sessions VALUES (?, ?, ?)", [(s, f"2026-01-02 03:00:{i:02}", "2026-01-02 03:09:00") for i, s in enumerate(sessions)])
        rows = [(sessions[0], '{"type": "function_call", "name": "create_agent", "argu'), (sessions[0], json.dumps({"role": "user", "content": "create_agent"}))]
        for i, (session, tool, args, output) in enumerate(calls):
            rows += [(session, json.dumps({"type": "function_call", "name": tool, "arguments": json.dumps(args), "call_id": f"call_{i}", "id": "x", "provider_data": {}})),
                     (session, json.dumps({"type": "function_call_output", "call_id": f"call_{i}", "output": json.dumps(output)}))]
        con.executemany("INSERT INTO agent_messages (session_id, message_data, created_at) VALUES (?, ?, '2026-01-02 03:00:01')", rows)
    con.commit()
    con.close()
    return path


def test_agents_db(ok, tmp):
    """A live run whose agents.json is not written yet."""
    root = os.path.join(tmp, "with a space #1 %41")
    folder = make_run(root, "live")
    listed = os.path.join(folder, ".state", "agents.json")
    os.remove(listed)

    def created(by, aid, name, task, success=True):
        return (by, "create_agent", {"name": name, "task": task, "inherit_context": False, "skills": ["xss"]},
                {"success": success, "agent_id": aid, "name": name, "parent_id": by, "message": "m"})

    def stopped(aid, cascade, success=True):
        return (A, "stop_agent", {"target_agent_id": aid, "cascade": cascade, "reason": "r"},
                {"success": success, "target_agent_id": aid, "cascade": cascade, "reason": "r", "note": "n"})

    def tree():
        return {a["id"]: a for a in plugins.call("strix", "tree", plugins.call("strix", "runs", root)[0])["agents"]}

    def states():
        return {i: a["status"] for i, a in tree().items()}

    family = [created(A, B, "two", "look at the login"), created(A, C, "three", "try the form"), created(A, F, "no", "no", success=False)]
    path = write_db(folder, [A, B, C], family)
    before = sorted(os.listdir(os.path.dirname(path)))
    got = tree()
    ok(got == {A: {"id": A, "name": "Root Agent", "status": "running", "raw": "running"},
               B: {"id": B, "parent": A, "name": "two", "status": "running", "raw": "running", "task": "look at the login", "skills": ["xss"]},
               C: {"id": C, "parent": A, "name": "three", "status": "running", "raw": "running", "task": "try the form", "skills": ["xss"]}},
       "agents.db: root and children")
    ok(sorted(os.listdir(os.path.dirname(path))) == before, "agents.db: no file made beside it")
    with mock.patch("sqlite3.connect", side_effect=AssertionError("read again")):
        ok(tree() == got, "agents.db: unchanged, not read again")
    said = [{"role": "user", "parts": [{"type": "text", "content": f"You are agent two ({B}).\nAbove you: {A}\nYour task:\nlook at the login"}]}]
    ok(plugins.call("strix", "match", plugins.call("strix", "runs", root)[0],
                    {"id": "c", "caller": "strix", "first_time": "2026-01-02T03:00:02Z", "first_record": {"system": [], "messages": said}}) == B,
       "agents.db: a conversation is matched to its agent")

    family.append(created(B, D, "four", "deeper"))
    write_db(folder, [A, B, C, D], family + [stopped(B, False), stopped(C, True, success=False)])
    ok(states() == {A: "running", B: "stopped", C: "running", D: "running"}, "agents.db: a stopped agent; a failed stop does nothing")
    write_db(folder, [A, B, C, D], family + [stopped(B, True)])
    ok(states() == {A: "running", B: "stopped", C: "running", D: "stopped"}, "agents.db: a cascading stop")
    write_db(folder, [A, B, C, D, E], family)
    got = tree()
    ok(got[A].get("name") == "Root Agent" and "name" not in got[E] and "parent" not in got[E], "agents.db: a later agent without a creator so far is not the root")

    meta = os.path.join(folder, "run.json")
    with open(meta, encoding="utf-8") as f:
        data = json.load(f)
    write(meta, {**data, "status": "completed"})
    ok(set(states().values()) == {"done"} and len(states()) == 5, "agents.db: the agents of a run that ended are done")
    write(meta, data)

    write(listed, '{"statuses": ')
    ok(len(tree()) == 5, "agents.db stands in for a half-written agents.json")
    os.remove(listed)

    write_db(folder, [A, B, C], family[:3])
    write(listed, {"statuses": {A: "running", B: "waiting"}, "names": {A: "Root Agent", B: "from the file"}, "parent_of": {B: A},
                   "metadata": {B: {"task": "the file's task"}}})
    got = tree()
    ok(sorted(got) == sorted([A, B, C]) and got[C] == {"id": C, "parent": A, "name": "three", "status": "running", "raw": "running", "task": "try the form", "skills": ["xss"]},
       "agents.json and agents.db: a running run also lists the agent only the database has")
    ok((got[B].get("name"), got[B].get("raw"), got[B].get("task"), got[B].get("skills")) == ("from the file", "waiting", "the file's task", None),
       "agents.json and agents.db: the file's agent is not changed by the database")
    said = [{"role": "user", "parts": [{"type": "text", "content": f"You are agent three ({C}).\nAbove you: {A}\nYour task:\ntry the form"}]}]
    ok(plugins.call("strix", "match", plugins.call("strix", "runs", root)[0],
                    {"id": "c3", "caller": "strix", "first_time": "2026-01-02T03:00:02Z", "first_record": {"system": [], "messages": said}}) == C,
       "agents.json and agents.db: a conversation is matched to the database-only agent")
    write(meta, {**data, "status": "completed"})
    ok(sorted(tree()) == sorted([A, B]), "agents.json and agents.db: a run that ended has the file's agents alone")
    write(meta, data)
    os.remove(listed)

    rows = []
    with mock.patch("os.path.islink", lambda p: os.path.basename(p) == "agents.db"):
        rows.append(("a link", tree() == {}))
    with open(path, "ab") as f:
        f.truncate(20 * 1024 * 1024 + 1)
    rows.append(("too large", tree() == {}))
    write_db(folder, [], [], tables=False)
    rows.append(("no tables", tree() == {}))
    for label, content in (("empty", ""), ("not a database", "x" * 9000), ("header only", "SQLite format 3\0" + "x" * 9000)):
        write(path, content)
        rows.append((label, tree() == {}))
    rows.append(("no adapter errors", not {p["name"]: p for p in plugins.plugins()}["strix"]["errors"]))
    table(ok, "agents.db: unusable gives no agents", rows)

    adapter = plugins._registry()["strix"]["module"]
    for name in ("agent_sessions", "agent_messages"):
        write_db(folder, [A, B, C], family)
        with contextlib.closing(sqlite3.connect(path)) as con:
            con.execute(f"ALTER TABLE {name} RENAME TO kept")
            con.execute(f"CREATE VIEW {name} AS SELECT * FROM kept")
            con.commit()
        ok(tree() == {}, f"agents.db: a view in place of {name} gives no agents")

    write_db(folder, [A, B, C], family * 20)
    with mock.patch.object(adapter, "READ_SECONDS", -1):
        ok(tree() == {}, "agents.db: a read past the time limit gives no agents")
    with mock.patch("sqlite3.connect", side_effect=AssertionError("read again")):
        ok(tree() == {}, "agents.db: a failed read is not tried again")
    ok(not {p["name"]: p for p in plugins.plugins()}["strix"]["errors"], "agents.db: a failed read is no adapter error")
    os.utime(path, ns=(os.stat(path).st_atime_ns, os.stat(path).st_mtime_ns + 10 ** 9))
    ok(len(tree()) == 4, "agents.db: a changed file is read again")


def test_surface(ok, tmp):
    root = os.path.join(tmp, "surface")
    make_run(root, "cov_1")
    rows = (("/a", "no_issue_found"), ("/a", "needs_follow_up"), ("/b", "needs_follow_up"), ("/b", "ruled_out"),
            ("/c", "needs_follow_up"), ("/c", "reported"), ("/d", "Some Word"), ("/d", "no_issue_found"))
    write(os.path.join(root, "cov_1", ".state", "coverage.json"), {str(i): {"surface": s, "outcome": o} for i, (s, o) in enumerate(rows)})
    run = plugins.call("strix", "runs", root)[0]
    got = {p["label"]: (p["state"], p.get("raw")) for p in plugins.call("strix", "surface", run)["points"]}
    table(ok, "outcomes on one surface", [
        *((f"a follow-up beats clean: {label}", got.get(label) == ("follow_up", "needs_follow_up")) for label in ("/a", "/b")),
        ("vulnerable beats a follow-up", got.get("/c") == ("vulnerable", "reported")),
        ("every point carries the outcome word", got.get("/d") == ("clean", "no_issue_found"))])
    with mock.patch.dict(os.path.__dict__):     # Python below 3.12
        os.path.__dict__.pop("isjunction", None)
        ok(len(plugins.call("strix", "surface", run)["points"]) == 4, "no os.path.isjunction")


def run():
    counts = [0, 0]

    def ok(cond, name):
        counts[0 if cond else 1] += 1
        if not cond:
            print("FAIL", name)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for test in (test_manifests, test_shapes, test_kept_runs, test_match, test_agents_db, test_surface):
            try:
                test(ok, tmp)
            except Exception as e:
                traceback.print_exc()
                ok(False, f"{test.__name__} stopped: {type(e).__name__}")
    return tuple(counts)


if __name__ == "__main__":
    passed, failed = run()
    print(f"passed {passed}, failed {failed}")
    sys.exit(1 if failed else 0)
