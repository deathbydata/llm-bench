"""Self-test of the plugin loader and adapters on synthetic run folders: python -m agent_monitor.selftest_plugins"""
import json
import os
import sys
import tempfile
import traceback

from . import plugins

A, B, C = "0a1b2c3d", "1b2c3d4e", "2c3d4e5f"


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))


def make_run(root, rid, status="running", start="2026-01-02T03:00:00+00:00", end=None):
    d = os.path.join(root, rid)
    write(os.path.join(d, "run.json"), {
        "run_name": rid, "status": status, "start_time": start, "end_time": end, "scan_mode": "quick",
        "targets_info": [{"type": "web", "original": "http://target.example"}],
        "llm_usage": {"requests": 3, "input_tokens": 100, "output_tokens": 20, "input_tokens_details": {"cached_tokens": 40}}})
    write(os.path.join(d, ".state", "agents.json"), {
        "statuses": {A: "running", B: "completed", C: "crashed"}, "names": {A: "root", B: "two", C: "three"},
        "parent_of": {A: None, B: A, C: A}, "metadata": {B: {"task": "look", "skills": ["x"]}},
        "pending_counts": {A: 2}, "errors": {C: "boom"}, "budget_stopped": False, "operator_paused": True})
    write(os.path.join(d, ".state", "notes.json"), {"n1": {
        "title": "t", "content": "body", "category": "general", "tags": ["a"], "agent_id": B,
        "created_at": "c", "updated_at": "u"}})
    write(os.path.join(d, ".state", "todos.json"), {B: {"t1": {"title": "do", "priority": "high", "status": "in_progress"}}})
    write(os.path.join(d, ".state", "threat_models.json"), {"target": {"summary": "s", "assets": ["a"]}})
    write(os.path.join(d, ".state", "coverage.json"), {
        "1": {"surface": "/login", "risk_area": "auth", "outcome": "secure", "evidence": "e1", "agent_id": B},
        "2": {"surface": "/login", "risk_area": "sqli", "outcome": "vulnerable", "evidence": "e2", "agent_id": C},
        "3": {"surface": "/search", "risk_area": "xss", "outcome": "something new", "agent_id": B}})
    write(os.path.join(d, "findings.sarif"), {"version": "2.1.0", "runs": [{"results": [
        {"ruleId": "R1", "level": "error", "message": {"text": "bad"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 4}}}]},
        {"ruleId": "R2", "level": "none", "message": {"text": "meh"}}]}]})
    return d


def manifest(name, **changes):
    return {"contract": 1, "name": name, "title": name, "callers": [name], "capabilities": [], "views": ["feed"], **changes}


def test_manifests(ok, tmp):
    listed = {p["name"]: p for p in plugins.plugins()}
    ok(set(listed) >= {"stream", "strix"} and not listed["stream"]["error"] and not listed["strix"]["error"], "built-in plugins load")
    good = manifest("good")
    ok(plugins.validate(good, "good") is None, "good manifest")
    for bad, label in (({**good, "extra": 1}, "bad key"), ({**good, "contract": 2}, "higher contract"),
                       ({**good, "name": "Bad_Name"}, "bad name"), ({**good, "capabilities": ["nope"]}, "bad capability"),
                       ({**good, "views": ["nope"]}, "bad view"),
                       ({**good, "capabilities": ["tree"], "runs_setting": "/a/path"}, "path as runs_setting")):
        ok(plugins.validate(bad, bad["name"]), label)

    folder = os.path.join(tmp, "plugins")
    withcaps = {"capabilities": ["tree"], "runs_setting": "x_dir"}
    write(os.path.join(folder, "broken", "plugin.json"), manifest("broken", **withcaps))
    write(os.path.join(folder, "broken", "adapter.py"), "def (:\n")
    write(os.path.join(folder, "junk", "plugin.json"), "{not json")
    write(os.path.join(folder, "raises", "plugin.json"), manifest("raises", **withcaps))
    write(os.path.join(folder, "raises", "adapter.py"),
          "def runs(root): return []\ndef match(run, c): return None\ndef tree(run): raise KeyError('secret')\n")
    listed = {p["name"]: p for p in plugins.plugins(folder)}
    ok(listed["broken"]["error"] and listed["junk"]["error"] and not listed["raises"]["error"], "broken plugin listed and skipped")
    ok(plugins.for_caller("broken", folder) == "stream" and plugins.for_caller("raises", folder) == "raises", "broken plugin claims nothing")
    ok(plugins.call("raises", "tree", None, folder=folder) == {"agents": [], "flags": []}, "raising adapter gives empty")
    err = {p["name"]: p for p in plugins.plugins(folder)}["raises"]["errors"].get("tree", "")
    ok("KeyError" in err and "secret" not in err, "error recorded without content")
    ok(plugins.for_caller("strix") == "strix", "strix claims its caller")
    ok(all(plugins.for_caller(c) == "stream" for c in ("web", "bugtrace", None)), "unclaimed callers go to stream")


def test_shapes(ok, tmp):
    root = os.path.join(tmp, "runs")
    make_run(root, "old_1", status="completed", start="2026-01-01T00:00:00+00:00", end="2026-01-01T01:00:00+00:00")
    make_run(root, "new_2")
    os.makedirs(os.path.join(root, "not-a-run"))
    runs = plugins.call("strix", "runs", root)
    ok([r["id"] for r in runs] == ["new_2", "old_1"], "runs newest first")
    ok([r["status"] for r in runs] == ["running", "ended"] and runs[1]["raw"] == "completed", "run status mapping")
    ok(set(runs[1]) == {"id", "name", "target", "mode", "status", "raw", "started", "ended"}, "run shape, no folder in it")
    run = runs[0]
    get = lambda cap: plugins.call("strix", cap, run)

    t = get("tree")
    by = {a["id"]: a for a in t["agents"]}
    ok([by[i]["status"] for i in (A, B, C)] == ["running", "done", "failed"] and by[C]["raw"] == "crashed", "agent status mapping")
    ok(by[B] == {"id": B, "parent": A, "name": "two", "status": "done", "raw": "completed", "task": "look", "skills": ["x"]}, "agent shape")
    ok("parent" not in by[A] and by[A]["pending"] == 2 and by[C]["error"] == "boom", "optional agent fields")
    ok(t["flags"] == [{"key": "operator_paused", "label": "Paused by operator", "level": "warn"}], "flags")
    ok(get("notes") == [{"id": "n1", "title": "t", "text": "body", "category": "general", "tags": ["a"], "agent": B,
                         "created": "c", "updated": "u"}], "notes shape")
    p = get("plan")
    ok(p["todos"] == [{"id": "t1", "agent": B, "title": "do", "priority": "high", "status": "active", "raw": "in_progress"}], "todo shape")
    ok(p["extras"] == [{"title": "Threat model: target", "rows": [{"label": "summary", "value": "s"},
                                                                   {"label": "assets", "value": '["a"]'}]}], "plan extras")
    f = get("findings")
    ok([x["level"] for x in f] == ["error", "note"] and f[0] == {"id": "R1:0", "rule": "R1", "level": "error", "title": "bad",
                                                                 "location": "app.py:4"}, "findings shape")
    s = get("surface")
    ok([(x["label"], x["state"]) for x in s["points"]] == [("/login", "vulnerable"), ("/search", "untested")], "one point a surface")
    ok(s["points"][0]["evidence"] == "e2" and "depth" not in s["points"][0], "point shape")
    ok(len(s["links"]) == 3 and s["links"][0] == {"agent": B, "point": "/login", "recorded": True}, "a link a row")
    ok(get("usage") == {"requests": 3, "input_tokens": 100, "output_tokens": 20, "cached_tokens": 40}, "usage shape")

    def conv(text, caller="strix", when="2026-01-02T03:05:00Z"):
        return plugins.call("strix", "match", run, {"id": "c", "caller": caller, "first_record": text, "first_time": when})

    ok(conv(f"you are agent {B}.") == B, "match hit")
    ok(conv({"messages": [{"content": f"id {C}"}]}) == C, "match hit in a record object")
    ok(conv("no id here") is None and conv(f"x{B}0") is None, "match miss")
    ok(conv(f"{B} and {C}") is None, "match ambiguous")
    ok(conv(B, when="2026-01-01T00:00:00Z") is None, "match before the window")
    ok(plugins.call("strix", "match", runs[1], {"caller": "strix", "first_record": B, "first_time": "2026-01-01T02:00:00Z"}) is None,
       "match after the window")
    ok(conv(B, caller="web") is None, "match only for a claimed caller")

    empties = {c: plugins.EMPTY[c] for c in ("tree", "notes", "plan", "findings", "surface", "usage")}
    for forged in ("new_2", "../new_2", {"id": "new_2"}, {"id": "../new_2", "folder": run.folder}):
        ok(all(plugins.call("strix", c, forged) == v for c, v in empties.items()), f"run not from runs() reads nothing: {forged!r:.30}")

    files = [os.path.join(run.folder, ".state", n) for n in
             ("agents.json", "notes.json", "todos.json", "threat_models.json", "coverage.json")]
    files += [os.path.join(run.folder, "findings.sarif")]
    for label, content in (("empty", ""), ("truncated", '{"a": {"b": '), ("wrong type", "[1, 2]"), ("wrong inside", '{"runs": 1, "statuses": 2}'), ("missing", None)):
        for path in files:
            if content is None:
                os.remove(path)
            else:
                write(path, content)
        got = {c: get(c) for c in empties if c != "usage"}
        ok(all(got[c] == empties[c] for c in got), f"{label} files give empty")
    ok(not {p["name"]: p for p in plugins.plugins()}["strix"]["errors"], "no adapter errors")
    for content in ("", '{"status": "run'):
        write(os.path.join(run.folder, "run.json"), content)
        ok(get("usage") == {} and [r["id"] for r in plugins.call("strix", "runs", root)] == ["old_1"], "bad run.json")
    ok(plugins.call("strix", "runs", os.path.join(tmp, "nowhere")) == [] and plugins.call("strix", "runs", None) == [], "no run folder")


def run():
    counts = [0, 0]

    def ok(cond, name):
        counts[0 if cond else 1] += 1
        if not cond:
            print("FAIL", name)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for test in (test_manifests, test_shapes):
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
