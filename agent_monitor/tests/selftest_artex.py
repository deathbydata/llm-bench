"""Self-test of the ARTEX adapter on made-up export folders: python -m agent_monitor.tests.selftest_artex"""
import datetime
import json
import os
import re
import sys
import tempfile
import traceback

from .. import plugins
from ..core import touches
from .selftest_touches import named

DAY = "2026-01-02T"
CAPS = ("tree", "findings", "surface", "usage", "plan")


def write(root, rid, **files):
    """Each file as JSON, or as it is when it is text."""
    os.makedirs(os.path.join(root, rid), exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(root, rid, name + ".json"), "w", encoding="utf-8") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))


def task(status="ended", started=DAY + "03:00:00Z", ended=DAY + "04:00:00Z", **more):
    return {"schema": 1, "id": "x", "name": "Made-up task", "target": "target.example", "status": status, "started": started,
            **({"ended": ended} if ended else {}), "exported": DAY + "04:00:05Z", **more}


def row(time="03:10:05Z", agent="worker", tokens=(500, 40), **more):
    return {"time": DAY + time, "agent": agent, "input_tokens": tokens[0], "output_tokens": tokens[1], "status": "ok", **more}


ROLES = {"agents": [{"id": r, "name": r, "role": r, "status": "done"} for r in ("planner", "worker")]}


def ask(root, rid="t1", caller="artex", when=DAY + "03:10:00Z", used=(500, 40), **more):
    run = next(r for r in plugins.call("artex", "runs", root) if r["id"] == rid)
    talk = {"id": "c", "caller": caller, "first_time": when, "first_record": {"messages": []}, **more}
    if used:
        talk["first_usage"] = {"input_tokens": used[0], "output_tokens": used[1]}
    return plugins.call("artex", "match", run, talk)


def shapes(ok, root):
    write(root, "live", task=task("running", DAY + "05:00:00Z", None, raw="created"), calls={"calls": [row()]},
          agents={"agents": [{"id": "planner", "name": "Planner", "role": "planner", "status": "waiting", "task": "plan it", "parent": "x"},
                             {"id": "worker", "role": "worker", "status": "odd", "error": "boom"}, {"id": "worker", "status": "done"}, "junk", {}]},
          findings={"findings": [{"id": 7, "rule": "sqli", "level": "critical", "raw": "critical", "title": "made up", "location": "/a", "agent": "worker", "time": DAY + "05:01:00Z"},
                                 *({"id": x, "level": x, "raw": r} for x, r in (("error", "high"), ("warning", "medium"), ("note", "info"))), {"id": "o", "level": "huge"}]},
          surface={"points": [{"id": "p1", "label": "/a", "kind": "url", "state": "vulnerable"}, {"id": "p2", "label": "/b", "state": "odd"}, {"id": "p3"}],
                   "links": [{"agent": "worker", "point": "p1", "time": "t"}, {"agent": "worker"}]},
          usage={"requests": 3, "input_tokens": 100, "output_tokens": 20, "cached_tokens": 40, "other": 1},
          plan={"todos": [{"id": s, "agent": "worker", "title": "step", "status": s, "updated": "u"} for s in ("open", "running", "done", "confirmed", "blocked", "origin")]})
    write(root, "over", task=task())
    write(root, "created", task=task("created", DAY + "02:00:00Z", None), calls={"calls": [row()]})
    write(root, "half", task='{"schema": 1, "id": "ha')
    write(root, "later", task=task(schema=2))
    write(root, "true", task=task(schema=True))
    write(root, "none")
    runs = plugins.call("artex", "runs", root)
    by = {r["id"]: r for r in runs}
    ok([r["id"] for r in runs] == ["live", "over", "created"], "runs: newest first; none for a missing or half-written task.json or another schema")
    ok(by["live"] == {"id": "live", "name": "Made-up task", "target": "target.example", "status": "running", "raw": "created", "started": DAY + "05:00:00Z"},
       "a running task that ARTEX still calls created")
    ok(by["over"]["status"] == "ended" and by["over"]["ended"] == DAY + "04:00:00Z", "an ended task")
    ok((by["created"]["status"], by["created"]["raw"]) == ("interrupted", "created"), "a status word that is not the base's")
    live = by["live"]
    ok(plugins.call("artex", "tree", live) == {"flags": [], "agents": [{"id": "planner", "name": "Planner", "status": "waiting", "task": "plan it"},
                                                                       {"id": "worker", "name": "worker", "status": "waiting", "raw": "odd", "error": "boom"}]},
       "tree: one agent per role, no parent")
    found = plugins.call("artex", "findings", live)
    ok(found[0] == {"id": "7", "rule": "sqli", "level": "critical", "raw": "critical", "title": "made up", "location": "/a", "agent": "worker", "time": DAY + "05:01:00Z"}, "a finding's shape")
    ok([(f["level"], f["raw"]) for f in found[1:]] == [("error", "high"), ("warning", "medium"), ("note", "info"), ("note", "huge")], "levels as written, ARTEX's word in raw")
    ok(plugins.call("artex", "surface", live) == {"points": [{"id": "p1", "label": "/a", "kind": "url", "state": "vulnerable"}, {"id": "p2", "label": "/b", "state": "untested", "raw": "odd"}],
                                                  "links": [{"agent": "worker", "point": "p1", "recorded": True, "time": "t"}]}, "surface")
    ok(plugins.call("artex", "usage", live) == {"requests": 3, "input_tokens": 100, "output_tokens": 20, "cached_tokens": 40}, "usage")
    plan = plugins.call("artex", "plan", live)
    ok([t["status"] for t in plan["todos"]] == ["todo", "active", "done", "done", "todo", "todo"] and plan["todos"][4]["raw"] == "blocked" and plan["extras"] == [], "plan")
    ok(all(plugins.call("artex", c, by["over"]) == plugins.EMPTY[c] for c in CAPS), "missing files: the empty values")
    for text, what in (('{"agents": [{"id"', "half-written"), ("", "empty"), ("[1]", "of another shape"), ('{"agents": 1, "findings": {}, "points": "x", "todos": null}', "without rows")):
        write(root, "over", agents=text, findings=text, surface=text, usage=text, plan=text)
        ok(all(plugins.call("artex", c, by["over"]) == plugins.EMPTY[c] for c in CAPS), f"files {what}: the empty values")
    write(root, "over", usage='{"requests": NaN, "input_tokens": 1e999, "output_tokens": 5}', surface='{"points": [{"label": "/a", "depth": NaN}]}')
    ok(plugins.call("artex", "usage", by["over"]) == {"output_tokens": 5} and "depth" not in plugins.call("artex", "surface", by["over"])["points"][0], "NaN and Infinity are left out")
    ok(all(plugins.call("artex", c, dict(live)) == plugins.EMPTY[c] for c in CAPS) and plugins.call("artex", "runs", os.path.join(root, "absent")) == [], "no folder: nothing is read")


def matching(ok, new):
    def one(*calls, **files):
        root = new()
        write(root, "t1", **{"task": task(), "agents": ROLES, "calls": {"calls": list(calls)}, **files})
        return root

    other = row("03:30:00Z", "planner", (9, 9))
    root = one(row(), other)
    ok(ask(root) == "worker", "one candidate")
    ok(ask(root, caller="strix") is None and ask(root, caller=None) is None, "another caller")
    ok(ask(root, used=None) is None and ask(root, used=None, first_usage={"input_tokens": 500}) is None, "no first_usage, or half of one")
    ok(ask(root, used=(500, 41)) is None and ask(root, used=(501, 40)) is None, "only one count is equal")
    ok(ask(root, when=None) is None and ask(root, when="soon") is None, "no first_time")
    ok(ask(one(other)) is None, "no candidate")
    ok(ask(one(row(), row("03:11:00Z", "planner"))) is None, "two candidates")
    ok(ask(one(row(), row("03:11:00Z"))) is None, "two candidates of one role")
    ok(ask(one(row(), row("03:20:00Z", "planner"))) == "worker", "the same counts much later do not count")
    ok(ask(one(row("03:12:00Z"))) == "worker" and ask(one(row("03:12:01Z"))) is None and ask(one(row("03:07:59Z"))) is None, "120 seconds, either way")
    ok(ask(one(row(tokens=(0, 0))), used=(0, 0)) is None, "0 and 0 never match")
    ok(ask(one(row(tokens=(500, 0))), used=(500, 0)) == "worker", "one count of 0 does")
    ok(ask(one(row(tokens=(True, 40))), used=(1, 40)) is None and ask(one(row(tokens=("500", 40)))) is None, "counts that are not numbers")
    ok(all(ask(one(row(), row("03:11:00Z", "planner", (n, 40)))) is None for n in ("500", 500.0)), "a second row with the same counts, written as text or with a point")
    ok(ask(one(row(), {**row(), "time": "?"})) is None, "a like row whose time cannot be read")
    ok(ask(one(row(agent="goals"))) is None and ask(one(row(agent=None))) is None, "a role that agents.json lacks")
    ok(ask(one(row("02:59:58Z")), when=DAY + "02:59:55Z") is None and ask(one(row("04:00:10Z")), when=DAY + "04:00:01Z") is None, "outside the span")
    ok(ask(one(row(), calls='{"calls": [')) is None, "calls.json half-written")
    ok(ask(one(row(), task=task(started=None))) is None, "a task without a start")
    stopped = task("interrupted", ended=None)
    ok(ask(one(row(), task=stopped)) == "worker" and ask(one(row("04:10:00Z"), task=stopped), when=DAY + "04:10:00Z") is None, "an interrupted task ends at its last export")
    ok(ask(one(row(), task={**stopped, "exported": None})) is None, "a stopped task with no end at all")
    now = datetime.datetime.now(datetime.timezone.utc)
    begun = (now - datetime.timedelta(hours=1)).isoformat()
    root = one(task=task("running", begun, None), calls={"calls": [{**row(), "time": now.isoformat()}]})
    ok(ask(root, when=now.isoformat()) == "worker", "a running task")
    many = [row(f"03:{10 + i // 600:02}:{i // 10 % 60:02}Z", tokens=(1, 1)) for i in range(1999)]
    ok(ask(one(row(), *many)) is None and ask(one(row(), *many[1:])) == "worker", "a full list may have lost an older row")

    def two(**files):
        root = one(row())
        write(root, "t2", **files)
        return root

    root = two(task=task(), agents=ROLES, calls={"calls": [row("03:10:30Z", "planner")]})
    ok(ask(root) is None and ask(root, "t2") is None, "two tasks could claim it: neither gets it")
    ok(ask(two(task=task(), calls={"calls": [other]})) == "worker", "another task at the time without such a row")
    ok(ask(two(task=task(started=DAY + "03:10:01Z"), calls={"calls": [row()]})) == "worker", "another task that began later")
    ok(ask(two(task=task(started=None), calls={"calls": [row()]})) is None, "another task with no known start")
    ok(ask(two(task=task())) is None and ask(two(task=task(), calls="{")) is None, "another task at the time whose calls are not known")
    ok(ask(two(task="{", calls={"calls": [row()]})) is None and ask(two(task="{")) == "worker", "a folder without a readable task: only a row counts")
    ok(all(ask(two(task=t, calls=c)) is None for t in ("{", task(schema=2)) for c in ("{", {"calls": [{**row(), "time": "?"}]})), "nor one whose calls cannot tell")


def two_tasks(ok, root):
    """Through the server: the same roles in two tasks, and an agent whose first call failed."""
    from ..server import app as server
    from .selftest_base import line, rec
    write(root, "t1", task=task(), agents=ROLES, calls={"calls": [row(), row("03:20:35Z", "planner", (700, 70))]})
    write(root, "t2", task=task(started=DAY + "05:00:00Z", ended=DAY + "06:00:00Z"), agents=ROLES, calls={"calls": [row("05:10:05Z")]})
    store = server.LiveStore()
    runs = server.Runs(store, {"artex_runs_dir": root}, None, "artex")
    runs.poll()

    def feed(span, conv, at, used, **more):
        store.feed(line(rec(span, conv, start=DAY + at, new=[conv], lab__caller="artex", gen_ai__usage__input_tokens=used[0], gen_ai__usage__output_tokens=used[1], **more)))

    def placed():
        runs.match()
        return {c["id"]: (c["agent"], c["run"] and c["run"]["id"]) for c in store.state()["conversations"]}

    feed("a", "one", "03:10:00Z", (500, 40))
    feed("b", "two", "05:10:00Z", (500, 40))
    feed("c", "retry", "03:16:00Z", (None, None), status="error")
    ok(placed() == {"one": ("worker", "t1"), "two": ("worker", "t2"), "retry": (None, None)}, "two tasks with the same roles: each call's run is its own")
    feed("d", "retry", "03:20:30Z", (700, 70), base=1)
    ok(placed()["retry"] == ("planner", "t1"), "an agent whose first call failed is placed by its second")
    later = {"when": DAY + "03:01:00Z", "first_usage_time": DAY + "03:10:00Z"}
    ok(ask(root, **later) == "worker" and ask(root, **{**later, "first_usage_time": None}) is None, "the row is looked for at the time of the call with the counts")
    write(root, "t3", task=task(started=DAY + "03:05:00Z"), agents=ROLES, calls={"calls": [row()]})
    ok(ask(root, **later) is None, "a task that was on by then, with such a row, is a rival")


def touching(ok, root):
    origin = "http://shop.test:3001"

    def read(**more):
        write(root, "t1", task=task(**more))
        return plugins.call("artex", "runs", root)[0]

    addresses, touch_args = plugins.hook("artex", "addresses"), plugins.hook("artex", "touch_args")
    run = read(addresses=[origin, 7, None, ["x"], origin, "http://" + "a" * 200, "http://b.test"])
    ok(addresses(run) == (origin, "http://b.test") and "addresses" not in run, "addresses: strings only, no repeats, none over-long, kept off the run that is sent")
    many = [f"http://h{i}.test" for i in range(20)]
    ok(addresses(read(addresses=many)) == tuple(many[:16]), "addresses: at most 16, in order")
    ok(all(addresses(read(addresses=v)) == () for v in (origin, {origin: 1}, 5, None)) and addresses(read()) == () == addresses({}), "addresses: not a list, or none")
    args = {"command": f"curl {origin}/a/b"}
    ok(touch_args("Bash", args) is args, "Bash acts on the target")
    ok(all(touch_args(n, args) is None for n in ("report_finding", "unknown_tool", "bash", "Bash\n", None, 5)), "a report, an unknown name and no name give nothing")
    for more, want in (({"addresses": [origin]}, ["/a/b"]), ({}, [])):
        run = read(**more)
        where = touches.site([run.get("target"), *addresses(run)])
        ok(named(args, where, "Bash", touch_args) == want, f"a touch through the base, task.json {sorted(more)}")


def looks(ok):
    """The theme sets only the contract's tokens and is not Strix's; view.js gives the two hooks."""
    def read(*path):
        with open(os.path.join(os.path.dirname(__file__), "..", "plugins", *path), encoding="utf-8") as f:
            return f.read()
    mine, strix = (dict(re.findall(r"(--am-[a-z0-9-]+):\s*([^;]+);", read(name, "theme.css"))) for name in ("artex", "strix"))
    base = read("..", "static", "base.css")
    ok(mine and all(k + ":" in base or k in strix for k in mine) and "--am-lv-critical" not in mine, "theme: the contract's tokens only")
    ok(all(mine[k] != strix[k] for k in ("--am-accent", "--am-bg", "--am-radius")), "theme: an accent, a ground and a radius of its own")
    ok(mine["--am-lv-error"] == mine["--am-pt-vulnerable"] == mine["--am-st-failed"] != mine["--am-accent"], "theme: errors and breaches in one loud colour")
    view = read("artex", "view.js")
    ok('AM.plugin("artex"' in view and "nodeLine(agent, figures)" in view and "surfaceLabel(point)" in view, "view.js: the node line and the surface label")
    ok("emblem" in view and "M12 2L20.7 7V17L12 22L3.3 17V7Z" in view, "view.js: the emblem, a hexagon")


def run():
    passed = failed = 0

    def ok(cond, name):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
            print("FAIL", name)

    with tempfile.TemporaryDirectory() as tmp:
        def new():
            return tempfile.mkdtemp(dir=tmp)
        for part in (lambda: shapes(ok, new()), lambda: matching(ok, new), lambda: two_tasks(ok, new()), lambda: touching(ok, new()), lambda: looks(ok)):
            try:
                part()
            except Exception:
                failed += 1
                traceback.print_exc()
    mine = {p["name"]: p for p in plugins.plugins()}["artex"]
    ok(not mine["error"] and not mine["errors"] and plugins.for_caller("artex") == "artex", "the plugin loads, claims its caller and raised nothing")
    return passed, failed


if __name__ == "__main__":
    p, f = run()
    print(f"selftest_artex: passed {p}, failed {f}")
    sys.exit(1 if f else 0)
