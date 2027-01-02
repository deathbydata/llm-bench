"""Self-test of the plugin, run and map routes on invented files: python -m agent_monitor.tests.selftest_wireup"""
import http.client
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import traceback
from unittest import mock

from .. import plugins
from ..server import app as server
from .selftest_base import append, free_port, rec, refused, until

A, B = "0a1b2c3d", "1b2c3d4e"
SQLI = "/vulnerabilities/sqli/"
RID = "run one é"


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))


def make_run(root, rid, status="running", start="2026-01-02T03:00:00+00:00", end=None):
    """A Strix-shaped run folder against an invented DVWA."""
    d = os.path.join(root, rid)
    write(os.path.join(d, ".state", "agents.json"), {"statuses": {A: "running", B: "running"}, "names": {A: "root", B: "two"}, "parent_of": {B: A}, "metadata": {B: {"task": "look"}}})
    write(os.path.join(d, ".state", "notes.json"), {"n1": {"title": "t", "content": "body", "agent_id": B}})
    write(os.path.join(d, ".state", "todos.json"), {B: {"t1": {"title": "do", "status": "pending"}}})
    write(os.path.join(d, ".state", "coverage.json"), {
        "1": {"surface": f"GET {SQLI}?id=1", "risk_area": "sqli", "outcome": "reported", "agent_id": B},
        "2": {"surface": "/nowhere/else", "risk_area": "xss", "outcome": "ruled_out", "agent_id": B}})
    write(os.path.join(d, "findings.sarif"), {"runs": [{"results": [
        {"ruleId": "sql-injection", "level": "error", "message": {"text": "SQL injection in id"},
         "properties": {"strix": {"surface": SQLI, "recorded_by": B}}}]}]})
    write(os.path.join(d, "run.json"), {"run_name": rid, "status": status, "start_time": start, "end_time": end,
                                        "targets_info": [{"original": "http://target.example/"}], "llm_usage": {"requests": 3, "input_tokens": 100}})
    return d


class Site:
    """One app on a free port."""

    def __init__(self, tmp, keys=None, watch=True, **kw):
        self.port = free_port()
        extra = kw.pop("settings", {})
        self.app = server.App({**server.DEFAULTS, "port": self.port, **extra}, sorted(extra) if keys is None else keys, poll_s=0.2, **kw)
        threading.Thread(target=self.app.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        if watch:
            self.app.start_watch()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.app.close()

    def req(self, path, method="GET", host=None):
        for _ in range(3):              # Windows loopback now and then loses a connection before the server sees it
            try:
                return self._req(path, method, host)
            except TimeoutError:
                print("selftest_wireup: a request timed out and is sent again")
        return self._req(path, method, host)

    def _req(self, path, method, host):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.request(method, path, headers={"Host": host or f"127.0.0.1:{self.port}"})
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            c.close()

    def events(self):
        """(connection, reply) of an event stream, asked for again like req()."""
        for left in (2, 1, 0):
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            try:
                c.request("GET", "/api/events")
                return c, c.getresponse()
            except TimeoutError:
                c.close()
                if not left:
                    raise

    def get(self, path):
        code, _, body = self.req(path)
        return json.loads(body) if code == 200 else code


def test_settings(ok, tmp):
    p = os.path.join(tmp, "s.json")

    def load(obj):
        write(p, obj)
        return server.load_settings(p)

    ok(all(k in refused(load, {k: v}) for k in ("strix_runs_dir", "target_maps_dir") for v in ("rel/dir", 5)), "a folder setting must be an absolute path")
    ok(load({"strix_runs_dir": tmp})[0]["strix_runs_dir"] == tmp, "an absolute one is taken")
    good = ["http://grafana.example:3000/d-solo/a?panelId=1", "https://g.example/x", "http://grafana.example:3000/other"]
    bad = ["ftp://g.example/", "javascript:alert(1)", "http://", "/d/x", "http://user:secret@g.example/", "http://g.example;script-src/x", "http://*/",
           "http://g.example:99999/", "http://g.example\r\nX: y/", "http://a b/", 'http://"x"/', 5, None]
    urls, origins, dropped = server.panel_urls(good + bad)
    ok(urls == good and origins == ["http://grafana.example:3000", "https://g.example"], "Grafana addresses: the usable ones, each origin once")
    ok(len(dropped) == len(bad) and dropped[0].startswith("entry 4:") and "secret" not in str(dropped), "the others are dropped and reported without their value")
    ok(server.panel_urls("http://g.example/")[2] == ["not a list"] and server.panel_urls([]) == ([], [], []), "not a list, and none")


def test_routes(ok, tmp):
    root = os.path.join(tmp, "runs")
    d = make_run(root, RID)
    make_run(root, "old_1", "completed", "2026-01-01T00:00:00+00:00", "2026-01-01T01:00:00+00:00")
    write(os.path.join(tmp, "outside", "run.json"), {"status": "running"})
    q = "run%20one%20%C3%A9"
    maps = os.path.join(tmp, "maps")
    write(os.path.join(maps, "bad.json"), "{")
    settings = {"strix_runs_dir": root, "target_maps_dir": maps, "grafana_panel_urls": ["http://grafana.example:3000/d?x=1", "ftp://dropped.example/"]}
    with Site(tmp, settings=settings) as site:
        get = site.get
        listed = get("/api/plugins")
        by = {p["name"]: p for p in listed["plugins"]}
        ok(set(listed) == {"plugins"} and by["strix"]["capabilities"] and by["strix"]["error"] is None and "stream" in by, "/api/plugins: manifests and errors")
        runs = get("/api/runs?plugin=strix")
        ok(set(runs) == {"runs"} and [r["id"] for r in runs["runs"]] == [RID, "old_1"] and runs["runs"][0]["status"] == "running", "/api/runs: newest first")
        ok(get("/api/runs?plugin=stream") == {"runs": []}, "a plugin without runs has none")
        base = f"/api/run/strix/{q}/"
        run = plugins.call("strix", "runs", root)[0]
        ok(all(get(base + c) == plugins.call("strix", c, run) != plugins.EMPTY[c] for c in by["strix"]["capabilities"]), "/api/run: each capability as the adapter gives it")
        ok(site.req(base + "tree", "HEAD")[0] == 200 and site.req(base + "tree", "POST")[0] == 405 and site.req(base + "tree", host="evil.example")[0] == 403,
           "the same method and Host checks")

        esc = ["..", "%2e%2e", "..%2foutside", "..%5coutside", "%2e%2e%2foutside", ".", "", "C:%5C", "%00", "none", "%252e%252e"]
        paths = [f"/api/run/{x}/{q}/tree" for x in esc] + [f"/api/run/strix/{x}/tree" for x in esc] + [base + x for x in esc]
        paths += [base + x for x in ("sequence", "runs", "match", "__doc__", "tree/", "tree/x")] + ["/api/run/strix", "/api/run/stream/x/tree"]
        paths += [f"/api/runs?plugin={x}" for x in esc] + ["/api/runs"]
        paths += [f"/api/map?plugin={x}&run={q}" for x in esc] + [f"/api/map?plugin=strix&run={x}" for x in esc] + ["/api/map", "/api/map?plugin=strix"]
        paths += [f"/api/plugin/{x}/{f}" for x in esc for f in ("theme.css", "view.js")]
        paths += [f"/api/plugin/strix/{x}" for x in esc + ["plugin.json", "adapter.py", "..%2fstrix%2ftheme.css", "x/../theme.css", "theme.css/"]]
        wrong = [p for p in paths if site.req(p)[0] != 404]
        ok(not wrong, f"unknown names and paths that try to leave: 404 {wrong}")

        m = get(f"/api/map?plugin=strix&run={q}")
        ends, vulns = {e["id"]: e for e in m["endpoints"]}, {v["id"]: v for v in m["vulns"]}
        point = f"GET {SQLI}?id=1"
        ok(m["name"] == "dvwa" and ends["sqli"]["state"] == "vulnerable" and ends["sqli"]["point"] == point and ends["sqli"]["points"] == [point], "/api/map: the DVWA map, its endpoint")
        ok(vulns["sqli-union"]["state"] == "found" and vulns["csrf-password"]["state"] == "unfound", "a found vulnerability")
        ok(m["extras"] == {"points": ["/nowhere/else"], "findings": []} and m["figures"]["vulns_found"] == 1 and m["figures"]["endpoints_touched"] == 1, "extras and figures")
        ended = get("/api/map?plugin=strix&run=old_1")
        ok({v["id"]: v["state"] for v in ended["vulns"]}["csrf-password"] == "missed", "an ended run has missed vulnerabilities")
        ok(get(f"/api/map?plugin=strix&run={q}&map=juice-shop")["name"] == "juice-shop", "map= pins one")
        ok(all(get(f"/api/map?plugin=strix&run={q}&map={x}") is None for x in ("none", "..%2fdvwa")), "a pinned name that is not loaded: null")

        code, heads, body = site.req("/api/info")
        info = json.loads(body)
        ok(heads["Content-Security-Policy"] == "default-src 'self'; frame-src http://grafana.example:3000" == site.req("/")[1]["Content-Security-Policy"],
           "the CSP allows a frame from exactly the Grafana origins")
        ok(info["grafana_panel_urls"] == settings["grafana_panel_urls"][:1] and len(info["grafana_panel_urls_dropped"]) == 1 and b"dropped.example" not in body,
           "/api/info: the panel addresses, and that one was dropped")
        ok(info["settings_present"]["strix_runs_dir"] is True and info["settings_present"]["prompt_stream_dir"] is False
           and not any(json.dumps(v)[1:-1].encode() in body for v in (root, maps)), "/api/info: which settings are present, no folder")
        ok([e["file"] for e in info["target_map_errors"]] == ["bad.json"], "a map that fails is listed with its error")

        # ---- changes
        ok(until(lambda: site.app.runs["strix"].version), "the watcher reads the runs")
        c, r = site.events()

        def change(rel, data, folder=d):
            """(seconds, event names) up to the first event after a write; None when none came."""
            t = time.monotonic()
            write(os.path.join(folder, *rel.split("/")), data)
            while time.monotonic() - t < 10:
                x = r.readline().decode()
                if x.startswith("data: "):
                    return time.monotonic() - t, json.loads(x[6:])
            return 99, {}

        took, e = change(".state/notes.json", {"n1": {"title": "new"}})
        ok(took < 2 and e.get("run") == f"strix/{RID}/notes" and e["type"] == "run", f"a run-state change is an event within 2 s ({took:.2f} s, {e})")
        ok(get(base + "notes") == [{"id": "n1", "title": "new", "tags": []}], "and the route gives the new value")
        state = os.path.join(d, ".state", "notes.json")
        version = site.app.runs["strix"].version
        write(state, '{"n1": {"title": "ha')
        ok(until(lambda: site.app.runs["strix"].version > version) and get(base + "notes")[0]["title"] == "new", "a half-written file keeps the last good value")
        for what, text in (("nested too deep", "[" * 200000), ("too large", '{"n1": {"title": "%s"}}' % ("x" * server.MAX_CHECK))):
            version = site.app.runs["strix"].version
            write(state, text)
            ok(until(lambda: site.app.runs["strix"].version > version) and [x["title"] for x in get(base + "notes")] == ["new"], f"a file {what} keeps it too")
        write(state, '{"n1": {"title": "ha')
        took, e = change(".state/todos.json", {B: {"t1": {"title": "other"}}})
        ok(e.get("run") == f"strix/{RID}/plan", "another file still gets through meanwhile, and the half-written one gave no event")
        took, e = change(".state/notes.json", {})
        ok(e.get("run") == f"strix/{RID}/notes" and get(base + "notes") == [], "a file that became empty is taken as empty")
        version = site.app.runs["strix"].version
        write(os.path.join(d, "run.json"), '{"status": "run')
        ok(until(lambda: site.app.runs["strix"].version > version) and [x["id"] for x in get("/api/runs?plugin=strix")["runs"]] == [RID, "old_1"]
           and get(base + "usage")["requests"] == 3, "a half-written run.json does not lose the run")
        took, e = change("run.json", {"status": "completed", "start_time": "2026-01-02T03:00:00+00:00"})
        ok(e.get("run") == f"strix/{RID}/runs" and get("/api/runs?plugin=strix")["runs"][0]["status"] == "ended", "a run that changes its status is an event")
        c.close()
        r.close()
        version = site.app.runs["strix"].version
        shutil.rmtree(d)
        ok(until(lambda: site.app.runs["strix"].version > version and get(base + "tree") == 404), "a run that is gone: 404")
    with Site(tmp, watch=False) as site:
        ok(site.req("/api/info")[1]["Content-Security-Policy"] == "default-src 'self'", "no Grafana address: no frame-src")
        ok(site.get("/api/runs?plugin=strix") == {"runs": []}, "no run folder set: no runs")


def test_held(ok, tmp):
    root = os.path.join(tmp, "many")
    for n in range(server.HELD_RUNS + 2):
        make_run(root, f"r{n}")
    with Site(tmp, settings={"strix_runs_dir": root}, watch=False) as site:
        runs, store = site.app.runs["strix"], site.app.store
        for n in range(server.HELD_RUNS + 2):
            site.get(f"/api/run/strix/r{n}/tree")
        ok(len(runs.held) == server.HELD_RUNS and ("strix", "r0") not in runs.held, "only the runs asked for last are held")
        seq = store.seq
        write(os.path.join(root, "r0", ".state", "notes.json"), {})
        write(os.path.join(root, "r9", "x.log"), "a line")
        runs.poll()
        names = [e["run"] for e in store.events if e["seq"] > seq]
        ok(names == [f"strix/r0/{c}" for c in runs.plugins["strix"]["capabilities"]], "a change in a run that is not held names all of it; a log is no change")
        with mock.patch.object(plugins, "call", side_effect=AssertionError):
            runs.poll()
            site.get("/api/run/strix/r9/tree")
        ok(True, "nothing is read again without a change")


def test_map_kept(ok, tmp):
    root = os.path.join(tmp, "mapped")
    d = make_run(root, "r1")
    with Site(tmp, settings={"strix_runs_dir": root}, watch=False) as site:
        with mock.patch.object(server.targets, "apply", side_effect=server.targets.apply) as apply:
            first = [site.get("/api/map?plugin=strix&run=r1") for _ in range(3)]
            ok(apply.call_count == 1 and first[0] == first[2] and first[0]["figures"]["vulns_found"] == 1, "an unchanged run's map is made once")
            pinned = site.get("/api/map?plugin=strix&run=r1&map=juice-shop")
            ok(pinned["name"] == "juice-shop" and site.get("/api/map?plugin=strix&run=r1") == first[0], "a pinned map is kept apart")
            write(os.path.join(d, "findings.sarif"), {"runs": []})
            write(os.path.join(d, ".state", "coverage.json"), {})
            site.app.runs["strix"].poll()
            ok(site.get("/api/map?plugin=strix&run=r1&map=dvwa")["figures"]["vulns_found"] == 0, "a change makes it again")
            ok(site.get("/api/map?plugin=strix&run=r1") is None, "a run that no longer fits a map has none")


def test_links(ok, tmp):
    if os.name != "nt":
        return
    import _winapi
    root, out = os.path.join(tmp, "linked"), os.path.join(tmp, "elsewhere")
    d = make_run(root, "r1")
    write(os.path.join(out, "x.json"), {})
    _winapi.CreateJunction(out, os.path.join(d, "sub"))
    ok(not [n for n in server._files(d) if n.startswith("sub")], "a junction in a run folder is not followed")


ADAPTER = """import os, time
def runs(root):
    while os.path.exists(os.path.join(root, "hang")):
        time.sleep(0.05)
    return [{"id": n} for n in sorted(os.listdir(root))]
def match(run, conversation): return None
def notes(run): return []
"""


def test_hang(ok, tmp):
    folder, stream, settings = os.path.join(tmp, "two"), os.path.join(tmp, "stream2"), {}
    os.mkdir(stream)
    for n in ("quick", "slow"):
        settings[n + "_dir"] = os.path.join(tmp, "runs_" + n)
        write(os.path.join(folder, n, "plugin.json"), {"contract": 1, "name": n, "title": n, "callers": [n], "runs_setting": n + "_dir",
                                                       "capabilities": ["notes"], "views": ["feed"]})
        write(os.path.join(folder, n, "adapter.py"), ADAPTER)
        write(os.path.join(settings[n + "_dir"], "r1", "a.json"), {})
    hang = os.path.join(settings["slow_dir"], "hang")
    write(hang, "")
    with Site(tmp, settings={**settings, "prompt_stream_dir": stream}, plugins_dir=folder) as site:
        try:
            time.sleep(0.5)
            append(os.path.join(stream, "2026-01-02.jsonl"), rec("h1", "c1", new=["x"]))
            write(os.path.join(settings["quick_dir"], "r2", "a.json"), {})
            ok(until(lambda: "h1" in site.app.store.calls), "an adapter that hangs does not stop the stream")
            ok(until(lambda: [e.get("run") for e in list(site.app.store.events)].count("quick/r2/runs") == 1), "nor another plugin")
            ok(site.get("/api/runs?plugin=quick") == {"runs": [{"id": "r1"}, {"id": "r2"}]}, "whose routes answer")
            with mock.patch.object(server, "BUSY_S", 0.2, create=True):
                codes = [site.req(p)[0] for p in ("/api/runs?plugin=slow", "/api/run/slow/r1/notes", "/api/map?plugin=slow&run=r1")]
            ok(codes == [503] * 3, "a request to the hanging plugin gives up with a 503")
        finally:
            os.remove(hang)


def test_agents(ok, tmp):
    root, stream = os.path.join(tmp, "live"), os.path.join(tmp, "stream")
    os.mkdir(stream)
    d = make_run(root, "r1")
    log = os.path.join(stream, "2026-01-02.jsonl")
    long = f"started 99999999 under {B}, to look. " * 5000 + "." * 300 + f"You are {B}, above you {A}. Your task: look"      # its own block is after the cut
    call = {"role": "assistant", "parts": [{"type": "text", "content": "x"}, {"type": "tool_call", "id": "1", "name": "ls", "arguments": {"a": "secret"}}]}
    append(log, rec("a1", "c1", new=[f"you are agent {B}: look"], lab__caller="strix", gen_ai__output__messages=[call]),
           rec("b1", "c2", new=[f"you are agent {B}: look"]),
           rec("d1", "c3", new=["you are agent 99999999: wait"], lab__caller="strix"),
           rec("e1", "c4", base=4, new=[f"started agent {B}: look"], lab__caller="strix"),
           rec("f1", "c6", new=[long + " "], lab__caller="strix"), rec("g1", "c7", new=[long + "ing" * 20000], lab__caller="strix"))
    with Site(tmp, settings={"strix_runs_dir": root, "prompt_stream_dir": stream}) as site:
        convs = lambda after=0: {c["id"]: c for c in site.get(f"/api/state?after={after}")["conversations"]}
        ok(until(lambda: convs().get("c1", {}).get("agent") == B), "match gives a conversation its agent")
        ok(until(lambda: convs().get("c6", {}).get("agent") == B) and convs()["c7"]["agent"] is None, "a first user message over 64 KB is matched by its end")
        got = convs()
        ok([(got[c]["plugin"], got[c]["agent"]) for c in ("c1", "c2", "c3", "c4")] == [("strix", B), ("stream", None), ("strix", None), ("strix", None)],
           "plugin by caller; no agent for another caller, an unknown id, or a beginning that was not read")
        raw = site.req("/api/state")[2]
        calls = {c["span_id"]: c for c in json.loads(raw)["calls"]}
        ok(calls["a1"]["tool_names"] == ["ls"] and calls["b1"]["tool_names"] == [] and calls["a1"]["lane"] == "demo-lane" and "secret" not in json.dumps({k: v for k, v in json.loads(raw).items() if k != "tool_lines"}),
           "a call has its lane and tool names; the arguments are nowhere but in tool_lines")
        ok([(x["id"], x["agent"], x["text"]) for x in json.loads(raw)["tool_lines"]] == [("a1/0", B, "a: secret")], "a tool line has them, and the agent once matched")
        seq = site.app.store.seq
        write(os.path.join(d, ".state", "agents.json"), {"statuses": {B: "running", "99999999": "running"}, "metadata": {"99999999": {"task": "wait"}}})
        ok(until(lambda: convs(seq).get("c3", {}).get("agent") == "99999999"), "an agent listed later is matched then, and the conversation sent again")

        # ---- a call's clock stands still while the folder is away
        append(log, rec("o1", "c5", status="started"))
        until(lambda: "o1" in site.app.store.calls)
        with mock.patch.object(site.app.store, "sweep") as sweep:
            site.app.tail.poll, back = (lambda: iter(())), site.app.tail.poll
            site.app.tail.ok = False
            time.sleep(0.3)             # a round that had begun
            sweep.reset_mock()
            time.sleep(0.6)
            away = sweep.called
            site.app.tail.poll = back
            ok(not away and until(lambda: sweep.called), "sweep runs only while the stream folder is readable")


def test_tool_lines(ok, tmp):
    """What the event stream sends is what a fresh page gets; a line gains its agent; a reset replaces the lines."""
    folder = os.path.join(tmp, "lines")
    os.mkdir(folder)
    log = os.path.join(folder, "2026-01-02.jsonl")
    append(log, rec("p0", "c0", new=["x"]))
    reply = lambda *names: [{"role": "assistant", "parts": [{"type": "tool_call", "id": n, "name": "sh", "arguments": {"command": n}} for n in names]}]
    with Site(tmp, settings={"prompt_stream_dir": folder}) as site:
        store = site.app.store
        until(lambda: "p0" in store.calls)
        c, r = site.events()
        try:
            append(log, rec("p1", "c1", new=["x"], gen_ai__output__messages=reply("one", "two")),
                   rec("p2", "c1", gen_ai__input__messages=[{"role": "tool", "parts": [{"type": "tool_call_response", "id": "one", "response": "r"}]}]))
            until(lambda: "p2" in store.calls)
            seq = store.seq
            store.set_agent("c1", "agent-1", ("stream", "none"))
            sent, last, agents = {}, 0, []
            while last < store.seq:
                x = r.readline().decode()
                if x.startswith("data: "):
                    e = json.loads(x[6:])
                    last = e["seq"]
                    for t in e.get("tool_lines", ()):
                        sent[t["id"]] = t
                        agents.append(t["agent"])
            fresh = site.get("/api/state")
            ok(fresh["reset"] and [(t["text"], t["status"]) for t in fresh["tool_lines"]] == [("command: one", "ok"), ("command: two", "running")]
               and sent == {t["id"]: t for t in fresh["tool_lines"]}, "a fresh /api/state carries the lines the event stream sent")
            ok(agents[-2:] == ["agent-1"] * 2 and [t["agent"] for t in site.get(f"/api/state?after={seq}")["tool_lines"]] == ["agent-1"] * 2,
               "a line gains its agent when its conversation is matched later")
        finally:
            r.close()
            c.close()
        with store.changed:
            store._drop_conversation()          # c0
            store._drop_conversation()
        gone = site.get("/api/state?after=1")
        ok(gone["reset"] and gone["tool_lines"] == [], "a reset clears the lines that are gone")


def test_plugin_files(ok, tmp):
    folder = os.path.join(tmp, "plugins")
    m = {"contract": 1, "name": "demo", "title": "Demo", "callers": ["demo"], "capabilities": [], "views": ["feed"]}
    write(os.path.join(folder, "demo", "plugin.json"), m)
    write(os.path.join(folder, "demo", "theme.css"), "--am-accent: red;")
    write(os.path.join(folder, "demo", "view.js"), "AM.plugin('demo', {});")
    write(os.path.join(folder, "demo", "other.js"), "x")
    write(os.path.join(folder, "broken", "plugin.json"), {**m, "name": "other"})
    write(os.path.join(folder, "broken", "theme.css"), "x")
    with Site(tmp, watch=False, plugins_dir=folder) as site:
        css, js = site.req("/api/plugin/demo/theme.css"), site.req("/api/plugin/demo/view.js")
        ok(css[0] == 200 and css[1]["Content-Type"].startswith("text/css") and b"--am-accent" in css[2], "theme.css")
        ok(js[0] == 200 and js[1]["Content-Type"].startswith("text/javascript"), "view.js")
        ok({site.req("/api/plugin/" + p)[0] for p in ("demo/other.js", "demo/plugin.json", "demo/../demo/theme.css", "demo%2ftheme.css", "broken/theme.css", "broken/view.js")} == {404},
           "fixed names only, and none of a plugin that did not load")
        ok({p["name"]: bool(p["error"]) for p in site.get("/api/plugins")["plugins"]} == {"demo": False, "broken": True}, "a plugin that did not load is listed")


def test_quiet_client(ok, tmp):
    with Site(tmp, watch=False, ping_s=0.1, stall_s=6) as site:     # also the reading client's limit: Windows loopback can hold a write up for over 2 s
        app = site.app
        c = socket.create_connection(("127.0.0.1", site.port))
        reader, r = site.events()
        done = threading.Event()

        def read():
            try:
                while not done.is_set() and r.readline():
                    pass
            except (OSError, ValueError, AttributeError):
                pass

        t = threading.Thread(target=read, daemon=True)
        t.start()
        began = time.monotonic()
        c.sendall(f"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{site.port}\r\n\r\n".encode())
        both = until(lambda: app.clients._value == server.MAX_CLIENTS - 2)
        freed = until(lambda: app.clients._value == server.MAX_CLIENTS - 1, 30)
        took = time.monotonic() - began
        ok(both and freed and took >= 6, f"a client that does not read is closed on a quiet stream ({took:.1f} s)")
        time.sleep(1)
        ok(t.is_alive() and app.clients._value == server.MAX_CLIENTS - 1, "one that reads is not")
        done.set()
        t.join(5)
        c.close()
        r.close()
        reader.close()


def run():
    counts = [0, 0]

    def ok(cond, name):
        counts[0 if cond else 1] += 1
        if not cond:
            print("FAIL", name)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for test in (test_settings, test_routes, test_held, test_map_kept, test_links, test_hang, test_agents, test_tool_lines, test_plugin_files, test_quiet_client):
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
