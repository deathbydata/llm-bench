"""Offline self-test of alerts.py and its two dashboard routes (docs/contracts/alerts.md), on invented records in the recorded shape.
Run: uv run --no-project python tests/alerts_selftest.py"""
import http.client
import json
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import alerts

PASS, FAIL = [], []
T0 = 1767312000.0       # 2026-01-02T00:00:00Z
LOG = "gw-2026-01-02"


def check(name, ok, got=""):
    (PASS if ok else FAIL).append(name)
    if not ok:
        print(f"FAIL {name}: {got}")


def rec(sid, start, dur=None, status="ok", conv="a" * 64, text="fine", route="demo", lane="demo-lane-a", message=None, **attrs):
    """One line of the gateway's log: a start line when dur is None."""
    a = {"gen_ai.operation.name": "chat", "gen_ai.request.model": "demo-model", "lab.route": route, "lab.lane": lane, "lab.caller": "tool-x",
         "gen_ai.conversation.id": conv}
    e = {"v": 1, "trace_id": "0" * 32, "span_id": sid, "start_time": alerts.iso(T0 + start), "status": "started" if dur is None else status, "attributes": a}
    if dur is not None:
        e["end_time"] = alerts.iso(T0 + start + dur)
        a["lab.duration_ms"] = int(dur * 1000)
        if status == "ok":
            a.update({"gen_ai.response.finish_reasons": ["stop"], "gen_ai.usage.output_tokens": 9})
            a["gen_ai.output.messages"] = [{"role": "assistant", "parts": [{"type": "text", "content": text}], "finish_reason": "stop"}]
    if message:
        e["error_message"] = message
    a.update({k.replace("__", "."): v for k, v in attrs.items()})
    return e


class World:
    """A Monitor over a temp log folder, with a hand-moved clock."""
    def __init__(self, fresh=False):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir, self.now, self.queue, self.lanes, self.settings, self.files = self.tmp.name, T0, None, None, None, {}
        self.state = os.path.join(self.dir, "alerts", "events.json")
        if not fresh:
            self.write(LOG, rec("first", -7200, 1, conv="known"))
        self.boot()
        if not fresh:
            self.step()         # the first ever look: history only

    def boot(self):
        self.m = alerts.Monitor(alerts.Store(self.state), {"logs": lambda: self.files, "queue": lambda: self.queue, "lanes": lambda: self.lanes,
                                                           "settings": lambda: self.settings}, clock=lambda: self.now)

    def write(self, lid, *recs, raw=b""):
        p = self.files[lid] = os.path.join(self.dir, lid + ".jsonl")
        with open(p, "ab") as f:
            f.write(b"".join(json.dumps(r).encode() + b"\n" for r in recs) + raw)
        os.utime(p, (self.now, self.now))

    def step(self, *recs, at=None, lid=LOG):
        if at is not None:
            self.now = T0 + at
        if recs:
            self.write(lid, *recs)
        self.m.step()
        return self

    def got(self, *types, dismissed=False):
        return [e for e in self.m.store.view(dismissed)["events"] if not types or e["type"] in types]


def one(name, w, typ, **want):
    evs = w.got(typ)
    ok = len(evs) == 1 and all(evs[0].get(k) == v for k, v in want.items())
    check(name, ok, evs)
    return evs[0] if evs else {}


def test_calls():
    # runaway: a call still running
    w = World().step(rec("r1", 0), at=170)
    check("runaway: 170 s is not one", not w.got("runaway"), w.got())
    w.step(at=212)
    e = one("runaway: a call still generating after 180 s", w, "runaway", kind="alert", severity="red", number="212 s, still generating", count=1,
            lane="demo-lane-a", model="demo-model", caller="tool-x", route="demo", focus={"page": "tap", "query": {"tp": LOG}}, dismissed=False)
    check("event: exactly the contract's fields", set(e) == {"id", "kind", "type", "severity", "title", "lane", "model", "caller", "route", "number", "time",
                                                             "last_time", "count", "evidence", "focus", "dismissed"}, sorted(e))
    w.step(at=230)
    w.step(rec("r1", 0, 240), at=245)
    one("runaway: its end completes the same row", w, "runaway", count=1, number="ended after 240 s, 9 output tokens")
    # the start line of a gateway call can lack its lane; the end line has it
    w = World()
    r = rec("r2", 0)
    del r["attributes"]["lab.lane"]
    w.step(r, at=200).step(rec("r2", 0, 300, gen_ai__response__finish_reasons=["length"], gen_ai__usage__output_tokens=9000), at=301)
    one("runaway: one row when only the end line names the lane", w, "runaway", count=1, lane="demo-lane-a", number="9,000 output tokens, stopped at the token limit")
    w = World().step(rec("l1", 0, 60, gen_ai__response__finish_reasons=["length"], gen_ai__usage__output_tokens=8191),
                     rec("l2", 0, 200, gen_ai__usage__output_tokens=9000), at=201)
    check("runaway: below 8,192 tokens, or a normal stop, is not one", not w.got("runaway"), w.got())
    w.step(rec("l3", 0, 60, gen_ai__response__finish_reasons=["length"], gen_ai__usage__output_tokens=8192), at=202)
    one("runaway: cut at the limit with 8,192 tokens", w, "runaway", count=1)
    w = World().step(rec("e1", 0, gen_ai__operation__name="embeddings"), at=400)
    check("runaway: chats only", not w.got("runaway"), w.got())
    w = World().step(rec("o1", 0), at=10).step(at=4000)
    check("runaway: not for a log silent for over 30 minutes", not w.got("runaway"), w.got())
    w = World().step(rec("o2", -3700), at=10)
    check("runaway: not for a call that lost its end line", not w.got("runaway"), w.got())

    # client gave up
    gone = lambda i, t, **kw: rec(f"g{i}", t, 5, "error", error__type="client_gone", **kw)
    w = World().step(gone(1, 0), gone(2, 10), gone(3, 20, route="other"), at=30)
    check("client gave up: two on a route are not enough", not w.got("client_gone"), w.got())
    w.step(gone(4, 400), at=410)
    check("client gave up: older than 5 minutes does not count", not w.got("client_gone"), w.got())
    w.step(gone(5, 410), rec("g6", 420, 1, "error", error__type="HTTPException", message="HTTPException: 499: client left"), at=430)
    one("client gave up: three within 5 minutes, LiteLLM's 499 too", w, "client_gone", severity="amber", count=1, route="demo", number="3 disconnects in 5 min")
    w.step(gone(7, 440), at=450)
    one("client gave up: one more folds", w, "client_gone", count=2, number="4 disconnects in 5 min")

    # time limit
    w = World().step(rec("t1", 0, 589, "error", error__type="Timeout"), rec("t2", 0, 700), at=701)
    check("time limit: 589 s, or an ok call, is not one", not w.got("time_limit"), w.got())
    w.step(rec("t3", 100, 603, "error", error__type="Timeout"), at=704)
    one("time limit: an error after 590 s or more", w, "time_limit", severity="amber", number="603 s", time=alerts.iso(T0 + 703))

    # empty answer
    tool = [{"role": "assistant", "parts": [{"type": "tool_call", "id": "c", "name": "ls", "arguments": {}}]}]
    thought = [{"role": "assistant", "parts": [{"type": "reasoning", "content": "hm"}, {"type": "text", "content": " \n"}]}]
    w = World().step(rec("m1", 0, 1), rec("m2", 0, 1, gen_ai__output__messages=tool), rec("m3", 0, 1, "error", error__type="X"),
                     rec("m4", 0, 1, gen_ai__operation__name="embeddings", gen_ai__output__messages=[]), at=5)
    check("empty answer: text, a tool call, an error or no chat is not one", not w.got("empty_answer"), w.got())
    w.step(rec("m5", 5, 1, gen_ai__output__messages=thought), at=7)
    one("empty answer: reasoning and blanks only", w, "empty_answer", severity="amber", count=1)
    e = rec("m6", 7, 1)
    del e["attributes"]["gen_ai.output.messages"]       # a writer leaves an empty field out
    w.step(e, at=9)
    one("empty answer: no output field; folds", w, "empty_answer", count=2, time=alerts.iso(T0 + 6), last_time=alerts.iso(T0 + 8))
    w.step(rec("m7", 9, 1, lane="demo-lane-b", text=""), at=11)
    check("fold: another lane is another row, newest first", [x["lane"] for x in w.got("empty_answer")] == ["demo-lane-b", "demo-lane-a"], w.got())

    # agents
    w = World().step(rec("a1", 0, 1, conv="known"), at=2)
    check("agent: a known conversation is no news", not w.got("agent_start"), w.got())
    w.step(rec("a2", 3, conv="new1"), at=4).step(rec("a2", 3, 2, conv="new1"), at=6)
    one("agent: a new conversation, once", w, "agent_start", kind="update", severity="mint", count=1, number="2 agents active")
    w.step(rec("a3", 900, 2, conv="new2"), at=903)
    one("agent: idle ones are not active; folds", w, "agent_start", count=2, number="1 agent active")
    text = json.dumps(w.m.store.events)
    check("privacy: no reply text in an event", "fine" not in text, text)


def test_queue_lanes():
    it = {"id": "q1", "state": "waiting", "attempts": 0, "args": ["--models", "demo-model", "--tests", "gen"], "started_t": None, "ended_t": None, "error": None, "reason": None}
    w = World()
    w.queue = [{**it, "id": "old", "state": "ok"}, it]
    w.step()
    check("queue: the first look reports nothing", not w.got(), w.got())
    w.queue = [{**it, "state": "starting", "attempts": 1, "started_t": T0 + 5}]
    w.step(at=6)
    w.queue = [{**w.queue[0], "state": "running"}]
    w.step(at=20)
    one("queue: started, once", w, "run_start", kind="update", model="demo-model", time=alerts.iso(T0 + 5), focus={"page": "queue", "query": {}})
    w.queue = [{**it, "attempts": 1}]
    w.step(at=30)
    w.queue = [{**it, "state": "running", "attempts": 2, "started_t": T0 + 40}]
    w.step(at=41)
    one("queue: started again is a resume", w, "run_resume", number="attempt 2")
    w.boot()                    # it ends while the dashboard is off
    w.queue = [{**w.queue[0], "state": "failed", "ended_t": T0 + 640, "error": "exit 3"}]
    w.step(at=700)
    e = one("queue: finished, seen after a restart", w, "run_finish", number="failed in 10 min")
    check("queue: the result line", "Reason: exit 3" in e.get("evidence", []) and "Tests: gen" in e["evidence"], e)
    n = len(w.got())
    w.step(at=715)
    check("queue: nothing twice", len(w.got()) == n == 3, w.got())

    w = World()
    w.lanes = {"lane-a": "m1", "lane-b": None}
    w.step(at=100)
    w.lanes = {"lane-a": None, "lane-b": "m9"}
    w.step(at=200)
    check("lane: a first or unreadable model is no change", not w.got(), w.got())
    w.lanes = {"lane-a": "m2", "lane-b": "m9"}
    w.step(at=230)
    check("lane: asked at most once a minute", not w.got(), w.got())
    w.step(at=300)
    asked = []

    def slow_logs():
        w.now += 50 if w.now == T0 + 400 else 0
        return {}
    w.m.sources["logs"], w.m.sources["lanes"] = slow_logs, lambda: asked.append(w.now)
    for at in (400, 465, 511):
        w.step(at=at)
    check("lane: at most once a minute after a slow log folder too", asked == [T0 + 450, T0 + 511], [t - T0 for t in asked])
    one("lane: another model", w, "model_change", lane="lane-a", model="m2", number="replaced m1", severity="mint")


def test_store():
    w = World()
    empty = lambda i, t: rec(i, t, 1, text="")
    w.step(empty("s1", 0), at=2)
    a = w.got("empty_answer")[0]
    v = w.m.store.view()
    check("counts: alerts and updates apart", v["unreviewed"] == {"alerts": 1, "updates": 1}, v)      # the new agent is the update
    check("dismiss: counts what changed", w.m.store.dismiss([a["id"], "nope"]) == 1 and w.m.store.dismiss([a["id"]]) == 0)
    w.boot()
    check("dismiss: kept by a new Store", [e["type"] for e in w.got()] == ["agent_start"] and w.m.store.view()["unreviewed"] == {"alerts": 0, "updates": 1}
          and any(e["dismissed"] for e in w.got(dismissed=True)), w.got(dismissed=True))
    w.step(at=20)
    check("restart: nothing is reported twice", len(w.got(dismissed=True)) == 2 and all(e["count"] == 1 for e in w.got(dismissed=True)), w.got(dismissed=True))
    w.write(LOG, empty("s2", 30))
    w.boot()
    w.step(at=32)
    new = one("restart: what came meanwhile is; after a dismissal it is a new row", w, "empty_answer", count=1)
    check("dismiss: the new row has its own id", new.get("id") != a["id"])

    keep = alerts.THRESHOLDS
    w = World()
    w.settings = {"runaway": {"running_s": 20, "output_tokens": "x"}, "time_limit": {"duration_s": True}, "nope": {"a": 1}, "client_gone": 5}
    w.step(rec("c1", 0), at=30)
    one("settings: a threshold can be changed", w, "runaway")
    check("settings: bad values are ignored, the defaults untouched", alerts.thresholds(w.settings) == {**keep, "runaway": {"running_s": 20, "output_tokens": 8192}}
          and alerts.THRESHOLDS["runaway"]["running_s"] == 180)
    check("triggers: built or left out, never both", {t for t, _, _ in alerts.TRIGGERS} == set(alerts.THRESHOLDS) and not set(alerts.LEFT_OUT) & set(alerts.THRESHOLDS))

    s = w.m.store
    for i in range(alerts.KEEP + 20):
        s.add(alerts._event("model_change", "mint", "x", None, T0 + 100 + i, (i,), str(i), [], None))
    s.save()
    evs = alerts.Store(w.state).view()["events"]
    check("cap: the newest 500", len(evs) == alerts.KEEP and evs[0]["time"] == alerts.iso(T0 + 119 + alerts.KEEP) and not any(e["type"] == "runaway" for e in evs), len(evs))
    for name, data in (("not JSON", b"{\"seq\": 4, "), ("another shape", b"[1]"), ("not text", b"\xff\xfe\x00"), ("bad events", b'{"seq": 4, "seen": {}, "events": [1, {"id": "x"}]}')):
        with open(w.state, "wb") as f:
            f.write(data)
        check(f"corrupt file ({name}): starts empty", alerts.Store(w.state).view()["events"] == [])
    s = alerts.Store(w.state)
    s.add(alerts._event("model_change", "mint", "x", None, T0, (1,), "1", [], None))
    s.save()
    check("corrupt file: replaced by the next save", len(alerts.Store(w.state).events) == 1 and os.listdir(os.path.dirname(w.state)) == ["events.json"])
    real, free = os.fsync, []

    def slow_disk(fd):
        t = threading.Thread(target=lambda: free.append(s.view()), daemon=True)
        t.start()
        t.join(2)
        free.append(not t.is_alive())
        real(fd)
    os.fsync = slow_disk
    try:
        s.save()
        s.dismiss([s.add(alerts._event("run_start", "mint", "x", None, T0, (2,), "2", [], None)) or s.events[-1]["id"]])
    finally:
        os.fsync = real
    check("save: a request can read the store while the file is written", len(free) == 4 and free[1] is True and free[3] is True, free)
    s.path = os.path.join(w.dir, LOG + ".jsonl", "events.json")       # a file where the folder should be
    row = next(e for e in s.events if not e["dismissed"])
    code, out = alerts.dismiss_reply(s, {"ids": [row["id"]]})
    check("dismiss: an unsaved dismissal is refused and undone", code == 500 and w.dir not in json.dumps(out) and not row["dismissed"] and s.dirty, (code, out))


def test_reading():
    w = World(fresh=True)
    w.write(LOG, rec("h1", -100, 1, text=""), rec("h2", -90, 1, text="", conv="b"))
    w.step(at=1)
    check("first look: old calls are not reported", not w.got(), w.got())
    half = json.dumps(rec("p1", 2, 1, text="")).encode()
    w.write(LOG, raw=b"not json\n[1]\n" + half[:50])
    w.step(at=4)
    check("reading: a half-written line waits", not w.got(), w.got())
    w.write(LOG, raw=half[50:] + b"\n")
    w.step(at=5)
    one("reading: and is read when complete, past bad lines", w, "empty_answer", count=1)
    w.now = T0 + 86400
    w.write(LOG, rec("d1", 86300))
    w.step(rec("d1", 86300, 200, "ok", gen_ai__response__finish_reasons=["length"], gen_ai__usage__output_tokens=9000), at=86505, lid="gw-2026-01-03")
    one("reading: a call that ends in the next day's file", w, "runaway", count=1, focus={"page": "tap", "query": {"tp": "gw-2026-01-03"}})
    n = len(w.got())
    w.step(rec("late", 100, 1, text="", route="r9"), at=86400 * 2 + 200, lid="gw-2026-01-04")
    check("reading: calls over a day old are not reported", len(w.got()) == n, w.got())

    def boom():
        raise OSError("log folder unreachable")
    w.m.sources["logs"], w.lanes, err, sys.stderr = boom, {"lane-a": "m1"}, sys.stderr, open(os.devnull, "w")
    try:
        w.step(at=86400 * 3)
    finally:
        sys.stderr.close()
        sys.stderr = err
    check("a failing source does not stop the others", w.m.store.seen.get("lanes") == {"lane-a": "m1"}, w.m.store.seen)


def test_cost():
    w = World(fresh=True)
    line = json.dumps(rec("big", 0, 1, text="x" * 100_000)).encode() + b"\n"
    w.write(LOG, raw=line * (50_000_000 // len(line) + 1))
    t = time.perf_counter()
    w.step(at=5)
    first = time.perf_counter() - t
    w.step(at=20)
    w.write(LOG, rec("n1", 21, 1))
    t = time.perf_counter()
    w.step(at=35)
    later = time.perf_counter() - t
    print(f"50 MB day file: first pass {first * 1000:.0f} ms, later pass with a new call {later * 1000:.1f} ms")
    check("cost: a later pass on a 50 MB file takes under 50 ms", later < 0.05, later)


def test_routes():
    import dashboard
    tmp = tempfile.TemporaryDirectory()
    dashboard.TAP_SETTINGS = os.path.join(tmp.name, "no-settings.json")
    cfg = os.path.join(tmp.name, "models.json")
    with open(cfg, "w") as f:
        json.dump({"models": {}}, f)
    pw = os.path.join(tmp.name, "auth.json")
    dashboard.save_auth("an invented password", pw)
    servers = {}

    def serve(name, control, client=None, **kw):
        res = os.path.join(tmp.name, name)
        os.makedirs(res)
        s = servers[name] = dashboard.make_server(res, 0, ctl=dashboard.Control(res, control, cfg), **kw)
        s.ctl.settings_path = os.path.join(tmp.name, "no-settings.json")
        if client:
            s._test_client = client
        for typ, sev in (("empty_answer", "amber"), ("model_change", "mint")):
            s.alerts.store.add(alerts._event(typ, sev, "made up", None, T0, ("x",), typ, [], None))
        threading.Thread(target=s.serve_forever, daemon=True).start()
    auth = lambda: dashboard.Auth(pw, log=lambda *a, **k: None)
    serve("ctl", True)
    serve("ro", False)
    serve("lan", True, "192.168.0.50", lan=True, _bind="127.0.0.1", auth=auth())
    serve("public", True, "8.8.8.8", lan=True, _bind="127.0.0.1", auth=auth())

    def req(name, path, body=None, method=None, **headers):
        port = servers[name].server_address[1]
        h = {"Host": f"127.0.0.1:{port}" if name in ("ctl", "ro") else f"192.168.0.111:{port}"}
        if body is not None:
            h["Content-Type"] = "application/json"
        h.update({k.replace("_", "-"): v for k, v in headers.items() if v is not None})
        for attempt in range(4):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                c.request(method or ("GET" if body is None else "POST"), path, body=None if body is None else json.dumps(body).encode(), headers=h)
                r = c.getresponse()
                return r.status, json.loads(r.read() or b"null"), r.getheader("Set-Cookie") or ""
            except (ConnectionError, TimeoutError):      # as in dashboard.py --selftest: Windows drops a local connection now and then
                if attempt == 3:
                    raise
                time.sleep(0.2)
            finally:
                c.close()
    A, D = "/api/alerts", "/api/alerts/dismiss"
    tok = {n: s.ctl.token for n, s in servers.items()}
    ids = {n: [e["id"] for e in s.alerts.store.events] for n, s in servers.items()}
    intact = lambda n: not any(e["dismissed"] for e in servers[n].alerts.store.events)
    try:
        c, d, _ = req("ctl", A)
        check("GET: the contract's shape", c == 200 and set(d) == {"seq", "events", "unreviewed"} and len(d["events"]) == 2 and d["unreviewed"] == {"alerts": 1, "updates": 1}, (c, d))
        body = {"ids": ids["ctl"][:1]}
        own = f"http://127.0.0.1:{servers['ctl'].server_address[1]}"
        refused = {"no token": {}, "a wrong token": {"X_Bench_Token": "wrong"}, "a foreign origin": {"X_Bench_Token": tok["ctl"], "Origin": "http://evil.example"},
                   "a foreign host": {"X_Bench_Token": tok["ctl"], "Host": "evil.example"}, "a form body": {"X_Bench_Token": tok["ctl"], "Content_Type": "text/plain"}}
        for name, h in refused.items():
            c, d, _ = req("ctl", D, body, **h)
            check(f"dismiss: refused with {name}", c == 403 and intact("ctl"), (c, d))
        c, d, _ = req("ro", D, {"ids": ids["ro"]}, X_Bench_Token=tok["ro"])
        check("dismiss: refused with control off", c == 403 and "read-only" in d["error"] and intact("ro"), (c, d))
        c, d, _ = req("public", D, {"ids": ids["public"]}, X_Bench_Token=tok["public"])
        check("dismiss: refused for a client outside the private network", c == 403 and "private" in d["error"] and intact("public") and req("public", A)[0] == 403, (c, d))
        c, d, _ = req("lan", D, {"ids": ids["lan"]}, X_Bench_Token=tok["lan"])
        check("dismiss: refused for a remote device without login", c == 403 and intact("lan"), (c, d))
        for name, b in (("no ids", {}), ("ids not a list", {"ids": "x"}), ("a number", {"ids": [1]}), ("another field", {"ids": [], "x": 1}), ("too many", {"ids": ["x"] * 501})):
            check(f"dismiss: 400 for {name}", req("ctl", D, b, X_Bench_Token=tok["ctl"])[0] == 400)
        c, d, _ = req("ctl", D, body, X_Bench_Token=tok["ctl"], Origin=own)
        check("dismiss: accepted through the whole gate", (c, d) == (200, {"ok": True, "dismissed": 1}), (c, d))
        c, d, _ = req("ctl", A)
        check("GET: without the dismissed one", len(d["events"]) == 1 and d["unreviewed"] == {"alerts": 0, "updates": 1}, d)
        c, d, _ = req("ctl", A + "?dismissed=1")
        check("GET ?dismissed=1: with it, the counts as before", sorted(e["dismissed"] for e in d["events"]) == [False, True] and d["unreviewed"] == {"alerts": 0, "updates": 1}, d)
        check("other methods and paths stay closed", req("ctl", D)[0] == 404 and req("ctl", D, body, "PUT", X_Bench_Token=tok["ctl"])[0] == 405
              and req("ctl", A, body, X_Bench_Token=tok["ctl"])[0] == 405 and req("ctl", D + "/x", body, X_Bench_Token=tok["ctl"])[0] == 405)
        c, d, _ = req("lan", A)
        check("GET: a locked remote device sees no lane or queue updates", c == 200 and [e["type"] for e in d["events"]] == ["empty_answer"] and d["unreviewed"]["updates"] == 0, d)
        ck = req("lan", "/api/login", {"password": "an invented password"})[2].split(";")[0]
        c, d, _ = req("lan", D, {"ids": ids["lan"]}, X_Bench_Token=tok["lan"], Cookie=ck)
        check("dismiss: accepted from a logged-in remote device", ck and (c, d) == (200, {"ok": True, "dismissed": 2}), (c, d))
        check("GET: it sees everything", len(req("lan", A + "?dismissed=1", Cookie=ck)[1]["events"]) == 2)
        check("the server's monitor runs only when started", all(s.alerts._thread is None for s in servers.values()))
        servers["ctl"].alerts.step()        # every source of the real wiring answers, with no log folder, queue or lane
        check("a pass over the real wiring", not servers["ctl"].alerts._said, servers["ctl"].alerts._said)
    finally:
        for s in servers.values():
            s.shutdown()
            s.server_close()


if __name__ == "__main__":
    for t in (test_calls, test_queue_lanes, test_store, test_reading, test_cost, test_routes):
        t()
    print(f"alerts self-test: {len(PASS)} passed, {len(FAIL)} failed")
    sys.exit(1 if FAIL else 0)
