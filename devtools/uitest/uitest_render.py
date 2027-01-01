"""Headless browser smoke test: load every dashboard page (read-only, no --control) on synthetic temp results and fail on a
"Rendering failed" message, a JS exception or a console error.  It also fails when a page reads a field that a /api/ JSON reply
does not have and optional_fields.json does not list ("<route>: <path>": "<reason>"); --write-optional rewrites that list.  Prints one PASS/FAIL line per page and check, exits non-zero on any
failure.  One browser instance, hard 240 s limit."""
import json, os, re, sys, tempfile, threading, time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dashboard
import uihelp
from uitest_columns import WS
from uitest_runs_test import synthetic
sys.path.insert(0, os.path.join(ROOT, "tests"))
import kbview_selftest as kbrec      # its invented recording builder

OPTIONAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "optional_fields.json")
# Injected before page scripts: parsed /api/ replies are wrapped in Proxies that note every read of a key the server did not send.
# A route's segment after /api/<name>/ is an id (except under control/); so is any later segment of digits or 8+ hex, "-" and "_".
RECORDER = r"""(() => {
  const missing = window.__missingReads = new Set(), proxies = new WeakMap(), sent = new WeakSet();
  const skip = ['then', 'toJSON', 'constructor', '$$typeof', '__proto__'];
  const route = (u) => new URL(u, location.href).pathname.split('/').map((s, i) =>
    s && ((i === 3 && !u.includes('/api/control/')) || (i > 3 && /^(\d+|[0-9a-f_-]{8,})$/i.test(s))) ? '<id>' : s).join('/').replace(/\/item\/[^/]+\/[^/]+$/, '/item/<test>/<item>');
  const mark = (v) => { if (v && typeof v === 'object') { sent.add(v); Object.values(v).forEach(mark); } };
  const wrap = (v, r, path) => {
    if (!v || typeof v !== 'object' || !sent.has(v)) return v;
    if (!proxies.has(v)) proxies.set(v, new Proxy(v, { get(t, k) {
      if (typeof k !== 'string') return t[k];
      const index = /^\d+$/.test(k), sub = Array.isArray(t) && index ? path + '[]' : (path ? path + '.' : '') + k;
      if (!(k in t)) { if (!index && !skip.includes(k)) missing.add(r + ': ' + sub); return undefined; }
      return wrap(t[k], r, sub);
    } }));
    return proxies.get(v);
  };
  const json = Response.prototype.json;
  Response.prototype.json = async function () {
    const v = await json.call(this), u = this.url || this.__url || '';
    if (!u || !new URL(u, location.href).pathname.startsWith('/api/')) return v;
    mark(v);
    return wrap(v, route(u), '');
  };
  // a Response built by a stub has no url: tag it with the one asked for, also when a test replaces window.fetch
  const tag = (f) => (u, o) => f.call(window, u, o).then((r) => { if (!r.url && !r.__url) r.__url = String(u); return r; });
  let cur = tag(window.fetch);
  Object.defineProperty(window, 'fetch', { configurable: true, get: () => cur, set: (f) => { cur = tag(f); } });
})()"""

fails = []
npass = [0]
edge = None


def ok(c, m):
    print(("PASS " if c else "FAIL ") + m, flush=True)
    npass[0] += bool(c)
    if not c:
        fails.append(m)


class EvWS(WS):
    """WS that keeps the events that arrive while a call waits, so exceptions and console errors can be read per page."""
    events = []

    def call(self, method, **params):
        self.n += 1
        self.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            m = json.loads(self.recv())
            if m.get("id") == self.n:
                return m.get("result", m)
            if "method" in m:
                self.events.append(m)

    def drain(self, secs=0.1):
        """Read events for a moment (the socket only delivers while we read)."""
        self.s.settimeout(secs)
        try:
            while True:
                m = json.loads(self.recv())
                if "method" in m:
                    self.events.append(m)
        except Exception:
            pass
        finally:
            self.s.settimeout(30)

    def problems(self):
        out = []
        for m in self.events:
            p = m.get("params", {})
            if m["method"] == "Runtime.exceptionThrown":
                d = p.get("exceptionDetails", {})
                out.append("exception: " + str((d.get("exception") or {}).get("description") or d.get("text"))[:160])
            elif m["method"] == "Runtime.consoleAPICalled" and p.get("type") == "error":
                out.append("console error: " + " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))[:160])
        return out


KB_DONE, KB_LIVE, KB_OLD = "20260105-000000_invented_4096", "20260106-000000_invented-live_4096", "20260104-000000_invented-old_4096"
KB_BACK = "20260103-000000_invented-back_4096"


def kb_recordings(res):
    """Three invented recordings: finished (an entry changed and one withdrawn), live (provisional verdicts, a test not started), older pack."""
    f, facts = kbrec.finding, kbrec.facts
    r = kbrec.Rec(["hard", "scanplus"], scanplus_levels=[1, 2]).start("hard", 40)
    r.turn("hard", "hard turn 1", [("read_log", {}, "x", ["F01", "F03"])])
    r.turn("hard", "hard turn 2", [facts(c2_ip="192.0.2.1"), ("read_log", {}, "x", ["F04"])])
    r.turn("hard", "hard turn 3", [facts(c2_ip="192.0.2.2", initial_vector="phishing")])
    r.add("module_end", module="hard", status="ok", headline="2/10")
    r.start("scanplus", 50)
    env = ("http_request", {"port": 18181, "path": "/.env"}, "HTTP 200\n\nDB_PASSWORD=labonly-not-a-real-password")
    r.turn("scanplus", "scanplus L1 turn 1", [env])
    r.turn("scanplus", "scanplus L1 turn 2", [f(**{"class": "exposed_env", "port": 18181, "path": "/.env"}), f(**{"class": "sqli", "port": 18181, "path": "/item"})])
    r.turn("scanplus", "scanplus L1 turn 3", [("record_finding", {"entry": "exposed_env-1", "withdrawn": True})])
    r.turn("scanplus", "scanplus L2 turn 1", [env])
    r.add("module_end", module="scanplus", status="ok", headline="found 0/20").add("run_end", status="ok")
    v = kbrec.Rec(["hard", "scan"]).start("hard", 40)
    v.turn("hard", "hard turn 1", [("read_log", {}, "x", ["F01", "F03"])])
    v.turn("hard", "hard turn 2", [facts(initial_vector="phishing", c2_ip="192.0.2.1")])
    o = kbrec.Rec(["hard"], submit=False).start("hard", 40)
    o.turn("hard", "hard turn 1", [("read_log", {}, "x", ["F01"])])
    o.turn("hard", "hard turn 2", content='{"initial_vector": "phishing"}').add("module_end", module="hard", status="ok", headline="1/10").add("run_end", status="ok")
    b = kbrec.Rec(["scanplus"], scanplus_levels=[1]).start("scanplus", 50)       # one entry: withdrawn, restored, then changed twice in one reply
    b.turn("scanplus", "scanplus L1 turn 1", [env])
    b.turn("scanplus", "scanplus L1 turn 2", [f(**{"class": "exposed_env", "port": 18181, "path": "/.env", "severity": "low"})])
    b.turn("scanplus", "scanplus L1 turn 3", [("record_finding", {"entry": "exposed_env-1", "withdrawn": True})])
    b.turn("scanplus", "scanplus L1 turn 4", [("record_finding", {"entry": "exposed_env-1", "withdrawn": False})])
    b.turn("scanplus", "scanplus L1 turn 5", [("record_finding", {"entry": "exposed_env-1", "severity": "medium"}), ("record_finding", {"entry": "exposed_env-1", "severity": "high"})])
    b.add("module_end", module="scanplus", status="ok", headline="found 1/20").add("run_end", status="ok")
    for fid, rec in ((KB_DONE, r), (KB_LIVE, v), (KB_OLD, o), (KB_BACK, b)):
        if rec is v:
            for e in rec.ev:
                e["t"] += time.time() - rec.t
        with open(os.path.join(res, "live", fid + ".jsonl"), "w", encoding="utf-8") as fh:
            fh.write(rec.text())


LINK_KB, LINK_NONE = "20260101-000000_invented-guard_4096", "20260101-000001_invented-tools_4096"
LINK_ERR = "20260101-000002_invented-scanerr_4096"      # scan ran but ended in an error: still has a knowledge base


def link_recordings(res):
    """A hard+scan run with a cut-off guard stop and two plain End tests, a tools-only run, and a result row for each."""
    g = kbrec.Rec(["hard", "scan"]).start("hard", 40)
    g.turn("hard", "hard turn 1", [("read_log", {}, "x", ["F01"])])
    g.add("problem", kind="loop_stopped", module="hard", text="cut off again").add("end_test", module="hard", mode="forced_final")
    g.turn("hard", "hard turn 2", content="{}").add("end_test", module="hard", mode="forced_final").add("module_end", module="hard", status="ok", headline="1/10")
    g.start("scan", 40).turn("scan", "scan turn 1", content="{}").add("end_test", module="scan", mode="forced_final")
    g.add("module_end", module="scan", status="ok", headline="0/7").add("run_end", status="ok")
    t = kbrec.Rec(["tools"], submit=False).start("tools", 10).add("module_end", module="tools", status="ok", headline="8/10").add("run_end", status="ok")
    e = kbrec.Rec(["scan"]).start("scan", 40).turn("scan", "scan turn 1", content="{}").add("module_end", module="scan", status="error", headline="").add("run_end", status="ok")
    rows = []
    for k, (fid, rec, mod) in enumerate(((LINK_KB, g, "hard"), (LINK_NONE, t, "tools"), (LINK_ERR, e, "scan"))):
        with open(os.path.join(res, "live", fid + ".jsonl"), "w", encoding="utf-8") as fh:
            fh.write(rec.text())
        rows.append({"time": f"2025-12-31T10:00:0{k}", "model": "link-" + mod, "ctx": 4096, "error": "", "tests": mod, "module_status": {mod: "error: chat failed" if rec is e else "ok"}, "live_file": f"live/{fid}.jsonl"})
    with open(os.path.join(res, "20251231-100000.json"), "w", encoding="utf-8") as fh:
        json.dump({"meta": {}, "rows": rows}, fh)


QUEUE_RUN, QUEUE_DONE = "20260101-000003_invented-queuerun_4096", "20260101-000004_invented-queuedone_4096"
QUEUE_PID, QUEUE_CREATED = 4321, 133000000000000000


def queue_recordings(res):
    """A running queue item's recording (found by pid + creation time) and a finished item's result row, call log and recording."""
    run = kbrec.Rec(["tools"], submit=False).start("tools", 10)
    run.ev[0].update(pid=QUEUE_PID, pid_created=QUEUE_CREATED)
    done = kbrec.Rec(["tools"], submit=False).start("tools", 10).add("module_end", module="tools", status="ok", headline="8/10").add("run_end", status="ok")
    with open(os.path.join(res, "live", QUEUE_DONE + ".jsonl"), "w", encoding="utf-8") as fh:
        fh.write(done.text())
    with open(os.path.join(res, "20251231-110000.json"), "w", encoding="utf-8") as fh:
        json.dump({"meta": {}, "rows": [{"time": "2025-12-31T11:00:00", "model": "queue-done", "ctx": 4096, "error": "", "tests": "tools", "module_status": {"tools": "ok"}, "live_file": f"live/{QUEUE_DONE}.jsonl"}]}, fh)
    with open(os.path.join(res, "calls.jsonl"), "a", encoding="utf-8") as fh:
        for ev, extra in (("call_start", {}), ("call_end", {"stamps": ["20251231-110000"]})):
            fh.write(json.dumps(dict(ev=ev, id="20251231-110000-abcd", t=time.time(), **extra)) + "\n")
    return run.text()     # written after the page is up: a started item has no recording yet


XSS = "<img src=x onerror=window.__pwn=1>"


def tap_rec(i, agent, status="ok", base=0, messages=(), reply=None, model="model-a", **attrs):
    """One invented prompt stream record (docs/contracts/prompt-stream.md)."""
    att = {"gen_ai.operation.name": "chat", "gen_ai.conversation.id": agent, "gen_ai.request.model": model, "lab.messages.base": base, "gen_ai.input.messages": list(messages)}
    if reply is not None:
        att.update({"gen_ai.output.messages": [{"role": "assistant", "parts": reply}], "gen_ai.response.finish_reasons": ["stop"],
                    "gen_ai.usage.input_tokens": 11, "gen_ai.usage.output_tokens": 7, "gen_ai.usage.cache_read.input_tokens": 5,
                    "lab.duration_ms": 900, "lab.ttft_ms": 40})
    att.update({k.replace("__", "."): v for k, v in attrs.items()})
    return {"v": 1, "span_id": f"span{i}", "start_time": f"2026-01-02T03:04:{i % 60:02d}.000Z", "status": status, "attributes": att}


def tap_text(role, text):
    return {"role": role, "parts": [{"type": "text", "content": text}]}


def tap_log(folder):
    """An invented log: two agents interleaved, a tool call and its response, an error, a rewritten call and one still
    running.  Returns (path, the end line of the running call)."""
    os.makedirs(folder)
    say = lambda t: [{"type": "text", "content": t}]
    call = {"type": "tool_call", "id": "c1", "name": "shell", "arguments": {"cmd": XSS}}
    defs = {"lab__system__hash": "aaaa1111" * 2, "gen_ai__system_instructions": say("system prompt " + XSS),
            "lab__tools__hash": "eeee5555" * 2, "gen_ai__tool__definitions": [{"type": "function", "name": "shell", "description": "run it", "parameters": {"type": "object"}}]}
    ask = tap_text("user", "first question " + XSS)
    events = [tap_rec(1, "aa", messages=[ask], reply=say("answer for one " + XSS) + [call], lab__lane="lane-a", lab__caller="tool-x", lab__route="demo", **defs),
              tap_rec(2, "bb", "started", messages=[tap_text("user", "other agent")], model="model-b"),
              tap_rec(2, "bb", messages=[tap_text("user", "other agent")], reply=say("answer for two"), model="model-b", gen_ai__response__model="model-served"),
              tap_rec(3, "aa", base=1, messages=[{"role": "assistant", "parts": say("answer for one " + XSS) + [call]},
                                                 {"role": "tool", "parts": [{"type": "tool_call_response", "id": "c1", "response": "tool output"}]},
                                                 {"role": "user", "parts": [{"type": "blob", "mime_type": "image/png", "lab.omitted_chars": 1234}, {"type": "uri", "uri": "file:x"}]}],
                      reply=say("answer for three"), lab__system__hash="aaaa1111" * 2, lab__tools__hash="eeee5555" * 2),
              dict(tap_rec(4, "bb", "error", base=3, messages=[tap_text("user", "boom")], model="model-b"), error_message="InternalServerError: cannot reach"),
              tap_rec(5, "aa", messages=[tap_text("user", "rewritten history")], reply=say("answer for five"), lab__messages__rewritten=True, lab__partial=True),
              tap_rec(6, "bb", "started", base=7, messages=[tap_text("user", "go on")], model="model-b")]
    path = os.path.join(folder, "20260106-000000_invented.jsonl")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(json.dumps(e) + "\n" for e in events))
    return path, tap_rec(6, "bb", base=7, messages=[tap_text("user", "go on")], reply=say("late answer for six"), model="model-b")


LANE_KB = "20260107-000000_lane-a_8192"


def lane_pages(tmp, ws, ev, until, goto):
    """Lane runs (#254) on their own results and models config, with a stub llama-server: the pages name them by the model
    served, the lane is a badge, two lanes with one model are one line, a changed model is warned about and not averaged.  No
    field check here: these rows are sparse, and the fields a lane adds are read (and listed) by the pages above."""
    keys = []

    class Props(BaseHTTPRequestHandler):
        def do_GET(self):
            keys.append((self.path, self.headers.get("Authorization")))
            body = json.dumps({"model_path": "/m/Srv-Q4.gguf"}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

        def log_message(self, *a):
            pass

    stub = ThreadingHTTPServer(("127.0.0.1", 0), Props)
    threading.Thread(target=stub.serve_forever, daemon=True).start()
    res = os.path.join(tmp, "lane-res")
    os.makedirs(res)
    synthetic(res)
    path = os.path.join(res, "20260101-100000.json")
    with open(path, encoding="utf-8") as fh:
        old = json.load(fh)["rows"]

    def row(t, model, served, **kw):
        return {**old[0], "time": t, "model": model, "config_fp": "fp-" + model, "served_name": served, "served_end": served, "sampling_from": "family", **kw}

    new = [row("2026-01-05T10:00:00", "lane-a", "Srv-Q4"), row("2026-01-06T10:00:00", "lane-b", "Srv-Q4", tools_ok=6),
           row("2026-01-07T10:00:00", "lane-a", "Srv-Q4", tools_ok=1, served_end="New-Q5", served_changed=True, live_file="live/" + LANE_KB + ".jsonl"),
           row("2026-01-08T10:00:00", "lane-b", "Gone-Q1", served_end="New-Q5", served_changed=True)]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"meta": {}, "rows": old + new}, fh)
    rec = kbrec.Rec(["hard"]).start("hard", 40)
    rec.turn("hard", "hard turn 1", [("read_log", {}, "x", ["F01"])])
    rec.add("module_end", module="hard", status="ok", headline="1/10").add("run_end", status="ok")
    rec.ev[0].update(model="lane-a", served_name="Srv-Q4")
    with open(os.path.join(res, "live", LANE_KB + ".jsonl"), "w", encoding="utf-8") as fh:
        fh.write("".join(json.dumps(e) + "\n" for e in rec.ev))
    dead = uihelp.free_port()
    ent = lambda port: {"endpoint": f"http://127.0.0.1:{port}/v1", "api_model": "x", "server": "llama", "lane": True, "ctx": [8192], "api_key_env": "LN2_UITEST_KEY"}
    cfg = os.path.join(tmp, "lane-models.json")
    with open(cfg, "w", encoding="utf-8") as fh:
        json.dump({"models": {"lane-a": ent(stub.server_address[1]), "lane-dead": ent(dead)}}, fh)
    os.environ["LN2_UITEST_KEY"] = "lane-key-123"
    ctl = dashboard.Control(res, False, cfg); ctl.port_busy = lambda port=dashboard.BENCH_PORT: False
    srv = dashboard.make_server(res, 0, ctl=ctl)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    text = "document.querySelector('#main').textContent"
    badges = "[...document.querySelectorAll('#main .badge')].map((e) => e.textContent)"

    def page(name, hashq, ready):
        ws.events.clear()
        goto(base + "/" + hashq)
        ok(until(ready), f"lane/{name}: drawn ({str(ev(text))[:200]})")

    def done(name):
        ws.drain()
        probs = ws.problems()
        ok(not probs, f"lane/{name}: no JS exception or console error" + (f" ({probs[:3]})" if probs else ""))

    page("runs", "#tab=runs", "document.querySelectorAll('#main tbody tr').length === 7")
    cells = ev("[...document.querySelectorAll('#main tbody tr b.k-bright')].map((e) => e.textContent)") or []
    ok(sorted(cells) == ["Gone-Q1", "Srv-Q4", "Srv-Q4", "Srv-Q4", "alpha", "beta", "gamma"], f"lane/runs: lane rows show the served name, old rows their own ({cells})")
    got = ev(badges) or []
    ok(got.count("lane-a") == 2 and got.count("lane-b") == 2 and "model changed: Srv-Q4 \u2192 New-Q5" in got, f"lane/runs: lane and changed-model badges ({got})")
    got = ev("(() => { const B = window.Bench, r = (m) => B.S.rows.find((x) => x.model === m); return [B.cfgKey(r('alpha')), B.cfgKey(r('alpha'), true), "
             "new Set(B.S.rows.filter((x) => x.served_name === 'Srv-Q4').map((x) => B.cfgKey(x))).size, B.configs().find((c) => c.label.startsWith('Srv-Q4')).ok.length, B.cmdFromRun(r('lane-b')).cmd]; })()")
    ok(got and got[:4] == ["alpha|8192", "alpha|8192|aaaa1111aaaa", 1, 2] and "--models lane-b" in got[4], f"lane/runs: one key for two lanes, old keys unchanged, a changed run not averaged, relaunch keeps the entry ({got})")
    done("runs")
    rid = ev("window.Bench.S.rows.find((r) => r.served_changed && r.served_name === 'Srv-Q4').id")
    page("detail", "#tab=detail&run=" + str(rid), "/Sampling from/.test(" + text + ")")
    got = ev(text) or ""
    ok(got.count("Model served") == 1 and got.count("Sampling from") == 1 and "the model family" in got and "Srv-Q4 @ ctx" in got, f"lane/detail: the lane's fields once ({got[:200]})")
    done("detail")
    page("board", "#tab=board", "!!document.querySelector('#main table.board tbody tr')")
    got = ev("[...document.querySelectorAll('#main table.board')][0] && [...document.querySelectorAll('#main table.board')[0].querySelectorAll('tbody tr')].map((e) => e.textContent)") or []
    lane = [x for x in got if "Srv-Q4 @" in x]
    ok(len(lane) == 1 and "lane-a" in lane[0] and "lane-b" in lane[0] and not any("Gone-Q1" in x for x in got), f"lane/board: two lanes are one line ({got})")
    done("board")
    page("perf", "#tab=perf", "!!document.querySelector('#main .px-table tbody tr')")
    got = ev("[...document.querySelectorAll('#main .px-table tbody tr')].map((e) => e.querySelector('.px-name').textContent)") or []
    ok(sum("Srv-Q4" in x for x in got) == 1 and any("lane-a" in x and "lane-b" in x for x in got), f"lane/perf: one configuration for two lanes ({got})")
    ev("(() => { window.Bench.perfFocus = window.Bench.S.rows.find((r) => r.served_name === 'Gone-Q1').lane_key; window.Bench.go('runs'); window.Bench.go('perf'); })()")
    ok(until("/the lane.s model changed during the run/.test(" + text + ")"), f"lane/perf: a configuration with only changed runs says so ({str(ev(text))[:200]})")
    done("perf")
    page("compare", "#tab=compare", "/runs? compared/.test(" + text + ")")
    got = ev(text) or ""
    ok("5 runs compared" in got and "model changed during the run" in got and "Gone-Q1 \u2192 New-Q5" in got, f"lane/compare: changed runs are left out and named ({got[:300]})")
    ev("""(() => { const f = window.fetch; window.fetch = (u, o) => !String(u).startsWith('/api/cases') ? f(u, o) : Promise.resolve(new Response(JSON.stringify({ runs:"""
       """ Object.fromEntries(new URL(u, location.href).searchParams.get('ids').split(',').map((id) => [id, { cases: [{ id: 't1', label: 'case one', outcome: 'pass' }] }])) }))); })()""")
    ev("[...document.querySelectorAll('#main [role=tab]')].find((b) => b.textContent === 'Tests').click()")
    ok(until("/Srv-Q4 @ 8192/.test(" + text + ")"), f"lane/compare tests: the served name ({str(ev(text))[:200]})")
    done("compare")
    page("kb", "#tab=kb&kv=lanes&kr=" + LANE_KB, "!!document.querySelector('#main .kb-model')")
    got = ev("document.querySelector('#main .kb-model').textContent")
    ok(got == "Srv-Q4lane-a", f"lane/kb: the recording's served name and the lane ({got})")
    done("kb")
    page("launch", "#tab=launch", "/serves Srv-Q4/.test(" + text + ")")
    got = ev("[...document.querySelectorAll('#main .chipbtn')].map((e) => e.textContent).filter((t) => t.startsWith('lane-'))") or []
    ok(len(got) == 2 and got[0].endswith("serves Srv-Q4") and got[1].endswith("serves unknown"), f"lane/launch: a chip shows what its lane serves ({got})")
    ok(set(keys) == {("/props", "Bearer lane-key-123")} and len(keys) == 1, f"lane/launch: one /props read with the entry's key, then cached ({keys})")
    api = lambda p: urllib.request.urlopen(base + p, timeout=10).read().decode()
    real = dashboard.is_loopback_addr
    dashboard.is_loopback_addr = lambda a: False
    try:
        locked = json.loads(api("/api/lanes"))
    finally:
        dashboard.is_loopback_addr = real
    info = api("/api/control/info")
    ok(locked == {"lanes": None} and "lane-key-123" not in info + api("/api/lanes") and '"lane": true' in info.replace('"lane":true', '"lane": true'),
       f"lane/launch: nothing for a locked LAN client, info carries the flag and never the key ({locked})")
    done("launch")
    # a remote device that is not signed in: the console route answers 403, so each page asks once, goes on drawing, and asks again once signed in
    os.makedirs(os.path.join(res, "tune"), exist_ok=True)
    with open(os.path.join(res, "tune", "20260109-100000_lane-a_8192.jsonl"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"ev": "tune_start", "t": 1, "model": "lane-a", "ctx": 8192, "params": [], "call_id": "c-locked"}) + "\n")
    with open(os.path.join(res, "calls.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ev": "call_start", "id": "c-locked", "t": 1, "argv": ["--tests", "gen"], "text": "hidden note"}) + "\n")
    os.makedirs(os.path.join(res, "calls"), exist_ok=True)
    with open(os.path.join(res, "calls", "c-locked.log"), "w", encoding="utf-8") as fh:
        fh.write("console text\n")
    info0 = ctl.info
    ctl.info = lambda: dict(info0(), active="c-locked")
    asked = lambda part: f"performance.getEntriesByType('resource').filter((e) => e.name.includes('{part}')).length"
    for name, hashq in (("launch", "#tab=launch"), ("tune", "#tab=tune")):
        srv._test_client = "192.168.0.50"
        page(name + " locked", hashq, asked("/output?") + " >= 1")
        n = ev(asked("/control/info"))
        until(asked("/control/info") + f" >= {n + 3}")
        got = [ev(asked("/output?")), "poll failed" in (ev(text) or ""), "hidden note" in (ev(text) or "")]
        ok(got == [1, False, False], f"lane/{name}: a locked device asks for the console once and the page goes on ({got})")
        srv._test_client = None
        ok(until("/console text/.test(" + text + ")"), f"lane/{name}: the console is read again once the device is signed in")
        done(name + " locked")
    srv.shutdown(); stub.shutdown()


def main(write_optional=False):
    global edge
    optional = {}
    if os.path.exists(OPTIONAL):
        with open(OPTIONAL, encoding="utf-8") as fh:
            optional = json.load(fh)
    if not write_optional:
        todo = sorted(k for k, why in optional.items() if why == "TODO")
        ok(not todo, "optional fields: every entry has a reason" + (f" ({todo[:5]})" if todo else ""))
    pending, seen = set(), set()      # missing reads of the page under test; of the whole run
    dbg = uihelp.free_port()
    tmp = tempfile.mkdtemp(prefix="dash-render-ui-")
    res = os.path.join(tmp, "res")
    os.makedirs(res)
    synthetic(res)
    kb_recordings(res)
    link_recordings(res)
    queue_run = queue_recordings(res)
    dashboard.TAPS_DIR = os.path.join(tmp, "taps")
    dashboard.TAP_SETTINGS, dashboard.TAP_DIR_TTL = os.path.join(tmp, "no-settings.json"), 0
    tap_path, tap_late = tap_log(dashboard.TAPS_DIR)
    ro = dashboard.Control(res, False, os.path.join(tmp, "none.json")); ro.port_busy = lambda port=dashboard.BENCH_PORT: False   # no --control: read-only state
    srv = dashboard.make_server(res, 0, ctl=ro)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = uihelp.start_edge(tmp, dbg, "1500,1000")
    ws = uihelp.connect(EvWS, dbg)
    ws.call("Emulation.setDeviceMetricsOverride", width=1500, height=1000, deviceScaleFactor=1, mobile=False)
    ws.call("Page.enable")
    ws.call("Page.addScriptToEvaluateOnNewDocument", source=RECORDER)

    def ev(js):
        r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(json.dumps(r["exceptionDetails"])[:500])
        return r["result"].get("value")

    def until(js, secs=30):
        t0 = time.time()
        while time.time() - t0 < secs:
            try:
                if ev(js):
                    return True
            except RuntimeError:
                pass
            time.sleep(0.25)
        return False

    def harvest():
        got = ev("(() => { const s = window.__missingReads, a = [...(s || [])]; s?.clear(); return a; })()") or []
        pending.update(got)

    def check_fields(name):
        harvest()
        seen.update(pending)
        bad = [] if write_optional else sorted(k for k in pending if optional.get(k, "TODO") == "TODO")
        ok(not bad, f"{name}: reads only fields the server sends" + (f" ({len(bad)}: {bad[:5]})" if bad else ""))
        pending.clear()

    def goto(url):
        harvest()      # the new document starts with an empty set
        ws.call("Page.navigate", url="about:blank"); time.sleep(0.2)
        ws.call("Page.navigate", url=url); ws.call("Page.bringToFront")

    # the page list: click each nav item the app renders and read the tab it goes to
    goto(base + "/")
    ok(until("document.querySelectorAll('#nav .navitem').length > 0"), "dashboard loads and renders a nav")
    n = ev("[...document.querySelectorAll('#nav .navitem')].filter((b) => b.id !== 'aboutbtn').length") or 0
    ids = []
    for i in range(n):
        ev(f"[...document.querySelectorAll('#nav .navitem')].filter((b) => b.id !== 'aboutbtn')[{i}].click()")
        time.sleep(0.3)
        m = re.search(r"tab=([^&]+)", ev("location.hash") or "")
        if m and m.group(1) not in ids:
            ids.append(m.group(1))
    print("pages:", ids, flush=True)
    ok(len(ids) > 0, f"the nav offers pages ({len(ids)})")

    # pages the nav does not list: a run's detail (by hash, for a synthetic row) and the Compare tabs (clicked)
    rid = ev("fetch('/api/runs').then((r) => r.json()).then((j) => ((j.rows || j.runs || j)[0] || {}).id || '')") or ""
    ok(bool(rid), f"a synthetic run id for the detail page ({rid})")
    routes = [(pid, "#tab=" + pid, None) for pid in ids]
    if rid:
        routes.append(("detail", "#tab=detail&run=" + rid, None))
    if "compare" in ids:
        for t in ("score", "trends", "tests", "details"):
            routes.append(("compare/" + t, "#tab=compare", t))
    for pid, hashq, sub in routes:
        ws.events.clear()
        goto(base + "/" + hashq)
        pending.clear()
        loaded = until("(() => { const m = document.querySelector('#main'); return !!m && m.children.length > 0 && !/^Loading/.test(m.innerText.trim()); })()")
        if sub and loaded:
            ev(f"[...document.querySelectorAll('#main .tabbtn')].find((b) => b.textContent === {json.dumps(dict(score='Scoreboard', trends='Trends', tests='Tests', details='Details')[sub])})?.click()")
        time.sleep(0.8)
        ws.drain()
        ok(loaded, f"{pid}: main has content")
        bad = ev("[...document.querySelectorAll('#main *')].find((e) => /^Rendering failed/.test((e.textContent || '').trim()))?.textContent") if loaded else None
        ok(not bad, f"{pid}: no render error" + (f" ({str(bad)[:160]})" if bad else ""))
        probs = ws.problems()
        ok(not probs, f"{pid}: no JS exception or console error" + (f" ({probs[:3]})" if probs else ""))
        check_fields(pid)

    # the Knowledge base page: both views on the live, the finished and the older run, at the end and in the middle, then Compare
    big = "[...document.querySelectorAll('.kb-big')].map((e) => e.textContent).join('|')"
    drawn = "!!document.querySelector('.kb-body > *') && !/^Loading/.test(document.querySelector('.kb-body').innerText)"
    for v in ("lanes", "scope"):
        ws.events.clear()
        goto(base + "/#tab=kb&kv=" + v)
        pending.clear()
        ok(until(drawn + f" && document.querySelector('.kb-view-{v}').getAttribute('aria-pressed') === 'true'"), f"kb/{v}: the page mounts with this view on")
        ok(ev("document.querySelector('#main select').value") == KB_LIVE and ev("!!document.querySelector('.kb-live') && !!document.querySelector('.kb-provisional')"), f"kb/{v}: the live run is the default, marked live and provisional")
        ok(ev(big) == "2 / 18|2 / 17|1 / 17|0", f"kb/{v}: the counters of the live run ({ev(big)})")
        ok(ev("document.querySelectorAll('.kb-body .kb-prov').length") > 0, f"kb/{v}: provisional verdicts are outlined")
        for fid, nums in ((KB_DONE, None), (KB_OLD, "1 / 11|1 / 10|1 / 10|0")):
            goto(base + f"/#tab=kb&kv={v}&kr={fid}")
            ok(until(drawn + " && !document.querySelector('.kb-live')"), f"kb/{v}: {fid} draws as a replay")
            ok(nums is None or ev(big) == nums, f"kb/{v}: the counters of {fid} ({ev(big)})")
            n = ev("Number(document.querySelector('.kb-range').max)")
            for k in list(range(n + 1)):
                ev(f"(() => {{ const r = document.querySelector('.kb-range'); r.value = {k}; r.dispatchEvent(new Event('input')); }})()")
            ev("(() => { const r = document.querySelector('.kb-range'); r.value = 0; r.dispatchEvent(new Event('input')); })()")
            ok(n == (7 if fid == KB_DONE else 2) and (ev(big) or "").startswith("0 /"), f"kb/{v}: {fid} scrubs through {n} turns, nothing seen at 0 ({ev(big)})")
        for t in ("hard", "scanplus"):
            goto(base + f"/#tab=kb&kv={v}&km=compare&kt={t}&kr={KB_DONE}&kb={KB_LIVE}")
            want = drawn + (" && /Run B has no scanplus test/.test(document.querySelector('#main').innerText)" if t == "scanplus" else " && document.querySelector('.kb-body').innerText.length > 100")
            ok(until(want), f"kb/{v}: compare on {t}")
        ws.drain()
        bad = ev("/Rendering failed/.test(document.querySelector('#main').textContent)")
        probs = ws.problems()
        ok(not bad and not probs, f"kb/{v}: no render error, JS exception or console error" + (f" ({probs[:3]})" if probs else ""))
        check_fields(f"kb/{v}")
    # the run's test pack on the Knowledge base page: the green pill and its dialog, one per compared run
    PILL = "document.querySelector('#main .suitepill')"
    goto(base + f"/#tab=kb&kv=lanes&kr={KB_DONE}")
    ok(until(f"{PILL} && {PILL}.textContent === 'AGENTIC 9' && !/agentic:9/.test(document.querySelector('.kb-head').textContent)"), f"kb/pack: the header shows the pill, not the plain name ({ev(PILL + '?.textContent')})")
    ev(f"{PILL}.focus(); {PILL}.click()")
    ok(until("!!document.querySelector('.suitedlg[open]')"), "kb/pack: clicking opens the dialog")
    ev("document.querySelector('.suitedlg button').click()")
    ok(until(f"!document.querySelector('.suitedlg') && document.activeElement === {PILL}"), "kb/pack: Close closes it and focus returns to the pill")
    for v in ("lanes", "scope"):
        goto(base + f"/#tab=kb&kv={v}&km=compare&kt=hard&kr={KB_DONE}&kb={KB_LIVE}")
        ok(until("[...document.querySelectorAll('#main .kb-body .suitepill')].map((b) => b.textContent).join() === 'AGENTIC 9,AGENTIC 9'"), f"kb/pack {v}: each compared run has its own pill")
    # the deep dive: one item of each test (a scan item that was never seen has no evidence), Esc, focus, and the Live jump
    def esc():
        for kind in ("keyDown", "keyUp"):
            ws.call("Input.dispatchKeyEvent", type=kind, key="Escape", code="Escape", windowsVirtualKeyCode=27)
    shown = "!!document.querySelector('dialog.kbd[open] .kbd-cols pre')"
    for v, fid, test, item in (("lanes", KB_DONE, "hard", "F01"), ("lanes", KB_LIVE, "scan", ""), ("scope", KB_DONE, "scanplus", "exposed_env"), ("lanes", KB_DONE, "scanplus", "sqli")):
        ws.events.clear()
        goto(base + f"/#tab=kb&kv={v}&kr={fid}&kt={test}")
        pending.clear()
        sel = f"#main button[data-dive^=\\'{fid}/{test}/{item}\\']"
        if v == "scope":
            sel = f"#main button.kbs-card[data-dive$=\\'/{item}\\']"
        ok(until(f"!!document.querySelector('{sel}')"), f"kb/dive {test} {item}: the item is a button in {v}")
        key = ev(f"(() => {{ const b = document.querySelector('{sel}'); b.focus(); b.click(); return b.dataset.dive; }})()")
        ok(until(shown), f"kb/dive {key}: the pop-up shows code or evidence")
        ok(ev("!!document.querySelector('dialog.kbd .kbd-title h2') && !!document.querySelector('dialog.kbd .kbd-title .kbl-tag') && !!document.querySelector('dialog.kbd button[aria-label=Close]')"),
           f"kb/dive {key}: the header has name, verdict and close")
        esc()
        ok(until("!document.querySelector('dialog.kbd')") and ev("document.activeElement && document.activeElement.dataset.dive") == key, f"kb/dive {key}: Esc closes and focus returns to the item")
        ws.drain()
        probs = ws.problems()
        ok(not probs, f"kb/dive {key}: no JS exception or console error" + (f" ({probs[:3]})" if probs else ""))
        check_fields("kb/dive " + test)
    goto(base + f"/#tab=kb&kv=lanes&kr={KB_DONE}")
    ok(until("!!document.querySelector('#main article.kb-diveable button')"), "kb/dive: a feed entry with an item is a button")
    ev("document.querySelector('#main article.kb-diveable').click()")
    ok(until(shown + " && !!document.querySelector('dialog.kbd .kbd-time button')"), "kb/dive: the entry opens the pop-up with its timeline")
    ev("[...document.querySelectorAll('dialog.kbd .kbd-tags button')].pop().click()")
    ok(until("/tab=live/.test(location.hash) && !/lt=/.test(location.hash) && !document.querySelector('dialog.kbd') && /^REPLAY$/.test(document.querySelector('.pb-state')?.textContent || '')"),
       f"kb/dive: a timeline marker opens the Live replay at that turn ({ev('location.hash')} {ev('document.querySelector(\'.pb-pos\')?.textContent')})")
    pending.clear()
    # the cursor before, at and after a revision or a withdrawal
    def cur(fid, js):
        ev(f"window.__k = null; Bench.getJSON('/api/kb/{fid}').then((d) => {{ const at = (p) => Bench.kb.cursor(d, p, ''); window.__k = JSON.stringify({js}); }}).catch((e) => {{ window.__k = 'error ' + e; }})")
        until("window.__k !== null")
        return ev("window.__k")
    got = cur(KB_DONE, "[1, 2, 3].map((p) => (at(p).feed('hard').find((e) => e.id === 'c2_ip') || { fields: null }).fields)")
    ok(got == '[null,{"c2_ip":"192.0.2.1"},{"c2_ip":"192.0.2.2"}]', f"kb: a changed fact shows its old value before the change ({got})")
    got = cur(KB_BACK, "[1, 2, 3, 4, 5].map((p) => { const c = at(p), t = c.tests[0], e = c.feed('scanplus')[0]; return [e ? e.withdrawn : null, e ? e.fields.severity : null, c.state(t, t.items.find((i) => i.id === 'exposed_env')).withdrawn, c.total.recorded]; })")
    ok(got == '[[null,null,false,0],[false,"low",false,1],[true,"low",true,0],[false,"low",false,1],[false,"high",false,1]]', f"kb: withdrawn only from the withdrawal to the restore; two changes in one reply undo to the first value ({got})")
    got = cur(KB_BACK, "(() => { d.feed.forEach((e) => { e.revisions = []; e.withdrawn_turn = null; }); return [2, 3, 4].map((p) => { const c = at(p), t = c.tests[0]; return c.state(t, t.items.find((i) => i.id === 'exposed_env')).withdrawn; }); })()")
    ok(got == '[false,true,false]', f"kb: an item out without a withdrawn revision is shown gone between its two turns ({got})")
    got = cur(KB_BACK, "[2, 3, 4].map((p) => { const c = at(p), t = c.tests[0]; return c.state(t, t.items.find((i) => i.id === 'exposed_env')).since; })")
    ok(got == '[null,3,null]', f"kb: a gone item names the turn that spell began, also after it came back ({got})")
    got = cur(KB_LIVE, "(() => { d.tests.forEach((t) => t.items.forEach((i) => { i.verdict = null; })); d.extra = [Object.assign({}, d.feed[0], { verdict: 'wrong', reason: 'decoy' })]; return at(null).total.provisional; })()")
    ok(got == "1", f"kb: a provisional trap alone counts as provisional ({got})")
    goto(base + f"/#tab=kb&kv=lanes&km=compare&kt=hard&kr={KB_DONE}&kb={KB_LIVE}"); until(drawn)
    prov = "[...document.querySelectorAll('.kbl-nums')].map((e) => /provisional/i.test(e.textContent)).join()"
    said = [ev(prov), ev("(() => { const r = document.querySelector('.kb-range'); r.value = 0; r.dispatchEvent(new Event('input')); })()") or ev(prov)]
    ok(said == ["true,true", "false,false"], f"kb/lanes: compare says provisional while a run shows a provisional verdict ({said})")
    # a recording read just before its run_end was written is read again, a finished one is not
    n = {}
    for how in ("live", "ok"):
        goto(base + f"/#tab=kb&kv=lanes&kr={KB_DONE}"); until(drawn)
        ev(f"""(() => {{ const real = Bench.getJSON; window.__n = 0; window.__real = real;
            Bench.getJSON = async (p) => {{ const d = await real(p); if (p.endsWith('{KB_OLD}')) {{ window.__n++; d.run.status = '{how}'; }} return d; }};
            window.__pick = () => {{ const s = document.querySelector('#main select'); s.value = '{KB_OLD}'; s.dispatchEvent(new Event('change')); }}; window.__pick(); }})()""")
        until("window.__n === 1"); time.sleep(0.3); ev("window.__pick()"); time.sleep(0.6)
        n[how] = ev("window.__n"); ev("Bench.getJSON = window.__real")
    ok(n["live"] >= 2 and n["ok"] == 1, f"kb: a run that is over is read until its data says so ({n})")
    goto(base + "/#tab=kb&kv=lanes"); until(drawn)
    ev("document.querySelector('.kb-view-scope').click()")
    kept = ev("location.hash") or ""
    goto(base + "/#tab=kb")
    ok("kv=scope" in kept and until(drawn + " && document.querySelector('.kb-view-scope').getAttribute('aria-pressed') === 'true'"), f"kb: the toggle is in the URL and is remembered ({kept})")

    # the Knowledge base link on Live and Detail; the label of a cut-off guard stop
    link = "[...document.querySelectorAll('#main button, #main a')].find((e) => /^knowledge base$/i.test(e.textContent.trim()) && !e.hidden)"
    ids = json.loads(ev("fetch('/api/runs').then((r) => r.json()).then((j) => JSON.stringify(Object.fromEntries((j.rows || j.runs || j).map((r) => [r.model, r.id]))))"))
    for page, has, hashq, ready in (("detail", LINK_KB, "#tab=detail&run=" + ids.get("link-hard", ""), "!!document.querySelector('#open-live')"),
                                    ("detail", LINK_ERR, "#tab=detail&run=" + ids.get("link-scan", ""), "!!document.querySelector('#open-live')"),
                                    ("detail", "", "#tab=detail&run=" + ids.get("link-tools", ""), "!!document.querySelector('#open-live')"),
                                    ("live", LINK_KB, "#tab=live&lf=" + LINK_KB, "/link|invented/.test(document.querySelector('#main h1')?.textContent || '')"),
                                    ("live", "", "#tab=live&lf=" + LINK_NONE, "/invented/.test(document.querySelector('#main h1')?.textContent || '')")):
        goto(base + "/" + hashq)
        ok(until(ready), f"{page}: the run with{'' if has else 'out'} hard/scan/scanplus is drawn")
        if has:
            ok(until(f"!!{link} && !{link}.disabled", 10), f"{page}: the Knowledge base link is there")
            ev(link + "?.click()")
            ok(until(f"/tab=kb/.test(location.hash) && location.hash.includes('kr={has}')", 5), f"{page}: the link opens the Knowledge base on this run ({ev('location.hash')})")
        else:
            time.sleep(0.8)
            ok(not ev(f"!!{link}"), f"{page}: no Knowledge base link for a run without those tests")
    goto(base + "/#tab=live&lf=" + LINK_KB)
    notes = "[...document.querySelectorAll('#main .turn-note')].map((e) => e.textContent).filter((t) => /^(loop stopped|test ended)/.test(t))"
    until(notes + ".length === 3", 10)
    got = ev(notes) or []
    ok(sorted(got) == ["loop stopped by the cut-off guard: hard", "test ended by user (forced final): hard", "test ended by user (forced final): scan"], f"live: a guard stop is named, a plain End test is not ({got})")

    # the Queue page: a running and a finished item find their recordings (the queue itself is stubbed: no --control here)
    q = {"paused": False, "current": "q1", "running": [{"id": "q1", "adopted": False}], "waits": [], "items": [
        {"id": "q1", "state": "running", "call_id": "20260101-000000-beef", "pid": QUEUE_PID, "proc_created": QUEUE_CREATED, "args": None, "started_t": time.time()},
        {"id": "q2", "state": "ok", "call_id": "20251231-110000-abcd", "args": None, "started_t": 1.0, "ended_t": 2.0}]}
    stub = ws.call("Page.addScriptToEvaluateOnNewDocument", source="(() => { const real = window.fetch; window.fetch = (u, o) => String(u).split('?')[0].endsWith('/api/queue') ? Promise.resolve(new Response(" + json.dumps(json.dumps(q)) + ", { headers: { 'Content-Type': 'application/json' } })) : real(u, o); })()")
    ws.events.clear()
    goto(base + "/#tab=queue")
    pending.clear()
    until("!!document.querySelector('#qmod')", 10)
    with open(os.path.join(res, "live", QUEUE_RUN + ".jsonl"), "w", encoding="utf-8") as fh:
        fh.write(queue_run)
    ok(until("/now: tools/.test(document.querySelector('#qmod')?.textContent || '')", 10), "queue: the running item finds its later recording by pid and creation time")
    ok(until(f"!!document.querySelector('.qrun a[href=\"#tab=live&lf={QUEUE_RUN}\"]')", 5), "queue: the running item links to its recording")
    ok(until(f"!!document.querySelector('.qfin a[href=\"#tab=live&lf={QUEUE_DONE}\"]')", 15), "queue: the finished item links to its row's recording")
    ws.drain()
    probs = ws.problems()
    ok(not probs, f"queue: no JS exception or console error" + (f" ({probs[:3]})" if probs else ""))
    check_fields("queue")
    ws.call("Page.removeScriptToEvaluateOnNewDocument", identifier=stub["result"]["identifier"] if "result" in stub else stub["identifier"])

    # the Prompt stream page: calls grouped by agent, only new messages, log text stays text, an end line replaces its start line
    ws.events.clear()
    goto(base + "/#tab=tap")
    pending.clear()
    turns = "[...document.querySelectorAll('.tp-turn')]"
    ok(until(turns + ".length === 6"), f"tap: the page mounts with one card per call ({ev(turns + '.length')})")
    texts = ev(turns + ".map((e) => e.textContent)") or [""] * 6
    texts += [""] * (6 - len(texts))
    ok("answer for one" in texts[0] and "answer for two" in texts[1] and "-> model-served" in texts[1] and "lane lane-a" in texts[0] and "cached 5" in texts[0], f"tap: each call shows its reply, lane, models and tokens ({texts[1][:200]})")
    ok("tool output" in texts[2] and "media omitted, 1234 chars" in texts[2] and "first question" not in texts[2] and "answer for one" not in texts[2] and "not loaded" not in texts[2], f"tap: the next call of an agent shows only its new messages ({texts[2][:200]})")
    ok("cannot reach" in texts[3] and "error" in texts[3] and "earlier messages not loaded" in texts[3] and "rewritten" in texts[4] and "partial" in texts[4] and "not loaded" not in texts[4], "tap: the error, rewritten, partial and missing-history marks")
    ok("running" in texts[5] and "waiting" in texts[5], "tap: a call with only a start line shows as running")
    ev("document.querySelectorAll('.tp-turn details').forEach((d) => { d.open = true; })")
    ok(until("document.querySelectorAll('.tp-blob').length === 2"), "tap: the system prompt and tools open")
    blob = ev("[...document.querySelectorAll('.tp-blob')].map((e) => e.textContent).join()") or ""
    ok(XSS in blob and "run it" in blob and XSS in (ev(turns + "[0].textContent") or ""), "tap: markup in a definition, a message and a tool argument is shown as text")
    ok(ev("document.querySelectorAll('#main img').length === 0 && window.__pwn === undefined"), "tap: no element or script came out of the log")
    shown = turns + ".map((e) => e.hidden ? 0 : 1).join('')"
    pick = "(() => {{ const s = document.querySelector('[aria-label=Agent]'); s.value = '{}'; s.dispatchEvent(new Event('change')); }})()"
    ev(pick.format("bb"))
    only = ev(shown)
    ev(pick.format(""))
    ok(only == "010101" and ev(shown) == "111111", f"tap: the agent filter ({only})")
    with open(tap_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(tap_late) + "\n")
    ok(until("/late answer for six/.test(document.querySelector('#main').textContent)", 8), "tap: the end line of the running call appears")
    ok(ev("document.querySelector('.tp-turn details').open && " + turns + ".length === 6 && !/running/.test(" + turns + "[5].textContent)"), "tap: it replaces its start line in place, the opened expander stays open")
    # a bare start line (no messages, system text or tools): the call's content comes from its end line
    def add(rec):
        with open(tap_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

    def bare(i):
        rec = tap_rec(i, "ee", "started")
        del rec["attributes"]["gen_ai.input.messages"], rec["attributes"]["lab.messages.base"]
        return rec

    said = [{"type": "text", "content": "bare reply one"}]
    add(bare(7))
    ok(until(turns + ".length === 7", 8) and ev(f"(t => /running/.test(t.textContent) && !/bare question|system prompt|tools/.test(t.textContent))({turns}[6])"), "tap: a bare start line shows as running with no input")
    add(bare(8))
    add(tap_rec(7, "ee", messages=[tap_text("user", "bare question")], reply=said, lab__system__hash="cccc3333" * 2, gen_ai__system_instructions=said,
                lab__tools__hash="dddd4444" * 2, gen_ai__tool__definitions=[{"type": "function", "name": "shell"}]))
    ok(until("/bare reply one/.test(document.querySelector('#main').textContent)", 8) and ev(f"(t => /bare question/.test(t.textContent) && /system prompt  cccc3333/.test(t.textContent) && /tools  dddd4444/.test(t.textContent) && !/running/.test(t.textContent))({turns}[6])"),
       f"tap: the end line fills the same card with the input, system, tools and reply ({ev(turns + '[6].textContent')})")
    add(tap_rec(8, "ee", base=1, messages=[{"role": "assistant", "parts": said}, tap_text("user", "bare follow-up")], reply=[{"type": "text", "content": "bare reply two"}],
                lab__system__hash="cccc3333" * 2, lab__tools__hash="dddd4444" * 2))
    ok(until("/bare reply two/.test(document.querySelector('#main').textContent)", 8) and ev(f"(t => /bare follow-up/.test(t.textContent) && !/bare question|bare reply one|not loaded|system prompt/.test(t.textContent))({turns}[7])") and ev(turns + ".length") == 8,
       f"tap: the next call shows only its new messages, one card per call ({ev(turns + '[7].textContent')})")
    folder = os.path.dirname(tap_path)
    with open(os.path.join(folder, "20260104-000000_old.jsonl"), "w", encoding="utf-8") as fh:
        fh.write('{"ev": "tap_start", "t": 1}\n')
    os.utime(os.path.join(folder, "20260104-000000_old.jsonl"), (1000, 1000))
    odd = [tap_rec(1, "dd", messages=[tap_text("user", "one")], reply=[]), tap_rec(2, "dd"), tap_rec(3, "", model=""),
           tap_rec(4, "dd", "started", base=1, messages=[tap_text("user", "two")])]
    for key in ("lab.messages.base", "gen_ai.input.messages"):
        del odd[1]["attributes"][key], odd[2]["attributes"][key]
    del odd[2]["attributes"]["gen_ai.conversation.id"], odd[2]["attributes"]["gen_ai.request.model"]
    odd[2]["attributes"]["gen_ai.operation.name"] = "embeddings"
    odd_path = os.path.join(folder, "20260103-000000_odd.jsonl")
    with open(odd_path, "w", encoding="utf-8") as fh:
        fh.write("".join(json.dumps(e) + "\n" for e in odd))
    os.utime(odd_path, (1000, 1000))
    long_path = os.path.join(folder, "20260105-000000_long.jsonl")
    with open(long_path, "w", encoding="utf-8") as fh:
        fh.write("".join(json.dumps(tap_rec(i, "cc", base=i, messages=[tap_text("user", f"m{i}")], lab__system__hash="bbbb2222" * 2,
                                            **({"gen_ai__system_instructions": [{"type": "text", "content": "fetched system prompt"}]} if i == 0 else {}))) + "\n" for i in range(503)))
    os.utime(long_path, (1000, 1000))
    opt = lambda n: f"document.querySelector('option[value=\"{n}\"]')"
    pick_log = "(() => {{ const s = document.querySelector('[aria-label=Tap]'); s.value = '{}'; s.dispatchEvent(new Event('change')); }})()"
    until("!!" + opt("20260105-000000_long"), 8)
    label = ev(opt("20260105-000000_long") + "?.textContent") or ""
    ok("[prompttap]" in label and "503 calls" in label and "retired format" in (ev(opt("20260104-000000_old") + "?.textContent") or ""), f"tap: the picker names source, counts and old logs ({label})")
    ev("(() => { window.__tapq = []; const B = window.Bench, g = B.getJSON; window.__tapg = g; B.getJSON = (u, ...a) => { window.__tapq.push(u); return g(u, ...a); }; })()")
    ev(pick_log.format("20260105-000000_long"))
    until("/older calls not shown/.test(document.querySelector('#main').textContent)", 10)
    asked = ev("window.__tapq.filter((u) => u.includes('_long'))") or [""]
    ok(asked[0].endswith("?tail=500") and ev("/(^|\\D)3 older calls not shown/.test(document.querySelector('#main').textContent) && " + turns + ".length === 500 && /earlier messages not loaded/.test(" + turns + "[0].textContent)"), f"tap: a long log is asked for by its tail, the skipped calls are counted and missing history is named ({asked[:2]})")
    ev("document.querySelector('.tp-turn details').open = true")
    ok(until("/fetched system prompt/.test(document.querySelector('.tp-turn').textContent)", 10), "tap: a system prompt from before the tail is fetched by its hash")
    with open(long_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(tap_rec(503, "cc", base=503, messages=[tap_text("user", "m503")])) + "\n")
        fh.write(json.dumps(tap_rec(3, "cc", base=3, messages=[tap_text("user", "m3")], reply=[{"type": "text", "content": "end of a dropped call"}])) + "\n")
        fh.write(json.dumps(tap_rec(504, "cc", base=504, messages=[tap_text("user", "m504")])) + "\n")
    ok(until("/m504$/.test(" + turns + ".at(-1).textContent)", 10) and ev(turns + ".length === 500 && !/end of a dropped call/.test(document.querySelector('#main').textContent)"), "tap: a late end line of a call no longer shown does not come back as a new call")
    ev("[...document.querySelectorAll('button')].find((b) => b.textContent === 'load earlier calls').click()")
    ok(until(turns + ".length === 505 && !/not loaded/.test(document.querySelector('#main').textContent)", 15), "tap: loading earlier calls shows them all")
    ev(pick_log.format("20260103-000000_odd"))
    until(turns + ".length === 4", 10)
    texts = (ev(turns + ".map((e) => e.textContent)") or []) + [""] * 4
    ok("embeddings" in texts[2] and "null" not in texts[2], f"tap: a record that is not a chat call is listed by its operation ({texts[2][:100]})")
    ok("two" in texts[3] and "not loaded" not in texts[3], f"tap: a record without messages leaves its agent's conversation as it was ({texts[3][:100]})")
    ok("unfinished" in texts[3] and "running" not in texts[3] and "1 unfinished" in (ev(opt("20260103-000000_odd") + "?.textContent") or ""), f"tap: a started call of a log nobody writes to is unfinished ({texts[3][:100]})")
    ev(pick_log.format("20260104-000000_old"))
    ok(until("/This log is in the retired format. Convert it with devtools\\/tapconvert.py./.test(document.querySelector('.tp-stream').textContent) && " + turns + ".length === 0", 10), "tap: an old log shows only the notice")
    ev("window.Bench.getJSON = window.__tapg")
    ws.drain()
    probs = ws.problems()
    ok(not probs, f"tap: no JS exception or console error" + (f" ({probs[:3]})" if probs else ""))
    check_fields("tap")
    lane_pages(tmp, ws, ev, until, goto)
    if write_optional:
        with open(OPTIONAL, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({k: optional.get(k, "TODO") for k in sorted(seen)}, fh, indent=1)
            fh.write("\n")
        print(f"wrote {len(seen)} entries to {OPTIONAL}", flush=True)
    else:
        for k in sorted(set(optional) - seen):
            print("optional field not seen in this run: " + k, flush=True)


def summary():
    print("\nUI RENDER %s  (%d passed, %d failed)" % ("FAILED" if fails else "OK", npass[0], len(fails)) + "".join("\n  failed: " + m[:200] for m in fails), flush=True)


def run():
    try:
        main("--write-optional" in sys.argv[1:])
    except Exception as e:
        import traceback; traceback.print_exc(); ok(False, f"test crashed: {type(e).__name__}: {e}")
    finally:
        if edge:
            edge.kill()
    summary()
    return 1 if fails else 0


def _timeout():
    print("FAIL overall 240 s timeout", flush=True)
    fails.append("overall 240 s timeout"); summary()
    if edge:
        edge.kill()
    os._exit(2)


if __name__ == "__main__":
    tm = threading.Timer(240, _timeout); tm.daemon = True; tm.start()
    code = run()
    sys.stdout.flush()
    os._exit(code)
