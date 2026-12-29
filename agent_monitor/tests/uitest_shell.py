"""The page shell, model, Panels and Feed views in ONE headless Edge, against a stdlib server that serves static/ and
invented JSON for every route, on a free port.  Takes the shared test lock and stops itself after 420 s.
Run: uv run --no-project python agent_monitor/tests/uitest_shell.py"""
import http.server
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
ROOT = os.path.dirname(APP)
sys.path[:0] = [ROOT, os.path.join(ROOT, "devtools"), os.path.join(ROOT, "devtools", "uitest")]
import select_tests
import uihelp
from uitest import WS
from agent_monitor.server import TYPES, static_path
from agent_monitor.tests import drop_lock, take_lock

STATIC = os.path.join(APP, "static")
MODE = {"plugin": False, "status": "running", "note": "first text", "grafana": False, "busy": False,
        "looks": {}, "order": False, "views": None, "default_view": None, "sequence": None}      # what the demo plugin brings to the page
LOSE, GONE, ASKED = set(), set(), []         # files whose next request fails, files that always do, and every file asked for
EVIL = "<img src=x onerror=window.__pwn=1>"
T = "2026-01-02T03:04:%02d.000Z"


def call(span, conv, sec, status="ok", **kw):
    c = {"span_id": span, "conversation": conv, "status": status, "start_time": T % sec, "end_time": None if status == "started" else T % (sec + 2),
         "caller": "tool-x" if conv != "c3" else "other", "lane": "A", "model": "demo-model", "input_tokens": 1000, "output_tokens": 20,
         "cache_read_tokens": 500, "duration_ms": 2000, "ttft_ms": 300, "error_type": None, "error_message": None, "messages_base": 3,
         "system_hash": "syshash1", "tools_hash": "toolhash1", "tool_names": ["demo_tool"] if span == "s1" else [], "seq": 5}
    c.update(kw)
    return c


CALLS = [call("s1", "c1", 5), call("s2", "c1", 10, "started", input_tokens=None, output_tokens=None, cache_read_tokens=None, duration_ms=None),
         call("s3", "c2", 7, "error", error_type="DemoError", error_message="demo broke"), call("s4", "c3", 3)]


def conv(cid, agent, caller, running=0, errors=0, earlier=False):
    return {"id": cid, "seq": 5, "agent": agent, "plugin": "demo" if caller == "tool-x" else "stream", "caller": caller, "lane": "A", "model": "demo-model", "calls": 1, "calls_dropped": 0,
            "running": running, "errors": errors, "earlier_missing": earlier, "messages": 4}


CONVS = [conv("c1", "a1", "tool-x", running=1, earlier=True), conv("c2", None, "tool-x", errors=1), conv("c3", None, "other")]
DETAIL = {"conversation": conv("c1", "a1", "tool-x"), "messages": [], "seq": 5,
          "system": {"syshash1": [{"type": "text", "content": "demo system prompt"}]}, "tools": {"toolhash1": [{"name": "demo_tool"}]},
          "calls": [{**CALLS[0], "input": [{"role": "user", "parts": [{"type": "text", "content": "demo question " + EVIL}]}],
                     "output": [{"role": "assistant", "parts": [{"type": "reasoning", "content": "demo thinking"}, {"type": "text", "content": "demo answer"},
                                                                {"type": "tool_call", "id": "t1", "name": "demo_tool", "arguments": {"q": 1}}]}]},
                    {**CALLS[1], "input": [{"role": "tool", "parts": [{"type": "tool_call_response", "id": "t1", "response": "demo result"}]}], "output": None}]}


def runs():
    return [{"id": "r1", "name": "demo-run", "target": "demo target", "mode": "quick", "status": MODE["status"], "started": T % 0,
             "ended": None if MODE["status"] == "running" else T % 50}]


def capability(cap):
    return {"tree": {"agents": [{"id": "a1", "parent": None, "name": "Root Agent", "status": "running", "task": "demo root task\nsecond line", "skills": ["demo_skill"], "pending": 2, "error": None},
                                {"id": "a2", "parent": "a1", "name": "Child Agent " + EVIL, "status": "failed", "task": "demo child task", "skills": [], "pending": 0, "error": "demo agent error"},
                                *[{"id": "a3", "parent": "a1", "name": "Second Child", "status": "done", "task": "", "skills": [], "pending": 0, "error": None}] * MODE["order"]],
                     "flags": [{"key": "budget_paused", "label": "budget_paused", "level": "warn"}]},
            "notes": [{"id": "n1", "title": "demo note", "text": MODE["note"], "category": "methodology", "agent": "a1", "updated": T % 1}],
            "plan": {"todos": [{"id": "t1", "agent": "a1", "title": "demo todo", "priority": "high", "status": "todo"}],
                     "extras": [{"title": "coverage", "rows": [{"label": "demo surface", "value": "tested_clean"}]}]},
            "findings": [{"id": "f1", "rule": "demo-rule", "level": "error", "title": "demo finding", "location": "/demo/path", "agent": "a1", "time": T % 9}],
            "surface": {"points": [{"id": "p1", "label": "/demo/path", "kind": "endpoint", "state": "vulnerable", "evidence": "demo evidence"}],
                        "links": [{"agent": "a1", "point": "p1", "recorded": True, "time": T % 8}]},
            "sequence": MODE["sequence"],
            "usage": {"requests": 412, "input_tokens": 6184300, "output_tokens": 291450, "cached_tokens": 4920100}}.get(cap)


def answer(path, query, grafana):
    if path == "/api/info":
        return {"version": "0", "settings": [], **({"grafana_panel_urls": [grafana]} if MODE["grafana"] else {})}
    if path == "/api/state":
        after = int(urllib.parse.parse_qs(query).get("after", ["0"])[0])
        new = after != 5
        return {"seq": 5, "reset": after == 0, "removed_conversations": [], "removed_calls": [], "conversations": CONVS if new else [], "calls": CALLS if new else []}
    if path.startswith("/api/conversation/"):
        cid = path.rsplit("/", 1)[1]
        return DETAIL if cid == "c1" else {"calls": [], "system": {}, "tools": {}, "conversation": {"id": cid}}
    if not MODE["plugin"]:
        return None
    if path == "/api/plugins":
        return {"plugins": [{"name": "broken", "error": "title is missing", "errors": {}},
                            {"name": "demo", "title": "Demo", "callers": ["tool-x"], "capabilities": ["tree", "notes", "plan", "findings", "surface", "usage"] + ["sequence"] * bool(MODE["sequence"]), "error": None, "errors": {},
                             "looks": sorted(MODE["looks"]), **{k: MODE[k] for k in ("views", "default_view") if MODE[k]}},
                            {"name": "stream", "title": "Prompt stream", "callers": [], "capabilities": [], "error": None, "errors": {}}]}
    if path == "/api/runs":
        return {"runs": runs() if "plugin=demo" in query else []}
    if path.startswith("/api/run/"):
        return capability(path.rsplit("/", 1)[1])
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", "default-src 'self'")     # the real server's
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/" or path.startswith("/static/"):
            name = "index.html" if path == "/" else path[len("/static/"):]
            ASKED.append(name)
            lost = name in LOSE or name in GONE
            LOSE.discard(name)
            f = None if lost or name == "views/graph.js" else static_path(name, STATIC)      # one view module that is missing
            if f:
                with open(f, "rb") as h:
                    return self.send(200, h.read(), TYPES[os.path.splitext(f)[1]])
        elif path == "/api/events":
            return self.send(200, b"retry: 1000\nid: 5\ndata: {}\n\n", "text/event-stream")
        elif path.startswith("/api/plugin/demo/"):
            name = path.rsplit("/", 1)[1]
            if name in MODE["looks"]:
                return self.send(200, MODE["looks"][name].encode(), TYPES[os.path.splitext(name)[1]])
        elif MODE["busy"] and path.startswith(("/api/runs", "/api/run/", "/api/map")):
            return self.send(503, b'{"error":"the plugin is busy"}', "application/json")
        else:
            v = answer(path, query, self.server.grafana)
            if v is not None:
                return self.send(200, json.dumps(v).encode(), "application/json")
        self.send(404, b'{"error":"not found"}', "application/json")


fails, passes = [], [0]


def ok(c, m, got=None):
    print(("PASS " if c else "FAIL ") + m + ("" if c or got is None else f"  got: {got}"))
    passes[0] += bool(c)
    if not c:
        fails.append(m)


def drive(ws, base):
    def js(expr):
        r = ws.call("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        r = r.get("result", r)
        return r.get("result", r).get("value")

    def wait(expr, secs=20):        # one lost reply alone takes the page 7 s
        end = time.time() + secs
        while time.time() < end:
            if js(expr):
                return True
            time.sleep(0.1)
        return False

    def text(sel):
        return js(f"(document.querySelector({json.dumps(sel)})||{{}}).textContent||''")

    def click(sel):
        ok_ = wait(f"!!document.querySelector({json.dumps(sel)})")
        if ok_:
            js(f"document.querySelector({json.dumps(sel)}).click()")
        else:
            ok(False, "nothing to click: " + sel)

    def shown(sel):
        return js(f"(e=>!!e&&!e.hidden)(document.querySelector({json.dumps(sel)}))")

    def has(sel, s, what):
        ok(wait(f"((document.querySelector({json.dumps(sel)})||{{}}).textContent||'').includes({json.dumps(s)})"), what)

    def go(frag):
        for left in (3, 2, 1, 0):       # Windows loopback now and then loses a request, and a page without its script never starts
            ws.call("Page.navigate", url="about:blank")
            wait("location.href==='about:blank'")
            ws.call("Page.navigate", url=base + frag)
            if wait("!!document.querySelector('#runname')") or not left:
                return
            print("the page did not start and is loaded again; loaded so far: "
                  + str(js("document.readyState+' '+performance.getEntriesByType('resource').map(e=>e.name.replace(/.*\\//,'')).join()")))

    ws.call("Page.addScriptToEvaluateOnNewDocument", source="window.__errs=[];addEventListener('error',e=>__errs.push(String(e.message)));"
            "addEventListener('unhandledrejection',e=>__errs.push(String(e.reason)))")

    # ---- the stream-only page: the plugin routes are 404
    go("")
    has("#runname", "prompt stream", "stream only: run name")
    has("#status", "no run state", "stream only: status")
    has("#plugin", "plugin: stream", "stream only: plugin badge")
    has("#totals", "requests4", "stream only: requests summed from the stream")
    has("#totals", "3.0k", "stream only: input tokens summed")
    ok("run flags" not in text("#totals") and "elapsed" not in text("#totals"), "stream only: no flags and no elapsed")
    ok(wait("document.querySelectorAll('.tree .node').length===3"), "stream only: one flat node per conversation")
    ok(not shown(".wiki") and not shown(".found"), "stream only: wiki and findings slots hidden")
    has(".lanes", "A", "lane strip")
    has(".grafana", "no Grafana panel set", "no Grafana address: notice without a link")
    ok(js("!document.querySelector('.grafana a')"), "no Grafana address: no link")

    # ---- the feed
    click("[data-view=feed]")
    ok(wait("!!document.querySelector('#view-feed [data-span=s2]')"), "view switch to Feed")
    ok(js("[...document.querySelectorAll('[data-conversation]')].map(e=>e.dataset.conversation).join()") == "c1,c2,c3", "stream only: every caller, newest first")
    has("[data-conversation=c1]", "earlier turns not loaded", "earlier-turns marker")
    has("[data-span=s2]", "in flight", "a running call")
    has("[data-conversation=c2]", "demo broke", "an error is marked")
    js("document.querySelector('[data-conversation=c3]').__kept = 1")
    click("[data-span=s1]")
    for s in ("demo question", "demo thinking", "demo answer", "demo_tool", "demo result", "new messages"):
        has(".cbody", s, "expanded call shows " + s)
    ok(js("document.querySelector('[data-conversation=c3]').__kept") == 1, "a conversation that did not change is not built again")
    ok(js("!window.__pwn && !document.querySelector('#view img')"), "stream markup stays text")
    click("[data-conversation=c1] [data-once=system]")
    has("[data-conversation=c1]", "demo system prompt", "system prompt, shown once")
    click("[data-caller=other]")
    ok(wait("!document.querySelector('[data-conversation=c1]')&&!!document.querySelector('[data-conversation=c3]')"), "caller filter")
    ok(js("localStorage.getItem('am.feed.caller')") == '"other"', "pref key with no run selected")

    # ---- a view module that is missing
    click("[data-view=graph]")
    has("#view-graph", "did not load", "missing view module: notice")
    ok("reload the page" in text("#view-graph") and ASKED.count("views/graph.js") == 3, f"missing view module: asked for three times, then says to reload ({ASKED.count('views/graph.js')})")
    click("[data-view=panels]")
    ok(wait("!!document.querySelector('#view-panels .node')"), "the other views still work")
    ok(js("location.hash").startswith("#view=panels"), "hash holds the view")

    # ---- a file lost once
    LOSE.update({"views/target.js", "vendor/three.module.min.js"})
    click("[data-view=target]")
    ok(wait("!!document.querySelector('#view-target .tv-stage')") and not LOSE & {"views/target.js"}, "a view module lost once is asked for again")
    end = time.time() + 8
    while ASKED.count("vendor/three.module.min.js") < 2 and time.time() < end:
        time.sleep(0.1)
    ok(ASKED.count("vendor/three.module.min.js") == 2, "three.js lost once is asked for again")
    def opened():
        ws.call("Page.navigate", url="about:blank")
        ws.call("Page.navigate", url=base)

    for name in ("app.js", "model.js"):
        for _ in range(4):          # the loopback may lose boot.js or a second file as well
            LOSE.add(name)
            opened()
            up = wait("!!document.querySelector('#runname')", 15) and name not in LOSE
            if up:
                break
        ok(up, f"{name} lost once: the page starts again by itself")
        ok(js("sessionStorage.getItem('am.starts')") is None or wait("sessionStorage.getItem('am.starts') === null", 10), f"{name}: the count of starts is over")
    GONE.add("app.js")
    for _ in range(4):
        js("sessionStorage.setItem('am.starts', '-50')")      # not a count: it begins at one
        asked = ASKED.count("app.js")
        opened()
        end = time.time() + 30
        while ASKED.count("app.js") < asked + 3 and time.time() < end:
            time.sleep(0.1)
        time.sleep(1.5)
        if ASKED.count("app.js") == asked + 3:
            break
    has("#view", "reload the page", "the page's own script never comes: it says to reload")
    ok(ASKED.count("app.js") == asked + 3, f"and it stops after three starts ({ASKED.count('app.js') - asked})")
    GONE.clear()

    # ---- with a plugin
    MODE.update(plugin=True, grafana=True)
    js("localStorage.clear()")
    go("#view=panels")
    has("#runname", "demo-run", "run name")
    ok(wait("!!document.querySelector('[data-conversation=c1]')") and js("!document.querySelector('[data-conversation=c3]')"), "other callers kept out by default")
    has("#status", "[>] running", "status pill")
    has(".titlebar", "demo target", "target")
    has(".titlebar", "mode quick", "mode")
    has("#plugin", "plugin: demo", "plugin badge")
    for s in ("elapsed", "412", "6.18M", "291.4k", "4.92M", "budget_paused"):
        has("#totals", s, "header totals and flags: " + s)
    ok(wait("document.querySelectorAll('.tree [data-agent]').length===3"), "tree: two agents and unmatched")
    for s in ("Root Agent", "demo root task", "2 pending", "demo agent error", "no calls seen", "unmatched"):
        has(".tree", s, "tree: " + s)
    ok("second line" not in text(".tree"), "tree: first line of the task only")
    ok(js("!window.__pwn && !document.querySelector('.tree img')"), "plugin markup stays text")
    has(".wiki", "first text", "wiki note")
    has(".wiki", "0 changed", "wiki: nothing changed at first")
    MODE["note"] = "second text"
    has(".wiki", "second text", "wiki updates within the poll")
    has("[data-note=n1]", "changed", "wiki changed mark")
    ok(not js("!!document.querySelector('#busy')"), "no busy note while the plugin answers")
    MODE.update(busy=True, note="third text")
    has("#busy", "plugin busy", "a 503: the page says the plugin is busy")
    time.sleep(2.5)
    ok("demo-run" in text("#runname") and "second text" in text(".wiki") and "Root Agent" in text(".tree") and "stream live" in text("#live"), "a 503: the last data stays, and the stream goes on")
    MODE["busy"] = False
    has(".wiki", "third text", "after a 503 the page asks again")
    ok(wait("!document.querySelector('#busy')"), "the busy note goes")
    click("#plugin")
    has(".drop", "broken  not loaded: title is missing", "plugin menu: one that did not load, with its error")
    click("#plugin")
    for s in ("demo-rule", "/demo/path", "demo finding", "demo todo", "demo surface", "tested_clean"):
        has(".found", s, "findings and plan: " + s)
    has(".grafana", "panel did not load", "a refused frame shows the fallback")
    ok(js("!!document.querySelector('.grafana a[href]')"), "Grafana link")
    click("#runpick")
    has(".drop", "demo-run", "run picker")
    click("#runpick")

    # ---- drawer and hash
    ok(not shown("#drawer"), "drawer closed at first")
    click(".tree [data-agent=a1]")
    for s in ("Root Agent", "demo root task", "demo_skill", "demo todo", "/demo/path", "recorded", "LAST CALLS", "open in feed"):
        has("#drawer", s, "agent drawer: " + s)
    ok(js("location.hash") == "#view=panels&sel=agent%3Aa1", "hash holds the selection")
    ok(wait("!document.querySelector('[data-conversation=c2]')&&!!document.querySelector('[data-conversation=c1]')"), "tree click filters the feed")
    click("#openfeed")
    ok(wait("!!document.querySelector('#view-feed [data-conversation=c1]')"), "open in feed")
    go("#view=feed&run=r1&sel=agent%3Aa1")
    has("#drawer", "Root Agent", "hash round trip: selection")
    ok(wait("!!document.querySelector('#view-feed [data-conversation=c1]')"), "hash round trip: view")
    ok(js("location.hash") == "#view=feed&run=r1&sel=agent%3Aa1", "hash round trip: unchanged")
    click("#close")
    ok(wait("document.querySelector('#drawer').hidden") and "sel=" not in js("location.hash"), "drawer closes")
    go("#view=panels&sel=endpoint%3Ap1")
    for s in ("vulnerable", "demo evidence", "Root Agent", "demo-rule"):
        has("#drawer", s, "endpoint drawer: " + s)
    click("#close")
    click("[data-finding=f1]")
    has("#drawer", "demo finding", "finding drawer")

    # ---- pref keys per run, and a view name that is not one
    go("#view=feed&run=r1")
    click("[data-caller=other]")
    ok(js("localStorage.getItem('am.feed.r1.caller')") == '"other"', "pref key holds the selected run")
    go("#view=constructor")
    ok(wait("!!document.querySelector('#view-panels .node')"), "an inherited name opens the default view")
    js("location.hash='view=toString'")
    time.sleep(0.3)
    ok(js("!!document.querySelector('#view-panels')"), "a hash change to an inherited name keeps the view")

    # ---- what a plugin brings: its theme, its hooks, its views
    token = lambda k: js(f"getComputedStyle(document.documentElement).getPropertyValue('--am-{k}').trim()")
    base_accent, base_muted, base_line = token("accent"), token("muted"), token("line")
    MODE["sequence"] = {"steps": [{"id": "one", "label": "one", "state": "done"}, {"id": "two", "label": "two", "state": "active"}, {"id": "extra", "label": "extra", "state": "todo"}], "current": "two"}
    go("#view=panels")
    ok(wait("[...document.querySelectorAll('#rail .step')].map(e=>e.textContent).join()==='one,two,extra'"), "phase rail: the adapter's own steps without a view.js")
    MODE["looks"] = {
        "theme.css": """@import url("/evil.css"); [data-plugin="demo"] { --am-accent: rgb(9, 8, 7); --am-node-shape: hex; --am-bg: url(/evil.png); --am-text: var(--x); --am-muted: inherit; --am-line: attr(title); --other: 1; color: red; } body { display: none; } [data-plugin="stream"] { --am-accent: red; }""",
        "view.js": """AM.plugin("demo", { sequence: [{ id: "two", label: "Second <img src=x>" }, { id: "one", label: "First" }], agentOrder: (a, b) => 0, nodeChips: () => ["x"],
            panels: () => [{ id: "own", title: "own panel", render: d => ({ rows: d.agents.map(a => ({ label: a.name, value: a.status })) }) }] });""", }
    go("#view=panels")
    ok(wait("getComputedStyle(document.documentElement).getPropertyValue('--am-accent').trim()==='rgb(9, 8, 7)'") and token("node-shape") == "hex", "theme: the documented tokens are set")
    ok(js("getComputedStyle(document.body).display!=='none' && getComputedStyle(document.documentElement).color!=='rgb(255, 0, 0)'") and "url" not in token("bg") and "var" not in token("text") and token("-other") == "" and [token("muted"), token("line")] == [base_muted, base_line], "theme: nothing else gets through", [token("muted"), token("line")])
    has("#looknote", "theme.css has", "theme: what was left out is said")
    ok(not any("evil" in x for x in js("performance.getEntriesByType('resource').map(e=>e.name)")), "theme: it asks for no file")
    ok(wait("[...document.querySelectorAll('#rail .step')].map(e=>e.textContent+' '+e.dataset.step).join()==='Second <img src=x> two,First one,extra extra'"), "phase rail: the order and words of view.js, unknown steps last", text("#rail"))
    has("[data-panel=own]", "Child Agent " + EVIL, "the plugin's own panel, run text as text")
    ok(js("!window.__pwn && !document.querySelector('#rail img, #view img')"), "hook text stays text")
    click("#plugin")
    click("[data-pick=stream]")
    has("#plugin", "plugin: stream", "to a plugin without a look")
    ok(wait(f"getComputedStyle(document.documentElement).getPropertyValue('--am-accent').trim()==={json.dumps(base_accent)}") and js("document.adoptedStyleSheets.length===0 && document.documentElement.dataset.plugin==='stream'") and token("node-shape") == "circle",
       "the theme is taken away")
    ok(wait("document.querySelector('#rail').hidden && !document.querySelector('.step') && !document.querySelector('[data-panel]') && !document.querySelector('#looknote')"), "rail, panel and note are taken away")

    MODE["looks"] = {}
    for body, note, what in (
            ("AM.plugin('demo', { surfaceLabel() { throw new Error('x'); } });", "surfaceLabel failed", "a hook that throws"),
            ("AM.plugin('demo', { nodeChips: () => 7 });", "nodeChips gave", "a hook that returns nonsense"),
            ("AM.plugin('demo', { nodeLine: () => ({ text: { toString() { return 'x'; } } }) });", "nodeLine gave", "a hook that returns an object for text"),
            ("AM.plugin('demo', { panels: () => [{ id: 'p', title: 'p', render() { const e = document.createElement('div'); e.append(document.createElement('iframe')); return e; } }] });", "panel p gave", "a panel with an element that may not be used"),
            ("AM.plugin('demo', { nodeLine: () => new Promise(() => {}) });", "nodeLine gave", "a hook that returns a promise"),
            ("AM.plugin('demo', { nodeChips: () => [{ label: 'x', get value() { throw new Error('x'); } }] });", "nodeChips failed", "a hook result whose getter throws"),
            ("AM.plugin('demo', { panels: () => [{ id: { toString: () => 'p' }, title: 'p', render: () => 'x' }] });", "panels gave", "a panel whose id is no text"),
            ("AM.plugin('demo', { panels: () => [{ id: 'p', title: 'p', render: () => document.getElementById('rail') }] });", "panel p gave a part of the page", "a panel that gives a part of the page"),
            ("AM.plugin('demo', { get nodeChips() { throw null; } });", "view.js gave no hooks", "hooks that cannot be read"),
            ("AM.plugin('demo', JSON.parse('{\"__proto__\": {\"nodeChips\": 1}}'));", "__proto__ is not a hook", "a hook called __proto__"),
            ("AM.plugin('demo', { sequence: 4, madeUp: 1 });", "sequence is not", "hooks of the wrong kind"),
            ("AM.plugin('other', {});", "registered nothing", "a file that registers another name"),
            ("AM.plugin('demo', {", "view.js did not load", "a file that does not parse"),
            ("AM.plugin('demo', { nodeChips: () => 7 }); await new Promise(() => {});", "view.js did not finish loading", "a file that hangs")):
        MODE["looks"] = {"view.js": body}
        go("#view=panels")
        has("#looknote", note, what + ": one note")
        ok(wait("document.querySelectorAll('.tree [data-agent]').length===3 && document.querySelectorAll('#looknote').length===1") and "Root Agent" in text(".tree") and "one" in text("#rail"), what + ": the page works on")
    MODE["looks"] = {"view.js": "AM.plugin('demo', Object.fromEntries(Array.from({ length: 500 }, (_, i) => [i + 'x'.repeat(1e5), 1])));"}
    go("#view=panels")
    has("#looknote", "(+19 more)", "500 made-up hooks: 20 notes at most")
    ok(js("document.querySelector('#looknote').title.length") < 2000, "and each is short")
    MODE["looks"] = {"view.js": "AM.plugin('demo', { emblem: { stroke: ['M0 0H9'], fill: [] }, agentOrder(a, b) { a.id = b.id = 'gone'; return 0; } });"}
    MODE["order"] = True
    go("#view=panels")
    ok(wait("!!document.querySelector('#plugin .emblem')") and wait("document.querySelectorAll('.tree [data-agent]').length===4", 5) and "Root Agent" in text(".tree"), "an agentOrder that changes what it is given changes nothing on the page", text("#view")[:90])
    MODE["looks"], MODE["order"] = {}, False
    MODE["sequence"] = {"steps": [None, 7, *({"id": f"s{i}", "label": f"step {i} " + "long " * 80 * (i in (3, 39)), "state": "odd"} for i in range(40))], "current": "nowhere"}
    go("#view=panels")
    ok(wait("document.querySelectorAll('#rail .step').length===40") and "0 / 40" in text("#rail"), "phase rail: 40 steps, junk among them, and a current step that is not there", text("#rail")[:80])
    ok(js("[...document.querySelectorAll('#rail .step')].every(e=>e.offsetWidth>12) && document.documentElement.scrollWidth<=innerWidth"), "phase rail: a long label leaves room for the others",
       js("[...document.querySelectorAll('#rail .step')].map(e=>e.offsetWidth).join()"))
    MODE["sequence"] = None

    # ---- boot.js after the fact: a lost file of a plugin starts nothing again
    wait("performance.now() > 9500")        # the page's own boot.js has looked for the last time
    js("""(async () => { window.__same = 1; await import('/api/plugin/demo/gone.js').catch(() => {});
        delete document.documentElement.dataset.started; await import('/static/boot.js?again'); })()""")
    time.sleep(1.2)
    ok(js("window.__same") == 1, "boot.js: a plugin's lost file does not start the page again")
    js("document.documentElement.dataset.started = '1'")

    MODE.update(views=["feed", "target"], default_view="feed")
    go("")
    ok(wait("!!document.querySelector('#view-feed .node')"), "the plugin's default view opens")
    ok(js("[...document.querySelectorAll('[data-view]')].map(e=>e.dataset.view).join()") == "target,feed", "only the plugin's views are offered")
    go("#view=panels")
    ok(wait("!!document.querySelector('#view-feed .node')"), "a view the plugin does not have: its default")
    MODE.update(views=["panels", "feed"], default_view="feed")
    go("#view=panels")
    ok(wait("!!document.querySelector('#view-panels .node')"), "the user's own choice of view wins")
    MODE.update(views=None, default_view=None)

    # ---- a hash with another plugin, a watched run that ends, and nothing running
    go("#view=panels")
    has("#runname", "demo-run", "a running run is picked")
    js("location.hash='view=panels&plugin=stream'")
    has("#plugin", "plugin: stream", "a hash change to another plugin")
    js("location.hash='view=panels'")
    has("#status", "running", "a hash change back")
    MODE["status"] = "ended"
    has("#status", "[ok] ended", "a watched run that ends stays")
    ok("demo-run" in text("#runname") and "Root Agent" in text(".tree"), "a watched run that ends keeps its data")
    CONVS[0]["running"] = 0
    go("#view=panels")
    has("#runname", "Nothing running", "idle: title")
    has("#status", "no active run", "idle: status")
    has(".runs", "demo-run", "idle: ended runs listed")
    click("[data-run=r1]")
    has("#runname", "demo-run", "idle: an ended run opens")
    ok(js("window.__errs.join('|')") == "", "no page errors: " + str(js("window.__errs.join('|')")))


def main():
    for name in sorted(os.listdir(STATIC)) + ["views/" + n for n in os.listdir(os.path.join(STATIC, "views"))]:
        p = os.path.join(STATIC, name)
        if os.path.isfile(p) and name.endswith((".js", ".html")):
            with open(p, encoding="utf-8") as f:
                ok(not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", f.read()), "no HTML from text in " + name)
    if not take_lock(420):
        print("could not get the test lock; no browser run")
        return 2
    tmp = tempfile.mkdtemp()
    edge = srv = None

    def abort():
        print("FAIL stopped after 600 s")
        if edge:
            select_tests.kill_tree(edge)
        drop_lock()
        os._exit(2)

    watchdog = threading.Timer(600, abort)
    watchdog.start()
    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", uihelp.free_port()), Handler)
        srv.handle_error = lambda *a: None      # a page that navigates away resets its connections
        srv.daemon_threads = True
        srv.grafana = f"http://127.0.0.1:{uihelp.free_port()}/panel"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = uihelp.free_port()
        edge = uihelp.start_edge(tmp, port)
        drive(uihelp.connect(WS, port), f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        watchdog.cancel()
        if edge:
            select_tests.kill_tree(edge)
        if srv:
            srv.shutdown()
        drop_lock()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"passed {passes[0]}, failed {len(fails)}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
