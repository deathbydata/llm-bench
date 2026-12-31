"""The page shell, model, Panels and Feed views in ONE headless Edge, against a stdlib server that serves static/ and
invented JSON for every route, on a free port.  Takes the shared test lock and stops itself after 420 s.
Run: uv run --no-project python agent_monitor/tests/uitest_shell.py [--shots <folder>]"""
import base64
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
from agent_monitor import targets
from agent_monitor.server import TYPES, static_path
from agent_monitor.tests import drop_lock, take_lock

STATIC = os.path.join(APP, "static")
MODE = {"plugin": False, "levels": None, "status": "running", "note": "first text", "grafana": False, "busy": False,
        "looks": {}, "stream": None, "dropped": 0, "two": False, "order": False, "views": None, "default_view": None, "sequence": None, "map": False}      # what the demo plugin brings to the page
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
            "running": running, "errors": errors, "earlier_missing": earlier, "messages": 4,
            **({"run": {"plugin": "demo", "id": "r1"}} if agent else {"run": None, "first_start": T % 7, "last_start": T % 7})}


CONVS = [conv("c1", "a1", "tool-x", running=1, earlier=True), conv("c2", None, "tool-x", errors=1), conv("c3", None, "other")]
DETAIL = {"conversation": conv("c1", "a1", "tool-x"), "messages": [], "seq": 5,
          "system": {"syshash1": [{"type": "text", "content": "demo system prompt"}]}, "tools": {"toolhash1": [{"name": "demo_tool"}]},
          "calls": [{**CALLS[0], "input": [{"role": "user", "parts": [{"type": "text", "content": "demo question " + EVIL}]}],
                     "output": [{"role": "assistant", "parts": [{"type": "reasoning", "content": "demo thinking"}, {"type": "text", "content": "demo answer"},
                                                                {"type": "tool_call", "id": "t1", "name": "demo_tool", "arguments": {"q": 1}}]}]},
                    {**CALLS[1], "input": [{"role": "tool", "parts": [{"type": "tool_call_response", "id": "t1", "response": "demo result"}]}], "output": None}]}


def runs():
    return [{"id": "r1", "name": "demo-run", "target": "demo target", "mode": "quick", "status": MODE["status"], "started": T % 0,
             "ended": None if MODE["status"] == "running" else T % 50}] + [{"id": "r2", "name": "second-task", "status": "running", "started": T % 0, "ended": None}] * MODE["two"]


# a map with two layers and three assets; three findings, listed out of order; the first one found reaches two assets
VULN = lambda i, end, cls, title, reaches, **kw: {"id": i, "endpoint": end, "class": cls, "severity": "high", "title": title, "reaches": reaches, "match": {"text_any": [title]}, **kw}
MAP = {"map": 1, "name": "madeup", "title": "Made-up shop", "version": "1", "match": {"paths_any": ["/find"], "title_any": [], "hosts": []},
       "layers": [{"id": "shell", "label": "outside"}, {"id": "inner", "label": "inside"}], "regions": [{"id": "r", "label": "r"}],
       "assets": [{"id": "db", "layer": "inner", "label": "database", "kind": "database"}, {"id": "session", "layer": "inner", "label": "sessions", "kind": "session"},
                  {"id": "disk", "layer": "inner", "label": "disk", "kind": "files"}],
       "endpoints": [{"id": i, "path": "/" + i, "region": "r", "label": i} for i in ("find", "notes", "boss", "quiet")],
       "vulns": [VULN("v-find", "find", "sql-injection", "Demo query flaw", ["inner", "session", "db"], learn={"what": "demo what", "how": "demo how", "reaches": "demo reaches"}),
                 VULN("v-notes", "notes", "xss", "Demo script flaw", ["inner", "db"]), VULN("v-boss", "boss", "odd-class", "Demo door flaw", ["inner"]),
                 VULN("v-disk", "quiet", "file-upload", "Demo disk flaw", ["inner", "disk"])],
       "classes": {"odd-class": {"what": "demo class line"}}}
NAV = {"findings": [{"id": "f-boss", "rule": "odd", "level": "error", "title": "Demo door flaw", "location": "/boss", "agent": "a2", "time": T % 40},
                    {"id": "f-find", "rule": "sqli", "level": "error", "title": "Demo query flaw", "location": "/find", "agent": "a1", "time": T % 10},
                    {"id": "f-notes", "rule": "xss", "level": "error", "title": "Demo script flaw", "location": "/notes", "agent": "a1", "time": T % 20}],
       "surface": {"points": [{"id": "p-" + i, "label": "/" + i, "kind": "endpoint", "state": s, **({"evidence": "saw " + i + " " + EVIL} if s == "vulnerable" else {})}
                              for i, s in (("find", "vulnerable"), ("notes", "vulnerable"), ("boss", "vulnerable"), ("quiet", "untested"))],
                   "links": [{"agent": "a1", "point": "p-find", "recorded": True, "time": T % 9}, {"agent": "a1", "point": "p-quiet", "recorded": False, "time": T % 9}]}}


def capability(cap):
    if MODE["map"] and cap in NAV:
        return NAV[cap]
    if cap == "findings" and MODE["levels"]:        # as the server gives them: the worst first
        return [{"id": "f-" + level, "rule": "rule-" + level, "level": level, "title": "t", "location": "/x", "agent": "a1", "time": T % 9, **({"raw": raw} if raw else {})} for level, raw in MODE["levels"]]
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
        return {"seq": 5, "reset": after == 0, "removed_conversations": [], "removed_calls": [], "conversations": CONVS if new else [], "calls": CALLS if new else [],
                "conversations_dropped": MODE["dropped"], **({"stream": MODE["stream"]} if MODE["stream"] else {})}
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
    if path == "/api/map" and MODE["map"]:
        return targets.apply(MAP, NAV["surface"]["points"], NAV["surface"]["links"], NAV["findings"], False)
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


def table(what, rows):
    """One check over (label, condition) rows; a failure names the rows that failed."""
    bad = [label for label, c in rows if not c]
    ok(not bad, what, bad)


def drive(ws, base, shots=None):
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

    def holds(sel, s):
        return wait(f"((document.querySelector({json.dumps(sel)})||{{}}).textContent||'').includes({json.dumps(s)})")

    def has(sel, s, what):
        ok(holds(sel, s), what)

    def has_all(sel, strings, what):
        table(what, [(s, holds(sel, s)) for s in strings])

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
    table("stream only: header", [(label, holds(sel, s)) for sel, s, label in (
        ("#runname", "prompt stream", "run name"), ("#status", "no run state", "status"), ("#plugin", "plugin: stream", "plugin badge"))])
    totals = [("requests summed from the stream", holds("#totals", "requests4")), ("input tokens summed", holds("#totals", "3.0k"))]
    table("stream only: totals", totals + [("no flags and no elapsed", "run flags" not in text("#totals") and "elapsed" not in text("#totals"))])
    ok(wait("document.querySelectorAll('.tree .node').length===3"), "stream only: one flat node per conversation")
    table("stream only: slots", [("wiki and findings slots hidden", not shown(".wiki") and not shown(".found")), ("lane strip", holds(".lanes", "A"))])
    table("no Grafana address: notice without a link", [("notice", holds(".grafana", "no Grafana panel set")), ("no link", js("!document.querySelector('.grafana a')"))])

    # ---- the feed
    click("[data-view=feed]")
    ok(wait("!!document.querySelector('#view-feed [data-span=s2]')"), "view switch to Feed")
    ok(js("[...document.querySelectorAll('[data-conversation]')].map(e=>e.dataset.conversation).join()") == "c1,c2,c3", "stream only: every caller, newest first")
    has("[data-conversation=c1]", "earlier turns not loaded", "earlier-turns marker")
    has("[data-span=s2]", "in flight", "a running call")
    has("[data-conversation=c2]", "demo broke", "an error is marked")
    js("document.querySelector('[data-conversation=c3]').__kept = 1")
    click("[data-span=s1]")
    has_all(".cbody", ("demo question", "demo thinking", "demo answer", "demo_tool", "demo result", "new messages"), "the expanded call shows its parts")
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
    has_all("#totals", ("elapsed", "412", "6.18M", "291.4k", "4.92M", "budget_paused"), "header totals and flags")
    ok(wait("document.querySelectorAll('.tree [data-agent]').length===3"), "tree: two agents and unmatched")
    has_all(".tree", ("Root Agent", "demo root task", "2 pending", "demo agent error", "no calls seen", "unmatched"), "tree")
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
    has_all(".found", ("demo-rule", "/demo/path", "demo finding", "demo todo", "demo surface", "tested_clean"), "findings and plan")
    has(".grafana", "panel did not load", "a refused frame shows the fallback")
    ok(js("!!document.querySelector('.grafana a[href]')"), "Grafana link")
    click("#runpick")
    has(".drop", "demo-run", "run picker")
    click("#runpick")

    # ---- drawer and hash
    ok(not shown("#drawer"), "drawer closed at first")
    click(".tree [data-agent=a1]")
    has_all("#drawer", ("Root Agent", "demo root task", "demo_skill", "demo todo", "/demo/path", "recorded", "LAST CALLS", "open in feed"), "agent drawer")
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
    has_all("#drawer", ("vulnerable", "demo evidence", "Root Agent", "demo-rule"), "endpoint drawer")
    click("#close")
    click("[data-finding=f1]")
    has("#drawer", "demo finding", "finding drawer")

    # ---- finding levels: the framework's own word, as text, and critical louder than error
    MODE["levels"] = [("critical", EVIL), ("error", "high\u202e\n risk"), ("warning", None)]
    go("#view=panels&run=r1&sel=finding%3Af-critical")
    has("#drawer .dhead .word", EVIL[:23] + "…", "levels: the card's head has the framework's word, cut at 24 characters")
    words = lambda sel: js(f"[...document.querySelectorAll('{sel}')].map(e=>e.textContent)")
    seen = lambda sel: js(f"(s=>[s.color,s.backgroundColor])(getComputedStyle(document.querySelector('{sel}')))")
    ok(words(".found .word") == [EVIL[:23] + "…", "high risk", "warning"], "levels: the panel has raw, or the level", words(".found .word"))
    ok(js("!document.querySelector('.found img, #drawer img') && !window.__pwn"), "levels: a hostile word is text")
    has(".found", "3 results · 1 critical", "levels: the count names the critical ones")
    ok(seen(".found .word.lv-critical") == ["rgb(10, 14, 13)", "rgb(255, 77, 61)"] and seen(".found .word.lv-error") == ["rgb(255, 138, 122)", "rgba(0, 0, 0, 0)"],
       "levels: critical is a filled tag in its own colour, error is not", [seen(".found .word.lv-critical"), seen(".found .word.lv-error")])
    go("#view=panels&run=r1&sel=agent%3Aa1")
    ok(wait("document.querySelectorAll('#drawer .found .word').length===3") and words("#drawer .found .word")[0] == EVIL[:23] + "…", "levels: an agent's card has them as well", words("#drawer .found .word"))
    MODE["levels"] = None
    go("#view=panels")

    navigation(ws, js, wait, text, click, has, holds, has_all, go, shots)

    # ---- pref keys per run, and a view name that is not one
    go("#view=feed&run=r1")
    click("[data-caller=tool-x]")
    ok(js("localStorage.getItem('am.feed.r1.caller')") == '"tool-x"', "pref key holds the selected run")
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
        "theme.css": """@import url("/evil.css"); [data-plugin="demo"] { --am-accent: rgb(9, 8, 7); --am-node-shape: hex; --am-lv-critical: rgb(6, 5, 4); --am-bg: url(/evil.png); --am-text: var(--x); --am-muted: inherit; --am-line: attr(title); --other: 1; color: red; } body { display: none; } [data-plugin="stream"] { --am-accent: red; }""",
        "view.js": """AM.plugin("demo", { sequence: [{ id: "two", label: "Second <img src=x>" }, { id: "one", label: "First" }], agentOrder: (a, b) => 0, nodeChips: () => ["x"],
            panels: () => [{ id: "own", title: "own panel", render: d => ({ rows: d.agents.map(a => ({ label: a.name, value: a.status })) }) }] });""", }
    go("#view=panels")
    ok(wait("getComputedStyle(document.documentElement).getPropertyValue('--am-accent').trim()==='rgb(9, 8, 7)'") and token("node-shape") == "hex" and token("lv-critical") == "rgb(6, 5, 4)", "theme: the documented tokens are set")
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
    bad_views = (
        ("a view.js that throws", (
            ("AM.plugin('demo', { surfaceLabel() { throw new Error('x'); } });", "surfaceLabel failed", "a hook that throws"),
            ("AM.plugin('demo', { nodeChips: () => [{ label: 'x', get value() { throw new Error('x'); } }] });", "nodeChips failed", "a hook result whose getter throws"),
            ("AM.plugin('demo', { get nodeChips() { throw null; } });", "view.js gave no hooks", "hooks that cannot be read"),
        )),
        ("a view.js that gives the wrong type", (
            ("AM.plugin('demo', { nodeChips: () => 7 });", "nodeChips gave", "a hook that returns nonsense"),
            ("AM.plugin('demo', { nodeLine: () => ({ text: { toString() { return 'x'; } } }) });", "nodeLine gave", "a hook that returns an object for text"),
            ("AM.plugin('demo', { panels: () => [{ id: { toString: () => 'p' }, title: 'p', render: () => 'x' }] });", "panels gave", "a panel whose id is no text"),
            ("AM.plugin('demo', JSON.parse('{\"__proto__\": {\"nodeChips\": 1}}'));", "__proto__ is not a hook", "a hook called __proto__"),
            ("AM.plugin('demo', { sequence: 4, madeUp: 1 });", "sequence is not", "hooks of the wrong kind"),
            ("AM.plugin('other', {});", "registered nothing", "a file that registers another name"),
        )),
        ("a view.js with a forbidden element", (
            ("AM.plugin('demo', { panels: () => [{ id: 'p', title: 'p', render() { const e = document.createElement('div'); e.append(document.createElement('iframe')); return e; } }] });", "panel p gave", "a panel with an element that may not be used"),
        )),
        ("a view.js that returns a promise", (
            ("AM.plugin('demo', { nodeLine: () => new Promise(() => {}) });", "nodeLine gave", "a hook that returns a promise"),
        )),
        ("a view.js that gives a part of the page", (
            ("AM.plugin('demo', { panels: () => [{ id: 'p', title: 'p', render: () => document.getElementById('rail') }] });", "panel p gave a part of the page", "a panel that gives a part of the page"),
        )),
        ("a view.js that does not parse", (
            ("AM.plugin('demo', {", "view.js did not load", "a file that does not parse"),
        )),
        ("a view.js that hangs", (
            ("AM.plugin('demo', { nodeChips: () => 7 }); await new Promise(() => {});", "view.js did not finish loading", "a file that hangs"),
        )),
    )
    for kind, files in bad_views:
        result = []
        for body, note, what in files:
            MODE["looks"] = {"view.js": body}
            go("#view=panels")
            result.append((what + ": one note", holds("#looknote", note)))
            result.append((what + ": the page works on", wait("document.querySelectorAll('.tree [data-agent]').length===3 && document.querySelectorAll('#looknote').length===1")
                           and "Root Agent" in text(".tree") and "one" in text("#rail")))
        table(kind + ": one note, and the page works on", result)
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

    # ---- the LIVE line counts model calls, not agents; a call's tools and the time they were asked for
    kept = list(CALLS), CONVS[0]["calls_dropped"]
    CALLS.extend([call("s5", "c1", 12, "started"), call("s6", "c1", 8, tool_names=["demo_tool", "second_tool", "third_tool"])])
    go("#view=target")
    has("#view-target .al-counts", "2 waiting on the model", "two calls in flight on one agent read 2")
    has("#view-target .al-counts", "2 agents, 1 running", "the framework's running agents are called agents")
    has("#view-target .al-events", "5 model calls \u00b7 1 finding", "model calls and findings are counted apart")
    CALLS.append(call("s7", "c2", 11, "started"))
    CONVS[0]["calls_dropped"] = 5
    go("#view=target")
    has("#view-target .al-counts", "3 waiting on the model", "a call with no agent is counted in flight")
    has("#view-target .al-events", "6 of 11 model calls", "dropped calls: the held count is said to be a part")
    has("#view-target .al-ticker", "demo_tool +2", "the ticker says how many more tools a call asked for")
    js("window.__s=null; import('/static/model.js').then(M=>{window.__M=M; window.__s=M.createModel(m=>{window.__m=m}); window.__s.start()})")
    ok(wait("!!window.__m?.conversations.find(c=>c.id==='c1')?.calls.some(k=>k.span==='s6')"), "a second model for the fields")
    got = js("(k=>[k.tool_names.length, k.tools_more, k.tool_time])(window.__m.conversations.find(c=>c.id==='c1').calls.find(k=>k.span==='s6'))")
    ok(got == [3, 2, T % 10], "a call with three tools: tools_more, and its tools' time is the call's end", got)
    js("window.__s?.destroy()")

    # ---- local time: the viewer's zone on the page, UTC one hover away
    ws.call("Emulation.setTimezoneOverride", timezoneId="")          # off before another zone can be set
    ws.call("Emulation.setTimezoneOverride", timezoneId="Pacific/Auckland")
    got = js("(t=>[__M.clock(t), __M.utc?.(t), __M.zone?.(t), __M.clock(''), __M.utc?.('')])('2026-01-02T03:04:05.000Z')")
    ok(bool(got) and got[:2] == ["16:04:05", "03:04:05 UTC"] and got[2] in ("NZDT", "UTC+13") and got[3:] == ["", ""], "clock is local, utc() is UTC, zone() names the zone", got)
    ws.call("Emulation.setTimezoneOverride", timezoneId="")
    ws.call("Emulation.setTimezoneOverride", timezoneId="UTC")
    CALLS[:], CONVS[0]["calls_dropped"] = kept
    ws.call("Emulation.setTimezoneOverride", timezoneId="Pacific/Auckland")
    js("localStorage.removeItem('am.feed.r1.caller')")       # an earlier check left the Feed filtered to another caller
    go("#view=feed&run=r1")
    wait("(e=>!!e&&e.textContent.startsWith('16:'))(document.querySelector('#view-feed [data-span=s1] .note'))")      # the next redraw, in the new zone
    got = js("(e=>e?[e.textContent, e.title, document.querySelector('#view-feed').textContent.match(/newest first \u00b7 (NZDT|UTC\\+13)/)?.[1]||'']:null)(document.querySelector('#view-feed [data-span=s1] .note'))")
    ok(bool(got) and got[0] in ("16:04:05", "16:04:07") and got[1] == got[0].replace("16:", "03:", 1) + " UTC" and got[2] != "", "the page prints a UTC instant 13 hours on, names the zone, and its title holds the UTC value", got or js("[location.hash, (document.querySelector('#view-feed')||{}).textContent?.slice(0,160)]"))
    ws.call("Emulation.setTimezoneOverride", timezoneId="")
    ws.call("Emulation.setTimezoneOverride", timezoneId="UTC")

    # ---- whose traffic: the run shown only; what is unplaced, only inside its time
    kept = list(CALLS), list(CONVS)
    away = conv("c4", None, "tool-x")
    away.update(first_start="2026-01-01T00:00:00.000Z", last_start="2026-01-01T00:00:01.000Z")
    CONVS.append(away)
    CALLS.append(call("s8", "c4", 4))
    MODE.update(two=True, dropped=2)
    js("localStorage.removeItem('am.feed.r2.caller')")
    go("#view=feed&run=r2")
    has("#runname", "second-task", "a second task with the same agent ids")
    ok(wait("!!document.querySelector('#view-feed [data-conversation=c2]')") and js("!document.querySelector('[data-conversation=c1]') && !document.querySelector('[data-conversation=c4]')"),
       "the second task shows none of the first's calls, nor an unplaced conversation from before it")
    go("#view=target&run=r2")
    has("#view-target .al-counts", "1 unmatched", "the unplaced conversation outside the window is counted")
    has("#view-target .al-counts", "2 conversations not held", "dropped conversations are said")
    has("#view-target .al-events", "1 model call", "tokens and calls of the first task are left out")
    CALLS[:], CONVS[:] = kept
    MODE.update(two=False, dropped=0)

    # ---- totals are over all calls, held or not; a returned tool call
    first = dict(CONVS[0])
    CONVS[0].update(total_input_tokens=41200000, total_output_tokens=163000, total_cache_read_tokens=5, total_errors=6, calls_dropped=112, returned=True)
    js("localStorage.removeItem('am.feed.r1.caller')")
    go("#view=feed&run=r1")
    for want in ("114 calls", "in 41.20M", "out 163.0k", "6 errors", "112 earlier calls not held", "returned"):
        has("[data-conversation=c1] .ghead", want, "conversation head: " + want)
    go("#view=target&run=r1&sel=agent%3Aa1")
    has("#drawer .facts", "in 41.20M \u00b7 out 163.0k", "an agent's tokens are the totals")
    has("#view-target .al-ticker", "[<-]", "a returned call in the ticker")
    CONVS[0] = first

    # ---- stream health
    good = {"state": "ok", "readable": True, "last_line_age_s": 3, "bad_lines": 0}
    for why, bad in (("no folder", {"state": "folder not found"}), ("unreadable", {"readable": False}), ("quiet too long", {"last_line_age_s": 252})):
        MODE["stream"] = {**good, "last_line_age_s": 252, **bad}
        go("#view=target&run=r1")
        has("#view-target .al-live", "STREAM LOST", "stream lost: " + why)
        has("#view-target .al-last", "last line 4m 12s ago", "stream lost, the age: " + why)
        has("#live", "stream lost", "stream lost at the top: " + why)
        MODE["stream"] = {**good, "bad_lines": 3}
        ok(wait("document.querySelector('#view-target .al-live')?.textContent==='LIVE' && !document.querySelector('.al-head.lost, #head.lost')"), "back to LIVE: " + why,
           js("[document.querySelector('#view-target .al-live')?.textContent, document.querySelector('#live')?.textContent, window.__errs.join()]"))
    ok(js("document.querySelector('#view-target .al-live').title") == "3 bad lines skipped", "bad lines are counted in the title")
    MODE["stream"] = None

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


def navigation(ws, js, wait, text, click, has, holds, has_all, go, shots):
    """The card's own navigation: steps, order, keys, hash, theme."""
    MODE["map"] = True
    enc = lambda s: s.replace(":", "%3A")
    at = lambda: js("[(document.querySelector('.nav [data-nav=position] b')||{}).textContent||'', (document.querySelector('.track [aria-current]')||{dataset:{}}).dataset.step||'', "
                    "(new URLSearchParams(location.hash.slice(1))).get('sel')||''].join(' | ')")

    def at_step(want):
        end = time.time() + 5
        while at() != want and time.time() < end:
            time.sleep(0.05)
        return at() == want

    def on(want, what):
        ok(at_step(want), what, at())

    def key(k, code=None):
        for t in ("keyDown", "keyUp"):
            ws.call("Input.dispatchKeyEvent", type=t, key=k, code=code or k, **({"text": k} if len(k) == 1 and t == "keyDown" else {}))

    def shot(name):
        if shots:
            os.makedirs(shots, exist_ok=True)
            time.sleep(0.4)
            with open(os.path.join(shots, name), "wb") as f:
                f.write(base64.b64decode(ws.call("Page.captureScreenshot", format="png")["data"]))

    def listed(sel):
        go("#view=panels&sel=" + enc(sel))
        wait("!document.querySelector('#drawer').hidden && !!document.querySelector('.track')")
        return js("[...document.querySelectorAll('.track button')].map(e=>e.dataset.step).join()")

    full = "endpoint,vuln,evidence,layer:shell,layer:inner,asset:session,asset:db,agent,calls"
    steps, lit = [], []
    for sel, where in (("endpoint:p-find", "endpoint"), ("finding:f-find", "vuln"), ("asset:session", "asset:session"), ("asset:db", "asset:db"), ("agent:a1", "agent"), ("layer:inner", "layer:inner")):
        got = listed(sel)
        steps.append((f"{sel}  got: {got}", got == full))
        pos = {"asset:session": "1 of 1", "asset:db": "1 of 2", "agent:a1": "1 of 2"}.get(sel, "1 of 3")
        found = at_step(f"{pos} | {where} | {sel}")
        lit.append((f"{sel}  got: {at()}", found))
    table("steps of each kind of selection", steps)
    table("each selection: its step is lit, and the hash comes back unchanged", lit)
    ok(listed("finding:f-boss") == "endpoint,vuln,evidence,layer:shell,layer:inner,agent", "steps of another finding: no asset, and no calls of an agent that made none", listed("finding:f-boss"))

    # what each step shows, and that nothing moves
    listed("endpoint:p-find")
    spot = "JSON.stringify(['prev','next','back','forward'].map(k=>{const r=document.querySelector(`[data-nav=${k}]`).getBoundingClientRect();return [r.x,r.y,r.width,r.height].map(Math.round)}))"
    time.sleep(0.4)         # the card has slid in
    first, walk = js(spot), []
    for n, line in enumerate(("The way in", "demo what", "demo how", "demo reaches", "demo reaches", "demo reaches", "demo reaches", "The agent that got in", "The requests")):
        fits = wait(f"document.querySelector('.track [data-key=step-{n}]').getAttribute('aria-current')==='step'", 5) and line in text("#drawer .learn")
        row = [(f"the line that fits: {line}  got: {text('#drawer .learn')}", fits), (f"the buttons stay where they are  got: {js(spot)}", js(spot) == first)]
        walk.append(at().split(" | ")[2])
        if n == 2:
            row.append(("the evidence is lit and in sight", js("(()=>{const a=document.querySelector('[data-part=evidence].lit').getBoundingClientRect(),d=document.querySelector('#drawer').getBoundingClientRect();return a.top>=d.top&&a.top<d.bottom})()")))
            shot("breach-card-mid-steps.png")
        table(f"step {n + 1}", row)
        if n < 8:
            click("[data-nav=forward]")
    ok(walk == ["endpoint:p-find", "finding:f-find", "endpoint:p-find", "layer:shell", "layer:inner", "asset:session", "asset:db", "agent:a1", "agent:a1"], "each step selects what it shows", walk)
    ok(js("document.querySelector('[data-nav=forward]').getAttribute('aria-disabled')==='true' && document.querySelector('#drawer').scrollWidth<=document.querySelector('#drawer').clientWidth"), "the last step: no further, and nothing runs over")
    ok(js("!window.__pwn && !document.querySelector('#drawer img')"), "card markup stays text")

    # the order found, on every kind of card
    listed("finding:f-find")
    has(".nav", "Demo query flaw", "the exploit is named")
    ok(js("document.querySelector('[data-nav=prev]').getAttribute('aria-disabled')") == "true", "nothing before the first")
    click("[data-nav=next]")
    on("2 of 3 | vuln | finding:f-notes", "next: by time found, on the same step")
    ok("another visitor's browser" in text("#drawer .learn"), "no text in the map: the general line of the class", text("#drawer .learn"))
    click("[data-nav=next]")
    on("3 of 3 | vuln | finding:f-boss", "next: the last one found")
    has("#drawer .learn", "demo class line", "the map's own line of a class")
    click("[data-nav=prev]")
    on("2 of 3 | vuln | finding:f-notes", "previous")
    listed("asset:db")
    click("[data-nav=next]")
    on("2 of 2 | asset:db | asset:db", "an asset's card stays and moves over its breaches")
    ok(js("document.querySelector('.breach.on').dataset.breach") == "f:f-notes", "and marks the breach it is on")
    listed("agent:a1")
    click("[data-nav=next]")
    on("2 of 2 | agent | agent:a1", "an agent's card stays and moves over its findings")
    click("[data-nav=back]")
    on("1 of 2 | asset:db | asset:db".replace("1 of", "2 of"), "a step back stays on that exploit")

    # the cards of an asset and a layer, and the ways into them
    listed("asset:session")
    has_all("#drawer", ("sessions", "session · in inside", "reached", "/find", "Demo query flaw", "saw find " + EVIL, "Root Agent", "every known way here was found"), "asset card")
    shot("asset-card.png")
    go("#view=panels&sel=asset%3Adisk")
    quiet = [(s, holds("#drawer", s)) for s in ("not reached", "no breach yet", "Demo disk flaw", "/quiet")]
    table("asset nothing reached", quiet + [("no navigation", js("!document.querySelector('.nav')"))])
    listed("layer:inner")
    has_all("#drawer", ("INSIDE · 2 of 3 reached", "3 breaches", "Demo disk flaw", "Child Agent"), "layer card")
    ways = []
    for start, sel, want, what in ((None, "[data-go='asset:session']", "1 of 1 | asset:session | asset:session", "an asset in the layer opens"),
                                   ("endpoint:p-notes", ".rung [data-go='asset:db']", "2 of 2 | asset:db | asset:db", "an asset on the ladder opens, still on the same exploit"),
                                   ("endpoint:p-find", ".rung [data-go='layer:inner']", "1 of 3 | layer:inner | layer:inner", "a layer on the ladder opens")):
        if start:
            listed(start)
        click(sel)
        found = at_step(want)
        ways.append((f"{what}  got: {at()}", found))
    table("the ways into an asset and a layer", ways)

    # keys
    listed("endpoint:p-find")
    key("ArrowRight")
    on("1 of 3 | vuln | finding:f-find", "right arrow: a step on")
    key("ArrowLeft")
    on("1 of 3 | endpoint | endpoint:p-find", "left arrow: a step back")
    key("ArrowLeft")
    on("1 of 3 | endpoint | endpoint:p-find", "left arrow at the first step: nothing")
    key("]", "BracketRight")
    on("2 of 3 | endpoint | endpoint:p-notes", "]: the next exploit")
    key("[", "BracketLeft")
    on("1 of 3 | endpoint | endpoint:p-find", "[: the one before")
    js("(()=>{const i=document.createElement('input');i.id='field';document.body.prepend(i);i.focus()})()")
    for k in ("ArrowRight", "]", "Escape"):
        key(k)
    time.sleep(0.3)
    on("1 of 3 | endpoint | endpoint:p-find", "keys in a field are the field's")
    js("document.querySelector('#field').remove(); document.querySelector('[data-nav=forward]').focus()")
    key("Enter")
    js("document.activeElement.click()")
    ok(wait("document.activeElement.dataset.nav==='forward'", 5), "the focus stays on the button through a step", js("document.activeElement.outerHTML.slice(0,90)"))
    key("Escape")
    ok(wait("document.querySelector('#drawer').hidden", 5) and "sel=" not in js("location.hash"), "Escape closes the card")

    # the panel lies over the view: the view keeps its width, clicks beside the panel reach it
    for v in ("panels", "feed"):
        go("#view=" + v)
        wait(f"!!document.querySelector('#view-{v}')")
        wide = "document.querySelector('#view').getBoundingClientRect().width"
        before = js(wide)
        go("#view=" + v + "&sel=endpoint%3Ap-find")
        wait("!document.querySelector('#drawer').hidden")
        ok(js(wide) == before and js("document.documentElement.hasAttribute('data-selection')"), v + ": the view is as wide with the panel open", (before, js(wide)))
        ok(wait("Math.abs(document.querySelector('#drawer').getBoundingClientRect().right-document.documentElement.clientWidth)<1", 5), v + ": the panel's right edge is the page's")
        key("Escape")
        ok(wait("document.querySelector('#drawer').hidden", 5) and js(wide) == before and not js("document.documentElement.hasAttribute('data-selection')"), v + ": Esc closes the panel")
    go("#view=panels&sel=endpoint%3Ap-find")
    wait("!document.querySelector('#drawer').hidden && !!document.querySelector('.tree [data-agent=a1]')")
    spot = js("(()=>{const e=document.querySelector('.tree [data-agent=a1]');e.scrollIntoView({block:'center'});const r=e.getBoundingClientRect();return [r.left+10,r.top+r.height/2]})()")
    for kind in ("mousePressed", "mouseReleased"):
        ws.call("Input.dispatchMouseEvent", type=kind, x=spot[0], y=spot[1], button="left", clickCount=1)
    has("#drawer", "demo root task", "a click on the uncovered part of the view still selects")
    click("#close")

    go("#view=panels&sel=endpoint%3Ap-quiet")
    has("#drawer", "/quiet", "an endpoint with no exploit: its card")
    ok(js("!document.querySelector('.track') && !document.querySelector('.nav')"), "an endpoint with no exploit: no step row")

    # a theme restyles it by tokens alone
    MODE["looks"] = {"theme.css": """[data-plugin="demo"] { --am-accent: rgb(9, 8, 7); --am-muted: rgb(70, 80, 90); }"""}
    listed("asset:db")
    css = "(s,p)=>getComputedStyle(document.querySelector(s))[p]"
    ok(wait(f"({css})('.track .past i','backgroundColor')==='rgb(9, 8, 7)'") and js(f"({css})('.track .here i','borderTopColor')") == "rgb(9, 8, 7)" and js(f"({css})('.nrow.now .what','color')") == "rgb(9, 8, 7)"
       and js(f"({css})('.track li:not(.past):not(.here) i','borderTopColor')") == "rgb(70, 80, 90)", "a theme recolours the marks and the label")
    MODE["looks"], MODE["map"] = {}, False


def main():
    shots = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv[:-1] else None
    scanned = []
    for name in sorted(os.listdir(STATIC)) + ["views/" + n for n in os.listdir(os.path.join(STATIC, "views"))]:
        p = os.path.join(STATIC, name)
        if os.path.isfile(p) and name.endswith((".js", ".html")):
            with open(p, encoding="utf-8") as f:
                scanned.append((name, not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", f.read())))
    table("no HTML from text", scanned)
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
        drive(uihelp.connect(WS, port), f"http://127.0.0.1:{srv.server_address[1]}/", shots)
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
