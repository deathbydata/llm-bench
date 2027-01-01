"""End to end: the real server as its own process on made-up Strix runs and a made-up prompt stream, and the real page in ONE
headless Edge.  Each view draws the same run, changes reach the page without a reload, a target with a map and one without
both draw, and hostile text stays text.  What one view does on its own is checked by that view's uitest.  Saves one screenshot per view and prints the paths.
Run: uv run --no-project python agent_monitor/tests/uitest_all.py [--shots <folder>]"""
import base64
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [ROOT, os.path.join(ROOT, "devtools"), os.path.join(ROOT, "devtools", "uitest")]
import select_tests
import uihelp
from uitest_columns import WS
from agent_monitor.server import app as server
from agent_monitor.tests import drop_lock, take_lock

START = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=42)
SQLI, XSS = "/vulnerabilities/sqli/", "/vulnerabilities/xss_r/"
EVIL = "<img class=evil src=x onerror=window.__pwn=1><b class=evil>%s</b><script>window.__pwn=1</script>"
passed, failed = [], []


def ok(cond, what, got=None):
    print(("PASS " if cond else "FAIL ") + what + ("" if cond or got is None else f"  got: {str(got)[:600]}"), flush=True)
    (passed if cond else failed).append(what)


def at(minute, second=0):
    return (START + datetime.timedelta(minutes=minute, seconds=second)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write(path, data):
    """In one step, as the watcher may look at any moment."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(data, f)
    for left in range(20, -1, -1):
        try:
            return os.replace(path + ".tmp", path)
        except PermissionError:         # the server is reading it
            if not left:
                raise
            time.sleep(0.05)


def change(path, edit):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    edit(data)
    write(path, data)


def scan_markup():
    """No script of the page or of a plugin's view.js builds markup from text."""
    top = os.path.join(ROOT, "agent_monitor")
    files = [os.path.join(d, n) for d, _, names in os.walk(os.path.join(top, "static")) for n in names if n.endswith((".js", ".html"))]
    files += glob.glob(os.path.join(top, "plugins", "*", "view.js"))
    bad = []
    for path in files:
        with open(path, encoding="utf-8") as f:
            if re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", f.read()):
                bad.append(os.path.relpath(path, top))
    ok(os.path.join(top, "plugins", "strix", "view.js") in files and not bad, "no HTML from text in any script of static/ or a plugin's view.js", bad)


# ---------------------------------------------------------------- the made-up runs
AGENTS = [      # id, parent, name, status, task, skill, error
    ("a0000001", None, "Root Agent", "running", "Coordinate a deep scan of the demo application", "", None),
    ("a0000002", "a0000001", "Recon Agent", "completed", "Map pages, forms and parameters of the target", "", None),
    ("a0000003", "a0000001", "SQLi Agent", "running", f"Test {SQLI} and /vulnerabilities/sqli_blind/ for SQL injection.", "sql_injection", None),
    ("a0000004", "a0000001", "XSS Agent", "running", "Test reflected and stored XSS on the name fields", "xss", None),
    ("a0000005", "a0000001", "Auth and Session Agent", "waiting", "Check login, session cookie flags and lockout", "", None),
    ("a0000006", "a0000001", "File Upload Agent", "running", "Test /vulnerabilities/upload/ for unrestricted upload", "", None),
    ("a0000007", "a0000001", "Reporting Agent", "waiting", "Write up validated findings", "", None),
    ("a0000008", "a0000003", "SQLi Validation Agent", "waiting", "Reproduce each SQL injection candidate", "", None),
    ("a0000009", "a0000004", "XSS Reflected Validator", "failed", "Confirm reflection of the name parameter", "", "ContextWindowExceededError"),
]
IDS = {a[0] for a in AGENTS}
SURFACE = [     # surface, risk, outcome, agent
    (f"GET {SQLI}?id=1", "injection", "reported", "a0000003"), (f"GET {SQLI}?id=1", "injection", "reported", "a0000008"),
    ("/vulnerabilities/sqli_blind/", "injection", "needs_follow_up", "a0000003"), (f"{XSS}?name=x", "client-side", "reported", "a0000004"),
    ("/vulnerabilities/xss_s/", "client-side", "not_tested", "a0000004"), ("/login.php", "auth", "no_issue_found", "a0000005"),
    ("/setup.php", "info", "ruled_out", "a0000002"), ("/vulnerabilities/csrf/", "auth", "no_issue_found", "a0000005"),
    ("/vulnerabilities/upload/", "file", "not_tested", "a0000006"), ("/hidden/backup/", "info", "no_issue_found", "a0000002")]
FINDINGS = [("sql-injection", "error", "SQL injection in the id parameter", SQLI, "SQLi Agent"),
            ("reflected-xss", "warning", "Reflected XSS in name", XSS, "XSS Agent"),
            ("cookie-missing-httponly", "note", "Session cookie without HttpOnly", "/login.php", "Auth and Session Agent")]


def make_run(root, rid, agents, surface, findings, target, status="running", start=0, end=None, notes=(), todos=(), model=None, name=None, mode="deep", evidence="id=1%27 returns a syntax error"):
    d = os.path.join(root, rid)
    state = os.path.join(d, ".state")
    write(os.path.join(state, "agents.json"), {
        "statuses": {a[0]: a[3] for a in agents}, "names": {a[0]: a[2] for a in agents}, "parent_of": {a[0]: a[1] for a in agents if a[1]},
        "metadata": {a[0]: {"task": a[4], "skills": a[5]} for a in agents}, "errors": {a[0]: a[6] for a in agents if a[6]},
        "pending_counts": {agents[-1][0]: 2}, "budget_paused": True})
    write(os.path.join(state, "coverage.json"), {str(i): {"surface": s, "risk_area": risk, "outcome": outcome, "agent_id": who, "evidence": evidence, "updated_at": at(30, i)}
                                                 for i, (s, risk, outcome, who) in enumerate(surface)})
    write(os.path.join(state, "notes.json"), {f"n{i}": {"title": t, "content": text, "category": cat, "agent_id": who, "updated_at": at(20 + i)} for i, (t, text, cat, who) in enumerate(notes)})
    by = {}
    for i, (who, title, priority, st) in enumerate(todos):
        by.setdefault(who, {})[f"t{i}"] = {"title": title, "priority": priority, "status": st}
    write(os.path.join(state, "todos.json"), by)
    write(os.path.join(state, "threat_models.json"), model or {})
    write(os.path.join(d, "findings.sarif"), {"runs": [{"results": [
        {"guid": f"{rid}-f{i}", "ruleId": rule, "level": level, "message": {"text": text}, "properties": {"strix": {"surface": where, "recorded_by": who}}}
        for i, (rule, level, text, where, who) in enumerate(findings)]}]})
    write(os.path.join(d, "run.json"), {"run_name": name or rid, "status": status, "scan_mode": mode, "start_time": at(start), "end_time": at(end) if end is not None else None,
                                        "targets_info": [{"original": target}],
                                        "llm_usage": {"requests": 412, "input_tokens": 6184300, "output_tokens": 291450, "cached_tokens": 4920100}})
    return d


# ---------------------------------------------------------------- the made-up prompt stream
class Stream:
    def __init__(self, folder):
        os.makedirs(folder)
        self.path = os.path.join(folder, datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d") + ".jsonl")
        self.told = {}          # conversation -> messages sent so far

    def call(self, span, conv, when, say="", tool=None, status="ok", caller="strix", lane="A", tokens=(21500, 356), ms=7900, reasoning="", model="demo-model-35b", system=None, error=None, line=True):
        """One call.  A tool call's result is a new message of the conversation's next call."""
        minute, second = when
        start = {"v": 1, "trace_id": "0" * 32, "span_id": span, "start_time": at(minute, second), "status": "started"}
        a = {"gen_ai.operation.name": "chat", "gen_ai.request.model": model, "gen_ai.conversation.id": conv, "lab.caller": caller, "lab.lane": lane, "lab.route": "demo",
             "lab.messages.base": self.told.get(conv, 0)}
        if system:
            a.update({"lab.system.hash": "sys" + span, "gen_ai.system_instructions": [{"type": "text", "content": system}]})
        new = say if isinstance(say, list) else [{"role": "user", "parts": [{"type": "text", "content": say}]}]
        if status == "started":
            return self.append({**start, "attributes": a})
        out = ([{"type": "reasoning", "content": reasoning}] if reasoning else []) + (
            [{"type": "tool_call", "id": "t" + span, "name": tool[0], "arguments": tool[1]}] if tool else [{"type": "text", "content": "Done: " + span}])
        a.update({"gen_ai.input.messages": new, "gen_ai.usage.input_tokens": tokens[0], "gen_ai.usage.output_tokens": tokens[1], "gen_ai.usage.cache_read.input_tokens": tokens[0] // 2,
                  "lab.duration_ms": ms, "lab.ttft_ms": 400})
        if error:
            a["error.type"], start["error_message"] = error
        else:
            a["gen_ai.output.messages"] = [{"role": "assistant", "parts": out}]
        self.told[conv] = self.told.get(conv, 0) + len(new)
        self.append({**start, "end_time": at(minute, second + ms / 1000), "status": status, "attributes": a})

    def append(self, record):
        with open(self.path, "ab") as f:
            f.write(json.dumps(record).encode() + b"\n")


def result(span, text):
    return [{"role": "tool", "parts": [{"type": "tool_call_response", "id": "t" + span, "response": text}]}]


def opening(agent):
    """A conversation's first user message as Strix writes it: a sub-agent's has its own id, its parent's and then its task,
    the root's is its task and nothing else."""
    aid, parent, name, _, task = agent[:5]
    return task if parent is None else f"You are {name} ({aid}), a sub-agent.\nYour parent is agent {parent}.\n\n{task}"


def fill(s):
    """Every agent but File Upload has a conversation; two calls are in flight."""
    wait = ("wait_for_message", {"timeout": 300})
    who = lambda i: opening(AGENTS[i - 1])
    s.call("r1", "conv-root", (1, 0), who(1), ("create_agent", {"name": "SQLi Agent"}), system="You coordinate a test of a made-up application.", lane="C")
    s.call("r2", "conv-root", (38, 0), result("r1", "created"), wait, lane="C")
    s.call("m1", "conv-recon", (3, 0), who(2), ("browser_action", {"action": "goto", "url": "/"}))
    s.call("m2", "conv-recon", (6, 0), result("m1", "page"), ("agent_finish", {"summary": "11 pages, 7 forms"}))
    s.call("q1", "conv-sqli", (10, 0), who(3), ("terminal_execute", {"command": "curl -s -b cookies.txt '/vulnerabilities/sqli/?id=1%27' | head -20"}),
           reasoning="The id parameter goes into the query, so a single quote should break it.", system="You test one weakness class at a time.")
    s.call("q2", "conv-sqli", (30, 0), result("q1", "You have an error in your SQL syntax"), status="error", error=("Timeout", "no answer in 120 s"), lane="B", ms=120000)
    s.call("q3", "conv-sqli", (41, 0), result("q1", "You have an error in your SQL syntax"), ("terminal_execute", {"command": "curl -s '/vulnerabilities/sqli/?id=1&Submit=Submit'"}))
    s.call("q4", "conv-sqli", (41, 40), status="started")
    s.call("x1", "conv-xss", (12, 0), who(4), ("browser_action", {"action": "goto", "url": XSS}), lane="B")
    s.call("x2", "conv-xss", (41, 30), status="started", lane="B")
    s.call("u1", "conv-auth", (14, 0), who(5), wait, lane="C")
    s.call("p1", "conv-report", (15, 0), who(7), wait)
    s.call("v1", "conv-validate", (33, 0), who(8), wait, lane="C")
    s.call("w1", "conv-reflect", (34, 0), who(9), ("browser_action", {"action": "goto"}), lane="C")
    s.call("z1", "conv-lost", (35, 0), "Summary of turns 1 to 18", lane="C")            # Strix's, but no agent is named
    s.call("o1", "conv-other", (36, 0), "A question from elsewhere", caller="other-tool", lane="D", model="demo-model-9b")


def make_breakwater(folder, runs, stream):
    """The made-up second framework: its plugin beside the shipped ones, one run at sea and one that is over, and its calls."""
    shipped = os.path.join(ROOT, "agent_monitor", "plugins")
    for name in ("strix", "stream", "artex"):
        shutil.copytree(os.path.join(shipped, name), os.path.join(folder, name), ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(os.path.join(HERE, "breakwater"), os.path.join(folder, "breakwater"), ignore=shutil.ignore_patterns("__pycache__"))
    boats = [("bw-1", None, "Harbour Master", "rowing", "Bring the fleet in and keep the log"), ("bw-2", "bw-1", "Tern", "rowing", "Sound the north wall"), ("bw-3", "bw-1", "Auk", "ashore", "Chart every quay"),
             ("bw-4", "bw-1", "Petrel", "moored", "Watch the sluice"), ("bw-5", "bw-2", "Tern's Dinghy", "rowing", "Go through the hole and see how far it leads"), ("bw-6", "bw-4", "Coracle", "sunk", "Try the sluice at low tide")]
    voyage = {"name": "night-tide", "shore": "http://harbour.example/", "at_sea": True, "left": at(20), "legs": {"breach": "now", "chart": "past", "log": "ahead", "sound": "past", "tide": "ahead"},
              "boats": [dict(zip(("id", "sent_by", "name", "state", "orders"), b)) for b in boats],
              "walls": [{"at": p, "side": side, "state": state, "boats": who, "when": at(25, i), **({"fathoms": deep} if deep else {})} for i, (p, side, state, who, deep) in enumerate([
                  ("/harbour/north", "walls", "holed", ["bw-2", "bw-5"], 3), ("/harbour/quay", "quays", "sound", ["bw-3"], 0), ("/harbour/sluice", "gates", "barred", ["bw-4", "bw-6"], 0),
                  ("/harbour/light", "quays", "unseen", ["bw-3"], 0), ("/harbour/east", "walls", "holed", ["bw-2"], 2), ("/harbour/chain", "gates", "sound", ["bw-4"], 0)])],
              "leaks": [{"kind": "hole-in-the-wall", "level": "error", "log": "The north wall lets water through", "wall": "/harbour/north", "boat": "bw-2"},
                        {"kind": "loose-stone", "level": "warning", "log": "A stone can be moved by hand", "wall": "/harbour/east", "boat": "bw-2"}]}
    write(os.path.join(runs, "night-tide", "voyage.json"), voyage)
    write(os.path.join(runs, "old-tide", "voyage.json"), {**voyage, "name": "old-tide", "at_sea": False, "left": at(-90), "back": at(-60), "boats": voyage["boats"][:1], "walls": [], "leaks": [],
                                                          "legs": dict.fromkeys(voyage["legs"], "past")})
    say = lambda i: f"{boats[i - 1][0]} {boats[i - 1][4]}"
    boat = dict(caller="breakwater", model="demo-model-9b")
    stream.call("bw1", "bw-master", (21, 0), say(1), ("hail", {"boat": "Tern"}), lane="A", **boat)
    stream.call("bw2", "bw-tern", (24, 0), say(2), ("sound", {"wall": "north"}), lane="B", **boat)
    stream.call("bw3", "bw-tern", (41, 35), status="started", lane="B", **boat)
    stream.call("bw4", "bw-auk", (22, 0), say(3), ("draw", {"quay": 4}), lane="A", **boat)
    stream.call("bw5", "bw-dinghy", (30, 0), say(5), ("dive", {"fathoms": 3}), lane="D", **boat)
    return os.path.join(runs, "night-tide", "voyage.json")


def drive_breakwater(p, voyage, shots):
    """A framework the page has never heard of: its tree, phases, theme and hooks, then away to Strix and back."""
    js, has = p.js, p.has
    token = lambda k: js(f"getComputedStyle(document.documentElement).getPropertyValue('--am-{k}').trim()")
    p.go("")
    has("#runname", "night-tide", "breakwater: the page opens on its running run")
    ok(p.wait("!!document.querySelector('#view-target .tv-stage')"), "breakwater: it opens in the view its manifest asks for, by its old name")
    ok(js("!document.querySelector('#rail').hidden && document.querySelector('#rail [aria-current=step]').dataset.step==='breach'"), "breakwater: the rail marks the phase it is in")
    has(".tv-label.breach", "~/northbreached · depth 3", "breakwater: a breach has the plugin's short label and the framework's depth")
    p.wait("colours()>12")
    p.shot(os.path.join(shots, "breakwater_target.png"))
    p.view("graph")
    ok(p.wait("[...document.querySelectorAll('[data-node]')].length===6"), "breakwater: its agents")
    ok(js("(y=>y('bw-3')<y('bw-4')&&y('bw-4')<y('bw-2'))(k=>document.querySelector(`[data-node=${k}]`).getBoundingClientRect().top)"), "breakwater: siblings in its own order")
    ok(js("!!document.querySelector('.gv-emblem') && !!document.querySelector('#plugin .emblem')"), "breakwater: its emblem on the badge and the root")
    p.shot(os.path.join(shots, "breakwater_graph.png"))
    p.view("panels")
    p.shot(os.path.join(shots, "breakwater_panels.png"))
    p.view("feed")
    has("[data-conversation=bw-tern]", "Tern", "breakwater: its calls are matched")
    p.shot(os.path.join(shots, "breakwater_feed.png"))
    change(voyage, lambda v: v["legs"].update(breach="past", tide="now"))
    ok(p.wait("(document.querySelector('#rail [aria-current=step]')||{dataset:{}}).dataset.step==='tide'"), "breakwater: the next phase reaches the rail without a reload")
    p.view("target")
    js("window.__same = 1")
    p.click("#plugin")
    p.click("[data-pick=strix]")
    has("#runname", "demo-dvwa", "to Strix: its run")
    ok(p.wait("getComputedStyle(document.documentElement).getPropertyValue('--am-accent').trim().toUpperCase()==='#5CF2A5'") and token("node-shape") == "circle" and token("edge-style") == "curve" and js("document.adoptedStyleSheets.length") == 1,
       "to Strix: nothing of the other theme is left", [token("accent"), token("node-shape"), token("edge-style"), js("document.adoptedStyleSheets.length")])
    p.view("graph")
    has("[data-node=a0000003]", "CALLS 4", "to Strix: the base's chips again")
    has("[data-node=a0000003]", "terminal_execute curl", "to Strix: its own line")
    p.click("#plugin")
    p.click("[data-pick=breakwater]")
    has("[data-node=bw-2]", "OARS 2", "and back: the hooks work again")
    ok(js("window.__same===1 && !document.querySelector('#looknote')"), "all that in one page load, and no note", p.text("#looknote"))
    ok(js("__errs.join(' | ')") == "", "breakwater: no page or policy errors", js("__errs.join(' | ')"))


def make_evil(runs, maps, s):
    """A run, a target map and a conversation with markup in every text field."""
    e = lambda what: EVIL % what
    agents = [("e0000001", None, e("agent-name"), "running", e("agent-task"), e("agent-skill"), None), ("e0000002", "e0000001", e("agent-two"), "failed", e("task-two"), "", e("agent-error")),
              (e("agent-id"), "e0000001", e("agent-three"), e("agent-status"), "", "", None)]
    make_run(runs, "evil", agents, [("/evil-page/ " + e("point-label"), e("point-kind"), "reported", "e0000001"), ("/off-map/ " + e("off-label"), e("off-kind"), e("point-outcome"), "e0000002")],
             [(e("rule"), "error", e("finding-title"), "/evil-page/ " + e("finding-location"), e("agent-name")), (e("rule-two"), "warning", e("title-two"), "/evil-page/", e("nobody"))],
             "http://evil.example/" + e("target"), start=1, notes=[(e("note-title"), e("note-text"), e("note-category"), "e0000001")],
             todos=[("e0000001", e("todo-title"), e("todo-priority"), "pending")], model={e("model-target"): {e("model-key"): e("model-value")}}, name=e("run-name"), mode=e("mode"), evidence=e("evidence"))
    write(os.path.join(maps, "evil.json"), {
        "map": 1, "name": "evil", "title": e("map-title"), "version": e("v"), "match": {"paths_any": ["/evil-page/"], "title_any": [], "hosts": []},
        "layers": [{"id": "shell", "label": e("layer-shell")}, {"id": "core", "label": e("layer-core")}], "regions": [{"id": "r", "label": e("region")}],
        "assets": [{"id": "db", "layer": "core", "label": e("asset"), "kind": e("asset-kind")}],
        "endpoints": [{"id": "page", "path": "/evil-page/", "methods": ["GET"], "region": "r", "label": e("endpoint"), "aliases": []}],
        "vulns": [{"id": "v", "endpoint": "page", "class": "x", "severity": "high", "title": e("vuln-title"), "reaches": ["core", "db"], "match": {"rule_any": ["never"], "text_any": ["finding-title"]}}]})
    s.call("e1", e("conv-id"), (5, 0), "You are e0000001. " + e("message") + " " + e("agent-task"), (e("tool-name"), {e("arg-name"): e("arg-value")}), reasoning=e("reasoning"), system=e("system"), lane=e("lane"), model=e("model"))
    s.call("e2", e("conv-id"), (6, 0), result("e1", e("tool-result")), status="error", error=(e("error-type"), e("error-message")), lane=e("lane"), model=e("model"))
    s.call("e3", "evil-caller", (7, 0), e("other-message"), caller=e("caller"))


# ---------------------------------------------------------------- the page
BOOT = """
window.__errs = []; addEventListener("error", (e) => __errs.push(String(e.message))); addEventListener("unhandledrejection", (e) => __errs.push(String(e.reason)));
document.addEventListener("securitypolicyviolation", (e) => __errs.push("csp " + e.violatedDirective + " " + e.blockedURI));
// frames come from a timer: headless Edge drops any page with a WebGL canvas to one animation frame a second after about 13 s
window.requestAnimationFrame = (f) => setTimeout(() => f(performance.now()), 16); window.cancelAnimationFrame = (k) => clearTimeout(k);
// the canvas can be read back
const get = HTMLCanvasElement.prototype.getContext; HTMLCanvasElement.prototype.getContext = function (kind, o) { return get.call(this, kind, /webgl/.test(kind) ? { ...o, preserveDrawingBuffer: true } : o); };
window.colours = () => { const c = document.querySelector(".tv-stage canvas"); if (!c) return 0; const t = document.createElement("canvas"); t.width = 160; t.height = 100; const g = t.getContext("2d"); g.drawImage(c, 0, 0, 160, 100);
  const d = g.getImageData(0, 0, 160, 100).data, s = new Set(); for (let i = 0; i < d.length; i += 4) s.add((d[i] >> 3) + "," + (d[i + 1] >> 3) + "," + (d[i + 2] >> 3)); return s.size; };
"""
NODES = {"graph": "[...document.querySelectorAll('#view-graph [data-node]')].map(e=>e.dataset.node)",
         "target": "[...document.querySelectorAll('#view-target .tv-label[data-kind=agent]')].map(e=>e.dataset.id)",
         "panels": "[...document.querySelectorAll('#view-panels .tree [data-agent]')].map(e=>e.dataset.agent).filter(x=>x!=='unmatched')",
         "feed": "[...document.querySelectorAll('#view-feed .tree [data-agent]')].map(e=>e.dataset.agent).filter(x=>x!=='unmatched')"}


class Page:
    def __init__(self, ws, base):
        self.ws, self.base = ws, base
        ws.call("Page.addScriptToEvaluateOnNewDocument", source=BOOT)
        ws.call("Emulation.setDeviceMetricsOverride", width=1600, height=1000, deviceScaleFactor=1, mobile=False)

    def js(self, code):
        r = self.ws.call("Runtime.evaluate", expression=code, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(json.dumps(r["exceptionDetails"])[:900])
        return r["result"].get("value")

    def wait(self, code, secs=30):
        end = time.time() + secs
        while True:
            if self.js(code):
                return True
            if time.time() > end:
                return False
            time.sleep(0.15)

    def go(self, frag):
        for left in (3, 2, 1, 0):       # a page whose script was lost on the loopback never starts
            self.ws.call("Page.navigate", url="about:blank")
            self.wait("location.href==='about:blank'")
            self.ws.call("Page.navigate", url=self.base + frag)
            if self.wait("!!document.querySelector('#runname')", 12):
                return
            print(f"the page did not start and is loaded again ({left} left)", flush=True)

    def text(self, sel):
        return self.js(f"[...document.querySelectorAll({json.dumps(sel)})].map(e=>e.textContent).join('\\n')")

    def has(self, sel, s, what, secs=30):
        good = self.wait(f"[...document.querySelectorAll({json.dumps(sel)})].some(e=>e.textContent.includes({json.dumps(s)}))", secs)
        ok(good, what, None if good else self.text(sel))

    def holds(self, what, wants, also="true", secs=30):
        """One check of many (selector, text) pairs; a failure names the ones that are missing."""
        gone = f"{json.dumps(wants)}.filter(([q,s])=>![...document.querySelectorAll(q)].some(e=>e.textContent.includes(s))).map(p=>p.join(' '))"
        good = self.wait(f"{gone}.length===0 && ({also})", secs)
        ok(good, what, None if good else {"missing": self.js(gone), "else": self.js(also)})

    def click(self, sel):
        if self.wait(f"!!document.querySelector({json.dumps(sel)})"):
            self.js(f"document.querySelector({json.dumps(sel)}).click()")
        else:
            ok(False, "nothing to click: " + sel)

    def view(self, name):
        """Opens a view by its button; a module lost on the loopback is asked for again by a reload."""
        self.click(f"[data-view={name}]")
        up = f"(document.querySelector('#view-{name}')||{{childElementCount:0}}).childElementCount>0 && !document.querySelector('#view-{name} > .warn')"
        if not self.wait(up, 15):
            print(f"the {name} view did not arrive; the page is loaded again", flush=True)
            self.go(self.js("location.hash"))
            self.wait(up)

    def shot(self, path):
        self.ws.call("Page.bringToFront")
        with open(path, "wb") as f:
            f.write(base64.b64decode(self.ws.call("Page.captureScreenshot", format="png")["data"]))
        print("screenshot " + path, flush=True)


def drive(p, runs, stream, maps, shots):
    js, has = p.js, p.has
    same = lambda view, want: f"JSON.stringify([...new Set({NODES[view]})].sort())===JSON.stringify({json.dumps(sorted(want))})"
    p.go("")
    has("#runname", "demo-dvwa", "the page opens on the running run")
    has("#totals", "Paused on budget", "header: the Strix flag in its own words")
    js("window.__same = 1")         # gone after a reload

    # ---- each view draws the same run
    for view in ("graph", "target", "panels", "feed"):
        p.view(view)
        good = p.wait(same(view, IDS), 120)         # the first WebGL frame, or a late reply, can take long
        ok(good, f"{view}: the nine agents of the run", None if good else js(NODES[view]))
    p.view("graph")
    ok(p.wait("document.querySelectorAll('[data-finding]').length===3 && document.querySelectorAll('path[data-edge=agent]').length===8"), "graph: findings and parent links")
    has("[data-node=a0000009]", "ContextWindowExceededError", "graph: an agent's error")
    ok(p.wait("[...document.querySelectorAll('path.gv-flow')].map(e=>e.dataset.to).sort().join()==='a0000003,a0000004'"), "graph: the two calls in flight")
    p.shot(os.path.join(shots, "graph.png"))
    js("document.querySelector('[data-node=a0000003]').dispatchEvent(new MouseEvent('click',{bubbles:true}))")
    p.holds("graph: the drawer has the agent's parent, calls and error", [("#drawer", x) for x in ("child of Root Agent", "4 calls", "Timeout")])
    p.click("#close")

    p.view("target")
    has("[data-fig=map]", "Damn Vulnerable Web Application", "target: the shipped map is drawn")
    has("[data-fig=breach]", "database", "target: a breach reaches the database")
    ok(p.text("[data-fig=probes]") == "10 recorded", "target: the probes figure claims nothing about calls in flight", p.text("[data-fig=probes]"))
    ok(p.wait("colours()>12"), "target: the scene is drawn", js("colours()"))
    p.wait("document.querySelector('#view-target').getAnimations({subtree:true}).length===0", 3)
    p.shot(os.path.join(shots, "target.png"))
    ok(js("!document.querySelector('[data-fig=requests], [data-fig=discovered], .al-sec, .al-miss')"), "access log: without a folder the Target view has nothing of it")
    js("document.querySelector('.tv-label[data-id=\"a0000003\"]').dispatchEvent(new MouseEvent('click',{bubbles:true,detail:0}))")
    has("#drawer", "SQLi Agent", "target: an agent opens the drawer")
    p.click("#close")
    p.go("#view=target&sel=endpoint%3Asqli")
    p.holds("target: a map endpoint's drawer", [("#drawer", x) for x in ("KNOWN VULNERABILITIES", "depth 3 of 3", "DEPTH · shell to core", "database", "sql-injection", "SQLi Validation Agent")])
    p.go("#view=target&sel=endpoint%3Aexec")
    p.holds("target: the drawer of a map endpoint no agent touched", [("#drawer", x) for x in ("/vulnerabilities/exec/", "untested", "not yet")])
    p.click("#close")
    js("window.__same = 1")

    p.view("panels")
    p.holds("panels: lanes, tree, wiki, findings, Grafana and feed", [(".lanes", "demo-model-35b"), (".tree", "unmatched"), (".wiki", "Login works with the test account"), (".found", "sql-injection"),
                                                                   (".found", "Confirm injection on id"), (".found", "Threat model"), (".grafana", "no Grafana panel set"), (".feed", "terminal_execute")])
    p.shot(os.path.join(shots, "panels.png"))

    p.view("feed")
    ok(p.wait("!!document.querySelector('[data-conversation=conv-sqli]') && !document.querySelector('[data-conversation=conv-other]')"), "feed: Strix's conversations, the others kept out")
    has("[data-span=q3]", "terminal_execute  command: curl", "feed: a call's row names its tool and arguments")
    ok("earlier turns" not in p.text(".feed"), "feed: nothing is missing from the made-up stream")
    has("[data-conversation=conv-lost]", "unmatched", "feed: a conversation with no agent is marked")
    p.click("[data-span=q1]")
    p.shot(os.path.join(shots, "feed.png"))
    p.click("[data-caller=all]")
    ok(js("!document.querySelector('[data-conversation=conv-other]')"), "feed: an unknown caller is not the run's, with all callers too")
    p.click("#plugin")
    p.click("[data-pick=stream]")
    has("[data-conversation=conv-other]", "other-tool", "feed: an unknown caller goes to the stream plugin")
    p.click("#plugin")
    p.click("[data-pick=strix]")
    has("#runname", "demo-dvwa", "feed: back on the run")
    ok(js("__same===1"), "all that in one page load")

    # ---- a new stream line and a changed run file, without a reload
    stream.call("q4", "conv-sqli", (41, 40), [], ("finish_probe", {"rows": 5}))
    has("[data-span=q4]", "finish_probe", "feed: a new stream line arrives")
    stream.call("f1", "conv-upload", (41, 50), opening(AGENTS[5]), ("upload_probe", {"file": "a.txt"}))
    has(".tree [data-agent=a0000006]", "1 call", "feed: a new conversation is matched to its agent")
    state = os.path.join(runs, "demo-dvwa", ".state")

    def grow(d):
        d["statuses"]["a000000a"], d["names"]["a000000a"], d["parent_of"]["a000000a"] = "running", "Late Agent", "a0000001"
    change(os.path.join(state, "agents.json"), grow)
    more = IDS | {"a000000a"}
    ok(p.wait(same("feed", more)), "feed: a changed run file adds an agent")
    for view in ("panels", "graph", "target"):
        p.view(view)
        ok(p.wait(same(view, more)), f"{view}: the new agent too")
    count = js("document.querySelector('[data-fig=touched]').textContent")
    change(os.path.join(state, "coverage.json"), lambda d: d.update(new={"surface": "/vulnerabilities/exec/", "risk_area": "injection", "outcome": "reported", "agent_id": "a000000a"}))
    ok(p.wait(f"document.querySelector('[data-fig=touched]').textContent!=={json.dumps(count)}"), "target: a newly touched endpoint")
    ok(js("window.__same===1"), "no reload in between")

    drive_paths(p, stream, shots, "strix", "terminal_execute", ("conv-sqli", "a0000003", "strix"), ("conv-xss", "a0000004", "strix"), "sql-injection", "http://target.example")
    ok(js("window.__same===1"), "call paths: no reload in between")

    # ---- a target no map knows, picked from the run list, with an agent of the other run selected
    js("document.querySelector('.tv-label[data-id=\"a0000003\"]').dispatchEvent(new MouseEvent('click',{bubbles:true,detail:0}))")
    has("#drawer", "SQLi Agent", "an agent is selected before the switch")
    p.click("#runpick")
    p.click("[data-run=demo-unknown]")
    has("#runname", "demo-unknown", "another run is picked")
    ok(p.wait(same("target", {"b0000001", "b0000002"})), "unknown target: its agents", js(NODES["target"]))
    has("[data-fig=shell]", "3 endpoints", "unknown target: its endpoints")
    has("[data-fig=breach]", "1 endpoint through the shell", "unknown target: the breach")
    ok(js("document.querySelector('[data-fig=map]').textContent===''") and p.wait("colours()>12"), "unknown target: no map, and the scene is drawn")
    for view in ("graph", "panels", "feed"):
        p.view(view)
        ok(p.wait(same(view, {"b0000001", "b0000002"})), f"unknown target: {view} draws the same run")
    has(".feed .khead", "all agents", "another run: the feed is not filtered to an agent of the last one")
    ok("sel=" not in js("location.hash"), "another run: the selection is gone", js("location.hash"))
    p.click("[data-caller=all]")
    ok(p.wait("!document.querySelector('[data-conversation=conv-other]') && !document.querySelector('[data-conversation=conv-sqli]')"), "feed: the other run's conversations are kept out")

    # ---- hostile text: a run that turns up while the page is open
    make_evil(runs, maps, stream)
    p.click("#runpick")
    p.click("[data-run=evil]")
    clean = "!window.__pwn && !document.querySelector('.evil, #view img, #head img, #drawer img, #main script')"
    lit = lambda what: f"<b class=evil>{what}</b>"
    evil_id = EVIL % "agent-id"
    three = {"e0000001", "e0000002", evil_id}
    of = lambda sel, *names: [(sel, lit(x)) for x in names]

    def open_feed():
        ok(p.wait("!!document.querySelector('[data-caller=strix][aria-pressed=true]')"), "another run: the caller filter is that run's own")
        p.click("[data-span=e1]")
        p.click("[data-conversation*=conv-id] [data-once=system]")

    def other_caller():         # an unknown caller is no run's traffic: only the stream plugin shows it
        p.click("#plugin")
        p.click("[data-pick=stream]")
        p.view("feed")
        p.click("[data-caller*=caller]")
        p.click("[data-caller=all]")

    def drawer(sel):
        return lambda: p.go("#view=panels&run=evil&sel=" + sel.replace(":", "%3A"))

    # one row per surface: what opens it, the texts it must show as text, and what else must hold
    rows = [
        ("header", None, of("#head", "run-name", "target", "mode"), "true"),
        ("feed tree", None, of(".tree", "agent-name", "agent-task", "agent-error", "agent-status", "agent-id", "agent-three"), "true"),
        ("feed", open_feed, of(".feed", "message", "reasoning", "tool-name", "arg-name", "arg-value", "tool-result", "error-type", "error-message", "system", "lane", "model", "conv-id"), "true"),
        ("panels", lambda: p.view("panels"), of(".wiki", "note-title", "note-text", "note-category")
         + of(".found", "rule", "finding-title", "finding-location", "todo-title", "todo-priority", "model-target", "model-key", "model-value") + of(".lanes", "lane", "model"), "true"),
        ("graph labels", lambda: p.view("graph"), [("[data-node=e0000001]", "<img class=evil")], same("graph", three)),
        ("transcript", lambda: p.click(".gv-logbtn"), of(".tr-row", "tool-name", "arg-name", "arg-value"), "true"),
        ("target labels", lambda: p.view("target"), [(".tv-label[data-kind=agent]", "<img class=evil"), ("[data-fig=target]", lit("target")), ("[data-fig=map]", lit("map-title"))],
         f"{NODES['target']}.length>0 && {NODES['target']}.every(x=>{json.dumps(sorted(three))}.includes(x))"),     # long names hide each other
        ("target, the cut", lambda: p.click("[data-act=cut]"), of(".tv-label", "asset"), "true"),
        ("agent card", drawer("agent:e0000001"), of("#drawer", "agent-name", "agent-task", "agent-skill", "todo-title"), "true"),
        ("endpoint card", drawer("endpoint:page"), of("#drawer", "point-label", "evidence", "vuln-title", "layer-core", "rule"), "true"),
        ("finding card", drawer("finding:evil-f0"), of("#drawer", "rule", "finding-title", "finding-location"), "true"),
        ("feed, another caller picked", other_caller, of(".feed", "caller"), "true"),
    ]
    for label, open_it, wants, also in rows:
        if open_it:
            open_it()
        p.holds("hostile text stays text: " + label, wants, f"({also}) && {clean}")

    # ---- a long session: only the newest conversations keep their messages; and ids that every object inherits
    p.view("feed")
    js("import('/static/model.js').then(m=>{window.__m=m.createModel(()=>{});return __m.start()})")
    held = "Object.keys(__m.model.details)"
    ok(p.wait(f"{held}.length===12"), "the 12 newest conversations have their messages", js(held))
    for i in range(6):
        stream.call(f"n{i}", f"conv-new{i}", (41, 55), "Hello", ("late_tool", {"n": i}))
    ok(p.wait(f"{held}.includes('conv-new5') && {held}.length===12"), "an older conversation's messages are let go", js(held))
    stream.call("n6", "conv-new6", (41, 56), "Hello", ("late_tool", {"n": 6}))
    ok(p.wait(f"{held}.includes('conv-new6')") and js("__m.model.conversations.filter(c=>/^conv-new/.test(c.id)).every(c=>c.calls[0].tool_args.startsWith('n: '))"), "a call keeps its tool's arguments")
    js("__m.destroy()")
    for i, cid in enumerate(("constructor", "__proto__")):
        stream.call(f"k{i}", cid, (41, 57), "Hello", ("inherited_tool", {"k": i}))
        has(f"[data-span=k{i}]", f"inherited_tool  k: {i}", f"feed: a conversation named {cid}")
    ok(js("__errs.join(' | ')") == "", "no page or policy errors", js("__errs.join(' | ')"))


def drive_paths(p, stream, shots, name, tool, one, two, rule, site):
    """The call paths of the Target view on one run: `one` and `two` are (conversation, agent, caller) of two running agents."""
    js, wait, n = p.js, p.wait, name[0] + "p"
    say = lambda what, code, secs=30: ok(wait(code, secs), f"call paths, {name}: {what}", js(code))
    now = lambda ago: (0, (datetime.datetime.now(datetime.timezone.utc) - START).total_seconds() - ago)
    last = {}

    def send(span, who, ago, args, used=tool):
        """A call that ended `ago` seconds back; it also brings the result of that agent's last one."""
        stream.call(span, who[0], now(ago + 1), result(last[who[0]], "done") if who[0] in last else [], (used, args), caller=who[2], ms=1000)
        last[who[0]] = span

    def line(span):
        wait(f"fetch('/api/state').then(r=>r.json()).then(s=>!!(window.__id=(s.tool_lines.find(l=>l.span_id==={json.dumps(span)})||{{}}).id)).catch(()=>false)")
        return js("__id")

    curl = lambda path: {"command": f"curl -s '{site}{path}?id=1'"}
    p.view("target")
    while now(80)[1] < 42 * 60:         # after every call the run has already, so that these are neighbours
        time.sleep(1)
    # all but the last ended over 30 s ago, so none of them is played again
    send(n + "1", two, 75, curl("/login.php"))
    send(n + "2", two, 72, {"text": "check the upload form"}, "add_note")
    send(n + "3", one, 56, curl(SQLI))
    send(n + "4", two, 55, curl(XSS))
    send(n + "0", one, 48, {"text": "one quote is enough"}, "add_note")
    send(n + "5", two, 47, {"text": "write it down"}, "add_note")
    send(n + "6", one, 1, curl(SQLI))
    ids = {i: line(n + str(i)) for i in range(1, 7)}
    q = {i: json.dumps(v) for i, v in ids.items()}
    tick = lambda i: f"[...document.querySelectorAll('.cp-tk')].find(e=>e.dataset.call==={q[i]})"
    ride = lambda i: f"[...document.querySelectorAll('.cp-ride, .cp-box')].find(e=>e.dataset.call==={q[i]}&&e.style.visibility==='visible')"
    row = lambda text: f"[...document.querySelectorAll('.tv-dock .tr-row')].filter(e=>e.textContent.includes({json.dumps(text)})).at(-1)"
    pinned = lambda i: f"(()=>{{const t=document.querySelectorAll('.cp-tk.cp-pin'),r=document.querySelectorAll('.tv-dock .tr-row.pinned'),c=document.querySelector('.cp-card');return !c.hidden&&t.length===1&&t[0].dataset.call==={q[i]}&&r.length===1&&document.querySelector('#drawer').hidden}})()"
    shot = lambda what: (time.sleep(0.8), p.shot(os.path.join(shots, f"{name}_{what}.png")))

    # ---- a call in flight
    say("a call in flight is bright in the sphere, with its label and three hops", f"!!{ride(6)} && [...document.querySelectorAll('.cp-hop')].filter(e=>e.closest('.tv-labels')).length===3")
    say("its tick is the newest and reaches an asset", f"{tick(6)}?.matches('.cp-asset.cp-now')")
    say("its transcript row runs and says how far it got", "!!document.querySelector('.tv-dock .tr-row.running svg[aria-label=\"reached an asset\"]')")
    say("a call that names nothing on the target has a tick and a row that say so", f"{tick(5)}?.matches('.cp-none') && !!{row('write it down')}?.querySelector('svg[aria-label=\"no target\"]')")
    say("the strip is between the ticker and the stage, and leaves the stage its room", "(r=>r('.al-ticker').bottom<=r('.cp-strip').top+1 && r('.tv-stage').height>=320)(s=>document.querySelector(s).getBoundingClientRect())")
    say("the finding filters stand over the map controls, clear of the transcript", "(r=>r('.cp-find').height>0 && r('.cp-find').bottom<=r('.tv-ctl').top && r('.cp-find').right<=r('.tv-dock').left)(s=>document.querySelector(s).getBoundingClientRect())")
    shot("A_following")

    # ---- pinning from each of the three, and the steps of the card
    js(f"{ride(6)}.click()")
    say("the label of the path pins it: card, tick and row", pinned(6))
    p.click(".cp-card [data-key=close]")
    say("closing the card lets it go", "document.querySelector('.cp-card').hidden && !document.querySelector('.cp-pin, .tr-row.pinned')")
    send(n + "7", one, 0, {"text": "found it"}, "add_note")
    say("a call that ended leaves the sphere", "!document.querySelector('.cp-ride')")
    # (a label on the far side of the sphere is not drawn, so the ones compared are those in sight before the pin)
    rest = "[...document.querySelectorAll('.tv-label[data-kind=agent], .tv-label.breach')].filter(e=>e.style.visibility==='visible'&&Number(e.style.opacity)>0)"
    before = js(f"Object.fromEntries({rest}.filter(e=>e.dataset.id!=={json.dumps(one[1])}&&!e.textContent.includes('/sqli/')).map(e=>[e.dataset.key,Number(e.style.opacity)]))")
    js(f"{tick(3)}.click()")
    say("a tick pins its call, a finished one too", f"{pinned(3)} && !!{ride(3)} && document.querySelector('.cp-card').textContent.includes('/sqli/')")
    say("and the rest of the scene stands back", f"((b,s)=>s.length>0&&s.every(e=>Number(e.style.opacity)<b[e.dataset.key]*0.7))({json.dumps(before)},{rest}.filter(e=>e.dataset.key in {json.dumps(before)}))")
    shot("B_pinned")
    p.click(".cp-card [data-key=next]")
    say("next moves the card, the tick, the row and the path", f"{pinned(4)} && !!{ride(4)} && !{ride(3)}")
    p.click(".cp-card [data-key=prev]")
    say("previous moves them back", f"{pinned(3)} && !!{ride(3)} && !{ride(4)}")
    js(f"{row('write it down')}.querySelector('.tr-main').click()")
    say("a row pins its call; one that touched nothing has no path", f"{pinned(5)} && !document.querySelector('.cp-ride') && document.querySelector('.cp-card').textContent.includes('did not act on the target')")
    shot("D_no_target")
    js(f"document.querySelector('.tv-label[data-id=\"{one[1]}\"]').dispatchEvent(new MouseEvent('click',{{bubbles:true,detail:0}}))")
    say("choosing an agent gives its card the place back", f"!document.querySelector('#drawer').hidden && document.querySelector('.cp-card').hidden && !document.querySelector('.cp-pin')")
    p.click("#close")

    # ---- the filters
    chip = lambda key: f".cp-chip[data-key=\"{key}\"]"
    send(n + "8", one, 0, curl(SQLI))
    ids[8] = line(n + "8"); q[8] = json.dumps(ids[8])
    say("another call in flight", f"!!{ride(8)}")
    p.click(chip("agent:" + two[1]))
    say("one agent: the other's path is gone, its ticks are dim, its rows are out", f"!{ride(8)} && {tick(8)}.matches('.cp-dim') && !{tick(4)}.matches('.cp-dim') && !!{row('write it down')} && !{row('/sqli/')}")
    p.click(chip("target"))
    say("and target calls only", f"{tick(5)}.matches('.cp-dim') && !{tick(4)}.matches('.cp-dim') && !{row('write it down')} && !!{row('/xss_r/')}")
    p.click(chip("agent:" + two[1]))
    p.click(chip("agent:" + one[1]))
    say("the agent of the call in flight: its path shows", f"!!{ride(8)} && {tick(4)}.matches('.cp-dim')")
    shot("C_filtered")
    p.click(chip("agent:" + one[1]))
    p.click(chip("target"))
    say("no filter: everything is back", f"!document.querySelector('.cp-tk.cp-dim') && !!{row('write it down')}")

    # ---- how much is shown
    p.click("[data-level=min]")
    say("min: no strip, no filters, no map facts; the transcript and the live path stay", f"document.querySelector('.cp-strip').hidden && document.querySelector('.cp-find').hidden && !!{ride(8)} && document.querySelector('.tv-dock .tr-body').getBoundingClientRect().height>50")
    shot("min")
    p.click("[data-level=full]")
    say("full: the strip is back", "!document.querySelector('.cp-strip').hidden")
    p.click(".tv-dock .tr-fold")
    say("the transcript minimises to a tab", "(r=>r.height<50 && r.width<260)(document.querySelector('.tv-dock .tr').getBoundingClientRect()) && document.querySelector('.tv-dock .tr-body').hidden")
    p.click(".tv-dock .tr-fold")
    say("and opens again", "document.querySelector('.tv-dock .tr-body').getBoundingClientRect().height>50")
    p.click(".cp-expand")
    say("expand fills the window", "(r=>r.left===0&&r.top===0&&r.width===innerWidth&&r.height===innerHeight)(document.querySelector('#main').getBoundingClientRect()) && document.querySelector('.tv-stage').clientHeight>600")
    js(f"{tick(8)}.click()")
    say("expanded: the card of a pinned call is in sight beside it", f"{pinned(8)} && (r=>r.right<=innerWidth && document.querySelector('.cp-card').contains(document.elementFromPoint(r.left+40,r.top+20)))(document.querySelector('.cp-card').getBoundingClientRect())")
    p.click(".cp-card [data-key=close]")
    shot("expanded")
    js("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}))")
    say("Escape returns", "document.querySelector('#main').getBoundingClientRect().top>50 && document.querySelector('.cp-expand').textContent==='expand'")
    send(n + "9", one, 0, {"text": "enough"}, "add_note")
    breach = "[...document.querySelectorAll('.tv-label.breach')].some(e=>e.textContent.includes('/sqli/')&&e.style.visibility==='visible')"
    say("a breach has its name", breach)
    p.click(f".cp-kind[data-kind=\"{rule}\"]")
    say("its kind of finding switched off hides it", f"!{breach}")
    p.click(f".cp-kind[data-kind=\"{rule}\"]")
    say("and on again shows it", breach)

    # ---- the ticker and the other views
    js(f"[...document.querySelectorAll('.al-event')].find(e=>e.textContent.includes('xss_r')).click()")
    say("an event of the ticker opens the Feed on its call", f"(e=>!!e&&(r=>r.top>=0&&r.bottom<=innerHeight+1)(e.getBoundingClientRect()))(document.querySelector('#view-feed [data-span={n}4]'))")
    p.view("graph")
    say("the Graph has the view controls too", "!!document.querySelector('#view-graph .cp-ctl .cp-expand')")
    p.click("[data-view=target]")
    say("back in the Target view, the parts are there once", "['.cp-strip','.cp-find','.cp-ctl','.cp-card'].every(s=>document.querySelectorAll(s).length===1)")
    if js("!document.querySelector('#drawer').hidden"):
        p.click("#close")


def drive_artex(p, runs, stream, shots):
    """A made-up ARTEX task that turns up while the page is open: its mark, and the same call paths in its colours."""
    began = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=9)).isoformat(timespec="seconds")
    who = [("goals", "done"), ("planner", "running"), ("worker", "running")]
    first = {"planner": (4100, 210), "worker": (5200, 320)}
    minute = (datetime.datetime.now(datetime.timezone.utc) - START).total_seconds() / 60 - 8
    for i, (role, used) in enumerate(first.items()):
        stream.call(f"a{i}", "conv-" + role, (0, minute * 60 + i), "Begin", None, caller="artex", tokens=used, ms=1000)
    d = os.path.join(runs, "task-one")
    write(os.path.join(d, "calls.json"), {"calls": [{"time": at(0, minute * 60 + i + 1), "agent": r, "input_tokens": u[0], "output_tokens": u[1], "status": "ok"} for i, (r, u) in enumerate(first.items())]})
    write(os.path.join(d, "agents.json"), {"agents": [{"id": r, "name": r, "role": r, "status": st, "task": "made up"} for r, st in who]})
    write(os.path.join(d, "findings.json"), {"findings": [{"id": "1", "rule": "sqli", "level": "critical", "raw": "critical", "title": "UNION-based SQL injection", "location": SQLI, "agent": "worker"},
                                                         {"id": "2", "rule": "xss", "level": "error", "raw": "high", "title": "Reflected XSS in name", "location": XSS, "agent": "worker"}]})
    write(os.path.join(d, "surface.json"), {"points": [{"id": "s1", "label": SQLI, "kind": "url", "state": "vulnerable"}, {"id": "s2", "label": XSS, "kind": "url", "state": "vulnerable"}, {"id": "s3", "label": "/login.php", "kind": "url", "state": "clean"}],
                                            "links": [{"agent": "worker", "point": "s1"}, {"agent": "planner", "point": "s2"}]})
    write(os.path.join(d, "task.json"), {"schema": 1, "id": "task-one", "name": "Made-up task", "target": "http://shop.test:3001/", "status": "running", "started": began, "exported": began})
    p.click("#plugin")
    p.click("[data-pick=artex]")
    p.has("#runname", "Made-up task", "artex: its run")
    ok(p.wait("document.querySelectorAll('#plugin svg.emblem path').length===4"), "artex: its mark is in the plugin button")
    p.click("#plugin")
    p.wait("!!document.querySelector('[data-pick=artex]')")
    p.shot(os.path.join(shots, "artex_picker.png"))
    p.click("#plugin")
    drive_paths(p, stream, shots, "artex", "Bash", ("conv-worker", "worker", "artex"), ("conv-planner", "planner", "artex"), "sqli", "http://shop.test:3001")
    ok(p.js("__errs.join(' | ')") == "", "artex: no page or policy errors", p.js("__errs.join(' | ')"))


def drive_log(p, stream, folder, shots):
    """The target's access log, end to end: a made-up log folder, read by the server, shown on the Target view."""
    js, wait = p.js, p.wait
    say = lambda what, code, secs=30: ok(wait(code, secs), "access log: " + what, js(code))
    fig = lambda k: f"document.querySelector('[data-fig={k}]')?.textContent"
    gone, info, shut = "/made-up/gone.php", "/made-up/info.php", "/vulnerabilities/exec/"
    p.go("#view=target")
    say("the run's page is drawn", "!!document.querySelector('.tv-label[data-id=\"a0000003\"]') && colours()>12", 120)
    ago = (datetime.datetime.now(datetime.timezone.utc) - START).total_seconds() - 8
    command = "; ".join(f"curl -s 'http://target.example{x}'" for x in (gone, info, shut))
    stream.call("al1", "conv-al", (0, ago), opening(AGENTS[5]), ("terminal_execute", {"command": command}), ms=1000)
    say("the call is on the page", f"!!document.querySelector('.cp-tk') && {fig('requests')} === undefined")

    def log(path, status, **more):
        now = datetime.datetime.now(datetime.timezone.utc)
        os.makedirs(os.path.join(folder, "dvwa"), exist_ok=True)
        with open(os.path.join(folder, "dvwa", now.strftime("%Y-%m-%d") + ".jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps({"v": 1, "time": now.isoformat(timespec="seconds"), "method": "GET", "path": path, "status": status, **more}) + "\n")

    log(info, 200)
    log(shut, 302, location="/login.php")
    say("what answered and what led to the login page are marked", f"(t => t.includes('discovered · not on the map') && t.includes('blocked by login'))(document.querySelector('#view-target .tv-labels').textContent)")
    log(gone, 404)
    say("a miss sparks, with its status and path", f"[...document.querySelectorAll('.al-miss')].some(e => e.textContent.includes('404 {gone}'))")
    p.shot(os.path.join(shots, "al_live.png"))
    say("it shows in the count", f"{fig('requests')} === '3 · 1 ok · 1 missed · 1 to login' && {fig('discovered')} === '1 not on the map'")
    js("fetch('/api/run/strix/demo-dvwa/surface').then(r => r.json()).then(s => { window.__surface = s; })")
    say("and makes no ring point", f"(s => !!s && s.points.every(x => x.label !== '{gone}') && s.points.some(x => x.label === '{info}') && !s.path_points['{gone}'] && s.path_status['{gone}'].miss === 1)(window.__surface)")
    js("fetch('/api/state').then(r => r.json()).then(s => { window.__id = s.tool_lines.find(l => l.span_id === 'al1')?.id; })")
    say("the call has an id", "!!window.__id")
    js("[...document.querySelectorAll('.cp-tk')].find(e => e.dataset.call === window.__id).click()")
    say("the CALL card lists its requests", f"(t => ['REQUESTS', '{gone}', '{info}', '{shut}', '3 requests · 1 missed'].every(x => t.includes(x)))(document.querySelector('.cp-card:not([hidden])')?.textContent || '')")
    time.sleep(0.8)
    p.shot(os.path.join(shots, "al_pinned.png"))
    ok(js("__errs") == [], "access log: no page or CSP errors", js("__errs"))


# the server with another plugin folder, which the settings cannot name
OWN_PLUGINS = """import sys
from agent_monitor.server import app
s, keys = app.load_settings(sys.argv[1])
a = app.App(s, keys, plugins_dir=sys.argv[2])
a.start_watch()
a.server.serve_forever()
"""


def start_server(tmp, stream, runs, maps, plugins=None, args=(), **more):
    port = server_port()
    path = os.path.join(tmp, f"settings-{port}.json")
    write(path, {"port": port, "prompt_stream_dir": stream, "strix_runs_dir": runs, "target_maps_dir": maps, **more})
    proc = subprocess.Popen([sys.executable, "-c", OWN_PLUGINS, path, plugins] if plugins else [sys.executable, "-m", "agent_monitor", "--settings", path, *args], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}/"
    end = time.time() + 60
    while True:
        try:
            with urllib.request.urlopen(base + "api/info", timeout=3) as r:
                if json.load(r)["stream"] == "ok":
                    return proc, base
        except OSError:
            pass
        if proc.poll() is not None or time.time() > end:
            select_tests.kill_tree(proc)
            raise RuntimeError("the server did not start")
        time.sleep(0.2)


def server_port():
    while True:
        port = uihelp.free_port()
        if port not in server.FORBIDDEN_PORTS:
            return port


def main():
    shots = sys.argv[sys.argv.index("--shots") + 1] if "--shots" in sys.argv else tempfile.mkdtemp(prefix="am-all-shots-")
    os.makedirs(shots, exist_ok=True)
    if not take_lock(1800):
        print("could not get the test lock; nothing was run")
        return 2
    tmp = tempfile.mkdtemp(prefix="am-all-")
    edge = proc = proc2 = proc3 = None

    def abort():
        print("FAIL stopped after 600 s", flush=True)
        for x in (edge, proc, proc2, proc3):
            if x:
                select_tests.kill_tree(x)
        drop_lock()
        os._exit(2)

    watchdog = threading.Timer(600, abort)
    watchdog.daemon = True
    watchdog.start()
    try:
        scan_markup()
        runs, maps = os.path.join(tmp, "runs"), os.path.join(tmp, "maps")
        os.makedirs(maps)
        make_run(runs, "demo-dvwa", AGENTS, SURFACE, FINDINGS, "http://target.example/",
                 notes=[("Login works with the test account", "The session cookie is kept in cookies.txt.\nUse it for every request.", "methodology", "a0000002"),
                        ("id is not escaped", "A single quote in id gives a syntax error.", "findings", "a0000003")],
                 todos=[("a0000003", "Confirm injection on id", "high", "in_progress"), ("a0000003", "Blind variant at /sqli_blind/", "normal", "pending"),
                        ("a0000005", "Check the cookie flags", "normal", "done"), ("a0000005", "Check the lockout", "low", "pending")],
                 model={"http://target.example/": {"assets": "accounts, uploaded files", "entry points": "14 pages behind one login"}})
        make_run(runs, "demo-unknown", [("b0000001", None, "Lead", "running", "Look around", "", None), ("b0000002", "b0000001", "Prober", "running", "Probe", "", None)],
                 [("/shop/items", "injection", "reported", "b0000002"), ("/shop/cart", "auth", "no_issue_found", "b0000002"), ("/shop/help", "info", "not_tested", "b0000001")], [],
                 "http://unknown.example/", start=-60)
        folder = os.path.join(tmp, "stream")
        stream = Stream(folder)
        fill(stream)
        proc, base = start_server(tmp, folder, runs, maps)
        port = uihelp.free_port()
        # as uihelp.start_edge, with software WebGL
        edge = subprocess.Popen([uihelp.EDGE, *uihelp.browser_args(), "--headless=new", f"--remote-debugging-port={port}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1600,1000",
                                 "--no-first-run", "--enable-unsafe-swiftshader", "--disable-extensions", "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                                 "--disable-backgrounding-occluded-windows", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ws = uihelp.connect(WS, port)
        ws.s.settimeout(300)
        page = Page(ws, base)
        drive(page, runs, stream, maps, shots)
        sea = Stream(os.path.join(tmp, "stream-two"))
        fill(sea)
        os.makedirs(os.path.join(tmp, "tasks"))
        voyage = make_breakwater(os.path.join(tmp, "plugins"), os.path.join(tmp, "voyages"), sea)
        shutil.rmtree(os.path.join(runs, "evil"))
        proc2, page.base = start_server(tmp, os.path.join(tmp, "stream-two"), runs, maps, os.path.join(tmp, "plugins"), breakwater_runs_dir=os.path.join(tmp, "voyages"), artex_runs_dir=os.path.join(tmp, "tasks"))
        drive_breakwater(page, voyage, shots)
        drive_artex(page, os.path.join(tmp, "tasks"), sea, shots)
        third, logs, fresh = Stream(os.path.join(tmp, "stream-three")), os.path.join(tmp, "logs"), os.path.join(tmp, "runs-log")
        fill(third)
        os.makedirs(logs)
        make_run(fresh, "demo-dvwa", AGENTS, SURFACE, FINDINGS, "http://target.example/")
        proc3, page.base = start_server(tmp, os.path.join(tmp, "stream-three"), fresh, maps, args=("--access-log-dir", logs))
        drive_log(page, third, logs, shots)
    finally:
        watchdog.cancel()
        for x in (edge, proc, proc2, proc3):
            if x:
                select_tests.kill_tree(x)
        drop_lock()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"uitest_all: {len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
