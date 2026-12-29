"""End to end: the real server as its own process on made-up Strix runs and a made-up prompt stream, and the real page in ONE
headless Edge.  Each view draws the same run, changes reach the page without a reload, a target with a map and one without
both draw, and hostile text stays text.  Saves one screenshot per view and prints the paths.
Run: uv run --no-project python agent_monitor/tests/uitest_all.py [--shots <folder>]"""
import base64
import datetime
import json
import os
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
    for name in ("strix", "stream"):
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
    # which of two colours the middle of the 3D scene has more of
    warm = """(() => { const c = document.querySelector('.tv-stage canvas'); if (!c) return null; const t = document.createElement('canvas'); t.width = 160; t.height = 100; const g = t.getContext('2d'); g.drawImage(c, 0, 0, 160, 100);
      const d = g.getImageData(0, 0, 160, 100).data; let red = 0, green = 0; for (let i = 0; i < d.length; i += 4) { if (d[i] > d[i + 1] + 12) red++; if (d[i + 1] > d[i] + 12) green++; } return [red, green]; })()"""
    p.go("")
    has("#runname", "night-tide", "breakwater: the page opens on its running run")
    ok(p.wait("!!document.querySelector('#view-target .tv-stage')"), "breakwater: it opens in the view its manifest asks for, by its old name")
    ok(p.wait("getComputedStyle(document.documentElement).getPropertyValue('--am-accent').trim().toUpperCase()==='#FFA94D'"), "breakwater: its theme is on", token("accent"))
    ok(p.wait("JSON.stringify([...document.querySelectorAll('#rail .step')].map(e=>[e.dataset.step,e.textContent,e.className.split(' ')[1]]))===" + json.dumps(json.dumps([
        ["chart", "Chart the harbour", "done"], ["sound", "Sound the walls", "done"], ["breach", "Breach", "active"], ["tide", "Wait for the tide", "ahead"], ["log", "Write the log", "ahead"]], separators=(",", ":")))),
       "breakwater: the phase rail in the order and words of view.js, the state from the adapter", p.text("#rail"))
    ok(js("!document.querySelector('#rail').hidden && document.querySelector('#rail [aria-current=step]').dataset.step==='breach'"), "breakwater: the rail marks the phase it is in")
    has(".tv-label.breach", "~/northbreached · depth 3", "breakwater: a breach has the plugin's short label and the framework's depth")
    ok(p.wait("colours()>12") and p.wait(f"(([r,g])=>r>3*g)({warm})"), "breakwater: the 3D scene has its colours", js(warm))
    p.shot(os.path.join(shots, "breakwater_target.png"))
    p.view("graph")
    ok(p.wait("[...document.querySelectorAll('[data-node]')].length===6"), "breakwater: its agents")
    has("[data-node=bw-2]", "OARS 2", "breakwater: its own chips")
    has("[data-node=bw-2]", "> rowing with sound", "breakwater: its own line")
    ok(js("(y=>y('bw-3')<y('bw-4')&&y('bw-4')<y('bw-2'))(k=>document.querySelector(`[data-node=${k}]`).getBoundingClientRect().top)"), "breakwater: siblings in its own order")
    ok(js("!!document.querySelector('.gv-emblem') && !!document.querySelector('#plugin .emblem')"), "breakwater: its emblem on the badge and the root")
    p.shot(os.path.join(shots, "breakwater_graph.png"))
    p.view("panels")
    has("[data-panel=tides]", "/harbour/north3 fathoms", "breakwater: its own panel")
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
    ok(p.wait("document.querySelector('#rail').hidden") and js("!document.querySelector('.step')"), "to Strix: no phase rail")
    ok(p.wait("getComputedStyle(document.documentElement).getPropertyValue('--am-accent').trim().toUpperCase()==='#5CF2A5'") and token("node-shape") == "circle" and token("edge-style") == "curve" and js("document.adoptedStyleSheets.length") == 1,
       "to Strix: nothing of the other theme is left", [token("accent"), token("node-shape"), token("edge-style"), js("document.adoptedStyleSheets.length")])
    ok(p.wait(f"(([r,g])=>g>r)({warm})"), "to Strix: the 3D scene changes its colours too", js(warm))
    p.view("graph")
    has("[data-node=a0000003]", "CALLS 4", "to Strix: the base's chips again")
    ok("terminal_execute curl" in p.text("[data-node=a0000003]"), "to Strix: its own line")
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
    has("#plugin", "plugin: strix", "the plugin badge")
    for s in ("412", "6.18M", "291.4k", "4.92M", "Paused on budget"):
        has("#totals", s, "header: " + s)
    has(".titlebar", "http://target.example/", "header: target")
    js("window.__same = 1")         # gone after a reload

    # ---- each view draws the same run
    for view in ("graph", "target", "panels", "feed"):
        p.view(view)
        good = p.wait(same(view, IDS), 120)         # the first WebGL frame, or a late reply, can take long
        ok(good, f"{view}: the nine agents of the run", None if good else js(NODES[view]))
    p.view("graph")
    ok(p.wait("document.querySelectorAll('[data-finding]').length===3 && document.querySelectorAll('path[data-edge=agent]').length===8"), "graph: findings and parent links")
    for s in ("terminal_execute curl -s", "CALLS 4", "TODO 0/2"):
        has("[data-node=a0000003]", s, "graph: the SQLi agent has " + s)
    has("[data-node=a0000006]", "no calls seen", "graph: an agent without calls")
    has("[data-node=a0000009]", "ContextWindowExceededError", "graph: an agent's error")
    ok(p.wait("[...document.querySelectorAll('path.gv-flow')].map(e=>e.dataset.to).sort().join()==='a0000003,a0000004'"), "graph: the two calls in flight")
    p.shot(os.path.join(shots, "graph.png"))
    js("document.querySelector('[data-node=a0000003]').dispatchEvent(new MouseEvent('click',{bubbles:true}))")
    for s in ("SQLi Agent", "sql_injection", "child of Root Agent", "4 calls", "Timeout", SQLI):
        has("#drawer", s, "graph: the drawer has " + s)
    p.click("#close")

    p.view("target")
    has("[data-fig=map]", "Damn Vulnerable Web Application", "target: the shipped map is drawn")
    has("[data-fig=vulns]", "2 / ", "target: two known vulnerabilities found")
    has("[data-fig=breach]", "database", "target: a breach reaches the database")
    ok(p.text("[data-fig=probes]") == "10 recorded", "target: the probes figure claims nothing about calls in flight", p.text("[data-fig=probes]"))
    has(".tv-label", SQLI, "target: the breached endpoint is named")
    ok(p.wait("colours()>12"), "target: the scene is drawn", js("colours()"))
    p.wait("document.querySelector('#view-target').getAnimations({subtree:true}).length===0", 3)
    p.shot(os.path.join(shots, "target.png"))
    js("document.querySelector('.tv-label[data-id=\"a0000003\"]').dispatchEvent(new MouseEvent('click',{bubbles:true,detail:0}))")
    has("#drawer", "SQLi Agent", "target: an agent opens the drawer")
    p.click("#close")
    p.go("#view=target&sel=endpoint%3Asqli")
    for s in ("KNOWN VULNERABILITIES", "depth 3 of 3", "DEPTH · shell to core", "database", "sql-injection", "SQLi Validation Agent"):
        has("#drawer", s, "target: a map endpoint's drawer has " + s)
    p.go("#view=target&sel=endpoint%3Aexec")
    for s in ("/vulnerabilities/exec/", "untested", "not yet"):
        has("#drawer", s, "target: a map endpoint no agent touched has " + s)
    p.click("#close")
    js("window.__same = 1")

    p.view("panels")
    for sel, s in ((".lanes", "demo-model-35b"), (".tree", "unmatched"), (".wiki", "Login works with the test account"), (".found", "sql-injection"), (".found", "Confirm injection on id"),
                   (".found", "Threat model"), (".grafana", "no Grafana panel set"), (".feed", "terminal_execute")):
        has(sel, s, f"panels: {sel} has {s}")
    p.shot(os.path.join(shots, "panels.png"))

    p.view("feed")
    ok(p.wait("!!document.querySelector('[data-conversation=conv-sqli]') && !document.querySelector('[data-conversation=conv-other]')"), "feed: Strix's conversations, the others kept out")
    has("[data-span=q3]", "terminal_execute  command: curl", "feed: a call's row names its tool and arguments")
    ok("earlier turns" not in p.text(".feed"), "feed: nothing is missing from the made-up stream")
    has("[data-conversation=conv-lost]", "unmatched", "feed: a conversation with no agent is marked")
    p.click("[data-span=q1]")
    for s in ("You are SQLi Agent (a0000003)", "a single quote should break it", "terminal_execute", "You have an error in your SQL syntax"):
        has("[data-conversation=conv-sqli] .cbody", s, "feed: an open call has " + s)
    p.shot(os.path.join(shots, "feed.png"))
    p.click("[data-caller=all]")
    has("[data-conversation=conv-other]", "plugin stream", "feed: an unknown caller goes to the stream plugin")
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
    ok(p.wait("!!document.querySelector('[data-conversation=conv-other]') && !document.querySelector('[data-conversation=conv-sqli]')"), "feed: the other run's conversations are kept out")

    # ---- hostile text: a run that turns up while the page is open
    make_evil(runs, maps, stream)
    p.click("#runpick")
    p.click("[data-run=evil]")
    clean = "!window.__pwn && !document.querySelector('.evil, #view img, #head img, #drawer img, #main script')"
    lit = lambda what: f"<b class=evil>{what}</b>"
    has("#head", lit("run-name"), "hostile run: name")
    ok(p.wait("!!document.querySelector('[data-caller=strix][aria-pressed=true]')"), "another run: the caller filter is that run's own")
    for s in ("target", "mode"):
        has("#head", lit(s), "hostile run: " + s)
    evil_id = EVIL % "agent-id"
    three = {"e0000001", "e0000002", evil_id}
    for s in ("agent-name", "agent-task", "agent-error", "agent-status", "agent-id", "agent-three"):
        has(".tree", lit(s), "feed, tree: " + s)
    p.click("[data-span=e1]")
    p.click("[data-conversation*=conv-id] [data-once=system]")
    for s in ("message", "reasoning", "tool-name", "arg-name", "arg-value", "tool-result", "error-type", "error-message", "system", "lane", "model", "conv-id", "caller"):
        has(".feed", lit(s), "feed: " + s)
    p.click("[data-caller*=caller]")
    p.click("[data-caller=all]")
    has(".feed", lit("caller"), "feed: another caller")
    ok(js(clean), "feed: hostile text stays text")
    p.view("panels")
    for sel, names in ((".wiki", ("note-title", "note-text", "note-category")), (".found", ("rule", "finding-title", "finding-location", "todo-title", "todo-priority", "model-target", "model-key", "model-value")),
                       (".lanes", ("lane", "model"))):
        for s in names:
            has(sel, lit(s), f"panels: {s}")
    ok(js(clean), "panels: hostile text stays text")
    p.view("graph")
    ok(p.wait(same("graph", three)), "graph: the hostile run's agents", js(NODES["graph"]))
    has("[data-node=e0000001]", "<img class=evil", "graph: hostile names are shown as text")
    ok(js(clean), "graph: hostile text stays text")
    p.view("target")
    ok(p.wait(f"{NODES['target']}.length>0 && {NODES['target']}.every(x=>{json.dumps(sorted(three))}.includes(x))"), "target: the hostile run's agents", js(NODES["target"]))     # long names hide each other
    has(".tv-label[data-kind=agent]", "<img class=evil", "target: a hostile name is shown as text")
    for sel, s in (("[data-fig=target]", "target"), ("[data-fig=map]", "map-title")):
        has(sel, lit(s), "target: " + s)
    p.click("[data-act=cut]")
    has(".tv-label", lit("asset"), "target: asset name")
    ok(js(clean), "target: hostile text stays text")
    for sel, names in (("agent:e0000001", ("agent-name", "agent-task", "agent-skill", "todo-title")), ("endpoint:page", ("point-label", "evidence", "vuln-title", "layer-core", "rule")),
                       ("finding:evil-f0", ("rule", "finding-title", "finding-location"))):
        p.go("#view=panels&run=evil&sel=" + sel.replace(":", "%3A"))
        for s in names:
            has("#drawer", lit(s), f"drawer of {sel}: {s}")
        ok(js(clean), f"drawer of {sel}: hostile text stays text")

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


# the server with another plugin folder, which the settings cannot name
OWN_PLUGINS = """import sys
from agent_monitor.server import app
s, keys = app.load_settings(sys.argv[1])
a = app.App(s, keys, plugins_dir=sys.argv[2])
a.start_watch()
a.server.serve_forever()
"""


def start_server(tmp, stream, runs, maps, plugins=None, **more):
    port = server_port()
    path = os.path.join(tmp, f"settings-{port}.json")
    write(path, {"port": port, "prompt_stream_dir": stream, "strix_runs_dir": runs, "target_maps_dir": maps, **more})
    proc = subprocess.Popen([sys.executable, "-c", OWN_PLUGINS, path, plugins] if plugins else [sys.executable, "-m", "agent_monitor", "--settings", path], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
    edge = proc = proc2 = None

    def abort():
        print("FAIL stopped after 600 s", flush=True)
        for x in (edge, proc, proc2):
            if x:
                select_tests.kill_tree(x)
        drop_lock()
        os._exit(2)

    watchdog = threading.Timer(600, abort)
    watchdog.daemon = True
    watchdog.start()
    try:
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
        voyage = make_breakwater(os.path.join(tmp, "plugins"), os.path.join(tmp, "voyages"), sea)
        shutil.rmtree(os.path.join(runs, "evil"))
        proc2, page.base = start_server(tmp, os.path.join(tmp, "stream-two"), runs, maps, os.path.join(tmp, "plugins"), breakwater_runs_dir=os.path.join(tmp, "voyages"))
        drive_breakwater(page, voyage, shots)
    finally:
        watchdog.cancel()
        for x in (edge, proc, proc2):
            if x:
                select_tests.kill_tree(x)
        drop_lock()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"uitest_all: {len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
