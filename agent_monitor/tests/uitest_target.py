"""Headless Edge test of the agent monitor's Target view (3D) on synthetic models: an unknown host and a host with a map.
Prints one PASS/FAIL line per check, saves four screenshots to a temp folder, exits non-zero on any failure.
Takes the shared test lock; give --locked when the caller (select_tests.py --run) already holds it."""
import base64, copy, functools, http.server, json, math, os, shutil, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
ROOT = os.path.dirname(APP)
sys.path[:0] = [ROOT, os.path.join(ROOT, "devtools"), os.path.join(ROOT, "devtools", "uitest")]
import uihelp
from agent_monitor import targets
from agent_monitor.tests import drop_lock, take_lock
from uitest_columns import WS

passed, fails = [], []


def ok(c, m, got=None):
    print(("PASS " if c else "FAIL ") + m + ("" if c or got is None else "  got: %s" % (got,)), flush=True)
    (passed if c else fails).append(m)


# ---------------------------------------------------------------- synthetic models
def agent(i, name, parent, status):
    return {"id": i, "parent": parent, "name": name, "status": status, "raw": status, "task": "", "skills": [], "pending": 0, "error": None}


AGENTS = [agent("a0", "Lead", None, "running"), agent("a1", "Query tester", "a0", "running"), agent("a2", "Script tester", "a0", "running"),
          agent("a3", "Upload tester", "a0", "running"), agent("a4", "Session tester", "a0", "waiting"), agent("a5", "Mapper", "a0", "done"),
          agent("a6", "Writer", "a0", "stopped"), agent("a7", "Query validator", "a1", "waiting"), agent("a8", "Script validator", "a2", "failed")]
FIGURES = {a["id"]: {"calls": 3, "tokens_in": 1, "tokens_out": 1, "in_flight": int(a["id"] in ("a1", "a2")), "last_tool": {"name": "send", "args": ""}, "last_lane": "A", "last_time": None} for a in AGENTS}
CALLS = [{"span": "s%d" % i, "state": st, "start": "2026-01-01T10:00:%02dZ" % (50 - i), "duration_ms": 9, "tokens_in": 1, "tokens_out": 1, "tool_names": t}
         for i, (st, t) in enumerate([("running", []), ("ok", ["send_request"]), ("error", []), ("ok", ["<b>run_shell</b>"]), ("ok", ["add_note"])])]
KINDS = [("injection", 4), ("client-side", 3), ("file", 2), ("auth", 3), ("info", 4)]
STATE = {"injection1": "vulnerable", "client-side1": "vulnerable", "auth2": "blocked", "auth1": "clean", "info1": "clean", "info2": "blocked", "info3": "clean", "file1": "clean"}
LINKS = [("a1", "injection1", 1), ("a1", "injection2", 0), ("a7", "injection1", 1), ("a2", "client-side1", 1), ("a2", "client-side2", 0), ("a8", "client-side1", 1),
         ("a3", "file1", 1), ("a4", "auth1", 1), ("a4", "auth2", 1), ("a5", "info1", 1), ("a5", "info2", 1), ("a5", "info3", 1)]


def base_model():
    pts = [{"id": k + str(i), "label": "/%s/%s" % (k, "abcdef"[i - 1]), "kind": k, "state": STATE.get(k + str(i), "untested")} for k, n in KINDS for i in range(1, n + 1)]
    return {"run": {"id": "r1", "name": "synthetic", "target": "synthetic target", "mode": "test", "status": "running", "started": "2026-01-01T09:59:00Z", "ended": None},
            "plugin": {"name": "test", "title": "Test", "capabilities": []}, "agents": AGENTS, "figures": FIGURES, "flags": [],
            "conversations": [{"id": "c1", "agent": "a1", "caller": "", "lane": "A", "state": "open", "calls": CALLS}], "notes": [], "plan": {"todos": [], "extras": []}, "findings": [],
            "surface": {"points": pts, "links": [{"agent": a, "point": p, "recorded": bool(r), "time": None} for a, p, r in LINKS]},
            "map": None, "usage": {}, "events": [], "selection": None, "live": True}


def map_model():
    m = base_model()
    regions = [("injection", 6), ("client-side", 5), ("file", 3), ("auth", 5), ("info", 5), ("api", 7)]
    eps = [{"id": "e-%s%d" % (k, i), "path": "/%s/%s" % (k, "abcdefgh"[i - 1]), "methods": ["GET"], "region": k, "label": k, "aliases": []}
           for k, n in regions for i in range(1, n + 1)]

    def vuln(i, ep, reaches, rule):
        return {"id": i, "endpoint": ep, "class": rule, "severity": "high", "title": i, "reaches": reaches, "match": {"rule_any": [rule], "text_any": []}}
    m["map"] = {"map": 1, "name": "synthetic", "title": "Synthetic App", "version": "1.0", "match": {},
                "layers": [{"id": "shell", "label": "attack surface"}, {"id": "app", "label": "application"}, {"id": "core", "label": "core"}],
                "regions": [{"id": k, "label": k.replace("-", " ")} for k, _ in regions],
                "assets": [{"id": "db", "layer": "core", "label": "database", "kind": "tables"}, {"id": "os", "layer": "core", "label": "OS shell", "kind": "host"},
                           {"id": "files", "layer": "core", "label": "filesystem", "kind": "files"}, {"id": "sess", "layer": "app", "label": "sessions", "kind": "session"}],
                "endpoints": eps,
                "vulns": [vuln("v-db", "e-injection1", ["app", "db"], "sqli"), vuln("v-app", "e-client-side1", ["app"], "xss"), vuln("v-os", "e-injection4", ["app", "os"], "cmd"),
                          vuln("v-sess", "e-auth3", ["app", "sess"], "session"), vuln("v-files", "e-file2", ["app", "files"], "upload"), vuln("v-api", "e-api2", ["app", "db"], "idor")]}
    m["surface"]["points"].append({"id": "stray", "label": "/unlisted", "kind": "other", "state": "clean"})
    m["surface"]["links"].append({"agent": "a5", "point": "stray", "recorded": True, "time": None})
    m["findings"] = [{"id": "f1", "rule": "sqli", "level": "error", "title": "known one", "location": "/injection/a?id=1", "agent": "a1", "time": None},
                     {"id": "f2", "rule": "surprise", "level": "warning", "title": "a finding the map lacks", "location": "/file/a", "agent": "a3", "time": None}]
    m["map"] = annotate(m)
    next(v for v in m["map"]["vulns"] if v["id"] == "v-sess")["state"] = "missed"        # as after a run's end, beside unfound ones
    return m


def path_model():
    """Two endpoints of which one's path begins like the other's, and a finding off the map on each kind of location."""
    m = map_model()
    m["map"]["endpoints"][0]["path"], m["map"]["endpoints"][1]["path"] = "/login", "/orders/{id}/items"
    m["surface"] = {"points": [], "links": []}
    m["findings"] = [{"id": i, "rule": "odd", "level": "note", "title": i, "location": loc, "agent": None, "time": None}
                     for i, loc in (("p1", "/login2"), ("p2", "http://h.example/base/login?next=/x"), ("p3", "GET /orders/42/items:7"), ("p4", "/my/deep/er/login"))]
    m["map"].update(extras={"points": [], "findings": ["p1", "p2", "p3", "p4"]})
    return m


def annotate(m):
    """The map with its states, as the server sends it."""
    return targets.apply(m["map"], m["surface"]["points"], m["surface"]["links"], m["findings"], False)


PROBERS = [("w1", "Upload tester"), ("w2", "Query tester"), ("w3", "Script tester"), ("w4", "Path finder"), ("w5", "Session tester")]


def busy_model():
    """A busy made-up run on the shipped DVWA map: 6 agents, 25 paths only tool calls named (20 of them off the map), 3 findings, one breach reaching 2 assets."""
    m = base_model()
    with open(os.path.join(APP, "targets", "dvwa.json"), encoding="utf-8") as f:
        m["map"] = json.load(f)
    at = lambda i: "2026-01-01T10:%02d:%02dZ" % (i // 60, i % 60)
    m["agents"] = [agent("w0", "Lead", None, "running")] + [agent(i, n, "w0", "running") for i, n in PROBERS]
    m["branch"] = {"w0": 0, **{i: k + 1 for k, (i, _) in enumerate(PROBERS)}}
    m["figures"] = {a["id"]: {"calls": 9, "tokens_in": 1, "tokens_out": 1, "in_flight": int(a["id"] in ("w1", "w4")), "last_tool": None, "last_lane": "A", "last_time": None} for a in m["agents"]}
    m["conversations"] = [{"id": "c-" + i, "agent": i, "caller": "", "lane": "A", "state": "running", "calls": CALLS if i == "w4" else []} for i, _ in PROBERS]
    hits = [("upload", "file-upload", "w1"), ("sqli", "sqli", "w2"), ("xss_r", "xss", "w3")]
    m["findings"] = [{"id": "h-" + e, "rule": rule, "level": "error", "title": "made-up %s finding" % rule, "location": "/vulnerabilities/%s/" % e, "agent": a, "time": at(60 + i)} for i, (e, rule, a) in enumerate(hits)]
    on = ["/vulnerabilities/%s/" % e for e in ("fi", "csrf", "exec", "brute")] + ["/phpinfo.php"]
    off = ["/made-up/%s" % n for n in ("admin", "backup", "config", "console", "debug", "dump", "env", "export", "health", "hidden", "logs", "metrics", "old", "private", "readme", "report", "status", "test", "tmp", "uploads")]
    m["surface"] = {"points": [{"id": p, "label": p, "state": "untested", "inferred": True} for p in on + off],
                    "links": [{"agent": PROBERS[i % 5][0], "point": p, "recorded": False, "time": at(100 + 6 * i), "count": i % 7 + 1, "tool": "shell"} for i, p in enumerate(on + off)], "touches_dropped": 0}
    m["map"] = annotate(m)
    m["tool_lines"] = [line(i, at(230 + i)) for i in range(40)]
    m["settled"] = True
    return m


def line(i, time, status="ok", who=None):
    who = who or PROBERS[i % 5][0]
    return {"id": "l%d" % i, "span_id": "s%d" % i, "time": time, "conversation": "c-" + who, "agent": who, "tool": ("shell", "send_request", "read_page")[i % 3], "text": "command: made-up step %d --path /made-up/%d" % (i, i), "status": status}


SHOP = "http://shop.test:3001"


def ways_model():
    """Three agents on the shipped map, four breaches, trails from two of the agents, and no call yet. Every path of the map is known by its address."""
    m = busy_model()
    m["agents"] = [agent("w0", "goals", None, "done"), agent("w1", "worker", "w0", "running"), agent("w2", "planner", "w0", "running")]
    m["branch"] = {"w0": 0, "w1": 1, "w2": 2}
    m["conversations"] = []
    m["findings"] = [{"id": "h-" + e, "rule": rule, "level": "error", "title": "made-up %s finding" % rule, "location": "/vulnerabilities/%s/" % e, "agent": "w1", "time": None}
                     for e, rule in (("upload", "file-upload"), ("sqli", "sqli"), ("xss_r", "xss"), ("exec", "command-injection"))]
    on = ["/vulnerabilities/%s/" % e for e in ("fi", "csrf", "brute", "sqli_blind", "exec", "sqli", "upload")] + ["/phpinfo.php"]
    m["surface"] = {"points": [{"id": p, "label": p, "state": "untested", "inferred": True} for p in on], "path_points": {SHOP + p: p for p in on}, "touches_dropped": 0,
                    "links": [{"agent": "w2" if p.endswith(("brute/", "csrf/")) else "w1", "point": p, "recorded": False, "time": None, "count": 2, "tool": "shell"} for p in on if "blind" not in p]}
    m["map"] = annotate(m)
    m["tool_lines"] = []
    return m


def log_model():
    """ways_model with what an access log adds: a touched and an untouched path off the map that answer, a path that only led to the login page, an old error, rates."""
    m = ways_model()
    m["surface"]["points"].append({"id": "/made-up/readme.php", "label": "/made-up/readme.php", "state": "untested", "inferred": True})
    m["surface"]["links"].append({"agent": "w1", "point": "/made-up/readme.php", "recorded": False, "time": None, "count": 1, "tool": "shell"})
    m["map"] = annotate(m)
    said = lambda on, **k: {"ok": 0, "miss": 0, "login": 0, "refused": 0, "error": 0, "last": "2026-01-01T10:00:00Z", "on_map": on, **k}
    m["surface"]["path_status"] = {"/made-up/info.php": said(False, ok=2), "/made-up/readme.php": said(False, ok=1), "/vulnerabilities/csrf/": said(True, login=3), "/vulnerabilities/fi/": said(True, ok=1, login=1),
                                   "/vulnerabilities/sqli/": said(True, ok=9, error=4), "/made-up/gone.php": said(False, miss=1)}
    m["surface"]["run_requests"] = {"total": 412, "ok": 351, "miss": 38, "login": 19, "refused": 0, "error": 4, "discovered": 2}
    m["agents"] = [{**a, **{"w1": {"requests": 200, "misses": 18}, "w2": {"requests": 40, "misses": 0}}.get(a["id"], {})} for a in m["agents"]]
    return m


def odd_models():
    """Models with holes in them, and big ones: name -> model."""
    out = {}

    def case(name, make, **k):
        m = out[name] = copy.deepcopy(make())
        m.update(k)
        return m
    case("an empty model", base_model, agents=[], figures={}, conversations=[], surface={"points": [], "links": []}, run=None)
    case("null lists", base_model, agents=None, figures=None, conversations=None, surface=None, findings=None)
    m = case("a map and no points", map_model, surface={"points": [], "links": []}, findings=[])
    m["map"] = annotate(m)
    m = case("links to unknown agents and points", map_model)
    m["surface"]["links"] += [{"agent": "nobody", "point": "injection1", "recorded": True, "time": None}, {"agent": "a1", "point": "nowhere", "recorded": False, "time": None}, {"agent": None, "point": None}]
    m = case("reaches and endpoints that do not exist", map_model)
    m["map"]["vulns"][0]["reaches"] = ["gone", "missing"]
    m["map"]["vulns"][1]["endpoint"] = "e-gone"
    m["map"]["assets"][0]["layer"] = "gone"
    m = case("a map without layers", map_model)
    m["map"]["layers"] = []
    m = case("unknown states", base_model)
    m["surface"]["points"][0]["state"] = "constructor"
    m["agents"][1]["status"] = "odd"
    m = case("agents that are each other's parent", base_model)
    m["agents"] += [agent("x1", "Loop one", "x2", "running"), agent("x2", "Loop two", "x1", "running")]
    m = case("missing numbers", base_model, figures={"a1": {"in_flight": None}, "a2": {}})
    m["conversations"][0]["calls"] = [{"span": "n", "state": None, "start": None}, {}]
    m = case("200 agents", base_model)
    m["agents"] = [agent("b0", "Lead", None, "running")] + [agent("b%d" % i, "Worker %d" % i, "b0", "running") for i in range(1, 200)]
    m = case("2,000 endpoints", map_model)
    m["map"]["endpoints"] = [{"id": "p%d" % i, "path": "/area%d/page%d" % (i % 6, i), "methods": ["GET"], "region": m["map"]["regions"][i % 6]["id"], "label": "", "aliases": []} for i in range(2000)]
    m["map"]["vulns"] = [{"id": "q%d" % i, "endpoint": "p%d" % (i % 2000), "class": "c", "severity": "low", "title": "q", "reaches": ["app", "db"], "match": {"rule_any": [], "text_any": []}} for i in range(5000)]
    m["surface"]["points"] = [{"id": "k%d" % i, "label": "/area%d/page%d" % (i % 6, i), "kind": "page", "state": "clean"} for i in range(300)]
    m["surface"]["links"] = [{"agent": "a1", "point": "k%d" % i, "recorded": True, "time": None} for i in range(300)]
    m["map"] = annotate(m)
    return out


# ---------------------------------------------------------------- the harness page
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>harness</title><link rel="stylesheet" href="/page.css"></head><body><div id="root"></div><script type="module" src="/page.js"></script></body></html>"""
PAGE_CSS = "html, body { margin: 0; height: 100%; background: #080b0a; } #root { height: 100%; }"
PAGE_JS = """
// frames come from a timer: headless Edge drops any page with a WebGL canvas to one animation frame a second after about 13 s
const real = window.requestAnimationFrame.bind(window), live = new Set(), raf = (f) => setTimeout(() => f(performance.now()), 16), caf = (k) => clearTimeout(k);
window.requestAnimationFrame = (f) => { const k = raf((t) => { live.delete(k); f(t); }); live.add(k); return k; };
window.cancelAnimationFrame = (k) => { live.delete(k); caf(k); };
window.pending = () => live.size; window.errors = []; window.selected = []; window.prefs = {};
addEventListener("error", (e) => errors.push(String(e.message))); addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.stack || e.reason)));
document.addEventListener("securitypolicyviolation", (e) => errors.push("csp " + e.violatedDirective));
const cerr = console.error; console.error = (...a) => { errors.push(a.join(" ").slice(0, 1500)); cerr(...a); };
import("/static/views/target.js").then((m) => { window.mod = m; });
window.open3d = async (model) => {
  window.model = model; const root = document.getElementById("root");
  window.view = mod.mount(root, { select: (s) => { selected.push(s); window.model = { ...window.model, selection: s.kind ? s : null }; view.update(window.model); }, openFeed() {}, pref: (k, v) => (v === undefined ? prefs[k] : (prefs[k] = v)) });
  view.update(model); await view.ready; for (let i = 0; i < 1800 && !view.debug().ready && !view.debug().failed; i++) await new Promise((r) => raf(r));
  await new Promise((r) => raf(() => raf(r))); return view.debug().ready;
};
window.settle = async () => { let a = "", n = 0; while (n++ < 400) { await new Promise((r) => raf(r)); const d = view.debug(), b = JSON.stringify([d.camera, d.agents.map((x) => x.radius)]); if (a === b) return true; a = b; } return false; };
window.pixel = (x, y, r = 1) => { view.debug(); const c = document.querySelector("canvas"), k = c.width / c.clientWidth, t = document.createElement("canvas"); t.width = t.height = 2 * r + 1; const g = t.getContext("2d"); g.drawImage(c, Math.round(x * k) - r, Math.round(y * k) - r, 2 * r + 1, 2 * r + 1, 0, 0, 2 * r + 1, 2 * r + 1); const d = g.getImageData(0, 0, 2 * r + 1, 2 * r + 1).data; let best = [0, 0, 0]; for (let i = 0; i < d.length; i += 4) if (d[i] + d[i + 1] + d[i + 2] > best[0] + best[1] + best[2]) best = [d[i], d[i + 1], d[i + 2]]; return best; };
window.spread = () => { view.debug(); const c = document.querySelector("canvas"), t = document.createElement("canvas"); t.width = 160; t.height = 100; const g = t.getContext("2d"); g.drawImage(c, 0, 0, 160, 100); const d = g.getImageData(0, 0, 160, 100).data, s = new Set(); for (let i = 0; i < d.length; i += 4) s.add((d[i] >> 3) + "," + (d[i + 1] >> 3) + "," + (d[i + 2] >> 3)); return s.size; };
window.fps = async (n) => { const t = performance.now(); let cost = 0; let i = 0; for (; i < n && performance.now() - t < 5000; i++) { await Promise.race([new Promise((r) => real(r)), new Promise((r) => setTimeout(r, 1000))]); const a = performance.now(); view.debug(); cost += performance.now() - a; } return [i * 1000 / (performance.now() - t), cost / i]; };      // by the clock too: a tab behind another gets no frames at all, and the call would outlast the socket
// mounts a model, looks at it from far, near, with an agent and an endpoint selected; says what broke and what it cost
window.tryOut = async (model) => {
  const out = { error: "", labels: 0, apply: 0, frame: 0 }; errors.length = 0; prefs = {};
  try {
    await open3d(model); let t = performance.now(); view.update({ ...model, live: false }); out.apply = performance.now() - t;
    const look = () => { t = performance.now(); const d = view.debug(); out.frame = Math.max(out.frame, performance.now() - t); out.labels = Math.max(out.labels, document.querySelectorAll(".tv-label").length); const bad = [...d.agents, ...d.endpoints, d.camera].find((o) => Object.values(o).some((v) => typeof v === "number" && !isFinite(v))); if (bad) out.error = "not a number: " + JSON.stringify(bad); return d; };
    let d = look(); for (let i = 0; i < 3; i++) document.querySelector("[data-act=in]").click(); await settle(); look();
    for (const s of [d.agents[1] && { kind: "agent", id: d.agents[1].id }, d.endpoints[0] && { kind: "endpoint", id: d.endpoints[0].id }]) if (s) { view.update({ ...model, live: false, selection: s }); await settle(); look(); }
  } catch (e) { out.error = String(e && e.stack || e).slice(0, 300); }
  if (errors.length) out.error += " " + errors.join(" | ").slice(0, 300);
  try { view.destroy(); } catch (e) { out.error += " destroy: " + e; } document.getElementById("root").replaceChildren(); return out;
};
// what 20 mounts leave behind: listeners outside the view, observers, timers, GPU objects, live contexts, DOM nodes
window.leaks = async (model, times) => {
  const undo = [], wrap = (o, k, f) => { const was = o[k]; o[k] = f(was); undo.push(() => { o[k] = was; }); }, n = { listeners: 0, observers: 0, timers: 0, buffers: 0, programs: 0, arrays: 0, contexts: 0, nodes: 0 }, timers = new Set(), ctx = [], G = WebGL2RenderingContext.prototype;
  const far = (t) => t === window || t === document || t instanceof MediaQueryList;
  wrap(EventTarget.prototype, "addEventListener", (was) => function (...a) { if (far(this)) n.listeners++; return was.apply(this, a); }); wrap(EventTarget.prototype, "removeEventListener", (was) => function (...a) { if (far(this)) n.listeners--; return was.apply(this, a); });
  wrap(ResizeObserver.prototype, "observe", (was) => function (...a) { n.observers++; return was.apply(this, a); }); wrap(ResizeObserver.prototype, "disconnect", (was) => function () { n.observers--; return was.call(this); });
  [["Buffer", "buffers"], ["Program", "programs"], ["VertexArray", "arrays"]].forEach(([k, c]) => { wrap(G, "create" + k, (was) => function () { n[c]++; return was.call(this); }); wrap(G, "delete" + k, (was) => function (x) { if (x) n[c]--; return was.call(this, x); }); });
  wrap(HTMLCanvasElement.prototype, "getContext", (was) => function (...a) { const g = was.apply(this, a); if (g instanceof WebGL2RenderingContext && !ctx.includes(g)) ctx.push(g); return g; });
  wrap(window, "setTimeout", (was) => (f, ms) => { const k = was(() => { timers.delete(k); f(); }, ms); timers.add(k); return k; }); wrap(window, "clearTimeout", (was) => (k) => { timers.delete(k); was(k); });
  const nodes = document.querySelectorAll("*").length;
  for (let i = 0; i < times; i++) { await open3d(model); document.querySelector("[data-act=in]").click(); view.debug(); view.destroy(); }
  await new Promise((r) => raf(() => raf(r))); undo.reverse().forEach((f) => f()); n.timers = timers.size; n.contexts = ctx.filter((g) => !g.isContextLost()).length; n.nodes = document.querySelectorAll("*").length - nodes; n.frames = pending(); n.made = ctx.length; return n;
};
"""


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".js": "text/javascript"}

    def end_headers(self):
        self.send_header("Content-Security-Policy", "default-src 'self'")        # as agent_monitor/server.py sends it
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, *a):
        pass


def run(tmp, shots):
    site = os.path.join(tmp, "site")
    shutil.copytree(os.path.join(APP, "static"), os.path.join(site, "static"))
    for name, text in (("index.html", PAGE), ("page.css", PAGE_CSS), ("page.js", PAGE_JS)):
        with open(os.path.join(site, name), "w", encoding="utf-8") as f:
            f.write(text)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", uihelp.free_port()), functools.partial(Handler, directory=site))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = uihelp.free_port()
    edge = subprocess.Popen([uihelp.EDGE, *uihelp.browser_args(), "--headless=new", "--remote-debugging-port=%d" % port, "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1440,900", "--no-first-run",
                             "--enable-unsafe-swiftshader", "--disable-extensions", "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ws = None
    try:
        ws = uihelp.connect(WS, port)
        ws.call("Page.bringToFront")        # an extension's welcome tab in front stops this page's frames
        ws.s.settimeout(300)        # a cold GPU process can hold the first page load and the first WebGL frame for a long time
        checks(ws, "http://127.0.0.1:%d/" % srv.server_address[1], shots)
    finally:
        try:
            ws and ws.call("Browser.close")
        except Exception:
            pass
        try:
            edge.wait(10)
        except subprocess.TimeoutExpired:
            edge.kill()
            edge.wait(10)
        srv.shutdown()


def checks(ws, url, shots):
    def js(code):
        r = ws.call("Runtime.evaluate", expression=code, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(json.dumps(r["exceptionDetails"])[:900])
        return r["result"].get("value")

    def load(w=1440, h=860):
        ws.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False)
        ws.call("Page.navigate", url=url)
        for _ in range(200):
            if js("location.pathname === '/' && !!window.mod"):
                return
            time.sleep(0.05)
        raise RuntimeError("the harness page did not load")

    def mouse(kind, x, y, **k):
        ws.call("Input.dispatchMouseEvent", type=kind, x=x, y=y, **k)

    def stage(p):
        b = js("(() => { const b = document.querySelector('.tv-stage').getBoundingClientRect(); return [b.left, b.top]; })()")
        return p["x"] + b[0], p["y"] + b[1]

    def click(p):
        x, y = stage(p)
        mouse("mouseMoved", x, y)
        mouse("mousePressed", x, y, button="left", clickCount=1)
        mouse("mouseReleased", x, y, button="left", clickCount=1)

    def shot(name):
        js("settle()")
        time.sleep(0.3)
        ws.call("Page.bringToFront")        # a tab behind another never answers captureScreenshot
        path = os.path.join(shots, name + ".png")
        with open(path, "wb") as f:
            f.write(base64.b64decode(ws.call("Page.captureScreenshot", format="png")["data"]))
        print("screenshot " + path, flush=True)

    dbg = lambda: js("view.debug()")
    act = lambda a: js("document.querySelector('[data-act=%s]').click()" % a)
    overlap = lambda d: [(a["text"], b["text"]) for i, a in enumerate(d["labels"]) for b in d["labels"][i + 1:] if a["visible"] and b["visible"]
                         and a["box"][0] < b["box"][2] and b["box"][0] < a["box"][2] and a["box"][1] < b["box"][3] and b["box"][1] < a["box"][3]]
    by = lambda rows, i: next(r for r in rows if r["id"] == i)

    # an unknown host
    load()
    js("open3d(%s)" % json.dumps(map_model()))
    print("frame rate: %.0f fps, %.1f ms a frame on the page's thread" % tuple(js("fps(90)")), flush=True)
    far_side(js, dbg, act, by)
    js("view.destroy()")
    m = base_model()
    js("prefs.camera = {az: 0, pitch: .3, zoom: 1, auto: false}")
    ok(js("open3d(%s)" % json.dumps(m)) is True, "unknown host: the view starts", js("errors"))
    d = dbg()
    ok(len(d["agents"]) == 9 and len(d["endpoints"]) == 16, "unknown host: agents and endpoints as in the model")
    kinds = sorted(p["kind"] for p in d["probes"])
    ok(len(kinds) == 12 and kinds.count("flight") == 2 and kinds.count("blocked") == 2 and kinds.count("breach") == 4 and kinds.count("tested") == 4, "probes: one per link, by kind", kinds)
    ok(len(d["shafts"]) == 2 and all(s["depth"] == 0 and 0.8 < s["endRadius"] / 200 < 1 for s in d["shafts"]), "unknown host: a breach stops just inside the shell", d["shafts"])
    ok(len(d["layers"]) == 1 and not d["assets"] and not d["markers"], "unknown host: no inner layers, assets or markers")
    ok(js("document.querySelector('[data-act=cut]').hidden"), "unknown host: no cutaway button")
    ok(all(a["gap"] > 60 for a in d["agents"]), "agents float outside the shell")
    before = {e["id"]: (e["x"], e["y"]) for e in d["endpoints"]}
    m["surface"]["points"].append({"id": "new1", "label": "/injection/new", "kind": "injection", "state": "untested"})
    js("view.update(%s)" % json.dumps(m))
    d = dbg()
    ok(len(d["endpoints"]) == 17 and all(abs(e["x"] - before[e["id"]][0]) < 0.5 and abs(e["y"] - before[e["id"]][1]) < 0.5 for e in d["endpoints"] if e["id"] in before), "a new endpoint does not move the others")
    ok(js("(async () => { model.live = false; view.update({...model, live: false}); await settle(); await new Promise((r) => setTimeout(r, 200)); return !view.debug().running && pending() === 0; })()"), "nothing moves: no frame loop")
    js("view.destroy()")

    # a host with a map
    # the ticker has a finding in its level's colour
    m2 = base_model()
    m2["events"] = [{"time": "2026-01-01T10:00:0%dZ" % i, "text": "x", "level": level, "state": "finding", "agent": None, "who": level, "what": "/x"} for i, level in enumerate(("critical", "error"))]
    js("open3d(%s)" % json.dumps(m2))
    js("for (const [k, v] of [['--am-lv-critical', 'rgb(1, 1, 1)'], ['--am-lv-error', 'rgb(2, 2, 2)']]) document.documentElement.style.setProperty(k, v)")
    got = js("['critical', 'error'].map((l) => getComputedStyle(document.querySelector('.al-event.' + l + ' .al-who')).color)")
    ok(got == ["rgb(1, 1, 1)", "rgb(2, 2, 2)"], "ticker: a critical finding is not in the colour of an error", got)
    js("view.destroy(); for (const k of ['--am-lv-critical', '--am-lv-error']) document.documentElement.style.removeProperty(k)")
    js("prefs = {camera: {az: 0, pitch: .3, zoom: 1, auto: false}}; selected.length = 0")
    m = map_model()
    ok(js("open3d(%s)" % json.dumps(m)) is True, "known host: the view starts", js("errors"))
    js("settle()")
    d = dbg()
    ok(len(d["endpoints"]) == 32 and sum(not e["onMap"] for e in d["endpoints"]) == 1, "known host: all map endpoints, and the extra one marked")
    ok([x["id"] for x in d["layers"]] == ["shell", "app", "core"] and len(d["assets"]) == 4, "known host: layers and assets from the start")
    r = {x["id"]: x["radius"] for x in d["layers"]}
    s = {x["id"]: x for x in d["shafts"]}
    ok(set(s) == {"v-db", "v-app", "finding:f2"}, "shafts: found vulnerabilities and the finding the map lacks", list(s))
    ok(s["v-db"]["depth"] == 2 and s["v-db"]["asset"] == "db" and s["v-db"]["crosses"] == ["app", "core"] and s["v-db"]["endRadius"] < r["core"], "shaft depth: through the layers to the asset", s["v-db"])
    ok(s["v-app"]["depth"] == 1 and abs(s["v-app"]["endRadius"] - r["app"]) < 1 and s["v-app"]["asset"] is None, "shaft depth: to a layer", s["v-app"])
    ok(s["finding:f2"]["depth"] == 0 and not s["finding:f2"]["onMap"] and s["finding:f2"]["endRadius"] > r["app"], "a finding not on the map stops just inside the shell", s["finding:f2"])
    marks = {x["id"]: x["state"] for x in d["markers"]}
    ok(marks == {"v-db": "found", "v-app": "found", "v-os": "unfound", "v-files": "unfound", "v-api": "unfound", "v-sess": "missed"}, "markers: unfound, found, missed", marks)
    fig = lambda k: js("document.querySelector('[data-fig=%s]').textContent" % k)
    ok(fig("touched") == "10 / 31 endpoints" and fig("vulns").startswith("2 / 6 found · 1 missed · 1 not on the map"), "readout: touched and found of total", [fig("touched"), fig("vulns")])
    vis = [x for x in d["labels"] if x["visible"]]
    near = {"agent:" + a["id"] for a in d["agents"] if a["front"]} | {"ep:" + i for i in ("e-injection1", "e-client-side1", "e-file1") if by(d["endpoints"], i)["front"]} | {"belt"}
    ok({x["key"] for x in vis} == near, "far view: the names of agents, breached endpoints and the band off the map only, on the near side", [x["key"] for x in vis])
    ok(not overlap(d), "far view: no label overlaps another", overlap(d))
    ok(js("spread()") > 12, "the canvas is not blank", js("spread()"))
    mid, bg = s["v-db"]["mid"], js("pixel(3, 3)")
    px = js("pixel(%f, %f, 2)" % (mid["x"], mid["y"]))
    ok(px[0] > bg[0] + 90 and px[0] > px[2] + 20, "a found shaft is drawn where the model puts it", [px, bg])
    shot("far")

    act("cut")
    d = dbg()
    ok(d["cut"] and js("document.querySelector('[data-act=cut]').getAttribute('aria-pressed')") == "true" and js("prefs.cut") is True, "cutaway: on, and kept")
    ok(any(x["key"] == "asset:db" and x["visible"] for x in d["labels"]) and not overlap(d), "cutaway: assets are named, no overlap", overlap(d))
    shot("cutaway")
    act("cut")

    # what is said over the scene, and who stands where
    sub = {x["key"]: x["sub"] for x in d["labels"]}
    ok(sub["ep:e-injection1"] == "breached · depth 3 · database" and sub["ep:e-file1"].startswith("breached") and "depth" not in sub["ep:e-file1"], "a breach's label has its depth where the map gives one, and nothing where not", sub)
    gap = lambda a, b: sum((p - q) ** 2 for p, q in zip(a["pos"], b["pos"])) ** 0.5
    near = [(a["id"], b["id"], round(gap(a, b))) for i, a in enumerate(d["agents"]) for b in d["agents"][i + 1:] if gap(a, b) < (90 if "a0" in (a["id"], b["id"]) else 45)]
    ok(not near, "no two agents sit on each other", near)
    text = lambda s: js("[...document.querySelectorAll(%s)].filter(e=>e.offsetParent).map(e=>e.textContent).join('|')" % json.dumps(s))
    ok("LIVE" in text(".al-head") and "9 agents, 4 running · 2 waiting on the model" in text(".al-head") and "32 endpoints · 3 breached" in text(".al-head"), "the LIVE line counts agents, endpoints and breaches", text(".al-head"))
    ok("judged clean" in text(".tv-legend [data-key]") and " judged clean" in text(".tv-hud [data-fig=shell]"), "the legend and SHELL say judged clean", text(".tv-legend [data-key]"))
    ok("inferred" not in text(".tv-legend [data-key]") and "missed" in text(".tv-legend [data-key]"), "the legend at rest: no kinds of probe, as every line is a plain trail")
    picked = {"kind": "agent", "id": "a1", "focus": {"kind": "agent", "id": "a1"}}
    js("view.update(%s)" % json.dumps({**m, "selection": picked}))
    ok("inferred" in text(".tv-legend [data-key]") and "missed" in text(".tv-legend [data-key]"), "the legend has what this run shows")
    plain = copy.deepcopy(m)
    plain["surface"]["links"] = [k for k in plain["surface"]["links"] if k["recorded"] and k["point"] not in ("auth2", "info2")]
    js("view.update(%s)" % json.dumps({**plain, "selection": picked}))
    ok("inferred" not in text(".tv-legend [data-key]") and "tested" in text(".tv-legend [data-key]"), "the legend leaves out what this run does not show", text(".tv-legend [data-key]"))
    js("view.update(%s); settle()" % json.dumps(plain))
    # another plugin's colours reach the scene
    js("document.documentElement.style.setProperty('--am-pt-vulnerable', 'rgb(40, 80, 255)'); view.update({...model, look: 7}); settle()")
    d = dbg()
    mid = {x["id"]: x for x in d["shafts"]}["v-db"]["mid"]
    px = js("pixel(%f, %f, 2)" % (mid["x"], mid["y"]))
    ok([round(255 * v) for v in d["colours"]["vulnerable"]] == [40, 80, 255] and px[2] > px[0] + 20, "a change of look: the scene reads the tokens again", [d["colours"]["vulnerable"], px])
    js("document.documentElement.style.removeProperty('--am-pt-vulnerable'); view.update({...model, look: 8})")
    js("view.destroy()")
    # no map, but the framework says how deep
    own = base_model()
    next(p for p in own["surface"]["points"] if p["id"] == "injection1")["depth"] = 3
    js("open3d(%s)" % json.dumps(own))
    d = dbg()
    sub = {x["key"]: x["sub"] for x in d["labels"]}
    ok(len(d["layers"]) == 3 and {s["id"]: s["depth"] for s in d["shafts"]} == {"injection1": 2, "client-side1": 0} and sub["ep:injection1"] == "breached · depth 3" and sub["ep:client-side1"] == "breached",
       "no map: a breach goes as deep as the framework says, and one of unknown depth stays at breached", [d["shafts"], sub])
    js("view.destroy()")
    js("open3d(%s)" % json.dumps({**base_model(), "run": None, "agents": [], "figures": {}, "conversations": [], "surface": {"points": [], "links": []}}))
    ok("no run on the wire" in text(".tv-standby") and not text(".tv-ctl") and not text(".tv-hud"), "nothing running: the view says so, without controls", text(".tv-stage"))
    js("view.destroy()")
    js("prefs = {camera: {az: 0, pitch: .3, zoom: 1, auto: false}}; selected.length = 0")
    js("open3d(%s)" % json.dumps(m))
    js("settle()")

    # drag, zoom, size
    a = dbg()
    mouse("mouseMoved", 1000, 200); mouse("mousePressed", 1000, 200, button="left", clickCount=1)
    for i in range(1, 6):
        mouse("mouseMoved", 1000 + 24 * i, 200 + 4 * i, button="left", buttons=1)
    mouse("mouseReleased", 1120, 220, button="left", clickCount=1)
    b = dbg()
    ok(abs(b["camera"]["az"] - a["camera"]["az"]) > 0.3 and abs(by(b["agents"], "a1")["x"] - by(a["agents"], "a1")["x"]) > 30 and b["selected"] is None and not js("selected.length"), "drag turns the view and selects nothing")
    mouse("mouseWheel", 1000, 300, deltaX=0, deltaY=-300)
    js("settle()")
    z = dbg()
    ok(z["camera"]["zoom"] > b["camera"]["zoom"] * 1.2, "wheel zooms in")
    act("out"); js("settle()")
    ok(dbg()["camera"]["zoom"] < z["camera"]["zoom"], "the minus button zooms out")
    time.sleep(0.35)
    ok(abs(js("prefs.camera.az") - b["camera"]["az"]) < 0.01, "the camera is kept through api.pref")
    size = lambda v: js("(() => { const n = document.querySelector('[data-act=size]'); n.value = %d; n.dispatchEvent(new Event('input')); return view.debug(); })()" % v)
    small, big = size(60), size(160)
    ok(abs(small["layers"][0]["radius"] - 120) < 1 and abs(big["layers"][0]["radius"] - 320) < 1 and abs(big["layers"][2]["radius"] / small["layers"][2]["radius"] - 160 / 60) < 0.01, "size: shell and layers grow together")
    ga, gb = by(small["agents"], "a1"), by(big["agents"], "a1")
    ok(gb["radius"] > ga["radius"] + 190 and abs(ga["gap"] - gb["gap"]) < 6 and js("prefs.size") == 160, "size: agents keep their distance from the shell", [ga["gap"], gb["gap"]])
    act("reset"); time.sleep(1.8)
    d = dbg()
    ok(d["size"] == 100 and abs(d["camera"]["zoom"] - 1) < 0.01 and d["auto"], "reset view: size, zoom and idle spin")
    # CI's Windows runner has OS animations off, so the page would otherwise ask for reduced motion
    ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion", "value": "no-preference"}])
    x0 = d["camera"]["az"]; mouse("mouseMoved", 5, 5)
    until = time.time() + 30  # a software-rendered frame can take long: wait for the turn, not for a fixed time
    while dbg()["camera"]["az"] == x0 and time.time() < until:
        time.sleep(0.1)
    ok(dbg()["camera"]["az"] != x0, "idle spin turns the view")
    ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion", "value": "reduce"}])
    until = time.time() + 30  # the frame loop ends once reduced motion has taken hold; a spin would keep it running
    while dbg()["running"] and time.time() < until:
        time.sleep(0.1)
    x0 = dbg()["camera"]["az"]; time.sleep(0.4)
    ok(dbg()["camera"]["az"] == x0, "reduced motion: no idle spin")
    ws.call("Emulation.setEmulatedMedia", features=[])
    js("view.destroy(); prefs = {camera: {az: 0, pitch: .3, zoom: 1, auto: false}}"); js("open3d(%s)" % json.dumps(m)); js("settle()")

    # focus and clear
    click(by(dbg()["agents"], "a1")); js("settle()")
    d = dbg()
    ok(js("selected.at(-1)") == {"kind": "agent", "id": "a1"} and d["selected"] == {"kind": "agent", "id": "a1"}, "click an agent: selected", js("selected"))
    w, h = js("[document.querySelector('.tv-stage').clientWidth, document.querySelector('.tv-stage').clientHeight]")
    p = by(d["agents"], "a1")
    ok(abs(p["x"] - w / 2) < 4 and abs(p["y"] - h / 2) < 4, "agent focus: centred", [p["x"], p["y"], w, h])
    texts = [x["text"] for x in d["labels"] if x["visible"]]
    ok(sum(x["key"].startswith("call:") and x["visible"] for x in d["labels"]) == 5 and "/injection/a" in texts and "/injection/b" in texts, "agent focus: last calls and endpoints are named", texts)
    ok(js("[...document.querySelectorAll('.tv-label')].some((n) => n.textContent.includes('<b>run_shell</b>')) && !document.querySelector('.tv-label b')"), "labels are plain text")
    ok({e["id"] for e in d["endpoints"] if e["lit"]} == {"e-injection1", "e-injection2"} and not overlap(d), "agent focus: the rest is dimmed, no overlap", overlap(d))
    shot("agent")
    click({"x": w - 60, "y": h * 0.75}); js("settle()")
    d = dbg()
    ok(d["selected"] is None and js("selected.at(-1)") == {"kind": None, "id": None} and abs(d["camera"]["zoom"] - 1) < 0.01, "an empty click clears")
    click(by(d["endpoints"], "e-injection1")); js("settle()")
    d = dbg()
    ok(js("selected.at(-1)") == {"kind": "endpoint", "id": "injection1"}, "click a breach: its endpoint is selected", js("selected.at(-1)"))
    s = by(d["shafts"], "v-db")
    ok(((s["x"] - s["end"]["x"]) ** 2 + (s["y"] - s["end"]["y"]) ** 2) ** 0.5 > 200 and s["visible"] and s["end"]["visible"], "breach focus: the shaft is seen side-on", s)
    ok(not overlap(d), "breach focus: no label overlaps another", overlap(d))
    shot("breach")
    js("view.update({...model, selection: {kind: 'agent', id: 'a3'}})")
    ok(dbg()["selected"] == {"kind": "agent", "id": "a3"}, "a selection from the shell is followed")

    js("view.update({...model, selection: null})"); js("settle()")
    m2 = copy.deepcopy(m)
    m2["surface"]["points"].append({"id": "file2", "label": "/file/b", "kind": "other", "state": "vulnerable"})
    m2["surface"]["points"] = [p for i, p in enumerate(m2["surface"]["points"]) if p["id"] != "file2" or i == len(m2["surface"]["points"]) - 1]
    m2["findings"].append({"id": "f3", "rule": "odd", "level": "note", "title": "elsewhere", "location": "/nowhere", "agent": "a3", "time": None})
    m2["map"]["extras"] = {"points": ["stray", "file2"], "findings": ["f1", "f3"]}        # not what the view would work out for itself
    m2["map"]["figures"] = {"endpoints_touched": 21, "endpoints_total": 31, "vulns_found": 5, "vulns_total": 6}
    e = next(e for e in m2["map"]["endpoints"] if e["id"] == "e-file2")
    e.update(point="file2", points=["file2"], state="vulnerable")
    js("view.update(%s)" % json.dumps(m2))
    d = dbg()
    ok({x["id"] for x in d["shafts"] if not x["onMap"]} == {"finding:f1", "finding:f3", "point:file2"} and fig("touched") == "21 / 31 endpoints" and fig("vulns").startswith("5 / 6 found"),
       "what is off the map, and the figures, are the map's own answer", [[x["id"] for x in d["shafts"]], fig("touched"), fig("vulns")])
    js("view.update({...%s, selection: {kind: 'finding', id: 'f3'}})" % json.dumps(m2)); js("settle()")
    d = dbg()
    ok(d["selected"] == {"kind": "endpoint", "id": "finding:f3"}, "a selected finding is followed", d["selected"])
    js("view.update({...%s, selection: null})" % json.dumps(m2)); js("settle()")
    click(by(dbg()["endpoints"], "finding:f3"))
    ok(js("selected.at(-1)") == {"kind": "finding", "id": "f3"}, "click a finding that has no endpoint: the finding is selected", js("selected.at(-1)"))

    js("view.update(%s)" % json.dumps(path_model()))
    d = {x["id"]: x["endpoint"] for x in dbg()["shafts"] if x["id"].startswith("finding:")}
    ok(d == {"finding:p1": "finding:p1", "finding:p2": "e-injection1", "finding:p3": "e-injection2", "finding:p4": "finding:p4"},
       "a finding off the map lies on an endpoint by whole path segments", d)

    # another run: its own camera, and nothing of the last run's saved under it. The preferences and the model change in one
    # step, as in the shell: between two calls the last run's pending save (250 ms) could land in the new run's preferences
    m3 = map_model()
    m3["run"] = {**m3["run"], "id": "r2"}
    js("prefs = {camera: {az: 1, pitch: .5, zoom: 1.2, auto: false}, cut: true}; view.update(%s)" % json.dumps(m3))
    d = dbg()
    ok(abs(d["camera"]["az"] - 1) < 0.01 and abs(d["camera"]["zoom"] - 1.2) < 0.01 and d["cut"] and d["selected"] is None, "another run: its own camera and cutaway", d["camera"])
    time.sleep(0.4)
    ok(js("prefs.camera.az") == 1, "another run: its saved camera is not overwritten")
    js("prefs = {camera: {az: 0, pitch: .3, zoom: 1, auto: false}}"); js("view.update(%s)" % json.dumps(m))

    # context loss, destroy, no WebGL
    r = js("""(async () => { const x = document.querySelector('canvas').getContext('webgl2').getExtension('WEBGL_lose_context'); x.loseContext(); await new Promise((r) => setTimeout(r, 200)); const a = [view.debug().lost, !document.querySelector('.tv-notice').hidden];
      x.restoreContext(); await new Promise((r) => setTimeout(r, 500)); return [...a, view.debug().lost, spread() > 12]; })()""")
    ok(r == [True, True, False, True], "context loss: a notice, then the scene again", r)
    ok(js("errors.filter((e) => !/context lost/i.test(e))") == [], "no page, shader or CSP errors", js("errors"))
    r = js("(async () => { view.destroy(); await new Promise((r) => setTimeout(r, 120)); return [document.querySelectorAll('canvas').length, document.getElementById('root').childElementCount, pending()]; })()")
    ok(r == [0, 0, 0], "destroy: no canvas, no DOM, no frame loop", r)
    r = js("leaks(%s, 20)" % json.dumps(m))
    ok(r.pop("made") == 20 and not any(r.values()), "20 mounts leave no listener, observer, timer, GPU object, context or node", r)
    for name, odd in odd_models().items():
        r = js("tryOut(%s)" % json.dumps(odd))
        ok(not r["error"], "robust: " + name, r["error"])
        if name[0] == "2":
            print("%s: %.0f ms an update, %.0f ms the slowest frame, %d labels" % (name, r["apply"], r["frame"], r["labels"]), flush=True)
            ok(r["labels"] <= 320, "bounded: labels with " + name, r["labels"])
    # reduced motion switched on while a breach is still growing
    js("prefs = {camera: {az: 0, pitch: .3, zoom: 1, auto: false}}; window.mq = Object.assign(new EventTarget(), {matches: false}); window.matchMedia = () => mq")
    quiet = base_model()
    quiet["live"] = False
    js("open3d(%s)" % json.dumps(quiet)); js("settle()")
    quiet["surface"]["points"][1]["state"] = "vulnerable"
    js("view.update(%s)" % json.dumps(quiet))
    js("mq.dispatchEvent(Object.assign(new Event('change'), {matches: true}))")
    time.sleep(0.5)
    ok(js("pending()") == 0, "reduced motion during a breach's growth: the frame loop ends", js("pending()"))
    js("view.destroy()")
    r = js("(async () => { HTMLCanvasElement.prototype.getContext = () => null; prefs = {}; await open3d(model); return [prefs.fallback, !document.querySelector('.tv-notice').hidden, document.querySelector('.tv-notice').textContent.includes('WebGL')]; })()")
    ok(r == ["graph", True, True], "no WebGL: a notice and the graph fallback", r)
    js("view.destroy()")
    live_checks(ws, js, load, mouse, stage, click, shot, dbg, act, overlap, by)


def live_checks(ws, js, load, mouse, stage, click, shot, dbg, act, overlap, by):
    """The live half: assets and layers, the camera behind the card, the transcript, the effects, and what tool calls named."""
    def motion(v):
        ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion", "value": v}])

    def until(code, s=20):
        end = time.time() + s
        while time.time() < end:
            if js(code):
                return True
            time.sleep(0.05)
        return False

    def fresh(m, w=1440, h=860, side=384, above=150):
        """The view as the page has it: the header above, the card beside."""
        js("window.view && view.destroy()")
        load(w, h)
        js("""(async () => { const l = document.createElement('link'); l.rel = 'stylesheet'; l.href = '/static/base.css'; await new Promise((r) => { l.onload = r; document.head.append(l); });
          Object.assign(document.getElementById('root').style, {width: innerWidth - %d + 'px', height: innerHeight - %d + 'px'}); window.M = await import('/static/model.js'); prefs = {camera: {az: 0, pitch: .3, zoom: 1, auto: false}}; await open3d(%s);
          window.pickSel = (s) => { window.model = {...model, selection: s ? {focus: {kind: s.kind, id: s.id}, ...s} : null}; view.update(model); };
          window.goStep = (id) => { const s = M.steps(model, model.selection).find((x) => x.id === id); pickSel({...s.select, focus: s.focus}); }; await settle(); })()""" % (side, above, json.dumps(m)))

    label = lambda d, k: next((x for x in d["labels"] if x["key"] == k), None)
    away = lambda c, p: sum((a - b) ** 2 for a, b in zip(c, p)) ** 0.5
    m = busy_model()
    motion("reduce")
    fresh(m)
    d = dbg()
    shot("live-rest")

    ok(all(label(d, "agent:" + a["id"])["visible"] for a in m["agents"] if by(d["agents"], a["id"])["front"]), "a busy run at rest: every agent on the near side is named", [x["text"] for x in d["labels"] if not x["visible"]])

    # every agent is named with the transcript open, whatever side of the scene is behind it, and after a change of run (each turn here is a run of its own)
    fresh(m, 1600, 1136, 0, 310)
    lost = lambda d, box, ids: [i for i in ids for x in [label(d, "agent:" + i)] if not x or not x["visible"] or x["box"][0] < box[2] and box[0] < x["box"][2] and x["box"][1] < box[3] and box[1] < x["box"][3]]
    panel = "(() => { const s = document.querySelector('.tv-stage').getBoundingClientRect(), b = document.querySelector('.tv-dock').getBoundingClientRect(); return [b.left - s.left, b.top - s.top, b.right - s.left, b.bottom - s.top]; })()"
    turn = "(async () => { prefs = {camera: {az: %s, pitch: .3, zoom: 1, auto: false}}; view.update({...%s, run: {...model.run, id: 'turn-%s'}}); await settle(); })()"
    bad, under, named = [], 0, set()        # at each turn the agents on the near side are named; over the whole round, every one
    for k in range(12):
        js(turn % (k * 0.5236, "model", k))
        d, box = dbg(), js(panel)
        under += sum(box[0] < a["x"] < box[2] and box[1] < a["y"] < box[3] for a in d["agents"])
        near = [a["id"] for a in m["agents"] if by(d["agents"], a["id"])["front"]]
        gone = lost(d, box, near)
        named |= set(near) - set(gone)
        bad += [(k, i) for i in gone] + [(k, o) for o in overlap(d)]
    ok(under > 0 and box[2] - box[0] > 300 and box[3] - box[1] > 100 and not bad and named == {a["id"] for a in m["agents"]}, "the transcript open, all the way round: every agent is named beside it, no label overlaps", [under, box, bad, sorted(named)])
    long = {**m, "agents": [agent("n%d" % i, "<b>a name longer than the stage has room for, number %d</b> " % i * 2, None if i == 0 else "n0", "failed" if i == 1 else "running") for i in range(3)],
            "map": {**m["map"], "title": "a long title of a map " * 6}}
    js(turn % (0, "(%s)" % json.dumps(long), "long"))
    d = dbg()
    ok(not lost(d, js(panel), [i for i in ["n0", "n1", "n2"] if by(d["agents"], i)["front"]]) and not overlap(d), "another run, with very long names: every agent is named", [[x["text"][:60], x["visible"], x["box"]] for x in d["labels"]])
    fresh(m)
    d = dbg()

    # what only tool calls named
    on, off = [e for e in d["endpoints"] if e["inferred"] and e["onMap"]], [e for e in d["endpoints"] if e["inferred"] and not e["onMap"]]
    ok(len(on) == 5 and len(off) == 20 and sum(e["touches"] for e in on + off) == sum(k["count"] for k in m["surface"]["links"]), "inferred: 5 marks on the map and 20 off it, with their touches", [len(on), len(off)])
    ok(all(e["belt"] and e["radius"] > 215 for e in off) and not any(e["belt"] for e in d["endpoints"] if e["onMap"]), "off the map: a band outside the shell")
    head = js("document.querySelector('.al-head').textContent")
    ok("5 on map · 20 touched off map" in head, "the LIVE line counts probes on and off the map", head)
    ok(label(d, "belt")["visible"] and label(d, "belt")["text"].endswith("20") and not overlap(d), "the band has its name and count from afar, no label overlaps", [label(d, "belt"), overlap(d)])
    ok(js("[...document.querySelectorAll('.tv-legend [data-key]')].filter((n) => n.offsetParent).map((n) => n.dataset.key).includes('endpoint touched, not judged')"), "the legend has the touched mark")
    grown = copy.deepcopy(m)
    grown["surface"]["points"].append({"id": "/made-up/z", "label": "/made-up/z", "state": "untested", "inferred": True})
    grown["map"] = annotate(grown)
    js("view.update(%s)" % json.dumps(grown))
    was = {e["id"]: e["x"] for e in d["endpoints"]}
    ok(all(abs(e["x"] - was[e["id"]]) < 0.5 for e in dbg()["endpoints"] if e["id"] in was), "a new path off the map moves no other")
    told = copy.deepcopy(m)
    told["surface"]["points"][0].update(state="clean", inferred=False)
    told["surface"]["links"].append({"agent": "w1", "point": "/vulnerabilities/fi/", "recorded": True, "time": None})
    told["surface"]["points"][5]["state"] = "vulnerable"
    told["map"] = annotate(told)
    told["surface"]["links"].append({"agent": "w1", "point": "/vulnerabilities/fi/", "recorded": True, "time": None})
    js("view.update(%s)" % json.dumps(told))
    d2 = dbg()
    ok(not by(d2["endpoints"], "fi")["inferred"] and [p["kind"] for p in d2["probes"] if p["endpoint"] == "fi"] == ["tested"], "a recorded verdict hides the inferred mark and line on the same endpoint", [p for p in d2["probes"] if p["endpoint"] == "fi"])
    ok(js("document.querySelector('[data-fig=probes]').textContent") == "2 recorded · 25 inferred", "the readout counts every link, also those drawn as one line", js("document.querySelector('[data-fig=probes]').textContent"))
    ok(abs(by(d2["endpoints"], "/made-up/admin")["radius"] - 200) < 1 and any(s["endpoint"] == "/made-up/admin" for s in d2["shafts"]), "a breach off the map is on the shell, not in the band")
    js("view.update(model)"); js("settle()")
    p = by(dbg()["endpoints"], "/made-up/backup")
    js("pickSel({kind: 'endpoint', id: '/made-up/backup'})"); js("settle()")
    lab = label(dbg(), "ep:/made-up/backup")
    ok(lab["visible"] and "7 touches, not judged" in lab["sub"] and "not on the map" in lab["sub"], "a probe off the map can be chosen and says how often it was touched", lab)
    js("pickSel(null)"); js("settle()")

    # assets and layers
    d = dbg()
    db = by(d["assets"], "db")
    mouse("mouseMoved", *stage(db))
    ok(until("!!view.debug().labels.find((l) => l.key === 'asset:db' && l.visible)"), "an asset under the pointer is named, from afar too")
    click(db); js("settle()")
    d = dbg()
    ok(js("selected.at(-1)") == {"kind": "asset", "id": "db"} and d["selected"] == {"kind": "asset", "id": "db"}, "click an asset: selected", js("selected.at(-1)"))
    ok({s["endpoint"] for s in d["shafts"] if s["lit"]} == {"sqli"} and {e["id"] for e in d["endpoints"] if e["lit"]} == {"sqli"} and not any(a["lit"] for a in d["agents"]), "an asset: the breaches that reach it are lit, the rest is dimmed", [s for s in d["shafts"] if s["lit"]])
    ok(label(d, "asset:db")["visible"] and "reached from 1 endpoint" in label(d, "asset:db")["sub"] and not overlap(d), "an asset: named, with what reaches it, no overlap", [label(d, "asset:db"), overlap(d)])
    shot("live-asset")
    js("pickSel(null)"); js("settle()"); act("cut")
    ok(until("view.debug().labels.some((l) => l.key === 'layer:app' && l.visible)"), "cutaway: the layers are named", [x["key"] for x in dbg()["labels"]])
    js("[...document.querySelectorAll('button.tv-label')].find((n) => n.dataset.key === 'layer:app').click()"); js("settle()")
    d = dbg()
    ok(js("selected.at(-1)") == {"kind": "layer", "id": "app"} and len([s for s in d["shafts"] if s["lit"]]) == 3, "a layer's name chooses it, with every breach through it", js("selected.at(-1)"))
    act("cut"); js("pickSel(null)"); js("settle()")
    d = dbg()
    core = by(d["layers"], "core")
    o = js("(() => { const d = view.debug(), a = d.layers[0]; return d.origin; })()")
    hit = next(({"x": o["x"] + core["rim"] * c, "y": o["y"] + core["rim"] * s} for c, s in ((0, 1), (0.6, 0.8), (-0.6, 0.8), (1, 0), (-1, 0), (0.8, -0.6), (-0.8, -0.6), (0, -1))
                if js("view.debug(%f, %f).pick?.kind" % (o["x"] + core["rim"] * c, o["y"] + core["rim"] * s)) == "layer"), None)
    if hit:
        click(hit)
    ok(hit and js("selected.at(-1)") == {"kind": "layer", "id": "core"}, "an inner layer is chosen by its outline", [hit, js("selected.at(-1)")])

    # the camera follows the card, through the steps and to the next exploit
    js("pickSel(null)"); js("pickSel({kind: 'finding', id: 'h-upload'})")
    ids = js("M.steps(model, model.selection).map((s) => s.id)")
    ok(ids == ["endpoint", "vuln", "layer:shell", "layer:app", "layer:core", "asset:fs", "asset:os", "agent"], "the steps of a breach that reaches two assets", ids)
    seen = {}
    for i in ids:
        js("goStep(%s)" % json.dumps(i)); js("settle()")
        d = seen[i] = dbg()
        if i == "layer:app":
            shot("live-breach-step")
    up = by(seen["endpoint"]["shafts"], "upload-shell")
    ok(abs(away(seen["endpoint"]["camera"]["t"], [0, 0, 0]) - 200) < 1 and away(seen["vuln"]["camera"]["t"], seen["endpoint"]["camera"]["t"]) > 15, "a step: the way in on the shell, then a point along the breach", [seen["endpoint"]["camera"]["t"], seen["vuln"]["camera"]["t"]])
    ok(abs(away(seen["layer:app"]["camera"]["t"], [0, 0, 0]) - by(d["layers"], "app")["radius"]) < 2 and away(seen["asset:fs"]["camera"]["t"], [0, 0, 0]) < 200 and seen["asset:fs"]["selected"] == {"kind": "asset", "id": "fs"} and away(seen["asset:fs"]["camera"]["t"], seen["asset:os"]["camera"]["t"]) > 10,
       "a step: where the breach crosses the layer, then each asset", [seen["layer:app"]["camera"]["t"], up["crosses"]])
    ok(max(abs(seen[i]["camera"]["az"] - seen["endpoint"]["camera"]["az"]) for i in ids[:-1]) < 0.01, "the steps of one exploit are seen from one side")
    ok(seen["agent"]["selected"] == {"kind": "agent", "id": "w1"}, "the last step is the agent")
    js("goStep('endpoint')"); js("settle()")
    a = dbg()
    js("(() => { const n = M.sequence(model, model.selection).next; pickSel(n); })()"); js("settle()")
    b = dbg()
    ok(a["selected"]["id"] == "upload" and b["selected"]["id"] == "sqli" and away(a["camera"]["t"], b["camera"]["t"]) > 60, "the next exploit: the camera flies to it", [a["selected"], b["selected"]])

    # a drag ends the easing at once
    motion("no-preference")
    ok(until("(pickSel(null), true)") and js("settle()"), "back to the whole target")
    js("pickSel({kind: 'finding', id: 'h-xss_r'})")
    start = stage({"x": 500, "y": 90})
    mouse("mouseMoved", *start); mouse("mousePressed", *start, button="left", clickCount=1)
    mouse("mouseMoved", start[0] + 12, start[1], button="left", buttons=1)
    d = dbg()
    ok(all(abs(d["goal"][k] - d["camera"][k]) < 1e-6 for k in ("az", "pitch", "zoom")) and away(d["goal"]["t"], d["camera"]["t"]) < 1e-6, "a drag ends the easing at once", [d["goal"], d["camera"]])
    mouse("mouseReleased", start[0] + 12, start[1], button="left", clickCount=1)
    zoom = dbg()["camera"]["zoom"]
    js("document.getElementById('root').style.height = '600px'"); time.sleep(0.4)
    ok(abs(dbg()["camera"]["zoom"] - zoom) < 1e-6, "after a drag a new size of the stage does not take the camera back")

    # the transcript, and its place
    boxes = """(() => { const r = (n) => { const b = n.getBoundingClientRect(); return [b.left, b.top, b.right, b.bottom]; }, stage = r(document.querySelector('.tv-stage')); return {stage, tr: r(document.querySelector('.tv-dock .tr')), ctl: r(document.querySelector('.tv-ctl')), rows: document.querySelectorAll('.tr-row').length,
      over: [...document.querySelectorAll('.tv-hud, .tv-label.sel')].filter((n) => n.offsetParent && n.style.visibility !== 'hidden').map(r), camera: view.debug().camera}; })()"""
    apart = lambda p, q: p[2] <= q[0] or q[2] <= p[0] or p[3] <= q[1] or q[3] <= p[1]
    motion("reduce")
    for w, h in ((1280, 720), (1920, 1080)):
        fresh(m, w, h)
        js("pickSel({kind: 'agent', id: 'w4'})"); js("settle()")
        b, d = js(boxes), dbg()
        t, s = b["tr"], b["stage"]
        ok(b["rows"] > 5 and t[0] >= s[0] and t[1] >= s[1] and t[2] <= s[2] and t[3] <= s[3] and s[2] - t[2] < 40 and s[3] - t[3] < 40, "%dx%d: the transcript is in the bottom right corner of the stage" % (w, h), b)
        ok(apart(t, b["ctl"]) and all(apart(t, o) and apart(b["ctl"], o) for o in b["over"]) and label(d, "agent:w4")["visible"], "%dx%d: it covers no control, no readout and not the chosen agent's name" % (w, h), b)
        ok(not overlap(d), "%dx%d: no label overlaps another" % (w, h), overlap(d))
        if w == 1920:
            shot("live-agent")
    was = js(boxes)
    x, y = (was["tr"][0] + was["tr"][2]) / 2, (was["tr"][1] + was["tr"][3]) / 2
    mouse("mouseMoved", x, y); mouse("mouseWheel", x, y, deltaX=0, deltaY=-200); mouse("mousePressed", x, y, button="left", clickCount=1); mouse("mouseMoved", x - 60, y, button="left", buttons=1); mouse("mouseReleased", x - 60, y, button="left", clickCount=1)
    js("settle()")
    got = dbg()["camera"]
    ok(abs(got["az"] - was["camera"]["az"]) < 1e-6 and abs(got["zoom"] - was["camera"]["zoom"]) < 1e-6, "the wheel and a drag over the transcript leave the scene alone", [got, was["camera"]])
    js("document.querySelector('.tr-fold').click()"); js("settle()")
    b = js(boxes)
    ok(b["tr"][3] - b["tr"][1] < 40 and b["stage"][3] - b["tr"][3] < 40 and dbg()["camera"]["shift"] == 0, "folded: one line at the bottom, and the scene is in the middle again", b)
    js("document.querySelector('.tr-fold').click(); pickSel(null)")

    # a line that comes in
    send = "(() => { const add = %s; window.model = {...model, tool_lines: [...model.tool_lines, ...add]}; view.update(model); })()"
    js(send % json.dumps([line(100, "2026-01-01T10:06:00Z")])); time.sleep(0.3)
    d = dbg()
    ok(sum(d["fx"]["made"].values()) == 0 and d["fx"]["waiting"] == 0 and js("document.querySelectorAll('.tr-row').length") == 41, "reduced motion: the transcript moves, no effect is drawn", d["fx"])
    motion("no-preference")
    still = {**m, "figures": {}, "surface": {**m["surface"], "links": [{**k, "recorded": True} for k in m["surface"]["links"]]}, "agents": [{**a, "status": "waiting"} for a in m["agents"]]}
    fresh(still)
    ok(until("!view.debug().running && pending() === 0"), "at rest, with the transcript open: no frame loop")
    ok(js("view.debug().fx.made.pulse") == 0, "the lines that were there are not news")
    js(send % json.dumps([line(101, "2026-01-01T10:06:01Z", who="w2")]))
    ok(until("view.debug().fx.made.pulse === 1 && view.debug().fx.live > 0"), "a line: its agent pulses once", js("view.debug().fx"))
    ok(until("!view.debug().fx.live && !view.debug().running && pending() === 0"), "then it is still again: no frame loop", js("[view.debug().fx, view.debug().running]"))
    ok(js("view.debug().fx.made") == {"pulse": 1, "link": 0, "land": 0, "error": 0}, "a line with no probe that fits lights none", js("view.debug().fx"))
    js(send % json.dumps([line(102, "2026-01-01T10:06:02Z", "running", "w2")]))
    js("(() => { window.model = {...model, tool_lines: model.tool_lines.map((l) => (l.id === 'l102' ? {...l, status: 'error'} : l))}; view.update(model); })()")
    ok(until("view.debug().fx.made.error === 1") and js("view.debug().fx.made.pulse") == 2, "a finished error flickers, and does not pulse a second time", js("view.debug().fx"))
    ok(js("document.querySelector('[data-fig=commands]').textContent") == "42", "the readout counts the commands", js("document.querySelector('[data-fig=commands]').textContent"))
    # the probe comes after its line, as from the server: the plugin's data is asked for every 2 s
    js(send % json.dumps([line(103, "2026-01-01T10:06:10Z", who="w4")])); time.sleep(0.4)
    js("""(() => { const p = {id: '/made-up/late', label: '/made-up/late', state: 'untested', inferred: true}; window.model = {...model, map: {...model.map, extras: {...model.map.extras, points: [...model.map.extras.points, p.id]}},
      surface: {...model.surface, points: [...model.surface.points, p], links: [...model.surface.links, {agent: 'w4', point: p.id, recorded: false, time: '2026-01-01T10:06:10Z', count: 1, tool: 'shell'}]}}; view.update(model); })()""")
    ok(until("view.debug().fx.made.link === 1 && view.debug().fx.made.land === 1"), "the probe whose time fits lights up, and its path flashes where it lands", js("view.debug().fx"))
    before = js("view.debug().fx.made.pulse")
    burst = [line(200 + i, "2026-01-01T10:07:%02dZ" % (i % 60), "error" if i % 3 == 0 else "ok") for i in range(200)]
    js(send % json.dumps(burst))
    ok(until("view.debug().fx.made.pulse > %d" % before) and js("view.debug().fx.made.pulse") == before + 5, "200 lines at once: one pulse an agent", js("view.debug().fx"))
    top = 0
    for i in range(12):
        js(send % json.dumps([line(1000 + 200 * i + j, "2026-01-01T10:%02d:%02dZ" % (8 + i, j % 60), "error") for j in range(200)]))
        top = max(top, js("view.debug().fx.live"))
    ok(0 < top <= js("view.debug().fx.max") <= 48, "a flood of lines: the effects stay within their bound", top)
    js("Object.defineProperty(document, 'hidden', {configurable: true, get: () => true}); document.dispatchEvent(new Event('visibilitychange'))")
    js(send % json.dumps([line(9000, "2026-01-01T10:30:00Z")])); time.sleep(0.2)
    d = dbg()["fx"]
    ok(d["live"] == 0 and d["waiting"] == 0, "a hidden tab: no effects", d)
    js("delete document.hidden; document.dispatchEvent(new Event('visibilitychange'))")
    other = {**m, "run": {**m["run"], "id": "r9"}, "tool_lines": [line(5000 + i, "2026-01-01T11:00:00Z") for i in range(30)]}
    made = js("view.debug().fx.made")
    js("view.update(%s)" % json.dumps(other)); time.sleep(0.2)
    ok(js("view.debug().fx.made") == made and js("document.querySelector('[data-fig=commands]').textContent").startswith("30"), "another run: its lines are not news")
    ok(js("errors") == [], "live: no page, shader or CSP errors", js("errors"))
    js("view.destroy()")

    fresh(ways_model(), 1500, 860, 50, 60)
    js("prefs = {camera: {az: 2.7, pitch: .3, zoom: 1, auto: false}}; view.update({...model, run: {...model.run, id: 'ways'}}); settle()")
    ways(js, click, dbg, shot, motion, until, by, act)
    fresh(ways_model(), 1500, 860, 50, 60)
    js("prefs = {camera: {az: 2.7, pitch: .3, zoom: 1, auto: false}}; view.update({...model, run: {...model.run, id: 'boxes'}}); settle()")
    command_boxes(js, click, dbg, until, mouse, stage)
    fresh(ways_model(), 1500, 860, 50, 60)
    access_log(js, dbg, motion, until, by, overlap)


# a made-up call: seconds from now at which it began and ended
WAY_CALLS = """window.P = null; import('/static/paths-model.js').then((m) => { window.P = m; });
      window.call = (id, agent, path, from, to, text) => ({id, span_id: id, agent, conversation: 'c-' + agent, tool: 'shell', status: to === null ? 'running' : 'ok', time: new Date(Date.now() + from * 1000).toISOString(),
        started: new Date(Date.now() + from * 1000).toISOString(), ...(to === null ? {} : {ended: new Date(Date.now() + to * 1000).toISOString()}), text: text || 'curl -s -d "ip=127.0.0.1;id&Submit=Submit" ' + path + ' -o made-up.html', ...(path ? {paths: [path]} : {})});
      window.lines = (...add) => { window.model = {...model, tool_lines: [...model.tool_lines, ...add]}; view.update(model); };
      window.finish = (id) => { window.model = {...model, tool_lines: model.tool_lines.map((l) => (l.id === id ? {...l, status: 'ok', ended: new Date().toISOString()} : l))}; view.update(model); };"""


def ways(js, click, dbg, shot, motion, until, by, act):
    """The call paths in the sphere: what is bright, what it leaves behind, the pin, the filters and the levels."""
    js(WAY_CALLS)
    ok(until("!!window.P"), "call paths: the shared state loads")
    paths = lambda: {p["id"]: p for p in dbg()["paths"]}
    label = lambda d, k: next((x for x in d["labels"] if x["key"] == k and x["visible"]), None)
    way = lambda p: SHOP + "/vulnerabilities/%s/" % p
    d = dbg()
    ok(not d["paths"] and len(d["trails"]) == 7 and all(t["op"] <= 0.3 for t in d["trails"]), "at rest: every agent-to-endpoint line is a faint trail, no path is bright", [d["paths"], d["trails"]])
    ok(until("(view.debug(), !view.debug().paths.length)") and js("document.querySelectorAll('.cp-ride, .cp-hop').length") == 0, "at rest: no hop marks and no label")

    # a call in flight that goes on to an asset
    js("lines(call('c1', 'w1', '%s', 0, null))" % way("exec")); time.sleep(0.6)
    until("""(() => { const v = view.debug().labels.filter((x) => x.visible), op = (k) => (v.find((x) => x.key === k) || {}).op;
      return op('ep:exec') === 1 && v.some((x) => x.key.startsWith('asset:')) && op('ep:upload') < 0.8; })()""", 5)
    d = dbg(); p = paths().get("c1")
    ok(p and p["live"] and p["pulse"] and p["end"] == "asset", "a call in flight: its path is bright, has a pulse and goes on to the asset", d["paths"])
    ok([h["n"] for h in p["hops"]] == [1, 2, 3] and js("[...document.querySelectorAll('.cp-hop')].map((n) => n.textContent).join('')") == "123", "an asset call has three hop marks", p["hops"])
    said = js("document.querySelector('.cp-box b').textContent"); whole = js("document.querySelector('.cp-box span').textContent")
    ok(said == "shell" and whole.startswith("curl -s -d") and whole.endswith("-o made-up.html") and js("!document.querySelector('.cp-ride')"), "its box has the tool and the whole command, and it has no one-line label", [said, whole])
    ok(label(d, "ep:exec") and label(d, "ep:exec")["op"] == 1 and any(x["key"].startswith("asset:") and x["visible"] for x in d["labels"]) and label(d, "ep:upload")["op"] < 0.8, "the ends of the path are named, the other breaches stand back", [x for x in d["labels"] if x["visible"]])
    both = lambda: (time.sleep(0.12), [js("pixel(%f, %f, 2)" % (p[k]["x"], p[k]["y"])) for k in ("mid", "deep")])[1]
    seen = [both() for _ in range(6)]    # the pulse passes over a point: judge each by its clearest sample
    a, b = max((s[0] for s in seen), key=lambda c: c[1] - c[0]), max((s[1] for s in seen), key=lambda c: c[0] - c[1])
    ok(a[1] > a[0] + 40 and b[0] > b[1] + 25 and b[0] > 150, "the first part is in the accent, the part inside in the breach colour", [a, b])
    shot("ways-live")
    js("finish('c1')")
    ok(until("view.debug().paths.some((p) => p.id === 'c1' && p.fading)", 2), "a call that ends: its path fades")
    ok(until("!view.debug().paths.length", 3) and any(t["agent"] == "w1" and t["endpoint"] == "exec" and t["op"] <= 0.3 for t in dbg()["trails"]) and js("document.querySelectorAll('.cp-ride, .cp-hop').length") == 0, "then only its trail is left")

    # calls that come in already ended, more than three at once, one that touches nothing and one from long ago
    js("lines(...['sqli', 'csrf', 'fi', 'brute'].map((p, i) => call('q' + i, 'w1', '%s'.replace('X', p), -1 - i / 10, -1)), call('none', 'w2', null, 0, null, 'text: a note'), call('old', 'w1', '%s', -900, null))" % (way("X"), way("upload"))); time.sleep(0.3)
    p = paths()
    ok(sum(x["pulse"] for x in p.values()) == 3 and "none" not in p and "old" not in p, "at most three play at once; a call that touches nothing and one ten minutes old draw none", p)
    ok(until("view.debug().paths.some((p) => p.id.startsWith('q') && !%s.includes(p.id))" % json.dumps(list(p)), 4), "the fourth plays after them")
    ok(any(t["agent"] == "w1" and t["endpoint"] == "csrf" for t in dbg()["trails"]), "a call whose touch is not among the links leaves a trail too")
    ok(until("!view.debug().paths.length", 6), "all are over")
    js("lines(call('gone', 'w1', '%s', 0, null))" % way("sqli")); time.sleep(0.2)
    ok("gone" in paths(), "one more is in flight")
    js("(() => { window.model = {...model, agents: model.agents.map((a) => (a.id === 'w1' ? {...a, status: 'done'} : a))}; view.update(model); })()")
    ok(until("!view.debug().paths.length", 3), "its agent is done: the call without an end is over")
    js("(() => { window.model = {...model, agents: model.agents.map((a) => (a.id === 'w1' ? {...a, status: 'running'} : a)), tool_lines: model.tool_lines.filter((l) => l.id !== 'gone' && l.id !== 'old')}; view.update(model); })()")

    # the label pins its call
    js("lines(call('p1', 'w1', '%s', 0, null))" % way("sqli")); time.sleep(0.3)
    ok(until("view.debug().boxes.some((b) => b.id === 'p1')", 5), "its box is there", dbg()["boxes"])
    box = next(b["rect"] for b in dbg()["boxes"] if b["id"] == "p1")
    click({"x": box[0] + 40, "y": box[1] + 12})
    ok(js("P.pathState.pinned") == "p1" and js("P.pathState.follow") is False and dbg()["selected"] is None, "a click on the box pins the call and chooses nothing else", js("P.pathState"))
    js("finish('p1')"); time.sleep(0.9)
    js("lines(call('p2', 'w2', '%s', 0, null))" % way("brute")); time.sleep(0.5)
    d, p = dbg(), paths()
    ok(p["p1"]["k"] == 1 and not p["p1"]["pulse"] and len(p["p1"]["hops"]) == 3 and p["p2"]["k"] < 0.5 and not p["p2"]["pulse"] and not p["p2"]["named"], "pinned and ended: lit without a pulse, a call in flight stands far back", p)
    lit = {s["endpoint"]: s["lit"] for s in d["shafts"]}
    ok(lit["sqli"] and not lit["exec"] and not lit["upload"] and all(t["op"] < 0.2 for t in d["trails"]) and label(d, "ep:upload")["op"] < 0.5 and label(d, "ep:sqli")["op"] == 1, "a pin dims every other breach, trail and label", [lit, d["trails"][:2]])
    js("finish('p2')"); time.sleep(0.9)
    shot("ways-pinned")
    x = by(dbg()["endpoints"], "upload")
    click(x)
    ok(dbg()["selected"] == {"kind": "endpoint", "id": "upload"} and paths()["p1"]["k"] == 1, "an endpoint can still be clicked, and the pinned path stays", dbg()["selected"])
    js("pickSel(null); P.setPath({pinned: 'none'})"); d = dbg()
    ok(not d["paths"] and [a["id"] for a in d["agents"] if a["lit"]] == ["w2"], "a pinned call that touched nothing: no path, its agent is lit", [d["paths"], d["agents"]])
    js("P.setPath({follow: true, hover: 'p1'})")
    ok(0 < paths()["p1"]["k"] < 0.6 and not paths()["p1"]["named"], "the call under the pointer has a lighter preview", paths())
    js("P.setPath({hover: null})")

    # one agent
    js("P.setPath({agents: ['w1']}); lines(call('a1', 'w1', '%s', 0, null), call('a2', 'w2', '%s', 0, null))" % (way("sqli_blind"), way("csrf"))); time.sleep(0.6)
    d, p = dbg(), paths()
    ok(list(p) == ["a1"] and {t["agent"] for t in d["trails"]} == {"w1"} and len(p["a1"]["hops"]) == 2, "one agent chosen: no path and no trail of another", [p, d["trails"]])
    shot("ways-filtered")
    js("P.setPath({agents: []})")
    ok(until("view.debug().paths.length === 2", 3), "all agents again: the other call shows")
    js("finish('a2')"); act("cut"); time.sleep(0.6)        # xss_r is on the far side here, and the cutaway names every side
    named = label(dbg(), "ep:xss_r")
    js("P.setPath({hideKinds: ['xss']})"); d = dbg()
    ok(not by(d["shafts"], next(s["id"] for s in d["shafts"] if s["endpoint"] == "xss_r"))["shown"] and named and not label(d, "ep:xss_r") and label(d, "ep:upload"), "a hidden kind of finding: its breach and its name are gone, the others stay", d["shafts"])
    act("cut"); time.sleep(0.6)
    js("P.setPath({hideKinds: [], breachedLabelsOnly: true})"); d = dbg()
    ok(not label(d, "ep:sqli_blind") and label(d, "ep:upload"), "labels of breached endpoints only")
    js("P.setPath({breachedLabelsOnly: false})")
    ok(label(dbg(), "ep:sqli_blind"), "and all of them again")

    # the levels
    seen = lambda s: js("[...document.querySelectorAll('%s')].some((n) => n.offsetParent)" % s)
    js("P.setPath({level: 'less'})"); time.sleep(0.3); d = dbg()
    ok(not seen(".tv-hud.tl") and not seen(".tv-legend") and all(not x["sub"] for x in d["labels"] if x["key"].startswith("ep:")) and not any(e["shown"] for e in d["endpoints"] if e["state"] == "untested" and not e["inferred"]), "less: no facts, no legend, no second line, no untested endpoint", d["labels"])
    ok(d["trails"] and "a1" in paths() and label(d, "ep:upload") and label(d, "agent:w1"), "less: trails, paths, breached names and agents stay")
    js("P.setPath({level: 'min'})"); time.sleep(0.4); d = dbg()
    ok(not d["trails"] and not any(x["visible"] for x in d["labels"]) and {e["id"] for e in d["endpoints"] if e["shown"]} == {"sqli", "upload", "xss_r", "exec", "sqli_blind"}, "min: only the breached endpoints and the end of the path, no label", [e["id"] for e in d["endpoints"] if e["shown"]])
    ok(paths()["a1"]["pulse"] and seen(".cp-ride"), "min: the call in flight keeps its path and its label")
    js("finish('a1'); lines(call('m1', 'w1', '%s', 0, null))" % way("exec")); time.sleep(0.9)
    shot("ways-min")
    js("P.setPath({level: 'full'})"); time.sleep(0.2)
    ok(seen(".tv-hud.tl") and seen(".tv-legend") and dbg()["trails"], "full: everything is back")

    # reduced motion
    motion("reduce"); until("view.debug().paths.some((p) => p.id === 'm1' && p.k === 1 && !p.pulse)", 5); p = paths()
    ok("m1" in p and p["m1"]["k"] == 1 and not p["m1"]["pulse"], "reduced motion: the path is bright without a pulse", p)
    ok(until("!view.debug().running && pending() === 0", 3), "reduced motion: no frame loop for it")
    js("finish('m1')")
    ok(until("!document.querySelector('.cp-ride')", 3), "reduced motion: a finished path goes at once, without a frame loop")
    motion("no-preference")
    ok(js("errors") == [], "call paths: no page, shader or CSP errors", js("errors"))
    js("view.destroy()")


def command_boxes(js, click, dbg, until, mouse, stage):
    """The whole command of a call that has just become bright: its box, its own clock, the hold and the pin."""
    js(WAY_CALLS)
    ok(until("!!window.P"), "boxes: the shared state loads")
    js("P.setPath({level: 'full', follow: true, pinned: null, agents: []})")
    way = lambda p: SHOP + "/vulnerabilities/%s/" % p
    one = lambda k: next((b for b in dbg()["boxes"] if b["id"] == k), None)
    has = lambda k, more="true": "view.debug().boxes.some((b) => b.id === '%s' && (%s))" % (k, more)
    middle = lambda k: (lambda r: {"x": (r[0] + r[2]) / 2, "y": r[1] + 10})(one(k)["rect"])

    long = ("echo made-up " * 100)[:1000]
    js("lines(call('long', 'w1', '%s', 0, null, %s))" % (way("sqli"), json.dumps(long)))
    ok(until(has("long"), 5) and js("document.querySelector('.cp-box[data-call=long] span').textContent") == long and js("!document.querySelector('.cp-ride[data-call=long]')"), "a 1,000-character command is in its box whole", dbg()["boxes"])
    js("finish('long'); P.setPath({level: 'min'}); P.setPath({level: 'full'})")

    # no free place: the stage is too low for any box, then it has its height again
    js("window.high = document.getElementById('root').style.height; document.getElementById('root').style.height = '200px'")
    time.sleep(0.5)
    born = time.time()
    js("lines(call('wait', 'w1', '%s', 0, null, %s))" % (way("sqli"), json.dumps(long)))
    time.sleep(1.5)
    none = not one("wait")
    js("document.getElementById('root').style.height = window.high")
    came = until(has("wait"), 3)
    time.sleep(max(0, born + 4.6 - time.time()))
    it = one("wait")        # read once: each read takes time on a slow machine
    ok(none and came and it and it["op"] == 1, "a box with no free place comes when there is one, with its full 4 s from then", [none, came, it])
    js("finish('wait'); P.setPath({level: 'min'}); P.setPath({level: 'full'})")

    names = ["sqli", "csrf", "fi", "brute", "upload"]
    js("lines(%s)" % ", ".join("call('f%d', 'w1', '%s', -1 - %d / 10, -1)" % (i, way(p), i) for i, p in enumerate(names)))
    seen, most, full, crossed, end = set(), 0, 0, [], time.time() + 20
    while len(seen) < 5 and time.time() < end:
        if {b["id"] for b in dbg()["boxes"]} - seen:
            time.sleep(0.2)        # a fade that has just begun still reads 1
            boxes = dbg()["boxes"]
            seen |= {b["id"] for b in boxes}
            most, full = max(most, len(boxes)), max(full, sum(b["op"] == 1 for b in boxes))
            rs = [b["rect"] for b in boxes]
            crossed += [(a, b) for i, a in enumerate(rs) for b in rs[i + 1:] if a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]]
        time.sleep(0.05)
    ok(len(seen) == 5 and 0 < full <= 3 and most <= 5 and not crossed, "five calls: at most three boxes at full strength, five in all, none over another", [seen, full, most, crossed])

    ok(until("!view.debug().boxes.length && !view.debug().paths.length", 30), "in time every box is gone", dbg()["boxes"])
    js("lines(call('o1', 'w1', '%s', 0, null))" % way("sqli"))
    ok(until(has("o1"), 5), "a box for the next call", dbg()["boxes"])
    js("finish('o1')")
    ok(until("!view.debug().paths.length && " + has("o1"), 5), "its box outlives its path", dbg()["boxes"])
    ok(until(has("o1", "b.op < 1"), 20), "then it fades", dbg()["boxes"])
    ok(until("!view.debug().boxes.length && !document.querySelector('.cp-box')", 30), "and is gone", dbg()["boxes"])

    js("lines(call('h1', 'w1', '%s', 0, null), call('h2', 'w2', '%s', 0, null))" % (way("sqli"), way("csrf")))
    ok(until(has("h1") + " && " + has("h2"), 5), "two boxes", dbg()["boxes"])
    mouse("mouseMoved", *stage(middle("h1")))
    ok(until("!" + has("h2"), 30) and one("h1") and one("h1")["held"] and one("h1")["op"] == 1, "the pointer holds its box at full strength while the other goes", dbg()["boxes"])
    ok(js("!!document.querySelector('.cp-ride[data-call=h2]')"), "a call still running has its one-line label again")
    mouse("mouseMoved", 1, 1)
    ok(until(has("h1", "!b.held && b.op < 1"), 10), "left alone, it fades", dbg()["boxes"])
    js("finish('h1'); finish('h2')")

    js("lines(call('k1', 'w1', '%s', 0, null))" % way("fi"))
    ok(until(has("k1"), 5), "a box to click", dbg()["boxes"])
    click(middle("k1"))
    ok(js("P.pathState.pinned") == "k1" and dbg()["boxes"] == [] and js("!!document.querySelector('.cp-ride[data-call=k1]')"), "a click on a box pins its call; while pinned there are no boxes", js("P.pathState"))
    js("finish('k1'); P.setPath({pinned: null, follow: true, level: 'min'}); lines(call('n1', 'w1', '%s', 0, null))" % way("exec"))
    ok(until("view.debug().paths.some((p) => p.id === 'n1' && p.live)", 5) and dbg()["boxes"] == [] and js("!document.querySelector('.cp-box')"), "min: no box", dbg()["boxes"])
    js("P.setPath({level: 'full'})")
    ok(js("errors") == [], "boxes: no page, shader or CSP errors", js("errors"))
    js("view.destroy()")


def far_side(js, dbg, act, by):
    """Far-side labels are hidden while their markers stay; the DETAIL control of the facts block."""
    label = lambda d, k: next((x for x in d["labels"] if x["key"] == k), None)
    turn = lambda az: js("prefs = {camera: {az: %f, pitch: 0, zoom: 1, auto: false}}; view.update({...model, selection: null, run: {...model.run, id: 'turn%f'}}); settle()" % (az, az))
    found = None
    for i in range(8):        # a quarter turn at a time until some endpoint with a label is behind
        turn(i * math.pi / 4)
        d = dbg()
        found = next(((e, i * math.pi / 4) for e in d["endpoints"] if e["shown"] and e["visible"] and not e["front"] and label(d, "ep:" + e["id"])), None)
        if found:
            break
    ok(found, "far side: an endpoint is behind the sphere", d["endpoints"])
    if found:
        e, az = found
        key, now = "ep:" + e["id"], by(d["endpoints"], e["id"])
        ok(not label(d, key)["visible"] and now["shown"] and now["visible"], "far side: the label is hidden, its marker is not", [label(d, key), now])
        js("view.update({...model, selection: {kind: 'endpoint', id: %s, focus: null}})" % json.dumps(e["id"]))
        d = dbg()        # before the camera has turned to it
        ok(not by(d["endpoints"], e["id"])["front"] and label(d, key) and label(d, key)["visible"], "far side: the selected object keeps its label", label(d, key))
        turn(az + math.pi)
        d = dbg()
        ok(by(d["endpoints"], e["id"])["front"] and label(d, key) and label(d, key)["visible"], "far side: turned to the front, the label shows", label(d, key))
    rows = lambda: js("[...document.querySelectorAll('.tv-hud.tl [data-row]')].filter((n) => n.offsetParent).map((n) => n.dataset.row)")
    level = lambda: js("document.querySelector('.tv-detail').textContent")
    full = rows()
    ok(level() == "DETAIL full" and js("document.querySelector('.tv-detail').tagName === 'BUTTON' && !!document.querySelector('.tv-detail').ariaLabel") and "map" in full and "shell" in full, "facts: full shows every row", [level(), full])
    act("detail")
    ok(level() == "DETAIL less" and rows() == [r for r in full if r in ("target", "shell", "touched", "vulns", "breach", "requests")], "facts: less", rows())
    act("detail")
    ok(level() == "DETAIL min" and rows() == [r for r in full if r in ("target", "vulns", "breach")], "facts: min", rows())
    ok(js("localStorage.getItem('am.target.facts')") == "min", "facts: the level is kept")
    js("view.destroy(); document.getElementById('root').replaceChildren(); open3d(model)")
    ok(level() == "DETAIL min", "facts: and holds for a new mount", level())
    act("detail")
    ok(level() == "DETAIL full" and rows() == full, "facts: full again", rows())


def access_log(js, dbg, motion, until, by, overlap):
    """What the target answered: discovered and blocked marks, the miss spark, the error flash, the facts; none of it without the log's fields."""
    js("""window.P = null; import('/static/paths-model.js').then((m) => { window.P = m; }); window.plain = model;
      window.look = () => { const d = view.debug(); return JSON.stringify([document.querySelector('.tv-hud.tl').outerHTML, document.querySelector('.tv-legend').innerHTML, !!document.querySelector('.al-log, .al-rate, .al-disc, .al-login, .al-miss, .al-err, [class^=al-c-]'), 'answers' in d,
        d.endpoints.map((e) => [e.id, e.state, e.shown, 'mark' in e]), d.labels.map((l) => l.text + '|' + l.sub).sort()]); };
      window.put = (m) => { window.model = m; view.update(m); };
      window.miss = (id, path, more) => put({...model, tool_lines: [...model.tool_lines, {id, span_id: id, agent: 'w1', conversation: 'c-w1', tool: 'shell', text: 'made-up', status: 'ok', time: new Date().toISOString(), started: new Date().toISOString(), ended: new Date().toISOString(), requests: [{path, status: 404, kind: 'miss', method: 'GET'}], ...more}]});
      window.said = (path) => [...document.querySelectorAll('.tv-label')].some((n) => n.style.visibility === 'visible' && n.textContent.startsWith(path));
      window.fig = (k) => { const n = document.querySelector('[data-fig=' + k + ']'); return n && !n.parentNode.hidden ? n.textContent : null; };""")
    ok(until("!!window.P"), "access log: the shared state loads")
    before = js("look()")
    ok(json.loads(before)[2:4] == [False, False] and not any(e[3] for e in json.loads(before)[4]) and js("fig('requests')") is None, "without a log: no mark, fact, rate or legend entry of it", json.loads(before)[2:5])
    shell = js("fig('shell')")

    js("put(%s)" % json.dumps(log_model()))
    d = dbg(); marks = {e["id"]: e.get("mark") for e in d["endpoints"] if e.get("mark")}
    ok(marks == {"/made-up/info.php": "discovered", "/made-up/readme.php": "discovered", "csrf": "login"}, "a path off the map that answers is discovered, one that only led to the login page is blocked, one that also answered is neither", marks)
    ok(until("said('/made-up/info.php') && said('/made-up/readme.php') && said('/vulnerabilities/csrf/')", 5), "the new marks are named at rest", [x for x in dbg()["labels"]])
    subs = {x["key"]: x["sub"] for x in dbg()["labels"]}
    ok(subs.get("ep:/made-up/info.php") == "discovered · not on the map" and subs.get("ep:csrf") == "blocked by login", "their second lines", subs)
    ok(js("fig('requests')") == "412 · 351 ok · 38 missed · 19 to login · 4 errors" and js("fig('discovered')") == "2 not on the map", "the facts: requests and discovered", [js("fig('requests')"), js("fig('discovered')")])
    ok(int(js("fig('shell')").split()[0]) == int(shell.split()[0]) + 1 and " · 1 blocked" in js("fig('shell')"), "SHELL counts the blocked one and the touched discovered one, not the untouched", [shell, js("fig('shell')")])
    followed = log_model()
    next(e for e in followed["map"]["endpoints"] if e["id"] == "csrf")["state"] = "follow_up"
    head = js("document.querySelector('.al-head').textContent")
    ok("1 touched off map" in head, "off map counts a touched path the log marks discovered", head)
    names = js("Object.fromEntries([...document.querySelectorAll('.tv-label.agent')].map((n) => [n.dataset.id, n.firstChild.textContent]))")
    ok(names == {"w0": "goals", "w1": "worker · 9% missed", "w2": "planner · 0% missed"}, "agents carry their miss rate, one without requests none", names)
    keys = js("[...document.querySelectorAll('.tv-legend [data-key]')].filter((n) => n.offsetParent).map((n) => n.dataset.key)")
    ok({"endpoint discovered", "endpoint blocked by login", "request miss"} <= set(keys) and "known not on the map" not in keys, "the legend has the three new entries", keys)
    ok(not overlap(dbg()), "no label overlaps another", overlap(dbg()))
    wide = js("(() => { const l = document.querySelector('.tv-legend'), was = l.offsetHeight; document.getElementById('root').style.width = '700px'; const b = l.getBoundingClientRect(), r = [was, l.offsetHeight, [...l.querySelectorAll('[data-key]')].filter((n) => n.offsetParent).every((n) => n.getBoundingClientRect().right <= b.right)]; document.getElementById('root').style.width = innerWidth - 50 + 'px'; return r; })()")
    ok(wide[1] > wide[0] and wide[2], "a narrow legend goes on in another row, no entry is cut", wide)
    js("put({...model, surface: {...model.surface, run_requests: {...model.surface.run_requests, total: 415, refused: 2}}})")
    ok(js("fig('requests')") == "415 · 351 ok · 38 missed · 19 to login · 2 refused · 1 other · 4 errors", "the requests' parts add up, with a refused and an other one", js("fig('requests')"))
    seven = {"total": 2861, "ok": 1874, "redirect": 96, "miss": 731, "login": 58, "refused": 64, "error": 4, "other": 34, "unassigned": 319, "discovered": 47, "discovered_shown": 12, "frozen": True}
    js("put({...model, surface: {...model.surface, run_requests: %s}})" % json.dumps(seven))
    ok(js("fig('requests')") == "2861 · 1874 ok · 96 redirect · 731 missed · 58 to login · 64 refused · 34 other · 4 errors · frozen319 unassigned" and sum((1874, 96, 731, 58, 64, 34, 4)) == 2861
       and js("document.querySelector('[data-fig=requests] .al-un').textContent") == "319 unassigned", "all seven classes add up, with the unassigned share and frozen", js("fig('requests')"))
    under = lambda **kw: (js("put({...model, surface: {...model.surface, run_requests: %s}})" % json.dumps({**seven, **kw})), js("(document.querySelector('[data-fig=requests] .al-un') || {}).textContent || ''"))[1]
    got = [under(not_held=5210), under(not_held=5210, unassigned=0), under(not_held=0)]
    ok(got == ["319 unassigned · 5210 from calls no longer held", "5210 from calls no longer held", "319 unassigned"], "the requests from calls no longer held are beside the unassigned ones, left out at 0", got)
    ok(js("fig('discovered')") == "47 not on the map · newest 12 drawn", "discovered says how many are drawn", js("fig('discovered')"))
    js("put({...model, surface: {...model.surface, run_requests: {total: 1, ok: 0, miss: 1, discovered: 0}, path_status: {...model.surface.path_status, '/made-up/site.css': {ok: 1, miss: 0, login: 0, refused: 0, error: 0, last: '2026-01-01T10:00:00Z', on_map: false}}}})")
    ok(js("fig('requests')") == "1 · 0 ok · 1 missed", "a class at 0 is left out, except ok and missed", js("fig('requests')"))
    ok(not any(e["id"] == "/made-up/site.css" for e in dbg()["endpoints"]), "a stylesheet is not a discovered node")
    js("put(%s)" % json.dumps(followed))
    ok({e["id"]: e["state"] for e in dbg()["endpoints"]}.get("csrf") == "follow_up" and " 1 follow-up" in js("fig('shell')"), "a follow-up endpoint keeps its state over blocked by login and SHELL counts it", js("fig('shell')"))
    ok("endpoint follow-up" in js("[...document.querySelectorAll('.tv-legend [data-key]')].filter((n) => !n.hidden).map((n) => n.dataset.key)"), "the legend has follow-up")
    js("put(%s)" % json.dumps(log_model()))
    count = lambda: js("fig('commands')") or ""
    before_lines = count()
    js("miss('over', '/made-up/x', {agent: 'w0', conversation: 'c-w0', status: 'running', ended: null, requests: []})")
    ok(count().partition(" · ")[2] == before_lines.partition(" · ")[2], "a line of a finished agent is not counted running", [before_lines, count()])
    at = js("(() => { const e = view.debug().endpoints.find((x) => x.id === '/made-up/info.php'); return [e.radius, e.belt]; })()")
    where = "JSON.stringify(sceneOf())"
    js("window.sceneOf = () => { const d = view.debug(); return d.endpoints.filter((e) => e.belt).map((e) => [e.id, Math.round(e.radius * 100)]).sort(); }")
    was = js(where)
    js("put({...model, surface: {...model.surface, path_status: Object.fromEntries(Object.entries(model.surface.path_status).reverse())}})")
    ok(at[1] and js(where) == was, "discovered paths stand beside the shell and keep their places when the list comes in another order", [was, js(where)])

    # errors
    ok(not dbg()["answers"]["flashes"], "errors from before the page looked do not flash")
    more = "put({...model, tool_lines: [...model.tool_lines, {id: 'e%d', agent: 'w1', conversation: 'c-w1', tool: 'shell', text: 'x', status: 'ok', time: new Date().toISOString(), requests: [{path: '/vulnerabilities/sqli/', status: 503, kind: 'error', method: 'GET'}]}], surface: {...model.surface, path_status: {...model.surface.path_status, '/vulnerabilities/sqli/': {...model.surface.path_status['/vulnerabilities/sqli/'], error: %d}}}})"
    js(more % (1, 5)); d = dbg(); sqli = by(d["endpoints"], "sqli")
    ok([f["path"] for f in d["answers"]["flashes"]] == ["/vulnerabilities/sqli/"] and abs(d["answers"]["flashes"][0]["x"] - sqli["x"]) < 1 and d["answers"]["strokes"] > 0, "a new error flashes on its endpoint", d["answers"])
    ok(js("said('503')"), "with its status as label")
    ok(until("!view.debug().answers.flashes.length && !said('503')", 5), "and is over")
    js("put({...model, surface: {...model.surface, run_requests: {...model.surface.run_requests, total: 413}}})")
    ok(not dbg()["answers"]["flashes"], "the same error does not flash again")

    # misses
    js("miss('g1', '/made-up/gone4.php')"); d = dbg()
    ok([s["path"] for s in d["answers"]["sparks"]] == ["/made-up/gone4.php"] and d["answers"]["strokes"] >= 12 and js("said('404 /made-up/gone4.php')"), "a miss sparks off the shell, with its status and path", d["answers"])
    ok(not any(e["id"] == "/made-up/gone4.php" for e in d["endpoints"]), "a path that is only missed has no place in the scene")
    ok(until("(() => { const a = view.debug().answers; return !a.sparks.length && !a.strokes && !document.querySelector('.al-miss'); })()", 5), "the spark is over")
    js("P.setPath({pinned: 'g1'})"); d = dbg()
    ok([s["path"] for s in d["answers"]["spent"]] == ["/made-up/gone4.php"] and d["answers"]["strokes"] >= 12 and not js("!!document.querySelector('.al-miss')"), "a pinned call shows its misses as spent sparks", d["answers"])
    js("P.setPath({pinned: null, follow: true})")
    ok(not dbg()["answers"]["strokes"], "without the pin they are gone")

    # the levels
    js("P.setPath({level: 'less'}); miss('g2', '/made-up/gone2.php')"); d = dbg()
    ok(d["answers"]["strokes"] >= 12 and not js("said('404')") and js("document.querySelector('[data-fig=requests]').offsetParent === null") and by(d["endpoints"], "/made-up/info.php")["shown"], "less: the spark without its label, no facts, the marks stay", d["answers"])
    js("P.setPath({level: 'min'}); miss('g3', '/made-up/gone3.php')"); d = dbg()
    ok(not d["answers"]["sparks"] and not d["answers"]["strokes"] and not any(e["shown"] for e in d["endpoints"] if e.get("mark")), "min: no spark and none of the new marks", d["answers"])
    js(more % (2, 6)); d = dbg()
    ok(len(d["answers"]["flashes"]) == 1 and d["answers"]["strokes"] > 0 and js("said('503')"), "min: an error still flashes", d["answers"])
    js("P.setPath({level: 'full'})")
    ok(until("(() => { const a = view.debug().answers; return !a.sparks.length && !a.flashes.length; })()", 6), "all are over")

    # reduced motion
    motion("reduce")
    ok(until("matchMedia('(prefers-reduced-motion: reduce)').matches && !view.debug().running && pending() === 0", 5), "reduced motion: the scene is at rest")
    js("miss('g4', '/made-up/gone4.php')"); d = dbg()
    ok(js("said('404 /made-up/gone4.php')") and d["answers"]["strokes"] == 0 and d["answers"]["sparks"][0]["still"], "reduced motion: the label alone", d["answers"])
    ok(until("!document.querySelector('.al-miss')", 5) and until("!view.debug().running && pending() === 0", 3), "and it goes by itself, without a frame loop")

    js("put(plain)")
    ok(js("look()") == before, "the log's fields gone: facts, legend, labels and endpoints are as before it", [before, js("look()")])
    motion("no-preference")
    ok(js("errors") == [], "access log: no page, shader or CSP errors", js("errors"))
    js("view.destroy()")


def main():
    locked = "--locked" in sys.argv
    if not locked and not take_lock(1800):
        print("could not get the test lock; nothing was run")
        return 2
    tmp, shots = tempfile.mkdtemp(prefix="am-target-"), tempfile.mkdtemp(prefix="am-target-shots-")
    try:
        run(tmp, shots)
    finally:
        if not locked:
            drop_lock()
        shutil.rmtree(tmp, ignore_errors=True)
    print("%d passed, %d failed" % (len(passed), len(fails)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
