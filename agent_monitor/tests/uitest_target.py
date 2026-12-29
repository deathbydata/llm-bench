"""Headless Edge test of the agent monitor's Target view (3D) on synthetic models: an unknown host and a host with a map.
Prints one PASS/FAIL line per check, saves four screenshots to a temp folder, exits non-zero on any failure.
Takes the shared test lock; give --locked when the caller (select_tests.py --run) already holds it."""
import base64, copy, functools, http.server, json, os, shutil, subprocess, sys, tempfile, threading, time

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
    ok({x["key"] for x in vis} == {"agent:" + a["id"] for a in AGENTS} | {"ep:e-injection1", "ep:e-client-side1", "ep:e-file1"}, "far view: the names of agents and breached endpoints only", [x["key"] for x in vis])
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
    ok("LIVE" in text(".al-head") and "9 agents · 4 running · 2 in flight" in text(".al-head") and "32 endpoints · 3 breached" in text(".al-head"), "the LIVE line counts agents, endpoints and breaches", text(".al-head"))
    ok("inferred" in text(".tv-legend [data-key]") and "missed" in text(".tv-legend [data-key]"), "the legend has what this run shows")
    plain = copy.deepcopy(m)
    plain["surface"]["links"] = [k for k in plain["surface"]["links"] if k["recorded"] and k["point"] not in ("auth2", "info2")]
    js("view.update(%s)" % json.dumps(plain))
    ok("inferred" not in text(".tv-legend [data-key]") and "tested" in text(".tv-legend [data-key]"), "the legend leaves out what this run does not show", text(".tv-legend [data-key]"))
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
