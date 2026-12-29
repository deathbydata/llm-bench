"""Graph view of the agent live monitor alone: a temp harness with synthetic models (3, 9 and 60 agents) in ONE headless Edge, under the shared test lock."""
import functools, http.server, json, os, shutil, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
ROOT = os.path.dirname(APP)
sys.path[:0] = [ROOT, os.path.join(ROOT, "devtools"), os.path.join(ROOT, "devtools", "uitest")]
import select_tests, uihelp
from uitest import WS
from agent_monitor.tests import drop_lock, take_lock

VIEWS = os.path.join(APP, "static", "views")
EVIL = "<img src=x onerror=window.pwned=1>"
passed, failed = [], []


def check(name, cond, detail=""):
    (passed if cond else failed).append(name)
    if not cond:
        print("FAIL:", name, detail)


HARNESS = """<!doctype html><meta charset="utf-8"><style>body{margin:0;background:#000}#root{width:1400px;height:800px}</style><div id="root"></div>
<script type="module">
import * as view from "/static/views/graph.js";
window.store = {}; window.stores = {}; window.picks = [];
const api = { select: (s) => { picks.push(s); model.selection = s.kind ? s : null; inst.update(model); }, openFeed() {},
  pref: (k, v) => { if (v === undefined) return store[k] === undefined ? undefined : JSON.parse(store[k]); store[k] = JSON.stringify(v); } };
let inst, model;
window.remount = () => { if (inst) inst.destroy(); inst = view.mount(document.getElementById("root"), api); };
window.show = (m) => { model = m; inst.update(m); };
window.id = view.id; remount(); window.ready = 1;
</script>"""


def make(parents, run="r"):
    """parents: {agent id: parent id or None}. Every third agent is running with a call in flight."""
    agents, figures = [], {}
    for i, (key, parent) in enumerate(parents.items()):
        status = ["running", "waiting", "done", "failed", "stopped"][i % 5]
        agents.append({"id": key, "parent": parent, "name": f"Agent {key} with a fairly long name", "status": status, "raw": status, "task": f"task of {key} " + "x" * 80, "skills": [], "pending": i % 2, "error": "SomeError" if status == "failed" else None})
        if i != 2:
            figures[key] = {"calls": 3, "tokens_in": 123456, "tokens_out": 789, "in_flight": status == "running", "last_tool": {"name": f"tool_{key}", "args": f"arg: {key}"}, "last_lane": "ABCD"[i % 4], "last_time": 0}
    return {"run": {"id": run, "name": "synthetic", "target": "http://target.example/", "mode": "deep", "status": "running"}, "plugin": {"name": "x", "title": "x", "capabilities": []},
            "agents": agents, "figures": figures, "plan": {"todos": [{"id": "1", "agent": "a0", "status": "done"}, {"id": "2", "agent": "a0", "status": "pending"}], "extras": []},
            "findings": [{"id": "f1", "rule": "rule-one", "level": "error", "title": "t", "location": "http://target.example/path", "agent": "a1", "time": 0},
                         {"id": "f2", "rule": "rule-two", "level": "note", "title": "t", "location": "/other", "agent": None, "time": 0}],
            "events": [{"time": "2026-01-02T03:04:05.000Z", "text": "call started", "level": "note"}], "selection": None, "live": True}


def small():
    return make({"a0": None, "a1": "a0", "a2": "a0"}, "three")


def nine():
    return make({"a0": None, "a1": "a0", "a2": "a0", "a3": "a0", "a4": "a1", "a5": "a1", "a6": "a4", "a7": "a2", "a8": "a0"}, "nine")


def sixty():
    parents = {"a0": None}
    for i in range(1, 7):
        parents[f"a{i}"] = f"a{i - 1}"                                    # a chain to depth 6
    for i in range(7, 60):
        parents[f"a{i}"] = f"a{(i - 7) // 5}" if i < 37 else "a1"          # bushy, plus one wide parent
    return make(parents, "sixty")


OVERLAPS = """(() => { const b = [...document.querySelectorAll('.gv-node')].map(g => [g.dataset.node || g.dataset.finding || 'target', g.querySelector('.hit').getBoundingClientRect()]);
  const out = []; for (let i = 0; i < b.length; i++) for (let j = i + 1; j < b.length; j++) { const p = b[i][1], q = b[j][1];
    if (p.left < q.right - 1 && q.left < p.right - 1 && p.top < q.bottom - 1 && q.top < p.bottom - 1) out.push(b[i][0] + '/' + b[j][0]); } return out; })()"""


def main():
    if not take_lock(1800):
        print("could not get the test lock; nothing was run")
        return 2
    tmp = tempfile.mkdtemp(prefix="am_graph_")
    edge = srv = None
    try:
        shutil.copytree(os.path.join(APP, "static"), os.path.join(tmp, "static"))
        with open(os.path.join(tmp, "index.html"), "w", encoding="utf-8") as f:
            f.write(HARNESS)

        class H(http.server.SimpleHTTPRequestHandler):
            extensions_map = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(H, directory=tmp))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = uihelp.free_port()
        edge = uihelp.start_edge(tmp, port, "1500,1000")
        ws = uihelp.connect(WS, port)

        def ev(js):
            r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in r:
                raise RuntimeError(json.dumps(r["exceptionDetails"])[:600])
            return r["result"].get("value")

        def until(js):
            t0 = time.time()
            while time.time() - t0 < 30:
                if ev(js):
                    return True
                time.sleep(0.2)
            raise RuntimeError("timed out: " + js)

        def mouse(kind, x, y):
            ws.call("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left" if kind != "mouseMoved" else "none", buttons=0 if kind == "mouseReleased" else 1, clickCount=1)

        def centre(key):
            return ev(f"(()=>{{const r=document.querySelector('[data-node=\"{key}\"] .gv-ring').getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]}})()")

        def at(sel):
            return ev(f"document.querySelector('{sel}').getAttribute('transform')")

        def show(m):
            ev(f"show({json.dumps(m)})")

        ws.call("Page.navigate", url=f"http://127.0.0.1:{srv.server_address[1]}/index.html")
        until("window.ready === 1")
        until("[...document.querySelectorAll('link[data-view-css]')].length===2 && [...document.querySelectorAll('link[data-view-css]')].every(e=>e.sheet)")
        motion = lambda how: ws.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion", "value": how}])
        motion("reduce")            # places change at once

        for label, model in (("3", small()), ("9", nine()), ("60", sixty())):
            ev("store = {}; remount()")
            show(model)
            links = sorted((a["parent"], a["id"]) for a in model["agents"] if a["parent"])
            got = sorted(tuple(x) for x in ev("[...document.querySelectorAll('path[data-edge=agent]')].map(p=>[p.dataset.from,p.dataset.to])"))
            check(f"{label}: one edge per parent link", got == links, (len(got), len(links)))
            check(f"{label}: a node per agent", ev("document.querySelectorAll('[data-node]').length") == len(model["agents"]))
            flying = sorted(k for k, v in model["figures"].items() if v["in_flight"] and k != "a0")
            check(f"{label}: in-flight class only on in-flight edges", sorted(ev("[...document.querySelectorAll('path.inflight')].map(p=>p.dataset.to)")) == flying
                  and sorted(ev("[...document.querySelectorAll('path.gv-flow')].map(p=>p.dataset.to)")) == flying, flying)
            check(f"{label}: no overlapping boxes, full", ev(OVERLAPS) == [], ev(OVERLAPS)[:5])
            ev("document.querySelector('.gv-mini').click()")
            check(f"{label}: no overlapping boxes, minimal", ev(OVERLAPS) == [], ev(OVERLAPS)[:5])
            ev("document.querySelector('.gv-mini').click()")

        ws.call("Emulation.setDeviceMetricsOverride", width=1280, height=800, deviceScaleFactor=1, mobile=False)
        ev("store = {}; remount()")
        m = nine()
        show(m)
        check("a narrow window shows every depth", ev("(() => { const s = document.querySelector('.gv-stage').getBoundingClientRect(); return [...document.querySelectorAll('.gv-node .hit')].every(e => { const r = e.getBoundingClientRect(); return r.left >= s.left - 1 && r.right <= s.right + 1; }); })()") and ev(OVERLAPS) == [], ev(OVERLAPS)[:5])
        m["run"]["status"] = "ended"
        show(m)
        check("ended run: missing calls are no warning", "no calls seen" in ev("document.querySelector('[data-node=a2]').textContent") and not ev("document.querySelectorAll('[data-node=a2] .warn').length"))
        ws.call("Emulation.clearDeviceMetricsOverride")

        ev("store = {}; picks = []; remount()")
        m = nine()
        show(m)
        text = ev("document.querySelector('[data-node=a0]').textContent")
        check("node text", all(s in text for s in ("Agent a0 with", "task of a0", "CALLS 3", "TOK 124.2k", "TODO 1/2", "> tool_a0 arg: a0", "A")), text)
        check("no calls seen", "no calls seen" in ev("document.querySelector('[data-node=a2]').textContent"))
        check("head", ev("document.querySelector('.al-live').textContent") == "LIVE" and "1 event" in ev("document.querySelector('.al-head').textContent") and "call started" in ev("document.querySelector('.al-ticker').textContent"))
        check("finding edge only when it names an agent", ev("[...document.querySelectorAll('path[data-edge=finding]')].map(p=>p.dataset.to)") == ["f:f1"] and ev("document.querySelectorAll('[data-finding]').length") == 2)
        check("legend collapsed", ev("getComputedStyle(document.querySelector('.gv-legend-panel')).visibility") == "hidden")
        check("legend expands on focus", ev("new Promise(r=>{document.querySelector('.gv-legend button').focus();setTimeout(()=>r(getComputedStyle(document.querySelector('.gv-legend-panel')).visibility),300)})") == "visible")

        x, y = centre("a1")
        mouse("mouseMoved", x, y)
        check("hover lights node and ancestors", ev("['a0','a1'].every(k=>!document.querySelector(`[data-node=${k}]`).classList.contains('dim')) && document.querySelector('[data-node=a2]').classList.contains('dim') && document.querySelector('path[data-to=a1]').classList.contains('lit')"))
        mouse("mousePressed", x, y); mouse("mouseReleased", x, y)
        check("click selects", ev("picks") == [{"kind": "agent", "id": "a1"}] and ev("document.querySelector('[data-node=a1]').getAttribute('aria-pressed')") == "true", ev("picks"))

        ev("picks = []")
        time.sleep(0.6)
        before, edge_before = at("[data-node=a3]"), ev("document.querySelector('path[data-to=a3]').getAttribute('d')")
        x, y = centre("a3")
        mouse("mouseMoved", x, y); mouse("mousePressed", x, y)
        ws.call("Input.dispatchMouseEvent", type="mouseMoved", x=x + 60, y=y + 40, button="left", buttons=1)
        mouse("mouseReleased", x + 60, y + 40)
        time.sleep(0.2)
        after = at("[data-node=a3]")
        stored = ev("JSON.parse(store.positions || '{}').a3")
        check("drag moves and persists", after != before and stored and after == f"translate({stored['x']:g} {stored['y']:g})", (before, after, stored))
        check("drag moves the edge", ev("document.querySelector('path[data-to=a3]').getAttribute('d')") != edge_before)
        check("drag does not select", ev("picks") == [], ev("picks"))
        ev("document.querySelector('[data-node=a3]').dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true}))")
        nudged = at("[data-node=a3]")
        check("arrow key moves", ev("JSON.parse(store.positions).a3.x") == stored["x"] + 10 and nudged != after)

        ev("window.keep = document.querySelector('[data-node=a4]'); window.keep.firstChild.dataset.mark = 1")
        m["agents"].append({"id": "new", "parent": "a3", "name": EVIL, "status": "running", "task": EVIL, "skills": [], "pending": 0, "error": None})
        show(m)
        check("added agent keeps dragged position", at("[data-node=a3]") == nudged and ev("!!document.querySelector('[data-node=new]')"))
        check("unchanged node not rebuilt", ev("document.querySelector('[data-node=a4]') === window.keep && window.keep.firstChild.dataset.mark === '1'"))
        check("model text is text", ev("!document.querySelector('#root img') && !window.pwned") and "<img" in ev("document.querySelector('[data-node=new]').textContent"))
        ev("remount()"); show(m)
        check("positions survive remount", at("[data-node=a3]") == nudged)
        other = make({"a0": None, "a1": "a0", "a2": "a0", "a3": "a0"}, "other")
        ev("stores.nine = store; store = stores.other = {positions: JSON.stringify({a1: {x: 77, y: 88}})}")     # the shell keeps them per run
        show(other)
        check("another run: its own positions, not the last run's", at("[data-node=a1]") == "translate(77 88)" and at("[data-node=a3]") != nudged, (at("[data-node=a1]"), at("[data-node=a3]")))
        ev("document.querySelector('[data-node=a2]').dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true}))")
        check("another run: only its own positions are saved", ev("Object.keys(JSON.parse(stores.other.positions)).sort()") == ["a1", "a2"] and ev("JSON.parse(stores.nine.positions).a3.x") == stored["x"] + 10)
        ev("store = stores.nine"); show(m)
        check("back to the first run: its positions again", at("[data-node=a3]") == nudged)
        ev("document.querySelector('.gv-reset').click()")
        check("reset layout", at("[data-node=a3]") != nudged and ev("store.positions") == "{}")

        ev("document.querySelector('.gv-mini').click()")
        check("minimal hides chips and persists", ev("document.querySelectorAll('.gv-chipg, .gv-agent .gv-task, .gv-last').length") == 0 and ev("store.minimal") == "true")
        ev("document.querySelector('.gv-mini').click()")
        check("chips back", ev("document.querySelectorAll('.gv-chipg').length") > 0)

        zoom = lambda: ev("document.querySelector('.gv-zoomtext').textContent")
        z0 = zoom()
        ev("document.querySelector('[aria-label=\"Zoom in\"]').click()")
        z1 = zoom()
        ev("document.querySelector('[aria-label=\"Zoom out\"]').click()")
        z2 = zoom()
        show(sixty())
        ev("document.querySelector('.gv-fit').click()")
        check("zoom in, out, fit", int(z1[:-1]) == int(z0[:-1]) + 20 and z2 == z0 and int(z0[:-1]) >= 84 and int(zoom()[:-1]) < 60, (z0, z1, z2, zoom()))
        check("minimap", ev("document.querySelectorAll('.gv-mm-dot').length") == ev("document.querySelectorAll('.gv-node').length"))

        check("reduced motion", ev("getComputedStyle(document.querySelector('.gv-flow')).animationName") == "none")

        # ---- the branch colours, the ticker and the depth headers
        ev("store = {}; remount()")
        m = nine()
        m["branch"] = {"a0": 0, "a1": 1, "a2": 2, "a3": 3, "a4": 1, "a5": 1, "a6": 1, "a7": 2, "a8": 4}
        m["events"] = [{"time": "2026-01-02T03:04:05.000Z", "text": "x", "level": "note", "state": "ok", "agent": "a1", "who": "Agent a1", "what": "probe"},
                       {"time": "2026-01-02T03:04:04.000Z", "text": "x", "level": "error", "state": "finding", "agent": None, "who": EVIL, "what": "/path"}]
        show(m)
        ev("for (const [k, v] of [['--am-accent', 'rgb(1, 1, 1)'], ['--am-branch-1', 'rgb(2, 2, 2)'], ['--am-branch-2', 'rgb(3, 3, 3)']]) document.documentElement.style.setProperty(k, v)")
        ring = lambda key: ev(f"getComputedStyle(document.querySelector('[data-node={key}] .gv-ring')).stroke")
        check("a running ring has its branch's colour", (ring("a0"), ring("a5")) == ("rgb(1, 1, 1)", "rgb(2, 2, 2)"), (ring("a0"), ring("a5")))
        check("a branch's edge has its colour", ev("getComputedStyle(document.querySelector('path[data-edge=agent][data-to=a7]')).stroke") == "rgb(3, 3, 3)")
        check("ticker: a glyph for the state, the agent in its branch's colour", ev("document.querySelector('.al-glyph').textContent") == "[ok] " and ev("getComputedStyle(document.querySelector('.al-who')).color") == "rgb(2, 2, 2)")
        check("ticker: hostile text is text", "<img" in ev("document.querySelector('.al-ticker').textContent") and ev("!document.querySelector('#root img') && !window.pwned"))
        heads = ev("[...document.querySelectorAll('.gv-col')].map(e=>e.textContent)")
        check("depth headers count agents and findings", heads[2:] == ["DEPTH 1 · 4 AGENTS", "DEPTH 2 · 3 AGENTS · 1 FINDING", "DEPTH 3 · 1 AGENT"], heads)

        # ---- a graph that grows stays in the window until the user moves the view
        inside = """(() => { const s = document.querySelector('.gv-canvas').getBoundingClientRect(); return [...document.querySelectorAll('.gv-node .hit')].every(e => { const r = e.getBoundingClientRect(); return r.top >= s.top && r.bottom <= s.bottom && r.left >= s.left && r.right <= s.right; }); })()"""
        ev("store = {}; remount()")
        show(small())
        m = small()
        m["agents"] += [{**m["agents"][1], "id": f"late{i}", "name": f"Late {i}"} for i in range(6)]
        motion("no-preference")
        show(m)
        check("a grown graph is still all in view", until(inside))
        ev("document.querySelector('[aria-label=\"Zoom in\"]').click()")
        moved = at(".gv-world")
        m["agents"].append({**m["agents"][1], "id": "last", "name": "Last"})
        show(m)
        time.sleep(0.5)
        check("a view the user moved stays where it is", at(".gv-world") == moved, (moved, at(".gv-world")))
        motion("reduce")

        # ---- what a plugin's tokens and hooks change
        ev("store = {}; remount(); document.documentElement.style.setProperty('--am-node-shape', 'square'); document.documentElement.style.setProperty('--am-edge-style', 'elbow')")
        m = nine()
        m["look"] = 1
        m["agents"][1].update(chips=[{"label": "depth", "value": EVIL, "tone": "warn"}], line={"lead": "own", "text": EVIL, "tone": ""})
        show(m)
        check("node shape and edge style come from the tokens", "A" not in ev("document.querySelector('[data-node=a1] .gv-ring').getAttribute('d')") and " V" in ev("document.querySelector('path[data-to=a1]').getAttribute('d')"))
        text = ev("document.querySelector('[data-node=a1]').textContent")
        check("the plugin's chips and line replace the base's", "DEPTH <img" in text and "> own <img" in text and "CALLS" not in text and ev("!window.pwned"), text)

        with open(os.path.join(VIEWS, "graph.js"), encoding="utf-8") as f:
            src = f.read()
        check("no innerHTML", not any(s in src for s in ("innerHTML", "outerHTML", "insertAdjacentHTML")))
    finally:
        if edge:
            select_tests.kill_tree(edge)
        if srv:
            srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        drop_lock()
    print(f"uitest_graph: {len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
