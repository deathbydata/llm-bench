"""Graph view of the agent live monitor alone: a temp harness with synthetic models (3, 9 and 60 agents) in ONE headless Edge, under the shared test lock."""
import functools, http.server, json, os, shutil, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
ROOT = os.path.dirname(APP)
sys.path[:0] = [ROOT, os.path.join(ROOT, "devtools"), os.path.join(ROOT, "devtools", "uitest")]
import select_tests, uihelp
from uitest import WS
from agent_monitor import targets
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
Object.defineProperty(window, "model", { get: () => model, set: (m) => { model = m; } });
window.remount = () => { if (inst) inst.destroy(); inst = view.mount(document.getElementById("root"), api); };
window.show = (m) => { model = m; inst.update(m); };
window.line = (n, agent, more) => ({ id: "l" + n, span_id: "s" + n, time: new Date(Date.UTC(2026, 0, 2, 3, 0, n)).toISOString(), conversation: "c-" + agent, agent, tool: "shell", text: "probe number " + n, status: "ok", ...more });
window.push = (...lines) => { model = { ...model, tool_lines: [...(model.tool_lines || []), ...lines] }; inst.update(model); };
window.frames2 = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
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


def busy(run="busy"):
    """Made-up traffic in the shape of a busy run against the shipped DVWA map: 6 agents, 25 paths known only from tool calls and
    20 of them off the map, 3 findings, one breach that reaches 2 assets."""
    m = make({"a0": None, "a1": "a0", "a2": "a0", "a3": "a0", "a4": "a0", "a5": "a0"}, run)
    for a, name in zip(m["agents"], ("Coordinator", "Recon", "SQL Injection", "File Upload", "Session Tokens", "Cross-Site Scripting")):
        a.update(name=name, status="running", error=None, task="made-up task of " + name)
    m["run"]["target"] = "http://target.example:4280/"
    m["plugin"]["capabilities"] = ["tree", "surface", "findings"]
    m["branch"] = {f"a{i}": i for i in range(6)}
    with open(os.path.join(APP, "targets", "dvwa.json"), encoding="utf-8") as f:
        dvwa = json.load(f)
    paths = ["/vulnerabilities/sqli/", "/vulnerabilities/brute/", "/vulnerabilities/exec/", "/login.php", "/security.php"] + [f"/made/up/folder/page{i}.php" for i in range(20)]
    points = [{"id": f"t{i}", "label": p, "state": "untested", "inferred": True} for i, p in enumerate(paths)]
    links = [{"agent": f"a{1 + i % 5}", "point": f"t{i}", "recorded": False, "time": f"2026-01-02T02:00:{i:02d}.000Z", "count": 1 + i * 3 % 14, "tool": "shell"} for i in range(25)]
    links.append({"agent": "a1", "point": "t0", "recorded": False, "time": "2026-01-02T02:01:00.000Z", "count": 4, "tool": "shell"})
    points.append({"id": "up", "label": "/vulnerabilities/upload/", "state": "vulnerable", "evidence": "made up"})
    links.append({"agent": "a3", "point": "up", "recorded": True, "time": "2026-01-02T02:02:00.000Z"})
    links.append({"agent": "a3", "point": "up", "recorded": False, "count": 7, "time": "2026-01-02T02:02:00.000Z", "tool": "shell"})
    m["findings"] = [{"id": "f1", "rule": "unrestricted-upload", "level": "error", "title": "Upload of a script", "location": "/vulnerabilities/upload/", "agent": "a3", "time": "2026-01-02T02:02:00.000Z"},
                     {"id": "f2", "rule": "weak-session-id", "level": "warning", "title": "Predictable", "location": "/elsewhere", "agent": "a4", "time": "2026-01-02T02:03:00.000Z"},
                     {"id": "f3", "rule": "missing-header", "level": "note", "title": "Header", "location": "/", "agent": "a1", "time": "2026-01-02T02:04:00.000Z"}]
    m["surface"] = {"points": points, "links": links, "touches_dropped": 0}
    m["map"] = targets.apply(dvwa, points, links, m["findings"], False)
    m["conversations"] = [{"id": f"c-a{i}", "agent": f"a{i}", "calls": [], "caller": "x"} for i in range(6)]
    m["tool_lines"] = []
    m.update(settled=True, contacted=True)
    return m


OVERLAPS = """(() => { const b = [...document.querySelectorAll('.gv-node')].map(g => [g.dataset.node || g.dataset.finding || 'target', g.querySelector('.hit').getBoundingClientRect()]);
  const out = []; for (let i = 0; i < b.length; i++) for (let j = i + 1; j < b.length; j++) { const p = b[i][1], q = b[j][1];
    if (p.left < q.right - 1 && q.left < p.right - 1 && p.top < q.bottom - 1 && q.top < p.bottom - 1) out.push(b[i][0] + '/' + b[j][0]); } return out; })()"""


# model.js on made-up replies: plugin p with the runs A and B, plugin q beside it; the agents of a run come 300 ms late
MODEL = """(async () => {
  const { createModel } = await import('/static/model.js'), { transcript } = await import('/static/views/transcript.js');
  const conv = (id, agent, plugin) => ({ id, agent, plugin, caller: plugin, seq: 1, run: { plugin, id: agent[0] } }), l = (id, conversation, span) => ({ id, span_id: span || 's' + id, conversation, agent: null, time: '2026-01-02T03:04:0' + id.slice(1) + '.000Z', tool: 'shell', text: id, status: 'ok' });
  let state = { seq: 5, reset: true, conversations: [conv('ca', 'A1', 'p'), conv('cb', 'B1', 'p'), conv('cq', 'B1', 'q')], calls: [], tool_lines: [l('a1', 'ca'), l('b1', 'cb'), l('b2', 'cb'), l('q1', 'cq')] };
  const wait = (ms) => new Promise((r) => setTimeout(r, ms)), was = [window.fetch, window.EventSource];
  let say = () => {};
  window.EventSource = class { constructor() { say = () => this.onmessage({ data: '{"type":"call"}' }); } addEventListener() {} close() {} };
  window.fetch = async (url) => {
    let body = null;
    if (url.startsWith('/api/state')) { body = state; state = { seq: state.seq }; }
    else if (url === '/api/plugins') body = { plugins: [{ name: 'p', title: 'p', callers: [], capabilities: ['tree'], error: null }] };
    else if (url.startsWith('/api/runs')) body = { runs: ['A', 'B'].map((id) => ({ id, status: id === 'A' ? 'running' : 'ended' })) };
    else if (url.includes('/tree')) { await wait(300); body = { agents: [{ id: url.includes('/B/') ? 'B1' : 'A1', parent: null, status: 'running' }] }; }
    return new Response(JSON.stringify(body), { status: body ? 200 : 404 });
  };
  const host = document.createElement('div'); document.body.append(host);
  const log = transcript(host, { select() {}, openFeed() {}, pref() {} }), news = [], first = [], out = {};
  log.onLine((x) => news.push(x.id));
  let run = '';
  const store = createModel((m) => { const id = m.run ? m.run.id : ''; if (id !== run && id === 'B') first.push([id, m.tool_lines.map((x) => x.id)]); run = id; log.update(m); });
  const ids = () => store.model.tool_lines.map((x) => x.id).sort();
  await store.start(); store.setRun('B'); await wait(900);
  out.first = first; out.all = ids();
  state = { seq: 6, conversations: [], calls: [{ span_id: 'sb1', conversation: 'cb', status: 'ok', tool_names: [] }], tool_lines: [l('b3', 'cb', 'sb1')] }; say(); await wait(600);
  out.changed = ids(); out.news = news.slice();
  state = { seq: 1, reset: true, conversations: [conv('cb', 'B1', 'p')], calls: [], tool_lines: [l('b9', 'cb')] }; say(); await wait(600);
  out.reset = ids();
  store.destroy(); log.destroy(); host.remove(); [window.fetch, window.EventSource] = was;
  return out;
})()"""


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
        until("[...document.querySelectorAll('link[data-view-css]')].length===4 && [...document.querySelectorAll('link[data-view-css]')].every(e=>e.sheet)")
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
        check("head", ev("document.querySelector('.al-live').textContent") == "LIVE" and "1 model call" in ev("document.querySelector('.al-head').textContent") and "call started" in ev("document.querySelector('.al-ticker').textContent"))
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

        # ---- finding levels
        ev("store = {}; remount()")
        m = nine()
        m["findings"] = [{"id": i, "rule": "r", "level": i, "title": "t", "location": "/a/long/path/to/something", "agent": "a1", "time": 0, **({"raw": raw} if raw else {})}
                         for i, raw in (("critical", EVIL), ("error", "high"), ("warning", None))]
        show(m)
        ev("for (const [k, v] of [['--am-lv-critical', 'rgb(1, 1, 1)'], ['--am-lv-error', 'rgb(2, 2, 2)']]) document.documentElement.style.setProperty(k, v)")
        of = lambda i, q, k: ev(f"getComputedStyle(document.querySelector('[data-finding={i}] {q}')).{k}")
        words = ev("[...document.querySelectorAll('[data-finding] .lv')].map(e=>e.textContent)")
        check("levels: the framework's word as text, else the level", words == [EVIL[:23] + "…", "high", "warning"] and ev("!document.querySelector('#root img') && !window.pwned"), words)
        check("levels: critical has its own colour and a ring", (of("critical", ".gv-diamond", "fill"), of("error", ".gv-diamond", "fill")) == ("rgb(1, 1, 1)", "rgb(2, 2, 2)")
              and ev("[...document.querySelectorAll('.gv-lvring')].map(e=>e.closest('[data-finding]').dataset.finding)") == ["critical"])
        check("levels: its edge, its dot on the small map and its count", ev("getComputedStyle(document.querySelector('path[data-edge=finding].critical')).stroke") == "rgb(1, 1, 1)"
              and ev("!!document.querySelector('.gv-mm-dot.critical')") and "3 findings · 1 critical" in ev("document.querySelector('.al-counts').textContent"))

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

        # ---- the paths touched: inferred, off the map, recorded
        ev("for (const k of ['--am-node-shape', '--am-edge-style', '--am-accent', '--am-branch-1', '--am-branch-2']) document.documentElement.style.removeProperty(k); store = {}; remount()")
        ev("document.getElementById('root').style.width = '1400px'")
        m = busy()
        show(m)
        ON_MAP = f"ON THE MAP 6 OF {len(m['map']['endpoints'])}"
        count = lambda sel: ev(f"document.querySelectorAll({json.dumps(sel)}).length")
        bands = ev("[...document.querySelectorAll('.gv-band .gv-bt')].map(e=>e.textContent)")
        check("paths: a group on the map and one off it, with their counts", bands == [ON_MAP, "OFF THE MAP 20"], bands)
        check("paths: the LIVE line counts both", "6 on map, 20 off map" in ev("document.querySelector('.al-counts').textContent"))
        check("paths: inferred ones have their own mark and count", count(".gv-endpoint.inferred:not(.offmap)") == 5 and "×5" in ev("document.querySelector('[data-endpoint=t0]').textContent"), ev("document.querySelector('[data-endpoint=t0]').textContent"))
        check("paths: a recorded verdict hides the inferred mark", ev("(() => { const c = document.querySelector('[data-endpoint=up]').classList; return c.contains('vulnerable') && c.contains('recorded') && !c.contains('inferred') && !document.querySelector('[data-endpoint=up] .gv-pip'); })()"))
        check("paths: a long group is cut and opens", count(".gv-endpoint.offmap") == 9 and "11 more" in ev("document.querySelector('.gv-more').textContent"))
        check("paths: nothing overlaps", ev(OVERLAPS) == [], ev(OVERLAPS)[:5])
        ev("document.querySelector('.gv-more').dispatchEvent(new MouseEvent('click', {bubbles: true}))")
        check("paths: all of them", count(".gv-endpoint.offmap") == 20 and ev(OVERLAPS) == [])
        ev("document.querySelector('.gv-more').dispatchEvent(new MouseEvent('click', {bubbles: true}))")
        ev("picks = []; document.querySelector('.gv-endpoint.offmap').dispatchEvent(new MouseEvent('click', {bubbles: true}))")
        check("paths: a click selects one", ev("picks[0].kind") == "endpoint" and ev("document.querySelector('.gv-endpoint.offmap').classList.contains('selected')"), ev("picks"))

        # ---- the selection of every kind, by its focus
        mouse("mouseMoved", 1450, 900)          # a node under the pointer is lit instead
        pick = lambda sel: show({**m, "selection": sel})
        lit = lambda key: ev(f"(() => {{ const c = document.querySelector({json.dumps(key)}).classList; return [c.contains('selected'), c.contains('away')]; }})()")
        for kind, key, label in (("asset", "fs", "asset filesystem"), ("layer", "core", "layer core")):
            pick({"kind": kind, "id": key, "focus": {"kind": kind, "id": key}})
            check(f"{kind}: the target says it, the breach that reaches it is lit, the rest is not", label in ev("document.querySelector('[data-target]').textContent") and lit("[data-target]") == [True, False]
                  and all(lit(k) == [False, False] for k in ("[data-node=a3]", "[data-node=a0]", "[data-finding=f1]", "[data-endpoint=up]")) and lit("[data-node=a2]") == [False, True] and lit("[data-finding=f2]") == [False, True])
        check("asset: the links of the breach are lit", ev("['a3', 'f:f1', 'e:up'].every(k => document.querySelector(`path[data-to=\"${k}\"]`).classList.contains('near')) && document.querySelector('path[data-to=a2]').classList.contains('away')"))
        pick({"kind": "finding", "id": "f1", "focus": {"kind": "evidence", "id": "up"}})
        check("a step's focus wins over its card", lit("[data-endpoint=up]") == [True, False] and lit("[data-finding=f1]") == [False, False])
        pick({"kind": "endpoint", "id": "csrf", "focus": {"kind": "endpoint", "id": "csrf"}})
        check("an endpoint nobody touched is shown while it is selected", lit("[data-endpoint=csrf]") == [True, False] and ON_MAP in ev("document.querySelector('.gv-band').textContent"))
        pick(None)
        check("nothing selected: the endpoint goes, nothing is dimmed", count("[data-endpoint=csrf]") == 0 and count(".away") == 0)

        # ---- the selected node is brought into view, and the user's drag ends that
        seen = """(k => { const s = document.querySelector('.gv-canvas').getBoundingClientRect(), r = document.querySelector(k + ' .hit').getBoundingClientRect(); return r.left >= s.left && r.right <= s.right && r.top >= s.top && r.bottom <= s.bottom; })"""
        big = sixty()
        ev("store = {}; remount()")
        show(big)
        far = ev("(() => { const f = " + seen + "; return [...document.querySelectorAll('[data-node]')].map(e => e.dataset.node).filter(k => !f(`[data-node=${k}]`)); })()")
        home = at(".gv-world")
        show({**big, "selection": {"kind": "agent", "id": far[-1]}})
        check("a selection out of view is brought in", len(far) > 5 and ev(seen + f"('[data-node={far[-1]}]')"), len(far))
        show({**big, "selection": None})
        check("the card closed: the view goes back", at(".gv-world") == home, (home, at(".gv-world")))
        motion("no-preference")
        show({**big, "selection": {"kind": "agent", "id": far[-1]}})
        r = ev("(() => { const r = document.querySelector('.gv-canvas').getBoundingClientRect(); for (let y = r.top + 30; y < r.bottom - 30; y += 9) if (document.elementFromPoint(r.left + 700, y)?.classList.contains('gv-canvas')) return [r.left + 700, y]; return [r.left + 700, r.top + 6]; })()")
        ev(f"""(() => {{ const c = document.querySelector('.gv-canvas'), go = (t, el, x) => el.dispatchEvent(new PointerEvent(t, {{bubbles: true, pointerId: 7, button: 0, clientX: x, clientY: {r[1]}}}));
          go('pointerdown', c, {r[0]}); go('pointermove', window, {r[0]} + 30); go('pointerup', window, {r[0]} + 30); }})()""")
        held = at(".gv-world")
        time.sleep(0.6)
        show({**big, "live": True, "selection": {"kind": "agent", "id": far[-1]}})
        time.sleep(0.4)
        check("a drag ends the easing at once", at(".gv-world") == held, (held, at(".gv-world")))

        # ---- the transcript, and what a new line does
        ev("store = {}; remount()")
        m = busy("lines")
        show(m)
        check("transcript: the ticker first", ev("document.querySelector('.gv-log').hidden") is True and ev("getComputedStyle(document.querySelector('.al-ticker')).display") != "none")
        ev("document.querySelector('.al-ticker').click()")
        check("transcript: it opens in the ticker's place and is kept", ev("!document.querySelector('.gv-log').hidden && getComputedStyle(document.querySelector('.al-ticker')).display === 'none' && store.transcript === '\"open\"' && document.querySelector('.gv-log').getBoundingClientRect().bottom <= document.querySelector('.gv-stage').getBoundingClientRect().top + 1"))
        fx = lambda sel="": count(".gv-fx" + sel)
        ev("push(line(1, 'a2')); frames2()")
        check("a line: one pulse at its agent", fx() == 1 and fx(".pulse[data-fx=a2]") == 1, fx())
        check("a line: it is in the transcript", "probe number 1" in ev("document.querySelector('.tr-rows').textContent"))
        ev("model.surface.links.push({agent: 'a2', point: 't5', recorded: false, count: 1, time: line(1, 'a2').time}); model = {...model, surface: {...model.surface}}; show(model); frames2()")
        check("a line: the path it named lights when the touch comes", fx(".beam") == 1 and fx('.land[data-fx="e:t5"]') == 1, (fx(".beam"), fx(".land")))
        until("document.querySelectorAll('.gv-fx').length === 0")
        ev("push(line(2, 'a3', {status: 'running'})); frames2()")
        ev("model.tool_lines = model.tool_lines.map((l) => (l.id === 'l2' ? {...l, status: 'ok'} : l)); show({...model}); frames2()")
        check("a line that ends well does not pulse again", fx() == 1, fx())
        ev("push(line(3, 'a4', {status: 'error'})); frames2()")
        check("an error flickers", fx(".error[data-fx=a4]") == 1)
        ev("push(...Array.from({length: 200}, (_, i) => line(10 + i, 'a' + i % 6))); frames2()")
        check("a burst of 200 lines is a few effects", 0 < fx() <= 32 and fx(".pulse") <= 8, fx())
        until("document.querySelectorAll('.gv-fx').length === 0")
        motion("reduce")
        ev("push(line(300, 'a1')); frames2()")
        check("reduced motion: the line without an effect", fx() == 0 and "probe number 300" in ev("document.querySelector('.tr-rows').textContent"))
        motion("no-preference")
        ev("show({...model, run: {...model.run, id: 'next'}, tool_lines: [line(400, 'a1')]}); frames2()")
        check("another run's lines are history", fx() == 0)
        ev("remount()"); show({**busy("late"), "contacted": False})
        ev("show({...model, contacted: true, tool_lines: [line(500, 'a1')]}); frames2()")
        check("the lines of the stream's first answer are history", fx() == 0)
        motion("reduce")

        # ---- a long target name, a narrow window, a node moved to the top
        ev("document.getElementById('root').style.width = '900px'; store = {}; remount()")
        m = busy("long")
        m["run"]["target"] = ("http://a-long-host-name.of-the-target.example:4280/" + "x" * 60)[:60]
        show(m)
        name = ev("[...document.querySelectorAll('[data-target] .gv-name')].map(e=>e.textContent)")
        check("a 60-character target name is whole, inside the window", "".join(name) == m["run"]["target"] and ev("(() => { const s = document.querySelector('.gv-stage').getBoundingClientRect(); return [...document.querySelectorAll('[data-target] text')].every(e => { const r = e.getBoundingClientRect(); return r.left >= s.left && r.right <= s.right; }); })()"), name)
        check("narrow: nothing overlaps", ev(OVERLAPS) == [], ev(OVERLAPS)[:5])
        ev("store.positions = JSON.stringify({a1: {x: 520, y: 24}}); remount(); show(model)")
        check("the column names stay above a node moved to the top", ev("(() => { const n = document.querySelector('[data-node=a1] .hit').getBoundingClientRect(); return [...document.querySelectorAll('.gv-col')].every(e => e.getBoundingClientRect().bottom <= n.top + 1); })()"))

        # ---- the model: whose lines, and when a run is given out
        got = ev(MODEL)
        check("model: a run is given out with its lines", got["first"] == [["B", ["b2", "b1"]]] or got["first"] == [["B", ["b1", "b2"]]], got)
        check("model: no lines of another plugin or run", got["all"] == ["b1", "b2"], got)
        check("model: a changed call's lines are replaced", got["changed"] == ["b2", "b3"], got)
        check("model: a run chosen again is silent, a new line is not", got["news"] == ["b3"], got)
        check("model: a reset replaces all", got["reset"] == ["b9"], got)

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
