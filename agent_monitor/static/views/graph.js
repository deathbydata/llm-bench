/* Graph view of the agent live monitor: target, root agent, agents by depth, finding diamonds. See the view module contract. */
export const id = "graph";
export const title = "Graph";

const NS = "http://www.w3.org/2000/svg";
const R = 9, ROOT_X = 460, D1_X = 700, COL = 320, PORT = 280, GAP = 8, H_FULL = 90, H_MINI = 36, H_FIND = 44, BRANCHES = 6;
const BRANCH_FALLBACK = ["#6C9CFF", "#F27CB8", "#5CD4F2", "#A78BFA", "#C6E05C", "#7FB8B0"];
const LANE_FALLBACK = { A: "#338ced", B: "#e76624", C: "#00a888", D: "#d28e05" };
const LEVELS = { error: 1, warning: 0.3, note: 0 };

const cut = (s, n) => { s = String(s == null ? "" : s).split("\n")[0]; return s.length > n ? s.slice(0, Math.max(1, n - 1)) + "…" : s; };
const r1 = (v) => Math.round(v * 10) / 10;
const kf = (n) => (n >= 1e6 ? (n / 1e6).toFixed(2) + "M" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n));
const tok = (name, fallback) => "var(" + name + ", " + fallback + ")";

function attr(el, k, v) { v = String(v); if (el.getAttribute(k) !== v) el.setAttribute(k, v); }
function svg(tag, attrs, parent, text) {
  const el = document.createElementNS(NS, tag);
  for (const k in attrs) el.setAttribute(k, attrs[k]);
  if (text != null) el.textContent = String(text);
  if (parent) parent.appendChild(el);
  return el;
}
function html(tag, cls, parent, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text != null) el.textContent = String(text);
  if (parent) parent.appendChild(el);
  return el;
}
function button(cls, parent, text, label, onClick) {
  const b = html("button", cls, parent, text);
  b.type = "button";
  if (label) b.setAttribute("aria-label", label);
  if (onClick) b.addEventListener("click", onClick);
  return b;
}
function bez(x1, y1, x2, y2) {
  const g = x2 - x1, h = g < 39 ? 19.5 + Math.min(90, Math.max(0, -g / 4)) : g / 2;
  return "M" + r1(x1) + " " + r1(y1) + " C" + r1(x1 + h) + " " + r1(y1) + " " + r1(x2 - h) + " " + r1(y2) + " " + r1(x2) + " " + r1(y2);
}

/* ---- tree and layout ---- */
function tree(model) {
  const agents = new Map((model.agents || []).map((a) => [a.id, a]));
  const kids = new Map(), roots = [], depth = new Map(), branch = new Map(), parent = new Map();
  for (const a of agents.values()) {
    if (a.parent != null && a.parent !== a.id && agents.has(a.parent)) { if (!kids.has(a.parent)) kids.set(a.parent, []); kids.get(a.parent).push(a.id); }
    else roots.push(a.id);
  }
  let hues = 0;
  const walk = (key, d, b, p) => {
    if (depth.has(key)) return;
    depth.set(key, d); if (p != null) parent.set(key, p);
    if (d === 1) b = 1 + (hues++ % BRANCHES);
    branch.set(key, b);
    for (const k of kids.get(key) || []) walk(k, d + 1, b, key);
  };
  roots.forEach((k) => walk(k, 0, 0, null));
  for (const k of agents.keys()) if (!depth.has(k)) { roots.push(k); walk(k, 0, 0, null); }   /* a parent cycle: cut it */
  return { agents, kids, roots, depth, branch, parent };
}

const colX = (d) => (d === 0 ? ROOT_X : D1_X + (d - 1) * COL);

/* Each subtree gets its own horizontal band, so no two boxes can overlap whatever the shape of the tree. */
function layout(t, findings, mini) {
  const pos = {}, own = new Map(), height = new Map(), seen = new Set(), loose = [];
  for (const f of findings) {
    if (t.depth.has(f.agent)) { if (!own.has(f.agent)) own.set(f.agent, []); own.get(f.agent).push(f); } else loose.push(f);
  }
  const selfH = (k) => (t.depth.get(k) === 0 ? (mini ? 64 : 124) : mini ? H_MINI : H_FULL);
  const items = (k) => (t.kids.get(k) || []).filter((c) => t.parent.get(c) === k).map((c) => ({ a: c }))
    .concat((own.get(k) || []).map((f) => ({ f })));
  const measure = (k) => {
    const its = items(k), sum = its.reduce((s, i) => s + (i.a ? measure(i.a) : H_FIND) + GAP, -GAP);
    const h = Math.max(selfH(k), sum); height.set(k, h); return h;
  };
  const place = (k, top) => {
    if (seen.has(k)) return; seen.add(k);
    const h = height.get(k), d = t.depth.get(k), its = items(k);
    /* a root's box hangs above its ring, any other box below it */
    const mid = top + h / 2;
    pos[k] = { x: colX(d), y: d === 0 ? mid + (mini ? 8 : 40) : mid - (mini ? 0 : 26) };
    const sum = its.reduce((s, i) => s + (i.a ? height.get(i.a) : H_FIND) + GAP, -GAP);
    let y = top + Math.max(0, (h - sum) / 2);
    for (const i of its) {
      if (i.a) { place(i.a, y); y += height.get(i.a) + GAP; }
      else { pos["f:" + i.f.id] = { x: colX(d + 1), y: y + 14 }; y += H_FIND + GAP; }
    }
  };
  let top = 40;
  for (const k of t.roots) { measure(k); place(k, top); top += height.get(k) + 24; }
  const first = t.roots.length ? pos[t.roots[0]] : { y: 200 };
  pos.target = { x: 0, y: first.y };
  loose.forEach((f, i) => { pos["f:" + f.id] = { x: 0, y: first.y + 104 + i * (H_FIND + GAP) }; });
  return pos;
}

export function mount(root, api) {
  if (!document.querySelector("link[data-am-graph]")) {
    const link = html("link", "", document.head);
    link.rel = "stylesheet"; link.href = new URL("graph.css", import.meta.url).href; link.setAttribute("data-am-graph", "");
  }
  let dragged = {}, mini = false, prefRun;
  function loadPrefs() { dragged = Object.assign(Object.create(null), api.pref("positions")); mini = api.pref("minimal") === true; drag = null; }       /* the shell keeps them per run */
  let model = null, t = null, auto = {}, hover = null, view = { x: 20, y: 0, z: 1 }, placedRun, drag = null, moved = false;
  const nodes = new Map(), edges = new Map(), sigs = {};

  const box = html("div", "am-gv", root);
  const head = html("div", "gv-head", box);
  const liveDot = html("span", "gv-dot", head), liveText = html("span", "gv-live", head);
  const events = html("span", "gv-note gv-events", head), note = html("span", "gv-note gv-counts", head);
  const tools = html("span", "gv-tools", head);
  const miniBtn = button("gv-chip gv-mini", tools, "", "Minimal agent cards", () => { mini = !mini; api.pref("minimal", mini); render(); });
  button("gv-chip gv-reset", tools, "reset layout", "", () => { dragged = Object.create(null); api.pref("positions", {}); render(); });
  const legend = html("span", "gv-legend", tools);
  button("gv-chip", legend, "legend", "").setAttribute("aria-describedby", "gv-legend-panel");
  const panel = html("div", "gv-legend-panel", legend); panel.id = "gv-legend-panel";
  for (const [cls, text] of [["running", "[o] running"], ["waiting", "[..] waiting"], ["done", "[ok] done"], ["failed", "[x] failed"], ["stopped", "[-] stopped"],
    ["flight", "- - in flight"], ["error", "◆ error"], ["warning", "◈ warning"], ["note", "◇ note"], ["lane", "A B C D lane"]]) html("span", "gv-key " + cls, panel, text);
  const ticker = html("div", "gv-ticker", box);
  const stage = html("div", "gv-stage", box);
  const canvas = svg("svg", { class: "gv-canvas", role: "group", "aria-label": "Agent graph" }, stage);
  const world = svg("g", { class: "gv-world" }, canvas);
  const colLayer = svg("g", {}, world), edgeLayer = svg("g", {}, world), flowLayer = svg("g", {}, world), nodeLayer = svg("g", {}, world);
  const corner = html("div", "gv-corner", stage);
  const map = svg("svg", { class: "gv-map", role: "img", "aria-label": "Minimap" }, corner);
  const zoomBox = html("span", "gv-zoom", corner);
  button("gv-zb", zoomBox, "+", "Zoom in", () => zoom(Math.min(1.6, view.z + 0.2)));
  button("gv-zb", zoomBox, "−", "Zoom out", () => zoom(Math.max(0.2, view.z - 0.2)));
  button("gv-zb gv-fit", zoomBox, "fit", "Fit graph", fit);
  const zoomText = html("span", "gv-note gv-zoomtext", corner);

  const size = () => { const r = canvas.getBoundingClientRect(); return { w: r.width || 1000, h: r.height || 600 }; };
  const where = (key) => dragged[key] || auto[key] || { x: 0, y: 0 };
  function bounds() {
    let x0 = 0, y0 = 0, x1 = 400, y1 = 200;
    for (const key of nodes.keys()) { const p = where(key); x0 = Math.min(x0, p.x - (key === "target" ? 20 : 240)); y0 = Math.min(y0, p.y - (t.depth.get(key) === 0 ? 110 : 20)); x1 = Math.max(x1, p.x + 280); y1 = Math.max(y1, p.y + 80); }
    if (nodes.size) { x0 = Math.max(x0, Math.min(...[...nodes.keys()].map((k) => where(k).x)) - 20); }
    return { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
  }
  function applyView() {
    attr(world, "transform", "translate(" + r1(view.x) + " " + r1(view.y) + ") scale(" + r1(view.z * 100) / 100 + ")");
    zoomText.textContent = Math.round(view.z * 100) + "%";
    drawMapView();
  }
  function zoom(z) {
    const s = size(), cx = (s.w / 2 - view.x) / view.z, cy = (s.h / 2 - view.y) / view.z;
    z = Math.round(z * 100) / 100;
    view = { x: s.w / 2 - cx * z, y: s.h / 2 - cy * z, z }; applyView();
  }
  function fit() {
    const s = size(), b = bounds(), z = Math.min(1, (s.w - 24) / b.w, (s.h - 24) / b.h);
    view = { x: (s.w - b.w * z) / 2 - b.x * z, y: (s.h - b.h * z) / 2 - b.y * z, z }; applyView();
  }

  /* ---- nodes ---- */
  function todos(agent) { return ((model.plan && model.plan.todos) || []).filter((x) => x.agent === agent); }

  function drawAgent(g, a, d) {
    const fig = (model.figures || {})[a.id] || {}, calls = fig.calls || 0, flight = !!fig.in_flight, isRoot = d === 0;
    const status = a.status || "waiting", tx = isRoot ? -12 : 18, anchor = isRoot ? "end" : "start";
    const name = cut(a.name || a.id, 25), nameW = name.length * 7.9, lane = !mini && fig.last_lane ? String(fig.last_lane).slice(0, 1) : "";
    const hit = isRoot ? (mini ? { x: -Math.max(nameW + 30, 60), y: -40, width: Math.max(nameW + 30, 60) + 14, height: 56 } : { x: -232, y: -102, width: 246, height: 118 })
      : mini ? { x: -16, y: -17, width: nameW + 44, height: 34 } : { x: -16, y: -17, width: 282, height: 86 };
    svg("rect", Object.assign({ class: "hit", rx: 3 }, hit), g);
    const x1 = hit.x, y1 = hit.y, x2 = x1 + hit.width, y2 = y1 + hit.height;
    svg("path", { class: "gv-sel", d: [[x1, y1, 1, 1], [x2, y1, -1, 1], [x2, y2, -1, -1], [x1, y2, 1, -1]].map((p) => "M" + (p[0] + p[2] * 9) + " " + p[1] + "H" + p[0] + "V" + (p[1] + p[3] * 9)).join(" ") }, g);
    if (!isRoot && !mini && g.dataset.ports === "1") {
      const from = tx + nameW + (lane ? 24 : 8);
      if (from < PORT - 8) svg("line", { class: "gv-rail", x1: from, y1: 0, x2: PORT, y2: 0 }, g);
      svg("circle", { class: "gv-port", cx: PORT, cy: 0, r: 2 }, g);
    }
    if (status === "running") svg("circle", { class: "gv-pulse", r: R }, g);
    svg("circle", { class: "gv-ring", r: R }, g);
    if (status === "running") svg("circle", { class: "gv-core", r: 3.6 }, g);
    else svg("path", { class: "gv-mark", d: status === "done" ? "M-4 0 L-1.2 3 L4 -3" : status === "failed" ? "M-3.4 -3.4 L3.4 3.4 M3.4 -3.4 L-3.4 3.4" : status === "stopped" ? "M-4 0 H4" : "M-4 0h.1 M0 0h.1 M4 0h.1" }, g);
    const top = isRoot ? (mini ? -26 : -84) : 0;
    const nx = isRoot && !mini ? tx - 10 - (lane ? 14 : 0) : isRoot ? 0 : tx;
    svg("text", { class: "gv-name", x: nx, y: top + 4, "text-anchor": anchor }, g, name);
    if (lane) {
      const lx = isRoot ? tx - 15 : tx + nameW + 6, lg = svg("g", { class: "gv-lane" }, g);
      lg.style.setProperty("--lane", tok("--am-lane-" + lane.toLowerCase(), LANE_FALLBACK[lane] || "#7E9189"));
      svg("rect", { x: lx, y: top - 8, width: 15, height: 15, rx: 2 }, lg);
      svg("text", { x: lx + 7.5, y: top + 3.5, "text-anchor": "middle" }, lg, lane);
    }
    if (mini) return;
    const max = isRoot ? 30 : 36;
    svg("text", { class: "gv-task", x: tx, y: top + 21, "text-anchor": anchor }, g, cut(a.task, max));
    const list = todos(a.id), chips = [["CALLS ", calls, calls ? "" : "warn"]], total = (fig.tokens_in || 0) + (fig.tokens_out || 0);
    if (total) chips.push(["TOK ", kf(total), ""]);
    if (a.pending) chips.push(["PEND ", a.pending, "warn"]);
    if (list.length) chips.push(["TODO ", list.filter((x) => x.status === "done").length + "/" + list.length, ""]);
    const widths = chips.map((c) => Math.round((c[0].length + String(c[1]).length) * 5.8 + c[0].length * 0.8 + 10));
    let cx = isRoot ? tx - widths.reduce((s, w) => s + w + 5, -5) : tx;
    chips.forEach((c, i) => {
      const cg = svg("g", { class: "gv-chipg " + c[2] }, g);
      svg("rect", { x: cx, y: top + 29, width: widths[i], height: 15, rx: 2 }, cg);
      const text = svg("text", { x: cx + 5, y: top + 40 }, cg);
      svg("tspan", { class: "k" }, text, c[0]); svg("tspan", { class: "v" }, text, c[1]);
      cx += widths[i] + 5;
    });
    const line = svg("text", { class: "gv-last", x: tx, y: top + 60, "text-anchor": anchor }, g);
    const tool = fig.last_tool ? fig.last_tool.name : "", args = fig.last_tool && fig.last_tool.args ? " " + fig.last_tool.args : "";
    if (status === "failed" && a.error) svg("tspan", { class: "err" }, line, cut("[!!] " + a.error, max));
    else if (!calls && !flight) svg("tspan", { class: "warn" }, line, "no calls seen");
    else {
      svg("tspan", { class: "pre" }, line, "> ");
      svg("tspan", { class: "tool" }, line, cut(tool || "call started", max - 4));
      if (args && tool.length < max - 8) svg("tspan", { class: "args" }, line, cut(args, max - 4 - tool.length));
      if (flight) svg("tspan", { class: "gv-blink" }, line, " ▌");
    }
  }

  function drawFinding(g, f) {
    const level = f.level in LEVELS ? f.level : "note", loc = String(f.location || "").replace(/^https?:\/\/[^/]+/, "");
    const rule = cut(f.rule || f.title || f.id, 26), where_ = cut(loc, 30 - level.length);
    svg("rect", { class: "hit", x: -14, y: -14, width: Math.max(rule.length * 7.3, (level.length + where_.length + 3) * 6.4) + 34, height: 40, rx: 3 }, g);
    svg("path", { class: "gv-diamond", d: "M0 -7 L7 0 L0 7 L-7 0 Z", "fill-opacity": LEVELS[level] }, g);
    svg("text", { class: "gv-rule", x: 16, y: 4 }, g, rule);
    const text = svg("text", { class: "gv-loc", x: 16, y: 19 }, g);
    svg("tspan", { class: "lv" }, text, level); svg("tspan", {}, text, where_ ? " · " + where_ : "");
  }

  function drawTarget(g) {
    const run = model.run || {}, url = cut(run.target || "target", 28);
    svg("rect", { class: "hit", x: -18, y: -18, width: Math.max(url.length * 7.3, 150) + 14, height: 80, rx: 3 }, g);
    svg("circle", { class: "gv-ring", r: 11 }, g);
    svg("circle", { class: "gv-inner", r: 5 }, g);
    svg("path", { class: "gv-mark", d: "M-16 0H-7 M7 0H16 M0 -16V-7 M0 7V16" }, g);
    svg("text", { class: "gv-name", x: -12, y: 38 }, g, url);
    svg("text", { class: "gv-task", x: -12, y: 54 }, g, run.mode ? "scan_mode " + cut(run.mode, 14) : "");
  }

  function select(kind, key) {
    const s = model.selection;
    if (kind && s && s.kind === kind && s.id === key) kind = key = null;
    api.select({ kind, id: key });
  }

  function makeNode(key, kind, ref) {
    const g = svg("g", { class: "gv-node gv-" + kind }, nodeLayer);
    const n = { g, kind, ref, sig: "" };
    if (kind === "agent") g.dataset.node = ref; else if (kind === "finding") g.dataset.finding = ref; else g.dataset.target = "1";
    g.setAttribute("tabindex", "0");
    if (kind !== "target") g.setAttribute("role", "button");
    const pick = () => { if (kind !== "target") select(kind, ref); };
    g.addEventListener("click", () => { if (!moved) pick(); });
    g.addEventListener("keydown", (e) => {
      const v = { ArrowLeft: [-10, 0], ArrowRight: [10, 0], ArrowUp: [0, -10], ArrowDown: [0, 10] }[e.key];
      if (v) { e.preventDefault(); const p = where(key); move(key, p.x + v[0], p.y + v[1]); api.pref("positions", dragged); }
      else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); }
    });
    g.addEventListener("pointerdown", (e) => {
      if (e.button || drag) return;
      moved = false; const p = where(key);
      drag = { key, x: e.clientX, y: e.clientY, px: p.x, py: p.y, pid: e.pointerId };
    });
    g.addEventListener("pointerenter", () => { if (!drag && kind !== "target") { hover = key; light(); } });
    g.addEventListener("pointerleave", () => { if (!drag && hover === key) { hover = null; light(); } });
    nodes.set(key, n);
    return n;
  }

  function move(key, x, y) { dragged[key] = { x: r1(x), y: r1(y) }; place(); }

  const onMove = (e) => {
    if (!drag || e.pointerId !== drag.pid) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (!moved && Math.hypot(dx, dy) < 4) return;
    moved = true;
    if (drag.key) move(drag.key, drag.px + dx / view.z, drag.py + dy / view.z);
    else { view.x = drag.px + dx; view.y = drag.py + dy; applyView(); }
  };
  const onUp = (e) => {
    if (!drag || e.pointerId !== drag.pid) return;
    if (drag.key && moved) api.pref("positions", dragged);
    drag = null;
    setTimeout(() => { moved = false; }, 0);      /* the click that ends a drag is swallowed */
  };
  window.addEventListener("pointermove", onMove);
  window.addEventListener("pointerup", onUp);
  window.addEventListener("pointercancel", onUp);
  canvas.addEventListener("pointerdown", (e) => {
    if (e.button || drag || e.target !== canvas) return;
    moved = false; drag = { key: null, x: e.clientX, y: e.clientY, px: view.x, py: view.y, pid: e.pointerId };
  });
  canvas.addEventListener("click", (e) => { if (e.target === canvas && !moved) api.select({ kind: null, id: null }); });
  map.addEventListener("click", (e) => {
    const m = map.getScreenCTM(); if (!m) return;
    const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse()), s = size();
    view.x = s.w / 2 - p.x * view.z; view.y = s.h / 2 - p.y * view.z; applyView();
  });
  const resize = new ResizeObserver(() => drawMapView());
  resize.observe(canvas);

  /* ---- edges, positions, highlight, minimap ---- */
  function syncEdges() {
    const want = new Map();
    for (const k of t.roots) if (model.run && k === t.roots[0]) want.set("t", { kind: "target", from: "target", to: k });
    for (const [c, p] of t.parent) want.set(c, { kind: "agent", from: p, to: c });
    for (const f of model.findings || []) if (t.depth.has(f.agent)) want.set("f:" + f.id, { kind: "finding", from: f.agent, to: "f:" + f.id, level: f.level in LEVELS ? f.level : "note" });
    for (const [key, e] of edges) if (!want.has(key)) { e.path.remove(); if (e.flow) e.flow.remove(); edges.delete(key); }
    for (const [key, w] of want) {
      let e = edges.get(key);
      if (!e) { e = { path: svg("path", {}, edgeLayer), flow: null }; edges.set(key, e); }
      Object.assign(e, w);
      const flight = w.kind === "agent" && !!((model.figures || {})[w.to] || {}).in_flight;
      const a = t.agents.get(w.to), running = a && a.status === "running";
      attr(e.path, "class", "gv-edge " + w.kind + (w.level ? " " + w.level : "") + (running ? " running" : "") + (flight ? " inflight" : ""));
      attr(e.path, "data-edge", w.kind); attr(e.path, "data-from", w.from); attr(e.path, "data-to", w.to);
      if (flight && !e.flow) e.flow = svg("path", { class: "gv-flow", "data-edge": "flow", "data-to": w.to }, flowLayer);
      if (!flight && e.flow) { e.flow.remove(); e.flow = null; }
      if (w.kind === "agent") for (const el of [e.path, e.flow]) if (el) el.style.setProperty("--hue", hue(w.to));
    }
  }
  function hue(key) { const b = t.branch.get(key); return b ? tok("--am-branch-" + b, BRANCH_FALLBACK[b - 1]) : tok("--am-accent", "#5CF2A5"); }

  function place() {
    for (const [key, n] of nodes) { const p = where(key); attr(n.g, "transform", "translate(" + r1(p.x) + " " + r1(p.y) + ")"); }
    for (const e of edges.values()) {
      const a = where(e.from), b = where(e.to);
      let x = a.x + R + 3;
      if (e.from === "target") x = a.x + 18; else if (t.depth.get(e.from) > 0) x = a.x + (mini ? Math.min(PORT, 60 + cut(t.agents.get(e.from).name || e.from, 25).length * 7.9) : PORT + 3);
      const d = bez(x, a.y, b.x - (e.kind === "finding" ? 11 : R + 3), b.y);
      attr(e.path, "d", d); if (e.flow) attr(e.flow, "d", d);
    }
    drawMap();
  }

  function light() {
    const sel = model.selection, selKey = !sel || !sel.kind ? null : sel.kind === "finding" ? "f:" + sel.id : sel.kind === "agent" ? sel.id : null;
    if (hover && !nodes.has(hover)) hover = null;
    let lit = null;
    if (hover) {
      lit = new Set([hover]);
      let k = hover.startsWith("f:") ? nodes.get(hover).agent : hover;
      while (k != null && t.depth.has(k)) { lit.add(k); k = t.parent.get(k); }
    }
    for (const [key, n] of nodes) {
      n.g.classList.toggle("dim", !!lit && !lit.has(key) && key !== "target");
      n.g.classList.toggle("lit", hover === key);
      n.g.classList.toggle("selected", selKey === key);
      if (n.kind !== "target") attr(n.g, "aria-pressed", selKey === key);
    }
    for (const e of edges.values()) {
      const on = !!lit && lit.has(e.to);
      for (const el of [e.path, e.flow]) if (el) { el.classList.toggle("lit", on); el.classList.toggle("dim", !!lit && !on && e.kind !== "target"); }
    }
  }

  let mapView = null;
  function drawMap() {
    const b = bounds();
    attr(map, "viewBox", [b.x, b.y, b.w, b.h].map(r1).join(" "));
    map.textContent = "";
    for (const e of edges.values()) {
      const a = where(e.from), c = where(e.to);
      const line = svg("line", { x1: a.x, y1: a.y, x2: c.x, y2: c.y, class: "gv-mm-edge" }, map);
      if (e.kind === "agent") line.style.setProperty("--hue", hue(e.to));
    }
    for (const [key, n] of nodes) {
      const p = where(key), s = n.kind === "finding" ? 12 : 18;
      const rect = svg("rect", { x: p.x - s / 2, y: p.y - s / 2, width: s, height: s, class: "gv-mm-dot " + n.tone }, map);
      rect.dataset.key = key;
      if (n.kind === "agent") rect.style.setProperty("--hue", hue(key));
    }
    mapView = svg("rect", { class: "gv-mm-view" }, map);
    drawMapView();
  }
  function drawMapView() {
    if (!mapView) return;
    const s = size();
    attr(mapView, "x", r1(-view.x / view.z)); attr(mapView, "y", r1(-view.y / view.z)); attr(mapView, "width", r1(s.w / view.z)); attr(mapView, "height", r1(s.h / view.z));
  }

  /* ---- render ---- */
  function renderHead() {
    const ev = model.events || [], agents = [...t.agents.values()];
    const live = model.live !== false;
    liveDot.classList.toggle("off", !live);
    liveText.textContent = live ? "LIVE" : "STALE";
    liveText.classList.toggle("off", !live);
    events.textContent = ev.length + (ev.length >= 50 ? "+" : "") + " events";
    const flying = agents.filter((a) => ((model.figures || {})[a.id] || {}).in_flight).length;
    const found = (model.findings || []).length;
    note.textContent = agents.length + " agents · " + agents.filter((a) => a.status === "running").length + " running · " + flying + " in flight" + (found ? " · " + found + " findings" : "");
    const top = ev.slice(0, 6), sig = JSON.stringify(top);
    if (sig !== sigs.ticker) {
      sigs.ticker = sig; ticker.textContent = ""; ticker.hidden = !top.length;
      html("span", "gv-prompt", ticker, "$ tail -f events");
      for (const e of top) {
        const item = html("span", "gv-event " + (e.level || ""), ticker);
        const time = String(e.time || "").replace(/^.*T/, "").slice(0, 8);
        html("span", "gv-time", item, time + " "); html("span", "", item, e.text);
      }
    }
  }

  function render() {
    if (!model) return;
    t = tree(model);
    const findings = model.findings || [];
    auto = layout(t, findings, mini);
    renderHead();
    miniBtn.textContent = (mini ? "[x]" : "[ ]") + " minimal";
    attr(miniBtn, "aria-pressed", mini);
    box.classList.toggle("minimal", mini);

    const want = new Map();
    if (model.run) want.set("target", { kind: "target", ref: "target", sig: JSON.stringify([model.run.target, model.run.mode]), tone: "target", draw: drawTarget });
    for (const a of t.agents.values()) {
      const d = t.depth.get(a.id), ports = (t.kids.get(a.id) || []).length || findings.some((f) => f.agent === a.id) ? "1" : "";
      const sig = JSON.stringify([a.name, a.status, a.task, a.pending, a.error, (model.figures || {})[a.id], todos(a.id).map((x) => x.status), d, ports, t.branch.get(a.id), mini]);
      want.set(a.id, { kind: "agent", ref: a.id, sig, tone: a.status || "waiting", draw: (g) => { g.dataset.ports = ports; drawAgent(g, a, d); }, label: (a.name || a.id) + ", " + a.status, status: a.status, root: d === 0 });
    }
    for (const f of findings) want.set("f:" + f.id, { kind: "finding", ref: f.id, sig: JSON.stringify([f.rule, f.title, f.level, f.location, f.agent]), tone: f.level in LEVELS ? f.level : "note",
      draw: (g) => drawFinding(g, f), label: f.level + " finding " + (f.rule || f.id), agent: f.agent });

    let changed = false;
    for (const [key, n] of nodes) if (!want.has(key)) { n.g.remove(); nodes.delete(key); changed = true; }
    for (const [key, w] of want) {
      const n = nodes.get(key) || makeNode(key, w.kind, w.ref);
      n.agent = w.agent;
      if (n.sig === w.sig) continue;
      n.sig = w.sig; n.tone = w.tone; changed = true;
      n.g.textContent = ""; w.draw(n.g);
      if (w.label) attr(n.g, "aria-label", w.label);
      if (w.kind === "agent") {
        for (const s of ["running", "waiting", "done", "failed", "stopped"]) n.g.classList.toggle("st-" + s, w.status === s);
        n.g.style.setProperty("--hue", hue(key));
      }
      if (w.kind === "finding") for (const l in LEVELS) n.g.classList.toggle(l, w.tone === l);
    }
    syncEdges();

    const headers = [];
    if (model.run) headers.push([-14, "start", "TARGET"]);
    if (t.roots.length) headers.push([ROOT_X + 12, "end", "ROOT"]);
    const count = [];
    for (const d of t.depth.values()) if (d) count[d] = (count[d] || 0) + 1;
    count.forEach((c, d) => headers.push([colX(d) - 10, "start", "DEPTH " + d + " · " + c + (c === 1 ? " AGENT" : " AGENTS")]));
    const hsig = JSON.stringify(headers);
    if (hsig !== sigs.cols) {
      sigs.cols = hsig; colLayer.textContent = "";
      for (const [x, anchor, label] of headers) svg("text", { class: "gv-col", x, y: 20, "text-anchor": anchor }, colLayer, label);
    }

    const psig = JSON.stringify([mini, [...edges.keys()], [...nodes].map(([k, n]) => [k, where(k), n.tone])]);
    if (changed || psig !== sigs.place) { sigs.place = psig; place(); }
    light();

    const run = model.run ? model.run.id : null;
    if (nodes.size > 1 && placedRun !== run) {      /* first picture of a run: 100 %, centred if it fits (the last 24 px are margin), else from the root */
      placedRun = run;
      const s = size(), b = bounds(), rootY = t.roots.length ? where(t.roots[0]).y : 0;
      view = { x: 24 - b.x, y: b.h <= s.h ? (s.h - b.h) / 2 - b.y : b.h <= s.h + 24 ? -b.y : Math.max(Math.min(-b.y, s.h / 2 - rootY), s.h - b.h - b.y), z: 1 };
      applyView();
    } else drawMapView();
  }

  return {
    update(m) {
      const run = m.run ? m.run.id : null;
      if (run !== prefRun) { prefRun = run; loadPrefs(); }
      model = m; render();
    },
    destroy() {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      resize.disconnect();
      box.remove();
    },
  };
}
