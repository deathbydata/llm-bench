/* Graph view of the agent live monitor: target, root agent, agents by depth, finding diamonds. See the view module contract. */
import { stylesheet, branches, branchVar } from "../model.js";
import { liveBar } from "./live.js";
import { drawEmblem } from "../look.js";
export const id = "graph";
export const title = "Graph";

const NS = "http://www.w3.org/2000/svg";
const R = 9, WIDE = { root: 440, first: 230 }, TIGHT = { root: 352, first: 176 }, COL = 320, COL_MAX = 430, GAP = 6, H_FULL = 88, ROOT_W = 312, H_MINI = 36, H_FIND = 44;
const LEVELS = { error: 1, warning: 0.3, note: 0 };

const cut = (s, n) => { s = String(s == null ? "" : s).split("\n")[0]; return s.length > n ? s.slice(0, Math.max(1, n - 1)) + "…" : s; };
const r1 = (v) => Math.round(v * 10) / 10;
const kf = (n) => (n >= 1e6 ? (n / 1e6).toFixed(2) + "M" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n));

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
/* an edge in the plugin's style: --am-edge-style */
function route(style, x1, y1, x2, y2) {
  if (style === "straight" || Math.abs(y2 - y1) < 0.6) return "M" + r1(x1) + " " + r1(y1) + " L" + r1(x2) + " " + r1(y2);
  if (style === "elbow" && x2 - x1 > 24) {
    const m = r1(x1 + Math.min(40, (x2 - x1) / 2)), s = y2 > y1 ? 1 : -1, c = Math.min(7, Math.abs(y2 - y1) / 2);
    return "M" + r1(x1) + " " + r1(y1) + " H" + r1(m - c) + " Q" + m + " " + r1(y1) + " " + m + " " + r1(y1 + s * c) + " V" + r1(y2 - s * c) + " Q" + m + " " + r1(y2) + " " + r1(m + c) + " " + r1(y2) + " H" + r1(x2);
  }
  return bez(x1, y1, x2, y2);
}
/* a node's outline in the plugin's shape: --am-node-shape */
function outline(shape, r) {
  if (shape === "square") { const s = r1(r * 0.92); return "M" + -s + " " + -s + "H" + s + "V" + s + "H" + -s + "Z"; }
  if (shape === "hex") { const s = r * 1.1; return "M" + [0, 1, 2, 3, 4, 5].map((i) => r1(s * Math.cos(i * Math.PI / 3)) + " " + r1(s * Math.sin(i * Math.PI / 3))).join("L") + "Z"; }
  return "M" + -r + " 0A" + r + " " + r + " 0 1 1 " + r + " 0A" + r + " " + r + " 0 1 1 " + -r + " 0Z";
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
  const own = model.branch || branches([...agents.values()]);
  const walk = (key, d, p) => {
    if (depth.has(key)) return;
    depth.set(key, d); if (p != null) parent.set(key, p);
    branch.set(key, own[key] || 0);
    for (const k of kids.get(key) || []) walk(k, d + 1, key);
  };
  roots.forEach((k) => walk(k, 0, null));
  for (const k of agents.keys()) if (!depth.has(k)) { roots.push(k); walk(k, 0, null); }   /* a parent cycle: cut it */
  return { agents, kids, roots, depth, branch, parent };
}


/* Each subtree gets its own horizontal band, so no two boxes can overlap whatever the shape of the tree. */
function layout(t, findings, mini, colX) {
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
  let dragged = {}, mini = false, prefRun;
  function loadPrefs() { dragged = Object.assign(Object.create(null), api.pref("positions")); mini = api.pref("minimal") === true; drag = null; }       /* the shell keeps them per run */
  let model = null, t = null, auto = {}, hover = null, view = { x: 20, y: 0, z: 1 }, placedRun, drag = null, moved = false, gaps = WIDE, col = COL, shape = "circle", edgeStyle = "curve", look = null, flights = new Map(), free = false, glide = null;       /* free: the user has moved the view; glide: a change of places on its way */
  const still = window.matchMedia("(prefers-reduced-motion: reduce)");
  const nodes = new Map(), edges = new Map(), sigs = {};

  const box = html("div", "am-gv", root);
  stylesheet(new URL("graph.css", import.meta.url).href, box).then(() => { if (model && box.isConnected && !Object.keys(dragged).length) { placedRun = undefined; render(); } });      /* the first picture needs its real size */
  const bar = liveBar(box, null, (m) => { const n = (m.findings || []).length; return n ? [n + (n === 1 ? " finding" : " findings")] : []; }), tools = bar.tools;
  const colX = (d) => gaps.root + (d === 0 ? 0 : gaps.first + (d - 1) * col), port = () => col - 40, chars = () => Math.floor((col - 62) / 7);
  const miniBtn = button("gv-chip gv-mini", tools, "", "Minimal agent cards", () => { mini = !mini; resized = true; api.pref("minimal", mini); render(); });
  button("gv-chip gv-reset", tools, "reset layout", "", () => { dragged = Object.create(null); api.pref("positions", {}); free = false; render(); });
  const legend = html("span", "gv-legend", tools);
  button("gv-chip", legend, "legend", "").setAttribute("aria-describedby", "gv-legend-panel");
  const panel = html("div", "gv-legend-panel", legend); panel.id = "gv-legend-panel";
  for (const [cls, text] of [["running", "[>] running, in its branch's colour"], ["waiting", "[..] waiting"], ["done", "[ok] done"], ["failed", "[!!] failed"], ["stopped", "[--] stopped"],
    ["flight", "- - call in flight"], ["error", "◆ error"], ["warning", "◈ warning"], ["note", "◇ note"], ["lane", "A B C D  model lane"]]) html("span", "gv-key " + cls, panel, text);
  const stage = html("div", "gv-stage am-ground", box), empty = html("div", "gv-empty", stage);
  empty.hidden = true;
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

  const ended = () => !!model.run && model.run.status !== "running";
  const size = () => { const r = canvas.getBoundingClientRect(); return { w: r.width || 1000, h: r.height || 600 }; };
  const goal = (key) => dragged[key] || auto[key] || { x: 0, y: 0 };
  const where = (key) => { const to = goal(key), from = glide && !dragged[key] && glide.nodes.get(key); return from ? { x: from.x + (to.x - from.x) * glide.k, y: from.y + (to.y - from.y) * glide.k } : to; };
  function bounds() {
    let x0 = 0, y0 = 0, x1 = 400, y1 = 200;
    for (const key of nodes.keys()) { const p = goal(key); x0 = Math.min(x0, p.x - (key === "target" ? 20 : ROOT_W + 8)); y0 = Math.min(y0, p.y - (t.depth.get(key) === 0 ? 110 : 20)); x1 = Math.max(x1, p.x + (nodes.get(key).kind === "finding" ? 210 : key === "target" || t.depth.get(key) === 0 ? 20 : col - 38)); y1 = Math.max(y1, p.y + 80); }
    if (nodes.size) { x0 = Math.max(x0, Math.min(...[...nodes.keys()].map((k) => goal(k).x)) - 20); }
    return { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
  }
  function applyView() {
    attr(world, "transform", "translate(" + r1(view.x) + " " + r1(view.y) + ") scale(" + Math.round(view.z * 1000) / 1000 + ")");
    zoomText.textContent = Math.round(view.z * 100) + "%";
    drawMapView();
  }
  function zoom(z) {
    free = true; stopGlide();
    const s = size(), cx = (s.w / 2 - view.x) / view.z, cy = (s.h / 2 - view.y) / view.z;
    z = Math.round(z * 100) / 100;
    view = { x: s.w / 2 - cx * z, y: s.h / 2 - cy * z, z }; applyView();
  }
  function fit() {
    free = false; stopGlide();
    const s = size(), b = bounds(), z = Math.min(1, (s.w - 24) / b.w, (s.h - 24) / b.h);
    view = { x: (s.w - b.w * z) / 2 - b.x * z, y: (s.h - b.h * z) / 2 - b.y * z, z }; applyView();
  }

  /* The view of a run nobody has moved yet: 100 %, or a little less when that shows all of it, centred; a larger graph starts at its root. */
  function homeView() {
    const s = size(), b = bounds(), full = Math.min(1, (s.w - 24) / b.w, (s.h - 16) / b.h), z = full >= 0.84 ? Math.floor(full * 100) / 100 : 1, w = b.w * z, h = b.h * z, rootY = t.roots.length ? goal(t.roots[0]).y : 0;
    return { x: w <= s.w ? (s.w - w) / 2 - b.x * z : 24 - b.x, y: h <= s.h ? (s.h - h) / 2 - b.y * z : Math.max(Math.min(-b.y, s.h / 2 - rootY), s.h - h - b.y), z };
  }
  /* places and view move to a new layout in a quarter of a second */
  function stopGlide() { if (!glide) return; cancelAnimationFrame(glide.raf); glide = null; place(); }
  function glideFrom(before, from, to) {
    if (glide) cancelAnimationFrame(glide.raf);
    glide = null;
    if (still.matches || !before.size) { view = to; place(); applyView(); return; }
    const g = glide = { nodes: before, k: 0, raf: 0 }, t0 = performance.now();
    const step = (now) => {
      if (glide !== g) return;
      const p = Math.min(1, Math.max(0, now - t0) / 260); g.k = 1 - Math.pow(1 - p, 3);
      if (p >= 1) glide = null; else g.raf = requestAnimationFrame(step);
      view = { x: from.x + (to.x - from.x) * g.k, y: from.y + (to.y - from.y) * g.k, z: from.z + (to.z - from.z) * g.k };
      place(); applyView();
    };
    place(); g.raf = requestAnimationFrame(step);
  }

  /* ---- nodes ---- */
  function todos(agent) { return ((model.plan && model.plan.todos) || []).filter((x) => x.agent === agent); }

  function drawAgent(g, a, d) {
    const fig = (model.figures || {})[a.id] || {}, calls = fig.calls || 0, flight = !!fig.in_flight, isRoot = d === 0, over = ended();       /* in a run that has ended, calls are missing because the stream no longer holds them */
    const status = a.status || "waiting", tx = isRoot ? -12 : 18, anchor = isRoot ? "end" : "start";
    const name = cut(a.name || a.id, 25), nameW = name.length * 7.9, lane = !mini && fig.last_lane ? String(fig.last_lane).slice(0, 1) : "";
    const hit = isRoot ? (mini ? { x: -Math.max(nameW + 30, 60), y: -40, width: Math.max(nameW + 30, 60) + 14, height: 56 } : { x: -ROOT_W, y: -102, width: ROOT_W + 14, height: 82 })
      : mini ? { x: -16, y: -17, width: nameW + 44, height: 34 } : { x: -16, y: -17, width: col - 38, height: 86 };
    svg("rect", Object.assign({ class: "hit", rx: 3 }, hit), g);
    const x1 = hit.x, y1 = hit.y, x2 = x1 + hit.width, y2 = isRoot && !mini ? 18 : y1 + hit.height;
    svg("path", { class: "gv-sel", d: [[x1, y1, 1, 1], [x2, y1, -1, 1], [x2, y2, -1, -1], [x1, y2, 1, -1]].map((p) => "M" + (p[0] + p[2] * 9) + " " + p[1] + "H" + p[0] + "V" + (p[1] + p[3] * 9)).join(" ") }, g);
    if (!isRoot && !mini && g.dataset.ports === "1") {
      const from = tx + nameW + (lane ? 24 : 8);
      if (from < port() - 8) svg("line", { class: "gv-rail", x1: from, y1: 0, x2: port(), y2: 0 }, g);
      svg("circle", { class: "gv-port", cx: port(), cy: 0, r: 2 }, g);
    }
    const was = flights.get(a.id); flights.set(a.id, flight);
    if (status === "running") { svg("path", { class: "gv-halo", d: outline(shape, 14) }, g); svg("path", { class: "gv-aura", d: outline(shape, 18) }, g); }
    if (flight) svg("path", { class: "gv-pulse", d: outline(shape, R) }, g);
    else if (was) svg("path", { class: "gv-ping", d: outline(shape, R) }, g);        /* its call has just come back */
    const face = isRoot && model.emblem;
    if (face) { svg("circle", { class: "gv-ring gv-plate", r: 15 }, g); const e = drawEmblem(face, 24); e.setAttribute("x", -12); e.setAttribute("y", -12); e.setAttribute("class", "gv-emblem"); g.appendChild(e); }
    else svg("path", { class: "gv-ring", d: outline(shape, R) }, g);
    if (face) { /* the emblem stands for the state; its colour says which */ }
    else if (status === "running") svg("path", { class: "gv-core", d: outline(shape, 3.6) }, g);
    else svg("path", { class: "gv-mark", d: status === "done" ? "M-4 0 L-1.2 3 L4 -3" : status === "failed" ? "M-3.4 -3.4 L3.4 3.4 M3.4 -3.4 L-3.4 3.4" : status === "stopped" ? "M-4 0 H4" : "M-4 0h.1 M0 0h.1 M4 0h.1" }, g);
    const top = isRoot ? (mini ? -26 : -84) : 0;
    const nx = isRoot && !mini ? tx - (lane ? 24 : 0) : isRoot ? 0 : tx;
    svg("text", { class: "gv-name", x: nx, y: top + 4, "text-anchor": anchor }, g, name);
    if (lane) {
      const lx = isRoot ? tx - 15 : tx + nameW + 6, lg = svg("g", { class: "gv-lane" }, g);
      lg.style.setProperty("--lane", /[A-D]/i.test(lane) ? "var(--am-lane-" + lane.toLowerCase() + ")" : "var(--am-muted)");
      svg("rect", { x: lx, y: top - 8, width: 15, height: 15, rx: 2 }, lg);
      svg("text", { x: lx + 7.5, y: top + 3.5, "text-anchor": "middle" }, lg, lane);
    }
    if (mini) return;
    const max = isRoot ? 42 : chars();
    svg("text", { class: "gv-task", x: tx, y: top + 21, "text-anchor": anchor }, g, cut(a.task, max));
    const list = todos(a.id), chips = [["CALLS ", calls, calls || over ? "" : "warn"]], total = (fig.tokens_in || 0) + (fig.tokens_out || 0);
    if (total) chips.push(["TOK ", kf(total), ""]);
    if (a.pending) chips.push(["PEND ", a.pending, "warn"]);
    if (list.length) chips.push(["TODO ", list.filter((x) => x.status === "done").length + "/" + list.length, ""]);
    if (a.chips) { chips.length = 0; for (const c of a.chips) chips.push([c.label ? c.label.toUpperCase() + " " : "", c.value, c.tone]); }       /* the plugin's own */
    for (let room = (isRoot ? ROOT_W - 17 : col - 60) / 5.9 - 2; chips.length > 1 && chips.reduce((s, c) => s + c[0].length + String(c[1]).length + 2.6, 0) > room;) chips.pop();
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
    else if (a.line) {
      const lead = cut(a.line.lead, max - 4);
      svg("tspan", { class: "pre" }, line, "> "); if (lead) svg("tspan", { class: "tool" }, line, lead + " ");
      svg("tspan", { class: (lead ? "args " : "") + a.line.tone }, line, cut(a.line.text, Math.max(4, max - 5 - lead.length)));
      if (flight) svg("tspan", { class: "gv-blink" }, line, " ▌");
    }
    else if (!calls && !flight) svg("tspan", { class: over ? "args" : "warn" }, line, "no calls seen");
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
    if (g.dataset.born) { svg("path", { class: "gv-burst", d: "M0 -7 L7 0 L0 7 L-7 0 Z" }, g); svg("path", { class: "gv-burst late", d: "M0 -7 L7 0 L0 7 L-7 0 Z" }, g); delete g.dataset.born; }
    if (level === "error") svg("path", { class: "gv-lvhalo", d: "M0 -11 L11 0 L0 11 L-11 0 Z" }, g);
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
    if (placedRun === (model.run ? model.run.id : null) && placedRun !== undefined) { g.classList.add("born"); g.dataset.born = "1"; }       /* it came while this run was watched */
    return n;
  }

  function move(key, x, y) { dragged[key] = { x: r1(x), y: r1(y) }; place(); }

  const onMove = (e) => {
    if (!drag || e.pointerId !== drag.pid) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (!moved && Math.hypot(dx, dy) < 4) return;
    moved = true; free = true; stopGlide();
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
    free = true; stopGlide(); view.x = s.w / 2 - p.x * view.z; view.y = s.h / 2 - p.y * view.z; applyView();
  });
  let resized = false;
  const onResize = () => { resized = true; clearTimeout(onResize.t); onResize.t = setTimeout(() => { if (model && box.isConnected) render(); }, 120); };
  window.addEventListener("resize", onResize);
  const resize = new ResizeObserver(() => { if (model) drawMapView(); });
  resize.observe(canvas);

  /* ---- edges, positions, highlight, minimap ---- */
  function syncEdges() {
    const want = new Map();
    for (const k of t.roots) if (model.run && k === t.roots[0]) want.set("t", { kind: "target", from: "target", to: k });
    for (const [c, p] of t.parent) want.set(c, { kind: "agent", from: p, to: c });
    for (const f of model.findings || []) if (t.depth.has(f.agent)) want.set("f:" + f.id, { kind: "finding", from: f.agent, to: "f:" + f.id, level: f.level in LEVELS ? f.level : "note" });
    for (const [key, e] of edges) if (!want.has(key)) { e.path.remove(); if (e.flow) { e.flow.remove(); e.comet.remove(); } edges.delete(key); }
    for (const [key, w] of want) {
      let e = edges.get(key);
      if (!e) { e = { path: svg("path", {}, edgeLayer), flow: null, comet: null }; edges.set(key, e); }
      Object.assign(e, w);
      const flight = w.kind === "agent" && !!((model.figures || {})[w.to] || {}).in_flight;
      const a = t.agents.get(w.to), running = a && a.status === "running";
      attr(e.path, "class", "gv-edge " + w.kind + (w.level ? " " + w.level : "") + (running ? " running" : "") + (flight ? " inflight" : ""));
      attr(e.path, "data-edge", w.kind); attr(e.path, "data-from", w.from); attr(e.path, "data-to", w.to);
      if (flight && !e.flow) { e.flow = svg("path", { class: "gv-flow", "data-edge": "flow", "data-to": w.to }, flowLayer); e.comet = svg("path", { class: "gv-comet", pathLength: 100 }, flowLayer); }
      if (!flight && e.flow) { e.flow.remove(); e.comet.remove(); e.flow = e.comet = null; }
      if (w.kind === "agent") for (const el of [e.path, e.flow, e.comet]) if (el) el.style.setProperty("--hue", hue(w.to));
    }
  }
  function hue(key) { return branchVar(t.branch.get(key)); }

  function place() {
    for (const [key, n] of nodes) { const p = where(key); attr(n.g, "transform", "translate(" + r1(p.x) + " " + r1(p.y) + ")"); }
    for (const e of edges.values()) {
      const a = where(e.from), b = where(e.to);
      let x = a.x + R + 3;
      if (e.from === "target") x = a.x + 18; else if (t.depth.get(e.from) > 0) x = a.x + (mini ? Math.min(port(), 60 + cut(t.agents.get(e.from).name || e.from, 25).length * 7.9) : port() + 3);
      else if (model.emblem) x = a.x + 18;
      const d = route(edgeStyle, x, a.y, b.x - (e.kind === "finding" ? 11 : e.kind === "target" && model.emblem ? 18 : R + 3), b.y);
      attr(e.path, "d", d); if (e.flow) { attr(e.flow, "d", d); attr(e.comet, "d", d); }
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
      for (const el of [e.path, e.flow, e.comet]) if (el) { el.classList.toggle("lit", on); el.classList.toggle("dim", !!lit && !on && e.kind !== "target"); }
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
    const s = size(), b = bounds(), x0 = Math.max(b.x, -view.x / view.z), y0 = Math.max(b.y, -view.y / view.z), x1 = Math.min(b.x + b.w, (s.w - view.x) / view.z), y1 = Math.min(b.y + b.h, (s.h - view.y) / view.z);
    attr(mapView, "x", r1(x0)); attr(mapView, "y", r1(y0)); attr(mapView, "width", r1(Math.max(1, x1 - x0))); attr(mapView, "height", r1(Math.max(1, y1 - y0)));
  }

  /* ---- render ---- */
  /* no agent to draw: the stage says so and keeps watch */
  function standby() {
    const none = !t.agents.size;
    empty.hidden = !none; corner.hidden = none;
    const say = !none ? "" : model.run ? "waiting for the first agent" : "no run on the wire", s = say + JSON.stringify(model.emblem || 0);
    if (sigs.empty === s) return;
    sigs.empty = s; empty.textContent = "";
    if (!none) return;
    const dish = svg("svg", { class: "gv-dish", viewBox: "-130 -130 260 260", "aria-hidden": "true" }, empty);
    for (const r of [120, 84, 48]) svg("circle", { class: "gv-orbit", r }, dish);
    svg("path", { class: "gv-orbit", d: "M-128 0H-52 M52 0H128 M0 -128V-52 M0 52V128" }, dish);
    const arm = svg("g", { class: "gv-sweep" }, dish);
    for (let i = 0; i < 14; i++) { const a = -i * 0.05, b = a - 0.052; svg("path", { d: "M0 0L" + r1(120 * Math.cos(a)) + " " + r1(120 * Math.sin(a)) + "A120 120 0 0 0 " + r1(120 * Math.cos(b)) + " " + r1(120 * Math.sin(b)) + "Z", "fill-opacity": r1((14 - i) * 1.5) / 100 }, arm); }
    svg("path", { class: "gv-arm", d: "M0 0H120" }, arm);
    svg("circle", { class: "gv-hub", r: 30 }, dish);
    if (model.emblem) { const e = drawEmblem(model.emblem, 40); e.setAttribute("x", -20); e.setAttribute("y", -20); dish.appendChild(e); } else svg("circle", { class: "gv-core", r: 4 }, dish);
    html("div", "gv-say", empty, say);
    html("div", "gv-hint", empty, model.run ? "the graph grows as agents start" : "the next run opens here by itself");
  }
  /* the shapes come from the plugin's tokens; read again only when the look changed */
  function readLook() {
    if (look === (model.look ?? 0)) return;
    look = model.look ?? 0;
    const cs = getComputedStyle(box), get = (k) => cs.getPropertyValue(k).trim();
    shape = get("--am-node-shape") || "circle"; edgeStyle = get("--am-edge-style") || "curve";
    for (const n of nodes.values()) n.sig = "";
  }
  /* on a wide window the depths move apart and the texts get longer; on a narrow one the target, the root and depth 1 move closer (minimal cards sit on the line, so they need the room) */
  function spread() {
    const deep = Math.max(0, ...t.depth.values(), ...(model.findings || []).filter((f) => t.depth.has(f.agent)).map((f) => t.depth.get(f.agent) + 1));
    const room = size().w - 40, apart = !mini && room < WIDE.root + WIDE.first + deep * COL ? TIGHT : WIDE;
    const want = mini || !deep ? COL : Math.max(COL, Math.min(COL_MAX, Math.floor((room - apart.root - apart.first) / deep)));
    if (want !== col || apart !== gaps) { col = want; gaps = apart; for (const n of nodes.values()) n.sig = ""; }
  }

  function render() {
    if (!model) return;
    t = tree(model);
    const findings = model.findings || [];
    const run = model.run ? model.run.id : null;
    readLook();
    if (placedRun !== run) free = false;
    const before = new Map(placedRun === run ? [...nodes.keys()].map((k) => [k, where(k)]) : []);
    if (placedRun !== run || resized) { resized = false; flights = new Map([...flights].filter(() => placedRun === run)); spread(); }
    auto = layout(t, findings, mini, colX);
    bar.update(model);
    standby();
    miniBtn.textContent = (mini ? "[x]" : "[ ]") + " minimal";
    attr(miniBtn, "aria-pressed", mini);
    box.classList.toggle("minimal", mini);

    const want = new Map();
    if (model.run) want.set("target", { kind: "target", ref: "target", sig: JSON.stringify([model.run.target, model.run.mode]), tone: "target", draw: drawTarget });
    for (const a of t.agents.values()) {
      const d = t.depth.get(a.id), ports = (t.kids.get(a.id) || []).length || findings.some((f) => f.agent === a.id) ? "1" : "";
      const sig = JSON.stringify([a.name, a.status, a.task, a.pending, a.error, (model.figures || {})[a.id], todos(a.id).map((x) => x.status), d, ports, t.branch.get(a.id), mini, a.chips, a.line, ended(), d ? 0 : model.emblem]);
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
    if (t.roots.length) headers.push([gaps.root + 12, "end", "ROOT"]);
    const count = [];
    const tally = (d) => (count[d] ||= { agents: 0, findings: 0 });
    for (const d of t.depth.values()) if (d) tally(d).agents++;
    for (const f of findings) if (t.depth.has(f.agent)) tally(t.depth.get(f.agent) + 1).findings++;
    const say = (n, word) => (n ? " · " + n + " " + word + (n === 1 ? "" : "S") : "");
    count.forEach((c, d) => headers.push([colX(d) - 10, "start", "DEPTH " + d + say(c.agents, "AGENT") + say(c.findings, "FINDING")]));
    const hsig = JSON.stringify(headers);
    if (hsig !== sigs.cols) {
      sigs.cols = hsig; colLayer.textContent = "";
      for (const [x, anchor, label] of headers) svg("text", { class: "gv-col", x, y: 20, "text-anchor": anchor }, colLayer, label);
    }

    const psig = JSON.stringify([mini, [...edges.keys()], [...nodes].map(([k, n]) => [k, goal(k), n.tone])]);
    const shift = changed || psig !== sigs.place; sigs.place = psig;
    light();

    if (nodes.size < 2) { place(); return; }
    const to = free ? view : homeView(), first = placedRun !== run;
    if (first || shift || (!free && !glide && (Math.abs(to.x - view.x) > 1 || Math.abs(to.y - view.y) > 1 || to.z !== view.z))) { placedRun = run; glideFrom(first ? new Map() : before, view, to); } else drawMapView();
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
      window.removeEventListener("resize", onResize); clearTimeout(onResize.t); if (glide) cancelAnimationFrame(glide.raf); glide = null;
      resize.disconnect();
      box.remove();
    },
  };
}
