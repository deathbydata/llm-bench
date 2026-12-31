// Target view: the target as a wireframe sphere whose shell is its attack surface, agents outside it, breaches going in.
// layoutScene() turns the model into plain positions, Batch objects hold what the GPU draws, and labels are DOM elements.
import { onPath, stylesheet, branches, exploits } from "../model.js";
import { callPaths, visibleCalls, flights, pathState, setPath, onPath as onPathState } from "../paths-model.js";
import { answers, callRequests, sparks, missRate } from "../requests-model.js";
import { liveBar } from "./live.js";
import { transcript } from "./transcript.js";
import { pathsStrip } from "./paths.js";
import { findingsRow, kindOf } from "./findrow.js";
import { viewControls } from "./viewctl.js";
export const id = "target";
export const title = "Target";

const DEG = Math.PI / 180, TAU = Math.PI * 2, FOV = 42, BASE = 990, STAGE = 760, MID_ZOOM = 1.45, ROOT_UP = 104, SWAY = 0.70, FLOOR = -0.5, LOOK_UP = 34, MAX_LABELS = 300, NAME_MAX = 420, NAME_SHORT = 260, HITS = 8;
const FX_MAX = 36, FX_LINKS = 12, FX_LIFE = { pulse: 1.1, link: 1.9, land: 1.5, error: 1.3 }, HEARD_MS = 8000, FITS_MS = 1500;       // live effects: how many, how long (s), how long a line waits for its probe, how far apart their times may be
// call paths: how many are bright at once, ms a finished one takes to fade, s its pulse takes from end to end (a replay's shortest time), ms after which a call that never ended is a trail
const WAY = { max: 3, fade: 600, lap: 1.5, stale: 600000, text: 60, step: 100 }, OVER = ["done", "failed", "stopped"];
const ANSWER = { life: 1500, named: 3, text: 60, step: 100 };        // what the target answered: ms a spark or a flash lasts, how many new marks of a kind are named at rest, the longest path on a spark
const BELT = { slots: 36, step: 8.4, lon: -70, gap: 46, lane: 13 };        // where probes off the map go: an arc beside the shell
const CSS_URL = new URL("./target.css", import.meta.url).href, THREE_URL = "../vendor/three.module.min.js";

/* ---------------------------------------------------------------- small vector helpers (plain arrays) */
const add = (a, b) => [a[0] + b[0], a[1] + b[1], a[2] + b[2]], sub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]], mul = (a, k) => [a[0] * k, a[1] * k, a[2] * k];
const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2], len = (a) => Math.hypot(a[0], a[1], a[2]), unit = (a) => mul(a, 1 / (len(a) || 1));
const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
const mix = (a, b, t) => add(mul(a, 1 - t), mul(b, t)), clamp = (v, a, b) => Math.max(a, Math.min(b, v)), num = (v, d) => (typeof v === "number" && isFinite(v) ? v : d);
const dirOf = (lon, lat) => [Math.cos(lat * DEG) * Math.sin(lon * DEG), Math.sin(lat * DEG), Math.cos(lat * DEG) * Math.cos(lon * DEG)];
const basis = (d) => { let e = cross([0, 1, 0], d); e = len(e) < 1e-3 ? [1, 0, 0] : unit(e); return [e, cross(d, e)]; };
const tilt = (d, rho, phi) => { const b = basis(d); return unit(add(mul(d, Math.cos(rho)), mul(add(mul(b[0], Math.cos(phi)), mul(b[1], Math.sin(phi))), Math.sin(rho)))); };
const slerp = (a, b, t) => { const w = Math.acos(clamp(dot(a, b), -1, 1)); return w < 1e-3 || w > 3.13 ? unit(mix(a, b, t)) : mul(add(mul(a, Math.sin((1 - t) * w)), mul(b, Math.sin(t * w))), 1 / Math.sin(w)); };
const list = (v) => (Array.isArray(v) ? v : v === null || v === undefined ? [] : [v]);
const str = (v) => (v === null || v === undefined ? "" : String(v));
const hash = (s) => { let h = 2166136261; for (const c of str(s)) h = Math.imul(h ^ c.charCodeAt(0), 16777619); return h >>> 0; };
const seeded = (s) => { let h = hash(s) || 1; return () => { h = Math.imul(h ^ (h >>> 15), 2246822519); h ^= h >>> 13; return (h >>> 0) / 4294967296; }; };

/* ---------------------------------------------------------------- the model as endpoints, vulnerabilities and assets */
const WORST = { untested: 0, clean: 1, blocked: 2, vulnerable: 3 };
const EXTRA = "not on the map";
// the depth the framework itself recorded, as a layer index (0 the shell); null when it says nothing
const deepOf = (p) => (p.state === "vulnerable" && Number.isInteger(p.depth) && p.depth > 0 ? Math.min(p.depth, 6) - 1 : null);
const stateOf = (o) => (Object.hasOwn(WORST, str(o.state)) ? o.state : "untested");
const SHORT = 0.88;        // a breach of unknown depth stops here, as a part of the shell radius

/* the endpoint a finding's location lies on, the longest path first; whole path segments, so /login2 is not on /login */
const endpointAt = (endpoints, loc) => endpoints.map((e) => [onPath(loc, e.label), e]).filter((x) => x[0]).sort((a, b) => b[0] - a[0]).map((x) => x[1])[0] || null;

/* what the access log adds: a path that answers and is not on the map gets a place beside the shell, one that only led to the login page a mark. What the framework recorded wins */
function readAnswers(A, endpoints, make) {
  const byId = new Map(endpoints.map((e) => [e.id, e])), mapped = endpoints.filter((e) => e.onMap), last = (p) => Date.parse((A.byPath.get(p) || {}).last) || 0;
  A.discovered.forEach((p) => { const e = byId.get(p) || make({ id: p, label: p, region: EXTRA, onMap: false, inferred: false, touches: 0, loose: true }); if (e.state === "untested" && !e.onMap) { e.disc = true; e.last = last(p); } });
  if (!A.blocked.length) return; const only = new Set(A.blocked), open = new Set(), shut = new Map();
  A.byPath.forEach((s, p) => { if (!only.has(p) && !s.ok) return; const e = s.on_map ? endpointAt(mapped, p) : byId.get(p); if (!e) return; if (s.ok) open.add(e); else shut.set(e, Math.max(shut.get(e) || 0, last(p))); });
  shut.forEach((t, e) => { if (e.state === "untested" && !open.has(e)) { e.login = true; e.last = t; } });
}

function readSurface(model, A) {
  const map = model.map || null, surface = model.surface || {}, points = list(surface.points), endpoints = [], byPoint = new Map(), vulns = [];
  const make = (o) => { const e = Object.assign({ point: null, name: o.label, onMap: true, state: "untested", links: [], found: false }, o); endpoints.push(e); return e; };
  if (!map) {
    points.forEach((p) => byPoint.set(p.id, make({ id: p.id, point: p.id, label: str(p.label || p.id), name: str(p.short || p.label || p.id), region: str(p.kind) || "surface", state: stateOf(p), deep: deepOf(p) })));
  } else {
    const byId = new Map(), extras = map.extras || {}, offPoints = new Set(list(extras.points)), offFindings = new Set(list(extras.findings));
    list(map.endpoints).forEach((e) => {
      const o = make({ id: e.id, point: e.point || null, label: str(e.path || e.label || e.id), region: str(e.region) || "surface", state: stateOf(e) });
      byId.set(e.id, o); list(e.points).forEach((k) => byPoint.set(k, o));
    });
    points.forEach((p) => { if (offPoints.has(p.id) && !byPoint.has(p.id)) byPoint.set(p.id, make({ id: p.id, point: p.id, label: str(p.label || p.id), name: str(p.short || p.label || p.id), region: EXTRA, state: stateOf(p), onMap: false, deep: deepOf(p) })); });
    list(map.vulns).forEach((v) => {
      const e = byId.get(v.endpoint); if (!e) return;
      const state = v.state === "found" || v.state === "missed" ? v.state : "unfound";
      if (state === "found") { e.found = true; e.state = "vulnerable"; }
      vulns.push({ id: v.id, endpoint: e, state, title: str(v.title || v.id), reaches: list(v.reaches), onMap: true });
    });
    const stray = new Map();
    list(model.findings).forEach((f) => {
      if (!offFindings.has(f.id)) return;
      const loc = str(f.location), at = endpointAt(endpoints, loc);
      const key = at || make({ id: "finding:" + f.id, label: loc || str(f.title || f.id), region: EXTRA, state: "vulnerable", onMap: false, finding: f.id });
      if (!stray.has(key)) stray.set(key, { id: "finding:" + f.id, title: str(f.title || f.rule) });
    });
    points.forEach((p) => { const e = p.state === "vulnerable" && offPoints.has(p.id) && byPoint.get(p.id); if (e && !stray.has(e)) stray.set(e, { id: "point:" + p.id, title: "" }); });
    stray.forEach((s, e) => { e.state = "vulnerable"; vulns.push({ id: s.id, endpoint: e, state: "found", title: s.title, reaches: [], onMap: false, deep: e.deep }); });
  }
  // one line per agent and endpoint: a recorded link stands for the inferred ones beside it, inferred ones to several paths of one endpoint are added up
  const links = [], drawn = new Map(), when = (k) => Date.parse(k.time) || 0;
  list(surface.links).forEach((l) => {
    const e = byPoint.get(l.point); if (!e) return; const recorded = l.recorded !== false, times = recorded ? 0 : Math.max(1, num(l.count, 1)), key = JSON.stringify([l.agent, e.id]), had = drawn.get(key); e.touches = (e.touches || 0) + times;
    const k = { agent: l.agent, point: l.point, endpoint: e, recorded, time: l.time, touched: recorded ? null : l.time, count: times, said: recorded ? 1 : 0, guessed: recorded ? 0 : 1 };
    if (!had) { drawn.set(key, k); e.links.push(k); links.push(k); return; }
    const touched = [had, k].filter((x) => x.touched).sort((a, b) => Date.parse(b.touched) - Date.parse(a.touched))[0], count = had.count + k.count, said = had.said + k.said, inferred = had.guessed + k.guessed;
    if (recorded && !had.recorded || recorded === had.recorded && when(k) > when(had)) Object.assign(had, k);
    had.touched = touched ? touched.touched : null; had.count = count; had.said = said; had.guessed = inferred;
  });
  // touched and not judged: only tool calls speak for it. Anything the framework recorded wins over this mark
  const guessed = new Set(points.filter((p) => p.inferred === true).map((p) => byPoint.get(p.id)));
  endpoints.forEach((e) => { e.inferred = e.state === "untested" && !e.links.some((l) => l.recorded) && (e.links.length > 0 || guessed.has(e)); e.touches = e.touches || (e.inferred ? 1 : 0); });
  if (A && A.has) readAnswers(A, endpoints, make);
  if (!map) endpoints.forEach((e) => { if (e.state === "vulnerable") { e.found = true; vulns.push({ id: e.id, endpoint: e, state: "found", title: "", reaches: [], onMap: true, deep: e.deep }); } });
  return { map, endpoints, byPoint, vulns, links };
}

/* ---------------------------------------------------------------- world layout */
const SPOTS = [[-62, 6], [62, -14], [128, 20], [-128, -16], [0, -46], [8, 44], [180, -6], [-60, 56], [70, 56], [150, -52], [-150, 60], [-60, -58]];
const NAMED = { injection: 0, "client-side": 1, file: 2, auth: 3, info: 4 };

// A: what the access log says; seats: with a log, the place each path beside the shell got first, so that it keeps it whatever order they come in
function layoutScene(model, size, A, seats) {
  const S = readSurface(model, A), RS = 200 * size, OUT = RS, map = S.map;
  // layers, outside in; an unknown host has the shell only
  const inner = map ? 0 : Math.max(0, ...S.vulns.map((v) => v.deep || 0));       // no map: as many layers as the framework itself says it went through
  const raw = map && list(map.layers).length ? map.layers : [{ id: "shell", label: "attack surface" }, ...Array.from({ length: inner }, (_, i) => ({ id: "depth-" + (i + 2), label: "layer " + (i + 2) }))], n = raw.length;
  const layers = raw.map((l, i) => ({ id: l.id, label: str(l.label || l.id), index: i, r: i ? RS * (1 - (n === 2 ? 0.5 : 0.7) * i / (n - 1)) : RS, reached: false })), layerOf = new Map(layers.map((l) => [l.id, l]));
  // regions: one patch of the shell each. The order fixes the place, so a new endpoint never moves an old one.
  const names = map ? list(map.regions).map((r) => r.id) : [], label = new Map(map ? list(map.regions).map((r) => [r.id, str(r.label || r.id)]) : []);
  S.endpoints.forEach((e) => { if (!names.includes(e.region) && e.region !== EXTRA) names.push(e.region); });
  if (map) names.push(EXTRA);
  const used = new Set(), regions = [];
  // off the map: an arc beside the shell, filled from its middle to both ends, so that a new one never moves the others. A breach there is on the shell
  const off = S.endpoints.filter((e) => !e.onMap); if (seats) off.forEach((e) => { if (!seats.has(e.id)) seats.set(e.id, seats.size); });
  const places = seats ? seats.size : off.length, slots = places <= BELT.slots * 4 ? BELT.slots : Math.pow(2, Math.ceil(Math.log2(places / 4))), pace = slots === BELT.slots ? BELT.step : 302 / slots;
  const orbit = (lon, lane, up) => [Math.sin(lon * DEG) * (OUT + BELT.gap + lane * BELT.lane), -0.16 * RS + up, Math.cos(lon * DEG) * (OUT + BELT.gap + lane * BELT.lane)], belt = { eps: [], from: 0, to: 0, lanes: 0, orbit };
  off.forEach((e, n) => {
    if (e.state === "vulnerable") return; const i = seats ? seats.get(e.id) : n, k = i % slots, lane = Math.floor(i / slots), j = (k % 2 ? 1 : -1) * Math.ceil(k / 2), lon = BELT.lon + j * pace;
    e.belt = true; e.pos = orbit(lon, lane, j % 2 ? 7 : -7); e.dir = unit(e.pos); e.step = pace * DEG; belt.from = belt.eps.length ? Math.min(belt.from, lon) : lon; belt.to = belt.eps.length ? Math.max(belt.to, lon) : lon; belt.lanes = Math.max(belt.lanes, lane + 1); belt.eps.push(e);
  });
  names.forEach((name, i) => {
    let d;
    if (!map || names.length <= SPOTS.length) { let k = NAMED[name] !== undefined && !used.has(NAMED[name]) ? NAMED[name] : -1; for (let j = 0; k < 0 && j < SPOTS.length; j++) if (!used.has(j) && !names.some((o) => o !== name && NAMED[o] === j)) k = j; for (let j = 0; k < 0 && j < SPOTS.length; j++) if (!used.has(j)) k = j;
      if (k < 0) d = dirOf(i * 137.5, ((i * 29) % 100) - 50); else { used.add(k); d = dirOf(SPOTS[k][0], SPOTS[k][1]); } }
    else d = dirOf(-62 + i * 137.5, Math.asin(0.86 * (1 - 2 * (i + 0.5) / names.length)) / DEG);
    regions.push({ id: name, label: label.get(name) || name, dir: d, eps: S.endpoints.filter((e) => e.region === name && !e.belt) });
  });
  regions.forEach((g) => {
    const m = g.eps.length; if (!m) return;
    const near = Math.min(...regions.filter((o) => o !== g && (map || o.eps.length)).map((o) => Math.acos(clamp(dot(o.dir, g.dir), -1, 1))), 3), cap = map ? Math.min(near * 0.5 - 3 * DEG, 40 * DEG) : (regions.length <= 2 ? 66 : regions.length === 3 ? 48 : 31) * DEG;
    const slots = map ? m : m <= 12 ? 12 : Math.pow(2, Math.ceil(Math.log2(m))), step = Math.min((map ? 10.5 : 14) * DEG, cap / Math.sqrt(slots)); let far = 0;
    g.eps.forEach((e, j) => { const rho = m === 1 && map ? 0 : step * Math.sqrt(j + 0.35); far = Math.max(far, rho); e.dir = tilt(g.dir, rho, 0.7 + j * 2.39996); e.pos = mul(e.dir, RS); e.step = step; });
    g.rho = far + Math.min(6 * DEG, step * 0.75);
  });
  // assets: near the endpoints that reach them, pushed apart
  const assets = (map ? list(map.assets) : []).map((a, i) => {
    const l = layerOf.get(a.layer) || layers[n - 1]; let d = mul(dirOf(40 + i * 137.5, ((i * 47) % 90) - 45), 0.6);
    S.vulns.forEach((v) => { if (v.reaches.includes(a.id)) d = add(d, mul(v.endpoint.dir, 0.5)); });
    return { id: a.id, label: str(a.label || a.id), kind: str(a.kind), layer: l.id, index: l.index, dir: unit(d), r: l.index === n - 1 ? l.r * 0.56 : l.r, reached: false };
  });
  for (let it = 0; it < 60; it++) assets.forEach((a, i) => assets.forEach((b, j) => { if (i < j && a.layer === b.layer) { const want = Math.min(1.25, 3.2 / Math.sqrt(assets.length)), w = Math.acos(clamp(dot(a.dir, b.dir), -1, 1)); if (w < want) { const p = len(sub(a.dir, b.dir)) < 1e-3 ? basis(a.dir)[0] : unit(sub(a.dir, b.dir)), k = (want - w) * 0.25; a.dir = unit(add(a.dir, mul(p, k))); b.dir = unit(sub(b.dir, mul(p, k))); } } }));
  assets.forEach((a) => { a.pos = mul(a.dir, a.r); });
  const assetOf = new Map(assets.map((a) => [a.id, a]));
  // vulnerabilities: a marker beside the endpoint, or a shaft along `reaches`
  const shafts = [], markers = [], turn = new Map();
  S.vulns.forEach((v) => {
    const e = v.endpoint, k = turn.get(e) || 0;
    if (v.state !== "found") { turn.set(e, k + 1); markers.push({ id: v.id, endpoint: e, state: v.state, title: v.title, pos: mul(tilt(e.dir, Math.min(e.step * 0.42, 4.2 * DEG), 0.9 + k * 1.1), RS) }); return; }
    const stops = v.reaches.map((r) => assetOf.get(r)).filter(Boolean), deep = v.reaches.reduce((d, r) => Math.max(d, layerOf.has(r) ? layerOf.get(r).index : assetOf.has(r) ? assetOf.get(r).index : 0), v.reaches.length ? 0 : Math.min(v.deep || 0, n - 1)), known = v.reaches.length > 0 || Number.isInteger(v.deep), path = [e.pos].concat(stops.map((a) => a.pos));
    const last = stops.length ? stops[stops.length - 1] : null;
    if (!last) path.push(mul(e.dir, deep ? layers[deep].r : RS * SHORT)); else if (last.index < deep) path.push(mul(last.dir, layers[deep].r));
    const rings = []; let total = 0; const cum = [0];
    for (let i = 1; i < path.length; i++) {
      const a = path[i - 1], b = path[i];
      layers.slice(1).forEach((l) => { if (len(a) > l.r + 1 && len(b) < l.r - 1) { let lo = 0, hi = 1; for (let q = 0; q < 24; q++) { const m = (lo + hi) / 2; if (len(mix(a, b, m)) > l.r) lo = m; else hi = m; } rings.push({ pos: mix(a, b, lo), layer: l, at: total + lo * len(sub(b, a)) }); } });
      total += len(sub(b, a)); cum.push(total);
    }
    stops.forEach((a) => { a.reached = true; }); if (deep) for (let i = 1; i <= deep; i++) layers[i].reached = true;
    shafts.push({ id: v.id, endpoint: e, title: v.title, onMap: v.onMap && e.onMap, depth: deep, known, path, cum, total, rings, stops, asset: last, layer: layers[deep] });
  });
  // the pole is the root's: whatever yaw the camera has, no other agent stands in front of it; nor under the shell, where the controls are
  const below = (d) => { const y = clamp(d[1], FLOOR, SWAY); if (y === d[1]) return d; const flat = Math.hypot(d[0], d[2]), k = Math.sqrt(1 - y * y); return flat < 1e-3 ? [k, y, 0] : [d[0] / flat * k, y, d[2] / flat * k]; };
  // agents: above what they touched, idle ones further back, children behind their parent, the root on top
  const agents = list(model.agents).map((a) => ({ id: a.id, name: str(a.name || a.id), status: ["running", "waiting", "done", "failed", "stopped"].includes(a.status) ? a.status : "waiting", parent: a.parent, kids: [], links: [], ref: a })), agentOf = new Map(agents.map((a) => [a.id, a]));
  agents.forEach((a) => { const been = new Set(); for (let p = agentOf.get(a.parent); p && !been.has(p); p = agentOf.get(p.parent)) { if (p === a) { a.parent = null; break; } been.add(p); } });      // a ring of parents is cut open
  S.links.forEach((l) => { const a = agentOf.get(l.agent); if (a) a.links.push(l); });
  const roots = agents.filter((a) => !agentOf.has(a.parent) || a.parent === a.id), root = roots.find((a) => agents.some((b) => b.parent === a.id && b !== a)) || roots[0] || null;
  agents.forEach((a) => { if (a === root) return; const p = roots.includes(a) ? root : agentOf.get(a.parent); a.up = p; p.kids.push(a); });
  if (root) { root.pos = [0, OUT + ROOT_UP, 0]; root.level = 0; root.hue = 0; }
  const hues = model.branch || branches(list(model.agents)); let stage = 0; const quiet = (a) => a.status !== "running", placed = [];
  (root ? root.kids : []).forEach((a, i) => {
    a.level = 1; a.hue = hues[a.id] ?? 1 + i % 6;
    const on = a.links.filter((l) => !l.endpoint.belt), of = on.length ? on : a.links, s = of.reduce((v, l) => add(v, l.endpoint.dir), [0, 0, 0]), d = of.length ? (len(s) > 0.25 ? unit(s) : of[0].endpoint.dir) : (stage++, dirOf(145 - 70 * (stage - 1), 50 - 14 * Math.floor((stage - 1) / 5)));
    a.dir = d; a.r = OUT + (a.links.length ? (quiet(a) ? 124 : 92) : 122); placed.push(a);
  });
  const room = placed.length <= 8 ? 108 : 74;        // few agents: room for a name beside each
  for (let it = 0; it < 50; it++) placed.forEach((a, i) => placed.forEach((b, j) => { if (i >= j) return; const pa = mul(a.dir, a.r), pb = mul(b.dir, b.r), g = len(sub(pa, pb)); if (g >= room) return; let p = sub(a.dir, b.dir); p = len(p) < 1e-3 ? basis(a.dir)[0] : unit(p); const k = (room - g) * 0.28 / a.r; a.dir = unit(add(a.dir, mul(p, k))); b.dir = unit(sub(b.dir, mul(p, k))); }));
  placed.forEach((a) => { a.dir = below(a.dir); a.pos = mul(a.dir, a.r); });
  const down = (p) => p.kids.forEach((a, j) => { const d = unit(p.pos), b = basis(d); a.level = p.level + 1; a.hue = p.hue; a.pos = add(p.pos, add(mul(d, 52), add(mul(b[0], (j % 2 ? -1 : 1) * (46 + 12 * Math.floor(j / 4))), mul(b[1], -16 + 36 * (Math.floor(j / 2) % 3))))); down(a); });
  placed.forEach(down);
  // no two agents on each other, whatever branch they are on: each slides along its own height over the shell
  const free = agents.filter((a) => a !== root && a.pos), apart = Math.min(66, 0.8 * Math.sqrt(4 * Math.PI * Math.pow(OUT + 100, 2) / Math.max(1, free.length)));
  for (let it = 0, close = true; close && it < 90; it++) { close = false;
    for (let i = 0; i < free.length; i++) for (let j = i + 1; j < free.length; j++) {
      const a = free[i], b = free[j], v = sub(a.pos, b.pos), g = len(v); if (g >= apart) continue; close = true;
      const push = mul(g < 1e-3 ? basis(unit(a.pos))[0] : mul(v, 1 / g), (apart - g) * 0.55 + 0.4), ra = len(a.pos), rb = len(b.pos), up = b.up === a, over = a.up === b;
      if (!up) a.pos = mul(below(unit(add(a.pos, push))), ra); if (!over) b.pos = mul(below(unit(sub(b.pos, push))), rb);       // a child gives way to its parent
      if (Math.abs(ra - rb) > apart * 0.7 && len(cross(unit(a.pos), unit(b.pos))) < 0.02) { const q = basis(unit(b.pos))[j % 2]; b.pos = mul(unit(add(b.pos, mul(q, 6))), rb); } } }
  return { RS, OUT, layers, regions: regions.filter((g) => g.eps.length), endpoints: S.endpoints, epOf: new Map(S.endpoints.map((e) => [e.id, e])), byPoint: S.byPoint, links: S.links.filter((l) => agentOf.has(l.agent)), assets, assetOf, layerOf, belt, shafts, markers, agents, agentOf, root, map };
}

const probeKind = (l) => (!l.recorded ? "flight" : l.endpoint.state === "blocked" ? "blocked" : l.endpoint.state === "vulnerable" ? "breach" : "tested");
/* A line outside the shell is a taut string: straight while it can be, else straight to the horizon, round on the shell and off again.
   It never goes through the shell; only a breach does. `lift` is how far off the shell it runs. */
function tautPath(from, to, RS, lift) {
  const a = unit(from), b = unit(to), ra = len(from), rb = len(to), R = RS * lift, turn = Math.acos(clamp(dot(a, b), -1, 1)), onShell = rb <= RS * 1.001;
  const wa = Math.acos(clamp(R / ra, 0, 1)), wb = onShell ? 0 : Math.acos(clamp(R / rb, 0, 1));
  if (turn <= (onShell ? Math.acos(clamp(RS / ra, 0, 1)) - 0.12 : wa + wb)) return [from, to];
  const n = Math.max(3, Math.ceil((turn - wa - wb) / 0.05)), out = [from], land = Math.min(0.16, turn - wa);
  for (let i = 0; i <= n; i++) { const w = wa + (turn - wa - wb) * i / n, k = onShell ? clamp((turn - w) / land, 0, 1) : 1; out.push(mul(slerp(a, b, w / turn), rb < R && onShell ? RS + (R - RS) * Math.sqrt(k * (2 - k)) : R)); }
  if (!onShell) out.push(to);
  return out;
}
const probePath = (from, e, RS) => tautPath(from, e.pos, RS, 1.045);

/* ---------------------------------------------------------------- shaders: wide lines, glyphs, layer spheres, backdrop */
const LINE_VS = `
attribute vec3 ia; attribute vec3 ib; attribute vec3 i0; attribute vec3 i1; attribute vec4 icol; attribute vec4 ip; attribute vec4 iq;
uniform vec2 uRes; uniform float uPx; uniform float uPx0; uniform float uDpr;
vec2 way(vec4 a, vec4 b, vec2 d) { if (a.w < 4. || b.w < 4.) return d; vec2 v = (b.xy / b.w - a.xy / a.w) * uRes; float l = length(v); return l > 1e-3 ? v / l : d; }
varying vec4 vCol; varying float vD; varying float vW; varying float vH; varying float vS; varying float vZ; varying vec3 vP;
flat varying vec4 vI; flat varying float vMode;
void main() {
  vec4 a = modelViewMatrix * vec4(ia, 1.), b = modelViewMatrix * vec4(ib, 1.); vec3 pa = (modelMatrix * vec4(ia, 1.)).xyz, pb = (modelMatrix * vec4(ib, 1.)).xyz;
  float n = -4., sa = iq.x, sb = iq.y;
  if (a.z > n && b.z > n) { gl_Position = vec4(2., 2., 2., 1.); return; }
  if (a.z > n) { float t = (n - a.z) / (b.z - a.z); a = mix(a, b, t); pa = mix(pa, pb, t); sa = mix(sa, sb, t); }
  else if (b.z > n) { float t = (n - b.z) / (a.z - b.z); b = mix(b, a, t); pb = mix(pb, pa, t); sb = mix(sb, sa, t); }
  vec4 ca = projectionMatrix * a, cb = projectionMatrix * b;
  vec2 d = (cb.xy / cb.w - ca.xy / ca.w) * uRes; float L = length(d); d = L > 1e-4 ? d / L : vec2(1., 0.);
  bool e = position.x > .5; vec4 c = e ? cb : ca; float z = e ? b.z : a.z, k = clamp(pow(uPx / -z / uPx0, .8), .6, 2.4);
  vW = ip.x * k * uDpr; vH = ip.w > 0. ? 8. * k * uDpr : 0.; vD = position.y * (vW * .8 + vH + 1.5);
  vCol = icol; vS = e ? sb : sa; vZ = -z; vP = e ? pb : pa; vI = vec4(ip.y, ip.z, ip.w, iq.z); vMode = iq.w;
  vec4 o = projectionMatrix * modelViewMatrix * vec4(e ? i1 : i0, 1.); vec2 q = e ? way(cb, o, d) : way(o, ca, d), m = d + q, nn = vec2(-d.y, d.x); if (dot(d, q) > .3) { m = normalize(m); m = vec2(-m.y, m.x); m /= dot(m, nn); } else m = nn;      // mitred, so a glowing ring has no seams
  gl_Position = c; gl_Position.xy += m * vD / uRes * 2. * c.w;
}`;
const LINE_FS = `
uniform float uTime; uniform float uDc; uniform float uR0; uniform vec3 uCam; uniform float uCut; uniform float uDim; uniform vec4 uHit[8]; uniform vec3 uHot;
varying vec4 vCol; varying float vD; varying float vW; varying float vH; varying float vS; varying float vZ; varying vec3 vP;
flat varying vec4 vI; flat varying float vMode;
void main() {
  float d = abs(vD), core = clamp(max(vW, 1.) * .5 + .5 - d, 0., 1.) * min(1., vW), a = vCol.a * uDim, halo = vH > 0. ? vI.z * exp(-4.5 * d * d / (vH * vH)) : 0.;
  float bright = clamp(.3 + .7 * (uDc - vZ + uR0) / (2. * uR0), .22, 1.); a *= vMode > 2.5 ? mix(bright, 1., .7) : bright;
  if (vMode > .5 && vMode < 2.5) { float f = smoothstep(-.03, .05, dot(vP, uCam) / dot(vP, vP) - 1.); bool shell = vMode < 1.5; a *= mix(shell ? mix(.26, .8, uCut) : .4, shell ? 1. - uCut : 1., f); }
  vec3 col = vCol.rgb;      // the shell's own lines heat up, break and ripple around a breach
  if (vMode > .5 && vMode < 1.5) { vec3 n = normalize(vP); float hole = 1.; for (int i = 0; i < 8; i++) { if (uHit[i].w < -1e5) continue; float g = acos(clamp(dot(n, uHit[i].xyz), -1., 1.)), t = uTime - uHit[i].w, k = max(exp(-g * g / .035), smoothstep(.09, 0., abs(g - t * 1.1)) * exp(-t * 1.5)); col = mix(col, uHot, k * .92); a *= 1. + 1.5 * k; hole *= smoothstep(.05, .085, g); } a *= hole; }
  if (vI.x > 0.) { float m = mod(vS, vI.x), w = fwidth(vS) + 1e-4; float on = smoothstep(0., w, m) * (1. - smoothstep(vI.y, vI.y + w, m)); core *= on; halo *= .35 + .65 * on; }
  vec3 c = col * (core + halo * .5) * a; float al = core * a;
  if (vI.w > 0.) { float f = fract((vS - uTime * vI.w) / 46.), k = pow(f, 7.) * smoothstep(1., .94, f) * a, wide = clamp(vW * .8 + .7 - d, 0., 1.); c = mix(c, mix(vCol.rgb, vec3(1.), .72), wide * k); c += vCol.rgb * k * exp(-d * d / (vW * vW * 5. + 1.)) * .55; al = max(al, wide * k); }
  gl_FragColor = vec4(c, al);
}`;
const GLYPH_VS = `
attribute vec3 ic; attribute vec4 icol; attribute vec4 ig; attribute vec2 ih;
uniform vec2 uRes; uniform float uPx; uniform float uPx0; uniform float uBias;
varying vec2 vUv; varying vec4 vCol; varying float vZ; flat varying vec2 vCell; flat varying vec3 vG;
void main() {
  vec4 p = modelViewMatrix * vec4(ic, 1.); vZ = -p.z; float s = uPx / max(-p.z, 1.), k = pow(s / uPx0, .85) * uPx0, m = ig.z > 0. || ig.w > 0. ? 2.3 : 1.;
  vUv = position.xy * m; vCol = icol; vCell = vec2(mod(ig.y, 6.), floor(ig.y / 6. + .001)); vG = vec3(ig.z, ig.w, ih.x);
  gl_Position = projectionMatrix * p; if (p.z > -4.) gl_Position = vec4(2., 2., 2., 1.);
  gl_Position.xy += position.xy * m * 13. * ig.x * k / uRes * 2. * gl_Position.w * uBias; gl_Position.z -= ih.y * .0006 * gl_Position.w;
}`;
const GLYPH_FS = `
uniform sampler2D uAtlas; uniform vec3 uBg; uniform float uTime; uniform float uDc; uniform float uR0; uniform float uPre;
varying vec2 vUv; varying vec4 vCol; varying float vZ; flat varying vec2 vCell; flat varying vec3 vG;
void main() {
  vec2 q = clamp(vUv * .5 + .5, .004, .996); float in1 = step(max(abs(vUv.x), abs(vUv.y)), .99);
  vec2 t = texture2D(uAtlas, (vCell + vec2(q.x, 1. - q.y)) / vec2(6., 4.)).rg * in1; float body = max(t.r, t.g * (vG.z < .1 ? .45 : 1.));
  if (uPre > .5) { if (body < .5 || vCol.a < .5 || vG.z < .1) discard; gl_FragColor = vec4(0.); return; }
  float r = length(vUv) * 13., a = vCol.a * mix(clamp(.3 + .7 * (uDc - vZ + uR0) / (2. * uR0), .26, 1.), 1., vG.z);
  vec3 c = mix(uBg * 1.6, vCol.rgb, t.r) * body * a; float al = body * a;
  float halo = vG.x * (exp(-max(r - 5., 0.) * .2) * .42) * smoothstep(29., 17., r) * (1. - body * .75);
  if (vG.y > 0.) { float p = fract(uTime * .52 + vG.y), R = mix(9., 27., p); halo += smoothstep(1.3, 0., abs(r - R)) * (1. - p) * .7; }
  gl_FragColor = vec4(c + vCol.rgb * halo * a, al);
}`;
const BALL_VS = `varying vec3 vN; varying vec3 vV; varying vec3 vP; void main() { vP = position; vec4 p = modelViewMatrix * vec4(position, 1.); vN = normalize(normalMatrix * normal); vV = normalize(-p.xyz); gl_Position = projectionMatrix * p; }`;
const BALL_FS = `uniform vec3 uCol; uniform vec2 uA; uniform float uDim; uniform float uShell; uniform float uTime; uniform vec4 uHit[8]; uniform vec3 uHot; varying vec3 vN; varying vec3 vV; varying vec3 vP;
void main() {
  float f = 1. - abs(dot(normalize(vN), normalize(vV))); vec3 c = uCol * (uA.x + uA.y * pow(f, 3.2));
  if (uShell > .5) { vec3 n = normalize(vP); for (int i = 0; i < 8; i++) { if (uHit[i].w < -1e5) continue; float g = acos(clamp(dot(n, uHit[i].xyz), -1., 1.)), t = uTime - uHit[i].w; c += uHot * (.34 * exp(-g * g / .006) + .13 * exp(-g * g / .05) + .5 * smoothstep(.1, 0., abs(g - t * 1.1)) * exp(-t * 1.5)); } }
  gl_FragColor = vec4(c * uDim, uA.x * .6);
}`;
const BACK_VS = `varying vec2 vQ; void main() { vQ = position.xy; gl_Position = vec4(position.xy, 1., 1.); }`;
const BACK_FS = `uniform vec3 uBg; uniform vec3 uAcc; uniform vec2 uRes; varying vec2 vQ; void main() { float r = length(vQ * vec2(uRes.x / uRes.y, 1.)); float n = fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233))) * 43758.5453) - .5; gl_FragColor = vec4(uBg * mix(1.25, .7, smoothstep(.2, 1.7, r)) + uAcc * .03 * exp(-r * r * 2.2) + n / 255., 1.); }`;

/* one atlas for every glyph: red is the stroke (takes the item's colour), green the dark body */
const CELLS = ["run", "waiting", "done", "failed", "stopped", "root", "untested", "clean", "vulnerable", "blocked", "asset", "assethit", "unfound", "missed", "extra", "ring", "callrun", "callok", "callerr", "focus", "impact", "touched", "discovered", "login"];
const CELL = Object.fromEntries(CELLS.map((k, i) => [k, i]));
function drawAtlas() {
  const px = 176, c = document.createElement("canvas"); c.width = px * 6; c.height = px * 4;
  const g = c.getContext("2d"), R = "#f00", G = "#0f0"; g.fillStyle = "#000"; g.fillRect(0, 0, c.width, c.height); g.globalCompositeOperation = "lighter"; g.lineCap = "round"; g.lineJoin = "round";
  const circle = (r, w, dash, fill) => { g.beginPath(); g.arc(0, 0, r, 0, TAU); if (fill) { g.fillStyle = fill; g.fill(); } if (w) { g.lineWidth = w; g.strokeStyle = R; g.setLineDash(dash || []); g.stroke(); g.setLineDash([]); } };
  const poly = (p, w, fill, open, dash) => { g.beginPath(); p.forEach((q, i) => (i ? g.lineTo(q[0], q[1]) : g.moveTo(q[0], q[1]))); if (!open) g.closePath(); if (fill) { g.fillStyle = fill; g.fill(); } if (w) { g.lineWidth = w; g.strokeStyle = R; g.setLineDash(dash || []); g.stroke(); g.setLineDash([]); } };
  const diamond = (r) => [[0, -r], [r, 0], [0, r], [-r, 0]], hex = (r) => [0, 1, 2, 3, 4, 5].map((i) => [r * Math.sin(i * TAU / 6), -r * Math.cos(i * TAU / 6)]), box = (r) => [[-r, -r], [r, -r], [r, r], [-r, r]];
  const draw = {
    run() { circle(9, 1.7, null, G); circle(3.7, 0, null, R); }, root() { circle(9, 1.7, null, G); circle(3.7, 0, null, R); circle(12, 0.6, [0.5, 1.8]); },
    waiting() { circle(9, 1.2, [1.8, 2.9], G); [-3.8, 0, 3.8].forEach((x) => poly([[x, 0], [x + 0.1, 0]], 1.9, null, true)); },
    done() { circle(9, 1.2, null, G); poly([[-4, 0.2], [-1.2, 3.1], [4.2, -3]], 1.6, null, true); }, failed() { circle(9, 1.4, null, G); poly([[-3.4, -3.4], [3.4, 3.4]], 1.7, null, true); poly([[3.4, -3.4], [-3.4, 3.4]], 1.7, null, true); },
    stopped() { circle(9, 1.2, null, G); poly(box(2.7), 1.4); },
    untested() { circle(4.2, 1.35, [1.7, 1.6], G); }, clean() { circle(4.2, 1.2, null, G); circle(1.6, 0, null, R); }, vulnerable() { poly(diamond(6.4), 1, R); },
    blocked() { poly(box(4.2), 1.2, G); poly([[-4.2, -4.2], [4.2, 4.2]], 1, null, true); poly([[4.2, -4.2], [-4.2, 4.2]], 1, null, true); },
    asset() { poly(hex(6), 1.2, G); circle(1.4, 0, null, R); }, assethit() { poly(hex(6.6), 0, R); poly(hex(9.4), 0.9); },
    unfound() { poly(diamond(4.2), 0.9, G, false, [1.2, 1.9]); }, missed() { poly(diamond(5.4), 1.5, G); }, extra() { poly(box(8.6), 0.8, null, false, [1.6, 2.4]); },
    ring() { circle(3, 1.1, null, G); }, callrun() { circle(3.6, 0, null, R); }, callok() { circle(3.6, 1.4, null, G); circle(1.4, 0, null, R); }, callerr() { circle(4.6, 0, null, G); poly([[-3.2, -3.2], [3.2, 3.2]], 1.6, null, true); poly([[3.2, -3.2], [-3.2, 3.2]], 1.6, null, true); },
    focus() { [[-1, -1], [1, -1], [1, 1], [-1, 1]].forEach((s) => poly([[s[0] * 11.6, s[1] * 7.6], [s[0] * 11.6, s[1] * 11.6], [s[0] * 7.6, s[1] * 11.6]], 0.8, null, true)); }, impact() { poly(diamond(4.6), 0, R); }, touched() { circle(5, 1.3, [2.9, 2.336], G); circle(1.7, 0, null, R); },
    discovered() { circle(5, 1.3, null, G); poly([[-2.2, 0], [2.2, 0]], 1.3, null, true); poly([[0, -2.2], [0, 2.2]], 1.3, null, true); }, login() { circle(5, 1.3, null, G); poly([[-2.4, 0], [2.4, 0]], 1.5, null, true); },
  };
  CELLS.forEach((k, i) => { g.save(); g.translate((i % 6 + 0.5) * px, (Math.floor(i / 6) + 0.5) * px); g.scale(px / 26, px / 26); draw[k](); g.restore(); });
  return c;
}

/* an instanced quad mesh whose instance data is rewritten from plain arrays */
class Batch {
  constructor(T, spec, material, corners) {
    this.T = T; this.spec = spec; this.material = material; this.cap = 0; this.rows = Object.fromEntries(Object.keys(spec).map((k) => [k, []])); this.corners = corners;
    this.geometry = null; this.mesh = new T.Mesh(this._geometry(64), material); this.mesh.frustumCulled = false;
  }
  _geometry(cap) {
    const T = this.T, g = new T.InstancedBufferGeometry(); g.setAttribute("position", new T.BufferAttribute(new Float32Array(this.corners), 3)); g.setIndex([0, 1, 2, 2, 1, 3]);
    Object.keys(this.spec).forEach((k) => { const a = new T.InstancedBufferAttribute(new Float32Array(cap * this.spec[k]), this.spec[k]); a.setUsage(T.DynamicDrawUsage); g.setAttribute(k, a); });
    if (this.geometry) this.geometry.dispose(); this.geometry = g; this.cap = cap; g.instanceCount = 0; return g;
  }
  clear() { Object.values(this.rows).forEach((r) => { r.length = 0; }); }
  upload() {
    const k0 = Object.keys(this.spec)[0], n = this.rows[k0].length / this.spec[k0];
    if (n > this.cap) { this.mesh.geometry = this._geometry(Math.ceil(n * 1.5)); this.twins && this.twins.forEach((m) => { m.geometry = this.geometry; }); }
    Object.keys(this.spec).forEach((k) => { const a = this.geometry.getAttribute(k); a.array.set(this.rows[k]); a.needsUpdate = true; });
    this.geometry.instanceCount = n;
  }
  dispose() { this.geometry.dispose(); this.material.dispose(); }
}

/* ---------------------------------------------------------------- the legend (static marks, no run text) */
const svgNode = (tag, attrs) => { const n = document.createElementNS("http://www.w3.org/2000/svg", tag); Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, v)); return n; };
const mark = (cls, body, w = 14) => { // body: a list of self-closed tags from LEGEND below
  const svg = svgNode("svg", { class: cls, width: w, height: 14, viewBox: `0 0 ${w} 14`, "aria-hidden": "true" });
  for (const [, tag, attrs] of body.matchAll(/<(\w+)([^>]*)\/>/g)) svg.append(svgNode(tag, Object.fromEntries([...attrs.matchAll(/([\w-]+)="([^"]*)"/g)].map((m) => [m[1], m[2]]))));
  return svg;
};
const LEGEND = [
  ["agent", [["c-accent", '<circle cx="7" cy="7" r="5.5"/><circle class="fill" cx="7" cy="7" r="1.8"/>', "running"], ["c-mute", '<circle cx="7" cy="7" r="5.5" stroke-dasharray="2 2.4"/>', "waiting"], ["c-mute", '<circle cx="7" cy="7" r="5.5"/><path d="M4.4 7l2 2 3.4-4"/>', "done"], ["c-fail", '<circle cx="7" cy="7" r="5.5"/><path d="M4.8 4.8l4.4 4.4M9.2 4.8l-4.4 4.4"/>', "failed"], ["c-mute", '<circle cx="7" cy="7" r="5.5"/><path d="M5.2 5.2h3.6v3.6h-3.6z"/>', "stopped"]]],
  ["endpoint", [["c-mute", '<circle cx="7" cy="7" r="4" stroke-dasharray="1.6 1.8"/>', "untested"], ["c-accent", '<circle cx="7" cy="7" r="4.6" stroke-dasharray="2.6 2.2"/><circle class="fill" cx="7" cy="7" r="1.4"/>', "touched, not judged"], ["c-clean", '<circle cx="7" cy="7" r="4"/><circle class="fill" cx="7" cy="7" r="1"/>', "judged clean"], ["c-vuln", '<path class="fill" d="M7 2l5 5-5 5-5-5z"/>', "vulnerable"], ["c-block", '<path d="M3 3h8v8H3zM3 3l8 8M11 3l-8 8"/>', "blocked"]]],
  ["probe", [["c-mute", '<path d="M0 7h18"/><circle cx="21.5" cy="7" r="2.6"/>', "tested", 26], ["c-accent", '<path d="M0 7h26" stroke-dasharray="3 4"/>', "inferred", 26], ["c-block", '<path d="M0 7h21M22 1.5v11"/>', "blocked", 26]]],
  ["breach", [["c-vuln", '<path d="M4 1v12" opacity=".5"/><path d="M4 7h14" stroke-width="2"/><path class="fill" d="M20 4l3 3-3 3-3-3z"/>', "through the shell", 26]]],
  ["known", [["c-vuln", '<path d="M7 3l4 4-4 4-4-4z" stroke-dasharray="1.2 1.6" opacity=".7"/>', "not found"], ["c-vuln", '<path d="M1 7h14" stroke-width="2"/><path class="fill" d="M20 2.5l4 2.2v4.6l-4 2.2-4-2.2V4.7z"/>', "reached an asset", 26], ["c-block", '<path d="M7 2l5 5-5 5-5-5z"/>', "missed"], ["c-mute", '<path d="M2 2h10v10H2z" stroke-dasharray="1.6 2.2"/>', "not on the map"]]],
];
// the entries only a run with an access log has
const LOG_LEGEND = [
  ["endpoint", [["al-c-disc", '<circle cx="7" cy="7" r="5"/><path d="M7 4.6v4.8M4.6 7h4.8"/>', "discovered"], ["al-c-login", '<circle cx="7" cy="7" r="5"/><path d="M4.4 7h5.2"/>', "blocked by login"]]],
  ["request", [["al-c-miss", '<path d="M7 1.5v3M7 9.5v3M1.5 7h3M9.5 7h3M3.3 3.3l1.7 1.7M10.7 3.3L9 5M3.3 10.7L5 9M10.7 10.7L9 9"/>', "miss"]]],
];

/* ---------------------------------------------------------------- the view */
export function mount(root, api) {
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
  const pref = (k, v) => { try { return v === undefined ? api.pref(k) : api.pref(k, v); } catch (e) { return undefined; } };
  const top = el("div", "am-target"), legend = el("div", "tv-legend"), stage = el("div", "tv-stage"), layer = el("div", "tv-labels"), frame = el("div", "tv-frame"), notice = el("div", "tv-notice"), standby = el("div", "tv-standby"), say = el("div", "tv-say"), sayHint = el("div");
  stage.setAttribute("role", "group"); stage.setAttribute("aria-label", "Target in 3D: its attack surface is the outer shell, agents are around it"); stage.tabIndex = 0;
  standby.hidden = true; standby.append(say, sayHint);
  for (let i = 0; i < 4; i++) frame.append(el("i")); notice.hidden = true;
  const entry = (h, name, [cls, body, text, w]) => { const n = el("span"); n.dataset.key = name + " " + text; n.append(mark(cls, body, w), text); h.append(n); return { n, key: name + " " + text }; }, group = (name) => { const h = el("div", "tv-group"); h.append(el("b", "", name)); legend.append(h); return h; };
  const keys = LEGEND.map(([name, items]) => { const h = group(name); return { name, h, items: items.map((x) => entry(h, name, x)) }; });
  const styled = stylesheet(CSS_URL, top), ground = el("div", "tv-ground");
  const bar = liveBar(top, null, () => (sc ? [known().length + (known().length === 1 ? " endpoint" : " endpoints"), ...(sc.shafts.length ? [new Set(sc.shafts.map((s) => s.endpoint)).size + " breached"] : []), ...(sc.map && probed().some(Boolean) ? [probed()[0] + " on map", probed()[1] + " touched off map"] : [])] : []));
  const probed = () => { const hit = known().filter((e) => e.links.length || e.inferred); return [hit.filter((e) => e.onMap).length, hit.filter((e) => !e.onMap).length]; };
  const known = () => sc.endpoints.filter((e) => !e.disc || e.links.length || e.inferred);        // a discovered path no agent touched is counted only under DISCOVERED
  const hud = el("div", "tv-hud tl"), hint = el("div", "tv-hud br", "drag to turn · wheel to zoom · click a call, an agent or an endpoint"), info = el("div", "tv-hud br"), rows = {};
  [["target", "TARGET", "strong"], ["map", "MAP", ""], ["shell", "SHELL", ""], ["probes", "PROBES", ""], ["touched", "TOUCHED", ""], ["vulns", "VULNS", "hot"], ["breach", "BREACH", "hot"]].forEach(([k, name, cls]) => { const d = el("div"), v = el("span", cls); v.dataset.fig = k; d.append(el("b", "", name), v); hud.append(d); rows[k] = v; });
  // the facts and legend entries of the access log: there only while there is one
  let logged = null;
  function dressLog(on) {
    if (on === !!logged) return; hud.classList.toggle("al-log", on);
    if (!on) { logged.forEach((n) => n.remove()); logged = null; delete rows.requests; delete rows.discovered; for (let i = keys.length - 1; i >= 0; i--) { keys[i].items = keys[i].items.filter((x) => x.n.isConnected); if (!keys[i].h.isConnected) keys.splice(i, 1); } return; }
    logged = [["requests", "REQUESTS"], ["discovered", "DISCOVERED"]].map(([k, name]) => { const d = el("div"), v = el("span"); v.dataset.fig = k; d.append(el("b", "", name), v); hud.append(d); rows[k] = v; return d; });
    LOG_LEGEND.forEach(([name, items]) => { let g = keys.find((k) => k.name === name); if (!g) { g = { name, h: group(name), items: [] }; keys.push(g); logged.push(g.h); } items.forEach((x) => { const e = entry(g.h, name, x); g.items.push(e); logged.push(e.n); }); });
  }
  const lod = el("div"), camText = el("div"); const count = el("div"), counted = el("span", "strong"); counted.dataset.fig = "commands"; count.append("COMMANDS ", counted); rows.commands = counted; info.append(lod, camText, count);
  const ctl = el("div", "tv-ctl"), sizeBox = el("label", "", "target size"), slider = el("input"), sizeOut = el("output");
  Object.assign(slider, { type: "range", min: "60", max: "160", step: "1" }); slider.dataset.act = "size"; sizeBox.append(slider, sizeOut);
  const button = (act, text, name, cls) => { const b = el("button", cls || "", text); b.type = "button"; b.dataset.act = act; if (name) b.setAttribute("aria-label", name); ctl.append(b); return b; };
  ctl.append(sizeBox); button("in", "+", "Zoom in", "sq"); button("out", "−", "Zoom out", "sq"); button("reset", "reset view"); const cutBtn = button("cut", "cutaway"), legBtn = button("legend", "legend");
  // the transcript of the agents' commands, over the bottom right corner; the view has its size and place, the component the rest
  const dock = el("div", "tv-dock"); dock.hidden = true; Object.assign(dock.style, { position: "absolute", right: "24px", overflow: "hidden", cursor: "default", touchAction: "pan-y", userSelect: "text", webkitUserSelect: "text" });
  const script = transcript(dock, api), folded = () => dock.firstElementChild.classList.contains("folded");
  Object.assign(hint.style, { top: "20px", bottom: "auto", opacity: ".8" });        // not the class "tr": that is the transcript's
  stage.append(ground, layer, frame, hud, hint, info, ctl, dock, standby, notice);
  // the call paths' parts: the strip over the stage (a run with many agents scrolls in it), the finding filters over the controls, and the view's own controls, which take the card beside the view along
  const strip = el("div"), finds = el("div"); Object.assign(strip.style, { flex: "none", maxHeight: "136px", overflowY: "auto" });
  Object.assign(finds.style, { position: "absolute", left: "24px", cursor: "default", background: "color-mix(in srgb, var(--tv-bg) 80%, transparent)" });
  stage.insertBefore(finds, dock); top.append(legend, bar.ticker, strip, stage); root.append(top);
  const parts = [pathsStrip(strip, api), findingsRow(finds, api), viewControls(bar.tools, api, { target: root.closest("#main") || top })];

  /* state */
  const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
  let bare = false;        // nothing to show yet: the shell alone, in the middle
  const home = () => ({ az: 0, pitch: 0.3, zoom: 1, t: [0, bare ? 0 : LOOK_UP, 0] }), cam = { ...home(), shift: 0 }, goal = { ...home(), shift: 0 };        // shift: px the scene stands left of the middle, to be clear of the transcript
  let auto = true, size = 100, cut = false, showLegend = true, prefRun, reduced = mq.matches;
  function loadPrefs() {        // the shell keeps them per run
    const c = pref("camera") || {}; clearTimeout(saveTimer); saveTimer = 0; sel = hover = drag = null; seen = ""; first = true; free = false; born.clear(); now.clear(); fx = []; heard = []; struck.clear(); had = undefined; flying.clear(); fading.clear(); calm = 0; charted = []; hushAnswers(); sparkHad = undefined; errs = null; seats.clear();
    Object.assign(cam, home(), { az: num(c.az, 0), pitch: clamp(num(c.pitch, 0.3), -1.35, 1.35), zoom: clamp(num(c.zoom, 1), 0.6, 3.2) }); Object.assign(goal, cam, { t: home().t });
    auto = c.auto !== false; size = clamp(num(pref("size"), 100), 60, 160); cut = pref("cut") === true; showLegend = pref("legend") !== false;
  }
  let T = null, gl = null, scene = null, camera = null, wires = null, lines = null, glyphs = null, pre = null, limb = null, balls = [], backdrop = null, atlas = null, U = null, shade = null;
  let model = null, sc = null, sel = null, seen = "", hover = null, drag = null, raf = 0, last = 0, lastDraw = 0, time = 0, dead = false, lost = false, failed = false, dirty = true, wireDirty = true, saveTimer = 0, frames = 0, first = true, colours = {}, theme = null;
  let W = 0, H = 0, dpr = 1, obstacles = [], spots = [], free = false;        // free: the user turned the scene since the last selection
  let fx = [], fxLines = null, fxGlyphs = null, heard = [], struck = new Map(), told = 0, open = new Map(), told0 = false, caught = false, scriptRun;
  const fxMade = { pulse: 0, link: 0, land: 0, error: 0 };
  // the call paths: `ways` every call by its id, `had` what flights() keeps, `flying` the bright ones (id -> when it began), `fading` those just over, `calm` how far the rest stands back for them (0 to 1)
  let ways = new Map(), had, flying = new Map(), fading = new Map(), calm = 0, stepped = 0, stepTimer = 0, extra = [], muted = new Set(), charted = [], rideLines = null, drawnWays = [];
  const rides = new Map();
  // the access log: `A` what it says, `hits` the misses that spark now, `sparkHad` what sparks() keeps, `bangs` the errors that flash now, `errs` how many errors each path had (null before the first look), `seats` the places beside the shell
  let A = answers({}), hits = [], sparkHad, bangs = [], errs = null, struckAt = 0, hitTimer = 0, strokes = 0; const seats = new Map();
  const now = new Map(), born = new Map(), labels = new Map(), widths = new Map();
  const live = () => !!model && model.live !== false && !!model.run && model.run.status === "running";

  /* colours come from the tokens; a canvas turns any CSS colour into numbers */
  function readColours() {
    const cs = getComputedStyle(top), c = document.createElement("canvas"); c.width = c.height = 1; const g = c.getContext("2d", { willReadFrequently: true });
    const get = (k) => { g.clearRect(0, 0, 1, 1); g.fillStyle = "#888"; g.fillStyle = cs.getPropertyValue("--tv-" + k).trim(); g.fillRect(0, 0, 1, 1); const d = g.getImageData(0, 0, 1, 1).data; return [d[0] / 255, d[1] / 255, d[2] / 255]; };
    colours = {}; ["bg", "text", "muted", "accent", "waiting", "done", "failed", "stopped", "untested", "clean", "vulnerable", "blocked"].forEach((k) => { colours[k] = get(k); });
    colours.error = get("error"); colours.login = mix(colours.blocked, colours.muted, 0.22);
    colours.hue = [colours.accent, 1, 2, 3, 4, 5, 6].map((k) => (Array.isArray(k) ? k : get("hue-" + k))); colours.font = cs.getPropertyValue("--tv-font"); widths.clear();
  }

  /* camera */
  const fit = () => { const f = ((sc ? sc.OUT : 200) + 122) / 322 * 0.86, asp = W / Math.max(H, 1); return (f < 1 ? Math.pow(f, 0.6) : f) * Math.max(1, 1.2 / asp); };
  const place = (c) => { const dist = BASE * fit() / c.zoom, cp = Math.cos(c.pitch), dir = [Math.sin(c.az) * cp, Math.sin(c.pitch), Math.cos(c.az) * cp]; let p = add(c.t, mul(dir, dist)); const min = (sc ? sc.RS : 200) * 1.3; if (len(p) < min) { const b = dot(c.t, dir), q = Math.sqrt(Math.max(0, b * b - dot(c.t, c.t) + min * min)) - b; p = add(c.t, mul(dir, Math.max(dist, q))); } return { pos: p, dir }; };
  function setCamera() {
    if (camera.view === null || camera.view.offsetX !== cam.shift || camera.view.fullWidth !== W || camera.view.fullHeight !== H) camera.setViewOffset(W, H, cam.shift, 0, W, H);
    const p = place(cam); camera.position.set(...p.pos); camera.up.set(0, 1, 0); camera.lookAt(...cam.t); camera.updateMatrixWorld(true);
    const d = len(p.pos), RS = sc ? sc.RS : 200; U.uCam.value.set(...p.pos); U.uDc.value = d; U.uR0.value = RS + 70; U.uPx.value = H / 2 / Math.tan(FOV * DEG / 2); U.uPx0.value = Math.max(0.6, H / STAGE); U.uDpr.value = dpr; U.uTime.value = time; U.uCut.value = cut && sc && sc.map ? 1 : 0; U.uRes.value.set(W * dpr, H * dpr);
    const n = unit(p.pos), r = RS * Math.sqrt(Math.max(0.05, 1 - RS * RS / (d * d))); limb.mesh.position.set(...mul(n, RS * RS / d)); limb.mesh.scale.setScalar(r); limb.mesh.lookAt(...p.pos); limb.mesh.updateMatrixWorld(true);
  }
  let V = null;
  function project(p) {
    V.set(p[0], p[1], p[2]).applyMatrix4(camera.matrixWorldInverse); const z = -V.z; V.applyMatrix4(camera.projectionMatrix);
    const s = U.uPx.value / Math.max(z, 1); return { x: (V.x + 1) * W / 2, y: (1 - V.y) * H / 2, z, s, k: Math.pow(s / U.uPx0.value, 0.85) * U.uPx0.value, ok: z > 4, front: dot(p, camPos()) >= dot(p, p) * 0.98, b: clamp(0.3 + 0.7 * (U.uDc.value - z + U.uR0.value) / (2 * U.uR0.value), 0.26, 1) };
  }
  const camPos = () => [camera.position.x, camera.position.y, camera.position.z];

  /* focus: what is lit, and where the camera goes */
  const epKey = (e) => e.point || e.id;
  // F.S: the breaches that are lit, when an asset or a layer is chosen; else those of the lit endpoints. F.main: the endpoint of the exploit the card is on
  const reaches = (h) => (h.kind === "asset" ? sc.shafts.filter((s) => s.stops.some((a) => a.id === h.id)) : sc.shafts.filter((s) => s.depth >= sc.layerOf.get(h.id).index));
  function lit() {
    const A = new Set(), E = new Set(), h = sel || hover, pin = sc && wayOf(pathState.pinned); let S = null, main = null; if (!h && !pin || !sc) return { A, E, S, main, any: false, hard: false, has: () => false };
    if (pin) { if (pin.a) A.add(pin.a); if (pin.e) E.add(pin.e); }        // a pinned call stands beside what is chosen, or alone
    if (!h) return { A, E, S, main, any: true, hard: false, has: (s) => s === pin.s };
    if (h.kind === "agent") { const a = sc.agentOf.get(h.id); if (a) { A.add(a); a.links.forEach((l) => E.add(l.endpoint)); } }
    else if (h.kind === "endpoint") { const e = sc.epOf.get(h.id); if (e) { E.add(e); e.links.forEach((l) => { const a = sc.agentOf.get(l.agent); if (a) A.add(a); }); } }
    else { S = new Set(reaches(h)); S.forEach((s) => E.add(s.endpoint)); main = sc.epOf.get(h.via) || null; if (!E.has(main)) main = null; }
    return { A, E, S, main, any: !!S || A.size + E.size > 0, hard: !!sel, has: (s) => (S ? S.has(s) || !!pin && s === pin.s : E.has(s.endpoint)) };
  }

  /* the call paths: which calls are bright, and what each one runs through */
  const min = () => pathState.level === "min", full = () => pathState.level === "full", unseen = (a) => pathState.agents.length > 0 && !pathState.agents.includes(a.id);
  function wayOf(id) {        // a call as places in the scene: a its agent, e its endpoint, s the breach it goes on through, x the asset at the end
    const c = id === null || id === undefined ? null : ways.get(id); if (!c) return null;
    const a = sc.agentOf.get(c.agent) || null, e = c.reach === "none" ? null : sc.byPoint.get(c.point) || null, x = e && c.reach === "asset" ? sc.assetOf.get(c.asset) || null : null;
    const s = x && sc.shafts.find((q) => q.endpoint === e && q.stops.includes(x)) || null; return s && muted.has(s) ? { c, a, e, x: null, s: null } : { c, a, e, x, s };
  }
  const flown = () => [...flying.keys(), ...fading.keys()].map(wayOf).filter((w) => w && w.a && w.e);
  // the kinds of finding a breach stands for; a breach no finding speaks for is never hidden
  function hush() {
    muted = new Set(); if (!sc || !pathState.hideKinds.length) return; const pin = wayOf(pathState.pinned), kinds = new Map(sc.shafts.map((s) => [s, []]));
    exploits(whole()).forEach((x) => { if (!x.finding) return; const kind = kindOf(x.finding), ids = new Set(x.vulns.map((v) => v.id).concat("finding:" + x.finding.id)), ends = new Set(x.points.map((p) => sc.byPoint.get(p.id)));
      sc.shafts.forEach((s) => { if (ids.has(s.id) || !x.vulns.length && ends.has(s.endpoint)) kinds.get(s).push(kind); }); });
    kinds.forEach((k, s) => { if (k.length && k.every((v) => pathState.hideKinds.includes(v)) && !(pin && pin.s === s)) muted.add(s); });
  }
  let wholeOf = null;
  const whole = () => { if (!wholeOf || wholeOf.of !== model) wholeOf = { of: model, m: { ...model, findings: list(model.findings), surface: { ...model.surface, points: list((model.surface || {}).points), links: list((model.surface || {}).links) } } }; return wholeOf.m; };
  // reads the calls again: after the model's lines or its surface changed
  function chart() {
    if (!sc) return; const lines = list(model.tool_lines), key = [lines, model.surface, model.findings, model.map, sc]; if (key.every((v, i) => v === charted[i])) return; charted = key;
    ways = new Map((lines.some((l) => list(l.paths).length) || pathState.pinned !== null ? callPaths({ ...whole(), tool_lines: lines }) : []).map((c) => [c.id, c]));
    const linked = new Set(sc.links.map((l) => JSON.stringify([l.agent, l.endpoint.id]))); extra = [];        // a call whose touch the surface does not hold leaves a trail all the same
    ways.forEach((c) => { const w = c.reach === "none" ? null : wayOf(c.id), k = w && w.a && w.e && JSON.stringify([w.a.id, w.e.id]); if (k && !linked.has(k)) { linked.add(k); extra.push({ a: w.a, e: w.e }); } });
    hush(); step(true); touch();
  }
  // which calls are bright now. A call without an end counts as over when its agent or its run is, or after ten minutes
  function step(force) {
    clearTimeout(stepTimer); stepTimer = 0; const t = Date.now(); if (!sc || !force && t - stepped < WAY.step) return; stepped = t;
    const all = [...ways.values()], over = (c) => { const a = sc.agentOf.get(c.agent); return !live() || !a || OVER.includes(a.status) || t - Date.parse(c.started) > WAY.stale; };
    const seen = visibleCalls(all, pathState).filter((c) => c.reach !== "none").map((c) => (!c.ended && c.started && over(c) ? { ...c, ended: c.started } : c)), was = had && had.seen, out = flights(seen, t, had);
    had = { ...out.had, seen: { ...Object.fromEntries(Object.entries(was || {}).filter(([id]) => ways.has(id))), ...out.had.seen } };        // a call the filters hide is not news when they show it again
    const newest = out.live.slice(-WAY.max), shown = new Set(seen.map((c) => c.id)); let moved = false;
    flying.forEach((t0, id) => { if (newest.includes(id)) return; flying.delete(id); moved = true; if (shown.has(id) && !reduced) fading.set(id, t); });
    newest.forEach((id) => { if (!flying.has(id)) { flying.set(id, time); fading.delete(id); moved = true; } }); fading.forEach((t0, id) => { if (t - t0 >= WAY.fade || !shown.has(id)) { fading.delete(id); moved = true; } });
    if (reduced) calm = flying.size ? 1 : 0; if (moved) dirty = true;
    if (flying.size) stepTimer = setTimeout(() => { step(true); if (dirty) wake(); }, reduced ? 200 : 1000);        // reduced motion, or a tab whose frames stand still: the clock goes on
  }
  const riding = () => !reduced && (flying.size > 0 || fading.size > 0 || calm > 0);
  // the paths to draw: the pinned one as it is, the bright ones (far back behind a pin), those that fade, and a lighter one for the row under the pointer
  function waysNow() {
    const pin = pathState.pinned, out = [], push = (id, o) => { const w = wayOf(id); if (w && w.a && w.e && !out.some((q) => q.w.c.id === id)) out.push({ w, k: 1, pulse: false, named: true, ...o }); }, lone = pin !== null && ways.has(pin), t = Date.now();
    push(pin, { pulse: flying.has(pin) && !reduced, pinned: true, named: !min() || flying.has(pin) });
    flying.forEach((t0, id) => push(id, lone ? { k: 0.3, named: false } : { pulse: !reduced }));
    if (!lone) fading.forEach((t0, id) => push(id, { k: Math.pow(clamp(1 - (t - t0) / WAY.fade, 0, 1), 1.4), fade: true }));
    push(pathState.hover, { k: 0.45, named: false });
    out.forEach((o) => { const w = o.w, p = now.get(w.a.id) || w.a.pos; o.out = probePath(p, w.e, sc.RS); o.L = plen(o.out); if (!w.x) return; o.go = w.s ? w.s.path.slice(0, w.s.stops.indexOf(w.x) + 2) : [w.e.pos, w.x.pos]; o.D = plen(o.go); });
    return out;
  }
  function drawWays() {
    drawnWays = waysNow(); rideLines.clear(); const cool = colours.accent, hot = colours.vulnerable, white = colours.text, b = rideLines, m3 = { mode: 3 };
    drawnWays.slice().reverse().forEach((o) => {
      const k = o.k, wide = 0.55 + 0.45 * k, end = o.L - 5;
      if (o.go) [[15, 0.13, hot], [8, 0.28, hot], [4, 0.95, hot], [1.5, 0.95, mix(white, hot, 0.35)]].forEach(([w, op, col]) => path(b, o.go, col, { w: w * wide, op: op * k, ...m3 }, 4, o.D - 5));
      [[13, 0.12], [6, 0.3], [2.6, 1]].forEach(([w, op]) => path(b, o.out, cool, { w: w * wide, op: op * k, ...m3 }, 9, end));
      if (!o.pulse) return;
      const all = o.L + (o.D || 0), size = clamp(all * 0.05, 14, 30), head = ((time - flying.get(o.w.c.id)) / WAY.lap % 1) * (all + size), tail = head - size, white4 = { w: 4, op: 1, glow: 0.7, ...m3 };        // one pulse, from the agent to the end of the path
      if (tail < o.L) path(b, o.out, white, white4, Math.max(9, tail), Math.min(head, o.L)); if (o.go && head > o.L) path(b, o.go, white, white4, Math.max(0, tail - o.L), head - o.L);
    });
    b.upload(); b.mesh.visible = drawnWays.length > 0;
  }
  const findingEnd = (id) => { const f = list(model.findings).find((x) => x.id === id); return (f && (sc.epOf.get("finding:" + f.id) || endpointAt(sc.endpoints, str(f.location)))) || null; };
  const viaEnd = (v) => { const id = str(v).slice(2); return v ? (str(v)[0] === "f" ? findingEnd(id) : sc.epOf.get(id) || sc.byPoint.get(id) || null) : null; };
  function resolve(s) {
    if (!s || !s.kind || !sc) return null; let r = null;
    if (s.kind === "agent") r = sc.agentOf.has(s.id) ? { kind: "agent", id: s.id } : null;
    else if (s.kind === "asset") r = sc.assetOf.has(s.id) ? { kind: "asset", id: s.id } : null;
    else if (s.kind === "layer") r = sc.layerOf.has(s.id) ? { kind: "layer", id: s.id } : null;
    else { const e = s.kind === "endpoint" ? sc.byPoint.get(s.id) || sc.epOf.get(s.id) : findingEnd(s.id); r = e ? { kind: "endpoint", id: e.id } : null; }
    if (!r) return null; const f = s.focus, v = viaEnd(s.via);
    if (v) r.via = v.id; if (f && f.kind && (s.step || f.kind !== s.kind || f.id !== s.id)) r.focus = { kind: f.kind, id: f.id };
    return r;
  }
  const holds = (s) => (s.kind === "agent" ? sc.agentOf : s.kind === "asset" ? sc.assetOf : s.kind === "layer" ? sc.layerOf : sc.epOf).has(s.id);
  const nameOf = (s) => (s.kind === "agent" ? sc.agentOf.get(s.id).name : s.kind === "asset" ? sc.assetOf.get(s.id).label : s.kind === "layer" ? sc.layerOf.get(s.id).label : sc.epOf.get(s.id).name);
  // the breach the selection is about: the one the step names, else the deepest of its exploit
  function shaftOf(s) {
    const end = s.kind === "endpoint" ? s.id : s.via, all = s.kind === "endpoint" ? sc.shafts.filter((x) => x.endpoint.id === end) : reaches(s), own = all.filter((x) => x.endpoint.id === end), of = own.length ? own : all, f = s.focus;
    return (f && f.kind === "vuln" && of.find((x) => x.id === f.id || x.id === "finding:" + f.id)) || of.slice().sort((x, y) => y.total - x.total)[0] || null;
  }
  // the part of the scene a step is about, as {pos, dist}: how close the camera comes
  function part() {
    if (!sel || sel.kind === "agent") return null; const f = sel.focus, k = f ? f.kind : "", s = shaftOf(sel), e = s ? s.endpoint : sel.kind === "endpoint" ? sc.epOf.get(sel.id) : null;
    if (sel.kind === "asset") return { pos: sc.assetOf.get(sel.id).pos, dist: 420 };
    if (sel.kind === "layer") { const l = sc.layerOf.get(sel.id), g = s && s.rings.find((x) => x.layer === l); return s ? { pos: g ? g.pos : l.index ? s.path[s.path.length - 1] : e.pos, dist: 440 } : null; }
    return k === "vuln" && s ? { pos: at(s.path, Math.min(s.total * 0.4, 70)), dist: 390 } : { pos: e.pos, dist: k === "evidence" ? 340 : 440 };
  }
  const tan = Math.tan(FOV * DEG / 2);
  // the camera stands to the side of a direction, so that a breach along it is seen at its full length
  const swing = (p) => { const flat = Math.hypot(p[0], p[2]); if (flat <= 1) return; let d = (Math.atan2(p[0], p[2]) - 1.22 - cam.az) % TAU; if (d > Math.PI) d -= TAU; if (d < -Math.PI) d += TAU; goal.az = cam.az + d; goal.pitch = clamp(Math.atan2(p[1], flat) * 0.55 + 0.16, -1.1, 1.1); };
  function frameOn(pts, least = 90, far = 900) {        // zooms so that these points are in the picture around goal.t
    const cp = Math.cos(goal.pitch), dir = [Math.sin(goal.az) * cp, Math.sin(goal.pitch), Math.cos(goal.az) * cp], right = unit(cross([0, 1, 0], dir)), up = cross(dir, right); let mx = least, my = least;
    pts.forEach((p) => { const v = sub(p, goal.t); mx = Math.max(mx, Math.abs(dot(v, right))); my = Math.max(my, Math.abs(dot(v, up))); });
    goal.zoom = BASE * fit() / clamp(Math.max(mx / (tan * W / H), my / tan) * 1.35, 300, far);
  }
  function aim() {
    if (!sel) { goal.t = home().t; return; }
    if (sel.kind === "asset" || sel.kind === "layer" || sel.focus && sel.kind === "endpoint") {
      const p = part(), s = shaftOf(sel); swing(s ? s.endpoint.pos : p ? p.pos : [0, 0, 0]);
      if (p && sel.focus) { goal.t = p.pos.slice(); goal.zoom = BASE * fit() / p.dist; }        // one step of an exploit: the same side of it all the way in
      else if (sel.kind === "asset") { const all = [...lit().S].map((x) => x.endpoint.pos); goal.t = all.reduce((v, q) => add(v, mul(q, 0.45 / all.length)), mul(p.pos, all.length ? 0.55 : 1)); frameOn(all.concat([p.pos])); }
      else { const r = sc.layerOf.get(sel.id).r * 1.15; goal.t = [0, 0, 0]; frameOn([], r, 1400); }
      return;
    }
    const a = sel.kind === "agent" ? sc.agentOf.get(sel.id) : null, e = a ? null : sc.epOf.get(sel.id), p = a ? a.pos : e.pos, deep = e ? shaftOf(sel) : null;
    swing(p); goal.t = deep ? mix(e.pos, deep.path[deep.path.length - 1], deep.depth ? 0.4 : 0.5) : p.slice();
    frameOn((a ? a.links.map((l) => l.endpoint.pos) : deep ? deep.path : []).concat(e ? e.links.map((l) => sc.agentOf.get(l.agent)).filter(Boolean).map((q) => q.pos) : []));
    if (a && sel.focus && sel.focus.kind === "calls") goal.zoom = Math.max(goal.zoom, BASE * fit() / 420);
  }
  function focus(s, tell) {
    const was = sel ? sel.kind + sel.id : ""; sel = s; hover = null; auto = false; free = false;
    if (s) aim(); else { goal.t = home().t; if (was) goal.zoom = 1; }
    if (tell) { const e = s && s.kind === "endpoint" ? sc.epOf.get(s.id) : null, out = e && e.id === "finding:" + e.finding ? { kind: "finding", id: e.finding } : s ? { kind: s.kind, id: e ? epKey(e) : s.id } : { kind: null, id: null }; seen = JSON.stringify([out.kind, out.id]); api.select(out); }
    if (sc && model) { drawHud(); placeDock(); } touch(); save();
  }
  function save() { clearTimeout(saveTimer); saveTimer = setTimeout(flush, 250); }
  function flush() { clearTimeout(saveTimer); if (!saveTimer) return; saveTimer = 0; const c = sel ? home() : goal; pref("camera", { az: Math.round((sel ? goal.az : c.az) % TAU * 1000) / 1000, pitch: Math.round(c.pitch * 1000) / 1000, zoom: Math.round(c.zoom * 1000) / 1000, auto }); }

  /* what is drawn: rebuilt when the model, the focus, the hover, the size or a moving agent changes, not when the camera turns */
  const put = (b, a, z, col, o, prev = a, next = z) => { const r = b.rows; r.ia.push(a[0], a[1], a[2]); r.ib.push(z[0], z[1], z[2]); r.i0.push(prev[0], prev[1], prev[2]); r.i1.push(next[0], next[1], next[2]); r.icol.push(col[0], col[1], col[2], o.op === undefined ? 1 : o.op); r.ip.push(o.w || 1, o.dash ? o.dash[0] : 0, o.dash ? o.dash[1] : 0, o.glow || 0); r.iq.push(o.s0 || 0, o.s1 || 0, o.flow || 0, o.mode || 0); };
  const path = (b, pts, col, o, from = 0, to = 1e9) => { let s = 0; for (let i = 1; i < pts.length; i++) { const a = pts[i - 1], z = pts[i], L = len(sub(z, a)) || 1e-6, t0 = clamp((from - s) / L, 0, 1), t1 = clamp((to - s) / L, 0, 1); if (t1 > t0) put(b, mix(a, z, t0), mix(a, z, t1), col, Object.assign({}, o, { s0: s + t0 * L, s1: s + t1 * L }), t0 === 0 && i > 1 ? pts[i - 2] : undefined, t1 === 1 && i < pts.length - 1 ? pts[i + 1] : undefined); s += L; } };
  const circle = (b, c, d, r, col, o, n = 32, gap = 0, turn = 0) => { const q = basis(d), pts = []; for (let i = 0; i <= n; i++) { const a = turn + gap / 2 + i / n * (TAU - gap); pts.push(add(c, add(mul(q[0], r * Math.cos(a)), mul(q[1], r * Math.sin(a))))); } path(b, pts, col, o); };
  const glyph = (p, kind, r, col, o = {}) => { const g = glyphs.rows; g.ic.push(p[0], p[1], p[2]); g.icol.push(col[0], col[1], col[2], o.op === undefined ? 1 : o.op); g.ig.push(r, CELL[kind], o.glow || 0, o.pulse || 0); g.ih.push(o.keep || 0, o.lift || 0); };
  const plen = (pts) => { let s = 0; for (let i = 1; i < pts.length; i++) s += len(sub(pts[i], pts[i - 1])); return s; };
  const at = (pts, d) => { for (let i = 1; i < pts.length; i++) { const L = len(sub(pts[i], pts[i - 1])); if (d <= L || i === pts.length - 1) return mix(pts[i - 1], pts[i], clamp(d / (L || 1), 0, 1)); d -= L; } return pts[0]; };

  function buildWires() {
    wires.clear(); const c = colours.accent, hot = colours.vulnerable;
    sc.layers.forEach((l, i) => {
      if (i && min()) return; const shell = i === 0, col = l.reached && i === sc.layers.length - 1 ? hot : c, inner = sc.layers.length - 1, o = { mode: shell ? 1 : 2, w: 1, dash: !shell && i < inner ? [7, 3.6] : null }, k = shell ? 0.4 : i === inner ? 0.5 : 0.26;
      (shell ? [-60, -30, 0, 30, 60] : [-45, 0, 45]).forEach((d) => circle(wires, [0, l.r * Math.sin(d * DEG), 0], [0, 1, 0], l.r * Math.cos(d * DEG), col, Object.assign({}, o, { op: d ? k : k * 1.6 }), shell ? 96 : 60));
      for (let d = 0; d < 180; d += shell ? 30 : 60) circle(wires, [0, 0, 0], [Math.cos(d * DEG), 0, Math.sin(d * DEG)], l.r, col, Object.assign({}, o, { op: k }), shell ? 96 : 60);
      if (shell) { for (let lat = -75; lat <= 75; lat += 15) for (let lon = 0; lon < 360; lon += 10) if (lat % 30 || lon % 30) { const p = mul(dirOf(lon, lat), l.r), q = basis(unit(p)); [0, 1].forEach((j) => put(wires, sub(p, mul(q[j], 1.6)), add(p, mul(q[j], 1.6)), c, { mode: 1, w: 0.9, op: 0.34 })); } }
    });
    const rnd = seeded("dust"); for (let i = 0; i < 170; i++) { const p = mul(dirOf(rnd() * 360, Math.asin(rnd() * 2 - 1) / DEG), sc.RS + 170 + rnd() * 620); put(wires, p, add(p, [1.3, 0.2, 0]), colours.muted, { w: 1.3, op: 0.12 + 0.3 * rnd() }); }
    wires.upload();
  }

  function build() {
    lines.clear(); glyphs.clear(); spots = []; calls = [];
    const F = lit(), off = F.hard ? 0.16 : 0.4, C = colours, on = live(), sleepy = cut && sc.map ? 0.55 : 1, lead = (sel || hover), chain = new Set(); if (lead && lead.kind === "agent") for (let a = sc.agentOf.get(lead.id); a; a = a.up) chain.add(a);
    const P = flown(), PS = new Set(P.map((w) => w.s)), PE = new Set(P.map((w) => w.e)), PX = new Set(P.map((w) => w.x).concat((wayOf(pathState.pinned) || {}).x)), bare1 = min(), back = 1 - 0.6 * calm;        // back: what a bright path does not touch stands back a little
    const fs = (s) => (!F.any ? (PS.has(s) ? 1 : back) : !F.has(s) ? (PS.has(s) ? 0.5 : 0.2) : F.main && s.endpoint !== F.main ? 0.5 : 1);
    const fa = (a) => (unseen(a) && !F.A.has(a) ? 0.4 : 1) * (!F.any || F.A.has(a) ? 1 : chain.has(a) ? 0.55 : off), fe = (e) => (!F.any || F.E.has(e) ? 1 : off), posOf = (a) => now.get(a.id) || a.pos;
    if (!bare1) sc.regions.forEach((g) => circle(lines, mul(g.dir, sc.RS * Math.cos(g.rho)), g.dir, sc.RS * Math.sin(g.rho), C.text, { mode: 1, w: 1, dash: [6, 1.4], op: F.any ? (g.eps.some((e) => F.E.has(e)) ? 0.6 : 0.1) : 0.36 }, 72));
    // the chosen layer, over its own wires
    if (lead && lead.kind === "layer") { const l = sc.layerOf.get(lead.id), col = l.reached ? C.vulnerable : C.accent, o = { mode: 2, w: 1.7, glow: 0.35 }; [-45, 0, 45].forEach((d) => circle(lines, [0, l.r * Math.sin(d * DEG), 0], [0, 1, 0], l.r * Math.cos(d * DEG), col, { ...o, op: d ? 0.6 : 1 }, 72)); for (let d = 0; d < 180; d += 60) circle(lines, [0, 0, 0], [Math.cos(d * DEG), 0, Math.sin(d * DEG)], l.r, col, { ...o, op: 0.7 }, 72); }
    // the band of what is off the map: two rails, closed at the ends
    if (sc.belt.eps.length && !bare1) { const b = sc.belt, op = F.any ? (b.eps.some((e) => F.E.has(e)) ? 0.5 : 0.1) : 0.42, a0 = b.from - 7, a1 = b.to + 7, n = Math.max(6, Math.ceil((a1 - a0) / 4)), rail = (lane, up) => Array.from({ length: n + 1 }, (_, i) => b.orbit(a0 + (a1 - a0) * i / n, lane, up)), in0 = rail(-0.8, -17), out0 = rail(b.lanes - 0.2, 17);
      path(lines, in0, C.muted, { w: 1, op, dash: [10, 6], mode: 3 }); path(lines, out0, C.muted, { w: 1, op, dash: [10, 6], mode: 3 }); [0, n].forEach((i) => put(lines, in0[i], out0[i], C.muted, { w: 1.4, op, mode: 3 })); }
    // command lines
    if (!bare1) sc.agents.forEach((a) => { if (!a.up) return; const p = posOf(a.up), q = posOf(a), L = len(sub(q, p)), both = lead && lead.kind === "agent" && chain.has(a); path(lines, L > 40 ? tautPath(p, q, sc.RS, 1.16) : [p, q], a.up === sc.root ? C.accent : C.hue[a.hue], { w: 0.9, dash: [13, 8], op: F.any ? (both ? 0.55 : 0.07) : a.status === "running" ? 0.3 : 0.17 }, 14); });
    // probes: at rest every one is a faint thin trail; those of the chosen agent or endpoint show their kind
    trails = []; const trail = (a, e, pts) => { const op = 0.3 * (F.any ? (F.hard ? 0.3 : 0.45) : 1); path(lines, pts, e.state === "vulnerable" && !quietEnds.has(e) ? C.vulnerable : C.accent, { w: 0.9, op, mode: 3 }, 11, plen(pts) - 6); trails.push({ agent: a.id, endpoint: e.id, op }); };
    const quietEnds = new Set([...muted].map((s) => s.endpoint).filter((e) => sc.shafts.every((s) => s.endpoint !== e || muted.has(s))));        // every finding on it is hidden
    sc.links.forEach((l) => {
      const a = sc.agentOf.get(l.agent), e = l.endpoint, kind = l.kind = probeKind(l), pts = probePath(posOf(a), e, sc.RS), L = plen(pts), mine = lead && ((lead.kind === "agent" && lead.id === a.id) || (lead.kind !== "agent" && F.E.has(e))), col = C.hue[a.hue], end = L - (kind === "breach" ? 11 : 9.5), r0 = (a.level > 1 ? 8 : 11);
      l.end = at(pts, end); if (bare1 || unseen(a)) return; if (!mine) { trail(a, e, pts); return; }
      trails.push({ agent: a.id, endpoint: e.id, op: 1 });
      if (kind === "flight") path(lines, pts, col, { w: 1.7, op: 1, dash: [7, 3.2], flow: on && !reduced ? 52 : 0, mode: 3 }, r0, end + 2);        // inferred: dashed
      else path(lines, pts, col, { w: 1.7, op: 1, glow: 0.5 }, r0, end - (kind === "tested" ? 3 : 0));
      if (kind === "tested") glyph(l.end, "ring", 1, col);
      if (kind === "blocked") { const d = unit(sub(at(pts, L), at(pts, L - 6))), q = basis(d), k = { w: 2.4 }; [0, 1].forEach((j) => put(lines, sub(l.end, mul(q[j], 6)), add(l.end, mul(q[j], 6)), C.blocked, k)); circle(lines, l.end, d, 6, C.blocked, { w: 1, op: 0.6 }, 20); }
    });
    if (!bare1) extra.forEach((x) => { if (!unseen(x.a)) trail(x.a, x.e, probePath(posOf(x.a), x.e, sc.RS)); });
    // breaches: a cracked, gapped mouth in the shell, a bore that narrows as it goes in, a ring at each layer it crosses
    const hits = [...new Map(sc.shafts.filter((s) => !muted.has(s)).map((s) => [s.endpoint, s])).values()].sort((a, b) => (born.get(b.id) || 0) - (born.get(a.id) || 0));
    U.uHit.value.forEach((h, i) => { const s = hits[i]; if (s && (!F.any || F.has(s))) h.set(...s.endpoint.dir, born.has(s.id) ? born.get(s.id) : -1e3); else h.set(0, 1, 0, -1e6); });
    sc.shafts.forEach((s) => {
      s.shown = !muted.has(s); if (!s.shown) { s.grow = 1; s.live = false; return; } const bore = !bare1 || PS.has(s) || F.any && F.has(s) && !lead;        // at the least detail a breach is its mark on the shell; only a bright path goes in
      const e = s.endpoint, t0 = born.get(s.id) || 0, grow = t0 ? clamp((time - t0) / 1.5, 0, 1) : 1, ease = 1 - Math.pow(1 - grow, 3), upTo = s.total * ease, op = fs(s), hot = C.vulnerable, rnd = seeded(s.id), hotLive = on && e.links.some((l) => { const a = sc.agentOf.get(l.agent); return a && a.status === "running"; });
      s.grow = grow; s.live = hotLive;
      if (bore) {
      path(lines, s.path, hot, { w: 13, op: op * 0.075, mode: 3 }, 2, upTo); path(lines, s.path, hot, { w: 6, op: op * 0.13, mode: 3 }, 2, upTo);
      path(lines, s.path, hot, { w: 2.7, op, glow: 1, mode: 3, flow: hotLive && !reduced ? 64 : 0 }, 2, upTo);
      const gap = Math.max(11, Math.min(17, s.total / 6)); for (let d = gap * 0.9; d < upTo - 5; d += gap) { const p = at(s.path, d), dir = unit(sub(at(s.path, d + 1), at(s.path, d - 1))); circle(lines, p, dir, 3 + 7.5 * Math.pow(1 - d / s.total, 1.4), hot, { w: 0.9, op: op * (0.16 + 0.26 * (1 - d / s.total)), mode: 3 }, 22); }
      }
      circle(lines, e.pos, e.dir, 15, hot, { w: 2.4, op, glow: 0.22, mode: 3 }, 64, 1.05, rnd() * TAU);
      circle(lines, mul(e.dir, sc.RS * 0.985), e.dir, 10.5, hot, { w: 1, op: op * 0.6, mode: 3 }, 28);
      for (let i = 0; i < 9; i++) { let rho = 15.5 / sc.RS, phi = i * TAU / 9 + rnd() * 0.5, p = mul(tilt(e.dir, rho, phi), sc.RS); const reach = (12 + rnd() * 24) * ease, n = 3 + Math.floor(rnd() * 2); for (let j = 0; j < n; j++) { rho += reach / n / sc.RS; phi += (rnd() - 0.5) * 0.5; const q = mul(tilt(e.dir, rho, phi), sc.RS); put(lines, p, q, hot, { w: 1.5 - 0.3 * j, op: op * (0.85 - 0.19 * j), glow: j ? 0 : 0.3, mode: 3 }); p = q; } }
      if (bore) s.rings.forEach((g) => { if (g.at <= upTo) circle(lines, g.pos, unit(sub(e.pos, g.pos)), 10, hot, { w: 2.2, op, glow: 0.3, mode: 3 }, 48, 0.9, rnd() * TAU); });
      if (!s.asset && bore) glyph(at(s.path, upTo), "impact", 1.1, hot, { op, glow: 1.1, keep: 0.6 });
    });
    // endpoints, known vulnerabilities, assets
    sc.endpoints.slice().sort((a, b) => WORST[a.state] - WORST[b.state]).forEach((e) => {
      const bright = PE.has(e) || F.E.has(e), hid = quietEnds.has(e); e.shown = bright || (bare1 ? e.state === "vulnerable" && !hid : full() || e.state !== "untested" || e.inferred || !!(e.disc || e.login)); if (!e.shown) return;
      if (hid && !bright) { glyph(e.pos, "ring", 1, C.muted, { op: 0.5 * fe(e) }); spots.push({ kind: "endpoint", id: e.id, pos: e.pos, r: 6.5, op: 0.5 }); return; }
      const v = e.state === "vulnerable" && !hid, op = v ? (F.any ? (F.E.has(e) ? 1 : 0.32) : PE.has(e) ? 1 : 1 - 0.3 * calm) : fe(e) * (F.E.has(e) ? 1 : sleepy) * 1, shaft = v && sc.shafts.find((s) => s.endpoint === e), pulse = shaft && shaft.live && !reduced ? 0.01 + (hash(e.id) % 90) / 100 : 0;
      const last = e.inferred && e.links.length ? sc.agentOf.get(e.links.reduce((x, y) => ((Date.parse(y.time) || 0) > (Date.parse(x.time) || 0) ? y : x)).agent) : null;        // in the colour of the agent that touched it last
      const told = bare1 ? "" : e.disc ? "discovered" : e.login ? "login" : "";        // the access log's own marks
      if (told) glyph(e.pos, told, 1.25, e.disc ? C.hue[3] : C.login, { op, glow: bright && !lead ? 1.3 : 0.35, keep: F.E.has(e) ? 0.6 : 0 });
      else glyph(e.pos, e.inferred ? "touched" : hid ? "ring" : e.state, v ? 1.3 : e.inferred ? 1.15 + Math.min(0.45, 0.13 * Math.log2(e.touches)) : 1.2, e.inferred ? C.hue[last ? last.hue || 0 : 0] : hid ? C.accent : C[e.state], { op, glow: v ? 1.5 : bright && !lead ? 1.3 : e.inferred ? 0.55 : 0, pulse, keep: v || F.E.has(e) ? 0.6 : 0, lift: v ? 1 : 0 });
      if (!e.onMap && !(told && e.disc)) glyph(e.pos, "extra", 1.35, C.muted, { op: op * 0.9 });
      if (!e.loose) spots.push({ kind: "endpoint", id: e.id, pos: e.pos, r: v ? 9 : 6.5, op });        // no agent's call named a loose one: there is nothing to open
    });
    if (!bare1) sc.markers.forEach((m) => { if (!m.endpoint.shown) return; const op = fe(m.endpoint) * (m.state === "missed" ? 1 : 0.72) * (F.any && !F.E.has(m.endpoint) ? 0.7 : 1); glyph(m.pos, m.state, 1.05, m.state === "missed" ? C.blocked : C.vulnerable, { op }); spots.push({ kind: "endpoint", id: m.endpoint.id, pos: m.pos, r: 5, op, marker: m }); });
    sc.assets.forEach((a) => { if (bare1 && !PX.has(a)) return; const s = sc.shafts.filter((x) => x.stops.includes(a) && x.shown), arrived = s.some((x) => x.grow >= 1), hit = a.reached && arrived || PX.has(a), me = lead && lead.kind === "asset" && lead.id === a.id, mine = me || (lead && lead.kind === "layer" ? a.layer === lead.id : (!lead || lead.kind !== "asset") && s.some((x) => F.has(x))), op = me || PX.has(a) ? 1 : hit ? (F.any && !mine ? 0.35 : back) : F.any ? 0.4 : 0.85; glyph(a.pos, hit ? "assethit" : "asset", (hit ? 1.25 : 1.1) * (me ? 1.25 : 1), hit ? C.vulnerable : mine && F.any ? C.text : C.muted, { op, glow: hit ? 1.4 : me ? 0.8 : 0, keep: hit || me ? 0.6 : 0.2 }); spots.push({ kind: "asset", id: a.id, pos: a.pos, r: hit ? 10 : 8, op }); });
    // agents
    sc.agents.forEach((a) => {
      const run = a.status === "running", p = posOf(a), busy = on && run && num(((model.figures || {})[a.id] || {}).in_flight, 0) > 0, me = sel && sel.kind === "agent" && sel.id === a.id, op = me ? 1 : fa(a) * (run ? 1 : a.status === "failed" ? 0.8 : 0.66), r = [1.4, 1.05, 0.8][Math.min(a.level || 0, 2)], col = run ? C.hue[a.hue || 0] : C[a.status];
      glyph(p, run ? (a === sc.root ? "root" : "run") : a.status, r, col, { op, glow: run ? 1 : 0, pulse: busy && !reduced ? 0.01 + (hash(a.id) % 90) / 100 : 0, keep: F.A.has(a) ? 0.7 : run ? 0.25 : 0.12, lift: 1 });
      spots.push({ kind: "agent", id: a.id, pos: p, r: 9.5 * r, op });
    });
    if (sel) { const a = sel.kind === "agent" ? sc.agentOf.get(sel.id) : null, p = a ? { pos: posOf(a) } : part(); if (p) glyph(p.pos, "focus", a ? 1.35 : 1.9, C.accent, { keep: 1, lift: 2 }); if (a) buildCalls(a, posOf(a)); }
    lines.upload(); glyphs.upload();
  }

  /* the effects of the lines that come in. They are drawn on their own, from posOf and the links as they stand, and cost nothing when there are none */
  const flash = (kind, o) => { fx.push({ kind, t0: time, ...o }); fxMade[kind]++; if (fx.length > FX_MAX) fx.splice(0, fx.length - FX_MAX); };
  const lineKey = (l) => str(l.id ?? JSON.stringify([l.conversation, l.time, l.tool, l.text]));
  function onLine(l) {
    const key = lineKey(l), ended = open.delete(key); if (l.status === "running") open.set(key, l.agent ?? l.conversation); if (!ended) told++;
    if (reduced || document.hidden || !gl || lost || !sc) return;
    heard.push({ agent: l.agent ?? l.conversation, at: Date.parse(l.time), until: performance.now() + HEARD_MS, fresh: !ended, error: l.status === "error" }); if (heard.length > 256) heard.shift(); wake();
  }
  // once a frame: what came since is taken together, so one agent pulses once however many lines it has
  function strike() {
    const t = performance.now(); heard = heard.filter((h) => h.until > t); if (!heard.length) return; const pulses = new Set(), errors = new Set(), agents = new Set(heard.map((h) => h.agent)); let n = 0;
    heard.forEach((h) => { if (h.fresh) pulses.add(h.agent); if (h.error) errors.add(h.agent); h.fresh = h.error = false; });
    pulses.forEach((id) => { if (sc.agentOf.has(id) && !fx.some((f) => f.kind === "pulse" && f.agent === id && time - f.t0 < 0.2)) flash("pulse", { agent: id }); }); errors.forEach((id) => { if (sc.agentOf.has(id)) flash("error", { agent: id }); });
    // the probe comes with the plugin's data, often after the line: a line waits a few seconds for one whose time fits
    const pathed = new Set(flown().map((w) => JSON.stringify([w.a.id, w.e.id])));        // a call path already shows it
    for (const l of sc.links) { if (n >= FX_LINKS) break; const at = Date.parse(l.touched); if (!at || !agents.has(l.agent)) continue; const key = JSON.stringify([l.agent, l.endpoint.id]); if (min() || unseen(sc.agentOf.get(l.agent)) || pathed.has(key) || struck.get(key) === at || !heard.some((h) => h.agent === l.agent && Math.abs(h.at - at) <= FITS_MS)) continue; struck.set(key, at); n++; flash("link", { agent: l.agent, end: l.endpoint.id }); }
  }
  function drawFx() {
    fxLines.clear(); fxGlyphs.clear(); const eye = unit(camPos()), dot3 = (p, kind, r, col, o) => { const g = fxGlyphs.rows; g.ic.push(...p); g.icol.push(...col, o.op); g.ig.push(r, CELL[kind], o.glow || 0, 0); g.ih.push(1, 3); };
    fx = fx.filter((f) => time - f.t0 < FX_LIFE[f.kind]);
    fx.slice().forEach((f) => {
      const u = clamp((time - f.t0) / FX_LIFE[f.kind], 0, 1), fade = Math.pow(1 - u, 1.6), a = sc.agentOf.get(f.agent), e = sc.epOf.get(f.end), p = a && (now.get(a.id) || a.pos), col = a ? colours.hue[a.hue || 0] : colours.accent, size = a ? [1.4, 1.05, 0.8][Math.min(a.level || 0, 2)] : 1;
      if (f.kind === "pulse" && a) { circle(fxLines, p, eye, (12 + 26 * (1 - Math.pow(1 - u, 2.4))) * size, col, { w: 2.2 - 1.2 * u, op: fade, glow: 0.5 * fade, mode: 3 }, 36); dot3(p, "impact", 0.8 * size, col, { op: fade, glow: 1.6 * fade }); }
      if (f.kind === "error" && a) { const beat = (Math.sin(u * 34) > -0.2 ? 1 : 0.15) * (1 - u); circle(fxLines, p, eye, 17 * size, colours.failed, { w: 2.6, op: beat, glow: 0.7 * beat, mode: 3 }, 6); dot3(p, "failed", 1.15 * size, colours.failed, { op: beat, glow: 1.8 * beat }); }
      if (f.kind === "link" && a && e) { const pts = probePath(p, e, sc.RS), L = plen(pts), go = clamp(u / 0.42, 0, 1), head = 11 + (L - 20) * (1 - Math.pow(1 - go, 2)); path(fxLines, pts, col, { w: 2, op: 0.75 * fade, glow: 0.45 * fade, mode: 3 }, 11, head); if (go < 1) { path(fxLines, pts, colours.text, { w: 3, op: 0.95, glow: 0.8, mode: 3 }, Math.max(11, head - 26), head); dot3(at(pts, head), "impact", 0.75, colours.text, { op: 1, glow: 1.6 }); } else if (!f.landed) { f.landed = true; flash("land", { end: f.end, agent: f.agent }); } }
      if (f.kind === "land" && e) { const wide = e.onMap ? 1 : 1.5, face = e.belt ? eye : e.dir; [0, 0.22].forEach((lag) => { const v = clamp(u - lag, 0, 1); if (v > 0 || !lag) circle(fxLines, e.pos, face, (6 + 24 * v) * wide, col, { w: 2, op: Math.pow(1 - v, 2), glow: 0.5 * (1 - v), mode: 3 }, 32); }); dot3(e.pos, "touched", 1.5 * wide, colours.text, { op: fade, glow: 2 * fade }); }
    });
    const others = fxLines.rows.ia.length; if (A.has) drawAnswers(eye, dot3); strokes = (fxLines.rows.ia.length - others) / 3;
    [fxLines, fxGlyphs].forEach((b) => { b.upload(); b.mesh.visible = b.geometry.instanceCount > 0; });
  }

  /* the access log in the scene: a miss sparks off the shell, a server error flashes on its endpoint. Both go by the wall clock: `time` stands still with reduced motion */
  function hushAnswers() { clearTimeout(hitTimer); hitTimer = 0; hits = []; bangs = []; }
  const lively = () => hits.length + bangs.length > 0, pathEnd = (path) => { const s = A.byPath.get(path); return s && s.on_map ? endpointAt(sc.endpoints.filter((e) => e.onMap), path) : sc.epOf.get(path) || null; };
  function noteErrors() {        // a new error is one more than the last look counted; what was there at the first look is not news
    if (!A.has) return; const t = Date.now(), old = errs; errs = new Map(old || []);
    A.byPath.forEach((s, path) => { const n = num(s.error, 0); if (old && n > (old.get(path) || 0) && !document.hidden) bangs = bangs.filter((b) => b.path !== path).concat({ path, at: t }); errs.set(path, n); });
  }
  function strikeAnswers(force) {
    const t = Date.now(); if (!sc || !A.has) { if (lively()) dirty = true; hushAnswers(); return; } if (!force && t - struckAt < ANSWER.step) return; struckAt = t; clearTimeout(hitTimer); hitTimer = 0;
    const key = () => hits.map((h) => h.id).concat(bangs.map((b) => b.path + b.at)).join("\n"), was = key(), out = sparks(model, t, sparkHad); sparkHad = out.had; hits = out.live; bangs = bangs.filter((b) => t - b.at < ANSWER.life);
    if (key() !== was) dirty = true; if (lively()) hitTimer = setTimeout(() => { strikeAnswers(true); if (dirty) wake(); }, reduced ? 200 : 1000);        // reduced motion, or a tab whose frames stand still: the clock goes on
  }
  // where a miss meets the shell: on the side its agent is on, the same place each time for the same path
  function missAt(agent, path) {
    const e = pathEnd(path), a = sc.agentOf.get(agent), h = hash(path); if (e) return e.pos;
    return mul(a ? tilt(unit(a.pos), 0.3 + (h >>> 9) % 100 / 300, h % 628 / 100) : dirOf(h % 360, (h >>> 9) % 100 - 40), sc.RS);
  }
  const seenHits = () => (min() ? [] : hits.filter((h) => !(sc.agentOf.has(h.agent) && unseen(sc.agentOf.get(h.agent))))), bangAt = (b) => (pathEnd(b.path) || { pos: missAt(null, b.path) }).pos;
  function spent() {        // the misses of the pinned call, one a path
    const pin = pathState.pinned; if (!A.has || pin === null || min()) return []; const c = ways.get(pin), paths = new Set(callRequests(model, pin).filter((q) => q.kind === "miss").map((q) => q.path));
    return [...paths].filter((q) => !hits.some((h) => h.path === q && c && h.agent === c.agent)).map((path) => ({ path, agent: c ? c.agent : null }));
  }
  function drawSpark(agent, pos, u, op, eye, dot3, still) {
    const a = sc.agentOf.get(agent), white = colours.text, [q0, q1] = basis(eye), n = unit(pos), m3 = { mode: 3 }, from = a && (now.get(a.id) || a.pos), pts = from && tautPath(from, pos, sc.RS, 1.045);
    if (pts) path(fxLines, pts, colours.accent, { w: still ? 1 : 1.6, op: op * 0.8, dash: [10, 5], ...m3 }, 11, plen(pts) - 5);
    for (let i = 0; i < 8; i++) { const w = i * TAU / 8 + 0.2, d = add(mul(q0, Math.cos(w)), mul(q1, Math.sin(w))), r = (i % 2 ? 14 : 9) + 4 * u; put(fxLines, add(pos, mul(d, 4 + 3 * u)), add(pos, mul(d, r)), white, { w: 1.6, op, ...m3 }); }
    dot3(pos, "callrun", 0.66, white, { op });
    const come = pts ? unit(sub(pos, pts[pts.length - 2])) : mul(n, -1), off = unit(sub(come, mul(n, 2 * dot(come, n))));        // it bounces off the shell
    [[1.8, 1], [1.5, 0.65], [1.2, 0.4]].forEach(([w, k], i) => { const d = 14 + 12 * i + 16 * u; put(fxLines, add(pos, mul(off, d)), add(pos, mul(off, d + 8)), white, { w, op: op * k, ...m3 }); });
  }
  function drawAnswers(eye, dot3) {
    const t = Date.now(), far = pathState.pinned !== null ? 0.4 : 1;
    spent().forEach((h) => drawSpark(h.agent, missAt(h.agent, h.path), 0, 0.4, eye, dot3, true));
    if (!reduced) seenHits().forEach((h) => { const u = clamp((t - h.at) / ANSWER.life, 0, 1); drawSpark(h.agent, missAt(h.agent, h.path), u, (1 - u) * far, eye, dot3); });
    bangs.forEach((b) => { const u = reduced ? 0 : clamp((t - b.at) / ANSWER.life, 0, 1), pos = bangAt(b); [[13, 2.4, 1], [20, 1.3, 0.55], [27, 1, 0.25]].forEach(([r, w, op]) => circle(fxLines, pos, eye, r * (1 + 0.3 * u), colours.error, { w, op: op * (1 - u), glow: 0.4 * (1 - u), mode: 3 }, 40)); });
  }
  // their labels; the status of an error is the one its latest request had
  const statusOf = (path) => { const q = list(model.tool_lines).flatMap((l) => list(l.requests)).filter((x) => x.path === path && x.kind === "error").pop(); return q ? str(q.status) : "5xx"; };
  const bangLabels = () => bangs.map((b) => { const p = project(bangAt(b)); return { key: "al-err:" + b.path, p, sub: "", op: 1, gap: 20 * p.k, text: statusOf(b.path), cls: "al-err", font: "breach", pr: 96, above: true }; }).filter((o) => o.p.ok);
  const missLabels = () => (!full() ? [] : seenHits().map((h) => { const p = project(missAt(h.agent, h.path)), path = str(h.path); return { key: "al-miss:" + h.id, p, sub: "", op: pathState.pinned !== null ? 0.4 : 1, gap: 17 * p.k, head: str(h.status), text: " " + (path.length > ANSWER.text ? path.slice(0, ANSWER.text - 1) + "…" : path), cls: "al-miss", font: "point", pr: 85, above: true }; }).filter((o) => o.p.ok));
  const rateOf = (a) => { const v = A.has ? missRate(a.ref) : null; return v === null ? "" : " · " + (v > 0 && v < 0.005 ? "<1" : Math.round(v * 100)) + "% missed"; };

  /* the selected agent's last calls, as particles on an arc on its outer side */
  let calls = [], trails = [];
  const clock = (t) => { const m = /(\d\d:\d\d:\d\d)/.exec(str(t)); return m ? m[1] : ""; };
  function buildCalls(a, p) { const all = []; list(model.conversations).forEach((c) => { if (c.agent === a.id) list(c.calls).forEach((k) => all.push(k)); });
    const ks = all.map((k, i) => [k, i]).sort((x, y) => str(y[0].start).localeCompare(str(x[0].start)) || y[1] - x[1]).slice(0, 5).map((x) => x[0]); if (!ks.length) return;
    const q = project(p), o = project([0, 0, 0]), out = Math.atan2(-(q.y - o.y), q.x - o.x), m = camera.matrixWorld.elements, right = [m[0], m[1], m[2]], up = [m[4], m[5], m[6]], R = 40 / Math.max(0.5, q.s) * clamp(q.s, 1, 1.5) + 8;
    ks.forEach((k, i) => {
      const th = out - (ks.length === 1 ? 0 : (i / (ks.length - 1) - 0.5) * 2.1), dir = add(mul(right, Math.cos(th)), mul(up, Math.sin(th))), pos = add(p, mul(dir, R)), run = k.state === "running", err = k.state === "error" || k.state === "unfinished", col = err ? colours.failed : run ? colours.accent : colours.hue[a.hue || 0];
      put(lines, add(p, mul(dir, 11)), add(p, mul(dir, R - 4)), col, { w: 1, op: 0.55, mode: 3 }); glyph(pos, run ? "callrun" : err ? "callerr" : "callok", 0.8, col, { glow: run ? 1.2 : 0, keep: 1, lift: 2 });
      calls.push({ key: "call:" + (k.span || i), pos, th, text: run ? "call in flight" : str(list(k.tool_names)[0]) || (err ? "error" : "reply"), sub: clock(k.start), cls: "call" + (run ? " run" : err ? " err" : "") });
    });
  }

  /* labels: DOM text over the canvas. In order of priority each takes the first free place around its item, or is hidden. */
  const measure = (text, px, weight, spacing) => { const k = px + "|" + weight + "|" + text; let w = widths.get(k); if (w === undefined) { if (!measure.g) measure.g = document.createElement("canvas").getContext("2d"); measure.g.font = weight + " " + px + "px " + colours.font; w = measure.g.measureText(text).width + spacing * text.length; if (widths.size > 4000) widths.clear(); widths.set(k, w); } return w; };
  const FONT = { agent: [13, 600], quiet: [12, 600], sel: [15, 600], breach: [12.5, 600], point: [12, 400], asset: [11, 600], cap: [10, 400], region: [10, 400], call: [11, 400] };
  function wantLabels() {
    if (min()) return bangLabels();
    const P = drawnWays.filter((o) => o.named), PE = new Set(P.map((o) => o.w.e)), PX = new Set(P.map((o) => o.go && o.w.x).filter(Boolean)), back = 1 - 0.28 * calm, only = pathState.breachedLabelsOnly, brief = !full();
    const out = [], F = lit(), lead = sel || hover, near = !sel && cam.zoom >= MID_ZOOM, detail = near || !!sel || (cut && !!sc.map), hovered = (k, i) => hover && hover.kind === k && hover.id === i, off = project([0, 0, 0]);
    const say = (o) => { const p = o.p || project(o.pos); if (p.ok && p.x > -20 && p.y > -20 && p.x < W + 20 && p.y < H + 20) out.push(Object.assign({ sub: "", op: 1, gap: 10 }, o, { p })); };
    sc.agents.forEach((a) => {
      const me = sel && sel.kind === "agent" && sel.id === a.id; if (sel && !me && !F.A.has(a) && !(sel.kind === "agent" && (a.up && a.up.id === sel.id || sc.agentOf.get(sel.id).up === a))) return;
      const p = project(now.get(a.id) || a.pos), run = a.status === "running", fig = (model.figures || {})[a.id] || {}, r = 9.5 * [1.4, 1.05, 0.8][Math.min(a.level || 0, 2)] * p.k;
      say({ key: "agent:" + a.id, kind: "agent", id: a.id, p, gap: me ? Math.max(r + 16, ...calls.map((c) => p.y - project(c.pos).y + 16)) : r + 7, text: a.name, tail: rateOf(a), sub: me ? [a.status, fig.last_lane ? "lane " + fig.last_lane : "", num(fig.in_flight, 0) > 0 ? "call in flight" : ""].filter(Boolean).join(" · ") : "", cls: "agent" + (me ? " sel" : a.status === "failed" ? " failed" : run ? "" : " quiet"), font: me ? "sel" : run || a.status === "failed" ? "agent" : "quiet", pr: me ? 100 : hovered("agent", a.id) ? 95 : F.A.has(a) ? 78 : (a === sc.root ? 64 : run ? 62 : 50) + p.b, op: me || F.A.has(a) ? 1 : (run ? 1 : 0.86) * clamp(p.b + 0.4, 0.62, 1) * (F.any || unseen(a) ? 0.45 : 1), above: me });
    });
    const drawn = new Set();
    sc.shafts.forEach((s) => {
      const e = s.endpoint, mine = F.E.has(e) || PE.has(e); if (drawn.has(e) || !s.shown || (sel && !mine)) return; drawn.add(e); const p = project(e.pos), all = sc.shafts.filter((x) => x.endpoint === e && x.shown);
      const deep = all.slice().sort((x, y) => y.depth - x.depth)[0], to = all.map((x) => (x.asset ? x.asset.label : x === deep && x.depth && sc.map ? x.layer.label : "")).filter(Boolean); say({ key: "ep:" + e.id, kind: "endpoint", id: e.id, p, gap: 19 * p.k, text: e.name, sub: brief || !detail && !mine && sc.shafts.length > 8 ? "" : ["breached"].concat(deep.known ? ["depth " + (deep.depth + 1)] : [], [...new Set(to)].slice(0, 2), s.onMap || (!detail && !mine) ? [] : [EXTRA]).join(" · "), cls: "breach", font: "breach", pr: mine ? 90 : (detail ? 70 : 60) + p.b, op: mine ? 1 : F.any ? 0.42 : back });
    });
    const fresh = new Set(!A.has || only || sel ? [] : ["disc", "login"].flatMap((k) => sc.endpoints.filter((e) => e[k]).sort((a, b) => b.last - a.last || (a.id < b.id ? -1 : 1)).slice(0, ANSWER.named)));        // the newest of the access log's marks are named at rest
    if (!only) sc.endpoints.forEach((e) => { if (drawn.has(e) || !e.shown) return; const mine = F.E.has(e) || PE.has(e); if (!mine && sc.shafts.some((s) => s.endpoint === e)) return; const p = project(e.pos); if (!mine && !fresh.has(e) && (sel || !(near && p.front && p.b > 0.55 && !cut))) return; const ms = sc.markers.filter((m) => m.endpoint === e), miss = ms.filter((m) => m.state === "missed").length; say({ key: "ep:" + e.id, ...(e.loose ? {} : { kind: "endpoint", id: e.id }), p, gap: 9 * p.k + 3, text: e.name, sub: brief ? "" : mine || miss || !e.onMap || e.inferred || e.login ? [e.disc ? "discovered" : e.login ? "blocked by login" : e.inferred ? e.touches + (e.touches === 1 ? " touch" : " touches") + ", not judged" : said(e.state), miss ? miss + " missed" : "", e.onMap ? "" : EXTRA].filter(Boolean).join(" · ") : "", cls: "point" + (mine ? " on" : "") + (e.disc ? " al-disc" : e.login ? " al-login" : ""), font: "point", pr: mine ? 80 : fresh.has(e) ? 60 : (e.links.length ? 14 : 8) + p.b, op: mine ? 1 : fresh.has(e) ? (F.any ? 0.42 : back * clamp(p.b + 0.3, 0.6, 1)) : p.b * 0.9 }); });
    const peek = !detail && hover && (hover.kind === "asset" || hover.kind === "layer");        // from afar: the one under the pointer
    PX.forEach((a) => { const p = project(a.pos); say({ key: "asset:" + a.id, kind: "asset", id: a.id, p, gap: 13 * p.k + 4, text: a.label, cls: "breach", font: "breach", pr: 91, under: true }); });        // where a bright path ends
    if (detail || peek) {
      sc.assets.forEach((a) => { if (PX.has(a)) return; const me = lead && lead.kind === "asset" && lead.id === a.id, mine = me || (lead && lead.kind === "layer" ? a.layer === lead.id : (!lead || lead.kind !== "asset") && sc.shafts.some((s) => s.stops.includes(a) && F.has(s))); if (peek && !me) return; const p = project(a.pos); say({ key: "asset:" + a.id, kind: "asset", id: a.id, p, gap: (a.reached ? 12 : 7) * p.k * (me ? 1.5 : 1) + 4, text: a.label, sub: [!brief && mine && a.kind && a.kind !== a.label ? a.kind : "", me && sel ? (F.E.size ? "reached from " + F.E.size + (F.E.size === 1 ? " endpoint" : " endpoints") : "not reached") : ""].filter(Boolean).join(" · "), cls: me ? (a.reached ? "breach" : "agent") : "asset" + (a.reached ? " hit" : ""), font: me ? (a.reached ? "breach" : "agent") : "asset", pr: me ? 100 : mine ? 88 : a.reached ? 46 : 40, op: F.any && !mine ? 0.45 : a.reached ? 1 : 0.85 }); });
      if (sel) sc.shafts.forEach((s) => { if (F.has(s) && sel.kind !== "agent" && (!F.main || s.endpoint === F.main)) s.rings.forEach((g, i) => say({ key: "ring:" + s.id + i, pos: g.pos, gap: 14, text: "depth " + (g.layer.index + 1) + (sc.map ? " · " + g.layer.label : ""), cls: "asset hit", font: "asset", pr: 74 })); });
      sc.layers.forEach((l, i) => { const d = U.uDc.value, r = l.r * Math.sqrt(Math.max(0.05, 1 - l.r * l.r / (d * d))) * off.s; const me = lead && lead.kind === "layer" && lead.id === l.id; if (peek && !me) return; say({ key: "layer:" + l.id, kind: "layer", id: l.id, p: { x: off.x, y: off.y + r, k: 1, ok: true }, only: "below", around: [60, 120, 35, 145, -60, -120, -90].map((t) => [off.x + r * Math.cos(t * DEG), off.y + r * Math.sin(t * DEG)]), gap: i ? 3 : 18, text: i ? l.label : "shell · " + l.label, cls: "cap", font: "cap", pr: me ? 100 : 44 - i, op: me ? 1 : F.any ? 0.55 : 0.95 }); });
      if (!peek) sc.regions.forEach((g) => { const p = project(mul(tilt(g.dir, g.rho, Math.PI / 2), sc.RS)); if (!p.front && !cut) return; say({ key: "region:" + g.id, p, gap: 2, text: g.label + " · " + g.eps.length, cls: "region", font: "region", pr: 20 + p.b, op: 0.85 * p.b }); });
    }
    if (sc.belt.eps.length && (!sel || sc.belt.eps.some((e) => F.E.has(e)))) { const b = sc.belt, mid = (b.from + b.to) / 2, p = [b.from - 7, (b.from + mid) / 2, mid, (b.to + mid) / 2, b.to + 7].map((lon) => project(b.orbit(lon, b.lanes - 0.2, -24))).sort((x, y) => x.z - y.z)[0]; say({ key: "belt", p, under: true, gap: 8, text: "off the map · " + b.eps.length, cls: "cap", font: "cap", pr: 61, op: F.any && !sel ? 0.5 : 0.95 }); }
    if (sel && sel.kind === "agent") calls.forEach((c) => { const p = project(c.pos), x = Math.cos(c.th); say({ key: c.key, p, gap: 4.5 * p.k + 6, text: c.text + (c.sub ? " " + c.sub : ""), cls: c.cls, font: "call", pr: 92, only: x > 0.25 ? "right" : x < -0.25 ? "left" : Math.sin(c.th) > 0 ? "above" : "below" }); });
    if (lively()) out.push(...bangLabels(), ...missLabels());
    return out.sort((a, b) => b.pr - a.pr).slice(0, MAX_LABELS);
  }
  // the free place for a w x h box that is nearest to a point: on each line of the stage, the first gap to its left and right
  function nearest(x, y, w, h, taken) {
    let best = null, least = Infinity;
    for (let t = 4; t + h <= H - 4; t += 8) {
      const dy = Math.max(t - y, 0, y - t - h); if (dy >= least) continue;
      const row = taken.filter((q) => t < q[3] && q[1] < t + h);
      for (const way of [1, -1]) {
        let l = clamp(x - w / 2, 4, Math.max(4, W - 4 - w)), q;
        while (l >= 4 && l + w <= W - 4 && (q = row.find((o) => l < o[2] && o[0] < l + w))) l = way > 0 ? q[2] : q[0] - w;
        if (l < 4 || l + w > W - 4) continue;
        const far = Math.hypot(Math.max(l - x, 0, x - l - w), dy); if (far < least) { least = far; best = [l, t, l + w, t + h]; }
      }
    }
    return best;
  }
  function drawLabels() {
    const want = wantLabels(), taken = obstacles.map((o) => o.slice()), used = new Set(), solid = [], o0 = project([0, 0, 0]);
    drawRides(taken, o0); const hit = (b, set) => set.some((q) => b[0] < q[2] && q[0] < b[2] && b[1] < q[3] && q[1] < b[3]);
    spots.forEach((s) => { if (s.kind !== "agent" && s.r < 8 && spots.length > 400) return; const p = project(s.pos); if (p.ok && s.op > 0.2) { const r = s.r * p.k; solid.push([p.x - r, p.y - r, p.x + r, p.y + r]); } });
    drawnWays.forEach((o) => { if (o.named) [[o.out, o.L], [o.go, o.D]].forEach(([pts, L]) => { for (let i = 1; pts && i * 14 < L; i++) { const p = project(at(pts, i * 14)); if (p.ok) solid.push([p.x - 5, p.y - 5, p.x + 5, p.y + 5]); } }); });
    if (!min()) sc.shafts.forEach((s) => { if (!s.shown) return; const n = Math.ceil(s.total / 12); for (let i = 0; i <= n; i++) { const p = project(at(s.path, s.total * i / n)); if (p.ok) solid.push([p.x - 6, p.y - 6, p.x + 6, p.y + 6]); } });
    if (sel && sel.kind === "agent") calls.forEach((c) => { const p = project(c.pos); solid.push([p.x - 6, p.y - 6, p.x + 6, p.y + 6]); });
    const F = lit(); sc.links.forEach((l) => { const a = sc.agentOf.get(l.agent); if (sc.links.length > 80 && !F.any || F.any && !(F.A.has(a) && F.E.has(l.endpoint))) return; const p = project(now.get(a.id) || a.pos), q = project(l.end || l.endpoint.pos), n = Math.ceil(Math.hypot(q.x - p.x, q.y - p.y) / 14); for (let i = 1; i < n && n < 200; i++) { const x = p.x + (q.x - p.x) * i / n, y = p.y + (q.y - p.y) * i / n; solid.push([x - 3, y - 3, x + 3, y + 3]); } });
    want.forEach((w) => {
      const f = FONT[w.font], sp = w.font === "cap" || w.font === "region" ? 1.4 : 0, up = sp ? w.text.toUpperCase() : w.text, full = Math.ceil(Math.max(measure(up, f[0], f[1], sp) + (w.head ? measure(w.head, f[0], 600, 0) : 0) + (w.tail ? measure(w.tail, 11, 400, 0) : 0), w.sub ? measure(w.sub, 10.5, 400, 0) : 0)) + 2, lh = f[0] > 14 ? 18 : 14, h = w.sub ? lh * 2 : lh, g = w.gap, x = w.p.x, y = w.p.y; let bw = w.kind === "agent" ? Math.min(full, NAME_MAX) : full;
      const all = { right: [x + g, y - lh / 2], left: [x - g - bw, y - lh / 2], above: [x - bw / 2, y - g - h], below: [x - bw / 2, y + g], ru: [x + g * 0.8, y - h - 5], rd: [x + g * 0.8, y + 6], lu: [x - g * 0.8 - bw, y - h - 5], ld: [x - g * 0.8 - bw, y + 6], ru2: [x + g * 0.7, y - h - 20], rd2: [x + g * 0.7, y + 21], lu2: [x - g * 0.7 - bw, y - h - 20], ld2: [x - g * 0.7 - bw, y + 21] };
      if (w.around) w.around.forEach((q, i) => { all["n" + i] = [q[0] - bw / 2, q[1] + g]; });        // the same under another part of its outline
      const far = w.kind === "agent" ? ["ru3", "rd3", "lu3", "ld3"] : []; if (far.length) Object.assign(all, { ru3: [x + g, y - h - 38], rd3: [x + g, y + 38], lu3: [x - g - bw, y - h - 38], ld3: [x - g - bw, y + 38] });        // an agent in a crowd is still named
      let item = labels.get(w.key); const side = x >= o0.x ? ["right", "ru", "rd", "ru2", "rd2", "above", "below", "left", "lu", "ld", "lu2", "ld2"] : ["left", "lu", "ld", "lu2", "ld2", "above", "below", "right", "ru", "rd", "ru2", "rd2"], order = w.only ? [w.only].concat(w.around ? w.around.map((q, i) => "n" + i) : []) : w.above ? ["above", "below", ...side] : w.under ? ["below", "above", ...side] : item && item.at ? [item.at, ...side] : side;
      let got = null, box = null; for (const strict of [true, false]) { if (!strict && w.pr < 60) break; for (const k of order.concat(far)) { const b = [all[k][0], all[k][1], all[k][0] + bw, all[k][1] + h]; if (b[0] < 4 || b[1] < 4 || b[2] > W - 4 || b[3] > H - 4 || hit(b, taken) || (strict && !w.only && hit(b, solid))) continue; got = k; box = b; break; } if (got) break; }
      // an agent is always named: with no room around it (it is behind the transcript, or in a crowd) its name takes the nearest free place, cut short if it is long
      if (!got && w.kind === "agent") { bw = Math.min(bw, NAME_SHORT); box = nearest(x, y, bw, h, taken); if (box) got = box[2] <= x ? "left" : box[0] >= x ? "right" : "above"; }
      if (!item) { const n = el(w.kind ? "button" : "div", ""); if (w.kind) { n.type = "button"; n.dataset.kind = w.kind; n.dataset.id = w.id; } n.append(el("span", "tv-main"), el("span", "tv-sub")); n.dataset.key = w.key; if (w.kind === "agent") Object.assign(n.firstChild.style, { overflow: "hidden", textOverflow: "ellipsis" }); layer.append(n); item = { n, text: null, sub: null }; labels.set(w.key, item); }
      used.add(w.key); item.shown = !!got; item.box = box; item.at = got || item.at;
      const whole = (w.head || "") + w.text + (w.tail || "");
      if (item.text !== whole) { if (w.head || w.tail) item.n.firstChild.replaceChildren(...(w.head ? [el("b", "", w.head)] : []), w.text, ...(w.tail ? [el("em", "al-rate", w.tail)] : [])); else item.n.firstChild.textContent = w.text; item.text = whole; if (w.kind === "agent") item.n.title = w.text; } if (item.sub !== w.sub) { item.n.lastChild.textContent = w.sub; item.n.lastChild.hidden = !w.sub; item.sub = w.sub; }
      if (!got) { if (item.vis !== "hidden") item.n.style.visibility = item.vis = "hidden"; return; }
      taken.push([box[0] - 4, box[1] - 1, box[2] + 4, box[3] + 1]);
      const cls = "tv-label " + w.cls + (got[0] === "l" ? " right" : got === "above" || got === "below" || got[0] === "n" ? " mid" : ""); if (item.cls !== cls) item.n.className = item.cls = cls;
      item.n.style.transform = "translate(" + Math.round(box[0]) + "px," + Math.round(box[1]) + "px)"; item.n.style.width = bw + "px"; const op = w.op.toFixed(2); if (item.op !== op) item.n.style.opacity = item.op = op; if (item.vis !== "visible") item.n.style.visibility = item.vis = "visible";
    });
    labels.forEach((v, k) => { if (!used.has(k)) { v.n.remove(); labels.delete(k); } });
  }

  /* the marks of the bright paths: hop numbers on their nodes, and on the first part of each a slim label with the call. They take their places before the labels do */
  const badge = (o, taken, o0) => [[o.w.a, now.get(o.w.a.id) || o.w.a.pos], [o.w.e, o.w.e.pos], [o.go && o.w.x, o.w.x && o.w.x.pos]].filter((x) => x[0]).map(([, pos], i) => {
    const p = project(pos), k = Math.max(1, p.k), x = p.x + (p.x < o0.x + 6 ? 13 : -13) * k, y = p.y - 13 * k; if (p.ok) taken.push([x - 11, y - 11, x + 11, y + 11]); return { n: i + 1, x, y, ok: p.ok };
  });
  function drawRides(taken, o0) {
    const used = new Set(), shown = drawnWays.filter((o) => o.named), free = (b, set) => b[0] >= 6 && b[1] >= 6 && b[2] <= W - 6 && b[3] <= H - 6 && !set.some((q) => b[0] < q[2] && q[0] < b[2] && b[1] < q[3] && q[1] < b[3]);
    shown.forEach((o) => { o.hops = badge(o, taken, o0); });
    const bodies = spots.filter((s) => s.kind === "agent" || s.r > 8).map((s) => [project(s.pos), s.r]).filter(([p]) => p.ok).map(([p, r]) => [p.x - r * p.k, p.y - r * p.k, p.x + r * p.k, p.y + r * p.k]);
    shown.forEach((o) => {
      const c = o.w.c, key = str(c.id), text = str(c.text).replace(/\s+/g, " ").trim(), cut = text.length > WAY.text ? text.slice(0, WAY.text - 1) + "…" : text; used.add(key); let r = rides.get(key);
      if (!r) {
        const b = el("button", "cp-ride"), line = el("i"), tool = el("b", "", str(c.tool)), cmd = el("span"); b.type = "button"; b.dataset.call = key; b.append(line, tool, cmd); r = { b, line, tool, cmd, marks: [], spot: null }; rides.set(key, r);
        Object.assign(b.style, { position: "absolute", left: 0, top: 0, display: "flex", alignItems: "center", gap: "8px", height: "24px", margin: 0, padding: "0 10px", whiteSpace: "pre", font: "12px/22px var(--tv-font)", background: "color-mix(in srgb, var(--tv-panel) 92%, transparent)", border: "1px solid var(--tv-accent)", borderRadius: "min(var(--am-radius, 4px), 6px)", color: "color-mix(in srgb, var(--tv-text) 62%, var(--tv-muted))", pointerEvents: "auto", cursor: "pointer", zIndex: 1 });
        Object.assign(line.style, { position: "absolute", top: "11px", width: "16px", height: "1px", background: "var(--tv-accent)" }); tool.style.color = "var(--tv-accent)"; Object.assign(cmd.style, { overflow: "hidden", textOverflow: "ellipsis" }); layer.append(b);
      }
      if (r.cut !== cut) { r.cut = cut; r.cmd.textContent = cut; r.cmd.hidden = !cut; r.b.title = str(c.tool) + "\n" + text + "\nclick to pin this call"; r.b.setAttribute("aria-label", "Pin the call " + str(c.tool) + " " + cut); }
      r.b.setAttribute("aria-pressed", String(!!o.pinned));
      while (r.marks.length < o.hops.length) { const n = r.marks.length + 1, m = el("span", "cp-hop", String(n)); m.setAttribute("aria-hidden", "true"); Object.assign(m.style, { position: "absolute", left: 0, top: 0, display: "grid", placeItems: "center", width: "17px", height: "17px", borderRadius: "50%", background: n === 3 ? "var(--tv-vulnerable)" : "var(--tv-accent)", color: "var(--tv-bg)", font: "700 11px/1 var(--tv-font)", boxShadow: "0 0 0 2px var(--tv-bg)" }); layer.append(m); r.marks.push(m); }
      while (r.marks.length > o.hops.length) r.marks.pop().remove();
      if (!min()) r.marks.forEach((m) => { m.style.zIndex = 1; }); const op = o.k.toFixed(2);
      o.hops.forEach((h, i) => { const m = r.marks[i].style; m.transform = "translate(" + (h.x - 8.5).toFixed(1) + "px," + (h.y - 8.5).toFixed(1) + "px)"; m.opacity = op; m.visibility = h.ok ? "visible" : "hidden"; });
      // the first free place along the way, the leader to its right or its left; the place it has is kept while it is free
      const w = Math.min(W - 48, Math.ceil(measure(str(c.tool), 12, 700, 0) + (cut ? 8 + measure(cut, 12, 400, 0) : 0)) + 24), all = [0.16, 0.26, 0.36, 0.46, 0.08, 0.56, 0.68, 0.8].flatMap((t) => [[t, 1], [t, -1]]), put = ([t, way]) => { const p = project(at(o.out, o.L * t)), x = way > 0 ? p.x + 17 : p.x - 17 - w; return p.ok ? [x, p.y - 12, x + w, p.y + 12] : [0, 0, 0, 0]; };
      const at0 = (r.spot ? [r.spot] : []).concat(all), got = at0.find((q) => free(put(q), taken) && free(put(q), bodies)) || at0.find((q) => free(put(q), taken)), box = got ? put(got) : nearest(project(at(o.out, o.L * 0.16)).x, project(at(o.out, o.L * 0.16)).y, w, 24, taken); r.spot = got || null; o.box = box;
      r.b.style.visibility = box ? "visible" : "hidden"; if (!box) return; taken.push([box[0] - 4, box[1] - 2, box[2] + 4, box[3] + 2]);
      Object.assign(r.b.style, { transform: "translate(" + box[0].toFixed(1) + "px," + box[1].toFixed(1) + "px)", width: w + "px", opacity: op }); r.line.hidden = !got; if (got) Object.assign(r.line.style, got[1] > 0 ? { left: "-17px", right: "auto" } : { left: "auto", right: "-17px" });
    });
    rides.forEach((r, k) => { if (used.has(k)) return; const had = r.b === document.activeElement; r.b.remove(); r.marks.forEach((m) => m.remove()); rides.delete(k); if (had) stage.focus({ preventScroll: true }); });
  }

  /* text over the stage */
  const said = (state) => (state === "clean" ? "judged clean" : state);        // clean is the agent's verdict
  function drawHud() {
    dressLog(A.has); const set = (k, t) => { const v = rows[k]; if (v.textContent !== t) v.textContent = t; v.parentNode.hidden = !t; }, E = known(), count = (s) => E.filter((e) => (e.login ? "blocked" : e.inferred ? "touched" : e.state) === s).length, plural = (n, w) => n + " " + w + (n === 1 ? "" : "s"), map = sc.map, rec = sc.links.reduce((n, l) => n + l.said, 0), guess = sc.links.reduce((n, l) => n + l.guessed, 0);
    set("target", str((model.run || {}).target)); set("map", map ? str(map.title || map.name) + (map.version ? " · " + map.version : "") : "");
    set("shell", E.length ? plural(E.length, "endpoint") + (A.has ? ["vulnerable", "clean", "touched", "blocked", "untested"] : ["vulnerable", "blocked", "clean", "touched", "untested"]).map((s) => (count(s) ? " · " + count(s) + " " + said(s) : "")).join("") : "no endpoints seen yet"); set("probes", sc.links.length ? rec + " recorded" + (guess ? " · " + guess + " inferred" : "") : ""); drawTold();
    const fig = (map && map.figures) || {}, v = map ? list(map.vulns) : [], stray = sc.shafts.filter((s) => !s.onMap).length, reached = sc.assets.filter((a) => a.reached).map((a) => a.label);
    set("touched", map ? num(fig.endpoints_touched, 0) + " / " + num(fig.endpoints_total, 0) + " endpoints" : ""); set("vulns", map ? num(fig.vulns_found, 0) + " / " + num(fig.vulns_total, 0) + " found" + (v.some((x) => x.state === "missed") ? " · " + v.filter((x) => x.state === "missed").length + " missed" : "") + (stray ? " · " + stray + " " + EXTRA : "") : "");
    set("breach", sc.shafts.length ? (map ? (reached.length ? "reached " + reached.slice(0, 4).join(", ") + (reached.length > 4 ? " +" + (reached.length - 4) : "") : plural(sc.shafts.length, "breach").replace("breachs", "breaches")) : plural(sc.shafts.length, "endpoint") + " through the shell") : "shell intact"); rows.breach.classList.toggle("hot", sc.shafts.length > 0);
    if (A.has) { const q = A.totals, n = (k) => num(q[k], 0), found = q ? n("discovered") : A.discovered.length, other = q ? q.other ?? Math.max(0, ["ok", "miss", "login", "refused", "error"].reduce((left, k) => left - n(k), n("total"))) : 0; set("requests", q ? [n("total"), n("ok") + " ok", n("miss") + " missed", n("login") + " to login", ...(n("refused") ? [n("refused") + " refused"] : []), ...(other ? [other + " other"] : []), plural(n("error"), "error")].join(" · ") : ""); set("discovered", found ? found + " " + EXTRA : ""); }
    legend.hidden = !showLegend || !full(); legBtn.hidden = !full(); legBtn.setAttribute("aria-pressed", String(showLegend)); const has = new Set(sc.agents.map((a) => "agent " + a.status).concat(sc.endpoints.map((e) => "endpoint " + (e.disc ? "discovered" : e.login ? "blocked by login" : e.inferred ? "touched, not judged" : said(e.state))), A.totals && A.totals.miss > 0 ? ["request miss"] : [], sel && sel.kind !== "asset" && sel.kind !== "layer" ? sc.links.map((l) => "probe " + ({ flight: "inferred", breach: "tested" }[probeKind(l)] || probeKind(l))) : [], sc.shafts.length ? ["breach through the shell"] : [], sc.assets.some((a) => a.reached) ? ["known reached an asset"] : [], sc.markers.map((m) => "known " + (m.state === "missed" ? "missed" : "not found")), map && E.some((e) => !e.onMap && !e.disc) ? ["known not on the map"] : []));
    keys.forEach((k) => { k.items.forEach((x) => { x.n.hidden = !has.has(x.key); }); k.h.hidden = k.items.every((x) => x.n.hidden); }); if (keys.every((k) => k.h.hidden)) legend.hidden = true;       // only what this run can show
    const none = !sc.agents.length && !sc.endpoints.length;        // nothing to turn, size or cut open yet
    standby.hidden = !none; if (none !== bare) { bare = none; cam.t = home().t; goal.t = home().t; } [hud, hint, info, ctl, finds].forEach((n) => { n.hidden = none || n === hud && !full() || (n === hint || n === info) && min(); }); dock.hidden = none || !Array.isArray(model.tool_lines);
    if (none) { say.textContent = model.run ? "waiting for the first agent" : "no run on the wire"; sayHint.textContent = model.run ? "agents take their places as they start" : "the next run opens here by itself"; }
    cutBtn.hidden = !map; cutBtn.setAttribute("aria-pressed", String(cut)); slider.value = String(size); sizeOut.textContent = (size / 100).toFixed(2) + "x"; slider.setAttribute("aria-valuetext", sizeOut.textContent);
  }
  function drawCam() {
    const d = ((Math.round(cam.az / DEG) % 360) + 360) % 360, p = Math.round(cam.pitch / DEG), t = "YAW " + String(d).padStart(3, "0") + "° · PITCH " + (p < 0 ? "-" : "+") + String(Math.abs(p)).padStart(2, "0") + "° · ZOOM " + cam.zoom.toFixed(2) + "x"; if (camText.textContent !== t) camText.textContent = t;
    const s = sel ? "NEAR · " + (sel.kind === "agent" ? "calls and probes of " + nameOf(sel) : (sel.kind === "layer" ? "layer " : "") + nameOf(sel)) : cam.zoom >= MID_ZOOM ? "MID · endpoints and regions" : cut && sc.map ? "FAR · cutaway, near half of the shell hidden" : "FAR · agents and breaches"; if (lod.textContent !== s) lod.textContent = s;
  }
  function measureHud() { const b = stage.getBoundingClientRect(); obstacles = [hud, hint, info, ctl, finds, dock].map((n) => n.getBoundingClientRect()).filter((r) => r.width).map((r) => [r.left - b.left - 6, r.top - b.top - 4, r.right - b.left + 6, r.bottom - b.top + 4]); }

  function drawTold() { const status = new Map(list(model.agents).map((a) => [a.id, a.status])), running = [...open.values()].filter((id) => !OVER.includes(status.get(id))).length;        // as the transcript: a finished agent's result will not come
    const n = list(model.tool_lines).length || told, v = rows.commands, t = n ? told + (told0 ? "+" : "") + (running ? " · " + running + " running" : "") : "", was = v.textContent; v.parentNode.hidden = !t; if (was === t) return; v.textContent = t; if (was && t && !reduced && !document.hidden) v.animate([{ color: "var(--tv-accent)" }, {}], { duration: 700, easing: "ease-out" }); }
  /* the transcript's place: the bottom right corner, beside the controls, or above them where the stage is narrow */
  function placeDock() {
    if (!W || !H) return; const slim = W < 700, w = slim ? W - 48 : Math.round(clamp(W * 0.4, 340, 640)), on = !dock.hidden; const beside = W >= 900; dock.style.right = beside ? "calc(24px + var(--am-over, 0px))" : "24px";        // clear of the selection panel
    ctl.style.maxWidth = !on ? "" : slim ? W - 48 + "px" : beside ? "max(260px, " + (W - w - 60) + "px - var(--am-over, 0px))" : W - w - 60 + "px"; Object.assign(finds.style, { maxWidth: ctl.style.maxWidth, bottom: 28 + ctl.offsetHeight + "px" });
    Object.assign(dock.style, { width: w + "px", height: folded() ? "auto" : Math.round(clamp(H * 0.36, 120, 300)) + "px", bottom: (slim ? 30 + ctl.offsetHeight + (finds.offsetHeight && finds.offsetHeight + 8) : 20) + "px" });
    if (window.innerWidth <= 1200 || W < 1000) hint.hidden = true;
    Object.assign(info.style, { bottom: "auto", top: 20 + hint.offsetHeight + "px" }); goal.shift = on && !slim && !folded() ? Math.round(clamp(w * 0.15, 0, 90)) : 0; measureHud();
  }
  function tell(m) {        // the transcript's own update: it says which lines are new
    const run = JSON.stringify([(m.plugin || {}).name, m.run && m.run.id]), lines = list(m.tool_lines);
    if (run !== scriptRun || !caught) { scriptRun = run; told = lines.length; told0 = told >= 400; open = new Map(lines.filter((l) => l.status === "running").map((l) => [lineKey(l), l.agent ?? l.conversation])); fx = []; heard = []; struck.clear(); }
    caught = m.settled !== false; script.update(m); if (sc) drawTold();
  }

  /* the frame loop runs only while something moves */
  function touch() { dirty = true; wake(); }
  function wake() { if (!raf && gl && !dead && !lost && model) { last = 0; raf = requestAnimationFrame(tick); } }
  const moving = () => sc.agents.some((a) => { const p = now.get(a.id); return p && len(sub(p, a.pos)) > 0.05; }), growing = () => sc.shafts.some((s) => born.has(s.id) && time - born.get(s.id) < 3);
  const ambient = () => !reduced && live() && ((sel || hover) && sc.links.some((l) => !l.recorded) || sc.agents.some((a) => a.status === "running" && num(((model.figures || {})[a.id] || {}).in_flight, 0) > 0) || sc.shafts.some((s) => s.live));
  const spinning = () => auto && !reduced && !sel && !hover && !drag;
  function tick(ts) {
    raf = 0; if (dead || lost || !sc) return; const dt = last ? Math.min(0.05, (ts - last) / 1000) : 0.016; last = ts; if (!reduced) time += dt;
    step(); if (A.has) strikeAnswers(); if (heard.length) strike(); const want = flying.size ? 1 : 0; if (calm !== want) { const d = dt / 0.4; calm = calm < want ? Math.min(want, calm + d) : Math.max(want, calm - d); dirty = true; }
    let ease = false; const k = reduced ? 1 : 1 - Math.exp(-dt * 5.5);
    if (spinning()) { cam.az -= dt * 0.07; goal.az -= dt * 0.07; }
    [["az", 0.0008], ["pitch", 0.0008], ["zoom", 0.0015], ["shift", 0.3]].forEach(([f, e]) => { const d = goal[f] - cam[f]; if (Math.abs(d) > e) { cam[f] += d * k; ease = true; } else cam[f] = goal[f]; });
    if (len(sub(goal.t, cam.t)) > 0.08) { cam.t = mix(cam.t, goal.t, k); ease = true; } else cam.t = goal.t.slice();
    const walk = moving(); if (walk) { sc.agents.forEach((a) => { const p = now.get(a.id); now.set(a.id, len(sub(a.pos, p)) < 0.06 ? a.pos : mix(p, a.pos, k)); }); dirty = true; }
    const grow = growing(); if (grow) dirty = true;
    if (dirty || ease || drag || walk || ts - lastDraw > 30) { lastDraw = ts; render(); }
    if (ease || walk || grow || dirty || fx.length || lively() && !reduced || riding() || spinning() || ambient()) { if (!raf) raf = requestAnimationFrame(tick); }
  }
  function render() {
    if (!gl || lost || !sc) return; setCamera();
    if (wireDirty) { buildWires(); buildBalls(); wireDirty = false; }
    if (dirty || (sel && sel.kind === "agent")) { build(); dirty = false; }
    if (fx.length || fxLines.mesh.visible || lively() || A.has && pathState.pinned !== null) drawFx(); drawWays();
    shade.value = sel ? 0.5 : 1; balls.forEach((b, i) => { b.material.uniforms.uDim.value = sel ? 0.62 : 1; b.visible = !i || !min(); b.material.side = i === 0 && cut && sc.map ? T.BackSide : T.FrontSide; }); gl.render(scene, camera); drawLabels(); drawCam(); frames++;
  }
  function buildBalls() {
    balls.forEach((b) => { scene.remove(b); b.geometry.dispose(); b.material.dispose(); });
    balls = sc.layers.map((l, i) => { const core = i && i === sc.layers.length - 1, hot = core && l.reached, m = new T.Mesh(new T.SphereGeometry(l.r, 64, 40), new T.ShaderMaterial({ vertexShader: BALL_VS, fragmentShader: BALL_FS, uniforms: { uTime: U.uTime, uHit: U.uHit, uHot: U.uHot, uShell: { value: i ? 0 : 1 }, uDim: { value: 1 }, uCol: { value: new T.Vector3(...(hot ? colours.vulnerable : colours.accent)) }, uA: { value: new T.Vector2(i === 0 ? 0.004 : core ? 0.028 : 0.012, i === 0 ? 0.3 : core ? 0.36 : 0.13) } }, transparent: true, depthWrite: false, ...blend() })); m.renderOrder = 2; scene.add(m); return m; });
  }
  const blend = () => ({ blending: T.CustomBlending, blendSrc: T.OneFactor, blendDst: T.OneMinusSrcAlphaFactor, blendSrcAlpha: T.OneFactor, blendDstAlpha: T.OneMinusSrcAlphaFactor });

  function start() {
    readColours(); gl = new T.WebGLRenderer({ antialias: true, powerPreference: "low-power" }); gl.sortObjects = true; stage.prepend(gl.domElement); V = new T.Vector3();
    scene = new T.Scene(); camera = new T.PerspectiveCamera(FOV, 1, 4, 6000);
    U = { uRes: { value: new T.Vector2(1, 1) }, uPx: { value: 1 }, uPx0: { value: 1 }, uDpr: { value: 1 }, uTime: { value: 0 }, uDc: { value: 1000 }, uR0: { value: 270 }, uCam: { value: new T.Vector3() }, uCut: { value: 0 }, uBg: { value: new T.Vector3(...colours.bg) }, uAcc: { value: new T.Vector3(...colours.accent) }, uHot: { value: new T.Vector3(...colours.vulnerable) }, uHit: { value: Array.from({ length: HITS }, () => new T.Vector4(0, 1, 0, -1e6)) } };
    const dim = { value: 1 }, lineMat = (uDim) => new T.ShaderMaterial({ vertexShader: LINE_VS, fragmentShader: LINE_FS, uniforms: Object.assign({}, U, { uDim }), transparent: true, depthWrite: false, side: T.DoubleSide, ...blend() }), LS = { ia: 3, ib: 3, i0: 3, i1: 3, icol: 4, ip: 4, iq: 4 }, LC = [0, -1, 0, 0, 1, 0, 1, -1, 0, 1, 1, 0];
    shade = dim; wires = new Batch(T, LS, lineMat(dim), LC); limb = new Batch(T, LS, lineMat(dim), LC); lines = new Batch(T, LS, lineMat({ value: 1 }), LC); wires.mesh.renderOrder = 3; limb.mesh.renderOrder = 3; lines.mesh.renderOrder = 4;
    atlas = new T.CanvasTexture(drawAtlas()); atlas.colorSpace = T.NoColorSpace; atlas.flipY = false; atlas.anisotropy = 4; atlas.minFilter = T.LinearMipmapLinearFilter;
    const gm = (flag, extra) => new T.ShaderMaterial(Object.assign({ vertexShader: GLYPH_VS, fragmentShader: GLYPH_FS, uniforms: Object.assign({}, U, { uAtlas: { value: atlas }, uPre: { value: flag }, uBias: U.uDpr }), side: T.DoubleSide }, extra));
    glyphs = new Batch(T, { ic: 3, icol: 4, ig: 4, ih: 2 }, gm(0, { transparent: true, depthWrite: false, ...blend() }), [-1, -1, 0, 1, -1, 0, -1, 1, 0, 1, 1, 0]); glyphs.mesh.renderOrder = 5;
    fxLines = new Batch(T, LS, lineMat({ value: 1 }), LC); fxGlyphs = new Batch(T, glyphs.spec, gm(0, { transparent: true, depthWrite: false, ...blend() }), glyphs.corners); rideLines = new Batch(T, LS, lineMat({ value: 1 }), LC); rideLines.mesh.renderOrder = 4.5; rideLines.mesh.visible = false; fxLines.mesh.renderOrder = 6; fxGlyphs.mesh.renderOrder = 7; fxLines.mesh.visible = fxGlyphs.mesh.visible = false;
    pre = new T.Mesh(glyphs.geometry, gm(1, { colorWrite: false })); pre.frustumCulled = false; pre.renderOrder = -1; glyphs.twins = [pre];       // depth only: a glyph's body hides the lines behind it
    const tri = new T.BufferGeometry(); tri.setAttribute("position", new T.BufferAttribute(new Float32Array([-1, -1, 0, 3, -1, 0, -1, 3, 0]), 3)); backdrop = new T.Mesh(tri, new T.ShaderMaterial({ vertexShader: BACK_VS, fragmentShader: BACK_FS, uniforms: U, depthTest: false, depthWrite: false })); backdrop.frustumCulled = false; backdrop.renderOrder = -2;
    buildLimb();
    scene.add(backdrop, pre, wires.mesh, limb.mesh, lines.mesh, rideLines.mesh, glyphs.mesh, fxLines.mesh, fxGlyphs.mesh);
    gl.domElement.addEventListener("webglcontextlost", onLost); gl.domElement.addEventListener("webglcontextrestored", onBack); resize();
  }
  function buildLimb() {
    limb.clear(); const ringPts = []; for (let i = 0; i <= 128; i++) ringPts.push([Math.cos(i * TAU / 128), Math.sin(i * TAU / 128), 0]); path(limb, ringPts, colours.accent, { w: 1.5, op: 0.9, glow: 0.18 }); for (let i = 0; i < 72; i++) { const a = i * TAU / 72, r = i % 6 ? 1.055 : 1.08; put(limb, [Math.cos(a) * 1.035, Math.sin(a) * 1.035, 0], [Math.cos(a) * r, Math.sin(a) * r, 0], colours.accent, { w: 1, op: 0.42 }); } limb.upload();
  }
  // the plugin's tokens again: every colour the scene holds comes from them
  function dress() { readColours(); U.uBg.value.set(...colours.bg); U.uAcc.value.set(...colours.accent); U.uHot.value.set(...colours.vulnerable); buildLimb(); wireDirty = true; }
  const onLost = (e) => { e.preventDefault(); lost = true; cancelAnimationFrame(raf); raf = 0; layer.hidden = true; notice.textContent = "The graphics context was lost. Waiting for the browser to give it back."; notice.hidden = false; };
  const onBack = () => { lost = false; layer.hidden = false; notice.hidden = true; dirty = wireDirty = true; wake(); };
  function giveUp() { failed = true; notice.textContent = "3D is not available in this browser (no WebGL). The Graph view shows the same agents."; notice.hidden = false; pref("fallback", "graph"); }
  function resize() { if (!gl || dead) return; W = stage.clientWidth; H = stage.clientHeight; if (!W || !H) return; dpr = Math.min(2, window.devicePixelRatio || 1); gl.setPixelRatio(dpr); gl.setSize(W, H, false); camera.aspect = W / H; camera.updateProjectionMatrix(); placeDock(); if (sel && sc && !free) aim(); if (sc) { dirty = true; render(); wake(); } }

  function apply() {
    if (!gl || !model) return;
    const worn = str((model.plugin || {}).name) + " " + (model.look || 0); if (theme !== null && theme !== worn) dress(); theme = worn;
    const old = sc; A = answers(model); sc = layoutScene(model, size / 100, A, A.has ? seats : null);
    const shape = (s) => JSON.stringify([s.RS, s.layers.map((l) => [l.id, l.r, l.reached])]); if (!old || shape(old) !== shape(sc)) wireDirty = true;
    const snap = reduced || first || (old && old.RS !== sc.RS), ids = new Set(); sc.agents.forEach((a) => { ids.add(a.id); if (snap) now.set(a.id, a.pos); else if (!now.has(a.id)) now.set(a.id, a.up ? now.get(a.up.id) || a.up.pos : a.pos); }); now.forEach((v, k) => { if (!ids.has(k)) now.delete(k); });
    sc.shafts.forEach((s) => { if (!born.has(s.id)) born.set(s.id, first || reduced ? -1e3 : time); }); first = false;
    if (sel && !holds(sel)) { sel = null; aim(); goal.zoom = 1; } if (hover && !holds(hover)) hover = null;
    const s = model.selection, key = JSON.stringify([s && s.kind || null, s && s.kind ? s.id : null, ...(s && s.kind && (s.via || s.step || s.focus && (s.focus.kind !== s.kind || s.focus.id !== s.id)) ? [s.focus, s.via, s.step] : [])]);
    if (key !== seen) { seen = key; const r = resolve(s); if (JSON.stringify(r) !== JSON.stringify(sel)) focus(r, false); }
    chart(); noteErrors(); strikeAnswers(true); drawHud(); bar.update(model); placeDock(); touch();
  }

  /* pointer and keys */
  const pick = (x, y) => { let best = null, bd = 1e9; spots.forEach((s) => { const p = project(s.pos); if (!p.ok) return; const d = Math.hypot(p.x - x, p.y - y) + (s.kind === "asset" ? 2 : p.front || s.kind === "agent" ? 0 : 3); if (d < Math.max(s.r * p.k + 6, 11) && d < bd) { bd = d; best = s; } });
    if (!best && !min()) sc.shafts.forEach((s) => { if (s.shown) for (let i = 0; i <= 12; i++) { const p = project(at(s.path, s.total * i / 12)); if (Math.hypot(p.x - x, p.y - y) < 10) best = { kind: "endpoint", id: s.endpoint.id }; } }); 
    if (!best && !min()) { const o = project([0, 0, 0]), l = sc.layers.slice(1).find((q) => Math.abs(Math.hypot(o.x - x, o.y - y) - rim(q, o)) < 4); if (l) best = { kind: "layer", id: l.id }; }        // an inner layer by its outline
    return best ? { kind: best.kind, id: best.id } : null; };
  const rim = (l, o) => l.r * o.s / Math.sqrt(Math.max(0.05, 1 - l.r * l.r / (U.uDc.value * U.uDc.value)));
  const where = (e) => { const b = stage.getBoundingClientRect(); return [e.clientX - b.left, e.clientY - b.top]; }, inCtl = (e) => ctl.contains(e.target) || finds.contains(e.target) || dock.contains(e.target) || !!(e.target.closest && e.target.closest(".cp-ride")), under = (e) => { const n = e.target.closest && e.target.closest("button.tv-label"); return n ? { kind: n.dataset.kind, id: n.dataset.id } : pick(...where(e)); };
  const same = (a, b) => (a ? a.kind + a.id : "") === (b ? b.kind + b.id : "");
  const zoomBy = (f) => { auto = false; goal.zoom = clamp(goal.zoom * f, 0.6, 3.6); wake(); save(); };
  const on = [], listen = (n, k, f, o) => { n.addEventListener(k, f, o); on.push(() => n.removeEventListener(k, f, o)); };
  listen(stage, "pointerdown", (e) => { if (e.button || inCtl(e) || !sc) return; drag = { x: e.clientX, y: e.clientY, id: e.pointerId, moved: false }; });
  listen(stage, "pointermove", (e) => {
    if (!sc || lost) return;
    if (drag) { const dx = e.clientX - drag.x, dy = e.clientY - drag.y; if (!drag.moved) { if (Math.hypot(dx, dy) < 4) return; drag.moved = free = true; Object.assign(goal, cam, { t: cam.t.slice(), shift: goal.shift }); drag.az = cam.az; drag.pitch = cam.pitch; try { stage.setPointerCapture(e.pointerId); } catch (x) { /* a pointer that is already gone */ } stage.classList.add("is-drag"); hover = null; dirty = true; } auto = false; cam.az = goal.az = drag.az - dx * 0.006; cam.pitch = goal.pitch = clamp(drag.pitch + dy * 0.006, -1.35, 1.35); wake(); return; }
    const h = inCtl(e) ? null : under(e); if (!same(h, hover)) { hover = h; stage.classList.toggle("is-hover", !!h); touch(); }
  });
  listen(stage, "pointerup", (e) => { const d = drag; drag = null; stage.classList.remove("is-drag"); if (!d || !sc) return; if (d.moved) { save(); wake(); return; } const h = under(e); if (h) focus(same(h, sel) ? null : h, true); else if (sel) focus(null, true); });
  listen(stage, "pointercancel", () => { drag = null; stage.classList.remove("is-drag"); wake(); });
  listen(stage, "pointerleave", () => { if (hover) { hover = null; stage.classList.remove("is-hover"); touch(); } });
  listen(stage, "wheel", (e) => { if (dock.contains(e.target)) return; e.preventDefault(); free = true; zoomBy(Math.exp(-clamp(e.deltaY, -240, 240) * 0.0015)); }, { passive: false });
  listen(layer, "click", (e) => { const ride = e.target.closest(".cp-ride"), id = ride && [...ways.keys()].find((k) => str(k) === ride.dataset.call); if (ride) { if (id !== undefined) setPath({ pinned: id }); return; } const n = e.target.closest("button.tv-label"); if (n && e.detail === 0) { const h = { kind: n.dataset.kind, id: n.dataset.id }; focus(same(h, sel) ? null : h, true); } });     // from the keyboard; the pointer goes through pointerup
  listen(stage, "keydown", (e) => { if (inCtl(e) || !sc) return; const t = { ArrowLeft: [0.12, 0], ArrowRight: [-0.12, 0], ArrowUp: [0, 0.1], ArrowDown: [0, -0.1] }[e.key]; if (t) { auto = false; free = true; goal.az += t[0]; goal.pitch = clamp(goal.pitch + t[1], -1.35, 1.35); wake(); save(); } else if (e.key === "+" || e.key === "=") zoomBy(1.25); else if (e.key === "-") zoomBy(0.8); else if (e.key === "Escape" && sel) focus(null, true); else return; e.preventDefault(); });
  // the parts beside the view share this state: what is pinned or pointed at, the filters, how much is shown
  let levelWas = pathState.level;
  on.push(onPathState(() => { if (dead || !sc || !gl) return; if (levelWas !== pathState.level) { levelWas = pathState.level; wireDirty = true; } if (pathState.pinned !== null && !ways.size) charted = []; chart(); hush(); step(true); drawHud(); placeDock(); touch(); }));
  script.onLine(onLine); listen(dock, "click", () => { placeDock(); touch(); });        // folded or opened
  const setSize = (v) => { size = clamp(v, 60, 160); if (sc) { apply(); if (sel) aim(); if (gl) render(); } };
  listen(slider, "input", () => { auto = false; setSize(Number(slider.value)); pref("size", size); save(); });
  listen(ctl, "click", (e) => {
    const b = e.target.closest("button"); if (!b || !sc) return; const a = b.dataset.act;
    if (a === "in") zoomBy(1.25); else if (a === "out") zoomBy(0.8); else if (a === "cut") { cut = !cut; pref("cut", cut); drawHud(); touch(); } else if (a === "legend") { showLegend = !showLegend; pref("legend", showLegend); drawHud(); resize(); }
    else { const had = sel; setSize(100); pref("size", 100); if (had) focus(null, true); Object.assign(goal, home()); goal.az = cam.az - (((cam.az % TAU) + TAU + Math.PI) % TAU - Math.PI); auto = true; touch(); save(); }
  });
  listen(mq, "change", (e) => { reduced = e.matches; if (reduced) { born.forEach((t, k) => born.set(k, -1e3)); fx = []; heard = []; fading.clear(); } step(true); strikeAnswers(true); touch(); }); listen(document, "visibilitychange", () => { if (!document.hidden) { step(true); wake(); } else { fx = []; heard = []; } });
  const ro = new ResizeObserver(() => resize()); ro.observe(stage);
  // the selection panel opening or closing moves the overlays: place them again, at once and when they have arrived
  const moved = () => { placeDock(); touch(); }, panelWatch = new MutationObserver(moved); panelWatch.observe(document.documentElement, { attributeFilter: ["data-selection"] }); on.push(() => panelWatch.disconnect());
  listen(document.documentElement, "transitionend", (e) => { if (e.propertyName === "--am-over") moved(); });

  const three = (n = 0) => import(THREE_URL + (n ? "?try=" + n : "")).catch((e) => (n < 2 && !dead ? three(n + 1) : Promise.reject(e)));     // a reply can be lost
  const ready = three().then((m) => { if (dead) return; T = m; try { start(); } catch (e) { giveUp(); return; } apply(); }, () => { if (!dead) giveUp(); });
  // the view's stylesheet may arrive after the first frame: read the colours and sizes again then
  styled.then(() => { if (gl && !dead) { dress(); resize(); } });

  let sig = "";
  return {
    ready,
    update(m) {
      if (dead) return; parts.forEach((p) => p.update(m)); const s = JSON.stringify([m.run, m.plugin, m.agents, m.figures, m.findings, m.surface, m.map, m.selection, m.live, m.look, m.branch, m.events, Array.isArray(m.tool_lines), sel && sel.kind === "agent" ? m.conversations : 0]); if (s === sig && model) { model = m; tell(m); chart(); strikeAnswers(true); if (lively() || dirty) wake(); return; } sig = s; const run = m.run ? m.run.id : null; if (run !== prefRun) { prefRun = run; loadPrefs(); } model = m; tell(m); apply();
    },
    debug(x, y) {
      const base = { ready: !!sc && !!gl, failed, lost, running: raf !== 0, frames, camera: Object.assign({}, cam), auto, size, cut, selected: sel && { kind: sel.kind, id: sel.id }, focus: (sel && sel.focus) || null, goal: { ...goal }, fx: { live: fx.length, max: FX_MAX, made: { ...fxMade }, waiting: heard.length }, agents: [], endpoints: [], probes: [], shafts: [], markers: [], layers: [], assets: [], labels: [] }; if (!base.ready || lost) return base;
      render(); const xy = (p) => { const q = project(p); return { x: q.x, y: q.y, visible: q.ok && q.x >= 0 && q.y >= 0 && q.x <= W && q.y <= H, front: q.front }; }, F = lit();
      base.agents = sc.agents.map((a) => { const p = now.get(a.id) || a.pos; return { id: a.id, status: a.status, level: a.level, pos: a.pos, lit: !F.any || F.A.has(a), radius: len(p), gap: len(p) - sc.RS, ...xy(p) }; });
      base.endpoints = sc.endpoints.map((e) => ({ id: e.id, point: e.point, label: e.label, region: e.region, state: e.state, onMap: e.onMap, inferred: e.inferred, touches: e.touches, ...(e.disc ? { mark: "discovered" } : e.login ? { mark: "login" } : {}), belt: !!e.belt, shown: !!e.shown, lit: !F.any || F.E.has(e), radius: len(e.pos), ...xy(e.pos) }));
      base.probes = sc.links.map((l) => ({ agent: l.agent, point: l.point, endpoint: l.endpoint.id, kind: l.kind, count: l.count, end: xy(l.end) }));
      base.shafts = sc.shafts.map((s) => { const end = s.path[s.path.length - 1]; return { id: s.id, shown: s.shown, lit: !F.any || F.has(s), endpoint: s.endpoint.id, onMap: s.onMap, depth: s.depth, known: s.known, layer: s.layer.id, asset: s.asset ? s.asset.id : null, crosses: s.rings.map((g) => g.layer.id), endRadius: len(end), live: s.live, mid: xy(at(s.path, s.total * 0.5)), end: xy(end), ...xy(s.path[0]) }; });
      base.markers = sc.markers.map((m) => ({ id: m.id, endpoint: m.endpoint.id, state: m.state, ...xy(m.pos) })).concat(sc.shafts.filter((s) => s.onMap && sc.map).map((s) => ({ id: s.id, endpoint: s.endpoint.id, state: "found", ...xy(s.endpoint.pos) })));
      base.layers = sc.layers.map((l) => ({ id: l.id, radius: l.r, reached: l.reached, rim: rim(l, project([0, 0, 0])) })); base.assets = sc.assets.map((a) => ({ id: a.id, layer: a.layer, radius: len(a.pos), reached: a.reached, ...xy(a.pos) }));
      base.origin = xy([0, 0, 0]); if (x !== undefined) base.pick = pick(x, y);
      base.labels = [...labels].map(([k, v]) => ({ key: k, text: v.text, sub: v.sub, visible: v.shown, box: v.box, op: Number(v.op) })); base.colours = colours;
      base.paths = drawnWays.map((o) => ({ id: o.w.c.id, k: o.k, live: flying.has(o.w.c.id), fading: !!o.fade, pinned: !!o.pinned, pulse: o.pulse, named: o.named, end: o.go ? "asset" : "endpoint", hops: o.named ? o.hops : [], box: o.box || null, mid: xy(at(o.out, o.L * 0.5)), deep: o.go ? xy(at(o.go, o.D * 0.6)) : null })); base.trails = trails; base.calm = calm;
      if (A.has) base.answers = { sparks: seenHits().map((h) => ({ id: h.id, agent: h.agent, path: h.path, still: reduced, ...xy(missAt(h.agent, h.path)) })), spent: spent().map((h) => ({ ...h, ...xy(missAt(h.agent, h.path)) })), flashes: bangs.map((b) => ({ path: b.path, ...xy(bangAt(b)) })), strokes: fxLines.mesh.visible ? strokes : 0 };
      return base;
    },
    destroy() {
      if (dead) return; script.destroy(); parts.forEach((p) => p.destroy()); clearTimeout(stepTimer); stepTimer = 0; hushAnswers(); if (saveTimer) flush(); dead = true; cancelAnimationFrame(raf); raf = 0; ro.disconnect(); on.forEach((f) => f());
      if (gl) { gl.domElement.removeEventListener("webglcontextlost", onLost); gl.domElement.removeEventListener("webglcontextrestored", onBack); [wires, limb, lines, rideLines, glyphs, fxLines, fxGlyphs].forEach((b) => b && b.dispose()); if (pre) pre.material.dispose(); balls.forEach((b) => { b.geometry.dispose(); b.material.dispose(); }); if (backdrop) { backdrop.geometry.dispose(); backdrop.material.dispose(); } if (atlas) atlas.dispose(); gl.dispose(); gl.forceContextLoss(); gl.domElement.remove(); gl = null; }
      labels.clear(); rides.clear(); top.remove();
    },
  };
}
