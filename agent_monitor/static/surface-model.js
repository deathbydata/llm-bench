// The model read as endpoints, vulnerabilities and links, and the state and word of an endpoint: one rule for the Target view and the endpoint's panel.
import { onPath } from "./model.js";
import { answers } from "./requests-model.js";

const list = (v) => (Array.isArray(v) ? v : v === null || v === undefined ? [] : [v]);
const str = (v) => (v === null || v === undefined ? "" : String(v));
const num = (v, d) => (typeof v === "number" && isFinite(v) ? v : d);

/* ---------------------------------------------------------------- the model as endpoints, vulnerabilities and assets */
export const WORST = { untested: 0, follow_up: 1, clean: 2, blocked: 3, vulnerable: 4 };
export const EXTRA = "not on the map";
// the depth the framework itself recorded, as a layer index (0 the shell); null when it says nothing
const deepOf = (p) => (p.state === "vulnerable" && Number.isInteger(p.depth) && p.depth > 0 ? Math.min(p.depth, 6) - 1 : null);
const stateOf = (o) => (Object.hasOwn(WORST, str(o.state)) ? o.state : "untested");
export const SHORT = 0.88;        // a breach of unknown depth stops here, as a part of the shell radius

/* the endpoint a finding's location lies on, the longest path first; whole path segments, so /login2 is not on /login */
export const endpointAt = (endpoints, loc) => endpoints.map((e) => [onPath(loc, e.label), e]).filter((x) => x[0]).sort((a, b) => b[0] - a[0]).map((x) => x[1])[0] || null;

/* what the access log adds: a path that answers and is not on the map gets a place beside the shell, one that only led to the login page a mark. What the framework recorded wins */
function readAnswers(A, endpoints, make) {
  const byId = new Map(endpoints.map((e) => [e.id, e])), mapped = endpoints.filter((e) => e.onMap), last = (p) => Date.parse((A.byPath.get(p) || {}).last) || 0;
  A.discovered.forEach((p) => { const e = byId.get(p) || make({ id: p, label: p, region: EXTRA, onMap: false, inferred: false, touches: 0, loose: true }); if (e.state === "untested" && !e.onMap) { e.disc = true; e.last = last(p); } });
  if (!A.blocked.length) return; const only = new Set(A.blocked), open = new Set(), shut = new Map();
  A.byPath.forEach((s, p) => { if (!only.has(p) && !s.ok) return; const e = s.on_map ? endpointAt(mapped, p) : byId.get(p); if (!e) return; if (s.ok) open.add(e); else shut.set(e, Math.max(shut.get(e) || 0, last(p))); });
  shut.forEach((t, e) => { if (e.state === "untested" && !open.has(e)) { e.login = true; e.last = t; } });
}

// The state the scene shows for an endpoint, and its word; the endpoint's panel says the same.
// point: the endpoint's surface point (or its stand-in), mapped: its map endpoint, if it has one.
export function sceneState(model, point, mapped) {
  const S = readSurface(model, answers(model)), e = (mapped ? S.endpoints.find((x) => x.id === mapped.id) : S.byPoint.get(point.id) || S.endpoints.find((x) => x.id === point.id)) || { state: stateOf(point) };
  const word = e.state !== "untested" ? said(e.state) : e.login ? "blocked by login" : e.disc ? "discovered" : e.inferred ? "touched, not judged" : "untested";
  return { state: e.state, word };
}
export const said = (state) => (state === "clean" ? "judged clean" : state === "follow_up" ? "follow-up" : state);        // clean is the agent's verdict

export function readSurface(model, A) {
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
