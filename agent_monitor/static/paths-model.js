// Call paths of the Target view: each tool call's way (agent, endpoint, asset), and the state the parts share.
// Shapes: every call is {id, agent, tool, text, time, started, ended, reach, point, asset, finding, touched}.
import { exploits } from "./model.js";

export function callPaths(model) {
  const points = model.surface?.path_points || {}, lines = model.tool_lines || [], all = lines.length ? exploits(model) : [];
  // the exploits of a point, the one that speaks for it first: it reaches an asset, then has a finding, then is the agent's own
  const at = (point, agent) => {
    const rank = x => (x.assets.length ? 4 : 0) + (x.finding ? 2 : 0) + (x.agent === agent ? 1 : 0);
    return all.filter(x => x.points.some(p => p.id === point)).sort((a, b) => rank(b) - rank(a));
  };
  const hits = new Map();
  const calls = lines.map(l => {
    const agent = l.agent ?? l.conversation ?? null;
    const named = [...new Set((l.paths || []).map(p => Object.hasOwn(points, p) ? points[p] : null).filter(p => p != null))];
    named.forEach(p => hits.set(p, (hits.get(p) || 0) + 1));
    const ways = named.map(point => { const xs = at(point, agent); return { point, x: xs[0], f: xs.find(x => x.finding)?.finding }; });
    const way = ways.find(w => w.x?.assets.length) || ways.find(w => w.f) || ways[0];
    const asset = way?.x?.assets.at(-1)?.id ?? null, f = way?.f;       // the assets come outside in: the last is the deepest
    return { id: l.id, agent, tool: l.tool, text: l.text, time: l.time ?? null, started: l.started ?? null, ended: l.ended ?? null,
      reach: asset != null ? "asset" : way ? "endpoint" : "none", point: way?.point ?? null, asset,
      finding: f ? { title: f.title || f.rule || "", level: f.level ?? null, raw: f.raw ?? null } : null, touched: 0 };
  });
  calls.forEach(c => { c.touched = hits.get(c.point) || 0; });
  const when = c => Date.parse(c.started || c.time) || Infinity;      // what has no time comes last, as listed
  return calls.sort((a, b) => { const s = when(a), t = when(b); return s < t ? -1 : s > t ? 1 : 0; });
}

export function visibleCalls(calls, state) {
  const agents = state.agents || [];
  return calls.filter(c => (!agents.length || agents.includes(c.agent)) && (!state.targetOnly || c.reach !== "none"));
}

const MIN_REPLAY = 1500, MAX_REPLAY = 3000, AT_ONCE = 3, TOO_OLD = 30000;

// Which calls show as live at `now` (ms).  `had` is what the last answer gave back (nothing at first); it is not changed.
export function flights(calls, now, had) {
  const before = new Map(Object.entries(had?.seen || {})), seen = new Map(), queue = [...(had?.queue || [])];
  for (const c of calls) {
    let s = before.get(c.id);
    const end = Date.parse(c.ended);
    if (!c.ended) { if (c.started) s = "flight"; }
    else if (s === undefined) {
      if (now - end > TOO_OLD) s = "done";
      else { s = { ms: Math.min(MAX_REPLAY, Math.max(MIN_REPLAY, end - Date.parse(c.started) || 0)), until: null }; queue.push(c.id); }
    } else if (s === "flight") s = "done";
    else if (typeof s === "object" && s.until == null && now - end > TOO_OLD) s = "done";      // queued too long: not played late
    if (s !== undefined) seen.set(c.id, typeof s === "object" && s.until != null && s.until <= now ? "done" : s);
  }
  const playing = s => typeof s === "object" && s.until != null;
  const waiting = queue.filter(id => typeof seen.get(id) === "object" && !playing(seen.get(id)));
  let free = AT_ONCE - [...seen.values()].filter(playing).length;
  while (free-- > 0 && waiting.length) { const id = waiting.shift(); seen.set(id, { ms: seen.get(id).ms, until: now + seen.get(id).ms }); }
  const live = calls.filter(c => seen.get(c.id) === "flight" || playing(seen.get(c.id) ?? "")).map(c => c.id);
  return { live, had: { seen: Object.fromEntries(seen), queue: waiting } };
}

const KEY = "am-paths", KEPT = { level: v => ["full", "less", "min"].includes(v), hideKinds: Array.isArray,
  breachedLabelsOnly: v => typeof v === "boolean", transcript: v => ["open", "min"].includes(v) };

export const pathState = { pinned: null, hover: null, follow: true, agents: [], targetOnly: false, level: "full",
  hideKinds: [], breachedLabelsOnly: false, transcript: "open", expanded: false };

try {
  const saved = JSON.parse(localStorage.getItem(KEY)) || {};
  for (const [k, ok] of Object.entries(KEPT)) if (ok(saved[k])) pathState[k] = saved[k];
} catch { /* no storage, or not ours: the defaults stand */ }

const listeners = new Set();

export function setPath(patch) {
  Object.assign(pathState, patch);
  if (patch.pinned != null) pathState.follow = false;
  else if (patch.follow === true) pathState.pinned = null;
  if (Object.keys(patch).some(k => Object.hasOwn(KEPT, k)))
    try { localStorage.setItem(KEY, JSON.stringify(Object.fromEntries(Object.keys(KEPT).map(k => [k, pathState[k]])))); } catch { /* not kept */ }
  listeners.forEach(fn => fn(pathState));
}

export function onPath(fn) {
  listeners.add(fn);
  return () => { listeners.delete(fn); };
}
