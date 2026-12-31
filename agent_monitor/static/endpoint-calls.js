// The calls that touched a selected endpoint: the list of the endpoint's panel.  Which call touched what is the paths model's answer.
import * as M from "./model.js";
import { h, add, clock, GLYPH, stylesheet, onPath } from "./model.js";
import { callPaths, setPath } from "./paths-model.js";
import { callRequests, answers } from "./requests-model.js";

stylesheet(new URL("endpoint-calls.css", import.meta.url).href);

const FIRST = 20, OVER = ["done", "failed", "stopped"];
const opened = new Set();       // endpoints whose whole list was asked for

// The call that was opened from a list: {call, id: the endpoint's selection id, path}
export const origin = { call: null, id: null, path: "", points: [] };

// The model told of these points' paths only: what it then says of a call, it says of this endpoint
export function onlyPoints(model, points) {
  const on = new Set(points), mine = Object.fromEntries(Object.entries(model.surface?.path_points || {}).filter(([, p]) => on.has(p)));
  return { ...model, surface: { ...model.surface, path_points: mine } };
}

// The state the scene shows for an endpoint, and its word.  Mirrors readSurface and readAnswers of views/target.js, which does not export them.
// point: the endpoint's surface point (or its stand-in), mapped: its map endpoint, if it has one.
export function sceneState(model, point, mapped) {
  const map = model.map, ids = new Set([point.id, ...(mapped?.points || [])]), points = (model.surface?.points || []).filter(p => ids.has(p.id));
  const known = s => ["untested", "clean", "blocked", "vulnerable"].includes(s) ? s : "untested";
  let state = known((mapped || point).state);
  if (map) {
    const extras = map.extras || {}, off = new Set(extras.points || []), stray = new Set(extras.findings || []);
    const labels = [...map.endpoints.map(e => e.path || e.label), ...(model.surface?.points || []).filter(p => off.has(p.id)).map(p => p.label)];
    const mine = mapped ? mapped.path : point.label, lies = f => onPath(f.location, mine) > 0 && labels.every(l => onPath(f.location, l) <= onPath(f.location, mine));
    if (mapped && map.vulns.some(v => v.endpoint === mapped.id && v.state === "found") || (model.findings || []).some(f => stray.has(f.id) && lies(f))
      || points.some(p => p.state === "vulnerable" && off.has(p.id))) state = "vulnerable";
  }
  let word = state === "clean" ? "judged clean" : state;
  if (state !== "untested") return { state, word };
  const links = (model.surface?.links || []).filter(l => ids.has(l.point)), A = answers(model);
  if (!links.some(l => l.recorded !== false) && (links.length || points.some(p => p.inferred === true))) word = "touched, not judged";
  if (A.has && !mapped && A.discovered.includes(point.id)) word = "discovered";
  if (A.has && A.blocked.length) {
    // the endpoint a logged path is on: of the mapped ones the longest that matches
    const at = p => (map?.endpoints || []).map(e => [onPath(p, e.path || e.label), e.id]).filter(x => x[0]).sort((a, b) => b[0] - a[0])[0]?.[1];
    const only = new Set(A.blocked);
    let shut = false, open = false;
    A.byPath.forEach((s, p) => {
      if (!only.has(p) && !s.ok || !(s.on_map && map ? mapped && at(p) === mapped.id : !mapped && p === point.id)) return;
      if (s.ok) open = true; else shut = true;
    });
    if (shut && !open) word = "blocked by login";
  }
  return { state, word };
}

// The tool calls that touched any of the points, newest first.  Pure.
export function endpointCalls(model, points) {
  const on = new Set(points), all = model.surface?.path_points || {}, stopped = !!model.run?.status && model.run.status !== "running";
  const lines = new Map((model.tool_lines || []).map(l => [l.id, l]));
  // a request is this endpoint's when its path is on one of the points, or, when the path is on none, is a point's own name
  const names = new Set((model.surface?.points || []).filter(p => on.has(p.id)).map(p => p.label));
  const here = r => Object.hasOwn(all, r.path) ? on.has(all[r.path]) : names.has(r.path);
  return callPaths(onlyPoints(model, points)).filter(c => c.point != null).reverse().map(c => {
    const l = lines.get(c.id), over = l.status === "running" && (stopped || OVER.includes((model.agents || []).find(a => a.id === c.agent)?.status));
    const mine = callRequests(model, c.id).filter(here), first = mine[0];
    return { id: c.id, agent: c.agent, tool: c.tool, text: c.text, time: c.started || c.time, status: over ? "unfinished" : l.status,
      answer: !first ? "" : first.kind === "miss" ? "missed" : String(first.status ?? ""), more: first ? mine.length - 1 : 0, unlisted: l.requests_more || 0 };
  });
}

export const isOpened = key => opened.has(key);

// {label, kids} of the section.  links: the endpoint's recorded or inferred touches; who(agent, right): the agent's row;
// ep: {key, id, path} of the endpoint; redraw(): draw the panel again.
export function callSection(calls, links, who, ep, redraw) {
  const groups = new Map();
  calls.forEach(c => { if (!groups.has(c.agent)) groups.set(c.agent, []); groups.get(c.agent).push(c); });
  const bare = links.filter(l => !groups.has(l.agent)), agents = groups.size + new Set(bare.map(l => l.agent)).size;
  if (!agents) return { label: "calls", kids: [h("div", "note", "none yet")] };
  const kids = [];
  let left = opened.has(ep.key) ? Infinity : FIRST;
  for (const [agent, mine] of groups) {
    if (left <= 0) break;
    kids.push(who(agent, ""), ...mine.slice(0, left).map(c => callRow(c, ep)));
    left -= mine.length;
  }
  kids.push(...bare.map(l => { const row = who(l.agent, l.recorded ? `recorded ${clock(l.time)}` : "inferred from a tool call"); if (l.recorded) row.title = M.utc?.(l.time) ?? ""; return row; }));
  if (calls.length > FIRST && !opened.has(ep.key)) {
    const more = h("button", "ec-more", `show all ${calls.length}`);
    more.type = "button";
    more.dataset.key = "ec-more";
    more.onclick = () => { opened.add(ep.key); redraw(); };
    kids.push(more);
  }
  return { label: `calls · ${calls.length} by ${agents} agent${agents === 1 ? "" : "s"}`, kids };
}

function callRow(c, ep) {
  const at = h("span", "ec-time", clock(c.time));
  at.title = M.utc?.(c.time) ?? "";
  const b = add(h("button", "ec-call mono"), at, h("span", "ec-glyph ec-" + c.status, GLYPH[c.status] || "[--]"),
    h("span", "ec-tool", c.tool || "?"), h("span", "ec-text", (c.text || "").split("\n")[0]),
    c.answer ? h("span", "ec-answer" + (c.answer === "missed" ? " ec-missed" : ""), c.answer + (c.more > 0 ? ` +${c.more}` : "")) : null);
  b.type = "button";
  b.dataset.call = c.id;
  b.dataset.key = "ec-" + encodeURIComponent(c.id);
  b.title = `${c.tool || ""} ${c.text || ""}` + (c.unlisted ? `\n${c.unlisted} more requests of this call are not listed` : "");
  b.onclick = () => { Object.assign(origin, { call: c.id, id: ep.id, path: ep.path, points: ep.points }); setPath({ pinned: c.id }); };
  return b;
}
