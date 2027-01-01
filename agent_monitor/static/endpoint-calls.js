// The calls that touched a selected endpoint: the list of the endpoint's panel.  Which call touched what is the paths model's answer.
import * as M from "./model.js";
import { h, add, clock, GLYPH, stylesheet } from "./model.js";
import { callPaths, setPath } from "./paths-model.js";
import { callRequests } from "./requests-model.js";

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
      answer: !first ? "" : first.kind === "miss" ? "missed" : String(first.status ?? ""), more: first ? mine.length - 1 : 0, ambiguous: mine.some(r => r.ambiguous), guessed: mine.some(r => r.guessed), unlisted: l.requests_more || 0 };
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
  kids.push(...bare.map(l => { const row = who(l.agent, l.recorded ? `recorded ${clock(l.time)}` : "inferred from a tool call"); if (l.recorded) row.title = M.utc(l.time); return row; }));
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
  at.title = M.utc(c.time);
  const b = add(h("button", "ec-call mono"), at, h("span", "ec-glyph ec-" + c.status, GLYPH[c.status] || "[--]"),
    c.status === "unfinished" ? h("span", "ec-word", "unfinished") : null, h("span", "ec-tool", c.tool || "?"), h("span", "ec-text", (c.text || "").split("\n")[0]),
    c.ambiguous ? h("span", "ec-amb", "ambiguous") : null, c.guessed ? h("span", "ec-guess", "guessed") : null,
    c.answer ? h("span", "ec-answer" + (c.answer === "missed" ? " ec-missed" : ""), c.answer + (c.more > 0 ? ` +${c.more}` : "")) : null);
  b.type = "button";
  b.dataset.call = c.id;
  b.dataset.key = "ec-" + encodeURIComponent(c.id);
  b.title = `${c.tool || ""} ${String(c.text || "").slice(0, 300)}` + (c.unlisted ? `\n${c.unlisted} more requests of this call are not listed` : "");
  b.onclick = () => { Object.assign(origin, { call: c.id, id: ep.id, path: ep.path, points: ep.points }); setPath({ pinned: c.id }); };
  return b;
}
