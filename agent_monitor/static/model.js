// The front-end model (docs/contracts/agent-monitor-frontend.md), built from the stream routes and the plugin routes.
// Everything from a route is untrusted text: it only ever reaches the page through h(), which uses textContent.

export function h(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (tag === "button") e.type = "button";
  return e;
}
export function add(parent, ...kids) { parent.append(...kids.filter(Boolean)); return parent; }
export const kf = v => v == null ? "" : v >= 1e6 ? (v / 1e6).toFixed(2) + "M" : v >= 1000 ? (v / 1000).toFixed(1) + "k" : String(v);
// Times are kept and compared in UTC; they are printed in the viewer's zone, with utc() for a title and zone() for a head.
export const clock = t => { const d = new Date(t || NaN); return isNaN(d) ? "" : d.toTimeString().slice(0, 8); };
export const utc = t => { const d = new Date(t || NaN); return isNaN(d) ? "" : d.toISOString().slice(11, 19) + " UTC"; };
export const zone = (t = Date.now()) => (new Intl.DateTimeFormat(undefined, { timeZoneName: "short" }).formatToParts(new Date(t)).find(p => p.type === "timeZoneName")?.value || "UTC").replace(/^GMT/, "UTC");
export const GLYPH = { running: "[>]", waiting: "[..]", done: "[ok]", failed: "[!!]", stopped: "[--]", ok: "[ok]", error: "[!!]",
  unfinished: "[--]", todo: "[..]", active: "[>]", ended: "[ok]", interrupted: "[!!]" };
// A finding's level in words: the framework's own word when it gave one, on one line without control characters, else the level.
export function levelWord(f) {
  const own = [...(typeof f.raw === "string" ? f.raw.replace(/[\s\p{C}]+/gu, " ").trim() : "")];
  return own.length > 24 ? own.slice(0, 23).join("") + "…" : own.join("") || f.level || "note";
}
export const criticals = findings => { const n = findings.filter(f => f.level === "critical").length; return n ? ` · ${n} critical` : ""; };
export const firstLine = s => String(s || "").split("\n")[0];
// "3 s ago", for a time in ms or ISO; "" for no time
export function ago(t, now = Date.now()) {
  const s = Math.max(0, Math.round((now - (typeof t === "number" ? t : Date.parse(t || ""))) / 1000));
  return !(s >= 0) ? "" : s < 1 ? "just now" : s < 60 ? `${s} s ago` : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)} h ago` : `${Math.floor(s / 86400)} d ago`;
}

// A view's stylesheet.  `el` stays invisible until it is there, so a view never flashes unstyled; a lost reply is asked for again.
export function stylesheet(url, el) {
  const known = document.querySelector(`link[data-view-css="${url}"]`);
  if (known?.sheet) return Promise.resolve();
  if (el) el.style.visibility = "hidden";
  return new Promise(done => {
    const ask = n => {
      const link = h("link");
      link.rel = "stylesheet"; link.dataset.viewCss = url; link.href = url + (n ? "?try=" + n : "");
      link.onload = done;
      link.onerror = () => { link.remove(); n < 2 ? ask(n + 1) : done(); };
      document.head.append(link);
    };
    if (known) { known.addEventListener("load", done); known.addEventListener("error", done); } else ask(0);
  }).then(() => { if (el) el.style.visibility = ""; });
}

// The colour of each agent's branch: 0 for a root (the accent), 1 to 6 for the agents under it, handed down to their children.
export function branches(agents) {
  const by = new Map(agents.map(a => [a.id, a])), out = Object.create(null), kids = new Map();
  const roots = agents.filter(a => { if (a.parent == null || a.parent === a.id || !by.has(a.parent)) return true; kids.set(a.parent, [...kids.get(a.parent) || [], a.id]); return false; });
  let n = 0;
  const walk = (id, b, top) => { if (id in out) return; out[id] = b; for (const k of kids.get(id) || []) walk(k, top ? 1 + n++ % 6 : b, false); };
  roots.forEach(a => walk(a.id, 0, true));
  agents.forEach(a => walk(a.id, 0, true));       // a ring of parents
  return out;
}
export const branchVar = b => b ? `var(--am-branch-${b})` : "var(--am-accent)";

// How deep a breach goes, from the map's `reaches` or the plugin's `depth`, never guessed: {depth, of, steps} or null when nobody says.
// Depth 1 is the shell.  steps: [{n, id, label, state: "through" | "reached" | "no", assets, asset_ids}]; without a map id is null
export function breachDepth(m, point, mapped) {
  if ((mapped?.state || point?.state) !== "vulnerable") return null;
  const layers = m.map?.layers || [], assets = m.map?.assets || [], reach = mapped ? m.map.vulns.filter(v => v.endpoint === mapped.id && v.state === "found").flatMap(v => v.reaches || []) : [];
  const index = id => { const l = layers.findIndex(x => x.id === id); return l >= 0 ? l : layers.findIndex(x => x.id === assets.find(a => a.id === id)?.layer); };
  const given = Number.isInteger(point?.depth) && point.depth > 0 ? Math.min(point.depth, 6) : 0;
  const deep = reach.length ? Math.max(...reach.map(index)) + 1 : given;
  if (deep < 1) return null;
  const of = layers.length || Math.max(deep, ...m.surface.points.map(p => Number.isInteger(p.depth) ? Math.min(p.depth, 6) : 0));
  const hit = assets.filter(a => reach.includes(a.id));
  return { depth: deep, of, steps: Array.from({ length: of }, (_, i) => {
    const on = hit.filter(a => index(a.id) === i), own = on.map(a => a.label || a.id);
    return { n: i + 1, id: layers[i]?.id ?? null, asset_ids: on.map(a => a.id), label: layers[i]?.label || (i ? "layer " + (i + 1) : "shell"), state: i >= deep ? "no" : own.length ? "reached" : "through", assets: own };
  }) };
}

const CAPS = ["tree", "notes", "plan", "findings", "surface", "usage", "sequence"];
const STREAM_ONLY = { name: "stream", title: "stream", callers: [], capabilities: [], views: null, default_view: null, looks: [], error: null };
const KEEP_LINES = 400;    // tool lines held, as many as the server holds
const WAIT_MS = 7000;      // a lost reply is asked for again; the server itself says "busy" after 5 s

// The path in a text as its whole segments: no origin, query, anchor or :line.  A #/route keeps its "#".
function segments(text) {
  const word = String(text || "").replace(/[a-z][a-z0-9+.-]*:\/\/[^\/\s?#]*/gi, "").split(/[\s"'()<>]+/).find(w => w.includes("/")) || "";
  return word.replace(/\?[^#]*/, "").replace(/#(?!\/).*$/, "").replace(/(:\d+)+$|[.,;:!]+$/g, "").toLowerCase().split("/").filter(Boolean);
}
const isId = s => /^(\{.+\}|:.+|<.+>)$/.test(s);
// How well a finding's location lies on an endpoint: 0 is not at all, more is a longer path.  The app may be mounted one or two segments down.
export function onPath(location, path) {
  const same = String(path || "").trim();
  if (same && same === String(location || "").trim()) return 1000;
  return lies(segments(location), segments(path));
}
function lies(have, want) {
  for (let at = 0; want.length && at <= 2 && at + want.length <= have.length; at++)
    if (want.every((s, i) => s === have[at + i] || isId(s))) return want.length;
  return 0;
}

/* ---- the exploits of a run, their steps and their order (contract, "Card navigation") ---- */

// One generic line per common class, for a host without a map or a map without `learn` and `classes`.
const CLASS_LINES = [
  [/no-?sql|cwe-943/, "Input is read as part of a document database query, so a request can change what the query asks for."],
  [/sql|cwe-89\b/, "Input is read as part of a database query, so a request can change what the query asks for."],
  [/template-inj|ssti|cwe-1336/, "Input is run as part of a page template on the server."],
  [/command-inj|remote-code|code-exec|\brce\b|cwe-(78|94)\b/, "Input is run as a command or as code on the server."],
  [/xss|cross-site-scripting|cwe-79\b/, "Input comes back as script that runs in another visitor's browser."],
  [/csrf|cross-site-request|cwe-352/, "Another site can make a signed-in visitor's browser send this request."],
  [/ssrf|server-side-request|cwe-918/, "The server can be made to send requests to an address of the attacker's choice."],
  [/xxe|xml-external|cwe-611/, "An XML document can make the server open files or addresses it should not."],
  [/upload|cwe-434/, "The server keeps a file of a kind it should refuse."],
  [/traversal|inclusion|\blfi\b|\brfi\b|cwe-(22|98)\b/, "A file name in the request can point outside the folder it was meant for."],
  [/redirect|cwe-601/, "A link to this site can send a visitor on to any other site."],
  [/access-control|idor|bola|authori[sz]ation|cwe-(284|639|862)\b/, "The server does not check that this user may see or change this record."],
  [/jwt|session|cwe-(330|347)\b/, "The proof of who is signed in can be guessed or forged."],
  [/credential|password|brute|cwe-(307|521|798)\b/, "A password can be guessed, or was never changed from its default."],
  [/auth|2fa|cwe-287\b/, "The sign-in can be passed without the right proof."],
  [/crypto|cwe-327/, "The encryption is too weak to protect what it hides."],
  [/disclosure|exposure|cwe-200\b/, "The server shows something that was meant to stay inside."],
  [/captcha|cwe-804/, "The check that a person is there can be skipped."],
  [/logic|cwe-840/, "The steps are allowed in an order or with values the owner never meant."],
  [/validation|cwe-20\b/, "The server accepts a value it should refuse."],
];
const PART_LINES = {
  endpoint: "The way in: a request from outside arrives here.",
  vuln: "The weakness at this entrance.",
  evidence: "What came back that shows the weakness is real.",
  layer: "The breach goes through this layer.",
  asset: "The breach reaches this.",
  agent: "The agent that got in.",
  calls: "The requests the agent made, newest first.",
};
const slug = s => String(s || "").toLowerCase().replace(/[\s_]+/g, "-");
function learnLine(m, x, kind) {
  const v = x.vulns.find(v => v.learn) || x.vulns[0], own = v?.learn || {}, known = m.map?.classes || {}, cls = Object.hasOwn(known, v?.class || "") ? known[v.class] : {};
  if (kind === "vuln") return own.what || cls.what || CLASS_LINES.find(([re]) => re.test(slug(x.cls)) || re.test(slug(x.finding?.rule)))?.[1] || PART_LINES.vuln;
  if (kind === "evidence") return own.how || cls.how || PART_LINES.evidence;
  return ((kind === "layer" || kind === "asset") && own.reaches) || PART_LINES[kind];
}

const endpointKey = (e, p) => e ? e.point || e.id : p?.id;         // the id a view selects an endpoint by
const exploitsOf = new WeakMap();        // a published model never changes

// Every finding, and every breached endpoint that no finding speaks for, oldest first:
// {id, finding, mapped, point, points, vulns, cls, label, agent, time, layers, assets}
export function exploits(m) {
  if (exploitsOf.has(m)) return exploitsOf.get(m);
  const ends = (m.map?.endpoints || []).map(e => ({ e, path: segments(e.path) })), points = m.surface.points, vulns = m.map?.vulns || [], layers = m.map?.layers || [], assets = m.map?.assets || [];
  const pointEnd = new Map(ends.flatMap(({ e }) => (e.points || []).map(id => [id, e]))), labels = new Map(points.map(p => [String(p.label || "").trim(), p])), paths = points.map(p => ({ p, path: segments(p.label) }));
  const best = (rows, have) => rows.reduce((top, r) => { const n = have.length ? lies(have, r.path) : 0; return n > top[0] ? [n, r] : top; }, [0, null])[1];
  const index = id => { const l = layers.findIndex(x => x.id === id); return l >= 0 ? l : layers.findIndex(x => x.id === assets.find(a => a.id === id)?.layer); };
  const says = (v, text) => (v.match?.text_any || []).some(t => text.includes(t.toLowerCase()));
  const out = [], taken = new Set();
  const put = (id, finding, mapped, point, hit) => {
    const here = mapped ? points.filter(p => (mapped.points || []).includes(p.id)) : point ? [point] : [], ids = new Set(here.map(p => p.id)), links = m.surface.links.filter(l => ids.has(l.point));
    const seen = links.filter(l => l.time && (!finding?.agent || l.agent === finding.agent)).sort((a, b) => (b.recorded === true) - (a.recorded === true) || String(a.time).localeCompare(String(b.time)));
    const reach = hit.flatMap(v => v.reaches || []), given = Math.max(0, ...here.filter(p => p.state === "vulnerable" && Number.isInteger(p.depth)).map(p => p.depth - 1));
    const deep = Math.min(layers.length - 1, reach.length ? Math.max(...reach.map(index)) : given);
    out.push({ id, finding, mapped, point: point || here[0] || null, points: here, vulns: hit, cls: hit[0]?.class || finding?.rule || "",
      label: firstLine(hit[0]?.title || finding?.title || finding?.rule || mapped?.path || point?.short || point?.label || id), agent: finding?.agent || seen[0]?.agent || links[0]?.agent || null,
      time: finding?.time || seen[0]?.time || "", layers: layers.slice(0, deep + 1), assets: assets.filter(a => reach.includes(a.id)).sort((a, b) => reach.indexOf(a.id) - reach.indexOf(b.id)) });
  };
  for (const f of m.findings) {
    const text = `${f.title || ""} ${f.location || ""}`.toLowerCase(), rule = slug(f.rule), said = labels.get(String(f.location || "").trim());
    let have = segments(f.location), mapped = (said && pointEnd.get(said.id)) || best(ends, have)?.e || null;
    const point = said || best(paths, have)?.p || null;
    if (!mapped && point) mapped = pointEnd.get(point.id) || null;
    if (!mapped && !point && !have.length) mapped = best(ends, segments(f.title))?.e || null;
    const open = vulns.filter(v => v.state === "found" && (!mapped || v.endpoint === mapped.id));
    let hit = open.filter(v => says(v, text));
    if (!mapped && (hit.length !== 1 || have.length)) hit = [];
    if (mapped && !hit.length) { const by = open.filter(v => rule && ((v.match?.rule_any || []).some(r => slug(r) === rule) || slug(v.class) === rule)), one = by.find(v => !taken.has(v.id)) || by[0]; hit = one ? [one] : []; }
    if (!mapped && hit.length) mapped = ends.find(({ e }) => e.id === hit[0].endpoint)?.e || null;
    hit.forEach(v => taken.add(v.id));
    put("f:" + f.id, f, mapped, mapped && point && pointEnd.get(point.id) !== mapped ? null : point, hit);
  }
  const told = new Set(out.flatMap(x => x.points.map(p => p.id))), done = new Set();
  for (const p of points.filter(p => p.state === "vulnerable")) {
    const mapped = pointEnd.get(p.id) || null, id = mapped ? "e:" + mapped.id : "p:" + p.id;
    if (done.has(id)) continue;
    done.add(id);
    const left = mapped ? vulns.filter(v => v.endpoint === mapped.id && v.state === "found" && !taken.has(v.id)) : [];
    if (left.length || !told.has(p.id)) put(id, null, mapped, p, left);
  }
  const when = x => Date.parse(x.time) || Infinity;          // what has no time comes last, as listed
  out.forEach((x, i) => { x.n = i; });
  out.sort((a, b) => { const s = when(a), t = when(b); return s < t ? -1 : s > t ? 1 : a.n - b.n; });
  exploitsOf.set(m, out);
  return out;
}

function stepsOf(m, x) {
  const out = [], end = endpointKey(x.mapped, x.point), agent = m.agents.find(a => a.id === x.agent);
  const put = (id, kind, label, sel, focus) => out.push({ id, label: firstLine(label), kind, select: { ...sel, via: x.id, step: id }, focus, learn: learnLine(m, x, kind) });
  const at = end != null ? { kind: "endpoint", id: end } : null, own = x.finding ? { kind: "finding", id: x.finding.id } : at;
  if (at) put("endpoint", "endpoint", x.mapped?.path || x.point.short || x.point.label || end, at, at);
  if (x.finding || x.vulns.length) put("vuln", "vuln", [x.label, x.cls].filter((s, i, all) => s && all.indexOf(s) === i).join(" · "), own, { kind: "vuln", id: x.vulns[0]?.id ?? x.finding.id });
  if (at && x.points.some(p => p.id === end && p.evidence)) put("evidence", "evidence", "what the agent saw", at, { kind: "evidence", id: end });
  x.layers.forEach(l => {
    put("layer:" + l.id, "layer", l.label || l.id, { kind: "layer", id: l.id }, { kind: "layer", id: l.id });
    for (const a of x.assets.filter(a => a.layer === l.id)) put("asset:" + a.id, "asset", a.label || a.id, { kind: "asset", id: a.id }, { kind: "asset", id: a.id });
  });
  if (agent) {
    put("agent", "agent", agent.name || agent.id, { kind: "agent", id: agent.id }, { kind: "agent", id: agent.id });
    if (m.conversations.some(c => c.agent === agent.id && c.calls.length)) put("calls", "calls", "what it sent", { kind: "agent", id: agent.id }, { kind: "calls", id: agent.id });
  }
  return out;
}

// The exploits a selection is part of.
export function exploitsAt(m, sel) {
  const all = exploits(m), id = sel?.id;
  if (sel?.kind === "finding") return all.filter(x => x.finding?.id === id);
  if (sel?.kind === "endpoint") return all.filter(x => x.mapped?.id === id || x.points.some(p => p.id === id));
  if (sel?.kind === "asset") return all.filter(x => x.assets.some(a => a.id === id));
  if (sel?.kind === "layer") return all.filter(x => x.layers.some(l => l.id === id));
  if (sel?.kind === "agent") return all.filter(x => x.agent === id);
  return [];
}
const current = (m, sel) => { const here = exploitsAt(m, sel); return here.find(x => x.id === sel.via) || here[0] || null; };

// The way through one exploit, [{id, label, kind, select, focus, learn}]: the one the selection came by (`via`), else the first it
// is part of.  A selection with no exploit behind it is a list of one.
export function steps(m, sel) {
  if (!sel?.kind) return [];
  const x = current(m, sel);
  return x ? stepsOf(m, x) : [{ id: sel.kind, label: String(sel.id), kind: sel.kind, select: { kind: sel.kind, id: sel.id }, focus: { kind: sel.kind, id: sel.id }, learn: "" }];
}
// Which of the steps the selection stands on.
export function stepAt(list, sel) {
  const same = s => s.select.kind === sel?.kind && (sel.kind === "endpoint" || s.select.id === sel.id), i = list.findIndex(s => s.id === sel?.step && same(s));
  return i >= 0 ? i : Math.max(0, list.findIndex(same));
}

// The exploits next to this one: {ids, at, text: "2 of 4", label, scope, prev, next}.  prev and next are selections, or null at an end.
// The card of an asset, a layer or an agent stays and moves over its own exploits; the others move over the whole run.
export function sequence(m, sel) {
  const x = sel?.kind ? current(m, sel) : null;
  if (!x) return { ids: [], at: -1, text: "", label: "", scope: "", prev: null, next: null };
  const stays = ["asset", "layer", "agent"].includes(sel.kind), all = stays ? exploitsAt(m, sel) : exploits(m), at = all.indexOf(x), now = stepsOf(m, x), step = now[stepAt(now, sel)];
  const go = y => { if (!y) return null; const list = stepsOf(m, y), s = list.find(s => s.id === step?.id) || list.find(s => stays && s.select.kind === sel.kind && s.select.id === sel.id) || list[0]; return s ? { ...s.select, focus: s.focus } : null; };
  return { ids: all.map(y => y.id), at, text: `${at + 1} of ${all.length}`, label: x.label, scope: { asset: "reaching this", layer: "in this layer", agent: "by this agent" }[sel.kind] || "", prev: go(all[at - 1]), next: go(all[at + 1]) };
}

// A tool call's arguments on one line: "command: curl -s, timeout: 30".
function argText(v) {
  if (typeof v === "string") try { v = JSON.parse(v); } catch (e) { /* plain text */ }
  const flat = x => x && typeof x === "object" ? JSON.stringify(x) : String(x ?? "");
  const text = v && typeof v === "object" && !Array.isArray(v) ? Object.entries(v).map(([k, x]) => k + ": " + flat(x)).join(", ") : flat(v);
  return text.replace(/\s+/g, " ").slice(0, 200);
}

// "4m 12s", for a whole number of seconds
const lasting = s => s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${Math.floor(s / 3600)}h ${Math.floor(s / 60) % 60}m`;
export const lostLine = lost => lost.age == null ? "" : `last line ${lasting(lost.age)} ago`;

// An instant in ms; a time without an offset is UTC
const instant = t => Date.parse(/T[\d:.]+$/.test(t || "") ? t + "Z" : t || "");
// Whose traffic a conversation is, for the run shown (contract): "count", "other" (left out) or "unmatched" (left out, and counted)
function whose(c, plugin, run) {
  if (c.plugin !== plugin) return "other";
  if (c.run) return c.run.plugin === plugin && c.run.id === run.id ? "count" : "other";
  const first = instant(c.first_start), last = instant(c.last_start), from = Math.floor(instant(run.started) / 1000) * 1000;
  const to = run.status === "running" ? Infinity : Math.ceil(instant(run.ended) / 1000) * 1000;
  return first >= from && last <= to ? "count" : "unmatched";        // a time that is missing is NaN: neither holds
}

class Busy extends Error {}

async function getJSON(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(WAIT_MS) });
  if (r.status === 404) return null;
  if (r.status === 503) throw new Busy(url);
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}

// `dress` gives the plugin's hooks their turn on each new model, before anyone sees it.
export function createModel(onChange, dress = m => m) {
  const convs = new Map(), calls = new Map(), lines = new Map(), details = Object.create(null), wanted = new Set();
  let seq = 0, contact = 0, plugins = [], pluginName = null, shown = STREAM_ONLY, runs = [], runId = null, data = {}, mapData = null, info = null, selection = null;
  let stream = null, dropped = 0, noteBase = null, seen = null, noteRun = null, sse = false, source = null, stopped = false, last = "", timer = 0, ticks = 0, hasPluginRoutes = true, pluginBusy = false, turn = 0, settled = false;
  const api = { model: null, plugins: () => plugins, runs: () => runs };

  async function loadStream() {
    const s = await getJSON("/api/state?after=" + seq);
    if (!s) return;
    if (s.reset) { convs.clear(); calls.clear(); lines.clear(); }
    const gone = new Set(s.removed_conversations), again = new Set((s.calls || []).map(c => c.span_id));
    for (const [id, l] of lines) if (gone.has(l.conversation) || again.has(l.span_id)) lines.delete(id);       // contract, "Tool lines"
    for (const id of s.removed_conversations || []) {
      convs.delete(id); delete details[id]; wanted.delete(id);
      for (const [span, c] of calls) if (c.conversation === id) calls.delete(span);
    }
    for (const span of s.removed_calls || []) calls.delete(span);
    for (const c of s.conversations || []) convs.set(c.id, c);
    for (const c of s.calls || []) calls.set(c.span_id, c);
    for (const l of s.tool_lines || []) lines.set(l.id, l);
    for (const id of lines.keys()) { if (lines.size <= KEEP_LINES) break; lines.delete(id); }
    seq = s.seq;
    stream = s.stream || null;
    dropped = s.conversations_dropped || 0;
    contact = Date.now();
  }

  async function loadPlugin() {
    if (!hasPluginRoutes) return;
    const p = await getJSON("/api/plugins");
    if (p === null) { hasPluginRoutes = false; return; }
    const mine = turn, usable = p.plugins.filter(x => !x.error), asked = {};
    const runsOf = async name => asked[name] ||= (await getJSON("/api/runs?plugin=" + encodeURIComponent(name)))?.runs || [];
    let plug = usable.find(x => x.name === pluginName);
    if (!plug) {            // none chosen: one with a running run, else the one shown, else one with any run, else the stream
      const withRuns = usable.filter(x => x.capabilities.length);
      for (const x of withRuns) try { await runsOf(x.name); } catch (e) { if (!(e instanceof Busy) || withRuns.length === 1) throw e; }
      const has = test => withRuns.find(x => asked[x.name]?.some(test));
      plug = has(r => runId ? r.id === runId : r.status === "running") || withRuns.find(x => x.name === shown.name) || has(() => true) || STREAM_ONLY;
      plug = usable.find(x => x.name === plug.name) || plug;
    }
    const listed = await runsOf(plug.name), run = pickRun(listed, plug.name), q = encodeURIComponent(plug.name), next = {};
    let map = null;
    if (run) {
      for (const cap of CAPS.filter(c => plug.capabilities.includes(c))) next[cap] = await getJSON(`/api/run/${q}/${encodeURIComponent(run.id)}/${cap}`);
      map = await getJSON(`/api/map?plugin=${q}&run=${encodeURIComponent(run.id)}`);
    }
    if (mine !== turn) return;          // another run or plugin was chosen meanwhile
    plugins = p.plugins; shown = plug; runs = listed; data = next; mapData = map;
    const key = run && plug.name + "/" + run.id;
    if (key !== noteRun) { noteRun = key; noteBase = seen = null; }
  }

  // the one chosen, else a running one, else the one shown last, which has ended
  const pickRun = (from, plugin) => from.find(r => r.id === runId) || (runId ? null : from.find(r => r.status === "running") || from.find(r => plugin + "/" + r.id === noteRun) || null);

  async function loadDetails() {
    const newest = [...convs.values()].sort((a, b) => b.seq - a.seq).slice(0, 12).map(c => c.id);
    const keep = new Set([...wanted, ...newest]);
    for (const id of Object.keys(details)) if (!convs.has(id)) delete details[id]; else if (!keep.has(id)) details[id].data = null;     // its args stay
    for (const id of keep) {
      const c = convs.get(id);
      if (!c || (details[id]?.data && details[id].seq === c.seq)) continue;
      const d = await getJSON("/api/conversation/" + encodeURIComponent(id));
      if (d) details[id] = { seq: c.seq, data: d, args: new Map(d.calls.map(x => [x.span_id,
        argText((x.output || []).flatMap(o => o.parts || []).find(p => p.type === "tool_call")?.arguments)])) };
    }
  }

  function build() {
    const plug = shown, run = pickRun(runs, plug.name), caps = plug.capabilities;
    const byConv = new Map([...convs.keys()].map(id => [id, []]));
    for (const x of calls.values()) byConv.get(x.conversation)?.push(x);
    const all = [...convs.values()].map(c => {
      const own = byConv.get(c.id).sort((a, b) => String(a.start_time).localeCompare(String(b.start_time)));
      return { id: c.id, agent: caps.includes("tree") ? c.agent || null : c.id, plugin: c.plugin, caller: c.caller || "", lane: c.lane || "", model: c.model || "",
        state: c.running ? "running" : "idle", earlier_missing: !!c.earlier_missing, messages: c.messages, dropped: c.calls_dropped || 0, returned: !!c.returned,
        // over all its calls, those no longer held too
        errors: c.total_errors ?? c.errors ?? 0, tokens_in: c.total_input_tokens ?? own.reduce((n, x) => n + (x.input_tokens || 0), 0),
        tokens_out: c.total_output_tokens ?? own.reduce((n, x) => n + (x.output_tokens || 0), 0), cached: c.total_cache_read_tokens ?? own.reduce((n, x) => n + (x.cache_read_tokens || 0), 0),
        run: c.run || null, first_start: c.first_start, last_start: c.last_start,
        calls: own.map(x => ({ span: x.span_id, state: x.status === "started" ? "running" : x.status, start: x.start_time, end: x.end_time,
          duration_ms: x.duration_ms, tokens_in: x.input_tokens, tokens_out: x.output_tokens, cached: x.cache_read_tokens, ttft_ms: x.ttft_ms,
          lane: x.lane || "", model: x.model, base: x.messages_base, error_type: x.error_type, error_message: x.error_message,
          system_hash: x.system_hash, tools_hash: x.tools_hash,
          tool_names: x.tool_names, tools_more: Math.max(0, (x.tool_names?.length || 0) - 1),
          tool_time: x.end_time || x.start_time,        // when its tools were asked for
          tool_args: details[c.id]?.args.get(x.span_id) || "" })) };
    });
    // what is not the run's is left out of everything below: calls, tokens, events, tool lines and the transcript
    let unmatched = 0;
    const conversations = !run || !caps.includes("tree") ? all : all.filter(c => { const w = whose(c, plug.name, run); if (w === "unmatched") unmatched++; return w === "count"; });
    // without the tree capability: one node per conversation, flat
    const agents = caps.includes("tree") ? data.tree?.agents || [] : conversations.map(c => ({ id: c.id, parent: null,
      name: c.caller || c.id, status: c.state === "running" ? "running" : "waiting", task: "", skills: [], pending: 0, error: null }));
    const figures = Object.create(null);     // an id may be "constructor"
    for (const a of agents) figures[a.id] = { calls: 0, tokens_in: 0, tokens_out: 0, errors: 0, in_flight: 0, last_tool: null, last_lane: null, last_time: null };
    // the lines of the plugin and run shown.  A run is given out only once its agents and the stream's lines are here, so that no view takes its history for news
    const own = new Map(conversations.filter(c => (!caps.includes("tree") || c.plugin === plug.name)).map(c => [c.id, c]));
    const ready = !!run && contact > 0 && (!hasPluginRoutes || noteRun === plug.name + "/" + run.id);
    const tool_lines = run && !ready ? [] : [...lines.values()].filter(l => own.has(l.conversation)).map(l => ({ ...l, agent: own.get(l.conversation).agent }));
    const events = [];
    let lastEvent = "", inFlight = 0, held = 0;
    const summed = { requests: 0, input_tokens: 0, output_tokens: 0, cached_tokens: 0 };
    for (const c of conversations) {
      const f = figures[c.agent];
      if (caps.includes("tree") && c.plugin !== plug.name) continue;       // not this plugin's traffic
      summed.requests += c.dropped + c.calls.length;
      summed.input_tokens += c.tokens_in; summed.output_tokens += c.tokens_out; summed.cached_tokens += c.cached;
      if (f) { f.calls += c.dropped; f.tokens_in += c.tokens_in; f.tokens_out += c.tokens_out; f.errors += c.errors; }
      held += c.calls.length;
      for (const k of c.calls) {
        if (k.state === "running") inFlight++;
        const time = k.tool_time || "", more = k.tools_more ? ` +${k.tools_more}` : "", who = agents.find(a => a.id === c.agent)?.name || c.caller || c.id;
        const what = k.state === "error" ? k.error_type || "error" : (k.tool_names[0] && `${k.tool_names[0]}${more} ${k.tool_args}`.trim().slice(0, 90)) || (k.state === "running" ? "call started" : "call finished");
        events.push({ time: k.tool_names[0] ? time : k.start || time, level: k.state === "error" ? "error" : "note", state: k.state, agent: c.agent, who, what, lane: k.lane, text: who + ": " + what, ...(k.state === "ok" && k.tool_names[0] && { returned: true }) });
        if (time > lastEvent) lastEvent = time;
        if (!f) continue;
        f.calls++;
        if (k.state === "running") f.in_flight++;
        if (!f.last_time || time >= f.last_time) { f.last_time = time; f.last_lane = k.lane; if (k.tool_names[0]) f.last_tool = { name: k.tool_names[0], args: k.tool_args, more: k.tools_more }; }
      }
    }
    const findings = data.findings || [];
    // a framework that keeps no time of a finding: the moment this page first saw it, for those that came while it watched
    if (data.findings) { const at = seen ? new Date().toISOString() : ""; seen ||= new Map(); for (const x of findings) if (!seen.has(x.id)) seen.set(x.id, at); }
    for (const x of findings.map(f => ({ ...f, time: f.time || seen?.get(f.id) }))) if (x.time) events.push({ time: x.time, level: x.level, state: "finding", agent: x.agent, who: x.rule || x.title || x.id, what: x.location || "", text: "finding " + (x.rule || x.title || x.id) + " " + (x.location || "") });
    events.sort((a, b) => b.time.localeCompare(a.time));
    const rawNotes = data.notes || [];
    if (data.notes && !noteBase) noteBase = new Map(rawNotes.map(n => [n.id, JSON.stringify([n.title, n.text])]));
    const notes = rawNotes.map(n => ({ ...n, changed: !!noteBase && noteBase.get(n.id) !== JSON.stringify([n.title, n.text]) }));
    const lost = stream && (stream.state !== "ok" || stream.readable === false || (stream.last_line_age_s > 120 && run?.status === "running")) ? { age: stream.last_line_age_s ?? null } : null;
    return dress({ lost, bad_lines: stream?.bad_lines || 0, unmatched, conversations_dropped: dropped, run: ready ? run : null, plugin: { name: plug.name, title: plug.title || plug.name, capabilities: caps, callers: plug.callers, views: plug.views || null, default_view: plug.default_view || null, looks: plug.looks || [] },
      branch: branches(agents), sequence: { steps: data.sequence?.steps || [], current: data.sequence?.current ?? null }, event_count: events.length, in_flight: inFlight, call_count: held, calls_total: summed.requests, last_event: lastEvent || null, contacted: contact > 0, settled,
      agents, figures, flags: data.tree?.flags || [], conversations, tool_lines, notes,
      plan: { todos: data.plan?.todos || [], extras: data.plan?.extras || [] }, findings,
      surface: { points: data.surface?.points || [], links: data.surface?.links || [], touches_dropped: data.surface?.touches_dropped || 0, path_points: data.surface?.path_points || {},
        ...(data.surface?.path_status && { path_status: data.surface.path_status }), ...(data.surface?.run_requests && { run_requests: data.surface.run_requests }) },
      map: mapData, usage: Object.keys(data.usage || {}).length ? data.usage : summed, events: events.slice(0, 50), selection,
      live: Date.now() - contact < 10000, busy: pluginBusy, seq, info, details: Object.assign(Object.create(null), Object.fromEntries(Object.entries(details).filter(([, v]) => v.data).map(([k, v]) => [k, v.data]))),
      runs, plugins });
  }

  function publish(force) {
    const m = build();
    const sig = JSON.stringify({ ...m, details: Object.values(details).map(d => [d.data?.conversation?.id, d.seq]) });
    if (!force && sig === last) return;
    last = sig; api.model = m; onChange(m);
  }

  // Two loops, so that a plugin whose folder is slow holds up nothing else.  What fails is asked again at the next tick.
  function loop(...steps) {
    let busy = false, again = false;
    return async function run() {
      if (busy) { again = true; return; }
      busy = true;
      for (const step of steps) {
        try { await step(); } catch (e) { /* the last data stays; `live` shows a server that stays away */ }
        if (stopped) return;
        try { publish(); } catch (e) { console.warn(e); }       // the loop must outlive it
      }
      busy = false;
      if (again) { again = false; setTimeout(run, 200); }
    };
  }
  const refresh = loop(loadStream, loadDetails, async () => { info ||= await getJSON("/api/info"); });
  const refreshPlugin = loop(async () => {
    try { await loadPlugin(); pluginBusy = false; } catch (e) { pluginBusy = pluginBusy || e instanceof Busy; throw e; }
  });

  function connect() {
    source = new EventSource("/api/events");     // the browser sends Last-Event-ID itself when it reconnects
    source.onopen = () => { sse = true; refresh(); };
    source.onmessage = e => {
      if (JSON.parse(e.data).type === "run") refreshPlugin(); else refresh();
    };
    source.addEventListener("reset", () => { seq = 0; refresh(); });
    source.onerror = () => {
      sse = false;
      if (source.readyState === EventSource.CLOSED && !stopped) setTimeout(connect, 10000);
    };
  }

  api.start = async () => {
    connect();
    const first = Promise.all([refresh(), refreshPlugin()]).then(() => { settled = true; });
    await Promise.race([first, new Promise(r => setTimeout(r, 2500))]);         // the page is not shown half-loaded, nor held up long
    settled = true;
    publish(true);
    // plugin data every 2 s; the stream too when events are down, and every 4 s as a sign of life
    timer = setInterval(() => { ticks++; if (hasPluginRoutes) refreshPlugin(); if (!sse || ticks % 2 === 0) refresh(); else publish(); }, 2000);
  };
  const reload = () => { turn++; data = {}; mapData = selection = null; noteBase = noteRun = seen = null; publish(true); refreshPlugin(); };
  api.setRun = id => { if (id !== runId) { runId = id; reload(); } };
  api.runId = () => runId;
  api.again = () => publish();
  api.setPlugin = name => { if (name !== pluginName) { pluginName = name; runId = null; runs = []; shown = plugins.find(p => p.name === name && !p.error) || STREAM_ONLY; reload(); } };
  api.select = sel => { selection = sel && sel.kind ? { kind: sel.kind, id: sel.id, focus: sel.focus || { kind: sel.kind, id: sel.id }, ...(sel.via && { via: sel.via }), ...(sel.step && { step: sel.step }) } : null; publish(); };
  api.loadConversation = id => { if (!wanted.has(id)) { wanted.add(id); refresh(); } };
  api.destroy = () => { stopped = true; clearInterval(timer); source?.close(); };
  return api;
}
