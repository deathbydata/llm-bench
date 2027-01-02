// The shell: header, view switch, drawer and URL hash.  Views are loaded on demand; one that fails leaves the others working.
import { createModel, h, add, kf, clock, utc, zone, ago, lostLine, GLYPH, onPath, branchVar, breachDepth, steps, stepAt, sequence, exploitsAt, levelWord } from "./model.js";
import { nav, navKeys } from "./nav.js";
import { createLook, drawEmblem } from "./look.js";
import { callCard } from "./callcard.js";
import { callSection, endpointCalls, isOpened } from "./endpoint-calls.js";
import { sceneState } from "./surface-model.js";
import { reveal } from "./views/transcript.js";
import { pathState, setPath, onPath as onPathState } from "./paths-model.js";

const VIEWS = { graph: "Graph", target: "Target", panels: "Panels", feed: "Feed" };
const $ = id => document.getElementById(id);
let view = null, choice = null, mounted = null, mounting = 0, menu = null, headSig = "", drawerSig = "", railSig = "";       // choice: the view the user asked for, over the plugin's own
const start = new URLSearchParams(location.hash.slice(1));
if (Object.hasOwn(VIEWS, start.get("view"))) choice = start.get("view");

const look = createLook(() => store.again());
const store = createModel(() => render(), look.dress);

// The views of the plugin shown; the feed always works.
const viewsOf = m => { const v = m.plugin.views; return Object.keys(VIEWS).filter(id => !v || v.includes(id) || id === "feed"); };
function viewFor(m) {
  const all = viewsOf(m);
  if (all.includes(choice)) return choice;
  return all.includes(m.plugin.default_view) ? m.plugin.default_view : all.includes("panels") ? "panels" : all[0];
}

function writeHash() {
  const p = new URLSearchParams(choice ? { view: choice } : {}), s = store.model?.selection;
  if (store.runId()) p.set("run", store.runId());
  if (start.get("plugin")) p.set("plugin", start.get("plugin"));
  if (s) p.set("sel", s.kind + ":" + s.id);
  history.replaceState(null, "", "#" + p);
}

let trail = null, turned = "";       // the exploit the open card is on: a selection made elsewhere stays on it when it can; the selection shown last
// The card of a pinned call stands in the drawer's place.  To choose something else lets the call go, so that its own card shows.
const call = callCard($("main"), { endpoint: id => go({ kind: "endpoint", id }), history: (agent, id) => inHistory(agent, id) }), callBox = $("main").lastElementChild;
onPathState(() => { if (store.model?.settled) drawer(); });
const choose = s => { if (s?.kind && pathState.pinned != null) setPath({ follow: true }); store.select(s); };
const go = s => { choose(s?.kind && !s.via && trail ? { ...s, via: trail } : s); writeHash(); };

// the agent's own history with the call marked in it; only the Target and Graph views carry a transcript
function inHistory(agent, id) {
  go({ kind: "agent", id: agent });       // lets the pin go, and narrows the transcript to the agent
  if (view !== "target" && view !== "graph") { choice = viewsOf(store.model).find(v => v === "target" || v === "graph") || choice; show(viewFor(store.model)); writeHash(); }
  setPath({ agents: [], targetOnly: false, transcript: "open", pinned: id });
  reveal();
}

const api = id => ({
  select: go,
  openFeed: agent => { choose({ kind: "agent", id: agent }); choice = "feed"; show("feed"); },
  panel: pid => look.panel(pid, store.model),
  loadConversation: cid => store.loadConversation(cid),
  pref: (key, value) => {
    const run = store.model?.run?.id ?? store.runId(), k = run ? `am.${id}.${run}.${key}` : `am.${id}.${key}`;
    try {
      if (value !== undefined) localStorage.setItem(k, JSON.stringify(value));
      return JSON.parse(localStorage.getItem(k) ?? "null");
    } catch (e) { return null; }
  },
});

function notice(root, id, e) {
  root.replaceChildren(h("div", "panel empty warn", `[!!] the ${VIEWS[id]} view did not load: reload the page to try again. The other views still work.`));
  console.warn(id, e);
}

// A reply can be lost or hang on the loopback: the file is asked for again under another address, three times in all.
async function load(id, turn) {
  for (let n = 0; ; n++) {
    try {
      return await Promise.race([import(`./views/${id}.js${n ? "?try=" + n : ""}`), new Promise((_, no) => setTimeout(no, 6000, new Error("no reply")))]);
    } catch (e) { if (n === 2 || turn !== mounting) throw e; }
  }
}

async function show(id) {
  const turn = ++mounting;
  view = id; writeHash(); header(true);
  const root = h("div", "view");
  root.id = "view-" + id;
  const swap = () => {
    try { mounted?.handle?.destroy(); } catch (e) { console.warn(e); }
    mounted = null;
    $("view").replaceChildren(root);
  };
  let mod;
  try { mod = await load(id, turn); } catch (e) { if (turn === mounting) { swap(); notice(root, id, e); } return; }
  if (turn !== mounting) return;
  swap();           // the last view stays until this one is here, so a switch shows no empty page
  try {
    mounted = { id, root, handle: mod.mount(root, api(id)) };
    if (store.model) mounted.handle.update(store.model);
  } catch (e) {
    if (turn === mounting) notice(root, id, e);
  }
}

function elapsed(run) {
  const s = Math.floor(((run.ended ? Date.parse(run.ended) : Date.now()) - Date.parse(run.started)) / 1000);
  if (!(s >= 0)) return "";
  return s >= 3600 ? `${Math.floor(s / 3600)}h ${String(Math.floor(s / 60) % 60).padStart(2, "0")}m` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
}

const idle = m => !m.run && !m.conversations.some(c => c.state === "running") && (m.runs.length > 0 || m.conversations.length === 0);

function runList(m) {
  const box = h("div", "panel runs");
  add(box, add(h("div", "khead"), h("span", "lab", "runs"), h("span", "note", "newest first")));
  for (const r of m.runs) {
    const b = add(h("button", "runrow"), h("span", "g st-" + r.status, GLYPH[r.status] || "[--]"), h("span", "one grow", r.name || r.id),
      h("span", "note", `${r.status} · ${r.ended ? "ended " : "started "}${String(r.ended || r.started || "").slice(0, 16).replace("T", " ")}`),
      h("span", m.run?.id === r.id ? "tag accent" : "tag", m.run?.id === r.id ? "current" : "open"));
    b.dataset.run = r.id;
    b.onclick = () => { menu = null; store.setRun(r.id); writeHash(); header(true); };
    box.append(b);
  }
  return box;
}

function busyNote() {
  const b = h("span", "note", "[..] plugin busy, showing the last data");
  b.id = "busy";
  return b;
}

// What of the plugin's own look was left out: one note, however much it is.
function lookNote(m) {
  if (!m.look_notes.length) return null;
  const b = h("span", "note warn", `[--] ${m.plugin.name}: ${m.look_notes[0]}${m.look_notes.length > 1 ? ` (+${m.look_notes.length - 1} more)` : ""}`);
  b.id = "looknote"; b.title = m.look_notes.join("\n"); b.setAttribute("role", "status");
  return b;
}

const lastText = m => !m.contacted ? "connecting" : !m.live ? "not answering" : m.lost ? lostLine(m.lost) : m.last_event ? "last event " + ago(m.last_event) : "no events yet";
function lastEvent() {
  const el = $("lastevent"), m = store.model;
  if (el && m && el.textContent !== lastText(m)) el.textContent = lastText(m);
}

function header(force) {
  const m = store.model;
  if (!m || !m.settled) return;
  const sig = JSON.stringify([view, menu, m.run, m.runs, m.plugin, m.plugins, m.usage, m.flags, m.live, m.contacted, m.busy, m.emblem, m.look_notes, idle(m), !!m.lost, m.bad_lines]);
  const el = $("elapsed");
  if (el && m.run) el.textContent = elapsed(m.run);
  lastEvent();
  if (!force && sig === headSig) return;
  headSig = sig;
  const held = document.activeElement?.closest?.("#head [data-key]")?.dataset.key;
  const top = h("div", "topbar");
  const plug = add(h("div", "menu"), add(h("button", "tag plug"), m.emblem && drawEmblem(m.emblem, 18), h("span", "", "plugin: "), h("b", "", m.plugin.name), m.plugins.length > 1 ? h("span", "", " ▾") : null));
  plug.firstChild.id = plug.firstChild.dataset.key = "plugin";
  plug.firstChild.onclick = () => { menu = menu === "plugin" ? null : "plugin"; header(true); };
  if (menu === "plugin" && m.plugins.length) {
    const box = add(h("div", "panel drop"), add(h("div", "khead"), h("span", "lab", "monitor plugins")));
    for (const p of m.plugins) {
      const b = h("button", "runrow", p.error ? `[!!] ${p.name}  not loaded: ${p.error}` : (p.name === m.plugin.name ? "[ok] " : "[..] ") + p.name + "  " + p.title);
      b.disabled = !!p.error;
      b.dataset.pick = p.name;
      b.onclick = () => { menu = null; start.set("plugin", p.name); store.setPlugin(p.name); writeHash(); };
      box.append(b);
    }
    plug.append(box);
  }
  const nav = h("nav", "views");
  nav.setAttribute("aria-label", "view");
  for (const id of viewsOf(m)) {
    const b = h("button", "", VIEWS[id]);
    b.dataset.view = id; b.dataset.key = "view-" + id;
    if (id === view) b.setAttribute("aria-current", "page");
    b.onclick = () => { choice = id; if (id !== view) show(id); else writeHash(); };
    nav.append(b);
  }
  const lost = m.live && !!m.lost;
  const live = add(h("span", "note live " + (lost ? "lost" : m.live ? "on" : "off")), h("span", "dot"), h("span", "", "stream "), h("b", "", lost ? "lost" : m.live ? "live" : m.contacted ? "stale" : "…"), h("span", "", " · "));
  if (m.bad_lines) live.title = `${m.bad_lines} bad line${m.bad_lines === 1 ? "" : "s"} skipped`;
  $("head").classList.toggle("lost", lost);
  live.id = "live";
  const lastBox = h("span", "", lastText(m));
  lastBox.id = "lastevent";
  live.append(lastBox);
  add(top, h("span", "lab", "agent live monitor"), plug, nav, h("span", "grow"), lookNote(m), m.busy ? busyNote() : null, live);
  if (m.runs.length) {
    const pick = add(h("div", "menu right"), h("button", "chip", `run: ${m.run ? m.run.name || m.run.id : "none"} ▾`));
    pick.firstChild.id = pick.firstChild.dataset.key = "runpick";
    pick.firstChild.onclick = () => { menu = menu === "run" ? null : "run"; header(true); };
    if (menu === "run") pick.append(add(h("div", "drop"), runList(m)));
    top.append(pick);
  }
  const title = h("div", "titlebar"), nothing = idle(m);
  const name = h("h1", "mono", nothing ? "Nothing running" : m.run ? m.run.name || m.run.id : "prompt stream");
  name.id = "runname";
  const status = h("span", "pill " + (m.run ? "st-" + m.run.status : ""), nothing ? "[..] no active run" : m.run ? `${GLYPH[m.run.status] || "[--]"} ${m.run.status}` : "no run state");
  status.id = "status";
  add(title, name, status);
  if (m.run) add(title, m.run.mode && h("span", "tag", "mode " + m.run.mode), m.run.target && h("span", "mono target", m.run.target),
    m.run.started && Object.assign(h("span", "note", `started ${clock(m.run.started)} ${zone()}`), { title: utc(m.run.started) }));
  const totals = h("div", "totals mono");
  totals.id = "totals";
  const fig = (label, value, id) => { const d = add(h("div"), h("div", "lab", label), h("div", "big", value)); if (id) d.lastChild.id = id; return d; };
  if (m.run?.started) totals.append(fig("elapsed", elapsed(m.run), "elapsed"));
  add(totals, fig("requests", m.usage.requests ?? ""), fig("input tokens", kf(m.usage.input_tokens)), fig("output tokens", kf(m.usage.output_tokens)),
    fig("cached tokens", kf(m.usage.cached_tokens)), h("span", "grow"));
  if (m.plugin.capabilities.includes("tree") && m.run) {
    const flags = add(h("div", "flags"), ...m.flags.map(f => h("span", "lv-" + f.level, "[--] " + (f.label || f.key))));
    totals.append(add(h("div"), h("div", "lab", "run flags"), m.flags.length ? flags : h("div", "note", "none set")));
  }
  $("head").replaceChildren(...[top, title, nothing && m.runs.length && menu !== "run" ? runList(m) : null, totals].filter(Boolean));
  if (held) [...document.querySelectorAll("#head [data-key]")].find(e => e.dataset.key === held)?.focus();
}

// The phases of a plugin with the `sequence` capability, in its own order and words.
function rail() {
  const m = store.model, box = $("rail"), steps = m.sequence.steps, on = m.plugin.capabilities.includes("sequence") && !!m.run && steps.length > 0;
  box.hidden = !on;
  const sig = on ? JSON.stringify(m.sequence) + m.run.status : "";
  if (sig === railSig) return;
  railSig = sig;
  if (!on) { box.replaceChildren(); return; }
  const at = steps.findIndex(s => s.id === m.sequence.current), here = at >= 0 ? at : steps.findIndex(s => s.state === "active"), done = steps.filter(s => s.state === "done").length;
  const list = h("ol", "steps");
  steps.forEach((s, i) => {
    const state = ["todo", "active", "done"].includes(s.state) ? s.state : "todo", li = add(h("li", "step " + (state === "todo" ? "ahead" : state) + (i === here ? " here" : "")), h("i", "mark"), h("span", "name", s.label || s.id));
    li.dataset.step = s.id;
    if (i === here) li.setAttribute("aria-current", "step");
    list.append(li);
  });
  box.replaceChildren(add(h("div", "rhead mono"), h("span", "lab", "phase"), h("span", "count", `${here >= 0 ? here + 1 : done} / ${steps.length}`)), list);
}

const evidenceText = e => typeof e === "string" ? e : JSON.stringify(e, null, 1);
// What an asset's or a layer's card says beside its breaches: the assets inside, and the known ways in that were not found.
function reachOf(m, here, asset, layer) {
  const inside = layer ? m.map.assets.filter(a => a.layer === layer.id) : [asset], hit = new Set(here.flatMap(x => x.assets.map(a => a.id)));
  const all = m.map.layers.map(l => l.id), depth = id => all.indexOf(all.includes(id) ? id : m.map.assets.find(a => a.id === id)?.layer);
  const known = m.map.vulns.filter(v => asset ? v.reaches.includes(asset.id) : v.reaches.some(id => depth(id) >= depth(layer.id))), paths = new Map(m.map.endpoints.map(e => [e.id, e.path]));
  return { assets: inside.map(a => ({ id: a.id, label: a.label || a.id, hit: hit.has(a.id) })), known: known.length, open: known.filter(v => v.state !== "found").map(v => ({ id: v.id, title: v.title, state: v.state, path: paths.get(v.endpoint) || "" })) };
}

let card = null;          // what the navigation of the open card goes by
document.addEventListener("keydown", e => navKeys(e, card, go), true);

const STEP_WORD = { through: "breached", reached: "reached", no: "not reached" };
function drawer() {
  const m = store.model, sel = m.selection, box = $("drawer");
  const agent = sel?.kind === "agent" && m.agents.find(a => a.id === sel.id);
  const mapped = sel?.kind === "endpoint" && m.map?.endpoints.find(e => e.id === sel.id || e.points.includes(sel.id));
  const point = sel?.kind === "endpoint" && (m.surface.points.find(p => p.id === sel.id)
    || m.surface.points.find(p => p.id === mapped?.point) || (mapped && { id: mapped.point || mapped.id, label: mapped.path, kind: mapped.region, state: mapped.state }));       // on the map, not seen yet
  const finding = sel?.kind === "finding" && m.findings.find(f => f.id === sel.id);
  const asset = sel?.kind === "asset" && m.map?.assets.find(a => a.id === sel.id), layer = sel?.kind === "layer" && m.map?.layers.find(l => l.id === sel.id);
  const item = callBox.hidden && (agent || point || finding || asset || layer);
  const was = box.hidden;
  box.hidden = !item;
  document.documentElement.toggleAttribute("data-selection", !!item || !callBox.hidden);       // the panel is over the view
  if (!item) { box.replaceChildren(); drawerSig = turned = ""; trail = card = null; return; }
  const convs = agent ? m.conversations.filter(c => c.agent === agent.id) : [];
  const todos = agent ? m.plan.todos.filter(t => t.agent === agent.id) : [];
  const links = m.surface.links.filter(l => agent ? l.agent === agent.id : point && (l.point === point.id || mapped?.points.includes(l.point)));
  const related = point ? m.findings.filter(f => onPath(f.location, point.label) || (mapped && onPath(f.location, mapped.path))) : agent ? m.findings.filter(f => f.agent === agent.id) : [];
  const vulns = mapped ? m.map.vulns.filter(v => v.endpoint === mapped.id) : [];
  const shown = point ? sceneState(m, point, mapped) : null, state = shown?.state;
  const depth = point ? breachDepth(m, point, mapped) : null;
  const way = steps(m, sel), seq = sequence(m, sel), at = stepAt(way, sel), here = exploitsAt(m, sel);
  trail = way[at]?.select.via || null;
  card = { steps: way, sequence: seq, at };
  const inside = asset || layer ? reachOf(m, here, asset, layer) : null;
  const touches = point ? endpointCalls(m, [point.id, ...(mapped?.points || [])]) : [];
  const sig = JSON.stringify([touches, shown, point && isOpened(point.id), sel, way, seq, inside, asset || layer ? here : 0, asset || layer ? m.agents.map(a => [a.id, a.name, a.status]) : 0, item, convs, todos, links, related, vulns, depth, m.surface.points, m.branch, m.look]);
  if (sig === drawerSig) return;
  drawerSig = sig;
  const close = h("button", "sq", "x");
  close.id = "close";
  close.setAttribute("aria-label", "Close drawer");
  close.dataset.key = "close";
  close.onclick = () => go(null);
  const sec = (label, ...kids) => { const [head, ...rest] = label.split(" · "); return add(h("section"), h("div", "lab", [head.toUpperCase(), ...rest].join(" · ")), ...kids); };
  const count = (label, n, one) => `${label} · ${n} ${one}${n === 1 ? "" : "s"}`;
  const row = (a, b, cls, right, rcls) => add(h("div", "row mono"), h("span", "k " + (cls || ""), a), h("span", "v", b), right ? h("span", "r " + (rcls || "sub"), right) : null);
  const out = [];
  const part = (name, el) => { el.dataset.part = name; return el; };       // where a step lands on a card that several steps share
  const link = (cls, text, kind, id) => { const b = h("button", cls, text); b.dataset.go = kind + ":" + id; b.onclick = () => go({ kind, id }); return b; };
  const head = (glyph, cls, name, sub) => add(h("div", "dhead"), add(h("div", "grow"), add(h("div", "dname mono"), h("span", cls, glyph + " "), h("span", "", name)), h("div", "sub mono", sub)), close);
  const whoRow = (id, right) => {
    const a = m.agents.find(x => x.id === id), b = add(h("button", "row mono who"), h("span", "k st-" + a?.status, GLYPH[a?.status] || "[--]"), h("span", "v", a?.name || id), h("span", "r sub", right));
    b.children[1].style.color = branchVar(m.branch[id]);
    b.onclick = () => { if (a) go({ kind: "agent", id }); };
    return b;
  };
  const vulnRow = v => row({ found: "found", missed: "missed" }[v.state] || "not yet", v.title || v.id, "wide " + (v.state === "found" ? "pt-vulnerable" : v.state === "missed" ? "pt-blocked" : "dimmed"));
  const found = list => count("findings", list.length, "result");
  const foundRow = f => add(h("div", "found"), add(h("div", "mono"), h("span", "word lv-" + f.level, levelWord(f)), " ", h("b", "", f.rule || "")), h("div", "body", f.title || ""));
  if (agent) {
    const f = m.figures[agent.id] || {}, parent = m.agents.find(a => a.id === agent.parent);
    out.push(head(GLYPH[agent.status] || "[--]", "st-" + agent.status, agent.name, `${agent.id} · ${agent.raw || agent.status}${parent ? " · child of " + parent.name : ""}`));
    out.push(add(h("div", "facts"), f.last_lane ? laneTag(f.last_lane) : null, h("span", "tag", `${f.calls || 0} calls`), h("span", "tag", `in ${kf(f.tokens_in || 0)} · out ${kf(f.tokens_out || 0)}`),
      f.in_flight ? h("span", "tag accent", f.in_flight + " in flight") : null));
    if (agent.error) out.push(h("div", "errbox mono", "[!!] " + agent.error));
    if (agent.task) out.push(sec("task", h("div", "body", agent.task)));
    if (agent.skills?.length) out.push(sec("skills", add(h("div", "facts"), ...agent.skills.map(s => h("span", "tag", s)))));
    if (m.plugin.capabilities.includes("plan")) out.push(sec(todos.length ? `todos · ${todos.filter(t => t.status === "done").length} of ${todos.length} done` : "todos", ...(todos.length ?
      todos.map(t => row(GLYPH[t.status] || "[..]", t.title, t.status === "active" ? "accent" : "dimmed", t.priority || "", /high|critical/i.test(t.priority) ? "warn" : "sub")) : [h("div", "note", "none yet")])));
    if (m.plugin.capabilities.includes("surface")) out.push(sec(links.length ? count("surface", links.length, "endpoint") : "surface", ...(links.length ? links.map(l => {
      const p = m.surface.points.find(x => x.id === l.point);
      return add(h("div"), row(p?.state || "", p?.short || p?.label || l.point, "wide pt-" + p?.state), h("div", "sub under", l.recorded ? `recorded ${clock(l.time)}` : "inferred from a tool call"));
    }) : [h("div", "note", "no endpoint touched")])));
    if (related.length) out.push(sec(found(related), ...related.map(foundRow)));
    const all = convs.flatMap(c => c.calls).sort((a, b) => String(b.start).localeCompare(String(a.start))), last = all.slice(0, 5);
    out.push(part("calls", sec(all.length ? `last calls · ${last.length} of ${all.length}` : "last calls", ...(last.length ? last.map(k => add(h("div", "last"),
      add(h("div", "row mono"), Object.assign(h("span", "k", clock(k.tool_names[0] ? k.tool_time : k.start)), { title: utc(k.tool_names[0] ? k.tool_time : k.start) }), h("span", "st-" + k.state, GLYPH[k.state] || ""), h("span", "v"),
        h("span", "r sub", [k.tokens_in != null && `in ${kf(k.tokens_in)}`, k.tokens_out != null && `out ${kf(k.tokens_out)}`, k.duration_ms != null && (k.duration_ms / 1000).toFixed(1) + " s", k.lane && "lane " + k.lane].filter(Boolean).join(" · "))),
      add(h("div", "mono what " + (k.state === "error" ? "fail" : k.state === "running" ? "note" : "")), k.tool_names[0] ? h("b", "", k.tool_names[0] + " ") : null,
        h("span", "", k.tool_names[0] ? k.tool_args : k.error_type || (k.state === "running" ? "in flight, no output yet" : "text reply"))))) : [h("div", "note warn", "no calls seen")]))));
    const go = h("button", "chip accent", "open in feed ->");
    go.id = "openfeed";
    go.onclick = () => api("shell").openFeed(agent.id);
    out.push(add(h("div", "facts foot"), go));
  } else if (point) {
    const flying = links.some(l => m.figures[l.agent]?.in_flight);
    out.push(head({ vulnerable: "[!!]", clean: "[ok]", blocked: "[--]" }[state] || "[..]", "pt-" + state, mapped?.path || point.short || point.label, [point.kind || "endpoint", mapped && point.label !== mapped.path ? point.label : "", point.raw && point.raw !== point.state ? point.raw : ""].filter(Boolean).join(" · ")));
    out.push(add(h("div", "facts"), h("span", "tag pt-" + state + " line", shown.word), depth ? h("span", "tag pt-vulnerable line", `depth ${depth.depth} of ${depth.of}`) : null, flying ? h("span", "tag accent", "agent has a call in flight") : null));
    if (state === "vulnerable") {
      const first = links.map(l => l.time).filter(Boolean).sort()[0];
      const ladder = h("ol", "ladder");
      if (depth) for (const s of depth.steps) {
        const li = add(h("li", "rung " + s.state), h("i", "mark"), h("span", "n mono", s.n), s.id ? link("l mono to", s.label, "layer", s.id) : h("span", "l mono", s.label), add(h("span", "w mono"), h("span", "", STEP_WORD[s.state]),
          s.assets.length ? add(h("span", "sub"), ...s.assets.flatMap((name, i) => [i ? ", " : null, link("to", name, "asset", s.asset_ids[i])])) : s.n === 1 && first ? h("span", "sub", "first recorded " + clock(first)) : null));
        li.dataset.depth = s.n;
        ladder.append(li);
      }
      out.push(sec(depth ? "depth · shell to core" : "depth", depth ? ladder : h("div", "note", "breached. How deep is not known: no map or framework says.")));
    }
    if (vulns.length) out.push(part("vuln", sec("known vulnerabilities", ...vulns.map(vulnRow))));
    if (point.evidence) out.push(part("evidence", sec("evidence", h("div", "well mono body", evidenceText(point.evidence)))));
    const calls = callSection(touches, links, whoRow, { key: point.id, id: sel.id, path: mapped?.path || point.short || point.label, points: [point.id, ...(mapped?.points || [])] }, () => drawer());
    out.push(sec(calls.label, ...calls.kids));
    if (related.length) out.push(sec(found(related), ...related.map(foundRow)));
  } else if (asset || layer) {
    const all = m.map.layers, depth = all.findIndex(l => l.id === (layer ? layer.id : asset.layer)), name = layer ? layer.label || layer.id : asset.label || asset.id, hot = here.length > 0;
    out.push(head(hot ? "[!!]" : "[..]", hot ? "pt-vulnerable" : "pt-untested", name, layer ? "layer of " + (m.map.title || m.map.name) : [asset.kind || "asset", "in " + (all[depth]?.label || asset.layer)].join(" · ")));
    out.push(add(h("div", "facts"), h("span", "tag line " + (hot ? "pt-vulnerable" : "pt-untested"), hot ? "reached" : "not reached"), h("span", "tag", `layer ${depth + 1} of ${all.length}`)));
    if (layer && inside.assets.length) out.push(sec(`inside · ${inside.assets.filter(a => a.hit).length} of ${inside.assets.length} reached`, ...inside.assets.map(a => {
      const b = link("row mono who", null, "asset", a.id);
      return add(b, h("span", "k " + (a.hit ? "pt-vulnerable" : "dimmed"), a.hit ? "[!!]" : "[..]"), h("span", "v", a.label), h("span", "r sub", a.hit ? "reached" : "not reached"));
    })));
    out.push(sec(hot ? `${layer ? "breached" : "reached"} through · ${here.length} ${here.length === 1 ? "breach" : "breaches"}` : "reached through", ...(hot ? here.map(x => {
      const p = x.points.find(p => p.evidence), end = x.mapped ? x.mapped.point || x.mapped.id : x.point?.id, to = end != null ? ["endpoint", end] : ["finding", x.finding.id];
      const b = h("button", "way mono", x.mapped?.path || x.point?.short || x.point?.label || x.finding?.location || "no endpoint named"), box = add(h("div", "breach" + (x.id === trail ? " on" : "")), b,
        h("div", "body", x.label), x.cls && x.cls !== x.label ? h("div", "sub mono", x.cls) : null, p ? h("div", "well mono body", evidenceText(p.evidence)) : null);
      b.dataset.go = to.join(":");
      b.onclick = () => go({ kind: to[0], id: to[1], via: x.id });
      box.dataset.breach = x.id;
      return box;
    }) : [h("div", "note", "no breach yet")])));
    const who = [...new Set(here.map(x => x.agent).filter(Boolean))];
    if (hot) out.push(sec(who.length ? count("agents that got here", who.length, "agent") : "agents that got here", ...(who.length ? who.map(id => whoRow(id, "")) : [h("div", "note", "not recorded")])));
    out.push(sec("still unreached", ...(inside.open.length ? inside.open.map(v => add(h("div"), vulnRow(v), h("div", "sub under mono", v.path))) : [h("div", "note", inside.known ? "every known way here was found" : "the map knows no way here")])));
  } else {
    out.push(head("◆", "lv-" + finding.level, finding.rule));
    add(out.at(-1).querySelector(".sub"), h("span", "word lv-" + finding.level, levelWord(finding)), ` · ${finding.location || ""}`);
    out.push(sec("finding", h("div", "body", finding.title)));
    const who = m.agents.find(a => a.id === finding.agent);
    if (here[0]?.vulns.length) out.push(sec("on the map", ...here[0].vulns.map(v => add(h("div"), vulnRow(v), h("div", "sub under mono", [v.class, v.severity].filter(Boolean).join(" · "))))));
    if (who) out.push(sec("found by", whoRow(who.id, "")));
  }
  // the navigation and the name stay in sight, the navigation at one height; the line to learn from comes right below
  const held = box.contains(document.activeElement) ? document.activeElement.dataset.key : null;
  const top = add(h("div", "dtop"), way.length > 1 || seq.ids.length ? nav(way, seq, at, go) : null, out.shift());
  const lit = [way[at]?.kind].map(k => out.find(e => e.dataset.part === k))[0], line = way[at]?.learn ? h("p", "learn", way[at].learn) : null;
  lit?.classList.add("lit");
  box.replaceChildren(...[top, line, ...out].filter(Boolean));
  if (held) box.querySelector(`[data-key="${held}"]`)?.focus({ preventScroll: true });
  const now = JSON.stringify([sel.kind, sel.id, trail, way[at]?.id]);
  box.classList.remove("in", "turn");        // an update of the same card moves nothing
  if (now !== turned) {
    box.scrollTop = 0;
    if (lit) box.scrollTop = Math.max(0, lit.getBoundingClientRect().top - top.getBoundingClientRect().bottom);
    if (!was) { void box.offsetWidth; box.classList.add("turn"); }
  }
  turned = now;
  if (was) { void box.offsetWidth; box.classList.add("in"); }
}
const laneTag = lane => { const t = h("span", "tag lane", "lane " + lane), k = String(lane).slice(0, 1).toLowerCase(); if (/[a-d]/.test(k)) { t.style.color = t.style.borderColor = `var(--am-lane-${k})`; } return t; };

let pathRun = null;
function render() {
  const m = store.model;
  if (!m.settled) return;
  if (m.run && m.run.id !== pathRun) {         // a pin or an agent filter means nothing in another run
    pathRun = m.run.id;
    if (pathState.pinned != null || pathState.agents.length) setPath({ follow: true, agents: [], hover: null });
  }
  if (!document.documentElement.dataset.started) {         // boot.js looks for this
    document.documentElement.dataset.started = "1";
    try { sessionStorage.removeItem("am.starts"); } catch (e) { /* storage is off */ }
  }
  if (viewFor(m) !== view || !mounting) show(viewFor(m));
  header();
  rail();
  call.update(m);
  document.dispatchEvent(new CustomEvent("am:model", { detail: m }));
  drawer();
  if (mounted) {
    try { mounted.handle.update(store.model); } catch (e) { const id = mounted.id; mounted = null; notice($("view-" + id), id, e); }
  }
}

if (start.get("plugin")) store.setPlugin(start.get("plugin"));
if (start.get("run")) store.setRun(start.get("run"));
if (start.get("sel")?.includes(":")) {
  const [kind, ...rest] = start.get("sel").split(":");
  store.select({ kind, id: rest.join(":") });
}
window.addEventListener("hashchange", () => {
  const p = new URLSearchParams(location.hash.slice(1)), s = p.get("sel");
  if (p.get("plugin")) start.set("plugin", p.get("plugin")); else start.delete("plugin");
  store.setPlugin(p.get("plugin"));
  store.setRun(p.get("run"));
  choose(s?.includes(":") ? { kind: s.slice(0, s.indexOf(":")), id: s.slice(s.indexOf(":") + 1) } : null);
  if (Object.hasOwn(VIEWS, p.get("view"))) { choice = p.get("view"); if (choice !== view && store.model?.settled) show(viewFor(store.model)); }
});
store.start();
// a quiet run changes nothing in the model, but its clock goes on
setInterval(() => { const el = $("elapsed"), run = store.model?.run; if (el && run?.started) el.textContent = elapsed(run); lastEvent(); }, 1000);
