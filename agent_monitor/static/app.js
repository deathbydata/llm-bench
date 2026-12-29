// The shell: header, view switch, drawer and URL hash.  Views are loaded on demand; one that fails leaves the others working.
import { createModel, h, add, kf, clock, GLYPH, firstLine, onPath } from "./model.js";

const VIEWS = { graph: "Graph", target: "Target", panels: "Panels", feed: "Feed" };
const $ = id => document.getElementById(id);
let view = "panels", mounted = null, mounting = 0, menu = null, headSig = "", drawerSig = "";
const start = new URLSearchParams(location.hash.slice(1));
if (Object.hasOwn(VIEWS, start.get("view"))) view = start.get("view");

const store = createModel(() => render());

function writeHash() {
  const p = new URLSearchParams({ view }), s = store.model?.selection;
  if (store.runId()) p.set("run", store.runId());
  if (start.get("plugin")) p.set("plugin", start.get("plugin"));
  if (s) p.set("sel", s.kind + ":" + s.id);
  history.replaceState(null, "", "#" + p);
}

const api = id => ({
  select: s => { store.select(s); writeHash(); },
  openFeed: agent => { store.select({ kind: "agent", id: agent }); show("feed"); },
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
  try { mounted?.handle?.destroy(); } catch (e) { console.warn(e); }
  mounted = null;
  const root = h("div", "view");
  root.id = "view-" + id;
  $("view").replaceChildren(root);
  try {
    const mod = await load(id, turn);
    if (turn !== mounting) return;
    mounted = { id, root, handle: mod.mount(root, api(id)) };
    if (store.model) mounted.handle.update(store.model);
  } catch (e) {
    if (turn === mounting) notice(root, id, e);
  }
}

function elapsed(run) {
  const s = Math.floor(((run.ended ? Date.parse(run.ended) : Date.now()) - Date.parse(run.started)) / 1000);
  if (!(s >= 0)) return "";
  return s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor(s / 60) % 60}m` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

const idle = m => !m.run && !m.conversations.some(c => c.state === "running") && (m.runs.length > 0 || m.conversations.length === 0);

function runList(m) {
  const box = h("div", "panel runs");
  add(box, add(h("div", "khead"), h("span", "lab", "runs"), h("span", "note", "newest first")));
  for (const r of m.runs) {
    const b = add(h("button", "runrow"), h("span", "g st-" + r.status, GLYPH[r.status] || "[--]"), h("span", "one", r.name || r.id),
      h("span", "note", `${r.status} · ${r.ended ? "ended " : "started "}${String(r.ended || r.started || "").slice(0, 16).replace("T", " ")}`),
      h("span", "tag", m.run?.id === r.id ? "current" : "open"));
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

function header(force) {
  const m = store.model;
  if (!m) return;
  document.documentElement.dataset.plugin = m.plugin.name;
  const sig = JSON.stringify([view, menu, m.run, m.runs, m.plugin, m.plugins, m.usage, m.flags, m.live, m.busy, m.seq, idle(m)]);
  const el = $("elapsed");
  if (el && m.run) el.textContent = elapsed(m.run);
  if (!force && sig === headSig) return;
  headSig = sig;
  const top = h("div", "topbar");
  const plug = add(h("div", "menu"), h("button", "tag plug", "plugin: " + m.plugin.name + (m.plugins.length > 1 ? " ▾" : "")));
  plug.firstChild.id = "plugin";
  plug.firstChild.onclick = () => { menu = menu === "plugin" ? null : "plugin"; header(true); };
  if (menu === "plugin" && m.plugins.length) {
    const box = add(h("div", "panel drop"), add(h("div", "khead"), h("span", "lab", "monitor plugins")));
    for (const p of m.plugins) {
      const b = h("button", "runrow", p.error ? `[!!] ${p.name}  not loaded: ${p.error}` : (p.name === m.plugin.name ? "[ok] " : "") + p.name + "  " + p.title);
      b.disabled = !!p.error;
      b.onclick = () => { menu = null; start.set("plugin", p.name); store.setPlugin(p.name); writeHash(); };
      box.append(b);
    }
    plug.append(box);
  }
  const nav = h("nav", "views");
  nav.setAttribute("aria-label", "view");
  for (const [id, title] of Object.entries(VIEWS)) {
    const b = h("button", "", title);
    b.dataset.view = id;
    if (id === view) b.setAttribute("aria-current", "page");
    b.onclick = () => { if (id !== view) show(id); };
    nav.append(b);
  }
  const live = add(h("span", "note live " + (m.live ? "on" : "off")), h("span", "dot"), h("span", "", `stream ${m.live ? "live" : "not answering"} · seq ${m.seq}`));
  live.id = "live";
  add(top, h("span", "lab", "agent live monitor"), plug, nav, h("span", "grow"), m.busy ? busyNote() : null, live);
  if (m.runs.length) {
    const pick = add(h("div", "menu right"), h("button", "chip", `run: ${m.run ? m.run.name || m.run.id : "none"} ▾`));
    pick.firstChild.id = "runpick";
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
  if (m.run) add(title, m.run.mode && h("span", "tag", "mode " + m.run.mode), m.run.target && h("span", "mono", m.run.target),
    m.run.started && h("span", "note", `started ${clock(m.run.started)} UTC`));
  const totals = h("div", "totals mono");
  totals.id = "totals";
  const fig = (label, value, id) => { const d = add(h("div"), h("div", "lab", label), h("div", "big", value)); if (id) d.lastChild.id = id; return d; };
  if (m.run?.started) totals.append(fig("elapsed", elapsed(m.run), "elapsed"));
  add(totals, fig("requests", m.usage.requests ?? ""), fig("input tokens", kf(m.usage.input_tokens)), fig("output tokens", kf(m.usage.output_tokens)),
    fig("cached tokens", kf(m.usage.cached_tokens)), h("span", "grow"));
  if (m.plugin.capabilities.includes("tree")) {
    const flags = add(h("div", "flags"), ...m.flags.map(f => h("span", "lv-" + f.level, "[--] " + (f.label || f.key))));
    totals.append(add(h("div"), h("div", "lab", "run flags"), m.flags.length ? flags : h("div", "note", "none set")));
  }
  $("head").replaceChildren(...[top, title, nothing && m.runs.length && menu !== "run" ? runList(m) : null, totals].filter(Boolean));
}

function drawer() {
  const m = store.model, sel = m.selection, box = $("drawer");
  const agent = sel?.kind === "agent" && m.agents.find(a => a.id === sel.id);
  const mapped = sel?.kind === "endpoint" && m.map?.endpoints.find(e => e.id === sel.id || e.points.includes(sel.id));
  const point = sel?.kind === "endpoint" && (m.surface.points.find(p => p.id === sel.id)
    || m.surface.points.find(p => p.id === mapped?.point) || (mapped && { id: mapped.point || mapped.id, label: mapped.path, kind: mapped.region, state: mapped.state }));       // on the map, not seen yet
  const finding = sel?.kind === "finding" && m.findings.find(f => f.id === sel.id);
  const item = agent || point || finding;
  box.hidden = !item;
  if (!item) { box.replaceChildren(); drawerSig = ""; return; }
  const convs = agent ? m.conversations.filter(c => c.agent === agent.id) : [];
  const todos = agent ? m.plan.todos.filter(t => t.agent === agent.id) : [];
  const links = m.surface.links.filter(l => agent ? l.agent === agent.id : point && (l.point === point.id || mapped?.points.includes(l.point)));
  const related = point ? m.findings.filter(f => onPath(f.location, point.label) || (mapped && onPath(f.location, mapped.path))) : [];
  const vulns = mapped ? m.map.vulns.filter(v => v.endpoint === mapped.id) : [];
  const sig = JSON.stringify([sel, item, convs, todos, links, related, vulns, m.surface.points]);
  if (sig === drawerSig) return;
  drawerSig = sig;
  const close = h("button", "chip", "x");
  close.id = "close";
  close.setAttribute("aria-label", "Close drawer");
  close.onclick = () => { store.select(null); writeHash(); };
  const sec = (label, ...kids) => add(h("section"), h("div", "lab", label), ...kids);
  const row = (a, b, cls) => add(h("div", "row mono"), h("span", "k " + (cls || ""), a), h("span", "v", b));
  const out = [];
  const head = (name, sub) => add(h("div", "dhead"), add(h("div", "grow"), h("div", "dname mono", name), h("div", "note", sub)), close);
  if (agent) {
    const f = m.figures[agent.id] || {}, parent = m.agents.find(a => a.id === agent.parent);
    out.push(head(`${GLYPH[agent.status] || ""} ${agent.name}`, `${agent.id} · ${agent.raw || agent.status}${parent ? " · child of " + parent.name : ""}`));
    out.push(add(h("div", "facts"), h("span", "tag", `${f.calls || 0} calls`), h("span", "tag", `in ${kf(f.tokens_in || 0)} · out ${kf(f.tokens_out || 0)}`),
      f.in_flight ? h("span", "tag", f.in_flight + " in flight") : null, f.last_lane ? h("span", "tag", "lane " + f.last_lane) : null));
    if (agent.error) out.push(h("div", "errbox mono", "[!!] " + agent.error));
    if (agent.task) out.push(sec("TASK", h("div", "body", agent.task)));
    if (agent.skills?.length) out.push(sec("SKILLS", add(h("div", "facts"), ...agent.skills.map(s => h("span", "tag", s)))));
    if (m.plugin.capabilities.includes("plan")) out.push(sec("TODOS", ...(todos.length ?
      todos.map(t => row(GLYPH[t.status] || "[..]", `${t.title}  ${t.priority || ""}`)) : [h("div", "note", "none yet")])));
    if (m.plugin.capabilities.includes("surface")) out.push(sec("SURFACE", ...(links.length ? links.map(l => {
      const p = m.surface.points.find(x => x.id === l.point);
      return row(p?.state || "", `${p?.label || l.point} · ${l.recorded ? "recorded" : "inferred from a tool call"}`, "pt-" + p?.state);
    }) : [h("div", "note", "no endpoint touched")])));
    const last = convs.flatMap(c => c.calls).sort((a, b) => String(b.start).localeCompare(String(a.start))).slice(0, 5);
    out.push(sec("LAST CALLS", ...(last.length ? last.map(k => row(`${clock(k.start)} ${GLYPH[k.state] || ""}`,
      k.tool_names[0] || k.error_type || (k.state === "running" ? "in flight" : `in ${kf(k.tokens_in)} · out ${kf(k.tokens_out)}`))) : [h("div", "note warn", "no calls seen")])));
    const go = h("button", "chip accent", "open in feed ->");
    go.id = "openfeed";
    go.onclick = () => api("shell").openFeed(agent.id);
    out.push(add(h("div", "facts"), go));
  } else if (point) {
    out.push(head(point.label, `${point.kind || "endpoint"} · ${point.state}`));
    out.push(sec("STATE", h("div", "body pt-" + point.state, point.raw && point.raw !== point.state ? `${point.state} · ${point.raw}` : point.state)));
    const inside = id => [...m.map.layers, ...m.map.assets].find(x => x.id === id)?.label || id;
    if (vulns.length) out.push(sec("KNOWN VULNERABILITIES", ...vulns.map(v => row({ found: "found", missed: "missed" }[v.state] || "not yet",
      `${v.title}${v.state === "found" && v.reaches?.length ? " · reaches " + v.reaches.map(inside).join(", ") : ""}`, v.state === "found" ? "pt-vulnerable" : ""))));
    if (point.evidence) out.push(sec("EVIDENCE", h("div", "body", typeof point.evidence === "string" ? point.evidence : JSON.stringify(point.evidence, null, 1))));
    out.push(sec("AGENTS", ...(links.length ? links.map(l => row(m.agents.find(a => a.id === l.agent)?.name || l.agent, l.recorded ? "recorded" : "inferred from a tool call"))
      : [h("div", "note", "none yet")])));
    if (related.length) out.push(sec("FINDING", ...related.map(f => row(f.level, `${f.rule} · ${f.title}`, "lv-" + f.level))));
  } else {
    out.push(head(finding.rule, `${finding.level} · ${finding.location || ""}`));
    out.push(sec("FINDING", h("div", "body", finding.title)));
    const who = m.agents.find(a => a.id === finding.agent);
    if (who) out.push(sec("AGENT", h("div", "body", firstLine(who.name))));
  }
  box.replaceChildren(...out);
}

function render() {
  header();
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
  store.select(s?.includes(":") ? { kind: s.slice(0, s.indexOf(":")), id: s.slice(s.indexOf(":") + 1) } : null);
  if (Object.hasOwn(VIEWS, p.get("view")) && p.get("view") !== view) show(p.get("view"));
});
show(view);
store.start();
// a quiet run changes nothing in the model, but its clock goes on
setInterval(() => { const el = $("elapsed"), run = store.model?.run; if (el && run?.started) el.textContent = elapsed(run); }, 1000);
