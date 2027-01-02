// The Feed view, and the agent tree and call feed that the Panels view shares.
import { h, add, kf, clock, GLYPH, firstLine, branchVar, exploitsAt } from "../model.js";
import * as M from "../model.js";

export const id = "feed";
export const title = "Feed";

// Rebuilds `box` only when what it shows changed, and keeps the focus on the same control.  An element that build() gives again stays where it is.
export function paint(box, sig, build) {
  const s = JSON.stringify(sig);
  if (box.dataset.sig === s) return;
  box.dataset.sig = s;
  const key = box.contains(document.activeElement) ? document.activeElement.dataset.key : null;
  const next = build().filter(Boolean), keep = new Set(next);
  for (const n of [...box.childNodes]) if (!keep.has(n)) n.remove();
  let at = box.firstChild;
  for (const n of next) if (n === at) at = at.nextSibling; else box.insertBefore(n, at);
  if (key) [...box.querySelectorAll("[data-key]")].find(e => e.dataset.key === key)?.focus();
}
export const khead = (label, note, ...extra) => add(h("div", "khead"), add(h("span", "hl"), h("span", "lab", label), h("span", "note", note)), ...extra);

// With an asset or a layer selected: the exploits that reach it.  Their rows are marked.  Nothing scrolls to them: a panel has no scroll box of its own, so the page would move, and the card's buttons with it.
export const reaching = m => ["asset", "layer"].includes(m.selection?.kind) ? exploitsAt(m, m.selection) : [];
export function mark(row) { row.dataset.reaches = "1"; row.setAttribute("aria-current", "true"); row.style.boxShadow = "inset 3px 0 0 var(--am-pt-vulnerable)"; }

export function treePanel(box, m, api) {
  const via = new Set(reaching(m).map(x => x.agent));
  const unmatched = m.plugin.capabilities.includes("tree") ? m.conversations.filter(c => !c.agent && c.plugin === m.plugin.name) : [];
  paint(box, [m.agents, m.figures, m.selection, unmatched.length, m.branch, m.run?.status, [...via]], () => {
    const out = [khead("agents", `${m.agents.length} agents · ${m.agents.filter(a => a.status === "running").length} running`)];
    const seen = new Set(), ids = new Set(m.agents.map(a => a.id));
    const walk = (a, depth) => {
      if (seen.has(a.id)) return;
      seen.add(a.id);
      const f = m.figures[a.id] || {}, sel = m.selection?.kind === "agent" && m.selection.id === a.id;
      const b = h("button", "node" + (["done", "failed", "stopped"].includes(a.status) ? " dim" : "") + (f.in_flight ? " busy" : ""));
      if (m.branch) b.style.setProperty("--hue", branchVar(m.branch[a.id]));
      b.dataset.agent = b.dataset.key = a.id;
      b.style.setProperty("--in", depth);
      b.setAttribute("aria-pressed", String(sel));
      if (via.has(a.id)) mark(b);
      add(b, add(h("span", "line mono"), h("span", "st-" + a.status, GLYPH[a.status] || "[--]"), h("span", "one name grow", a.name),
          a.pending ? h("span", "tag", a.pending + " pending") : null, a.error ? h("span", "fail small", "error") : null),
        a.task ? h("span", "one task", firstLine(a.task)) : null,
        add(h("span", "one sub mono"), h("span", "", `${a.id} · ${a.raw || a.status} · `),
          h("span", f.calls || (m.run && m.run.status !== "running") ? "" : "warn", f.calls ? `${f.calls} ${f.calls === 1 ? "call" : "calls"}` : "no calls seen")),
        a.error ? h("span", "sub fail mono", a.error) : null);
      b.onclick = () => api.select(sel ? { kind: null } : { kind: "agent", id: a.id });
      out.push(b);
      m.agents.filter(c => c.parent === a.id).forEach(c => walk(c, depth + 1));
    };
    m.agents.filter(a => !a.parent || !ids.has(a.parent)).forEach(a => walk(a, 0));
    if (!m.agents.length) out.push(h("div", "empty mono", "none yet"));
    if (unmatched.length) {
      const sel = m.selection?.id === "unmatched";
      const b = add(h("button", "node mono"), h("span", "warn", "unmatched "), h("span", "note", `${unmatched.length} ${unmatched.length === 1 ? "conversation" : "conversations"}`));
      b.dataset.agent = b.dataset.key = "unmatched";
      b.setAttribute("aria-pressed", String(sel));
      b.onclick = () => api.select(sel ? { kind: null } : { kind: "agent", id: "unmatched" });
      out.push(b);
    }
    return out;
  });
}

const show = v => typeof v === "string" ? v : JSON.stringify(v, null, 1);
const partsText = parts => (parts || []).map(p => p.type === "tool_call" ? `${p.name} ${show(p.arguments)}`
  : p.type === "tool_call_response" ? show(p.response) : p.content ?? p.uri ?? `[${p.type}]`).join("\n");

function callBody(m, c, k) {
  const d = m.details[c.id], full = d?.calls.find(x => x.span_id === k.span);
  const meta = [`lab.lane ${k.lane}`, `lab.caller ${c.caller}`, k.model, `lab.messages.base ${k.base}`,
    k.tokens_in != null && `input ${k.tokens_in}`, k.tokens_out != null && `output ${k.tokens_out}`, k.cached != null && `cache read ${k.cached}`,
    k.duration_ms != null && `duration ${(k.duration_ms / 1000).toFixed(1)} s`, k.ttft_ms != null && `first token ${(k.ttft_ms / 1000).toFixed(1)} s`, `span_id ${String(k.span).slice(0, 8)}`];
  const box = add(h("div", "cbody"), h("div", "sub mono", meta.filter(Boolean).join("  ·  ")));
  if (k.state === "running") box.append(h("div", "note", "started line only: messages and output arrive with the finished line"));
  if (!full) { box.append(h("div", "note", "loading messages")); return box; }
  const input = full.input || [];
  if (input.length) add(box, h("div", "lab", `new messages · ${input.length} from base ${k.base}`),
    ...input.map(x => add(h("div", "well msg"), h("span", "tag", x.role), h("pre", "pre", partsText(x.parts)))));
  const parts = (full.output || []).flatMap(x => x.parts || []);
  const kind = t => parts.filter(p => p.type === t).map(p => p.content || "").join("\n");
  if (kind("reasoning")) add(box, h("div", "lab", "reasoning"), h("div", "reasoning", kind("reasoning")));
  if (kind("text")) add(box, h("div", "lab", "content"), h("div", "content", kind("text")));
  for (const t of parts.filter(p => p.type === "tool_call")) {
    add(box, h("div", "lab", "tool call"), add(h("div", "well"), h("div", "mono accent", t.name), h("pre", "pre", show(t.arguments))));
    const res = d.calls.flatMap(x => x.input || []).flatMap(x => x.parts || []).find(p => p.type === "tool_call_response" && p.id === t.id);
    if (res) add(box, h("div", "lab", "tool result"), add(h("div", "well"), h("pre", "pre", show(res.response))));
  }
  return box;
}

function callRow(m, c, k, state, redraw, api) {
  const open = state.open.has(k.span);
  const full = m.details[c.id]?.calls.find(x => x.span_id === k.span);
  const parts = (full?.output || []).flatMap(x => x.parts || []);
  const more = k.tools_more ?? (k.tool_names?.length || 1) - 1;
  const returned = k.state === "ok" && !!k.tool_names[0];       // a result came back, not that the tool worked
  const over = k.state === "running" && !!m.run && m.run.status !== "running", shownState = over ? "unfinished" : k.state;       // the run is over: no result is coming
  const at = k.tool_names[0] ? k.tool_time : k.start;       // a row that names a tool: when the tool was asked for
  const summary = over ? "unfinished" : k.state === "running" ? "in flight, no output yet" : k.state === "error" ? k.error_type || "error"
    : k.tool_names[0] ? `${k.tool_names[0]}${more > 0 ? ` +${more}` : ""}  ${k.tool_args}` : firstLine(parts.find(p => p.type === "text")?.content) || k.state;
  const right = [k.tokens_in != null && `in ${kf(k.tokens_in)} · out ${kf(k.tokens_out)}`, k.duration_ms != null && `${(k.duration_ms / 1000).toFixed(1)} s`,
    k.lane && "lane " + k.lane].filter(Boolean).join(" · ");
  const when = h("span", "note", clock(at)), glyph = h("span", "g st-" + (returned ? "returned" : shownState), returned ? "[<-]" : GLYPH[shownState] || "[--]");
  when.title = M.utc(at);
  if (returned) { glyph.title = "returned"; glyph.style.color = "color-mix(in srgb, var(--am-accent) 55%, var(--am-muted))"; }
  const b = add(h("button", "call mono st-" + shownState), h("span", "caret", open ? "▾" : "▸"), when,
    glyph, h("span", "one sum", summary), h("span", "sub", right));
  b.dataset.span = b.dataset.key = k.span;
  b.setAttribute("aria-expanded", String(open));
  b.onclick = () => {
    open ? state.open.delete(k.span) : state.open.add(k.span);
    if (!open) api.loadConversation(c.id);
    redraw();
  };
  return [b, k.state === "error" ? h("div", "cerr mono", `error.type ${k.error_type}  ·  error_message ${k.error_message || ""}`) : null,
    open ? callBody(m, c, k) : null];
}

function once(m, c, kind, state, redraw, api) {
  const hash = [...c.calls].reverse().find(k => k[kind + "_hash"])?.[kind + "_hash"];
  if (!hash) return [];
  const key = c.id + ":" + kind, open = state.once.has(key), value = m.details[c.id]?.[kind]?.[hash];
  const b = add(h("button", "call mono"), h("span", "caret", open ? "▾" : "▸"), h("span", "", kind === "system" ? "system prompt" : "tools"),
    h("span", "tag", "shown once"), h("span", "sub", `lab.${kind}.hash ${hash}`));
  b.dataset.once = kind;
  b.dataset.key = key;
  b.setAttribute("aria-expanded", String(open));
  b.onclick = () => {
    open ? state.once.delete(key) : state.once.add(key);
    if (!open) api.loadConversation(c.id);
    redraw();
  };
  const text = !value ? "loading" : kind === "system" ? partsText(value) : value.map(t => t.name || show(t)).join("\n");
  return [b, open ? add(h("div", "cbody"), h("pre", "pre well", text)) : null];
}

// The feed: one group per conversation, newest call first.  `state` holds what this view has open.
export function feedPanel(box, m, api, state, extra) {
  state.redraw = () => feedPanel(box, m, api, state, extra);
  const redraw = () => state.redraw();       // a group that is kept redraws with the newest model
  if (state.run !== m.run?.id) { state.run = m.run?.id; state.caller = null; }        // the preference is per run
  const all = m.conversations;
  const callers = [...new Set(all.map(c => c.caller).filter(Boolean))];
  const caller = state.caller ?? api.pref("caller") ?? (m.plugin.callers.find(c => callers.includes(c)) || callers.find(c => m.plugin.callers.some(n => c.endsWith("-" + n))) || "all");
  const chosen = caller === "all" || callers.includes(caller) ? caller : "all";
  const sel = m.selection?.kind === "agent" ? m.selection.id : null;
  let shown = all.filter(c => chosen === "all" || c.caller === chosen);
  const unmatched = c => m.plugin.capabilities.includes("tree") && !c.agent;
  if (sel) shown = shown.filter(c => sel === "unmatched" ? unmatched(c) : c.agent === sel);
  const newest = c => String(c.calls.at(-1)?.start || "");
  shown.sort((a, b) => newest(b).localeCompare(newest(a)));
  const det = shown.map(c => m.details[c.id] ? m.details[c.id].seq : 0);
  paint(box, [shown, det, sel, chosen, callers, [...state.open], [...state.once], m.agents.map(a => a.name), m.branch], () => {
    const chips = add(h("span", "chips"), h("span", "lab", "caller"), ...[...callers, "all"].map(name => {
      const b = h("button", "chip", name);
      b.dataset.caller = b.dataset.key = name;
      b.setAttribute("aria-pressed", String(name === chosen));
      b.onclick = () => { state.caller = name; api.pref("caller", name); redraw(); };
      return b;
    }), extra ? extra() : null);
    const who = sel === "unmatched" ? "unmatched" : sel ? m.agents.find(a => a.id === sel)?.name || sel : "all agents";
    const out = [khead("feed", who + " · newest first · " + (M.zone()), chips)];
    if (!shown.length) out.push(h("div", "empty mono", chosen === "all" || !all.length ? "no calls seen" : "no calls from this caller"));
    const old = state.groups;
    state.groups = new Map();
    for (const c of shown) {
      const agent = m.agents.find(a => a.id === c.agent);
      const sig = JSON.stringify([c, m.details[c.id]?.seq, agent?.name, m.branch?.[c.agent], m.plugin.name, m.plugin.capabilities, c.calls.filter(k => state.open.has(k.span)).map(k => k.span), state.once.has(c.id + ":system"), state.once.has(c.id + ":tools")]);
      const had = old.get(c.id);
      if (had?.sig === sig) { state.groups.set(c.id, had); out.push(had.el); continue; }
      const title = unmatched(c) ? (c.plugin === m.plugin.name ? "unmatched" : c.caller) : agent?.name || c.caller;
      const n = c.calls.length + c.dropped, running = c.calls.filter(k => k.state === "running").length;
      const g = add(h("div", "group" + (running ? " busy" : "")), add(h("div", "ghead mono"), h("span", "gname" + (unmatched(c) && c.plugin === m.plugin.name ? " warn" : ""), title),
        h("span", "sub", [agent && m.plugin.capabilities.includes("tree") && agent.id, c.plugin !== m.plugin.name && "plugin " + c.plugin, "gen_ai.conversation.id " + c.id, `${n} ${n === 1 ? "call" : "calls"}`,
          `in ${kf(c.tokens_in)}`, `out ${kf(c.tokens_out)}`, running && `${running} in flight`, c.errors && `${c.errors} ${c.errors === 1 ? "error" : "errors"}`].filter(Boolean).join(" · ")),
        c.returned ? h("span", "tag", "returned") : null, c.dropped ? h("span", "sub held", `${c.dropped} earlier ${c.dropped === 1 ? "call" : "calls"} not held`) : null));
      g.dataset.conversation = c.id;
      if (unmatched(c)) g.style.setProperty("--hue", "var(--am-lv-warning)");
      else if (agent && m.branch) g.style.setProperty("--hue", branchVar(m.branch[agent.id]));
      add(g, ...once(m, c, "system", state, redraw, api), ...once(m, c, "tools", state, redraw, api));
      for (const k of [...c.calls].reverse()) add(g, ...callRow(m, c, k, state, redraw, api));
      if (c.earlier_missing) g.append(add(h("div", "earlier mono"), h("span", "warn", "[--] earlier turns not loaded")));
      state.groups.set(c.id, { sig, el: g });
      out.push(g);
    }
    return out;
  });
}

// Another view asks for one call to be in sight: {conversation, span}.  The next Feed that is shown answers.
let asked = null;
export function askCall(call) { asked = call && { conversation: call.conversation, span: call.span, sent: false }; }

// Opens the asked call and scrolls to it, once; and once more when its messages have come and made it taller.
function showAsked(box, m, api, state) {
  const conv = asked && (m.conversations || []).find(c => c.id === asked.conversation);
  if (!conv || !conv.calls.some(k => k.span === asked.span)) return;       // not loaded yet
  const loaded = !!m.details[conv.id]?.calls.some(x => x.span_id === asked.span);
  if (!asked.sent) { state.open.add(asked.span); state.caller = "all"; api.loadConversation(conv.id); state.redraw(); }
  const row = [...box.querySelectorAll("[data-span]")].find(e => e.dataset.span === asked.span);
  if (!row) return;
  if (!asked.sent || loaded) row.scrollIntoView({ block: "center" });
  if (!asked.sent) row.focus({ preventScroll: true });
  asked.sent = true;
  if (loaded) asked = null;
}

export const feedState = () => ({ open: new Set(), once: new Set(), groups: new Map(), caller: null });

export function mount(root, api) {
  const tree = h("div", "panel tree"), feed = h("div", "panel feed"), state = feedState();
  root.append(add(h("div", "cols"), tree, feed));
  return {
    update(m) { treePanel(tree, m, api); feedPanel(feed, m, api, state); showAsked(feed, m, api, state); },
    destroy() { root.replaceChildren(); },
  };
}
