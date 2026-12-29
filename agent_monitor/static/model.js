// The front-end model: the stream routes of the base server, and the plugin routes (a 404 gives empty values).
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
export const clock = t => { const d = new Date(t || NaN); return isNaN(d) ? "" : d.toISOString().slice(11, 19); };
export const GLYPH = { running: "[>]", waiting: "[..]", done: "[ok]", failed: "[!!]", stopped: "[--]", ok: "[ok]", error: "[!!]",
  unfinished: "[--]", pending: "[..]", in_progress: "[>]", ended: "[ok]", interrupted: "[!!]" };
export const firstLine = s => String(s || "").split("\n")[0];

const CAPS = ["tree", "notes", "plan", "findings", "surface", "usage"];
const list = (v, key) => Array.isArray(v) ? v : v && Array.isArray(v[key]) ? v[key] : [];
const STREAM_ONLY = { name: "stream", title: "stream", capabilities: [] };

async function getJSON(url) {
  const r = await fetch(url);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}

export function createModel(onChange) {
  const convs = new Map(), calls = new Map(), details = {}, wanted = new Set();
  let seq = 0, contact = 0, plugins = [], pluginName = null, runs = [], runId = null, data = {}, mapData = null, info = null, selection = null;
  let noteBase = null, sse = false, source = null, stopped = false, busy = false, again = false, last = "", timer = 0, ticks = 0, hasPluginRoutes = true;
  const api = { model: null, plugins: () => plugins, runs: () => runs };

  const plugin = () => plugins.find(p => p.name === pluginName) || plugins[0] || STREAM_ONLY;

  async function loadStream() {
    const s = await getJSON("/api/state?after=" + seq);
    if (!s) return;
    if (s.reset) { convs.clear(); calls.clear(); }
    for (const id of s.removed_conversations || []) {
      convs.delete(id); delete details[id]; wanted.delete(id);
      for (const [span, c] of calls) if (c.conversation === id) calls.delete(span);
    }
    for (const span of s.removed_calls || []) calls.delete(span);
    for (const c of s.conversations || []) convs.set(c.id, c);
    for (const c of s.calls || []) calls.set(c.span_id, c);
    seq = s.seq;
    contact = Date.now();
  }

  async function loadPlugin() {
    if (!hasPluginRoutes) return;
    const p = await getJSON("/api/plugins");
    if (p === null) { hasPluginRoutes = false; return; }
    plugins = list(p, "plugins");
    const name = plugin().name, q = encodeURIComponent(name);
    runs = list(await getJSON("/api/runs?plugin=" + q), "runs");
    const run = currentRun();
    const next = {};
    if (run) {
      for (const cap of CAPS.filter(c => plugin().capabilities?.includes(c)))
        next[cap] = await getJSON(`/api/run/${q}/${encodeURIComponent(run.id)}/${cap}`);
      mapData = await getJSON(`/api/map?plugin=${q}&run=${encodeURIComponent(run.id)}`);
    } else mapData = null;
    data = next;
  }

  const currentRun = () => runs.find(r => r.id === runId) || (runId ? null : runs.find(r => r.status === "running") || null);

  async function loadDetails() {
    const newest = [...convs.values()].sort((a, b) => b.seq - a.seq).slice(0, 12).map(c => c.id);
    for (const id of new Set([...wanted, ...newest])) {
      const c = convs.get(id);
      if (!c || details[id]?.seq === c.seq) continue;
      const d = await getJSON("/api/conversation/" + encodeURIComponent(id));
      if (d) details[id] = { seq: c.seq, data: d };
    }
  }

  function build() {
    const run = currentRun(), plug = plugin(), caps = plug.capabilities || [];
    const conversations = [...convs.values()].map(c => {
      const d = details[c.id]?.data, byspan = new Map((d?.calls || []).map(x => [x.span_id, x]));
      const own = [...calls.values()].filter(x => x.conversation === c.id).sort((a, b) => String(a.start_time).localeCompare(String(b.start_time)));
      return { id: c.id, agent: caps.includes("tree") ? c.agent || null : c.id, caller: c.caller || "", lane: c.lane || "", model: c.model || "",
        state: c.running ? "running" : "idle", earlier_missing: !!c.earlier_missing, messages: c.messages, dropped: c.calls_dropped || 0, errors: c.errors || 0,
        calls: own.map(x => ({ span: x.span_id, state: x.status === "started" ? "running" : x.status, start: x.start_time, end: x.end_time,
          duration_ms: x.duration_ms, tokens_in: x.input_tokens, tokens_out: x.output_tokens, cached: x.cache_read_tokens, ttft_ms: x.ttft_ms,
          lane: x.lane || "", model: x.model, base: x.messages_base, error_type: x.error_type, error_message: x.error_message,
          system_hash: x.system_hash, tools_hash: x.tools_hash,
          tool_names: (byspan.get(x.span_id)?.output || []).flatMap(m => m.parts || []).filter(p => p.type === "tool_call").map(p => p.name) })) };
    });
    // without the tree capability: one node per conversation, flat
    const agents = caps.includes("tree") ? list(data.tree, "agents") : conversations.map(c => ({ id: c.id, parent: null,
      name: c.caller || c.id, status: c.state === "running" ? "running" : "waiting", task: "", skills: [], pending: 0, error: null }));
    const figures = {};
    for (const a of agents) figures[a.id] = { calls: 0, tokens_in: 0, tokens_out: 0, in_flight: 0, last_tool: null, last_lane: null, last_time: null };
    const events = [];
    const summed = { requests: 0, input_tokens: 0, output_tokens: 0, cached_tokens: 0 };
    for (const c of conversations) {
      const f = figures[c.agent];
      summed.requests += c.dropped + c.calls.length;
      if (f) f.calls += c.dropped;
      for (const k of c.calls) {
        summed.input_tokens += k.tokens_in || 0; summed.output_tokens += k.tokens_out || 0; summed.cached_tokens += k.cached || 0;
        const time = k.end || k.start || "", who = agents.find(a => a.id === c.agent)?.name || c.caller || c.id;
        events.push({ time, level: k.state === "error" ? "error" : "note",
          text: who + ": " + (k.state === "error" ? k.error_type || "error" : k.tool_names[0] || (k.state === "running" ? "call started" : "call finished")) });
        if (!f) continue;
        f.calls++; f.tokens_in += k.tokens_in || 0; f.tokens_out += k.tokens_out || 0;
        if (k.state === "running") f.in_flight++;
        if (!f.last_time || time >= f.last_time) { f.last_time = time; f.last_lane = k.lane; f.last_tool = k.tool_names[0] || f.last_tool; }
      }
    }
    const findings = list(data.findings, "findings");
    for (const x of findings) events.push({ time: x.time || "", level: x.level, text: "finding " + x.rule + " " + (x.location || "") });
    events.sort((a, b) => b.time.localeCompare(a.time));
    const rawNotes = list(data.notes, "notes");
    if (data.notes && !noteBase) noteBase = new Map(rawNotes.map(n => [n.id, JSON.stringify([n.title, n.text])]));
    const notes = rawNotes.map(n => ({ ...n, changed: !!noteBase && noteBase.get(n.id) !== JSON.stringify([n.title, n.text]) }));
    return { run, plugin: { name: plug.name, title: plug.title || plug.name, capabilities: caps, caller: plug.caller || plug.name },
      agents, figures, flags: data.tree?.flags || [], conversations, notes,
      plan: { todos: data.plan?.todos || [], extras: data.plan?.extras || [] }, findings,
      surface: { points: data.surface?.points || [], links: data.surface?.links || [] },
      map: mapData, usage: data.usage || summed, events: events.slice(0, 50), selection,
      live: Date.now() - contact < 10000, seq, info, details: Object.fromEntries(Object.entries(details).map(([k, v]) => [k, v.data])),
      runs, plugins };
  }

  function publish(force) {
    const m = build();
    const sig = JSON.stringify({ ...m, details: Object.values(details).map(d => [d.data?.conversation?.id, d.seq]) });
    if (!force && sig === last) return;
    last = sig; api.model = m; onChange(m);
  }

  async function refresh(withPlugin) {
    if (busy) { again = true; return; }
    busy = true;
    for (const step of [loadStream, withPlugin ? loadPlugin : null, loadDetails]) {
      if (!step) continue;
      try { await step(); } catch (e) { /* tried again at the next tick; `live` shows a server that stays away */ }
    }
    busy = false;
    if (stopped) return;
    publish();
    if (again) { again = false; setTimeout(() => refresh(), 200); }
  }

  function connect() {
    source = new EventSource("/api/events");     // the browser sends Last-Event-ID itself when it reconnects
    source.onopen = () => { sse = true; refresh(); };
    source.onmessage = () => refresh();
    source.addEventListener("reset", () => { seq = 0; refresh(); });
    source.onerror = () => {
      sse = false;
      if (source.readyState === EventSource.CLOSED && !stopped) setTimeout(connect, 10000);
    };
  }

  api.start = async () => {
    try { info = await getJSON("/api/info"); } catch (e) { /* the page works without it */ }
    await refresh(true);
    publish(true);
    connect();
    // plugin data every 2 s; the stream too when events are down, and every 4 s as a sign of life
    timer = setInterval(() => { ticks++; if (hasPluginRoutes) refresh(true); else if (!sse || ticks % 2 === 0) refresh(); else publish(); }, 2000);
  };
  const reload = () => { data = {}; mapData = null; noteBase = null; publish(true); refresh(true); };
  api.setRun = id => { if (id !== runId) { runId = id; reload(); } };
  api.runId = () => runId;
  api.setPlugin = name => { if (name !== pluginName) { pluginName = name; runId = null; reload(); } };
  api.select = sel => { selection = sel && sel.kind ? { kind: sel.kind, id: sel.id } : null; publish(); };
  api.loadConversation = id => { if (!wanted.has(id)) { wanted.add(id); refresh(); } };
  api.destroy = () => { stopped = true; clearInterval(timer); source?.close(); };
  return api;
}
