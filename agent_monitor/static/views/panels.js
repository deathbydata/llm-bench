// The Panels view: lanes and Grafana on top, then tree, feed, wiki, findings and plan.
import { h, add, kf, clock, GLYPH, levelWord, criticals } from "../model.js";
import { paint, khead, treePanel, feedPanel, feedState, reaching, mark } from "./feed.js";

export const id = "panels";
export const title = "Panels";

export function laneRows(m, now = Date.now()) {
  const lanes = new Map();
  const calls = m.conversations.flatMap(c => c.calls).sort((a, b) => String(a.end || a.start).localeCompare(String(b.end || b.start)));
  for (const k of calls) {
    if (!k.lane) continue;
    const l = lanes.get(k.lane) || { lane: k.lane, model: "", inFlight: 0, tpm: 0, latency: null, errors: 0 };
    lanes.set(k.lane, l);
    l.model = k.model || l.model;
    if (k.state === "running") l.inFlight++;
    if (k.state === "error") l.errors++;
    if (k.end && now - Date.parse(k.end) < 60000) l.tpm += (k.tokens_in || 0) + (k.tokens_out || 0);
    if (k.duration_ms != null) l.latency = k.duration_ms;
  }
  return [...lanes.values()].sort((a, b) => a.lane.localeCompare(b.lane));
}

const grafanaUrl = m => m.info?.grafana_panel_urls?.[0] || null;     // checked by the server: http or https with a host

// The frame cannot say that it failed: a refusal by the page's policy, or no load in 8 s, shows the fallback.
function grafana(box, url, timers) {
  box.replaceChildren(khead("grafana", ""));
  box.classList.toggle("unset", !url);
  if (!url) { box.append(h("div", "empty mono", "no Grafana panel set (grafana_panel_urls)")); return; }
  const link = h("a", "note", "open in Grafana");
  link.href = url; link.target = "_blank"; link.rel = "noreferrer noopener";
  box.firstChild.append(link);
  const frame = h("iframe", "frame");
  frame.title = "Grafana panel";
  frame.setAttribute("sandbox", "allow-scripts allow-same-origin");
  const fail = () => { clearTimeout(timers.load); frame.replaceWith(h("div", "empty mono fail", "[!!] panel did not load")); };
  timers.csp = e => { if (/^(frame|default)-src/.test(e.effectiveDirective)) fail(); };
  document.addEventListener("securitypolicyviolation", timers.csp, { once: true });
  timers.load = setTimeout(fail, 8000);
  frame.onload = () => clearTimeout(timers.load);
  frame.src = url;
  box.append(frame);
}

function wiki(box, m) {
  paint(box, m.notes, () => {
    const changed = m.notes.filter(n => n.changed).length;
    const out = [khead("wiki", `${m.notes.length} notes · ${changed} changed`)];
    if (!m.notes.length) out.push(h("div", "empty mono", "none yet"));
    for (const cat of [...new Set(m.notes.map(n => n.category || "other"))]) {
      const notes = m.notes.filter(n => (n.category || "other") === cat);
      out.push(add(h("div", "sec"), h("span", "lab", cat), h("span", "note", notes.length)));
      for (const n of notes) {
        const item = add(h("div", "item"), add(h("div", "hl"), h("span", "name grow", n.title), n.changed ? h("span", "tag accent", "changed") : null),
          h("div", "content", n.text), h("div", "sub mono", [n.id, m.agents.find(a => a.id === n.agent)?.name || n.agent, n.updated && "updated " + (clock(n.updated) || n.updated)].filter(Boolean).join(" · ")));
        item.dataset.note = n.id;
        out.push(item);
      }
    }
    return out;
  });
}

function plan(box, m, api) {
  const has = c => m.plugin.capabilities.includes(c);
  const hit = new Set(reaching(m).map(x => x.finding?.id));
  paint(box, [m.findings, m.plan, m.agents.map(a => [a.id, a.name]), m.plugin.capabilities, [...hit]], () => {
    const out = [khead("findings and plan", has("findings") ? `${m.findings.length} results${criticals(m.findings)}` : "")];
    const sec = (label, note) => add(h("div", "sec"), h("span", "lab", label), h("span", "note", note));
    if (has("findings")) {
      out.push(sec("findings", `${m.findings.length} results${criticals(m.findings)}`));
      if (!m.findings.length) out.push(h("div", "empty mono", "none yet"));
      for (const f of m.findings) {
        const b = add(h("button", "item"), add(h("span", "line mono"), h("span", "word lv-" + f.level, levelWord(f)), h("span", "name", f.rule)),
          h("span", "sub mono", f.location), h("span", "content", f.title));
        b.dataset.finding = b.dataset.key = f.id;
        b.onclick = () => api.select({ kind: "finding", id: f.id });
        if (hit.has(f.id)) mark(b);
        out.push(b);
      }
    }
    if (has("plan")) {
      out.push(sec("todos", "per agent"));
      if (!m.plan.todos.length) out.push(h("div", "empty mono", "none yet"));
      for (const agent of [...new Set(m.plan.todos.map(t => t.agent))]) {
        const box2 = add(h("div", "item"), h("div", "note", m.agents.find(a => a.id === agent)?.name || agent));
        for (const t of m.plan.todos.filter(t => t.agent === agent))
          box2.append(add(h("div", "todo mono"), h("span", "g", GLYPH[t.status] || "[..]"), h("span", "grow", t.title), h("span", "sub", t.priority)));
        out.push(box2);
      }
      for (const s of m.plan.extras) {
        out.push(sec(s.title, `${s.rows?.length || 0} rows`));
        for (const r of s.rows || []) out.push(add(h("div", "item kv"), h("span", "grow", r.label), h("span", "content", r.value)));
      }
    }
    return out;
  });
}

export function mount(root, api) {
  const lanes = h("div", "panel lanes"), graf = h("div", "panel grafana"), tree = h("div", "panel tree"), feed = h("div", "panel feed");
  const notes = h("div", "panel wiki"), found = h("div", "panel found"), state = feedState(), timers = {};
  let url;
  const own = h("div", "cols own"), boxes = new Map();        // the plugin's own panels
  root.append(add(h("div", "cols"), lanes, graf), own, add(h("div", "cols"), tree, feed, notes, found));
  function extra(m) {
    const want = m.panels || [];
    for (const [pid, b] of boxes) if (!want.some(p => p.id === pid)) { b.box.remove(); boxes.delete(pid); }
    for (const p of want) {
      const body = api.panel(p.id);
      let b = boxes.get(p.id);
      if (!body) { b?.box.remove(); boxes.delete(p.id); continue; }
      if (!b) { b = { box: h("div", "panel plugin"), body: null }; b.box.dataset.panel = p.id; boxes.set(p.id, b); own.append(b.box); }
      if (b.body !== body) { b.body = body; b.box.replaceChildren(khead(p.title, m.plugin.name), body); }
    }
    own.hidden = !boxes.size;
  }
  const focus = () => {
    const b = h("button", "chip", "focus feed");
    b.dataset.key = "focus";
    b.onclick = () => api.openFeed(null);
    return b;
  };
  return {
    update(m) {
      const rows = laneRows(m);
      paint(lanes, rows, () => {
        const table = h("table", "t"), head = h("tr"), body = h("tbody");
        for (const x of ["lane", "model", "in flight", "tokens/min", "last latency", "errors"]) head.append(h("th", /^(lane|model)$/.test(x) ? "" : "num", x));
        for (const l of rows) {
          const tr = add(h("tr", l.inFlight ? "busy" : ""), h("th", "", l.lane), h("td", "", l.model), h("td", "num" + (l.inFlight ? " accent" : ""), l.inFlight), h("td", "num", kf(l.tpm)),
            h("td", "num", l.latency == null ? "–" : (l.latency / 1000).toFixed(1) + " s"), h("td", "num" + (l.errors ? " fail" : ""), l.errors));
          if (/^[a-d]$/i.test(l.lane)) tr.firstChild.style.color = `var(--am-lane-${l.lane.toLowerCase()})`;
          tr.dataset.lane = l.lane;
          body.append(tr);
        }
        add(table, add(h("thead"), head), body);
        return [khead("lanes", "from the stream · last 60 s"), rows.length ? add(h("div", "scroll"), table) : h("div", "empty mono", "no calls seen")];
      });
      if (url !== grafanaUrl(m) || !graf.firstChild) { url = grafanaUrl(m); grafana(graf, url, timers); }
      extra(m);
      treePanel(tree, m, api);
      feedPanel(feed, m, api, state, focus);
      notes.hidden = !m.plugin.capabilities.includes("notes");
      found.hidden = !m.plugin.capabilities.includes("findings") && !m.plugin.capabilities.includes("plan");
      if (!notes.hidden) wiki(notes, m);
      if (!found.hidden) plan(found, m, api);
    },
    destroy() {
      clearTimeout(timers.load);
      document.removeEventListener("securitypolicyviolation", timers.csp);
      root.replaceChildren();
    },
  };
}
