// The Panels view: lanes and Grafana on top, then tree, feed, wiki, findings and plan.
import { h, add, kf, GLYPH } from "../model.js";
import { paint, khead, treePanel, feedPanel, feedState } from "./feed.js";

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

const grafanaUrl = m => {
  const v = m.info?.grafana_panel_urls ?? m.info?.settings?.grafana_panel_urls;
  const url = v && typeof v === "object" ? Object.values(v)[0] : v;
  return typeof url === "string" && /^https?:\/\//i.test(url) ? url : null;
};

// The frame cannot say that it failed: a refusal by the page's policy, or no load in 8 s, shows the fallback.
function grafana(box, url, timers) {
  box.replaceChildren(khead("grafana", ""));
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
          h("div", "content", n.text), h("div", "sub mono", [n.id, m.agents.find(a => a.id === n.agent)?.name || n.agent, n.updated && "updated " + n.updated].filter(Boolean).join(" · ")));
        item.dataset.note = n.id;
        out.push(item);
      }
    }
    return out;
  });
}

function plan(box, m, api) {
  const has = c => m.plugin.capabilities.includes(c);
  paint(box, [m.findings, m.plan, m.agents.map(a => [a.id, a.name]), m.plugin.capabilities], () => {
    const out = [khead("findings and plan", has("findings") ? `${m.findings.length} results` : "")];
    const sec = (label, note) => add(h("div", "sec"), h("span", "lab", label), h("span", "note", note));
    if (has("findings")) {
      out.push(sec("findings", `${m.findings.length} results`));
      if (!m.findings.length) out.push(h("div", "empty mono", "none yet"));
      for (const f of m.findings) {
        const b = add(h("button", "item"), add(h("span", "line mono"), h("span", "lv-" + f.level, f.level), h("span", "name", f.rule)),
          h("span", "sub mono", f.location), h("span", "content", f.title));
        b.dataset.finding = b.dataset.key = f.id;
        b.onclick = () => api.select({ kind: "finding", id: f.id });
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
  root.append(add(h("div", "cols"), lanes, graf), add(h("div", "cols"), tree, feed, notes, found));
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
        for (const x of ["lane", "model", "in flight", "tokens/min", "last latency", "errors"]) head.append(h("th", "", x));
        for (const l of rows) {
          const tr = add(h("tr"), h("th", "", l.lane), h("td", "", l.model), h("td", "", l.inFlight), h("td", "", kf(l.tpm)),
            h("td", "", l.latency == null ? "–" : (l.latency / 1000).toFixed(1) + " s"), h("td", l.errors ? "fail" : "", l.errors));
          tr.dataset.lane = l.lane;
          body.append(tr);
        }
        add(table, add(h("thead"), head), body);
        return [khead("lanes", "from the stream · last 60 s"), rows.length ? add(h("div", "scroll"), table) : h("div", "empty mono", "no calls seen")];
      });
      if (url !== grafanaUrl(m) || !graf.firstChild) { url = grafanaUrl(m); grafana(graf, url, timers); }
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
