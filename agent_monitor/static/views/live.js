// The LIVE line and the event ticker over the Graph and the Target view.
import { stylesheet, branchVar } from "../model.js";
import { drawLine } from "./transcript.js";
import { askCall } from "./feed.js";

const CSS = new URL("live.css", import.meta.url).href;
const SHOWN = 8;
const make = (tag, cls, parent, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = String(text); parent?.append(e); return e; };
const plural = (n, word) => n + " " + word + (n === 1 ? "" : "s");

// an event of the ticker is a button (the stylesheet of the views knows it as a line)
const sheet = new CSSStyleSheet();
sheet.replaceSync(`button.al-event { margin: 0; border-width: 0 0 0 1px; border-style: solid; border-color: var(--am-line); border-radius: 0; background: none; color: inherit; font: inherit; white-space: pre; align-self: stretch; cursor: pointer; }
.al-ticker button.al-event:hover { background: var(--am-accent-dim); }
.al-ticker button.al-event.critical { border-left-color: var(--am-lv-critical); background: color-mix(in srgb, var(--am-lv-critical) 16%, transparent); }
.al-ticker button.al-event.critical:hover { background: color-mix(in srgb, var(--am-lv-critical) 30%, transparent); }
button.al-event:focus-visible { outline: 1px solid var(--am-accent); outline-offset: -1px; }`);

// The call an event of the ticker is about.  A call's event has its time; a finding's is the agent's last call by then.
function callOf(m, e) {
  const all = (m.conversations || []).filter((c) => !c.other_run).flatMap((c) => c.calls.map((k) => ({ conversation: c.id, span: k.span, agent: c.agent, start: k.start || "", at: k.end || k.start || "" })));
  const mine = all.filter((k) => k.agent === e.agent), by = (list) => list.filter((k) => k.start <= e.time).sort((a, b) => a.start.localeCompare(b.start)).at(-1);
  return (e.state === "finding" ? by(mine.length ? mine : all) : mine.find((k) => k.at === e.time) || all.find((k) => k.at === e.time)) || null;
}

// Goes to the Feed with that call in sight, by the address: the shell reads a changed hash.
function openInFeed(m, e) {
  const call = callOf(m, e), agent = call ? call.agent : e.agent, params = new URLSearchParams(location.hash.slice(1));
  if (call) askCall(call);
  params.set("view", "feed");
  if (agent != null && (m.agents || []).some((a) => a.id === agent)) params.set("sel", "agent:" + agent); else params.delete("sel");
  location.hash = String(params);
}

// `hidden`: an element that stays invisible until the stylesheet is there.  counts(model): what the view adds to the line.
export function liveBar(parent, hidden, counts = () => []) {
  stylesheet(CSS, hidden);
  if (!document.adoptedStyleSheets.includes(sheet)) document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
  let model = null;
  const head = make("div", "al-head", parent), dot = make("span", "al-dot", head), word = make("span", "al-live", head);
  const events = make("span", "al-events", head), note = make("span", "al-counts", head), tools = make("span", "al-tools", head);
  const ticker = make("div", "al-ticker", parent);
  let sig = "", run, newest = "";

  function tick(m) {
    const top = (m.events || []).slice(0, SHOWN), s = JSON.stringify([top, m.branch]);
    if (s === sig) return;
    const id = m.run ? m.run.id : null, fresh = run === id && newest ? newest : null;       // only what came while this run was watched slides in
    sig = s; run = id; newest = top[0]?.time || newest;
    const held = ticker.contains(document.activeElement) ? document.activeElement.dataset.key : null;
    ticker.textContent = ""; ticker.hidden = !top.length;
    const prompt = make("span", "al-prompt", ticker, "$ tail -f events"); make("i", "al-cursor", prompt);
    for (const e of top) {
      const item = make("button", "al-event " + (e.level || "") + (fresh && e.time > fresh ? " fresh" : ""), ticker);
      item.type = "button";
      item.dataset.key = JSON.stringify([e.time, e.agent, e.state, e.text]);
      item.title = "Open in Feed, centred on this call";
      item.onclick = (event) => { event.stopPropagation(); openInFeed(model, e); };      // the rest of the bar keeps its meaning
      drawLine(item)({ time: e.time, state: e.state, who: e.who, text: e.who == null ? e.text : e.what + (e.state === "running" && e.lane ? " · lane " + e.lane : ""),
        hue: e.state !== "finding" && e.agent != null && m.branch && e.agent in m.branch ? branchVar(m.branch[e.agent]) : "" });
      item.setAttribute("aria-label", "Open in Feed: " + item.textContent.trim());
    }
    if (held) [...ticker.querySelectorAll("button")].find((b) => b.dataset.key === held)?.focus({ preventScroll: true });
  }

  return {
    head, tools, ticker,
    update(m) {
      model = m;
      const live = m.live !== false, over = live && m.run && m.run.status !== "running", agents = m.agents || [], n = m.event_count ?? (m.events || []).length;
      const say = !live ? "STALE" : over ? String(m.run.status).toUpperCase() : m.run || agents.length || n ? "LIVE" : "STANDBY";
      if (word.textContent !== say) word.textContent = say;
      head.classList.toggle("off", say !== "LIVE");
      events.textContent = plural(n, "event");
      const flying = agents.filter((a) => ((m.figures || {})[a.id] || {}).in_flight).length, running = agents.filter((a) => a.status === "running").length;
      note.textContent = [plural(agents.length, "agent"), running + " running", flying + " in flight", ...counts(m)].join(" · ");
      tick(m);
    },
  };
}
