// The LIVE line and the event ticker over the Graph and the Target view.
import { stylesheet, branchVar, GLYPH } from "../model.js";

const CSS = new URL("live.css", import.meta.url).href;
const SHOWN = 8;
const make = (tag, cls, parent, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = String(text); parent?.append(e); return e; };
const plural = (n, word) => n + " " + word + (n === 1 ? "" : "s");

// `hidden`: an element that stays invisible until the stylesheet is there.  counts(model): what the view adds to the line.
export function liveBar(parent, hidden, counts = () => []) {
  stylesheet(CSS, hidden);
  const head = make("div", "al-head", parent), dot = make("span", "al-dot", head), word = make("span", "al-live", head);
  const events = make("span", "al-events", head), note = make("span", "al-counts", head), tools = make("span", "al-tools", head);
  const ticker = make("div", "al-ticker", parent);
  let sig = "", run, newest = "";

  function tick(m) {
    const top = (m.events || []).slice(0, SHOWN), s = JSON.stringify([top, m.branch]);
    if (s === sig) return;
    const id = m.run ? m.run.id : null, fresh = run === id && newest ? newest : null;       // only what came while this run was watched slides in
    sig = s; run = id; newest = top[0]?.time || newest;
    ticker.textContent = ""; ticker.hidden = !top.length;
    const prompt = make("span", "al-prompt", ticker, "$ tail -f events"); make("i", "al-cursor", prompt);
    for (const e of top) {
      const item = make("span", "al-event " + (e.level || "") + (fresh && e.time > fresh ? " fresh" : ""), ticker), at = String(e.time || "").replace(/^.*T/, "").slice(0, 8);
      make("span", "al-time", item, at + " ");
      if (e.who == null) { make("span", "", item, e.text); continue; }
      const found = e.state === "finding";
      make("span", "al-glyph s-" + e.state, item, (found ? "◆" : GLYPH[e.state] || "[--]") + " ");
      const who = make("span", "al-who", item, e.who + " ");
      if (!found) who.style.color = e.agent != null && m.branch && e.agent in m.branch ? branchVar(m.branch[e.agent]) : "";
      make("span", "al-what", item, e.what + (e.state === "running" && e.lane ? " · lane " + e.lane : ""));
    }
  }

  return {
    head, tools, ticker,
    update(m) {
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
