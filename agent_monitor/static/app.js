"use strict";
// Placeholder page: the conversations of /api/state. Stream text is untrusted, so it only ever goes in through textContent.
const conversations = new Map();
let seq = 0, busy = false, again = false, live = false;

function draw() {
  const rows = [...conversations.values()].sort((a, b) => b.seq - a.seq).map(c => {
    const tr = document.createElement("tr");
    const note = c.earlier_missing ? "earlier turns not loaded" : "";
    for (const v of [c.id, c.caller, c.lane, c.model, c.calls + c.calls_dropped, c.running, c.errors, note]) {
      const td = document.createElement("td");
      td.textContent = v === null ? "" : String(v);
      tr.append(td);
    }
    return tr;
  });
  document.getElementById("rows").replaceChildren(...rows);
}

function status(text) { document.getElementById("status").textContent = text; }

async function load() {
  if (busy) { again = true; return; }
  busy = true;
  try {
    const r = await fetch("/api/state?after=" + seq);
    if (!r.ok) throw new Error("HTTP " + r.status);
    const s = await r.json();
    if (s.reset) conversations.clear();
    for (const id of s.removed_conversations) conversations.delete(id);
    for (const c of s.conversations) conversations.set(c.id, c);
    seq = s.seq;
    draw();
    status(conversations.size + " conversations, " + (live ? "live" : "polling"));
  } catch (e) {
    status("The monitor does not answer (" + e.message + ")");
  }
  busy = false;
  if (again) { again = false; setTimeout(load, 200); }
}

function connect() {
  const es = new EventSource("/api/events");
  es.onopen = () => { live = true; load(); };      // changes made before the connection come from /api/state
  es.onmessage = load;
  es.addEventListener("reset", load);
  es.onerror = () => {
    live = false;
    if (es.readyState === EventSource.CLOSED) setTimeout(connect, 10000);     // refused (too many clients)
  };
}

load();
connect();
setInterval(() => { if (!live) load(); }, 2000);
