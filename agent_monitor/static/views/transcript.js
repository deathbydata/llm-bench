// The live transcript: every agent's tool calls, one line each, newest at the bottom.  Any view can mount it.
import { stylesheet, branchVar, clock, GLYPH } from "../model.js";

const CSS = [new URL("live.css", import.meta.url).href, new URL("../transcript.css", import.meta.url).href];
const KEEP = 300, SEEN = 4000, NEAR = 4, GLIDE = 8;        // rows in the page; lines remembered; px that still count as the bottom; most rows a glide covers
const make = (tag, cls, parent, text) => { const e = document.createElement(tag); if (tag === "button") e.type = "button"; if (cls) e.className = cls; if (text != null) e.textContent = String(text); parent?.append(e); return e; };
const say = (e, text) => { if (e.textContent !== text) e.textContent = text; };
const plural = (n, word) => n + " " + word + (n === 1 ? "" : "s");

// The drawing of one line, shared with the ticker (live.js); its colours are in live.css.  who == null: the text alone.
export function drawLine(host) {
  const time = make("span", "al-time", host), glyph = make("span", "", host), who = make("span", "al-who", host), tool = make("span", "al-tool", host), what = make("span", "al-what", host);
  return ({ time: at, state, who: name, hue, tool: used, text }) => {
    const bare = name == null, lead = clock(at);
    say(time, lead && lead + " ");
    glyph.className = bare ? "" : "al-glyph s-" + state;
    say(glyph, bare ? "" : (state === "finding" ? "◆" : GLYPH[state] || "[--]") + " ");
    say(who, bare ? "" : name + " ");
    who.style.color = hue || "";
    say(tool, used ? used + " " : "");
    say(what, String(text ?? ""));
  };
}

// options.lines(model): the list, in either order; model.tool_lines when it is left out.
export function transcript(parent, api, options = {}) {
  const linesOf = options.lines || ((m) => m.tool_lines);
  const el = make("section", "tr", parent); el.setAttribute("aria-label", "Transcript of agent commands");
  const head = make("header", "tr-head", el), fold = make("button", "tr-fold", head), caret = make("span", "tr-caret", fold), title = make("span", "tr-title", fold, "TRANSCRIPT");
  const busy = make("span", "tr-busy", head), scope = make("span", "tr-scope", head), scopeBtn = make("button", "tr-btn tr-all", head);
  const body = make("div", "tr-body", el), scroller = make("div", "tr-scroll", body), clip = make("div", "tr-clip", scroller), list = make("div", "tr-rows", clip), empty = make("div", "tr-empty", body);
  const foot = make("footer", "tr-foot", body), prompt = make("span", "tr-prompt", foot, "$ tail -f commands"), pause = make("span", "tr-pause", foot), count = make("span", "tr-count", foot), liveBtn = make("button", "tr-btn tr-live", foot, "live ↓");
  make("i", "al-cursor", prompt); make("b", "", pause, "PAUSED");
  scroller.tabIndex = 0; scroller.setAttribute("role", "log"); scroller.setAttribute("aria-live", "off"); scroller.setAttribute("aria-label", "Commands. Up and Down move, End goes back to live.");
  liveBtn.title = "Follow the newest line (End)";
  el.style.visibility = "hidden";
  Promise.all(CSS.map((url) => stylesheet(url))).then(() => { el.style.visibility = ""; if (!gone && visible() && !held()) toBottom(); });

  const still = window.matchMedia("(prefers-reduced-motion: reduce)");
  const rows = new Map(), spare = [], listeners = new Set(), arrived = new Set();       // arrived: new lines not yet drawn
  let model = null, entries = [], seen = new Map(), run, watching = false, open = true, gone = false;
  let hover = false, focus = false, up = false, missed = 0, mine = -1, glide = null;
  let picked = null, all = false, shownScope;
  const held = () => hover || focus || up;
  const visible = () => open && !document.hidden && el.checkVisibility();
  const only = () => (all ? null : picked);

  // ---- rows
  function newRow() {
    const box = make("div", "tr-row"), main = make("button", "tr-main", box), draw = drawLine(main), feed = make("button", "tr-feed", box, "feed ↗");
    make("i", "tr-run", main);
    main.tabIndex = feed.tabIndex = -1;
    const row = { box, main, feed, draw, sig: "", agent: null };
    main.onclick = () => { if (row.agent != null) api.select({ kind: "agent", id: row.agent }); };
    feed.onclick = () => { if (row.agent != null) api.openFeed(row.agent); };
    for (const how of ["animationend", "animationcancel"]) box.addEventListener(how, (e) => { if (e.target === box) box.classList.remove("fresh"); });      // else it plays again each time the panel is shown
    return row;
  }

  function fill(row, e) {
    const { line, agent, name, hue, state } = e, chosen = agent != null && agent === picked && all, sig = JSON.stringify([e.key, state, agent, name, hue, chosen]);
    if (row.sig === sig) return;
    row.sig = sig; row.agent = agent;
    row.draw({ time: line.time, state, who: name, hue, tool: line.tool, text: line.text });
    row.box.style.setProperty("--hue", hue || "var(--am-muted)");
    row.main.title = `${name}\n${line.tool || ""} ${line.text || ""}`;
    row.main.disabled = row.feed.hidden = agent == null;
    row.feed.setAttribute("aria-label", "Open " + name + " in the Feed");
    for (const [cls, on] of [["running", state === "running"], ["error", state === "error"], ["chosen", chosen]]) row.box.classList.toggle(cls, on);
  }

  // Puts the wanted lines on the page.  A line keeps its element; the elements of dropped lines are used again.
  function draw() {
    if (gone || !model || !visible()) return;
    const mode = JSON.stringify([run, only()]), fresh = shownScope === mode;       // another list: no motion, and from the bottom
    if (!fresh) { shownScope = mode; up = false; missed = 0; }
    const want = entries.filter((e) => only() == null || e.agent === only()).slice(-KEEP), keys = new Set(want.map((e) => e.key));
    const hold = held();
    let mark = null, markTop = 0;
    if (hold && fresh) {           // what is being read stays where it is, whatever goes above it
      const top = scroller.getBoundingClientRect().top;
      mark = [...list.children].find((b) => keys.has(b.lineKey) && b.getBoundingClientRect().bottom > top) || null;
      if (mark) markTop = mark.getBoundingClientRect().top;
    }
    for (const [key, row] of rows) if (!keys.has(key)) {
      if (row.box.contains(document.activeElement)) scroller.focus({ preventScroll: true });
      row.box.remove(); rows.delete(key); spare.push(row);
    }
    const added = fresh ? entries.filter((e) => arrived.has(e.key) && (only() == null || e.agent === only())).length : 0;
    let at = list.firstElementChild;
    for (const e of want) {
      let row = rows.get(e.key);
      if (!row) {
        row = spare.pop() || newRow(); rows.set(e.key, row); row.box.lineKey = e.key;
        row.box.classList.toggle("fresh", !still.matches && added <= GLIDE && added > 0 && arrived.has(e.key));       // a flood after a pause does not flash
      }
      fill(row, e);
      if (row.box === at) at = at.nextElementSibling; else list.insertBefore(row.box, at);
    }
    arrived.clear();
    empty.hidden = want.length > 0;
    if (hold && fresh) {
      missed += added;
      const moved = mark ? mark.getBoundingClientRect().top - markTop : 0;
      if (Math.abs(moved) >= 1) { scroller.scrollTop += moved; mine = scroller.scrollTop; }
    } else toBottom(added);
    chrome();
  }

  function toBottom(added = 0) {
    up = false; missed = 0;
    const from = added && glide?.playState === "running" ? new DOMMatrix(getComputedStyle(list).transform).m42 : 0;
    scroller.scrollTop = scroller.scrollHeight; mine = scroller.scrollTop;
    if (!added || still.matches) return;
    const step = list.lastElementChild?.offsetHeight || 0;
    glide?.cancel();
    glide = list.animate([{ transform: `translateY(${Math.min(from + added * step, GLIDE * step)}px)` }, { transform: "none" }], { duration: 260, easing: "cubic-bezier(.2, .8, .2, 1)" });
  }
  const resume = () => { hover = focus = up = false; if (visible()) toBottom(); chrome(); };

  // ---- the words around the rows
  function chrome() {
    const paused = open && held(), agent = picked == null ? null : (model?.agents || []).find((a) => a.id === picked), name = agent ? agent.name || agent.id : picked;
    const running = entries.filter((e) => e.state === "running" && (only() == null || e.agent === only())).length, on = !!model && model.live !== false && !(model.run && model.run.status !== "running");
    el.classList.toggle("folded", !open); el.classList.toggle("paused", paused); el.classList.toggle("off", !on);
    body.hidden = !open; say(caret, open ? "▾" : "▸");
    fold.setAttribute("aria-expanded", String(open)); fold.title = open ? "Collapse the transcript" : "Expand the transcript";
    say(busy, on && running ? running + " running" : "");
    say(scope, only() == null ? "all agents" : "only " + name); scope.title = only() == null ? "" : String(name);
    scope.style.color = only() == null ? "" : hueOf(picked);
    scopeBtn.hidden = picked == null; say(scopeBtn, all ? "only " + name : "show all");
    say(empty, only() == null ? "no commands yet" : "no commands from " + name + " yet");
    prompt.hidden = paused; pause.hidden = count.hidden = liveBtn.hidden = !paused;
    say(count, missed ? plural(missed, "new line") : "no new lines"); count.classList.toggle("some", missed > 0);
  }
  const hueOf = (id) => (id != null && model?.branch && id in model.branch ? branchVar(model.branch[id]) : "");

  // ---- the model's lines, oldest first, with whose they are
  function read(m) {
    const agents = new Map((m.agents || []).map((a) => [a.id, a])), convs = new Map((m.conversations || []).map((c) => [c.id, c])), twins = new Map();
    let raw = (linesOf(m) || []).filter((l) => !convs.get(l.conversation)?.other_run);
    if (raw.length > 1 && raw[0].time > raw[raw.length - 1].time) raw = raw.slice().reverse();
    let last = "";
    return raw.map((line) => [line, last = line.time ?? last]).sort(([, a], [, b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([line]) => {      // no time: beside the line before it
      const base = JSON.stringify(line.id != null ? [line.id] : [line.conversation, line.time, line.tool, line.text]), n = twins.get(base) || 0;
      twins.set(base, n + 1);
      const agent = line.agent ?? (agents.has(line.conversation) ? line.conversation : null);       // without a tree the conversation is the agent
      const over = line.status === "running" && ["done", "failed", "stopped"].includes(agents.get(agent)?.status);      // its result will not come
      return { key: base + n, line, agent, state: over ? "unfinished" : line.status, name: agents.get(agent)?.name || convs.get(line.conversation)?.caller || String(agent ?? line.conversation ?? "?"), hue: hueOf(agent) };
    });
  }

  function update(m) {
    model = m;
    const now = (m.plugin?.name || "") + "/" + (m.run ? m.run.id : "");
    if (now !== run) { run = now; watching = false; seen = new Map(); arrived.clear(); all = false; open = api.pref("transcript") !== "closed"; }
    const chosen = m.selection?.kind === "agent" ? m.selection.id : null;
    if (chosen !== picked) { picked = chosen; all = false; }
    entries = read(m);
    const news = [];
    for (const { key, line } of entries) {
      const was = seen.get(key);
      if (was === undefined) arrived.add(key);
      if (watching && (was === undefined || (was === "running" && line.status !== "running"))) news.push(line);
      seen.set(key, line.status);
    }
    if (!watching) arrived.clear();                      // history: no motion, no calls
    watching = m.settled !== false;
    if (arrived.size > SEEN) arrived.clear();
    if (seen.size > SEEN) seen = new Map(entries.map((e) => [e.key, e.line.status]));
    if (visible()) draw(); else chrome();
    for (const line of news) for (const fn of [...listeners]) try { fn(line); } catch (e) { console.warn(e); }
  }

  // ---- the user
  fold.onclick = () => { open = !open; api.pref("transcript", open ? "open" : "closed"); hover = focus = up = false; missed = 0; chrome(); draw(); };
  scopeBtn.onclick = () => { all = !all; draw(); };
  liveBtn.onclick = resume;
  scroller.onpointerenter = () => { hover = true; chrome(); };
  scroller.onpointerleave = () => { hover = false; if (held()) chrome(); else resume(); };
  scroller.addEventListener("focusin", (e) => { if (e.target.matches(":focus-visible")) { focus = true; chrome(); } });
  scroller.addEventListener("focusout", (e) => { if (!focus || scroller.contains(e.relatedTarget)) return; focus = false; if (held()) chrome(); else resume(); });
  scroller.addEventListener("scroll", () => {
    if (Math.abs(scroller.scrollTop - mine) < 1) return;        // moved by this code
    mine = -1;
    up = scroller.scrollHeight - scroller.clientHeight - scroller.scrollTop > NEAR;
    if (!up) missed = 0;
    chrome();
  }, { passive: true });
  el.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.altKey || e.metaKey || !open) return;
    const row = e.target.closest(".tr-row"), step = { ArrowUp: -1, ArrowDown: 1 }[e.key];
    if (e.key === "End") resume();
    else if (step && scroller.contains(e.target)) {
      const next = row ? (step < 0 ? row.previousElementSibling : row.nextElementSibling) : list.lastElementChild;
      if (next) { focus = true; next.querySelector(".tr-main:enabled")?.focus({ preventScroll: true }); next.scrollIntoView({ block: "nearest" }); chrome(); }
    } else if (row && (e.key === "ArrowRight" || e.key === "ArrowLeft")) row.querySelector(e.key === "ArrowRight" ? ".tr-feed" : ".tr-main").focus({ preventScroll: true });
    else return;
    e.preventDefault(); e.stopPropagation();
  });
  let tall = 0;
  const sized = new ResizeObserver(() => { const h = el.offsetHeight; if (h === tall) return; const back = !tall; tall = h; if (back) draw(); else if (visible() && !held()) toBottom(); });       // shown again, or resized
  const woken = () => { if (!document.hidden) draw(); };
  sized.observe(el); document.addEventListener("visibilitychange", woken);
  chrome();

  return {
    update,
    onLine(fn) { listeners.add(fn); return () => listeners.delete(fn); },
    destroy() { gone = true; sized.disconnect(); document.removeEventListener("visibilitychange", woken); glide?.cancel(); listeners.clear(); el.remove(); },
  };
}
