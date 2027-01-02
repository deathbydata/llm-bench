// The boxes of the Target view: the whole command of each call that has just become bright, shown briefly and fading on a
// clock of its own. target.js says which calls are born and which may stay, and has them drawn; the rest is here.

// A box that finds no free place waits, unseen, for up to `hold`; its clock starts when it is first placed.
// times in ms; `still` is the whole life with reduced motion (no fade); `end` is kept clear round each end of a path, for its name
export const BOX = { hold: 4000, fade: 6000, still: 10000, full: 3, max: 5, chars: 64, lines: 12, line: 18, margin: 48, end: [180, 68] };

const over = (a, b) => a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3];
const grown = (r) => [r[0] - 4, r[1] - 4, r[2] + 4, r[3] + 4];

export function commandBoxes({ layer, stage, el, calm }) {
  const all = new Map();        // id -> box, oldest first; a box without a `rect` has no place yet
  const held = (x) => x.over || x.focus;
  const opacity = (x, t) => (held(x) || calm() ? 1 : Math.max(0, Math.min(1, 1 - (t - x.from) / BOX.fade)));
  const full = (x, t) => held(x) || calm() || t < x.from;
  const over_ = (x, t) => (calm() ? t - x.since >= BOX.still : t - x.from >= BOX.fade);
  const gone = (x, t) => !held(x) && (x.rect ? over_(x, t) : t - x.wait >= BOX.hold || (x.placed && over_(x, t)));
  function drop(id) {
    const x = all.get(id); if (!x) return; all.delete(id);
    const had = x.b.contains(document.activeElement); x.b.remove(); if (had) stage.focus({ preventScroll: true });
  }
  function hold(x, what, on) {
    const was = held(x); x[what] = on;
    if (was && !held(x)) x.since = x.from = Date.now();        // its time starts again: the fade from the beginning
    x.b.style.opacity = opacity(x, Date.now()).toFixed(2);
  }
  function born(c) {
    if (!c || all.has(c.id)) return;
    const tool = String(c.tool ?? ""), b = el("button", "cp-box"), ptr = el("i"), name = el("b", "", tool), cmd = el("span", "", String(c.text ?? "")), more = el("em", "", "… click for all");
    const t = Date.now(), x = { b, ptr, cmd, more, since: t, from: t + BOX.hold, over: false, focus: false, rect: null, last: null, placed: false, wait: t };
    b.type = "button"; b.dataset.call = String(c.id); b.setAttribute("aria-label", "Pin the call " + tool + " " + cmd.textContent.slice(0, 300)); more.hidden = true;
    Object.assign(b.style, { position: "absolute", left: 0, top: 0, visibility: "hidden", boxSizing: "border-box", width: "max-content", margin: 0, padding: "2px 10px", textAlign: "left", font: "12px/" + BOX.line + "px var(--tv-font)", background: "color-mix(in srgb, var(--tv-panel) 92%, transparent)", border: "1px solid var(--tv-accent)", borderRadius: "min(var(--am-radius, 4px), 6px)", color: "color-mix(in srgb, var(--tv-text) 62%, var(--tv-muted))", pointerEvents: "auto", cursor: "pointer", zIndex: 2 });
    Object.assign(ptr.style, { position: "absolute", left: 0, top: 0, height: "1px", background: "var(--tv-accent)", transformOrigin: "0 0", pointerEvents: "none" });
    Object.assign(name.style, { display: "block", color: "var(--tv-accent)", overflowWrap: "anywhere" });
    Object.assign(cmd.style, { display: "block", whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: BOX.lines * BOX.line + "px", overflow: "hidden" });
    Object.assign(more.style, { color: "var(--tv-muted)", fontStyle: "normal" });
    b.append(ptr, name, cmd, more);
    b.addEventListener("pointerenter", () => hold(x, "over", true)); b.addEventListener("pointerleave", () => hold(x, "over", false));
    b.addEventListener("focus", () => hold(x, "focus", true)); b.addEventListener("blur", () => hold(x, "focus", false));
    layer.append(b); all.set(c.id, x);
  }
  // drops those whose time is over; true when one went
  function tick() { const t = Date.now(), n = all.size; all.forEach((x, id) => { if (gone(x, t)) drop(id); }); return all.size !== n; }
  // `taken` gets the place of every box; `ways` are the paths that are drawn now
  function draw({ taken, panels, bodies, ways, W, H, project, at, nearest }) {
    tick(); if (!all.size || layer.closest("[data-hide-calls]")) return;        // hidden with the call labels: they take no place
    const t = Date.now(), byId = new Map(ways.map((o) => [o.w.c.id, o]));
    const size = (x) => {
      x.b.style.maxWidth = "min(calc(" + BOX.chars + "ch + 22px), " + (W - BOX.margin) + "px)";
      x.more.hidden = x.cmd.scrollHeight <= x.cmd.clientHeight + 1; return [x.b.offsetWidth, x.b.offsetHeight];
    };
    const put = (x, o) => {
      const [w, h] = size(x), mid = o && project(at(o.out, o.L * 0.5)), [px, py] = mid ? [mid.x, mid.y] : [(x.last[0] + x.last[2]) / 2, (x.last[1] + x.last[3]) / 2];
      const ends = o ? [at(o.out, 0), o.go ? at(o.go, o.D) : at(o.out, o.L)].map((pos) => project(pos)).filter((p) => p.ok).map((p) => [p.x - BOX.end[0] / 2, p.y - BOX.end[1] / 2, p.x + BOX.end[0] / 2, p.y + BOX.end[1] / 2]) : [];
      return nearest(px, py, w, h, taken.concat(bodies, ends)) || nearest(px, py, w, h, taken);        // ends and agents: kept free if there is room
    };
    // those that have a place stay there, unless the stage or a panel took it
    const again = [];
    all.forEach((x, id) => {
      if (!x.rect) return; const [w, h] = size(x), r = [x.rect[0], x.rect[1], x.rect[0] + w, x.rect[1] + h];
      x.rect = r; if (r[0] < 4 || r[1] < 4 || r[2] > W - 4 || r[3] > H - 4 || panels.some((p) => over(r, p))) again.push([x, id]); else taken.push(grown(r));
    });
    again.forEach(([x, id]) => {
      x.last = x.rect; const r = put(x, byId.get(id)); x.rect = r; if (r) { taken.push(grown(r)); return; }
      x.wait = t; x.b.style.visibility = "hidden"; if (x.b.contains(document.activeElement)) stage.focus({ preventScroll: true });
      hold(x, "over", false); hold(x, "focus", false);
    });
    const placed = () => [...all].filter(([, x]) => x.rect), oldest = (list) => list.find(([, x]) => !held(x));
    all.forEach((x, id) => {
      const o = byId.get(id); if (x.rect || (!o && !x.last)) return;
      const r = put(x, o); if (!r) return;
      if (placed().length >= BOX.max) { const old = oldest(placed()); if (old) drop(old[0]); }
      if (!x.placed) { x.placed = true; x.since = t; x.from = t + BOX.hold; }
      x.rect = r; taken.push(grown(r)); x.b.style.visibility = "visible";
      for (let list = placed().filter(([, y]) => full(y, t)); list.length > BOX.full; list = placed().filter(([, y]) => full(y, t))) {
        const old = oldest(list); if (!old) break; if (calm()) drop(old[0]); else old[1].from = t;
      }
    });
    all.forEach((x, id) => {
      if (!x.rect) return; const r = x.rect, o = byId.get(id), p = o && project(at(o.out, o.L * 0.5));
      x.b.style.transform = "translate(" + r[0].toFixed(1) + "px," + r[1].toFixed(1) + "px)"; x.b.style.opacity = opacity(x, t).toFixed(2); x.ptr.hidden = !(p && p.ok); if (x.ptr.hidden) return;
      const qx = Math.max(r[0], Math.min(r[2], p.x)), qy = Math.max(r[1], Math.min(r[3], p.y));
      Object.assign(x.ptr.style, { width: Math.hypot(p.x - qx, p.y - qy).toFixed(1) + "px", transform: "translate(" + (qx - r[0] - 1).toFixed(1) + "px," + (qy - r[1] - 1).toFixed(1) + "px) rotate(" + Math.atan2(p.y - qy, p.x - qx).toFixed(3) + "rad)" });
    });
  }
  return {
    born, tick, draw,
    has: (id) => !!(all.get(id) && all.get(id).rect),
    get size() { return all.size; },
    keep: (ids) => all.forEach((x, id) => { if (!ids.has(id)) drop(id); }),
    clear: () => all.forEach((x, id) => drop(id)),
    state: () => [...all].filter(([, x]) => x.rect).map(([id, x]) => ({ id, op: Number(opacity(x, Date.now()).toFixed(2)), rect: x.rect, held: held(x) })),
  };
}
