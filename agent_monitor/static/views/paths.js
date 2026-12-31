// The PATHS strip: one row per agent, a tick per call of the last ten minutes, and the chips that filter the paths.
import { h, add, clock, stylesheet, branchVar } from "../model.js";
import * as M from "../model.js";
import { callPaths, visibleCalls, pathState, setPath, onPath } from "../paths-model.js";

const SPAN = 600000, REACH = { none: "no target", endpoint: "endpoint", asset: "asset" }, OVER = ["done", "failed", "stopped"];

export function pathsStrip(parent) {
  const box = h("section", "cp-strip"), names = h("div", "cp-names"), lanes = h("div", "cp-lanes"), chips = h("div", "cp-chips");
  box.setAttribute("aria-label", "Call paths by agent");
  add(box, names, lanes, chips);
  box.hidden = true;
  parent.append(box);
  stylesheet(new URL("../paths.css", import.meta.url).href, box);
  let model = null, sig = "";

  function draw() {
    if (!model) return;
    const calls = callPaths(model), agents = model.agents || [];
    box.hidden = pathState.level === "min" || !calls.length;
    if (box.hidden) return;
    const last = Math.max(0, ...calls.map(c => Date.parse(c.started || c.time) || 0));
    const live = model.live !== false && model.run?.status === "running", end = live ? Math.max(Date.now(), last) : last;
    const over = new Set(agents.filter(a => OVER.includes(a.status)).map(a => a.id));
    const running = c => live && !c.ended && !!c.started && !over.has(c.agent);
    const utc = t => M.utc?.(t) ?? "";
    const shown = new Set(visibleCalls(calls, pathState).map(c => c.id)), newest = calls.at(-1).id;
    const ticks = calls.map(c => ({ c, x: 100 * (1 - (end - Date.parse(c.started || c.time)) / SPAN), run: running(c) }))
      .filter(t => t.x >= 0 || t.run).map(t => ({ ...t, x: Math.max(0, t.x) }));      // a running call that began before the window stays, at the left edge
    const next = JSON.stringify([ticks.map(t => [t.c.id, t.c.agent, t.c.reach, Math.round(t.x * 10), shown.has(t.c.id), t.run]), live, agents.map(a => [a.id, a.name]), model.branch, pathState.pinned, pathState.agents, pathState.targetOnly, end]);
    if (next === sig) return;
    sig = next;
    const held = box.contains(document.activeElement) ? document.activeElement.dataset.key : null;
    const hue = id => (model.branch && id in model.branch ? branchVar(model.branch[id]) : "var(--am-text)");
    const off = id => (pathState.agents.length && !pathState.agents.includes(id) ? " cp-dim" : "");

    names.replaceChildren(h("span", "cp-lab", "PATHS"));
    const axis = h("div", "cp-axis");
    axis.append(h("span", "cp-window", `last ${SPAN / 60000} min · ${M.zone?.() ?? "UTC"}`));
    for (const at of [6, 4, 2]) {
      const mark = h("span", "", clock(end - at * 60000).slice(0, 5));
      mark.style.left = (100 - at * 10) + "%";
      mark.title = utc(end - at * 60000);
      axis.append(mark);
    }
    const edge = h("span", live ? "cp-live" : "cp-last", live ? "live" : clock(end).slice(0, 5));
    if (!live) edge.title = utc(end);
    lanes.replaceChildren(add(axis, edge));
    chips.replaceChildren();
    for (const a of agents) {
      const name = h("span", "cp-name" + off(a.id), a.name || a.id);
      name.style.color = hue(a.id);
      names.append(name);
      const lane = h("div", "cp-lane" + off(a.id));
      lane.dataset.agent = a.id;
      for (const { c, x, run } of ticks.filter(t => t.c.agent === a.id)) {
        const tick = h("button", "cp-tk cp-" + c.reach + (c.id === newest ? " cp-now" : "") + (c.id === pathState.pinned ? " cp-pin" : "") + (shown.has(c.id) ? "" : " cp-dim"));
        tick.type = "button";
        tick.dataset.call = tick.dataset.key = c.id;
        tick.style.left = x + "%";
        if (run) { tick.classList.add("cp-run"); tick.style.width = (100 - x) + "%"; }
        tick.title = `${clock(c.started || c.time)} ${a.name || a.id} ${c.tool || ""} (${REACH[c.reach]})${run ? " running" : ""}`;
        if (utc(c.started || c.time)) tick.title += " · " + utc(c.started || c.time);
        tick.setAttribute("aria-label", tick.title);
        tick.setAttribute("aria-pressed", String(c.id === pathState.pinned));
        tick.onclick = () => setPath({ pinned: c.id });
        lane.append(tick);
      }
      lanes.append(lane);
      chips.append(chip(a.name || a.id, "agent:" + a.id, pathState.agents.includes(a.id), () =>
        setPath({ agents: pathState.agents.includes(a.id) ? pathState.agents.filter(i => i !== a.id) : [...pathState.agents, a.id] })));
    }
    chips.append(chip("target calls only", "target", pathState.targetOnly, () => setPath({ targetOnly: !pathState.targetOnly })));
    lanes.append(h("i", "cp-edge"));
    if (held) [...box.querySelectorAll("[data-key]")].find(e => e.dataset.key === held)?.focus({ preventScroll: true });
  }

  function chip(text, key, on, click) {
    const b = h("button", "cp-chip", text);
    b.type = "button";
    b.dataset.key = key;
    b.setAttribute("aria-pressed", String(on));
    b.onclick = click;
    return b;
  }

  const off = onPath(draw), timer = setInterval(() => { if (model?.run?.status === "running") draw(); }, 5000);       // the live edge moves on a quiet run too
  return {
    update(m) { model = m; draw(); },
    destroy() { off(); clearInterval(timer); box.remove(); },
  };
}
