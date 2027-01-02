// The view controls of the call paths: expand the view to the browser window, full screen, and the detail level.
// They read and write only through paths-model.js.
import { pathState, setPath, onPath } from "../paths-model.js";
import { stylesheet } from "../model.js";

const CSS = [new URL("../viewctl.css", import.meta.url).href];
const LEVELS = ["full", "less", "min"];
const PARTS = ["legend", "ticker", "paths", "labels", "calls"];
const SHOW_KEY = "am-show";      // the parts switched off, kept in the browser

function hiddenParts() {
  try { const v = JSON.parse(localStorage.getItem(SHOW_KEY)); return new Set(Array.isArray(v) ? v.filter(p => PARTS.includes(p)) : []); }
  catch { return new Set(); }
}

function button(cls, text, title) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "cp-btn " + cls;
  b.textContent = text;
  if (title) b.title = title;
  return b;
}

// viewControls(parent, api, { target }): `target` is the element that expands or goes full screen.
// Without a target, or where the Fullscreen API is missing or refused, the full screen button stays hidden.
export function viewControls(parent, api, { target = null } = {}) {
  const box = document.createElement("div");
  box.className = "cp-ctl";
  box.setAttribute("role", "group");
  box.setAttribute("aria-label", "view controls");

  const expand = button("cp-expand", "expand", "Fill the browser window");
  expand.setAttribute("aria-pressed", "false");
  const full = button("cp-full", "full screen", "Full screen");
  full.hidden = !(target && typeof target.requestFullscreen === "function" && document.fullscreenEnabled !== false);

  const lab = document.createElement("span");
  lab.className = "cp-lab";
  lab.textContent = "DETAIL";
  const seg = document.createElement("div");
  seg.className = "cp-seg";
  seg.setAttribute("role", "group");
  seg.setAttribute("aria-label", "detail level");
  const levels = LEVELS.map(v => {
    const b = button("cp-level", v, "Detail level: " + v);
    b.dataset.level = v;
    b.setAttribute("aria-pressed", "false");
    b.onclick = () => setPath({ level: v });
    return b;
  });
  seg.append(...levels);
  box.append(expand, full, lab, seg);

  // SHOW, at the far right of the row: each part is hidden by viewctl.css from an attribute on the view's root
  const show = document.createElement("div");
  show.className = "cp-show";
  show.setAttribute("role", "group");
  show.setAttribute("aria-label", "show parts");
  const showLab = document.createElement("span");
  showLab.className = "cp-lab";
  showLab.textContent = "SHOW";
  const root = target || parent, hidden = hiddenParts();
  const toggles = PARTS.map(p => {
    const b = button("cp-part", p, "Show or hide: " + p);
    b.dataset.part = p;
    b.onclick = () => {
      if (!hidden.delete(p)) hidden.add(p);
      try { localStorage.setItem(SHOW_KEY, JSON.stringify([...hidden])); } catch { /* not kept */ }
      apply();
    };
    return b;
  });
  const apply = () => toggles.forEach(b => {
    const off = hidden.has(b.dataset.part);
    b.setAttribute("aria-pressed", String(!off));
    root.toggleAttribute("data-hide-" + b.dataset.part, off);
  });
  show.append(showLab, ...toggles);
  apply();

  expand.onclick = () => setPath({ expanded: !pathState.expanded });
  const onKey = e => { if (e.key === "Escape" && pathState.expanded) setPath({ expanded: false }); };
  document.addEventListener("keydown", onKey);

  full.onclick = () => {
    if (document.fullscreenElement === target) document.exitFullscreen?.();
    else if (target) target.requestFullscreen().catch(() => { full.hidden = true; });
  };
  const onFs = () => full.setAttribute("aria-pressed", String(document.fullscreenElement === target));
  document.addEventListener("fullscreenchange", onFs);

  const sync = () => {
    const ex = !!pathState.expanded;
    expand.setAttribute("aria-pressed", String(ex));
    expand.textContent = ex ? "return" : "expand";
    target?.classList.toggle("cp-expanded", ex);
    levels.forEach(b => b.setAttribute("aria-pressed", String(b.dataset.level === pathState.level)));
  };
  const off = onPath(sync);
  sync();
  parent.prepend(box);
  parent.append(show);
  stylesheet(CSS[0]);

  return {
    update() {},
    destroy() {
      off();
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("fullscreenchange", onFs);
      target?.classList.remove("cp-expanded");
      box.remove();
      show.remove();
      PARTS.forEach(p => root.removeAttribute("data-hide-" + p));
    },
  };
}
