// The findings filter row of the call paths: one toggle per kind of finding in the run, and "labels: breached only".
// It reads and writes only through paths-model.js.
import { pathState, setPath, onPath } from "../paths-model.js";
import { stylesheet, levelWord } from "../model.js";

const CSS = new URL("../findrow.css", import.meta.url).href;
const SHOWN = 8;

// The word a finding is filtered by.  The scene hides by the same one.
export const kindOf = f => String(f.rule || levelWord(f));

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

// findingsRow(parent, api) -> { update(model), destroy() }.  Hidden when the run has no findings and at level min.
export function findingsRow(parent, api) {
  const box = el("div", "cp-find");
  box.setAttribute("role", "group");
  box.setAttribute("aria-label", "finding filters");
  parent.append(box);
  let kinds = [], rows = [], sig = "[]";
  box.hidden = true;

  const toggle = k => {
    const hide = new Set(pathState.hideKinds);
    if (hide.has(k)) hide.delete(k);
    else hide.add(k);
    setPath({ hideKinds: [...hide] });
  };

  const kindButton = k => {
    const b = el("button", "cp-kind", k);
    b.type = "button";
    b.dataset.kind = k;
    b.onclick = () => toggle(k);
    return b;
  };

  // the buttons are rebuilt when the run's list of kinds changes; the state of each is written by sync()
  function build(model) {
    kinds = [...new Set((model.findings || []).map(kindOf))];
    if (JSON.stringify(kinds) === sig) return;
    sig = JSON.stringify(kinds);
    box.replaceChildren();
    rows = [];
    if (!kinds.length) { box.hidden = true; return; }
    box.append(el("span", "cp-lab", "FINDINGS"));
    const shown = kinds.slice(0, SHOWN), rest = kinds.slice(SHOWN);
    for (const k of shown) { const b = kindButton(k); rows.push(b); box.append(b); }
    if (rest.length) {
      const more = el("button", "cp-more", "+" + rest.length + " more");
      more.type = "button";
      more.setAttribute("aria-expanded", "false");
      const list = el("span", "cp-more-list");
      list.hidden = true;
      for (const k of rest) { const b = kindButton(k); rows.push(b); list.append(b); }
      more.onclick = () => {
        list.hidden = !list.hidden;
        more.setAttribute("aria-expanded", String(!list.hidden));
      };
      box.append(more, list);
    }
    const sw = el("button", "cp-switch", "labels: breached only");
    sw.type = "button";
    sw.setAttribute("role", "switch");
    sw.onclick = () => setPath({ breachedLabelsOnly: !pathState.breachedLabelsOnly });
    box.append(sw);
    rows.push(sw);
    sync();
  }

  function sync() {
    box.hidden = !kinds.length || pathState.level === "min";
    for (const b of rows) {
      if (b.classList.contains("cp-switch")) b.setAttribute("aria-checked", String(!!pathState.breachedLabelsOnly));
      else b.setAttribute("aria-pressed", String(!pathState.hideKinds.includes(b.dataset.kind)));
    }
  }

  const off = onPath(sync);
  stylesheet(CSS);

  return {
    update(m) {
      build(m);
    },
    destroy() {
      off();
      box.remove();
    },
  };
}
