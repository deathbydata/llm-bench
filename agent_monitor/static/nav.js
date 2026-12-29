// The navigation of the card (contract, "Card navigation"): previous and next exploit, and the steps through this one.
// It knows no view and no kind of selection: it draws what steps() and sequence() of model.js give, and hands a selection to onGo.
import { h, add } from "./model.js";

const PART = { endpoint: "way in", vuln: "weakness", evidence: "evidence", layer: "layer", asset: "asset", agent: "agent", calls: "calls" };
const target = step => step && { ...step.select, focus: step.focus };

// A button at an end keeps its place and the focus; it only does nothing.
function arrow(key, glyph, label, keyName, to, onGo) {
  const b = h("button", "sq", glyph);
  b.dataset.key = b.dataset.nav = key;
  b.setAttribute("aria-label", label);
  b.setAttribute("aria-keyshortcuts", keyName);
  b.title = `${label} (${{ ArrowLeft: "left arrow", ArrowRight: "right arrow" }[keyName] || keyName})`;
  if (to) b.onclick = () => onGo(to); else b.setAttribute("aria-disabled", "true");
  return b;
}

export function nav(steps, sequence, at, onGo) {
  const box = h("nav", "nav"), step = steps[at];
  box.setAttribute("aria-label", "exploit");
  if (sequence.ids.length) {
    const where = add(h("span", "lab one"), "EXPLOIT ", h("b", "", sequence.text), sequence.scope ? " " + sequence.scope : null), what = h("span", "what one", sequence.label);
    where.dataset.nav = "position"; what.title = sequence.label;
    box.append(add(h("div", "nrow"), add(h("div", "grow"), where, what),
      arrow("prev", "<<", "Previous exploit", "[", sequence.prev, onGo), arrow("next", ">>", "Next exploit", "]", sequence.next, onGo)));
  }
  if (steps.length > 1) {
    const track = h("ol", "track");
    steps.forEach((s, i) => {
      const b = add(h("button"), h("i")), li = add(h("li", [i < at ? "past" : i === at ? "here" : "", s.kind === "layer" || s.kind === "asset" ? "deep" : ""].join(" ").trim()), b);
      b.dataset.step = s.id; b.dataset.key = "step-" + i;
      b.title = `${PART[s.kind] || s.kind}: ${s.label}`;
      b.setAttribute("aria-label", `Step ${i + 1} of ${steps.length}, ${b.title}`);
      if (i === at) b.setAttribute("aria-current", "step");
      b.onclick = () => onGo(target(s));
      track.append(li);
    });
    const part = add(h("span", "lab one"), (PART[step.kind] || step.kind).toUpperCase() + " ", h("b", "", `${at + 1} of ${steps.length}`)), what = h("span", "what one", step.label);
    what.dataset.nav = "step"; what.title = step.label;
    box.append(track, add(h("div", "nrow now"), add(h("div", "grow"), part, what),
      arrow("back", "<", "Step back", "ArrowLeft", target(steps[at - 1]), onGo), arrow("forward", ">", "Step forward", "ArrowRight", target(steps[at + 1]), onGo)));
  }
  return box;
}

// Left and right step, [ and ] change the exploit, Escape closes; card is {steps, sequence, at}, or null when none is open.
// Called before the views get the key, so that an arrow means the same whatever was clicked last.
export function navKeys(e, card, onGo) {
  if (!card || e.defaultPrevented || e.isComposing || e.metaKey || e.shiftKey || (e.ctrlKey !== e.altKey)) return;       // both: AltGr, which types [ on many keyboards
  if (e.target.closest?.("input, textarea, select, [contenteditable]")) return;
  const { steps, sequence, at } = card;
  let to;
  if (e.key === "Escape") to = null;
  else if (e.key === "ArrowLeft" || e.key === "ArrowRight") { if (steps.length < 2) return; to = target(steps[at + (e.key === "ArrowLeft" ? -1 : 1)]); }
  else if (e.key === "[" || e.key === "]") { if (!sequence.ids.length) return; to = e.key === "[" ? sequence.prev : sequence.next; }
  else return;
  e.preventDefault(); e.stopPropagation();
  if (to || e.key === "Escape") onGo(to);
}
