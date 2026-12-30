// What a plugin brings to the page (docs/contracts/agent-monitor-plugin.md, sections 5 and 6): theme.css and view.js.
// The theme is read, not linked: only the documented tokens with plain values get through.  A hook gets copies and gives data;
// one that throws, or gives something else than it promised, is dropped with a note, and the page goes on without it.
import { h, add } from "./model.js";

const colour = v => CSS.supports("color", v), one = (...words) => v => words.includes(v);
const font = v => CSS.supports("font-family", v), length = v => /^\d{1,2}(\.\d+)?px$/.test(v), shadow = v => CSS.supports("box-shadow", v);
export const TOKENS = {
  ...Object.fromEntries(["accent", "accent-dim", "bg", "panel", "line", "text", "muted", "st-running", "st-waiting", "st-done", "st-failed", "st-stopped",
    "lv-critical", "lv-error", "lv-warning", "lv-note", "pt-untested", "pt-clean", "pt-vulnerable", "pt-blocked", "branch-1", "branch-2", "branch-3", "branch-4", "branch-5", "branch-6",
    "lane-a", "lane-b", "lane-c", "lane-d"].map(k => ["--am-" + k, colour])),
  "--am-font-data": font, "--am-font-ui": font, "--am-glow": shadow, "--am-radius": length,
  "--am-node-shape": one("circle", "hex", "square"), "--am-edge-style": one("curve", "elbow", "straight"), "--am-texture": one("dots", "grid", "scan", "none"),
};
const WAIT = 4000, TRIES = 3;

// The tokens a theme sets under its own [data-plugin], and how much of it was left out.
export function readTheme(text, name) {
  const sheet = new CSSStyleSheet(), tokens = new Map();
  let ignored = (text.match(/@import/gi) || []).length;         // the browser drops these itself
  sheet.replaceSync(text);
  for (const rule of sheet.cssRules) {
    if (!(rule instanceof CSSStyleRule) || rule.selectorText !== `[data-plugin="${name}"]`) { ignored++; continue; }
    ignored += rule.cssRules?.length || 0;
    for (const key of rule.style) {
      const value = rule.style.getPropertyValue(key).trim();
      if (Object.hasOwn(TOKENS, key) && value.length <= 200 && !/url|image|src\s*\(|(var|env|attr)\s*\(|[\\{};]|^(inherit|initial|unset|revert|revert-layer)$/i.test(value) && TOKENS[key](value)) tokens.set(key, value); else ignored++;
    }
  }
  return { tokens, ignored };
}

/* ---------------------------------------------------------------- what each hook may give back */
class Wrong extends Error {}
const need = (good, what) => { if (!good) throw new Wrong(what); };
const plain = v => typeof v === "string" || (typeof v === "number" && isFinite(v));
const text = (v, n) => { need(plain(v), "not text"); return String(v).replace(/\s+/g, " ").trim().slice(0, n); };
const TONES = ["", "accent", "warn", "error", "muted"];
const tone = v => { need(v === undefined || TONES.includes(v), "unknown tone"); return v || ""; };
const none = v => v === null || v === undefined;
const array = (v, n) => { need(Array.isArray(v) && v.length <= n, "not a short list"); return v; };
const thing = v => { need(v && typeof v === "object" && !Array.isArray(v), "not an object"); return v; };

const chips = v => none(v) ? null : array(v, 6).map(c => plain(c) ? { label: "", value: text(c, 24), tone: "" } : { label: text(thing(c).label ?? "", 16), value: text(c.value, 24), tone: tone(c.tone) });
const line = v => none(v) ? null : plain(v) ? { lead: "", text: text(v, 200), tone: "" } : { lead: text(thing(v).lead ?? "", 60), text: text(v.text, 200), tone: tone(v.tone) };
const steps = v => array(v, 24).map(s => ({ id: text(thing(s).id, 60), label: text(s.label ?? s.id, 40) }));
// an emblem on a 24 by 24 grid: stroke paths, and paths that are filled
const paths = v => array(v ?? [], 8).map(d => { need(typeof d === "string" && d.length <= 600 && /^[Mm][MmLlHhVvCcSsQqTtAaZz0-9eE ,.+-]*$/.test(d), "not a path"); return d; });
const emblem = v => ({ stroke: paths(thing(v).stroke), fill: paths(v.fill) });
const panels = v => array(v, 6).map(p => {
  const { id, title, render } = thing(p);
  need(typeof id === "string" && /^[a-z0-9-]{1,30}$/.test(id) && typeof render === "function", "a panel without an id or render");
  return { id, title: text(title ?? id, 40), render };
});

const BAD_TAGS = "script,style,link,meta,base,iframe,object,embed,form,template,img,image,video,audio,source,track,use,foreignObject,animate,set";
function panelBody(v) {
  if (none(v)) return h("div", "empty mono", "none yet");
  if (plain(v)) return h("div", "item content", String(v).slice(0, 4000));
  if (v instanceof Node) {
    need(v instanceof HTMLElement || v instanceof SVGElement, "not an element");
    need(!v.isConnected || v.parentElement?.closest("[data-panel]"), "a part of the page");
    const all = [v, ...v.querySelectorAll("*")];
    need(all.length <= 5000, "too many elements");
    for (const e of all) {
      need(!e.matches(BAD_TAGS), "an element that may not be used");
      for (const a of e.attributes) need(!/^on/i.test(a.name) && !/(^|:)(href|src|srcdoc|action|formaction)$/i.test(a.name) && !/url\s*\(/i.test(a.value), "an attribute that may not be used");
    }
    return v;
  }
  return add(h("div", "rows"), ...array(thing(v).rows, 200).map(r => add(h("div", "item kv mono"), h("span", "grow", text(thing(r).label ?? "", 120)), h("span", "tone-" + (tone(r.tone) || "plain"), text(r.value ?? "", 200)))));
}

const KINDS = { nodeChips: "function", nodeLine: "function", agentOrder: "function", surfaceLabel: "function", panels: "function", sequence: "object", emblem: "object" };

export function createLook(onChange) {
  let now = { name: null, key: "" }, hooks = {}, notes = new Map(), rev = 0, load = 0, waiting = null, sheet = null;
  const root = document.documentElement, kept = new Map();       // panel id -> {sig, body}

  const note = (what, why) => { what = what.slice(0, 40); if (!notes.has(what) && notes.size < 20) { notes.set(what, why); console.warn(`plugin ${now.name}: ${what} ${why}`); } };
  const drop = (hook, e) => { delete hooks[hook]; note(hook, e instanceof Wrong ? `gave ${e.message}, dropped` : "failed, dropped"); };
  const run = (hook, read, ...args) => { try { return read(hooks[hook](...args)); } catch (e) { drop(hook, e); return undefined; } };
  const changed = () => { rev++; kept.clear(); onChange(); };

  // the one thing a view.js can call; only the file being loaded now is heard
  window.AM = Object.freeze({ contract: 1, plugin(name, given) { if (waiting && name === waiting.name) waiting.take(given); } });

  function wear(name, tokens) {
    document.adoptedStyleSheets = document.adoptedStyleSheets.filter(s => s !== sheet);
    sheet = null;
    if (tokens?.size) {
      sheet = new CSSStyleSheet();
      sheet.insertRule(`:root[data-plugin="${name}"] {}`);
      for (const [k, v] of tokens) sheet.cssRules[0].style.setProperty(k, v);
      document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
    }
    root.dataset.plugin = name;
  }

  const late = ms => new Promise((_, no) => setTimeout(no, ms, new Error("no answer")));
  async function tries(ask) { for (let n = 1; ; n++) try { return await ask(); } catch (e) { if (n === TRIES || (e.message === "no answer" && n === 2)) throw e; } }

  async function theme(name, mine) {
    let read = null;
    try {
      const css = await tries(async () => { const r = await fetch(`/api/plugin/${name}/theme.css`, { signal: AbortSignal.timeout(WAIT) }); if (!r.ok) throw new Error("HTTP " + r.status); return r.text(); });
      read = readTheme(css, name);
    } catch (e) { if (mine === load) note("theme.css", "did not load"); }
    if (mine !== load) return;
    if (read?.ignored) note("theme.css", `has ${read.ignored} ${read.ignored === 1 ? "entry" : "entries"} that a theme may not set, left out`);
    wear(name, read?.tokens);
    changed();
  }

  async function script(name, mine) {
    let given = null;
    try {
      await tries(() => {
        waiting = { name, take: v => { if (mine === load) given = v; } };
        return Promise.race([import(`/api/plugin/${name}/view.js?load=${mine}-${Math.random().toString(36).slice(2)}`), late(WAIT)]);     // a new address each time: a module runs once per address
      });
    } catch (e) { given = null; if (mine === load) note("view.js", e.message === "no answer" ? "did not finish loading" : "did not load"); }
    if (mine !== load) return;
    waiting = null;
    try {
      if (given) for (const k of Object.keys(thing(given))) {
        if (!Object.hasOwn(KINDS, k)) { note(k, "is not a hook"); continue; }
        if (typeof given[k] !== KINDS[k]) { note(k, "is not what the contract says, dropped"); continue; }
        hooks[k] = given[k];
        try { if (k === "sequence") hooks[k] = steps(given[k]); if (k === "emblem") hooks[k] = emblem(given[k]); } catch (e) { drop(k, e); }
      } else if (!notes.has("view.js")) note("view.js", "registered nothing under this plugin's name");
    } catch (e) { hooks = {}; note("view.js", "gave no hooks"); }
    if (hooks.panels) hooks.list = run("panels", panels) || [];
    changed();
  }

  function use(plugin) {
    const key = JSON.stringify([plugin.name, plugin.looks]);
    if (key === now.key) return;
    now = { name: plugin.name, key };
    hooks = {}; notes = new Map(); kept.clear(); waiting = null; rev++;
    const mine = ++load;
    // the last theme stays on until the next one is read, so that a switch does not flash through the base colours
    if (plugin.looks.includes("theme.css")) theme(plugin.name, mine); else wear(plugin.name, null);
    if (plugin.looks.includes("view.js")) script(plugin.name, mine);
  }

  // siblings in the plugin's order; the list itself stays parent before child
  function order(agents) {
    const copy = new Map(agents.map(a => [a.id, structuredClone(a)])), groups = new Map();       // the hook sees the copies only: one that changes them changes nothing here
    for (const a of agents) { const p = copy.has(a.parent) ? a.parent : null; groups.set(p, [...groups.get(p) || [], a]); }
    for (const g of groups.values()) g.sort((a, b) => { const v = hooks.agentOrder(copy.get(a.id), copy.get(b.id)); need(typeof v === "number" && !isNaN(v), "no number"); return v; });
    const out = [], seen = new Set(), walk = a => { if (seen.has(a.id)) return; seen.add(a.id); out.push(a); (groups.get(a.id) || []).forEach(walk); };
    (groups.get(null) || []).forEach(walk);
    agents.forEach(walk);
    return out;
  }

  function dress(m) {
    use(m.plugin);
    m.look = rev;
    m.sequence = { ...m.sequence, steps: (Array.isArray(m.sequence.steps) ? m.sequence.steps : []).filter(s => s && typeof s === "object") };
    if (hooks.agentOrder) try { m.agents = order(m.agents); } catch (e) { drop("agentOrder", e); }
    if (hooks.nodeChips || hooks.nodeLine) m.agents = m.agents.map(a => {
      const fig = m.figures[a.id] || {}, out = { ...a };
      if (hooks.nodeChips) out.chips = run("nodeChips", chips, structuredClone(a), structuredClone(fig));
      if (hooks.nodeLine) out.line = run("nodeLine", line, structuredClone(a), structuredClone(fig));
      return out;
    });
    if (hooks.surfaceLabel) m.surface = { ...m.surface, points: m.surface.points.map(p => { const short = hooks.surfaceLabel && run("surfaceLabel", v => none(v) ? "" : text(v, 80), structuredClone(p)); return short ? { ...p, short } : p; }) };
    if (hooks.sequence && m.plugin.capabilities.includes("sequence")) {
      const by = new Map(m.sequence.steps.map(s => [s.id, s])), named = new Set(hooks.sequence.map(s => s.id));
      m.sequence = { current: m.sequence.current, steps: [...hooks.sequence.map(s => ({ state: "todo", ...by.get(s.id), ...s })), ...m.sequence.steps.filter(s => !named.has(s.id))] };
    }
    m.emblem = hooks.emblem || null;
    m.panels = (hooks.list || []).map(p => ({ id: p.id, title: p.title }));
    m.look_notes = [...notes].map(([what, why]) => `${what} ${why}`);
    return m;
  }

  // The body of one of the plugin's panels, made again only when the run's data changed.  null: the panel is gone.
  function panel(id, m) {
    const p = (hooks.list || []).find(x => x.id === id);
    if (!p) return null;
    const { run: r, agents, figures, plan, notes: wiki, findings, surface, usage, sequence } = m, data = { run: r, agents, figures, plan, notes: wiki, findings, surface, usage, sequence }, sig = JSON.stringify(data);
    if (kept.get(id)?.sig === sig) return kept.get(id).body;
    try {
      const body = panelBody(p.render(structuredClone(data)));
      kept.set(id, { sig, body });
      return body;
    } catch (e) {
      hooks.list = hooks.list.filter(x => x !== p);
      note("panel " + id, e instanceof Wrong ? `gave ${e.message}, dropped` : "failed, dropped");
      kept.delete(id);
      setTimeout(onChange);
      return null;
    }
  }
  return { dress, panel };
}

export function drawEmblem(e, size = 24) {
  const NS = "http://www.w3.org/2000/svg", svg = document.createElementNS(NS, "svg");
  for (const [k, v] of [["viewBox", "0 0 24 24"], ["width", size], ["height", size], ["class", "emblem"], ["aria-hidden", "true"]]) svg.setAttribute(k, v);
  for (const [cls, list] of [["st", e.stroke], ["fi", e.fill]]) for (const d of list) { const p = document.createElementNS(NS, "path"); p.setAttribute("d", d); p.setAttribute("class", cls); svg.append(p); }
  return svg;
}
