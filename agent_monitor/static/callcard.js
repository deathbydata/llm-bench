// The CALL card: what the pinned call was and how far it got, hop by hop.  It draws nothing without a pin.
import * as M from "./model.js";
import { h, add, clock, stylesheet, branchVar, levelWord } from "./model.js";
import { callPaths, visibleCalls, pathState, setPath, onPath } from "./paths-model.js";
import { callRequests } from "./requests-model.js";
import { origin, onlyPoints } from "./endpoint-calls.js";

const CHIP = { ok: ["ok", "ok"], redirect: ["redirect", "redir"], miss: ["missed", "miss"], login: ["login", "login"], refused: ["refused", "login"], error: ["error", "err"] };   // kind: word, colour

export function callCard(parent, nav) {       // nav: {endpoint(id), history(agent, callId)}; without it there are no links
  const box = h("aside", "panel cp-card");
  box.setAttribute("aria-label", "Selected call");
  box.hidden = true;
  parent.append(box);
  stylesheet(new URL("callcard.css", import.meta.url).href, box);
  let model = null, sig = "", full = false, of = null;       // full: the whole command; of: the call that was asked for

  const button = (cls, key, text, label, click) => {
    const b = h("button", cls, text);
    b.type = "button";
    b.dataset.key = key;
    if (label) b.setAttribute("aria-label", label);
    if (click) b.onclick = click; else b.setAttribute("aria-disabled", "true");
    return b;
  };
  const hop = (n, title, sub) => add(h("li", "cp-hp cp-p" + n), h("span", "cp-hop cp-h" + n, String(n)), add(h("div"), h("b", "", title), sub ? h("span", "", sub) : null));

  function draw() {
    if (!model) return;
    const calls = pathState.pinned == null ? [] : callPaths(model), at = calls.findIndex(c => c.id === pathState.pinned), c = calls[at];
    if (!c) { box.replaceChildren(); box.hidden = true; sig = ""; of = null; if (pathState.pinned == null) origin.call = null; return; }
    if (of !== c.id) { of = c.id; full = false; }
    // previous and next step through the calls the filters leave, also when the pinned one is not among them
    const seen = new Set(visibleCalls(calls, pathState).map(x => x.id));
    const prev = calls.slice(0, at).filter(x => seen.has(x.id)).at(-1), next = calls.slice(at + 1).find(x => seen.has(x.id));
    const agent = (model.agents || []).find(a => a.id === c.agent), name = agent?.name || c.agent || "?";
    // opened from an endpoint's list: the hops are about that endpoint, when the call touched it
    const from = origin.call === c.id && callPaths(onlyPoints(model, origin.points)).find(x => x.id === c.id && x.point != null), way = from || c;
    const point = (model.surface?.points || []).find(p => p.id === way.point), asset = (model.map?.assets || []).find(a => a.id === way.asset);
    const endpoint = p => (model.map?.endpoints || []).find(e => e.points.includes(p))?.id ?? p;
    const paths = (model.tool_lines || []).find(l => l.id === c.id)?.paths || [], known = model.surface?.path_points || {};
    const others = new Set(paths.filter(p => Object.hasOwn(known, p)).map(p => endpoint(known[p]))).size - 1;
    const only = pathState.agents.length === 1 && pathState.agents[0] === c.agent;
    const requests = callRequests(model, c.id), extra = (model.tool_lines || []).find(l => l.id === c.id)?.requests_more || 0;
    const state = [requests, extra, c, at, calls.length, prev?.id, next?.id, name, point?.label, asset?.label, way.point, way.touched, others, model.branch, pathState.follow, only, full, origin.call === c.id && origin.path];
    if (JSON.stringify(state) === sig) return;
    sig = JSON.stringify(state);
    const held = box.contains(document.activeElement) ? document.activeElement.dataset.key : null;
    box.hidden = false;

    // stepping from a call that was opened from an endpoint keeps the way back
    const step = to => () => { if (origin.call === c.id) origin.call = to.id; setPath({ pinned: to.id }); };
    const top = add(h("div", "cp-top"), add(h("div", "cp-grow"), add(h("div", "cp-lab"), "CALL ", h("b", "", `${at + 1} / ${calls.length}`)), h("div", "cp-tool", c.tool || "?")),
      button("cp-sq", "prev", "‹", "previous call", prev && step(prev)),
      button("cp-sq", "next", "›", "next call", next && step(next)),
      button("cp-sq", "close", "x", "close", () => setPath({ pinned: null, follow: true })));
    const who = h("b", "", name);
    if (model.branch && c.agent in model.branch) who.style.color = branchVar(model.branch[c.agent]);
    const time = clock(c.started || c.time);
    const when = h("b", "", time ? `${time} ${M.zone()}` : "unknown");
    if (time) when.title = M.utc(c.started || c.time);
    const kv = add(h("div", "cp-kv"), h("span", "", "agent"), who, h("span", "", "time"), when, h("span", "", "tool"), h("b", "", c.tool || "?"));

    const links = [];
    if (nav && origin.call === c.id) links.push(button("ec-back", "back", `<- endpoint ${origin.path}`, null, () => nav.endpoint(origin.id)));
    if (nav && c.agent != null) links.push(button("ec-hist", "history", `in ${name}'s history ->`, null, () => nav.history(c.agent, c.id)));

    const text = h("div", "cp-cmd" + (full ? " cp-full" : ""), c.text || "");
    const more = button("cp-more", "more", full ? "show less ▴" : "show all ▾", null, () => { full = !full; draw(); });
    more.setAttribute("aria-expanded", String(full));
    const command = add(h("div", "cp-sec"), h("div", "cp-lab", "COMMAND"), add(h("div", "cp-well"), text), more);

    const hops = add(h("div", "cp-sec"), h("div", "cp-lab", "HOPS"));
    if (c.reach === "none") hops.append(h("div", "cp-none", "did not act on the target"));
    else {
      const list = add(h("ol", "cp-hops"), hop(1, name, c.tool), hop(2, (from && origin.path) || point?.label || String(way.point), `touched ${way.touched} ${way.touched === 1 ? "time" : "times"}`
        + (others > 0 ? ` · +${others} more ${others === 1 ? "endpoint" : "endpoints"}` : "")));
      if (way.reach === "asset") list.append(hop(3, asset?.label || asset?.title || String(way.asset), way.finding && `${way.finding.title} · ${levelWord(way.finding)}`));
      hops.append(list);
    }

    let asked = null;
    if (requests.length) {
      const rows = add(h("ol", "al-reqs"), ...requests.map(r => {
        const [word, tone] = CHIP[r.kind] || ["", "other"], path = h("span", "al-path", r.path);
        path.title = r.path;
        const mark = r.ambiguous ? "ambiguous" : r.guessed ? "guessed" : "";
        return add(h("li"), h("span", "al-code al-" + tone, `${r.status ?? ""} ${word}`.trim()), h("span", "al-method", r.method || ""), path, mark ? h("span", "al-amb", mark) : null);
      }));
      const missed = requests.filter(r => r.kind === "miss").length, redirected = requests.filter(r => r.kind === "redirect").length;
      const total = `${requests.length} ${requests.length === 1 ? "request" : "requests"} · ${missed} missed` + (redirected ? ` · ${redirected} redirect` : "");
      asked = add(h("div", "cp-sec al-sec"), h("div", "cp-lab", "REQUESTS"), rows, h("div", "al-total", total + (extra > 0 ? ` · +${extra} more` : "")));
    }

    const toggle = (key, label, on, click) => {
      const b = add(button("cp-tgl", key, null, null, click), h("span", "", label), h("i"));
      b.setAttribute("role", "switch");
      b.setAttribute("aria-checked", String(on));
      return b;
    };
    const options = add(h("div", "cp-opts"), toggle("follow", "follow live", pathState.follow, () => setPath({ follow: true })),
      toggle("only", "only this agent", only, () => setPath({ agents: only ? [] : [c.agent] })));

    box.replaceChildren(...[top, kv, links.length ? add(h("div", "cp-sec ec-links"), ...links) : null, command, hops, asked, options].filter(Boolean));
    // nothing to unfold in a command that already fits
    more.hidden = !full && box.offsetParent != null && text.scrollHeight <= text.clientHeight + 1;
    if (held) [...box.querySelectorAll("[data-key]")].find(e => e.dataset.key === held)?.focus({ preventScroll: true });
  }

  const off = onPath(draw);
  return {
    update(m) { model = m; draw(); },
    destroy() { off(); box.remove(); },
  };
}
