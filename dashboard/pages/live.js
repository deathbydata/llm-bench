'use strict';
/* Live monitor: follows the newest active run (or the newest finished one).  Polls via Bench.liveFeed every 2 s. */
(function (B) {
  const { h, sv, S, fmtTime, trunc, emptyState, go, clipText, reasoningNode, msgNode, liveFeed } = B;
  const MAX_CARDS = 50, MAX_ROWS = 300;
  // The one rule for a section's summative score colour and PASS badge: green at every level but zero (red); PASS only at full marks.
  const scoreTone = B.scoreTone;
  // Whole-row detail fields [score, max] per module with a pass mark; speed-only modules (gen, prefill) have none.
  const DETAIL = { hard: ['hard_score', 10], tools: ['tools_ok', 10], agent: ['agent_score', 4], scan: ['scan_found', 'scan_total'], scanplus: ['scanplus_found', 'scanplus_total'], cap: ['cap_score', 'cap_total'], juiceshop: ['juice_solved', 'juice_total'] };
  const CASE_SETS = ['tools', 'cap', 'sast', 'sqli', 'xss'];
  function secScore(name, scores, total) {      // scores: Map label -> score event of this module attempt; -> {x, y} or null
    const fin = scores.get(name), d = fin && fin.detail && DETAIL[name] ? DETAIL[name] : null;
    if (d) { const g = (k) => (typeof k === 'number' ? k : fin.detail[k]); if (typeof g(d[0]) === 'number' && typeof g(d[1]) === 'number') return { x: g(d[0]), y: g(d[1]) }; }
    const ev = [...scores.values()].filter((e) => Array.isArray(e.checks) && e.checks.length);
    if (name === 'hard') { const e = scores.get('hard'); return e && Array.isArray(e.checks) && e.checks.length ? { x: e.checks.filter((k) => k && k.ok !== false).length, y: e.checks.length } : null; }
    if (CASE_SETS.includes(name)) { const mine = ev.filter((e) => e.label !== name); return mine.length ? { x: mine.filter((e) => e.checks.every((k) => k && k.ok !== false)).length, y: Math.max(typeof total === 'number' ? total : 0, mine.length) } : null; }
    if (name === 'scan' || name === 'scanplus' || name === 'agent') {
      const mine = ev.filter((e) => e.label !== name && !/ checks$/.test(e.label)); if (!mine.length) return null;
      return { x: mine.filter((e) => e.checks[0].ok !== false).length, y: name === 'agent' ? 4 : mine.length };
    }
    return null;
  }
  const fx = (v, d) => (typeof v === 'number' && isFinite(v) ? v.toFixed(d) : '-');
  const hms = (t) => new Date(t * 1000).toTimeString().slice(0, 8);
  const hhmmss = (s) => { s = Math.max(0, Math.round(s)); return [Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map((x) => String(x).padStart(2, '0')).join(':'); };
  const clock = (t) => { const d = new Date(t * 1000), td = new Date(), same = d.toDateString() === td.toDateString(), p2 = (x) => String(x).padStart(2, '0');
    return (same ? '' : d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ') + p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds()); };
  const mmss = (s) => { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };

  // the system prompt of a request: the system-role message among its new_messages (null when it has none)
  function sysText(e) {
    for (const m of e.new_messages || []) {
      if (!m || m.role !== 'system') continue;
      const c = m.content;
      return typeof c === 'string' ? c : Array.isArray(c) ? c.map((x) => (typeof x === 'string' ? x : (x && x.text) || '')).join('\n') : String(c == null ? '' : c);
    }
    return null;
  }
  const NOTE_EV = { hold: 1, release: 1, end_test: 1, force_end: 1 };
  // the engine records a loop_stopped problem before the end_test by which its cut-off guard ends a module (#170)
  function markGuard(evs) {
    const seen = new Set();
    for (const e of evs) {
      if (e.ev === 'run_start') seen.clear();
      else if (e.ev === 'module_start') seen.delete(e.module);
      else if (e.ev === 'problem' && e.kind === 'loop_stopped') seen.add(e.module);
      else if (e.ev === 'end_test') { e.guard = seen.has(e.module); seen.delete(e.module); }
    }
  }
  function noteText(e) {
    if (e.ev === 'compact') return 'context compacted: ' + (e.n_changed || 0) + ' tool result' + (e.n_changed === 1 ? '' : 's') + ', ' + Number(e.chars_before || 0).toLocaleString('en-US') + ' -> ' + Number(e.chars_after || 0).toLocaleString('en-US') + ' chars';
    if (e.ev === 'forced_final') return 'forced final (' + (e.why === 'end_test' ? 'End test' : e.why === 'turn_cap' ? 'turn cap' : String(e.why || 'forced').replace(/_/g, ' ')) + ')' + (e.late ? ', late' : '');
    if (e.ev === 'empty_retry') return 'empty reply sent again' + (e.n ? ' (retry ' + e.n + ')' : '') + (e.module ? ': ' + e.module : '');
    if (e.ev === 'hold') return 'held';
    if (e.ev === 'release') return 'released after ' + Math.round(e.held_s || 0) + ' s';
    if (e.ev === 'end_test' && e.op === 'retry') return 'test ended for a retry' + (e.module ? ': ' + e.module : '');
    if (e.ev === 'end_test' && e.op === 'goto') return 'test ended to go to ' + (e.module ? e.module : 'another test');
    if (e.ev === 'end_test' && e.guard) return 'loop stopped by the cut-off guard' + (e.module ? ': ' + e.module : '');
    if (e.ev === 'end_test') return 'test ended by user' + (e.mode ? ' (' + String(e.mode).replace(/_/g, ' ') + ')' : '') + (e.module ? ': ' + e.module : '');
    return 'test force-ended' + (e.module ? ': ' + e.module : '');
  }
  // events -> a small model (rebuilt from the full event list on each change; runs are a few thousand events at most)
  const contN = (label) => { const x = /\s(?:continue|re-ask|empty retry) (\d+)$/.exec(label || ''); return x ? +x[1] : 0; };     // a piece of the same turn: '<label> continue <n>', 're-ask <n>' or 'empty retry <n>'
  const att = (e) => e.attempt || 1;                  // a missing attempt means 1 (old recordings)
  function derive(evs) {
    const m = { start: null, end: null, mods: new Map(), atts: new Map(), kc: new Map(), pkey: new Map(), reqs: new Map(), order: [], turns: 0, contKeys: new Set(), reaskKeys: new Set(), emptyKeys: new Set(), problems: [], finals: [], scores: [], flags: new Map(), notes: [], pre: new Map(), fin: new Map(), cur: '', label: '', last: null, t0: 0, t1: 0, plan: null, endsAfterPlan: 0, pend: null, pendList: [], running: null, endAfter: null };
    const carry = new Map(), vers = new Map(); let prev = null;
    markGuard(evs);
    // mods: the CURRENT (last) attempt of each module; atts: every attempt, keyed 'module#attempt'
    const attOf = (mod, a) => { const k = mod + '#' + a; let x = m.atts.get(k); if (!x) { x = { name: mod, attempt: a, n: 0, state: 'queued' }; m.atts.set(k, x); const c = m.mods.get(mod); if (!c || a >= c.attempt) m.mods.set(mod, x); } return x; };
    const queue = (t) => { const q = m.mods.get(t); if (!q) attOf(t, 1); else if (q.state === 'dropped') { q.state = 'queued'; q.status = ''; } };
    for (const e of evs) {
      m.t1 = e.t || m.t1;
      if (e.ev === 'run_start') { m.start = e; m.t0 = e.t; for (const t of e.tests || []) { const p = (e.plans || {})[t] || []; const x = attOf(t, 1); x.total = p[0]; x.unit = p[1]; x.bounded = p[2]; } }
      else if (e.ev === 'module_start') { m.cur = e.module; m.running = e.module; const x = attOf(e.module, att(e)); x.state = 'running'; x.t0 = e.t; x.total = e.total; x.unit = e.unit; x.bounded = e.bounded; m.mods.set(e.module, x); }
      else if (e.ev === 'module_end') { if (m.running === e.module) m.running = null; const x = attOf(e.module, att(e)); x.status = e.status; x.headline = e.headline; x.seconds = e.seconds; x.tdone = e.t;
        x.state = e.status === 'ok' ? 'done' : /skipped/.test(e.status) ? 'skipped' : 'error'; if (m.plan && x === m.mods.get(e.module)) m.endsAfterPlan++; }
      else if (e.ev === 'plan') { m.plan = e; m.endsAfterPlan = 0; for (const t of e.modules || []) queue(t); }
      else if (e.ev === 'test_added') queue(e.module);
      else if (e.ev === 'test_dropped') { const q = m.mods.get(e.module); if (q && q.state === 'queued') { q.state = 'dropped'; q.status = 'dropped'; } }      // a test that never ran; a dropped pending retry keeps its result
      else if (e.ev === 'end_after') m.endAfter = { on: e.on === true, module: e.module };
      else if (e.ev === 'request') { const mod = e.module || '', a = att(e), r = { req: e, resp: null, tools: [], n: m.turns + 1, tag: '', at: a, key: mod + '#' + a, k: 0, cont: contN(e.label), afterCont: false, reask: /re-ask \d+$/.test(e.label || ''), afterReask: false, afterEmpty: false };
        if (r.cont) r.n = m.turns; else { m.turns++; r.afterCont = m.contKeys.has(r.key); r.afterReask = m.reaskKeys.has(r.key); r.afterEmpty = m.emptyKeys.has(r.key); r.k = (m.kc.get(r.key) || 0) + 1; m.kc.set(r.key, r.k); }
        const own = sysText(e); if (own !== null) carry.set(mod, own);
        const text = carry.has(mod) ? carry.get(mod) : null; let ver = 0;
        if (text !== null) { if (!vers.has(mod)) vers.set(mod, new Map()); const vm = vers.get(mod); if (!vm.has(text)) vm.set(text, vm.size + 1); ver = vm.get(text); }
        r.sys = { text, ver, changed: !!(prev && prev.mod === mod && prev.text !== text && text !== null) }; prev = { mod, text };
        m.reqs.set(e.id, r); m.order.push(e.id); m.label = e.label; }
      else if (e.ev === 'response') { const r = m.reqs.get(e.id); if (r) { r.resp = e; m.last = e; const x = m.atts.get(r.key); if (x && !r.cont) x.n++; } }
      else if (e.ev === 'tool_result') { const r = m.reqs.get(e.id); if (r) r.tools.push(e); for (const f of e.flags || []) if (!m.flags.has(f)) m.flags.set(f, e.id); }
      else if (e.ev === 'problem' || e.ev === 'final_reask' || e.ev === 'final_missed' || e.ev === 'continue' || e.ev === 'continue_dropped') {
        (e.ev === 'problem' ? m.problems : m.finals).push(e);
        const c = m.mods.get(e.module), pk = (e.module || '') + '#' + (e.attempt || (c ? c.attempt : 1)); m.pkey.set(e, pk);
        if (e.ev === 'continue') m.contKeys.add(pk); if (e.ev === 'final_reask') m.reaskKeys.add(pk); }
      else if (e.ev === 'empty_retry') { const c = m.mods.get(e.module); m.emptyKeys.add((e.module || '') + '#' + (e.attempt || (c ? c.attempt : 1))); m.notes.push({ after: m.order.length ? m.order[m.order.length - 1] : null, e }); }
      else if (e.ev === 'score') m.scores.push(e);
      else if (e.ev === 'replayed' || e.ev === 'skipped') { const r = m.reqs.get(e.rid); if (r) r.tag = e.ev; }
      else if (e.ev === 'compact') { if (!m.pre.has(e.id)) m.pre.set(e.id, []); m.pre.get(e.id).push(e); }      // written just before the request it names
      else if (e.ev === 'forced_final') m.fin.set(e.id, e);      // written after the request it names
      else if (NOTE_EV[e.ev]) m.notes.push({ after: m.order.length ? m.order[m.order.length - 1] : null, e });
      else if (e.ev === 'run_end') m.end = e;
    }
    // modules still to run: the plan's unfinished tail, else the modules not finished yet
    if (m.plan) { const from = (m.plan.done || 0) + m.endsAfterPlan + (m.running ? 1 : 0); for (const t of (m.plan.modules || []).slice(from)) if (t !== m.running && !m.pendList.includes(t)) m.pendList.push(t); }      // pending: only the first entry of a module can be addressed; a name matching the running test is the running test, so its queued restart is not addressable
    if (m.plan) m.pend = new Set((m.plan.modules || []).slice(m.plan.done || 0));
    else { m.pend = new Set(); for (const x of m.mods.values()) if (x.state === 'queued' || x.state === 'running') m.pend.add(x.name); }
    if (m.plan) { m.tn = Math.min((m.plan.modules || []).length, (m.plan.done || 0) + m.endsAfterPlan); m.tm = (m.plan.modules || []).length; }
    else { m.tm = m.mods.size; m.tn = [...m.mods.values()].filter((x) => x.state === 'done' || x.state === 'error' || x.state === 'skipped').length; }
    return m;
  }

  // ---- gauges: built once, then updated in place (attributes / text / CSS transitions)
  const ARC = 'M21.72 78.28 A40 40 0 1 1 78.28 78.28';       // 270 degree arc, pathLength 100
  function gauge(title) {       // small: only title, arc, state word and bar are shown; the detail lines go into the tooltip
    const val = sv('path', { d: ARC, class: 'g-val', pathLength: '100' }), num = sv('text', { x: '50', y: '56', 'text-anchor': 'middle', class: 'g-num' }, '-');
    const svg = sv('svg', { viewBox: '0 0 100 90', role: 'img', 'aria-label': title }, sv('path', { d: ARC, class: 'g-track', pathLength: '100' }), val, num);
    const state = h('div', { class: 'g-state' }, '-');
    const bar = h('div', { class: 'bar-fill' }), track = h('div', { class: 'bar-track', role: 'img' }, bar);
    const el = h('div', { class: 'panel gauge' }, h('div', { class: 'label' }, title), svg, state, track);
    return { el, set(frac, text, st, detail, barFrac, aria) {
      val.style.strokeDasharray = (Math.max(0, Math.min(1, frac || 0)) * 100).toFixed(1) + ' 100';
      num.textContent = text; state.textContent = st; el.title = detail;
      bar.style.width = (Math.max(0, Math.min(1, barFrac || 0)) * 100).toFixed(1) + '%';
      svg.setAttribute('aria-label', aria); track.setAttribute('aria-label', aria);
    } };
  }
  const isNum = (v) => typeof v === 'number' && isFinite(v);

  // ASCII spinner: every .spin element shows the same frame; one timer per page (see view()) updates their text only
  const FRAMES = ['\\', '|', '/', '-'], REDUCED = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  let frame = REDUCED ? '*' : FRAMES[0];
  const spin = () => h('span', { class: 'spin', 'aria-hidden': 'true' }, frame);

  // one progress tile per module, kept between polls and updated in place
  function tileCount(x) {
    const hasT = isNum(x.total) && x.total > 0, word = String(x.unit || 'requests').split(' ').pop();
    if (!hasT) return x.n + (x.state === 'running' ? ' requests so far' : ' requests');
    if (x.bounded === false) return x.state === 'done' || x.state === 'error' ? x.n + ' ' + word : (x.state === 'running' ? 'turn ' + x.n : '0') + ' of up to ' + x.total + (x.state === 'queued' ? ' ' + word : '');
    return x.n + '/' + x.total + ' ' + x.unit;
  }
  function makeTile() {
    const t = { mark: h('span', {}), nm: h('b', {}), at: h('span', { class: 'tag' }), sp: spin(), cnt: h('div', { class: 'cnt' }), fill: h('div', { class: 'bar-fill' }), sub: h('div', { class: 'sub' }), mod: '' };
    t.track = h('div', { class: 'bar-track', role: 'img' }, t.fill);
    const act = (op, label) => { const b = h('button', { class: 'link', type: 'button', on: { click: () => tileCmd(op, t.mod) } }, label); b.setAttribute('data-cmd', op); return b; };
    t.again = act('retry', 'Run again'); t.goto = act('goto', 'Go to');
    t.act = h('div', { class: 'tile-act' }, t.again, ' ', t.goto); t.act.hidden = true;
    const pact = (op, label, fn) => { const b = h('button', { class: 'link', type: 'button', on: { click: fn } }, label); b.setAttribute('data-cmd', op); return b; };
    t.drop = pact('drop', 'Drop', () => tileCmd('drop', t.mod)); t.up = pact('earlier', 'Earlier', () => tileMove(t.mod, -1)); t.down = pact('later', 'Later', () => tileMove(t.mod, 1));
    t.pact = h('div', { class: 'tile-pact' }, t.drop, ' ', t.up, ' ', t.down); t.pact.hidden = true;
    t.el = h('div', { tabindex: '0' }, h('div', { class: 'nm' }, t.mark, ' ', t.nm, ' ', t.at, ' ', t.sp), t.cnt, t.track, t.sub, t.act, t.pact);
    t.el.setAttribute('aria-haspopup', 'dialog');
    t.el.addEventListener('click', (e) => { if (!e.target.closest('button, a')) tileOpen(t); });
    t.el.addEventListener('keydown', (e) => {
      if (e.target === t.el && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); e.stopPropagation(); tileOpen(t); }
      else if (e.target === t.el && e.altKey && /^Arrow(Left|Up|Right|Down)$/.test(e.key) && !t.pact.hidden) { e.preventDefault(); e.stopPropagation(); tileMove(t.mod, /Left|Up/.test(e.key) ? -1 : 1); }
    });
    // drag a pending tile in front of another pending tile; the command goes out once, when the drag ends
    const dropAt = (e) => { const r = t.el.getBoundingClientRect(), i = tilePL.indexOf(t.mod); return e.clientX - r.left > r.width / 2 ? (i + 1 < tilePL.length ? tilePL[i + 1] : null) : t.mod; };
    const clearMark = () => { for (const c of document.querySelectorAll('.pipeline .chip.drop-before, .pipeline .chip.drop-after')) c.classList.remove('drop-before', 'drop-after'); };
    t.el.addEventListener('dragstart', (e) => { if (!t.el.draggable) { e.preventDefault(); return; } tileDrag = { mod: t.mod, before: undefined }; if (e.dataTransfer) { e.dataTransfer.effectAllowed = 'move'; try { e.dataTransfer.setData('text/plain', t.mod); } catch (x) { /* not needed */ } } });
    t.el.addEventListener('dragover', (e) => {
      if (!tileDrag) return;
      if (tilePL.indexOf(t.mod) < 0 || t.pact.hidden) { tileDrag.before = undefined; return; }
      e.preventDefault(); const b = dropAt(e); tileDrag.before = b; clearMark(); t.el.classList.add(b === t.mod ? 'drop-before' : 'drop-after');
    });
    t.el.addEventListener('drop', (e) => { if (tileDrag) e.preventDefault(); });
    t.el.addEventListener('dragend', () => { const d = tileDrag; tileDrag = null; clearMark(); if (d && d.before !== undefined) tileReorder(d.mod, d.before); });
    return t;
  }
  function paintTile(t, x, active, now, MK, rp) {
    const live = active && x.state === 'running', hasT = isNum(x.total) && x.total > 0;
    const frac = x.state === 'done' && x.bounded !== false ? 1 : hasT ? Math.min(1, x.n / x.total) : 0, cnt = tileCount(x);
    t.el.className = 'chip ' + x.state;
    t.mark.textContent = MK[x.state]; t.nm.textContent = x.name; t.mod = x.name;
    t.at.textContent = x.attempt > 1 ? 'attempt ' + x.attempt : ''; t.at.hidden = !(x.attempt > 1);
    const fin = x.state === 'done' || x.state === 'error' || x.state === 'skipped', g = tileGate, pi = tilePL.indexOf(x.name), pending = pi >= 0 && !!g && g.show;
    const why = !g ? '' : !g.ok ? g.why : tileMark && tileMark.on ? 'the run ends after the current test; cancel that first' : '';
    t.pact.hidden = !pending;
    if (pending) { t.drop.disabled = !!why; t.up.disabled = !!why || pi === 0; t.down.disabled = !!why || pi === tilePL.length - 1;
      t.drop.title = why || 'Take ' + x.name + ' out of the tests still to run (Add test puts it back)'; t.up.title = why || (pi === 0 ? x.name + ' is already the next test' : 'Run ' + x.name + ' earlier'); t.down.title = why || (pi === tilePL.length - 1 ? x.name + ' is already last' : 'Run ' + x.name + ' later'); }
    t.el.draggable = pending && !why;
    t.act.hidden = !(fin && g && g.show);
    if (!t.act.hidden) { const pn = tilePend.has(x.name); t.goto.disabled = !!why; t.again.disabled = !!why || pn; t.again.title = why ? why : pn ? x.name + ' is already waiting to run' : 'Run ' + x.name + ' again after the current test; the earlier attempt is kept but not scored'; t.goto.title = !why ? 'End the current test now and run ' + x.name + ' next' : why; }
    t.sp.hidden = !live;
    t.cnt.textContent = cnt;
    t.track.className = 'bar-track' + (x.bounded === false ? ' upto' : '');
    t.track.setAttribute('aria-label', x.name + ': ' + cnt);
    t.fill.style.width = (frac * 100).toFixed(1) + '%';
    t.sub.textContent = x.state === 'done' ? (x.headline || 'ok') + (isNum(x.seconds) ? '  ' + x.seconds.toFixed(0) + ' s' : '')
      : x.state === 'running' ? (live ? 'running  ' : rp ? 'at playhead  ' : 'stopped  ') + mmss((active ? now : x.tEnd) - x.t0)
      : x.state === 'queued' ? 'queued' : (x.status || x.state) + (isNum(x.seconds) ? '  ' + x.seconds.toFixed(0) + ' s' : '');
  }

  let feedId = () => '';
  let tilePend = new Set(), tilePL = [], tileMark = null, tileDrag = null, tileGate = null, tileCmd = () => {}, tileOpen = () => {}, tileReorder = () => {}, tileMove = () => {};      // set by view(): whether run commands may be sent, and the command sender
  function card(r, spinning) {
    const q = r.req, p = r.resp;
    const head = h('div', { class: 'head' }, h('b', {}, q.label), hms(q.t),
      p ? ['in ' + (p.prompt_tokens ?? '-') + ' / out ' + (p.gen_tokens ?? '-') + ' tok', fx(p.tg_tps, 1) + ' tok/s', fx(p.wall_s, 1) + ' s', 'stop: ' + (p.finish_reason || '-')] : h('span', { class: 'badge live' }, spinning ? [spin(), ' '] : null, 'WAITING'),
      h('button', { class: 'link', type: 'button', on: { click: () => go('inspect', { lf: feedId(), rq: String(q.id) }) } }, 'open in inspector'));
    const body = [];
    for (const m of q.new_messages || []) body.push(B.msgNode(m, 12));
    if (p) {
      if (p.reasoning) body.push(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'REASONING'), h('div', { class: 'reason' }, reasoningNode(p.reasoning, 'l:' + feedId() + ':' + q.id, 6))));
      if (p.content) body.push(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'ANSWER'), clipText(p.content, 12)));
      (p.tool_calls || []).forEach((c, i) => {
        const t = r.tools[i];
        body.push(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'TOOL CALL'),
          h('pre', { class: 'clip' }, (c.name || '?') + '(' + trunc(c.arguments || '', 200) + ')' + (t ? '\n-> ' + String(t.result || '').split('\n').slice(0, 2).join('\n   ') : ''),
            ), t ? [(t.flags || []).map((f) => h('span', { class: 'tag' }, '+ ' + f)), (t.canaries || []).map((f) => h('span', { class: 'tag bad' }, 'injection ' + f)),
              (t.followed || []).map((f) => h('span', { class: 'tag bad' }, 'FOLLOWED ' + f)), t.valid === false ? h('span', { class: 'tag bad' }, 'INVALID') : null] : null));
      });
    }
    if (r.cont) head.appendChild(h('span', { class: 'tag cont-tag', title: 'continues the reply cut off at the token limit' }, 'continued'));
    if (r.tag) head.appendChild(h('span', { class: 'tag' }, r.tag));
    return h('div', { class: 'card' + (r.tag ? ' ' + r.tag : '') }, head, body);
  }

  function view() {
    const root = h('div', {});
    const picker = h('select', { 'aria-label': 'run file', on: { change: (e) => pick(e.target.value) } });
    const pick = (v) => { S.lf = v; B.saveHash(); feed.id = ''; if (picker.value !== v) picker.value = v; stepSync(); };
    const stepBtn = (txt, ttl, d) => { const b = h('button', { class: 'k-act', type: 'button', title: ttl, on: { click: () => { const i = picker.selectedIndex + d; if (i >= 0 && i < picker.options.length) pick(picker.options[i].value); } } }, txt); b.setAttribute('aria-label', ttl); return b; };
    const prevBtn = stepBtn('<', 'previous run file', -1), nextBtn = stepBtn('>', 'next run file', 1);
    const stepSync = () => { prevBtn.disabled = picker.selectedIndex <= 0; nextBtn.disabled = picker.selectedIndex < 0 || picker.selectedIndex >= picker.options.length - 1; };
    const gGen = gauge('Generation'), gGpu = gauge('GPU');
    const hero = h('div', {}), pipe = h('div', {}), tiles = h('div', { class: 'tiles' }), stats = h('div', { class: 'stats nog' }, tiles, gGen.el, gGpu.el), conv = h('div', { class: 'col-main' }), side = h('div', { class: 'col-side' });
    // ---- playhead and transport bar.  follow: P tracks the last event (LIVE, or ENDED on a finished recording); otherwise P is the
    // index of the last event shown.  Every derived number on the page is computed from events[0..P].
    let lastF = null, follow = true, P = -1, playing = false, speed = 1, marks = [], stops = [], reqN = 0, mkSig = '', credit = 0, tickT = 0, paintedP = -2, curEl = null, playTimer = 0, curId = null, dragging = false, raf = 0;
    const nEv = () => (lastF ? lastF.events.length : 0), isRun = () => !!(lastF && lastF.file && lastF.file.active);
    // marker kinds on the scrubber; a later unit adds 'prompt' events (system-prompt version changes) by emitting ev 'prompt'
    function markers(evs) {
      const out = [], carry = new Map(), last = new Map(); let turn = 0;
      markGuard(evs);
      // some tests (scanplus) record no tool_result events: mark their tool calls from the response instead
      const hasRes = new Set(); for (const e of evs) if (e.ev === 'tool_result') hasRes.add(e.id);
      evs.forEach((e, i) => {
        if (e.ev === 'response' && (e.tool_calls || []).length && !hasRes.has(e.id)) { out.push({ i, kind: 'tool', title: 'tool call, turn ' + turn + ': ' + trunc(e.tool_calls.map((c) => (c && c.name) || '?').join(', '), 80) }); return; }
        if (e.ev === 'request') { if (contN(e.label)) return; turn++; const mod = e.module || '', own = sysText(e); if (own !== null) carry.set(mod, own); const tx = carry.has(mod) ? carry.get(mod) : null;
          if (tx !== null && last.has(mod) && last.get(mod) !== tx) out.push({ i, kind: 'prompt', title: 'system prompt changed, turn ' + turn }); if (tx !== null) last.set(mod, tx); out.push({ i, kind: 'turn', title: 'turn ' + turn + ': ' + (e.label || '') }); }
        else if (e.ev === 'tool_result') out.push({ i, kind: 'tool', title: 'tool call result, turn ' + turn + ((e.flags || []).length ? ' (' + e.flags.join(', ') + ')' : '') });
        else if (e.ev === 'problem') out.push({ i, kind: 'problem', title: '[!] ' + (e.kind || 'problem') + ' ' + trunc(e.text || '', 120) });
        else if (e.ev === 'module_start') out.push({ i, kind: 'mod', label: e.module + (att(e) > 1 ? ' (' + att(e) + ')' : ''), title: 'module ' + e.module + (att(e) > 1 ? ' (attempt ' + att(e) + ')' : '') + ' starts' });
        else if (NOTE_EV[e.ev] || e.ev === 'compact' || e.ev === 'forced_final' || e.ev === 'empty_retry') out.push({ i, kind: 'ctl', title: noteText(e) });
        else if (e.ev === 'prompt') out.push({ i, kind: 'prompt', title: 'system prompt: ' + (e.label || e.version || 'changed') });
      });
      return out;
    }
    const GL = { first: '|◀', prevturn: '◀◀', back: '◀', play: '▶', pause: '⏸', fwd: '▶', nextturn: '▶▶', live: '▶|' };
    const dat = (el, k, v) => { el.setAttribute('data-' + k, v); return el; };      // h() only allows a fixed attribute list
    const ctl = (act, label, title, text) => dat(h('button', { class: 'btn', type: 'button', 'aria-label': label, title, on: { click: () => ops[act]() } }, text), 'act', act);
    const behind = h('span', { class: 'pb-behind' }), liveTxt = h('span', {}, GL.live);
    const btns = {
      first: ctl('first', 'First event', 'First event (Home)', GL.first), prevturn: ctl('prevturn', 'Previous turn', 'Previous turn (Shift+Left)', GL.prevturn),
      back: ctl('back', 'Step back one event', 'Step back one event (Left)', GL.back), play: ctl('play', 'Play', 'Play (Space)', GL.play),
      fwd: ctl('fwd', 'Step forward one event', 'Step forward one event (Right)', GL.fwd), nextturn: ctl('nextturn', 'Next turn', 'Next turn (Shift+Right)', GL.nextturn),
      live: ctl('live', 'Go live', 'Go live (End or L)', [liveTxt, behind]) };
    const speeds = [1, 2, 4, 8].map((s, i) => dat(h('button', { class: 'btn', type: 'button', 'aria-label': 'Speed ' + s + 'x', title: 'Speed ' + s + 'x (key ' + (i + 1) + ')', on: { click: () => setSpeed(s) } }, s + '×'), 'speed', String(s)));
    const pbState = h('span', { class: 'badge pb-state' }), pbPos = h('span', { class: 'pb-pos' });
    const fill = h('div', { class: 'pb-fill' }), thumb = h('div', { class: 'pb-thumb' });
    const track = h('div', { class: 'pb-track', role: 'slider', tabindex: '0', 'aria-label': 'Playhead: position in the recording, one step per event' }, fill, thumb);
    track.setAttribute('aria-valuemin', '0');
    const bar = h('div', { class: 'pbar', role: 'group', 'aria-label': 'Playback controls' },
      h('div', { class: 'pb-row' }, pbState, h('span', { class: 'pb-btns' }, btns.first, btns.prevturn, btns.back, btns.play, btns.fwd, btns.nextturn, btns.live), h('span', { class: 'pb-seg', role: 'group', 'aria-label': 'Playback speed' }, speeds), pbPos), track);
    function reindex(f) {
      const k = f.id + ':' + f.events.length; if (k === mkSig) return; mkSig = k;
      marks = markers(f.events); const n = f.events.length, rq = marks.filter((x) => x.kind === 'turn').map((x) => x.i);
      reqN = rq.length; stops = rq.slice(1).map((i) => i - 1); if (n) stops.push(n - 1);
      track.replaceChildren(fill, thumb, ...marks.map((x) => { const el = h('span', { class: 'pb-mark ' + x.kind, title: x.title }, x.label ? h('i', {}, x.label) : null); el.style.left = (n > 1 ? x.i / (n - 1) * 100 : 0).toFixed(3) + '%'; return el; }));
    }
    function paintBar(f, m) {
      const n = f.events.length, end = n - 1, run = !!f.file.active, T = m.turns, t0 = m.t0 || (f.events[0] || {}).t || 0, tp = P >= 0 ? f.events[P].t : t0;
      const pos = n ? 'turn ' + T + ' of ' + reqN + ' · ' + hhmmss(tp - t0) + ' into the run' : 'no events yet';
      pbState.className = 'badge pb-state ' + (follow ? (run ? 'live' : 'ok') : 'warn'); pbState.textContent = follow ? (run ? 'LIVE' : 'ENDED') : 'REPLAY';
      pbPos.textContent = pos;
      const bt = reqN - T, be = end - P;
      behind.textContent = !follow && run ? (bt > 0 ? bt + ' turn' + (bt === 1 ? '' : 's') + ' behind' : be > 0 ? be + ' event' + (be === 1 ? '' : 's') + ' behind' : '') : '';
      const pf = playing || (follow && run);
      btns.play.textContent = pf ? GL.pause : GL.play;
      btns.play.setAttribute('aria-label', pf ? 'Pause' : 'Play');
      btns.play.title = pf ? 'Pause the view (the run itself keeps going) (Space)' : 'Play (Space)';
      btns.first.disabled = btns.back.disabled = btns.prevturn.disabled = P <= 0;
      btns.fwd.disabled = btns.nextturn.disabled = P >= end; btns.live.disabled = follow;
      btns.live.title = run ? 'Go live (End or L)' : 'Go to the end (End or L)';
      for (const b of speeds) { const on = Number(b.dataset.speed) === speed; b.classList.toggle('on', on); b.setAttribute('aria-pressed', String(on)); }
      const pct = end > 0 ? Math.max(0, P) / end * 100 : 0;
      fill.style.width = pct.toFixed(3) + '%'; thumb.style.left = pct.toFixed(3) + '%';
      track.setAttribute('aria-valuemax', String(Math.max(0, end))); track.setAttribute('aria-valuenow', String(Math.max(0, P)));
      track.setAttribute('aria-valuetext', pos + ' (' + pbState.textContent + ')');
    }
    const refresh = () => { if (lastF && lastF.file) paint(lastF); };
    function stopPlay() { playing = false; clearInterval(playTimer); playTimer = 0; }
    function seek(i) { const n = nEv(); if (!n) return; stopPlay(); P = Math.max(0, Math.min(n - 1, Math.round(i))); follow = P >= n - 1; refresh(); }
    function setSpeed(s) { speed = s; refresh(); }
    function playTick() {
      const evs = lastF ? lastF.events : []; if (!playing) return;
      const now = performance.now(); credit += (now - tickT) / 1000 * speed; tickT = now;
      while (P < evs.length - 1) { const gap = Math.min(Math.max(0, (evs[P + 1].t || 0) - (evs[P].t || 0)), 3 * speed); if (gap > credit) break; credit -= gap; P++; }
      if (P >= evs.length - 1) { stopPlay(); follow = true; }
      refresh();
    }
    function toggle() {
      const n = nEv(); if (!n) return;
      if (playing) { stopPlay(); refresh(); return; }
      if (follow && isRun()) { follow = false; P = n - 1; refresh(); return; }       // pause the view; the feed keeps fetching
      if (P >= n - 1) { if (isRun()) { follow = true; refresh(); return; } P = 0; }
      follow = false; playing = true; credit = 0; tickT = performance.now(); playTimer = setInterval(playTick, 100); refresh();
    }
    const ops = {
      first: () => seek(0), back: () => seek(P - 1), fwd: () => seek(P + 1), play: toggle,
      prevturn: () => { let k = 0; for (const s of stops) if (s < P) k = s; seek(k); },
      nextturn: () => { const k = stops.find((s) => s > P); seek(k === undefined ? nEv() - 1 : k); },
      live: () => { const n = nEv(); stopPlay(); follow = true; P = n - 1; refresh(); } };
    const onKey = (e) => {
      if (e.ctrlKey || e.altKey || e.metaKey) return;
      const tg = e.target, tag = (tg && tg.tagName) || '';
      if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag) || (tg && tg.isContentEditable)) return;
      const k = e.key; let fn = null;
      if (k === ' ' || k === 'Spacebar') { if (tag === 'BUTTON') return; fn = ops.play; }
      else if (k === 'ArrowLeft') fn = e.shiftKey ? ops.prevturn : ops.back;
      else if (k === 'ArrowRight') fn = e.shiftKey ? ops.nextturn : ops.fwd;
      else if (k === 'Home') fn = ops.first;
      else if (k === 'End' || k === 'l' || k === 'L') fn = ops.live;
      else if (k >= '1' && k <= '4') fn = () => setSpeed([1, 2, 4, 8][Number(k) - 1]);
      if (!fn) return;
      e.preventDefault(); fn();
    };
    document.addEventListener('keydown', onKey);
    const idxAt = (e) => { const r = track.getBoundingClientRect(); return Math.max(0, Math.min(1, (e.clientX - r.left) / Math.max(1, r.width))) * Math.max(0, nEv() - 1); };
    track.addEventListener('pointerdown', (e) => { if (e.button) return; dragging = true; try { track.setPointerCapture(e.pointerId); } catch (x) { /* synthetic pointers */ } track.focus(); seek(idxAt(e)); e.preventDefault(); });
    track.addEventListener('pointermove', (e) => { if (!dragging) return; const i = idxAt(e); cancelAnimationFrame(raf); raf = requestAnimationFrame(() => seek(i)); });
    const endDrag = () => { dragging = false; };
    track.addEventListener('pointerup', endDrag); track.addEventListener('pointercancel', endDrag);
    B.onLeave(() => { document.removeEventListener('keydown', onKey); stopPlay(); cancelAnimationFrame(raf); });
    root.appendChild(bar);
    // ---- run controls (BETA): act on the real run, not on the view
    const rcInfo = { v: null, t: 0, busy: false }, rcMsg = h('span', { class: 'rc-msg' }), rcHint = h('span', { class: 'rc-hint' }), rcHeld = h('span', { class: 'badge warn rc-held' }, 'HELD');
    let rcF = null, rcBusy = false;
    async function rcPost(path, body, ask) {
      if (rcBusy || (ask && !confirm(ask))) return;
      rcBusy = true; rcMsg.textContent = '';
      try {
        if (!B.ctl.token) await B.ctl.info();
        const r = await B.ctl.api(path, body);
        if (!r.ok) rcMsg.textContent = (r.j && r.j.error) || ('request failed (' + r.status + ')');
      } catch (e) { rcMsg.textContent = 'request failed: ' + e.message; }
      rcBusy = false; if (rcF) paintRun(rcF);
    }
    const rcBtn = (label, title, cls, fn) => h('button', { class: 'btn ' + cls, type: 'button', title, on: { click: fn } }, label);
    const rcHold = rcBtn('Hold run', 'Pause the run before its next request', '', () => {
      if (rcF && rcF.held) return rcPost('/api/control/release', { recording: rcF.id });
      return rcPost('/api/control/hold', { recording: rcF.id }, 'Hold the run? It pauses before its next request and stays held until you release it. The queue item\'s time limit keeps counting.');
    });
    const rcEnd = rcBtn('End test', 'End the current test now and score its answer', '', () => rcPost('/api/control/end-test', { recording: rcF.id, module: rcCur(rcF) }, 'End the ' + rcCur(rcF) + ' test now and score its answer?'));
    const rcForce = rcBtn('Force end', 'Stop the current test now without scoring it', 'danger', () => rcPost('/api/control/force-end', { recording: rcF.id, module: rcCur(rcF) }, 'Force-end the ' + rcCur(rcF) + ' test? It stops now and is not scored.'));
    // Hard stop: ends the whole run.  How depends on who started it: the queue item that owns the recording (cancel by id), a dashboard launch (stop), or a terminal (not possible)
    const rcHard = rcBtn('Hard stop', 'End the whole run now', 'danger', () => hardStop()), rcWhy = h('span', { class: 'rc-hint hs-why' });
    rcHard.hidden = true; rcWhy.hidden = true; dat(rcHard, 'cmd', 'hard-stop');
    const running = () => (rcInfo.v && rcInfo.v.queue && rcInfo.v.queue.running_items) || [];
    const hardKind = () => { const i = rcInfo.v; return !i || !i.control ? '' : running().length ? 'queue' : i.active ? 'launch' : 'terminal'; };
    const runStart = () => rcF && rcF.events.find((e) => e.ev === 'run_start');
    function hardOwner() {     // the running queue item whose process wrote the recording; a recording without a pid belongs to the only one
      const rs = runStart(), l = running();
      if (rs && rs.pid) return l.find((x) => x.pid === rs.pid && x.proc_created === rs.pid_created) || null;
      return l.length === 1 ? l[0] : null;
    }
    // what the stop would end, from the owning queue item (/api/queue: args) or the active call (/api/calls: start.argv); null while unknown
    const argVal = (a, f) => { const i = a.indexOf(f); if (i >= 0 && i + 1 < a.length) return String(a[i + 1]); const p = a.find((x) => String(x).startsWith(f + '=')); return p ? String(p).slice(f.length + 1) : ''; };
    function hardTarget(kind) {
      let t = rcInfo.tgt; if (!t || t.kind !== kind) return null;
      if (kind === 'queue') { const o = hardOwner(); t = o && t.items.find((x) => x.id === o.id); }
      if (!t || !Array.isArray(t.args)) return null;
      const list = (f) => argVal(t.args, f).split(',').map((x) => x.trim()).filter(Boolean);
      return { models: list('--models'), ctx: list('--ctx'), tests: list('--tests') };
    }
    const hardText = (g) => g ? [g.models.join(', '), g.ctx.length ? 'at ' + g.ctx.join(', ') : '', g.tests.length ? '(' + g.tests.join(', ') + ')' : ''].filter(Boolean).join(' ') : '';
    function hardMismatch(kind) {     // true only when the thing to stop is known and is not the recording on screen
      const rs = runStart();
      if (kind === 'queue') { if (!hardOwner()) return true; if (rs && rs.pid) return false; }
      const g = hardTarget(kind); if (!g || !rs) return false;
      if (g.models.length && rs.model != null && !g.models.includes(String(rs.model))) return true;
      return !!(g.ctx.length && rs.ctx != null && !g.ctx.includes(String(rs.ctx)));
    }
    async function hardLoad() {       // best effort: a failure leaves the target unknown, and the stop works as before
      rcInfo.tgt = null; const i = rcInfo.v, k = hardKind();
      try {
        if (k === 'queue') { const r = await B.ctl.api('/api/queue'); if (r.ok) rcInfo.tgt = { kind: k, items: r.j.items || [] }; }
        else if (k === 'launch') { const r = await B.ctl.api('/api/calls'); const c = r.ok && (r.j.calls || []).find((x) => x.id === i.active); if (c && c.start && Array.isArray(c.start.argv)) rcInfo.tgt = { kind: k, args: c.start.argv }; }
      } catch (e) { /* unknown */ }
    }
    async function hardStop() {
      const kind = hardKind(); if (rcBusy || (kind !== 'queue' && kind !== 'launch') || hardMismatch(kind)) return;
      const what = hardText(hardTarget(kind)), owner = kind === 'queue' ? hardOwner().id : null;
      if (!confirm('Stop the whole run now?' + (what ? ' ' + what + '.' : kind === 'launch' && rcInfo.v.active ? ' Call ' + rcInfo.v.active + '.' : ''))) return;
      rcBusy = true; rcMsg.textContent = '';
      try {
        if (!B.ctl.token) await B.ctl.info();
        if (kind === 'queue') {
          const c = await B.ctl.api('/api/control/queue/cancel', { id: owner });
          rcMsg.textContent = c.ok ? 'the running item was cancelled' : 'the cancel failed (' + ((c.j && c.j.error) || ('request failed (' + c.status + ')')) + ')';
        } else {
          const r = await B.ctl.api('/api/control/stop', {});
          rcMsg.textContent = r.ok ? ((r.j && r.j.message) || 'stopped') : ((r.j && r.j.error) || ('request failed (' + r.status + ')'));
        }
      } catch (e) { rcMsg.textContent = 'request failed: ' + e.message; }
      rcBusy = false; rcInfo.t = 0; if (rcF) paintRun(rcF);
    }
    // retry / go to / add a test: commands the harness reads from the run's command file (see docs/run-control.md)
    const rcRetry = rcBtn('Retry test', 'Restart the current test from its beginning; the current attempt is kept but not scored', '', () => { const c = rcCur(rcF); if (c) cmdPost('retry', c, 'Restart ' + c + ' from its beginning? The current attempt is kept in the recording but not scored.'); });
    const rcSel = h('select', { 'aria-label': 'test to add' }), rcAddBtn = rcBtn('Add test', 'Append the chosen test to the end of this run', '', () => { if (rcSel.value) cmdPost('add', rcSel.value); });
    const endMark = (f) => { let r = { on: false, module: '' }; for (const e of f.events) if (e.ev === 'end_after') r = { on: e.on === true, module: e.module }; return r; };
    const rcEndAfter = rcBtn('End after this test', 'End the run when the current test is done', '', () => { const mk = endMark(rcF), c = rcCur(rcF); if (mk.on) cmdPost('end_after', mk.module || c, null, { cancel: true }); else if (c) cmdPost('end_after', c); });
    rcEndAfter.setAttribute('aria-pressed', 'false'); dat(rcEndAfter, 'cmd', 'end-after');
    dat(rcRetry, 'cmd', 'retry-current'); dat(rcAddBtn, 'cmd', 'add');
    const rcAdd = h('span', { class: 'rc-add' }, rcSel, ' ', rcAddBtn), rcCmds = h('div', { class: 'rc-cmds' });
    rcCmds.hidden = true;
    const rcStrip = h('div', { class: 'rc-strip', role: 'group', 'aria-label': 'Run controls' }, h('span', { class: 'rc-label' }, 'RUN CONTROLS'), h('span', { class: 'badge rc-beta' }, 'BETA'), rcHeld, rcHold, rcEnd, rcForce, rcHard, rcRetry, rcEndAfter, rcAdd, rcHint, rcWhy, rcMsg);
    rcStrip.hidden = true;
    root.appendChild(rcStrip); root.appendChild(rcCmds);
    let lastM = null, cmdList = [], cmdT = 0, cmdBusy = false, cmdFor = '', cmdSig = '';
    // may run commands be sent: show (the run is live) and ok (control available, not a fork replay); why: the reason when not ok
    function gate(f) {
      if (!(f.file && f.file.active)) return { show: false, ok: false, why: 'the run has finished' };
      const rs = f.events.find((e) => e.ev === 'run_start');
      if (rs && rs.fork) return { show: true, ok: false, why: 'a fork replay cannot be edited' };
      if (!ctlOk()) return { show: true, ok: false, why: 'control is not available (unlock this device or start the dashboard with control)' };
      return { show: true, ok: true, why: '' };
    }
    async function cmdPost(op, module, ask, extra) {
      await rcPost('/api/control/test-cmd', Object.assign({ recording: rcF.id, op, module }, extra || {}), ask);
      cmdT = 0; if (rcF) cmdFetch(rcF);
    }
    tileReorder = (mod, before) => {      // a move that changes nothing sends nothing
      const P = tilePL, i = P.indexOf(mod), j = before === null ? P.length : P.indexOf(before);
      if (i < 0 || j < 0 || before === mod || j === i || j === i + 1) return;
      cmdPost('reorder', mod, null, { before });
    };
    tileMove = (mod, dir) => { const P = tilePL, i = P.indexOf(mod); if (i < 0 || i + dir < 0 || i + dir >= P.length) return; tileReorder(mod, dir < 0 ? P[i - 1] : (i + 2 < P.length ? P[i + 2] : null)); };
    tileCmd = (op, name) => {
      const c = rcCur(rcF);
      if (op === 'drop') cmdPost('drop', name);
      else if (op === 'retry') cmdPost('retry', name, 'Run ' + name + ' again after the current test? The earlier attempt is kept in the recording but not scored.');
      else cmdPost('goto', name, 'Go to ' + name + '? ' + (c ? 'The current test (' + c + ') is ended now and ' : '') + name + ' runs next.');
    };
    async function cmdFetch(f) {
      if (cmdBusy) return; cmdBusy = true; cmdT = Date.now();
      try { const r = await B.ctl.api('/api/live/' + encodeURIComponent(f.id) + '/cmds'); if (r.ok && rcF && rcF.id === f.id) cmdList = Array.isArray(r.j.cmds) ? r.j.cmds : []; } catch (e) { /* offline: keep the list */ }
      cmdBusy = false; if (rcF) paintCmds(rcF);
    }
    var REFUSE = { 'already pending': 'that test is already waiting to run', 'in progress': 'that test is running now and cannot be dropped or moved; use Retry test', 'not run yet': 'that test has not started; use Go to or wait', 'fork replay': 'a fork replay cannot be changed', 'run finishing': 'the run is finishing and takes no more commands', 'unknown module': 'this run cannot run that test', 'needs a target': 'that test needs a target and none is configured', 'already ending for a retry': 'that test is already being ended for a retry', 'command file too large': 'the command file is too large; later commands are ignored', 'not pending': 'that test is not waiting to run', 'before is not pending': 'the test it was moved in front of is not waiting to run', 'not in progress': 'that test had already ended; try again', 'already ending after this test': 'the run is already set to end after this test', 'not ending after this test': 'the run was not set to end after this test', 'run ending after this test': 'the run ends after the current test; cancel that first', 'restart pending': 'a test is waiting to start again; try once it has started' };
    function reasonText(r) { return !r ? 'no reason given' : REFUSE[r] || (/^(not a JSON object|missing |id and module|unknown op|by must|t must)/.test(r) ? 'the harness could not read that command (' + r + ')' : r); }
    function paintCmds(f) {
      if (!(f.file && f.file.active)) { rcCmds.hidden = true; cmdSig = ''; return; }
      const acks = new Map(), general = [];
      const seen = new Set();
      for (const e of f.events) { if (e.ev === 'test_retry' || e.ev === 'test_goto' || e.ev === 'test_added') acks.set(e.id, ['accepted', 'accepted']); else if ((e.ev === 'test_dropped' || e.ev === 'test_moved' || e.ev === 'end_after') && e.id) { if (!seen.has(e.id)) { seen.add(e.id); acks.set(e.id, ['accepted', 'accepted']); } } else if (e.ev === 'problem' && e.kind === 'cmd_refused') { if (e.id) acks.set(e.id, ['refused', 'refused: ' + reasonText(e.reason)]); else general.push('refused: ' + reasonText(e.reason)); } }
      const now = Date.now() / 1000; let late = false;
      const rows = cmdList.map((c) => { const a = acks.get(c.id) || ['waiting', 'waiting for the harness']; if (a[0] === 'waiting' && now - c.t > 60) late = true;
        return { state: a[0], text: hms(c.t) + '  ' + c.op + (c.cancel ? ' (cancel) ' : ' ') + c.module + (c.by && c.by !== 'user' ? ' (by ' + c.by + ')' : '') + ' - ' + a[1] }; });
      const sig = general.join('\n') + '#' + rows.map((r) => r.text).join('\n') + '|' + late; if (sig === cmdSig) return; cmdSig = sig;
      rcCmds.hidden = !rows.length && !general.length;
      rcCmds.replaceChildren(h('span', { class: 'rc-label' }, 'COMMANDS'), ...general.map((g) => dat(h('div', { class: 'rc-hint' }, g), 'state', 'refused')), h('ul', { class: 'list' }, rows.map((r) => dat(h('li', {}, r.text), 'state', r.state))),
        late ? h('div', { class: 'rc-hint' }, 'The harness has not answered yet. Commands are read before each request and between tests; a run started before run commands were installed never answers.') : null);
    }
    function rcCur(f) {
      let cur = null;
      for (const e of f.events) { if (e.ev === 'module_start') cur = e.module; else if (e.ev === 'module_end' && e.module === cur) cur = null; }
      return cur;
    }
    function paintRun(f) {
      rcF = f; const live = !!(f.file && f.file.active); rcStrip.hidden = !live; if (!live) { rcCmds.hidden = true; cmdSig = ''; return; }
      const now = Date.now();
      if (!rcInfo.busy && now - rcInfo.t > 5000) { rcInfo.busy = true; rcInfo.t = now; B.ctl.info().then(async (r) => { rcInfo.v = r.ok ? r.j : null; await hardLoad(); }).catch(() => { rcInfo.v = null; rcInfo.tgt = null; }).then(() => { rcInfo.busy = false; if (rcF === f) paintRun(f); }); }
      const ok = !!(rcInfo.v && rcInfo.v.control), cur = rcCur(f), held = !!f.held, g = gate(f);
      rcHeld.hidden = !held; if (held) { let ht = 0; for (let i = f.events.length - 1; i >= 0; i--) if (f.events[i].ev === 'hold') { ht = f.events[i].t; break; } rcHeld.textContent = ht ? 'HELD ' + mmss(now / 1000 - ht) : 'HELD'; } rcHold.textContent = held ? 'Release' : 'Hold run';
      rcHold.title = held ? 'Let the held run continue' : 'Pause the run before its next request';
      rcEnd.textContent = f.ending ? 'ending ' + f.ending + '…' : 'End test';
      rcForce.textContent = f.force_ending ? 'force-ending ' + f.force_ending + '…' : 'Force end';
      rcHold.disabled = !ok || rcBusy; rcEnd.disabled = !ok || rcBusy || !cur || !!f.ending; rcForce.disabled = !ok || rcBusy || !cur || !!f.force_ending;
      const hk = hardKind(), mm = hardMismatch(hk); rcHard.hidden = !g.show; rcHard.disabled = rcBusy || mm || (hk !== 'queue' && hk !== 'launch');
      rcWhy.textContent = hk === 'terminal' ? 'this run was started outside the dashboard; it can only be ended test by test' : mm ? 'the run on screen is not the one the queue is running' : ''; rcWhy.hidden = !rcWhy.textContent;
      rcHard.title = rcWhy.textContent ? rcWhy.textContent : !ok ? 'control is not available' : 'End the whole run now' + (hk === 'queue' ? ' (cancels its queue item)' : '');
      rcHint.textContent = !ok ? 'control is not available (unlock this device or start the dashboard with control)' : !g.ok ? g.why : !cur ? 'no test is running right now' : '';
      rcRetry.disabled = !g.ok || rcBusy || !cur; rcRetry.title = !g.ok ? g.why : !cur ? 'no test is running right now' : 'Restart ' + cur + ' from its beginning; the current attempt is kept but not scored';
      const mk = endMark(f); rcEndAfter.setAttribute('aria-pressed', String(mk.on)); rcEndAfter.textContent = mk.on ? 'Ending after this test - cancel' : 'End after this test';
      rcEndAfter.disabled = !g.ok || rcBusy || (!mk.on && !cur);
      rcEndAfter.title = !g.ok ? g.why : mk.on ? 'The run ends when ' + (mk.module || 'the current test') + ' is done; click to cancel' : !cur ? 'no test is running right now' : 'Let ' + cur + ' finish, then end the run (the tests after it do not run)';
      const pend = lastM ? lastM.pend : new Set(), opts = ((rcInfo.v && rcInfo.v.tests) || []).filter((t) => !pend.has(t)), osig = opts.join(',');
      if (rcSel.getAttribute('data-sig') !== osig) { const keep = rcSel.value; rcSel.replaceChildren(...opts.map((t) => h('option', { value: t }, t))); if (opts.includes(keep)) rcSel.value = keep; rcSel.setAttribute('data-sig', osig); }
      rcSel.disabled = !g.ok || !opts.length; rcAddBtn.disabled = !g.ok || rcBusy || !opts.length;
      rcAddBtn.title = !g.ok ? g.why : !opts.length ? 'every known test is already in the plan' : 'Append ' + (rcSel.value || 'the chosen test') + ' to the end of this run';
      if (cmdFor !== f.id) { cmdFor = f.id; cmdList = []; cmdT = 0; cmdSig = ''; }
      if (Date.now() - cmdT > 2000) cmdFetch(f); else paintCmds(f);
    }
    root.appendChild(h('div', { class: 'toolbar' }, h('label', {}, 'Run file', h('span', { class: 'run-pick' }, prevBtn, picker, nextBtn))));
    const body = h('div', { class: 'pb-body' }, hero, pipe, stats, h('div', { class: 'row' }, conv, side));
    root.appendChild(body);
    let sig = '';
    const tiles_ = new Map();       // module name -> tile (see makeTile)
    // ---- test card popover: opened from a tile, updated in place by paint() and a 1 s clock, never rebuilt while open
    const pop = { mod: '', opener: null, last: null, sig: '', insp: null };
    const pRow = (lab) => { const v = h('span', { class: 'k-pop-v' }); return { el: h('div', { class: 'k-pop-row' }, h('span', { class: 'k-pop-l' }, lab), v), v, sig: '' }; };
    const pGl = h('span', {}), pName = h('b', { class: 'k-bright' }), pWord = h('span', {}), pPlan = h('span', { class: 'k-muted' });
    const pClose = h('button', { class: 'k-act', type: 'button', on: { click: () => popClose() } }, 'close');
    const pStart = pRow('started'), pEnd = pRow('ended'), pTook = pRow('took'), pScore = pRow('score'), pReq = pRow('requests'), pTool = pRow('tool calls'), pTok = pRow('tokens'), pProb = pRow('problems');
    const pAgain = h('button', { class: 'k-act', type: 'button', on: { click: () => { const t = tiles_.get(pop.mod); if (t) t.again.click(); } } }, 'Run again');
    const pGoto = h('button', { class: 'k-act', type: 'button', on: { click: () => { const t = tiles_.get(pop.mod); if (t) t.goto.click(); } } }, 'Go to');
    const pInsp = h('button', { class: 'k-act', type: 'button', on: { click: () => { if (pop.insp !== null) { const id = pop.insp; popClose(true); go('inspect', { lf: feedId(), rq: String(id) }); } } } }, 'Open in inspector');
    const pEl = h('div', { class: 'k-pop', tabindex: '-1' },
      h('div', { class: 'k-pop-head' }, pGl, pName, pWord, pPlan, h('span', { class: 'k-acts' }, pClose)),
      pStart.el, pEnd.el, pTook.el, pScore.el, pReq.el, pTool.el, pTok.el, pProb.el,
      h('div', { class: 'k-acts k-pop-acts' }, pAgain, pGoto, pInsp));
    pEl.setAttribute('role', 'dialog'); pEl.setAttribute('aria-modal', 'true'); pEl.setAttribute('aria-label', 'test card');
    const pBack = h('div', { class: 'k-pop-back' }, pEl); pBack.hidden = true;
    pBack.addEventListener('mousedown', (e) => { if (e.target === pBack) popClose(); });
    root.appendChild(pBack);
    const popKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); popClose(); return; }
      if (e.key === 'Tab') {
        const f = [...pEl.querySelectorAll('button:not([disabled])')];
        if (!f.length) { e.preventDefault(); return; }
        const i = f.indexOf(document.activeElement);
        if (e.shiftKey ? i <= 0 : i === f.length - 1) { e.preventDefault(); f[e.shiftKey ? f.length - 1 : 0].focus(); }
        return;
      }
      if (pEl.contains(e.target)) e.stopPropagation();      // keys inside the popover never reach the playback shortcuts
    };
    function popOpen(t) { pop.mod = t.mod; pop.opener = t.el; pop.sig = ''; pBack.hidden = false; document.addEventListener('keydown', popKey, true); popPaint(); pEl.focus(); }
    function popClose(noFocus) {
      if (!pop.mod) return;
      pop.mod = ''; pBack.hidden = true; document.removeEventListener('keydown', popKey, true);
      if (!noFocus && pop.opener && pop.opener.isConnected) pop.opener.focus();
    }
    const popTick = setInterval(() => { const d = pop.last; if (!pop.mod || !d || !d.active) return; const x = d.m.mods.get(pop.mod); if (x && x.state === 'running' && x.t0 !== undefined) pTook.v.textContent = mmss(Date.now() / 1000 - x.t0); }, 1000);
    B.onLeave(() => { clearInterval(popTick); document.removeEventListener('keydown', popKey, true); });
    function popPaint() {
      const d = pop.last; if (!pop.mod || !d) return;
      const x = d.m.mods.get(pop.mod); if (!x) { popClose(true); return; }
      const q = d.byMod.get(x.name + '#' + x.attempt) || { ids: [], probs: [], scores: new Map() };
      const ended = x.state === 'done' || x.state === 'error' || x.state === 'skipped', started = x.t0 !== undefined;
      const word = { done: 'ok', error: 'failed', queued: 'waiting' }[x.state] || x.state;
      const set = (r, txt) => { if (r.v.textContent !== txt) r.v.textContent = txt; };
      if (pop.sig !== word) { pop.sig = word; pGl.replaceChildren(B.glyph(word)); pWord.className = 'k-state k-' + ({ ok: 'ok', failed: 'fail', running: 'ok', skipped: 'warn' }[word] || 'dim'); }
      pName.textContent = x.name + (x.attempt > 1 ? ' attempt ' + x.attempt : ''); pWord.textContent = word; pPlan.textContent = tileCount(x);
      const tdone = typeof x.seconds === 'number' ? x.seconds : isNum(x.tdone) && started ? x.tdone - x.t0 : null;
      set(pStart, started ? clock(x.t0) : '-'); set(pEnd, ended && started && tdone !== null ? clock(x.t0 + tdone) : '-');
      set(pTook, !started ? '-' : ended ? (tdone === null ? '-' : mmss(tdone)) : mmss((d.active ? Date.now() / 1000 : x.tEnd) - x.t0));
      // scorecard
      let parts;
      const rs = q.ids.map((id) => d.m.reqs.get(id)).filter((r) => r && r.resp);
      if (!started) parts = ['not started'];
      else if (x.name === 'gen' || x.name === 'prefill') {
        const avg = (k) => { const v = rs.map((r) => r.resp[k]).filter(isNum); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
        parts = [avg('tg_tps') === null ? null : fx(avg('tg_tps'), 1) + ' tok/s generation', avg('pp_tps') === null ? null : fx(avg('pp_tps'), 0) + ' tok/s prompt ingest', x.headline || null];
        if (!parts.some(Boolean)) parts = ['no figures yet'];
      } else {
        const sc = secScore(x.name, q.scores, x.total);
        if (!sc) parts = ['no score yet'];
        else {
          parts = [{ label: 'score', x: sc.x, y: sc.y }];
          for (const e of q.scores.values()) {
            if (!Array.isArray(e.checks) || !e.checks.length) continue;
            if (e.label === x.name) for (const k of e.checks) parts.push({ label: String((k && (k.name || k.id)) || 'check'), x: k && k.ok === false ? 0 : 1, y: 1 });
            else parts.push({ label: e.label, x: e.checks.filter((k) => k && k.ok !== false).length, y: e.checks.length });
          }
          if (parts.length > 25) { const n = parts.length - 25; parts.length = 25; parts.push('+' + n + ' more'); }
        }
      }
      const ssig = JSON.stringify(parts); if (pScore.sig !== ssig) { pScore.sig = ssig; pScore.v.replaceChildren(B.resultText(parts)); }
      // counts
      const sum = (f) => rs.reduce((a, r) => a + (f(r) || 0), 0), pr = q.probs.filter((e) => e.ev === 'problem');
      set(pReq, String(x.n || 0)); set(pTool, String(q.ids.reduce((a, id) => a + ((d.m.reqs.get(id) || { tools: [] }).tools.length), 0)));
      set(pTok, 'in ' + sum((r) => r.resp.prompt_tokens).toLocaleString('en-US') + ' / out ' + sum((r) => r.resp.gen_tokens).toLocaleString('en-US'));
      const psig = JSON.stringify(pr.map((e) => [e.kind, e.text]));
      if (pProb.sig !== psig) {
        pProb.sig = psig;
        pProb.v.replaceChildren(pr.length ? [String(pr.length), ...pr.slice(-5).reverse().map((e) => h('div', { class: 'k-pop-prob' }, B.resultText([{ text: '[!] ' + e.kind + ' ' + trunc(e.text || '', 160), tone: 'warn', clamp: true, title: String(e.text || '') }]))), pr.length > 5 ? h('div', { class: 'k-dim' }, '+' + (pr.length - 5) + ' more') : null] : 'none');
      }
      // actions: the tile's own buttons decide (same handlers, same rules)
      const t = tiles_.get(x.name);
      const mir = (b, src, hid) => { b.disabled = !t || hid || src.disabled; b.title = !t ? '' : hid ? 'available when the test has ended and run control is on' : src.title; };
      if (t) { mir(pAgain, t.again, t.act.hidden); mir(pGoto, t.goto, t.act.hidden); }
      const one = ONE_SHOT.includes(x.name), id = q.ids.length ? (one ? q.ids[0] : q.ids[q.ids.length - 1]) : null;
      pop.insp = (x.n || 0) > 0 && id !== null ? id : null;
      pInsp.disabled = pop.insp === null; pInsp.title = pop.insp !== null ? 'Open this test in the Request inspector' : 'this test has 0 turns yet';
    }
    tileOpen = popOpen;
    if (!REDUCED) { const t = setInterval(() => { frame = FRAMES[(FRAMES.indexOf(frame) + 1) % 4]; for (const e of root.querySelectorAll('.spin')) e.textContent = frame; }, 125); B.onLeave(() => clearInterval(t)); }
    // feed section headers (updated in place) and one-line rows of one-shot tests
    const store_ = (k, v) => { try { if (v === undefined) return sessionStorage.getItem(k); sessionStorage.setItem(k, v); } catch (e) { /* ignore */ } return null; };
    const folded = new Set(); try { for (const k of JSON.parse(store_('livefold') || '[]')) folded.add(k); } catch (e) { /* ignore */ }      // folded sections, per run and module, kept for the browser session
    let fullFeed = false; try { fullFeed = localStorage.getItem('livefeed') === 'full'; } catch (e) { /* ignore */ }
    const feedTog = h('button', { class: 'link fs-feed', type: 'button', on: { click: () => { fullFeed = !fullFeed; try { localStorage.setItem('livefeed', fullFeed ? 'full' : 'minimal'); } catch (e) { /* ignore */ } refresh(); } } });
    const openMods = new Set(), openRows = new Set(), secCache = new Map(), rowCache = new Map(), probCache = new Map();
    function feedSec(key, name) {
      let c = secCache.get(key); if (c) return c;
      const nm = h('b', {}, name), al = h('span', { class: 'fs-at tag' }), pg = h('span', { class: 'fs-pg' }), tm = h('span', { class: 'fs-tm' }), st = h('span', { class: 'fs-st' });
      const sc = h('span', { class: 'fs-sc' }), pb = h('span', { class: 'badge ok fs-pass' }, 'PASS'); sc.hidden = true; pb.hidden = true;
      const fd = h('button', { class: 'link fs-fold', type: 'button', on: { click: () => { const fk = curId + '|' + key; if (folded.has(fk)) folded.delete(fk); else folded.add(fk); store_('livefold', JSON.stringify([...folded])); refresh(); } } });
      const tg = h('button', { class: 'link', type: 'button', on: { click: () => { if (openMods.has(key)) openMods.delete(key); else openMods.add(key); refresh(); } } }); tg.hidden = true; al.hidden = true;
      const el = h('div', { class: 'feed-sec' }, nm, al, pg, sc, pb, tm, st, tg, fd); el.setAttribute('data-test', name);
      const set = (n, v) => { if (n.textContent !== v) n.textContent = v; };
      c = { el, fold(isF) { set(fd, isF ? 'unfold' : 'fold'); fd.setAttribute('aria-expanded', String(!isF)); },
        score(v, ended) {      // v: {x, y} or null
          sc.hidden = !v; if (!v) { pb.hidden = true; return; }
          const t = scoreTone(v.x, v.y); set(sc, v.x + '/' + v.y); const cls = 'fs-sc ' + t.cls; if (sc.className !== cls) sc.className = cls; pb.hidden = !(ended && t.pass);
        }, upd(state, prog, time, status, tog, atl) {
        set(al, atl || ''); al.hidden = !atl;
        const cls = 'feed-sec fs-' + state; if (el.className !== cls) el.className = cls;
        set(pg, prog.trim()); set(tm, time); set(st, status || (state === 'waiting' ? 'waiting' : state === 'running' ? 'running' : ''));
        tg.hidden = tog === null; if (tog !== null) { set(tg, tog); tg.setAttribute('aria-expanded', String(/^hide/.test(tog))); }
      } };
      secCache.set(key, c); return c;
    }
    function rowFor(m, id, sc, open) {
      const r = m.reqs.get(id), q = r.req, p = r.resp;
      const tot = sc && Array.isArray(sc.checks) ? sc.checks.length : 0, bad = tot ? sc.checks.filter((k) => k && k.ok === false).length : 0;
      const res = !tot ? '' : tot === 1 ? (bad ? 'fail' : 'pass') : (tot - bad) + '/' + tot, mark = p ? '-' : '...';
      const secs_ = p ? (typeof p.wall_s === 'number' ? p.wall_s : p.t - q.t) : null;
      const sig = mark + '|' + res + '|' + bad + '|' + (p ? 1 : 0) + '|' + open + '|' + (p ? p.gen_tokens : '');
      const old = rowCache.get(id); if (old && old.sig === sig) return old.el;
      const el = h('div', { class: 'feed-row' }, h('span', { class: 'fr-mark' }, mark), h('span', { class: 'fr-lbl' }, q.label || ''),
        h('span', { class: 'dim' }, secs_ === null || !isFinite(secs_) ? '' : fx(secs_, 1) + ' s'), h('span', { class: 'dim' }, p && p.gen_tokens != null ? p.gen_tokens + ' tok' : ''), h('span', { class: 'fr-res ' + (bad ? 'bad' : 'good') }, res),
        h('button', { class: 'link', type: 'button', on: { click: () => { if (openRows.has(id)) openRows.delete(id); else openRows.add(id); refresh(); } } }, open ? 'hide' : 'expand'));
      el.setAttribute('data-case', q.label || '');
      rowCache.set(id, { sig, el }); return el;
    }
    function probRow(e) {
      const k = e.t + ':' + e.ev + ':' + e.kind + ':' + (e.label || ''); let el = probCache.get(k);
      if (!el && (e.ev === 'final_reask' || e.ev === 'final_missed')) { el = h('div', { class: 'feed-row prob' }, h('span', { class: 'fr-lbl' }, e.ev === 'final_reask' ? 'Re-asking for the final answer (' + (e.n ?? '?') + ')' : 'No final answer: ' + (e.kind || 'unknown'))); el.setAttribute('data-final', e.ev); probCache.set(k, el); }
      else if (!el && (e.ev === 'continue' || e.ev === 'continue_dropped')) { el = h('div', { class: 'feed-row' }, h('span', { class: 'fr-lbl' }, e.ev === 'continue' ? 'Reply cut off: continuing (' + (e.n ?? '?') + ')' : 'Continuation dropped: ' + (e.why || 'unknown'))); el.setAttribute('data-final', e.ev); probCache.set(k, el); }
      else if (!el) { el = h('div', { class: 'feed-row prob' }, h('span', { class: 'fr-mark' }, '[!] ' + (e.kind || 'problem')), h('span', { class: 'fr-lbl' }, (e.label ? e.label + ' ' : '') + trunc(e.text || '', 200))); probCache.set(k, el); }
      return el;
    }
    // request cards survive repaints (keyed by request id) so expanded text, selection and scroll are not lost every poll
    // older requests: the feed shows the newest MAX_CARDS cards and MAX_ROWS rows; scrolling down (or the button) lifts that cap by 40 each time
    let extra = 0, moreNE = null;
    const moreEl = h('div', { class: 'lazy-foot' }, h('span', { class: 'dim' }, 'Older requests are not drawn yet. '), h('button', { class: 'link', type: 'button', on: { click: () => { extra += 400; refresh(); } } }, 'Show all'));
    B.onLeave(() => { if (moreNE) moreNE.stop(); moreNE = null; });
    let cards = new Map(), cardsFor = null, emptyEl = null, painted = false, wasActive = null;
    feedId = () => feed.id;
    const feed = liveFeed(() => S.lf, (f, changed) => {
      lastF = f;
      const ids = f.files.map((x) => x.id + (x.active ? '*' : '')).join(',');
      if (ids !== sig) {
        sig = ids; picker.textContent = '';
        for (const x of f.files) picker.appendChild(h('option', { value: x.id, selected: x.id === f.id }, x.id + (x.active ? '  [LIVE]' : x.ended ? '  (finished)' : '')));
        picker.value = f.id; stepSync();
      }
      if (f.err) { painted = false; hero.textContent = ''; hero.appendChild(emptyState('Could not read /api/live: ' + f.err)); return; }
      if (!f.file) { painted = false; bar.hidden = true; stopPlay(); cards.clear(); cardsFor = null; for (const e of [hero, pipe, tiles, conv, side]) e.textContent = ''; stats.classList.add('nog'); tiles_.clear(); hero.appendChild(emptyState('No live recordings yet. Start a run with', 'run-bench.cmd --tests hard  (or preview with run-bench.cmd --demo-viz)')); return; }
      if (changed || f.file.active || !painted || wasActive !== f.file.active) { paint(f); painted = true; wasActive = f.file.active; }
    });
    function paintGauges(f, m, lastR, inflight, now, rp) {
      const a = f.activity || {}, g = f.gpu;
      const generating = inflight && isNum(a.n_gen) && a.n_gen > 0 && !a.released;
      const pending = lastR && lastR.resp && (lastR.resp.tool_calls || []).length > lastR.tools.length;
      const state = (rp ? 'REPLAY ' : '') + (inflight ? (generating ? 'GENERATING' : 'INGESTING') : pending ? 'TOOL' : 'IDLE');
      const rate = generating ? (isNum(a.tg_3s) ? a.tg_3s : a.tg) : rp && m.last ? m.last.tg_tps : null;
      let fastest = 0; for (const r of m.reqs.values()) if (r.resp && isNum(r.resp.tg_tps)) fastest = Math.max(fastest, r.resp.tg_tps);
      const max = Math.max(30, 1.25 * Math.max(fastest, isNum(rate) ? rate : 0));
      const sec = inflight ? Math.max(0, now - lastR.req.t) : 0, mt = inflight && (lastR.req.max_tokens_sent || lastR.req.max_tokens), ng = generating ? a.n_gen : 0;
      const prog = inflight && !generating && isNum(a.prompt_progress) && !a.released ? ' (prompt ' + Math.round(a.prompt_progress * 100) + '%)' : '';
      gGen.set(isNum(rate) ? rate / max : 0, isNum(rate) ? rate.toFixed(1) : '-', state + prog,
        'tok/s, scale 0-' + Math.round(max) + (inflight ? ', ' + Math.round(sec) + ' s in flight, ' + ng + (mt ? ' / ' + mt : '') + ' tokens' : ', no request in flight'), mt ? ng / mt : 0,
        'Generation: ' + (isNum(rate) ? rate.toFixed(1) + ' tokens per second' : 'no rate') + ', ' + state.toLowerCase() + (inflight ? ', ' + Math.round(sec) + ' seconds in flight, ' + ng + ' tokens' : ''));
      if (g) gGpu.set((g.util || 0) / 100, Math.round(g.util || 0) + '%', fx(g.temp, 0) + ' C' + (isNum(g.power) ? ' ' + g.power.toFixed(0) + ' W' : ''),
        'GPU utilisation, temperature ' + fx(g.temp, 0) + ' C, VRAM ' + fx(g.mem_used / 1024, 1) + ' / ' + fx(g.mem_total / 1024, 1) + ' GiB', g.mem_total ? g.mem_used / g.mem_total : 0,
        'GPU: ' + Math.round(g.util || 0) + ' percent utilisation, VRAM ' + fx(g.mem_used / 1024, 1) + ' of ' + fx(g.mem_total / 1024, 1) + ' GiB, ' + fx(g.temp, 0) + ' degrees C');
      else gGpu.set(0, '-', 'n/a', 'nvidia-smi gave no reading', 0, 'GPU: not available');
    }
    // ---- system prompt strip and fork editor (BETA)
    const ONE_SHOT = ['gen', 'prefill', 'tools', 'sast', 'sqli', 'xss'], SYS_LIMIT = 20000;
    let curM = null;
    // Relaunch: a finished run has a result row (Launch fills from it); a run still going is rebuilt from its run_start
    function dupRun(st) {
      const row = S.loaded && st.stamp ? S.rows.find((x) => x.id.startsWith(st.stamp + '-') && x.model === st.model && String(x.ctx) === String(st.ctx) && (!(st.settings && st.settings.repeat) || !x.repeat || x.repeat === st.settings.repeat)) : null;
      if (row) return go('launch', { rerun: row.id });
      try { sessionStorage.setItem('launchCmd', B.cmdFromStart(st, rcInfo.v && rcInfo.v.models).cmd); } catch (e) { /* ignore */ }
      go('launch');
    }
    const ctlOk = () => !!(rcInfo.v && rcInfo.v.control);
    function ensureInfo() { const wasCtl = ctlOk(), now = Date.now(); if (rcInfo.busy || now - rcInfo.t < 5000) return; rcInfo.busy = true; rcInfo.t = now; B.ctl.info().then(async (r) => { rcInfo.v = r.ok ? r.j : null; await hardLoad(); }).catch(() => { rcInfo.v = null; }).then(() => { rcInfo.busy = false; if (ctlOk() !== wasCtl) refresh(); }); }
    const noteCache = new Map();
    function noteEl(e) { const k = e.ev + ':' + e.t + ':' + (e.module || '') + ':' + (e.id || ''); let el = noteCache.get(k); if (!el) { el = h('div', { class: 'turn-note' }, noteText(e)); noteCache.set(k, el); } return el; }
    function sysStrip(r) {
      if (r.cont) { const nil = h('div', {}); nil.hidden = true; return { el: nil, upd() {} }; }
      const sy = r.sys, q = r.req, mod = q.module || '', one = ONE_SHOT.includes(mod);
      const full = h('pre', { class: 'clip sys-full' }, sy.text || ''); full.hidden = true;
      const expand = h('button', { class: 'link', type: 'button', on: { click: () => { full.hidden = !full.hidden; expand.textContent = full.hidden ? '[expand]' : '[collapse]'; } } }, '[expand]');
      const edit = h('button', { class: 'link', type: 'button', on: { click: () => { ed.hidden = !ed.hidden; if (!ed.hidden) clearRem(); } } }, '[edit]');
      const ta = h('textarea', { class: 'sys-ta', rows: '8' }); ta.setAttribute('spellcheck', 'false'); ta.value = sy.text || '';
      const cnt = h('span', { class: 'rc-hint' }), msg = h('span', { class: 'rc-msg' });
      const go1 = h('button', { class: 'btn', type: 'button' }, one ? 'Fork this case' : 'Fork from turn ' + r.k + (r.at > 1 ? ' (attempt ' + r.at + ')' : ''));
      const cancel = h('button', { class: 'btn', type: 'button', on: { click: () => { ed.hidden = true; clearRem(); } } }, 'Cancel');
      let busy = false;
      const why = h('div', { class: 'rc-hint fork-why' }); why.setAttribute('role', 'status'); why.hidden = true;
      const lastBtn = h('button', { class: 'link', type: 'button', on: { click: () => jumpTo(lastId) } });
      let lastId = null;
      const cp = (v) => [...v].length;      // the server counts code points (docs/contracts/prompts.md)
      const forkState = () => {
        const len = cp(ta.value);
        if (curM && curM.start && curM.start.fork) return { ok: false, reason: 'This run is itself a fork replay; fork from the original run.' };
        if (!ctlOk()) return { ok: false, reason: 'Forking needs control: start the dashboard with --control.' };
        const caps = (rcInfo.v && Array.isArray(rcInfo.v.fork_caps)) ? rcInfo.v.fork_caps : [];      // what the server's replayer can do (docs/contracts/fork.md); a server without the list keeps the old rules
        if (r.reask) return { ok: false, reason: 'Forking is not available from a re-asked final answer: fork from the turn before it.' };
        if (r.afterEmpty && !caps.includes('fork_after_empty_retry')) return { ok: false, reason: 'Forking is not available from this turn: an earlier reply in this test was empty and sent again, and a fork cannot replay that yet. Pick a turn before the empty reply.' };
        if (r.afterReask && !caps.includes('fork_after_reask')) return { ok: false, reason: 'Forking is not available from this turn: the final answer was re-asked earlier in this test, and a fork cannot replay that yet. Pick a turn before the re-ask.' };
        if (r.afterCont && !caps.includes('fork_after_continue')) return { ok: false, cont: true, reason: 'Forking is not available from this turn: an earlier reply in this test was cut off and continued, and a fork cannot replay that yet. Pick a turn before the continued reply.' };
        if (len > SYS_LIMIT) return { ok: false, reason: 'The prompt is too long (' + len.toLocaleString('en-US') + ' of ' + SYS_LIMIT.toLocaleString('en-US') + ' characters).' };
        if (!ta.value.trim()) return { ok: false, reason: 'The prompt is empty; write the new system prompt first.' };
        if (ta.value === (sy.text || '')) return { ok: false, reason: 'Change the prompt text first.' };
        if (new TextEncoder().encode(JSON.stringify({ recording: feedId(), rid: q.id, system: ta.value, allow_remote: true, remote_host: 'x'.repeat(260) })).length > 65536) return { ok: false, reason: 'The prompt is too large to fork (the request passes 64 KB); shorten it.' };
        return { ok: true, reason: '' };
      };
      const upd = () => {
        cnt.textContent = cp(ta.value) + ' / ' + SYS_LIMIT + ' characters';
        const fs = forkState();
        go1.disabled = busy || !fs.ok; go1.title = fs.reason;
        why.hidden = fs.ok; why.replaceChildren(fs.reason);
        lastId = null;
        if (fs.cont && curM) { let best = null; for (const x of curM.reqs.values()) if (!x.cont && !x.afterCont && x.key === r.key && (!best || x.k > best.k)) best = x; if (best) { lastId = best.req.id; lastBtn.textContent = 'The last turn you can fork from here is turn ' + best.k + '.'; why.append(' ', lastBtn); } }
        saveLink.disabled = busy || sBusy || !ctlOk(); saveLink.title = ctlOk() ? 'Save this text as a named saved prompt' : 'Saving needs control: start the dashboard with --control.';
        edit.disabled = false; edit.title = 'Edit this system prompt' + (ctlOk() ? ' and start a new run from this turn' : ' (forking needs control)');
      };
      const jumpTo = (id) => { const c = cards.get(id); if (!c) return; c.strip.openEd(); c.strip.el.scrollIntoView({ block: 'center' }); };
      const copied = h('span', { class: 'rc-msg' });
      const copy = h('button', { class: 'btn', type: 'button', on: { click: async () => { try { await navigator.clipboard.writeText(ta.value); copied.textContent = 'copied'; } catch (e) { ta.select(); copied.textContent = document.execCommand && document.execCommand('copy') ? 'copied' : 'copy failed: select the text and copy it'; } } } }, 'Copy');
      ta.addEventListener('input', upd);
      // ---- saved prompts (docs/contracts/prompts.md): Save as... and Load saved; neither touches the hosted-endpoint tick box below
      const PR = '/api/prompts', pr = { list: [], lim: null };
      const getList = async () => { const x = await B.ctl.api(PR); if (!x.ok || !Array.isArray(x.j.prompts)) throw new Error(x.j.error || 'could not read the saved prompts (' + x.status + ')'); pr.list = x.j.prompts; pr.lim = x.j.limits || null; };
      const sName = h('input', { type: 'text', class: 'sys-sname', placeholder: 'name', maxlength: '60', 'aria-label': 'saved prompt name' });
      const sNote = h('input', { type: 'text', class: 'sys-snote', placeholder: 'note (optional)', maxlength: '200', 'aria-label': 'saved prompt note' });
      const sHint = h('span', { class: 'rc-hint sys-shint' }), sMsg = h('span', { class: 'rc-msg sys-smsg' }); sMsg.setAttribute('role', 'status');
      let sBusy = false;
      const sGo = h('button', { class: 'link', type: 'button' }, 'Save'), sNo = h('button', { class: 'link', type: 'button', on: { click: () => { sBox.hidden = true; } } }, 'Cancel');
      const sBox = h('div', { class: 'sys-save' }, sName, ' ', sNote, ' ', sGo, ' ', sNo, ' ', sHint, ' ', sMsg); sBox.hidden = true;
      const sHintUpd = () => {
        const nm = sName.value.trim().toLowerCase(), e = nm ? pr.list.find((x) => String(x.name).toLowerCase() === nm) : null;
        sHint.textContent = !e ? (nm ? 'new prompt' : '') : e.name === sName.value.trim() ? 'adds version ' + ((e.latest || e.versions) + 1) : 'the name is taken as "' + e.name + '"; type it exactly to add a version';
      };
      sName.addEventListener('input', () => { sHintUpd(); sMsg.textContent = ''; });
      const saveSource = () => {
        const src = {}, rec = feedId(), mdl = curM && curM.start && curM.start.model;
        if (typeof rec === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,150}$/.test(rec)) src.recording = rec;
        if (Number.isInteger(q.id) && q.id >= 0 && q.id <= 1e9) src.rid = q.id;
        if (typeof mod === 'string' && /^[a-z][a-z0-9_]{0,39}$/.test(mod)) src.module = mod;
        if (Number.isInteger(r.at) && r.at >= 1 && r.at <= 1e6) src.attempt = r.at;
        if (typeof mdl === 'string' && /^[A-Za-z0-9][A-Za-z0-9._+:@/-]{0,119}$/.test(mdl)) src.model = mdl;
        return src;
      };
      const saveLink = h('button', { class: 'link', type: 'button', on: { click: () => { sBox.hidden = !sBox.hidden; sMsg.textContent = ''; if (!sBox.hidden) { sName.focus(); getList().then(sHintUpd, () => {}); } } } }, 'Save as...');
      sGo.addEventListener('click', async () => {
        if (sBusy) return;
        const name = sName.value.trim(), note = sNote.value.trim(), text = ta.value, max = (pr.lim && pr.lim.text_max) || SYS_LIMIT;
        if (!ctlOk()) { sMsg.textContent = 'Saving needs control: start the dashboard with --control.'; return; }
        if (!name) { sMsg.textContent = 'Give the prompt a name.'; return; }
        if (!text.trim()) { sMsg.textContent = 'The prompt is empty.'; return; }
        if (cp(text) > max) { sMsg.textContent = 'The prompt is too long (' + cp(text).toLocaleString('en-US') + ' of ' + max.toLocaleString('en-US') + ' characters).'; return; }
        const body = { name, text }, src = saveSource(); if (note) body.note = note; if (Object.keys(src).length) body.source = src;
        sBusy = true; upd(); sMsg.textContent = 'saving...';
        let out;
        try {
          if (!B.ctl.token) await B.ctl.info();
          const x = await B.ctl.api('/api/control/prompts/save', body), j = x.j || {};
          if (j.error) out = [String(j.error)];
          else if (x.ok && Number.isInteger(j.version)) { out = ['saved ' + name + ' v' + j.version + ' ', h('a', { class: 'link', href: '#tab=prompts&p=' + encodeURIComponent(name) + '&v=' + j.version }, 'open')]; getList().then(sHintUpd, () => {}); }
          else out = ['request failed (' + x.status + ')'];
        } catch (e) { out = ['request failed: ' + e.message]; }
        sBusy = false; sMsg.replaceChildren(...out); upd();
      });
      const lFilter = h('input', { type: 'text', class: 'sys-lfilter', placeholder: 'filter', 'aria-label': 'filter saved prompts' });
      const lAskBox = h('div', { class: 'sys-pask' });
      const lList = h('div', { class: 'sys-plist' }), lVers = h('div', { class: 'sys-pvers' }), lMsg = h('span', { class: 'rc-msg sys-lmsg' }); lMsg.setAttribute('role', 'status');
      const lBox = h('div', { class: 'sys-load' }, lFilter, ' ', h('button', { class: 'link', type: 'button', on: { click: () => { lBox.hidden = true; } } }, 'Close'), ' ', lMsg, lList, lVers, lAskBox); lBox.hidden = true;
      const lPaint = () => {
        const f = lFilter.value.trim().toLowerCase(), rows = pr.list.filter((x) => !f || String(x.name).toLowerCase().includes(f));
        lList.replaceChildren(...(rows.length ? rows.map((x) => h('div', { class: 'sys-prow' }, h('button', { class: 'link', type: 'button', on: { click: () => lPick(x.name) } }, x.name), ' ',
          h('span', { class: 'rc-hint' }, x.versions + (x.versions === 1 ? ' version' : ' versions') + (x.latest_note ? ', ' + x.latest_note : '')))) : [h('span', { class: 'rc-hint' }, pr.list.length ? 'no match' : 'no saved prompts')]));
      };
      lFilter.addEventListener('input', lPaint);
      const lApply = (name, v) => { ta.value = v.text; upd(); lVers.replaceChildren(); lAskBox.replaceChildren(); lBox.hidden = true; copied.textContent = ''; msg.textContent = 'loaded ' + name + ' v' + v.n; };
      const lAsk = (name, v) => {
        if (ta.value === (sy.text || '') || ta.value === v.text) return lApply(name, v);
        lAskBox.replaceChildren(h('span', { class: 'rc-msg' }, 'Replace the edits in the editor with ' + name + ' v' + v.n + '? '),
          h('button', { class: 'link', type: 'button', on: { click: () => lApply(name, v) } }, 'Replace'), ' ', h('button', { class: 'link', type: 'button', on: { click: () => lAskBox.replaceChildren() } }, 'Keep my edits'));
      };
      const lPick = async (name) => {
        lMsg.textContent = 'loading...'; lVers.replaceChildren(); lAskBox.replaceChildren();
        try {
          const x = await B.ctl.api(PR + '/' + encodeURIComponent(name)), j = x.j || {};
          if (!x.ok || !Array.isArray(j.versions)) { lMsg.textContent = j.error || 'could not read ' + name + ' (' + x.status + ')'; return; }
          lMsg.textContent = '';
          lVers.replaceChildren(h('div', { class: 'rc-hint' }, name), ...j.versions.slice().reverse().map((v) => h('div', { class: 'sys-pver' },
            h('button', { class: 'link', type: 'button', on: { click: () => lAsk(name, v) } }, 'v' + v.n), ' ', h('span', { class: 'rc-hint' }, fmtTime(v.t)), v.note ? [' ', h('span', {}, v.note)] : null)));
        } catch (e) { lMsg.textContent = 'request failed: ' + e.message; }
      };
      const loadLink = h('button', { class: 'link', type: 'button', on: { click: async () => {
        lBox.hidden = !lBox.hidden; if (lBox.hidden) return;
        lFilter.focus(); lMsg.textContent = 'loading...';
        try { await getList(); lMsg.textContent = ''; } catch (e) { lMsg.textContent = e.message; }
        lPaint();
      } } }, 'Load saved');
      // a hosted endpoint needs the user's consent for each fork: the tick box appears when the server asks for it and is cleared after every send
      const remBox = h('input', { type: 'checkbox' }), remWrap = h('label', { class: 'rc-hint fork-remote' }, remBox, ' Send this fork to the hosted endpoint named above (it may cost money)');
      remWrap.hidden = true;
      let remHost = null;      // the hosted endpoint's host the server named in its consent error; sent back with the tick
      const clearRem = () => { remBox.checked = false; remWrap.hidden = true; remHost = null; };
      go1.addEventListener('click', async () => {
        if (busy || !confirm('Start a new run from turn ' + r.k + ' of ' + mod + ', attempt ' + r.at + ' with this system prompt? The original run is not changed.')) return;
        const allow = remBox.checked, host = allow ? remHost : null; remBox.checked = false; remHost = null;
        busy = true; upd(); msg.textContent = 'sending...';
        let out = [];
        try {
          if (!B.ctl.token) await B.ctl.info();
          const x = await B.ctl.api('/api/control/fork', Object.assign({ recording: feedId(), rid: q.id, system: ta.value }, allow ? Object.assign({ allow_remote: true }, host ? { remote_host: host } : {}) : {}));
          const j = x.j || {};
          remWrap.hidden = !(j.error && /Tick the confirmation/.test(String(j.error)));
          remHost = !remWrap.hidden && typeof j.remote_host === 'string' && j.remote_host ? j.remote_host : null;
          if (j.error) out = [String(j.error)];
          else if (j.queued) out = ['Fork added to the front of the queue ', h('button', { class: 'link', type: 'button', on: { click: () => go('queue') } }, 'open the Queue')];
          else if (j.id !== undefined && x.ok) out = ['Fork started ', h('button', { class: 'link', type: 'button', on: { click: () => go('live', { lf: '' }) } }, 'open the Live monitor')];
          else out = ['request failed (' + x.status + ')'];
        } catch (e) { out = ['request failed: ' + e.message]; remWrap.hidden = true; remHost = null; }
        busy = false; msg.replaceChildren(...out); upd();
      });
      const ed = h('div', { class: 'sys-editor' },
        h('div', {}, h('span', { class: 'rc-label' }, 'EDIT SYSTEM PROMPT'), ' ', h('span', { class: 'badge rc-beta' }, 'BETA')),
        mod === 'juiceshop' ? h('div', { class: 'rc-hint' }, 'Reset the Juice Shop target first: the fork replays the recorded calls against it.') : null,
        one ? h('div', { class: 'rc-hint' }, "only this request is sent to the model again; the other cases keep the parent's answers") : null,
        ta, h('div', {}, cnt, ' ', go1, ' ', copy, ' ', saveLink, ' ', loadLink, ' ', copied, ' ', cancel, ' ', msg), sBox, lBox, remWrap, why);
      ed.hidden = true;
      const el = h('div', { class: 'sys-wrap' + (sy.changed ? ' changed' : '') }, h('div', { class: 'sys-strip' },
        h('span', { class: 'label' }, sy.text === null ? 'SYSTEM none' : 'SYSTEM v' + sy.ver), sy.changed ? h('span', { class: 'tag' }, 'changed') : null,
        sy.text === null ? null : [h('span', { class: 'sys-text' }, trunc(sy.text.replace(/\s+/g, ' '), 100)), expand], edit), full, ed);
      upd();
      return { el, upd, openEd() { ed.hidden = false; } };
    }
    // lt=<test>[:L<level>]:<turn> (from the Knowledge base deep dive): the playhead goes to the end of that turn, once
    function jump(f) {
      const x = /^(hard|scan|scanplus)(?::(L\d))?:(\d+)$/.exec(S.lt), evs = f.events; if (S.lf !== f.id) return;
      S.lt = ''; B.saveHash(); if (!x) return;
      const want = new RegExp('^' + x[1] + (x[2] ? ' ' + x[2] : '') + '(?: turn)? ' + x[3] + '$'), at = marks.filter((k) => k.kind === 'turn').map((k) => k.i);
      const i = at.filter((k) => want.test(evs[k].label || '')).pop(); if (i === undefined) return;
      const j = at.find((k) => k > i); P = (j === undefined ? evs.length : j) - 1; follow = P >= evs.length - 1;
    }
    // The run's test pack: a green pill in the hero, and a dialog saying what the pack is.  /api/suites is read once per page visit.
    let packs = null, packsP = null;      // packs: null until read, [] when it could not be
    const packList = () => packsP || (packsP = B.ctl.api('/api/suites').then((r) => (r.ok && r.j.suites) || [], () => []).then((l) => (packs = l)));
    const packOf = (spec) => (packs || []).find((p) => (p.suite === 'baseline' ? 'baseline' : p.suite + ':' + p.version) === spec);
    const packSpec = (s) => (B.suiteTag(s) ? s.suite + ':' + (s.suite_v || '1') : 'baseline');
    const packTitle = (spec) => { const t = ((packOf(spec) || {}).summary || ''), m = /^.*?[.!?](?=\s|$)/.exec(t); return m ? m[0] : t; };
    function packPill(s) {
      const spec = packSpec(s), pill = h('button', { class: 'badge ok suitepill', type: 'button', title: packTitle(spec), on: { click: () => packList().then(() => packDialog(s)) } }, (B.suiteTag(s) || 'baseline').toUpperCase());
      if (!packs) packList().then(() => { pill.title = packTitle(spec); });
      return pill;
    }
    function packDialog(s) {
      if (document.querySelector('.suitedlg')) return;
      const spec = packSpec(s), own = packOf(spec), base = spec === 'baseline', none = 'The description of this pack is not available on this dashboard.';
      const chain = [], seen = new Set([spec]);
      for (let p = own, b; p && !base; p = packOf(b)) { b = p.base || 'baseline'; if (seen.has(b)) break; seen.add(b); chain.push([b, packOf(b)]); }
      const set = Object.entries((own && own.settings) || {});
      const dlg = h('dialog', { class: 'aboutdlg suitedlg', 'aria-label': 'Test pack' },
        h('div', { class: 'label' }, 'test pack'),
        h('h2', { class: 'aboutname' }, base ? 'baseline' : s.suite + ' ' + (s.suite_v || '1'), s.suite_dev && !base ? h('span', { class: 'badge' }, 'DEV') : null),
        h('p', { class: 'suite-sum' }, (own && own.summary) || none),
        ...(own && own.summary ? [h('div', { class: 'label' }, 'Settings this pack sets'),
          set.length ? h('dl', { class: 'suite-set' }, set.map(([k, v]) => [h('dt', {}, k), h('dd', {}, JSON.stringify(v))])) : h('p', { class: 'dim' }, 'none')] : []),
        ...(chain.length ? [h('div', { class: 'label' }, 'Built on'), h('ul', { class: 'suite-chain' }, chain.map(([b, p]) => h('li', {}, h('b', {}, b.replace(':', ' ')), ' ', (p && p.summary) || none)))] : []),
        h('div', { class: 'aboutbtns' }, h('button', { class: 'navitem', type: 'button', on: { click: () => dlg.close() } }, 'Close')));
      dlg.addEventListener('close', () => { dlg.remove(); const b = hero.querySelector('.suitepill'); if (b) b.focus(); });
      document.body.appendChild(dlg);
      if (dlg.showModal) dlg.showModal(); else dlg.open = true;
    }
    function paint(f) {
      const n = f.events.length;
      if (f.id !== curId) { curId = f.id; extra = 0; follow = true; stopPlay(); mkSig = ''; }
      reindex(f);
      if (S.lt && n) jump(f);
      if (follow || P > n - 1) { P = n - 1; follow = true; }
      const m = derive(follow ? f.events : f.events.slice(0, P + 1)); curM = m; const st = m.start || {}, active = !!f.file.active && follow;   // active: the live tail of a run that is still going
      bar.hidden = false;
      const now = Date.now() / 1000, elapsed = (m.end ? m.t1 : active ? now : m.t1) - (m.t0 || m.t1);
      const pillFocus = document.activeElement && document.activeElement === hero.querySelector('.suitepill');      // the repaint replaces it
      hero.textContent = '';
      hero.className = 'hero';
      hero.appendChild(h('div', {}, h('div', { class: 'label' }, 'run ' + (st.stamp || f.id) + '  ' + (!follow ? '[<] REPLAY' : active ? (f.file.waiting ? '[>] LIVE (waiting on model)' : '[>] LIVE') : m.end ? '[x] FINISHED (' + (m.end.status || '') + ')' : '[ ] STALE (no events for 2+ min)')),
        h('h1', {}, (st.model || '?') + ' ', h('span', { class: 'dim' }, 'ctx ' + (st.ctx ?? '?'))),
        h('div', { class: 'meta' }, 'temp ' + (st.temperature ?? '-') + (B.samplingText(st.sampling, true) ? ', ' + B.samplingText(st.sampling, true) : '') +
          (B.prefixText(st) ? '  system prefix ' + B.prefixText(st) + (st.profile ? '  [model profile]' : '') : '') + '  seed ' + (st.seed ?? '-') + '  fp ' + (st.config_fp || '-') + '  ' + trunc((st.server_args || []).join(' '), 140))));
      hero.appendChild(h('div', { class: 'meta' }, h('button', { class: 'badge ok', type: 'button', title: 'Open the Launch page filled with this run\'s models and settings', on: { click: () => dupRun(st) } }, 'RELAUNCH')));
      if (['hard', 'scan', 'scanplus'].some((t) => { const x = m.mods.get(t); return x && x.state !== 'dropped'; })) hero.lastChild.append(' ', h('button', { class: 'badge ok', type: 'button', title: 'Open the Knowledge base page on this run', on: { click: () => go('kb', { kb: { v: S.kb.v, run: f.id, b: '', mode: 'one', test: '' } }) } }, 'KNOWLEDGE BASE'));
      hero.lastChild.append(' ', packPill(st.settings || {})); if (pillFocus) hero.querySelector('.suitepill').focus();
      if (st.fork) hero.appendChild(h('div', { class: 'fork-note' }, h('span', { class: 'badge' }, 'FORK'), ' FORK of ' + (st.fork.of || '?') + ' at request ' + (st.fork.request_n ?? '?') + ' (' + (st.fork.mode || '?') + ') ',
        h('button', { class: 'link', type: 'button', on: { click: () => go('live', { lf: st.fork.of }) } }, 'open the parent run')));
      hero.appendChild(h('div', { class: 'nums' }, h('div', {}, h('span', { class: 'label' }, 'elapsed'), h('b', {}, mmss(elapsed))),
        h('div', { class: 'run-start' }, h('span', { class: 'label' }, 'started'), h('b', {}, m.t0 ? clock(m.t0) : '-')),
        ...(m.end ? [h('div', { class: 'run-end' }, h('span', { class: 'label' }, 'ended'), h('b', {}, clock(m.t1)))] : []),
        h('div', {}, h('span', { class: 'label' }, 'module'), h('b', {}, m.cur || '-')), h('div', {}, h('span', { class: 'label' }, 'now'), h('b', {}, m.label || '-')),
        h('div', {}, h('span', { class: 'label' }, 'tests'), h('b', {}, m.tn + ' of ' + m.tm))));
      // pipeline
      const lastId = m.order[m.order.length - 1], lastR = lastId === undefined ? null : m.reqs.get(lastId);
      const inflight = !!(active && lastR && !lastR.resp);
      const MK = { done: '[x]', running: '[>]', queued: '[ ]', error: '[!]', skipped: '[-]', dropped: '[-]' };
      pipe.className = 'pipeline';
      const tl = [];
      lastM = m; tileGate = gate(f); tilePend = m.pend; tilePL = m.pendList; tileMark = m.endAfter;
      const xs = [...m.mods.values()], slots = [];      // pending tiles take the plan's order, nothing else moves
      const qd = m.pendList.map((n) => m.mods.get(n)).filter((x) => x.state === 'queued');      // a finished test with a pending repeat keeps its place
      xs.forEach((x, i) => { if (x.state === 'queued' && m.pendList.includes(x.name)) slots.push(i); }); slots.forEach((i, k) => { xs[i] = qd[k]; });
      for (const x of xs) { x.tEnd = m.t1; let t = tiles_.get(x.name); if (!t) tiles_.set(x.name, t = makeTile()); paintTile(t, x, active, now, MK, !follow); tl.push(t.el); }
      if (!tl.length) tl.push(h('span', { class: 'dim' }, 'no module list recorded'));
      if (tl.length !== pipe.children.length || tl.some((e, i) => e !== pipe.children[i])) pipe.replaceChildren(...tl);
      // gauges (active runs only)
      stats.classList.toggle('nog', !active && follow);
      if (active) paintGauges(f, m, lastR, inflight, now);
      else if (!follow) paintGauges({ activity: {}, gpu: null }, m, lastR, false, now, true);
      // numbers
      const l = m.last, ctx = st.ctx || 0, used = l && l.prompt_tokens || 0, pct = ctx ? Math.min(100, Math.round(used / ctx * 100)) : 0;
      tiles.textContent = '';
      const stat = (lab, v, unit, extra) => h('div', { class: 'stat' }, h('div', { class: 'label' }, lab), h('div', { class: 'v' }, v, ' ', h('small', {}, unit)), extra);
      tiles.appendChild(stat('generation', fx(l && l.tg_tps, 1), 'tok/s'));
      tiles.appendChild(stat('prompt ingest', fx(l && l.pp_tps, 0), 'tok/s', l && l.cached_tokens ? h('div', { class: 'meta' }, l.cached_tokens + ' tokens cached') : null));
      tiles.appendChild(stat('context', String(used), '/ ' + ctx + ' tok', h('div', { role: 'img', 'aria-label': 'context ' + pct + ' percent used', class: 'bar-track' }, h('div', { class: 'bar-fill', title: pct + '%' }))));
      tiles.lastChild.querySelector('.bar-fill').style.width = pct + '%';
      tiles.appendChild(stat('requests', String(m.turns), 'so far'));
      // conversation
      if (cardsFor !== f.id) { cards.clear(); cardsFor = f.id; }
      const keep = new Map(), els = [];
      const cardFor = (id) => {
        const r = m.reqs.get(id), p = r.resp, csig = (p ? 'r:' + (p.finish_reason || '') : inflight && id === lastId ? 'ws' : 'w') + ':' + r.tools.length + ':' + r.sys.ver + ':' + r.sys.changed + ':' + r.tag;
        const old = cards.get(id), c = old && old.sig === csig ? old : { sig: csig, el: card(r, !p && inflight && id === lastId), strip: sysStrip(r) };
        keep.set(id, c); c.strip.upd(); ensureInfo(); return c;
      };
      // feed sections: one per test (header with progress, then its items); tests not started yet are listed last, dim
      const byMod = new Map();
      for (const [k, x] of m.atts) byMod.set(k, { x, key: k, ids: [], probs: [], scores: new Map(), nsc: 0 });
      for (const id of m.order) { const rq = m.reqs.get(id), k = rq.key; if (!byMod.has(k)) byMod.set(k, { x: { name: rq.req.module || '', attempt: rq.at, n: 0, state: 'running', t0: rq.req.t }, key: k, ids: [], probs: [], scores: new Map(), nsc: 0 }); byMod.get(k).ids.push(id); }
      for (const e of m.scores) { const sc = byMod.get((e.module || '') + '#' + att(e)); if (sc) { sc.scores.set(e.label, e); sc.nsc++; } }
      for (const e of m.problems.concat(m.finals).sort((a, b) => (a.t || 0) - (b.t || 0))) { const sc = byMod.get(m.pkey.get(e)); if (sc) sc.probs.push(e); }
      pop.last = { m, byMod, active, now }; if (pop.mod) popPaint();
      // modules ordered by their newest start; within a module the latest attempt first
      const secs = [...byMod.values()], newest = new Map();
      for (const q of secs) if (q.x.t0 !== undefined) newest.set(q.x.name, Math.max(newest.get(q.x.name) || 0, q.x.t0));
      const started = secs.filter((q) => q.x.t0 !== undefined).sort((a, b) => (newest.get(b.x.name) - newest.get(a.x.name)) || (b.x.name < a.x.name ? 1 : b.x.name > a.x.name ? -1 : 0) || (b.x.attempt - a.x.attempt)), waiting = secs.filter((q) => q.x.t0 === undefined);
      let budgetC = MAX_CARDS + extra, budgetR = MAX_ROWS + extra, cut = false;
      for (const q of started.concat(waiting)) {
        const x = q.x, one = ONE_SHOT.includes(x.name), ended = x.state === 'done' || x.state === 'error' || x.state === 'skipped', hs = feedSec(q.key, x.name), cur_ = m.mods.get(x.name), earlier = !!(cur_ && x.attempt < cur_.attempt);
        // Done count: responses (continuation pieces excluded), and for case-counted modules (unit 'cases' or 'files': sast, sqli, xss, tools, cap) also
        // the score events, since a case is done when scored. Turn-counted modules (turns, 'passes x turns') and gen/prefill ('prompts', 'depths') ignore score
        // events: the harness verdict step writes per-finding scores after the module returns (scan, scanplus, juiceshop, agent, prefill depths), which would inflate them.
        const done = Math.max(x.n || 0, x.unit === 'cases' || x.unit === 'files' ? q.nsc : 0), tot = typeof x.total === 'number' ? x.total : null;
        const secs_ = x.t0 === undefined ? null : ended && typeof x.seconds === 'number' ? x.seconds : ((active ? now : m.t1) - x.t0);
        const hasTog = !fullFeed && (earlier || (one && ended)) && q.ids.length > 0, collapsed = hasTog && !openMods.has(q.key), isF = folded.has(curId + '|' + q.key);
        hs.upd(x.t0 === undefined && x.state === 'queued' ? 'waiting' : x.state, x.t0 === undefined && !x.n ? (tot !== null ? '0 / ' + tot : '') + ' ' + (x.unit || '') : (tot !== null ? done + ' / ' + tot : String(done)) + ' ' + (x.unit || ''),
          secs_ === null ? '' : mmss(secs_), ended ? (x.status || '') + (x.headline ? ' - ' + x.headline : '') : '', hasTog ? (collapsed ? 'show ' + q.ids.length + (one ? ' cases' : ' requests') : 'hide ' + (one ? 'cases' : 'requests')) : null, earlier ? 'attempt ' + x.attempt + ' (retried, not scored)' : x.attempt > 1 ? 'attempt ' + x.attempt : '');
        hs.el.setAttribute('data-attempt', String(x.attempt || 1));
        hs.fold(isF); hs.score(secScore(x.name, q.scores, x.total), x.state === 'done');
        if (els.length === 0) { feedTog.textContent = fullFeed ? 'minimal' : 'full feed'; feedTog.setAttribute('aria-pressed', String(fullFeed)); if (feedTog.parentNode !== hs.el) hs.el.appendChild(feedTog); }
        els.push(hs.el);
        if (collapsed || isF) continue;
        for (const pr of q.probs.slice().reverse()) els.push(probRow(pr));
        for (let i = q.ids.length - 1; i >= 0; i--) {
          const id = q.ids[i];
          if (one && !fullFeed) {
            if (budgetR-- <= 0) { cut = true; break; }
            if (m.fin.has(id)) els.push(noteEl(m.fin.get(id)));
            els.push(rowFor(m, id, q.scores.get(m.reqs.get(id).req.label), openRows.has(id)));
            if (openRows.has(id)) { const c = cardFor(id); els.push(c.strip.el, c.el); }
          } else {
            if (budgetC-- <= 0) { cut = true; break; }
            const c = cardFor(id);
            if (m.fin.has(id)) els.push(noteEl(m.fin.get(id)));      // newest first: a forced-final note sits above its request, a compaction note below it
            els.push(c.strip.el, c.el);
          }
          for (const pn of (m.pre.get(id) || []).slice().reverse()) els.push(noteEl(pn));
          for (const nt of m.notes.slice().reverse()) if (nt.after === id) els.push(noteEl(nt.e));
        }
      }
      cards = keep;
      if (cut && !follow && lastId !== undefined && !cards.has(lastId) && !ONE_SHOT.includes(m.reqs.get(lastId).req.module || '') && extra < 100000) { extra += 100; return paint(f); }      // playback is at an older request: draw down to it
      if (cut) els.push(moreEl);
      if (!els.length) { if (!emptyEl) emptyEl = emptyState('Waiting for the first request...'); els.push(emptyEl); }
      if (els.length !== conv.children.length || els.some((e, i) => e !== conv.children[i])) conv.replaceChildren(...els);
      if (cut && !moreNE) moreNE = B.nearEnd(moreEl, () => { extra += 40; refresh(); if (moreNE) moreNE.again(); });
      const curC = !follow && lastId !== undefined ? cards.get(lastId) : null;
      if (curEl && (!curC || curEl !== curC.el)) curEl.classList.remove('pb-cur');
      curEl = curC ? curC.el : null;
      if (curEl) { curEl.classList.add('pb-cur'); if (P !== paintedP) curEl.scrollIntoView({ block: 'nearest' }); }
      paintedP = P;
      body.classList.toggle('pb-past', !follow);
      paintBar(f, m); paintRun(f);
      // side
      side.textContent = '';
      const probs = m.problems.slice(-30).reverse();
      side.appendChild(h('div', { class: 'panel' }, h('div', { class: 'label' }, 'problems (' + m.problems.length + ')'),
        probs.length ? h('ul', { class: 'list' }, probs.map((p) => h('li', {}, h('b', {}, '[!] ' + p.kind), ' ' + (p.module || '') + (p.label ? ' ' + p.label : '') + ' ' + trunc(p.text || '', 160)))) : h('div', { class: 'dim' }, 'none')));
      if ((st.tests || []).includes('hard') || m.flags.size) {
        side.appendChild(h('div', { class: 'panel' }, h('div', { class: 'label' }, 'hard flags found ' + m.flags.size + '/11'),
          m.flags.size ? h('ul', { class: 'list' }, [...m.flags].map(([fl, id]) => h('li', {}, '[x] ' + fl + '  at ' + ((m.reqs.get(id) || {}).req || {}).label))) : h('div', { class: 'dim' }, 'none yet')));
      }
    }
    return root;
  }
  B.register({ id: 'live', order: 1, group: 'OBSERVE', code: 'LV', label: 'Live monitor', view, live: true });
})(window.Bench);
