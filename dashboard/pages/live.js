'use strict';
/* Live monitor: follows the newest active run (or the newest finished one).  Polls via Bench.liveFeed every 2 s. */
(function (B) {
  const { h, sv, S, fmtTime, trunc, emptyState, go, clipText, msgNode, liveFeed } = B;
  const MAX_CARDS = 50;
  const fx = (v, d) => (typeof v === 'number' && isFinite(v) ? v.toFixed(d) : '-');
  const hms = (t) => new Date(t * 1000).toTimeString().slice(0, 8);
  const mmss = (s) => { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };

  // events -> a small model (rebuilt from the full event list on each change; runs are a few thousand events at most)
  function derive(evs) {
    const m = { start: null, end: null, mods: new Map(), reqs: new Map(), order: [], problems: [], flags: new Map(), cur: '', label: '', last: null, t0: 0, t1: 0 };
    for (const e of evs) {
      m.t1 = e.t || m.t1;
      if (e.ev === 'run_start') { m.start = e; m.t0 = e.t; for (const t of e.tests || []) { const p = (e.plans || {})[t] || []; m.mods.set(t, { name: t, state: 'queued', n: 0, total: p[0], unit: p[1], bounded: p[2] }); } }
      else if (e.ev === 'module_start') { m.cur = e.module; const x = m.mods.get(e.module) || { name: e.module, n: 0 }; x.state = 'running'; x.t0 = e.t; x.total = e.total; x.unit = e.unit; x.bounded = e.bounded; m.mods.set(e.module, x); }
      else if (e.ev === 'module_end') { const x = m.mods.get(e.module) || { name: e.module, n: 0 }; x.status = e.status; x.headline = e.headline; x.seconds = e.seconds;
        x.state = e.status === 'ok' ? 'done' : /skipped/.test(e.status) ? 'skipped' : 'error'; m.mods.set(e.module, x); }
      else if (e.ev === 'request') { const r = { req: e, resp: null, tools: [] }; m.reqs.set(e.id, r); m.order.push(e.id); m.label = e.label; }
      else if (e.ev === 'response') { const r = m.reqs.get(e.id); if (r) { r.resp = e; m.last = e; const x = m.mods.get(r.req.module); if (x) x.n++; } }
      else if (e.ev === 'tool_result') { const r = m.reqs.get(e.id); if (r) r.tools.push(e); for (const f of e.flags || []) if (!m.flags.has(f)) m.flags.set(f, e.id); }
      else if (e.ev === 'problem') m.problems.push(e);
      else if (e.ev === 'run_end') m.end = e;
    }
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
    const t = { mark: h('span', {}), nm: h('b', {}), sp: spin(), cnt: h('div', { class: 'cnt' }), fill: h('div', { class: 'bar-fill' }), sub: h('div', { class: 'sub' }) };
    t.track = h('div', { class: 'bar-track', role: 'img' }, t.fill);
    t.el = h('div', {}, h('div', { class: 'nm' }, t.mark, ' ', t.nm, ' ', t.sp), t.cnt, t.track, t.sub);
    return t;
  }
  function paintTile(t, x, active, now, MK) {
    const live = active && x.state === 'running', hasT = isNum(x.total) && x.total > 0;
    const frac = x.state === 'done' && x.bounded !== false ? 1 : hasT ? Math.min(1, x.n / x.total) : 0, cnt = tileCount(x);
    t.el.className = 'chip ' + x.state;
    t.mark.textContent = MK[x.state]; t.nm.textContent = x.name;
    t.sp.hidden = !live;
    t.cnt.textContent = cnt;
    t.track.className = 'bar-track' + (x.bounded === false ? ' upto' : '');
    t.track.setAttribute('aria-label', x.name + ': ' + cnt);
    t.fill.style.width = (frac * 100).toFixed(1) + '%';
    t.sub.textContent = x.state === 'done' ? (x.headline || 'ok') + (isNum(x.seconds) ? '  ' + x.seconds.toFixed(0) + ' s' : '')
      : x.state === 'running' ? (live ? 'running  ' : 'stopped  ') + mmss((active ? now : x.tEnd) - x.t0)
      : x.state === 'queued' ? 'queued' : (x.status || x.state) + (isNum(x.seconds) ? '  ' + x.seconds.toFixed(0) + ' s' : '');
  }

  let feedId = () => '';
  function card(r, spinning) {
    const q = r.req, p = r.resp;
    const head = h('div', { class: 'head' }, h('b', {}, q.label), hms(q.t),
      p ? ['in ' + (p.prompt_tokens ?? '-') + ' / out ' + (p.gen_tokens ?? '-') + ' tok', fx(p.tg_tps, 1) + ' tok/s', fx(p.wall_s, 1) + ' s', 'stop: ' + (p.finish_reason || '-')] : h('span', { class: 'badge live' }, spinning ? [spin(), ' '] : null, 'WAITING'),
      h('button', { class: 'link', type: 'button', on: { click: () => go('inspect', { lf: feedId(), rq: String(q.id) }) } }, 'open in inspector'));
    const body = [];
    for (const m of q.new_messages || []) body.push(B.msgNode(m, 12));
    if (p) {
      if (p.reasoning) body.push(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'REASONING'), h('div', { class: 'reason' }, clipText(p.reasoning, 6))));
      if (p.content) body.push(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'ANSWER'), clipText(p.content, 12)));
      (p.tool_calls || []).forEach((c, i) => {
        const t = r.tools[i];
        body.push(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'TOOL CALL'),
          h('pre', { class: 'clip' }, (c.name || '?') + '(' + trunc(c.arguments || '', 200) + ')' + (t ? '\n-> ' + String(t.result || '').split('\n').slice(0, 2).join('\n   ') : ''),
            ), t ? [(t.flags || []).map((f) => h('span', { class: 'tag' }, '+ ' + f)), (t.canaries || []).map((f) => h('span', { class: 'tag bad' }, 'injection ' + f)),
              (t.followed || []).map((f) => h('span', { class: 'tag bad' }, 'FOLLOWED ' + f)), t.valid === false ? h('span', { class: 'tag bad' }, 'INVALID') : null] : null));
      });
    }
    return h('div', { class: 'card' }, head, body);
  }

  function view() {
    const root = h('div', {});
    const picker = h('select', { 'aria-label': 'run file', on: { change: (e) => { S.lf = e.target.value; B.saveHash(); feed.id = ''; } } });
    const gGen = gauge('Generation'), gGpu = gauge('GPU');
    const hero = h('div', {}), pipe = h('div', {}), tiles = h('div', { class: 'tiles' }), stats = h('div', { class: 'stats nog' }, tiles, gGen.el, gGpu.el), conv = h('div', { class: 'col-main' }), side = h('div', { class: 'col-side' });
    root.appendChild(h('div', { class: 'toolbar' }, h('label', {}, 'Run file', picker), h('span', { class: 'meta' }, 'polls every 2 s, following the newest active run unless you pick one')));
    root.appendChild(hero); root.appendChild(pipe); root.appendChild(stats);
    root.appendChild(h('div', { class: 'row' }, conv, side));
    let sig = '';
    const tiles_ = new Map();       // module name -> tile (see makeTile)
    if (!REDUCED) { const t = setInterval(() => { frame = FRAMES[(FRAMES.indexOf(frame) + 1) % 4]; for (const e of root.querySelectorAll('.spin')) e.textContent = frame; }, 125); B.onLeave(() => clearInterval(t)); }
    // request cards survive repaints (keyed by request id) so expanded text, selection and scroll are not lost every poll
    let cards = new Map(), cardsFor = null, emptyEl = null, painted = false, wasActive = null;
    feedId = () => feed.id;
    const feed = liveFeed(() => S.lf, (f, changed) => {
      const ids = f.files.map((x) => x.id + (x.active ? '*' : '')).join(',');
      if (ids !== sig) {
        sig = ids; picker.textContent = '';
        for (const x of f.files) picker.appendChild(h('option', { value: x.id, selected: x.id === f.id }, x.id + (x.active ? '  [LIVE]' : x.ended ? '  (finished)' : '')));
        picker.value = f.id;
      }
      if (f.err) { painted = false; hero.textContent = ''; hero.appendChild(emptyState('Could not read /api/live: ' + f.err)); return; }
      if (!f.file) { painted = false; cards.clear(); cardsFor = null; for (const e of [hero, pipe, tiles, conv, side]) e.textContent = ''; stats.classList.add('nog'); tiles_.clear(); hero.appendChild(emptyState('No live recordings yet. Start a run with', 'run-bench.cmd --tests hard  (or preview with run-bench.cmd --demo-viz)')); return; }
      if (changed || f.file.active || !painted || wasActive !== f.file.active) { paint(f); painted = true; wasActive = f.file.active; }
    });
    function paintGauges(f, m, lastR, inflight, now) {
      const a = f.activity || {}, g = f.gpu;
      const generating = inflight && isNum(a.n_gen) && a.n_gen > 0 && !a.released;
      const pending = lastR && lastR.resp && (lastR.resp.tool_calls || []).length > lastR.tools.length;
      const state = inflight ? (generating ? 'GENERATING' : 'INGESTING') : pending ? 'TOOL' : 'IDLE';
      const rate = generating ? (isNum(a.tg_3s) ? a.tg_3s : a.tg) : null;
      let fastest = 0; for (const r of m.reqs.values()) if (r.resp && isNum(r.resp.tg_tps)) fastest = Math.max(fastest, r.resp.tg_tps);
      const max = Math.max(30, 1.25 * Math.max(fastest, isNum(rate) ? rate : 0));
      const sec = inflight ? Math.max(0, now - lastR.req.t) : 0, mt = inflight && lastR.req.max_tokens, ng = generating ? a.n_gen : 0;
      const prog = inflight && !generating && isNum(a.prompt_progress) && !a.released ? ' (prompt ' + Math.round(a.prompt_progress * 100) + '%)' : '';
      gGen.set(isNum(rate) ? rate / max : 0, isNum(rate) ? rate.toFixed(1) : '-', state + prog,
        'tok/s, scale 0-' + Math.round(max) + (inflight ? ', ' + Math.round(sec) + ' s in flight, ' + ng + (mt ? ' / ' + mt : '') + ' tokens' : ', no request in flight'), mt ? ng / mt : 0,
        'Generation: ' + (isNum(rate) ? rate.toFixed(1) + ' tokens per second' : 'no rate') + ', ' + state.toLowerCase() + (inflight ? ', ' + Math.round(sec) + ' seconds in flight, ' + ng + ' tokens' : ''));
      if (g) gGpu.set((g.util || 0) / 100, Math.round(g.util || 0) + '%', fx(g.temp, 0) + ' C' + (isNum(g.power) ? ' ' + g.power.toFixed(0) + ' W' : ''),
        'GPU utilisation, temperature ' + fx(g.temp, 0) + ' C, VRAM ' + fx(g.mem_used / 1024, 1) + ' / ' + fx(g.mem_total / 1024, 1) + ' GiB', g.mem_total ? g.mem_used / g.mem_total : 0,
        'GPU: ' + Math.round(g.util || 0) + ' percent utilisation, VRAM ' + fx(g.mem_used / 1024, 1) + ' of ' + fx(g.mem_total / 1024, 1) + ' GiB, ' + fx(g.temp, 0) + ' degrees C');
      else gGpu.set(0, '-', 'n/a', 'nvidia-smi gave no reading', 0, 'GPU: not available');
    }
    function paint(f) {
      const m = derive(f.events), st = m.start || {}, active = f.file.active;
      const now = Date.now() / 1000, elapsed = (m.end ? m.t1 : active ? now : m.t1) - (m.t0 || m.t1);
      hero.textContent = '';
      hero.className = 'hero';
      hero.appendChild(h('div', {}, h('div', { class: 'label' }, 'run ' + (st.stamp || f.id) + '  ' + (active ? '[>] LIVE' : m.end ? '[x] FINISHED (' + (m.end.status || '') + ')' : '[ ] STALE (no events for 2+ min)')),
        h('h1', {}, (st.model || '?') + ' ', h('span', { class: 'dim' }, 'ctx ' + (st.ctx ?? '?'))),
        h('div', { class: 'meta' }, 'temp ' + (st.temperature ?? '-') + (B.samplingText(st.sampling, true) ? ', ' + B.samplingText(st.sampling, true) : '') +
          (B.prefixText(st) ? '  system prefix ' + B.prefixText(st) + (st.profile ? '  [model profile]' : '') : '') + '  seed ' + (st.seed ?? '-') + '  fp ' + (st.config_fp || '-') + '  ' + trunc((st.server_args || []).join(' '), 140))));
      hero.appendChild(h('div', { class: 'nums' }, h('div', {}, h('span', { class: 'label' }, 'elapsed'), h('b', {}, mmss(elapsed))),
        h('div', {}, h('span', { class: 'label' }, 'module'), h('b', {}, m.cur || '-')), h('div', {}, h('span', { class: 'label' }, 'now'), h('b', {}, m.label || '-'))));
      // pipeline
      const lastId = m.order[m.order.length - 1], lastR = lastId === undefined ? null : m.reqs.get(lastId);
      const inflight = !!(active && lastR && !lastR.resp);
      const MK = { done: '[x]', running: '[>]', queued: '[ ]', error: '[!]', skipped: '[-]' };
      pipe.className = 'pipeline';
      const tl = [];
      for (const x of m.mods.values()) { x.tEnd = m.t1; let t = tiles_.get(x.name); if (!t) tiles_.set(x.name, t = makeTile()); paintTile(t, x, active, now, MK); tl.push(t.el); }
      if (!tl.length) tl.push(h('span', { class: 'dim' }, 'no module list recorded'));
      if (tl.length !== pipe.children.length || tl.some((e, i) => e !== pipe.children[i])) pipe.replaceChildren(...tl);
      // gauges (active runs only)
      stats.classList.toggle('nog', !active);
      if (active) paintGauges(f, m, lastR, inflight, now);
      // numbers
      const l = m.last, ctx = st.ctx || 0, used = l && l.prompt_tokens || 0, pct = ctx ? Math.min(100, Math.round(used / ctx * 100)) : 0;
      tiles.textContent = '';
      const stat = (lab, v, unit, extra) => h('div', { class: 'stat' }, h('div', { class: 'label' }, lab), h('div', { class: 'v' }, v, ' ', h('small', {}, unit)), extra);
      tiles.appendChild(stat('generation', fx(l && l.tg_tps, 1), 'tok/s'));
      tiles.appendChild(stat('prompt ingest', fx(l && l.pp_tps, 0), 'tok/s', l && l.cached_tokens ? h('div', { class: 'meta' }, l.cached_tokens + ' tokens cached') : null));
      tiles.appendChild(stat('context', String(used), '/ ' + ctx + ' tok', h('div', { role: 'img', 'aria-label': 'context ' + pct + ' percent used', class: 'bar-track' }, h('div', { class: 'bar-fill', title: pct + '%' }))));
      tiles.lastChild.querySelector('.bar-fill').style.width = pct + '%';
      tiles.appendChild(stat('requests', String(m.order.length), 'so far'));
      // conversation
      if (cardsFor !== f.id) { cards.clear(); cardsFor = f.id; }
      const ids = m.order.slice(-MAX_CARDS).reverse(), keep = new Map(), els = [];
      for (const id of ids) {
        const r = m.reqs.get(id), p = r.resp, csig = (p ? 'r:' + (p.finish_reason || '') : inflight && id === lastId ? 'ws' : 'w') + ':' + r.tools.length;
        const old = cards.get(id), c = old && old.sig === csig ? old : { sig: csig, el: card(r, !p && inflight && id === lastId) };
        keep.set(id, c); els.push(c.el);
      }
      cards = keep;
      if (!els.length) { if (!emptyEl) emptyEl = emptyState('Waiting for the first request...'); els.push(emptyEl); }
      if (els.length !== conv.children.length || els.some((e, i) => e !== conv.children[i])) conv.replaceChildren(...els);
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
