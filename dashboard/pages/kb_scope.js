'use strict';
/* Knowledge base page, view "Scope" (kb.js holds the shell and the view interface): a radial scope of one test's target items
   (rings not seen / seen / recorded / verified, one spoke per item), the curves over turns, the stage board and the entries that
   match no item; in Compare two scopes, both runs' curves and one row per item. What is seen or verified at a position comes from
   the cursor only (state, counts, extra). */
(function () {
  const B = window.Bench, { h, sv } = B;
  const RING = [1, .76, .53, .3], COLS = ['Not seen', 'Seen', 'Recorded', 'Verified'], BAD = ['wrong', 'missed', 'withdrawn'];
  const REASON = { no_match: 'matches no target item', decoy: 'a planted trap', not_scored: 'not part of the score' };
  const series = new WeakMap();       // data -> { test id or '': the totals at every turn }, gone with the data object

  const isOld = (t) => t.knowledge_base === false;
  const recWord = (t) => (isOld(t) ? 'in the final answer' : 'recorded');
  const stage = (s) => (s.st === 'ok' ? 3 : s.rec || s.withdrawn || s.st === 'wrong' ? 2 : s.seen ? 1 : 0);       // the last stage reached
  const flagsOf = (t, list) => (t.id === 'hard' ? list.filter((it) => it.group === 'flags') : list);
  const title = (t, it, s) => { const x = B.kb.itemTitle(it, s); return isOld(t) ? x.replace('recorded turn', 'in the final answer, turn') : x; };
  const at = (el, props) => B.kb.css(el, props);
  const pc = (v, of) => (of ? v / of * 100 : 0).toFixed(2) + '%';

  function meta(t, it, s) {
    if (s.st === 'off') return '';
    if (s.st === 'missed') return s.seen ? 'never ' + (isOld(t) ? 'answered' : 'recorded') : 'missed';
    if (s.st === 'withdrawn') return 'withdrawn at ' + s.since;
    if (s.st === 'wrong') return 'not confirmed';
    if (s.rec) return s.seen ? it.seen_turn + ' → ' + it.recorded_turn : 'turn ' + it.recorded_turn;
    if (s.waiting > 0) return 'waiting ' + s.waiting;
    return s.seen ? 'seen ' + it.seen_turn : WORD(s.st);
  }
  const WORD = (st) => B.kb.WORD[st];

  // ------------------------------------------------------------------ the radial scope (mock-up core.js, scope())
  // groups: [{ id, items }] (items already picked); o: { W, H, R, off, dot, labels, live }
  function scope(c, t, groups, fps, o) {
    const W = o.W, H = o.H, R = o.R, cx = W / 2, cy = H / 2, idle = t.status === 'waiting';
    const shown = idle ? [] : groups, N = shown.reduce((a, g) => a + g.items.length, 0) || 1, many = N > 12;
    const top = 26, gap = shown.length > 1 ? 8 : 0, slot = (360 - top - gap * (shown.length - 1)) / N * Math.PI / 180;
    const P = (a, r) => [cx + Math.cos(a) * r, cy + Math.sin(a) * r], q = (a, r) => P(a, r).map((v) => v.toFixed(1)).join(' ');
    const wedge = (a, r0, r1) => { const k = slot * .42; return 'M' + q(a - k, r0) + ' A' + r0 + ' ' + r0 + ' 0 0 1 ' + q(a + k, r0) + ' L' + q(a + k, r1) + ' A' + r1 + ' ' + r1 + ' 0 0 0 ' + q(a - k, r1) + ' Z '; };
    const paths = { wbase: '', wseen: '', wrec: '', wpok: '', wok: '', wbad: '', wneu: '', arc: '', arcon: '', trail: '' };
    const html = [];
    const put = (el, a, r) => { const p = P(a, r); html.push(at(el, { left: pc(p[0], W), top: pc(p[1], H) })); return el; };
    let a = -Math.PI / 2 + top / 2 * Math.PI / 180;
    for (const g of shown) {
      const a0 = a;
      for (const it of g.items) {
        const m = a + slot / 2, s = c.state(t, it), k = stage(s), r = R * RING[k], bad = BAD.includes(s.st);
        paths.wbase += wedge(m, R, R * RING[3]);
        if (k) paths[bad ? 'wbad' : s.st === 'neutral' ? 'wneu' : k === 1 ? 'wseen' : k === 2 ? 'wrec' : s.prov ? 'wpok' : 'wok'] += wedge(m, R, r);
        const moved = !s.fin && s.turn > 0 && ((k === 1 && it.seen_turn === s.turn) || (k >= 2 && it.recorded_turn === s.turn));
        if (moved) paths.trail += 'M' + q(m, R * RING[k >= 2 && s.seen && it.seen_turn < s.turn ? 1 : 0]) + ' L' + q(m, r) + ' ';
        const dot = B.kb.lamp(s.st, s.prov, title(t, it, s)); dot.classList.add('kbs-dot'); if (moved && o.live) dot.classList.add('kbs-hot');
        put(dot, m, r);
        if (o.labels) {
          const left = Math.cos(m) < 0, mid = !many && Math.abs(Math.cos(m)) < .28, sub = meta(t, it, s);
          const lb = h('button', { type: 'button', class: 'kbs-lb' + (many ? ' kbs-spoke' : '') + (mid ? ' kbs-mid' : left ? ' kbs-left' : '') + (s.st === 'off' ? ' kbs-dim' : bad ? ' kbs-bad' : '') },
            h('span', { class: 'kbs-name' }, it.label), sub ? h('span', { class: 'kbs-lbsub' + (s.st === 'seen' ? ' kbs-acc' : '') }, many && s.st === 'seen' && s.waiting !== null ? String(s.waiting) : sub) : null);
          B.kb.hit(lb, c, t.id, it.id); put(lb, m, R + o.off); dot.addEventListener('click', () => lb.click()); dot.classList.add('kb-diveable');
          const deg = m * 180 / Math.PI;
          if (many) lb.style.transform = left ? 'translate(-100%, -50%) rotate(' + (deg + 180).toFixed(1) + 'deg)' : 'translate(0, -50%) rotate(' + deg.toFixed(1) + 'deg)';
          else lb.style.transform = 'translate(' + (mid ? '-50%' : left ? '-100%' : '0') + ', ' + (-50 + 50 * Math.sin(m)).toFixed(0) + '%)';
        }
        a += slot;
      }
      const own = fps.filter((e) => groups.length === 1 || e.group === g.id), n = g.items.length;
      own.forEach((e, i) => {       // false positives sit between the spokes, inside the recorded ring
        const m = a0 + slot * Math.max(1, Math.min(n - 1, Math.round((i + 1) * n / (own.length + 1)))), d = B.kb.lamp('false_positive', e.prov, e.id + ': false positive, turn ' + e.turn);
        d.classList.add('kbs-dot'); if (e.now && o.live) d.classList.add('kbs-hot'); put(d, m, R * .645);
      });
      if (groups.length > 1) {
        const r = R + 9;
        paths[c.turn(t, g.id) > 0 ? 'arcon' : 'arc'] += 'M' + q(a0 + .02, r) + ' A' + r + ' ' + r + ' 0 ' + (a - a0 > Math.PI ? 1 : 0) + ' 1 ' + q(a - .02, r) + ' ';
        if (o.labels) put(h('span', { class: 'kbs-rn kbs-level' }, g.id), a0 - gap * Math.PI / 360, R + 22);
      }
      a += gap * Math.PI / 180;
    }
    if (o.labels) [['not seen', 0], ['seen', 1], [recWord(t), 2]].forEach(([x, k]) => put(h('span', { class: 'kbs-rn' }, x), -Math.PI / 2, R * RING[k]));
    const svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + H },
      ['wbase', 'wseen', 'wrec', 'wpok', 'wok', 'wbad', 'wneu'].map((k) => sv('path', { class: 'kbs-' + k, d: paths[k] })),
      RING.map((k, i) => sv('circle', { class: 'kbs-ring' + (i ? '' : ' kbs-outer'), cx, cy, r: R * k })),
      ['arc', 'arcon', 'trail'].map((k) => sv('path', { class: 'kbs-' + k, d: paths[k] })));
    const n = c.counts(t);
    const centre = h('div', { class: 'kbs-centre' }, h('div', { class: 'kbs-big' + (n.provisional ? ' kbs-pv' : '') }, String(n.verified)), h('div', { class: 'kbs-of' }, '/ ' + n.verified_of));
    return at(h('div', { class: 'kbs-box' + (o.kind ? ' ' + o.kind : '') }, svg, html, centre), { '--w': W + 'px', aspectRatio: W + ' / ' + H });
  }
  const scopeGroups = (c, t) => (t.groups.length > 1 ? t.groups.map((g) => ({ id: g.id, items: c.inGroup(t, g.id) })) : [{ id: t.groups[0].id, items: flagsOf(t, t.items) }]);
  const fpsOf = (c, t) => c.extra(t.id).filter((e) => e.verdict === 'false_positive');

  // ------------------------------------------------------------------ progress over turns (mock-up core.js, flow())
  function totals(data, only) {
    let by = series.get(data); if (!by) series.set(data, by = {});
    if (!by[only]) { const all = B.kb.cursor(data, null, only); by[only] = { all, at: [] }; for (let i = 0; i <= all.end; i++) by[only].at.push(B.kb.cursor(data, i, only).total); }
    return by[only];
  }
  const stepLine = (v, T, Y) => v.map((n, i) => { const y = (200 - n / Y * 200).toFixed(1); return i ? 'L' + ((i - 1) / T * 1000).toFixed(1) + ' ' + y + ' L' + (i / T * 1000).toFixed(1) + ' ' + y : 'M0 200'; }).join(' ');
  const most = (list) => list.reduce((m, x, i) => (x.waiting > m.n ? { n: x.waiting, i } : m), { n: 0, i: 0 });
  function chart(T, Y, paths, marks) {
    return h('div', { class: 'kbs-chart' }, h('span', { class: 'kbs-ymax' }, String(Y)), h('span', { class: 'kbs-ymin' }, '0'),
      sv('svg', { viewBox: '0 0 1000 200', preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Items over turns' }, [.25, .5, .75].map((k) => sv('path', { class: 'kbs-grid', d: 'M0 ' + 200 * k + ' H1000' })), paths.map(([cls, d]) => sv('path', { class: cls, d }))),
      marks);
  }
  const bars = (list, T, max) => h('div', { class: 'kbs-bars' }, sv('svg', { viewBox: '0 0 1000 40', preserveAspectRatio: 'none' },
    list.map((x, i) => (i && x.waiting ? sv('rect', { x: (i - 1) / T * 1000, width: Math.max(1, 1000 / T - 2), y: 40 - x.waiting / max * 40, height: x.waiting / max * 40 }, sv('title', { text: 'turn ' + i + ': ' + x.waiting + ' waiting' })) : null))));
  const key = (cls, text) => h('span', {}, h('i', { class: 'kbs-key ' + cls }), text);

  function progress(c) {
    const s = totals(c.data, ''), T = Math.max(1, s.all.end), list = s.at.slice(0, c.pos + 1);
    const Y = Math.max(1, s.all.total.seen_of, s.all.total.recorded_of), v = (k) => list.map((x) => x[k]);
    const seen = v('seen'), rec = v('recorded'), ok = v('verified'), end = (list.length - 1) / T * 1000;
    const gap = stepLine(seen.map((n, i) => Math.max(n, rec[i])), T, Y) + ' ' + rec.map((n, i) => { const y = (200 - n / Y * 200).toFixed(1); return i ? 'L' + (i / T * 1000).toFixed(1) + ' ' + y + ' L' + ((i - 1) / T * 1000).toFixed(1) + ' ' + y : ''; }).reverse().join(' ') + ' Z';
    let last = ''; const marks = [];
    s.all.steps.forEach((x, i) => { const k = x.test + (x.group === x.test ? '' : ' ' + x.group); if (k !== last) { last = k; marks.push(at(h('span', { class: 'kbs-mark' }, k), { left: pc(i, T) })); } });
    const m = most(list), peak = Math.max(3, most(s.at).n), when = m.n ? s.all.steps[m.i - 1] : null;
    const old = c.tests.every(isOld);
    return h('section', { class: 'panel', 'aria-label': 'Progress over turns' },
      h('div', { class: 'kbs-head' }, h('span', { class: 'label' }, 'Progress over turns'), key('kbs-kseen', 'seen'), key('kbs-krec', old ? 'in the final answer' : 'recorded'), key('kbs-kok', 'verified'), key('kbs-kgap', 'gap: seen, not ' + (old ? 'answered' : 'recorded'))),
      chart(T, Y, [['kbs-gap', gap], ['kbs-aok', stepLine(ok, T, Y) + ' L' + end.toFixed(1) + ' 200 Z'], ['kbs-lseen', stepLine(seen, T, Y)], ['kbs-lrec', stepLine(rec, T, Y)], ['kbs-lok', stepLine(ok, T, Y)]], marks),
      h('div', { class: 'kbs-head' }, h('span', { class: 'label' }, 'Waiting each turn'), h('span', { class: 'kbs-mono' }, m.n ? 'most waiting ' + m.n + ' (' + when.test + (when.group === when.test ? '' : ' ' + when.group) + ', turn ' + when.turn + ')' : 'most waiting 0')),
      bars(list, T, peak));
  }

  // ------------------------------------------------------------------ the stage board and the other entries
  function card(c, t, it, s) {
    const bad = BAD.includes(s.st), dot = B.kb.lamp(s.st, s.prov, title(t, it, s));
    const word = bad || s.st === 'neutral' ? WORD(s.st) : '', m = meta(t, it, s);
    return B.kb.hit(h('button', { type: 'button', class: 'kbs-card' + (bad ? ' kbs-cbad' : s.st === 'ok' ? ' kbs-cok' + (s.prov ? ' kbs-cpv' : '') : s.now ? ' kbs-cnow' : ''), title: title(t, it, s) },
      h('div', { class: 'kbs-line' }, dot, h('span', { class: 'kbs-id' }, it.id), h('span', { class: 'kbs-cname' }, it.label)),
      m || s.rec ? h('div', { class: 'kbs-meta' }, h('span', {}, m), word && word !== m ? h('span', {}, word) : null, s.rec && it.entry ? h('span', {}, it.entry) : null) : null), c, t.id, it.id);
  }
  function board(c, t) {
    const cols = [[], [], [], []];
    for (const it of t.items) { const s = c.state(t, it); cols[stage(s)].push(card(c, t, it, s)); }
    return h('section', { class: 'panel', 'aria-label': 'Stage board' }, h('div', { class: 'kbs-head' }, h('span', { class: 'label' }, 'Stage board, ' + t.id)),
      h('div', { class: 'kbs-board' }, cols.map((list, k) => h('div', { class: 'kbs-col' }, h('div', { class: 'kbs-colhead' }, h('span', {}, k === 2 && isOld(t) ? 'In the final answer' : COLS[k]), h('span', { class: 'kbs-n' }, String(list.length))), list))));
  }
  const text = (v) => { const x = v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v); return x.length > 120 ? x.slice(0, 117) + '...' : x; };
  function others(c, t) {
    const list = c.extra(t.id); if (!list.length) return null;
    return h('section', { class: 'panel', 'aria-label': 'Other entries' }, h('div', { class: 'kbs-head' }, h('span', { class: 'label' }, 'Other entries'), h('span', { class: 'kbs-mono' }, String(list.length))),
      h('div', { class: 'kbs-others' }, list.map((e) => {
        const st = e.withdrawn ? 'withdrawn' : e.verdict === 'false_positive' || e.verdict === 'wrong' ? e.verdict : 'neutral';
        return h('div', { class: 'kbs-card kbs-o-' + st }, h('div', { class: 'kbs-line' }, B.kb.lamp(st, !e.withdrawn && e.prov, WORD(st)), h('span', { class: 'kbs-cname' }, e.id), h('span', { class: 'kbs-mono' }, (e.group ? e.group + ' ' : '') + 'turn ' + e.turn)),
          h('div', { class: 'kbs-meta' }, h('span', { class: 'kbs-word' }, WORD(st) + (e.prov && !e.withdrawn && e.verdict !== 'neutral' ? ', provisional' : '')), h('span', {}, REASON[e.reason] || '')),
          h('div', { class: 'kbs-fields' }, Object.keys(e.fields).slice(0, 7).map((k) => h('div', {}, h('b', {}, k + ' '), text(e.fields[k])))));
      })));
  }

  // ------------------------------------------------------------------ compare (mock-up board C)
  function side(c, t, name) {
    const s = totals(c.data, t.id), all = s.all, at1 = all.test(t.id), n = all.counts(at1), m = most(s.at), many = scopeGroups(c, t).reduce((a, g) => a + g.items.length, 0) > 12;
    const flags = flagsOf(t, at1.items), hard = t.id === 'hard';
    const num = (v, l) => h('div', {}, h('div', { class: 'kbs-val' }, String(v)), h('div', { class: 'label' }, l));
    const run = c.data.run, avg = all.avgWait(at1);
    return h('section', { class: 'panel kbs-side-' + name, 'aria-label': 'Run ' + name },
      h('div', { class: 'kbs-head' }, h('span', { class: 'kbs-tag' }, name), h('span', { class: 'kbs-pack' }, B.kb.pill(c)), h('span', { class: 'kbs-mono' }, [run.stamp, B.runText(run, run.model), run.context].filter(Boolean).join('  '), run.lane ? h('span', { class: 'badge lane', title: 'lane' }, run.lane) : null), h('span', { class: 'kbs-mono' }, 'turn ' + c.pos + ' of ' + c.end)),
      scope(c, t, scopeGroups(c, t), fpsOf(c, t), many ? { W: 420, H: 420, R: 190, off: 0, labels: false, live: false } : { W: 560, H: 480, R: 148, off: 30, labels: true, live: false, kind: 'kbs-narrow' }),
      h('div', { class: 'kbs-nums' }, num(avg === null ? '-' : avg, 'average wait'), num(m.n, 'most waiting'), num(hard ? n.seen + ' / ' + n.seen_of : n.seen + ' / ' + flags.length, hard ? 'flags seen' : 'seen'),
        num(n.verified + ' / ' + n.verified_of, n.provisional ? 'verified, provisional' : 'verified'), num(all.end, 'turns'), num(B.kb.mmss(all.time), 'time')));
  }
  function compareProgress(a, b, t) {
    const sides = [a, b].map((c) => ({ c, s: totals(c.data, t.id) }));
    const T = Math.max(1, ...sides.map((x) => x.s.all.end)), Y = Math.max(1, ...sides.map((x) => Math.max(x.s.all.total.seen_of, x.s.all.total.recorded_of))), peak = Math.max(3, ...sides.map((x) => most(x.s.at).n));
    const paths = []; sides.forEach((x, i) => { const list = x.s.at.slice(0, x.c.pos + 1), d = i ? ' kbs-b' : ''; paths.push(['kbs-lseen' + d, stepLine(list.map((n) => n.seen), T, Y)], ['kbs-lrec' + d, stepLine(list.map((n) => n.recorded), T, Y)]); });
    const marks = []; for (let n = 5; n < T; n += T > 40 ? 10 : 5) marks.push(at(h('span', { class: 'kbs-mark' }, 'turn ' + n), { left: pc(n, T) }));
    return h('section', { class: 'panel', 'aria-label': 'Progress over turns' },
      h('div', { class: 'kbs-head' }, h('span', { class: 'label' }, 'Progress over turns'), key('kbs-kseen', 'seen'), key('kbs-krec', isOld(t) ? 'in the final answer' : 'recorded'), key('kbs-kline', 'A'), key('kbs-kline kbs-kdash', 'B')),
      chart(T, Y, paths, marks),
      sides.map((x, i) => [h('div', { class: 'kbs-head' }, h('span', { class: 'label' }, 'Waiting each turn, ' + 'AB'[i]), h('span', { class: 'kbs-mono' }, 'most waiting ' + most(x.s.at.slice(0, x.c.pos + 1)).n)), bars(x.s.at.slice(0, x.c.pos + 1), T, peak)]));
  }
  function rows(a, ta, b, tb) {
    const ids = [...new Set([...ta.items, ...tb.items].map((it) => it.id))];
    const cell = (c, t, id, name) => {
      const it = t.items.find((x) => x.id === id); if (!it) return h('div', { class: 'kbs-cell kbs-mono' }, name + '  not in this run');
      const s = c.state(t, it), word = s.st === 'rec' && isOld(t) ? 'in the final answer' : WORD(s.st);
      return B.kb.hit(h('button', { type: 'button', class: 'kbs-cell' + (BAD.includes(s.st) ? ' kbs-bad' : '') }, h('span', { class: 'kbs-mono' }, name), B.kb.lamp(s.st, s.prov, title(t, it, s)), h('span', {}, word + (s.prov ? ', provisional' : '')),
        h('span', { class: 'kbs-mono' }, [s.seen ? 'seen ' + it.seen_turn : '', s.rec ? (isOld(t) ? 'answered ' : 'recorded ') + it.recorded_turn : '', s.withdrawn ? 'withdrawn ' + s.since : ''].filter(Boolean).join(', '))), c, t.id, id);
    };
    return h('section', { class: 'panel', 'aria-label': 'Items' }, h('div', { class: 'kbs-head' }, h('span', { class: 'label' }, 'Items, ' + ta.id)),
      ids.map((id) => h('div', { class: 'kbs-row' }, h('div', { class: 'kbs-line' }, h('span', { class: 'kbs-id' }, id), h('span', { class: 'kbs-cname' }, (ta.items.find((x) => x.id === id) || tb.items.find((x) => x.id === id)).label)), cell(a, ta, id, 'A'), cell(b, tb, id, 'B'))));
  }

  // ------------------------------------------------------------------ the view
  B.kb.view('scope', { label: 'Scope', create(ctx) {
    const el = h('div', { class: 'kbs' }), main = h('div', { class: 'kbs-main' }), side3 = h('div', { class: 'kbs-thumbs' }), thumbs = new Map();       // the buttons stay, so a click is not lost while playing
    const top = h('section', { class: 'panel kbs-top', 'aria-label': 'Scope' }, main, side3);
    function thumb(id) {
      if (!thumbs.has(id)) thumbs.set(id, h('button', { class: 'kbs-thumb', type: 'button', on: { click: () => ctx.setTest(id) } }));
      return thumbs.get(id);
    }
    function one(st) {
      const c = st.a, t = c.test(st.test);
      const stateOf = (x) => (x.status === 'waiting' || !x.groups.some((g) => c.turn(x, g.id)) ? 'waiting' : x.groups.every((g) => c.fin(x, g.id)) ? (x.status === 'ok' ? 'scored' : x.status) : c.now && c.now.test === x.id ? 'running' : 'awaiting score');
      const n = c.counts(t), avg = c.avgWait(t), many = t.groups.length > 1 || flagsOf(t, t.items).length > 12;
      main.replaceChildren(h('div', { class: 'kbs-head' }, h('span', { class: 'kbs-pack' }, t.id), h('span', { class: 'kbs-mono' }, stateOf(t)), h('span', { class: 'kbs-mono' }, 'average wait ' + (avg === null ? '-' : avg)), n.provisional ? h('span', { class: 'kbs-provisional' }, 'provisional score') : null),
        scope(c, t, scopeGroups(c, t), fpsOf(c, t), { W: 800, H: many ? 800 : 680, R: many ? 170 : 214, off: many ? 24 : 36, labels: true, live: st.live, kind: 'kbs-wide' }),
        t.groups.length > 1 && t.status !== 'waiting' ? h('div', { class: 'kbs-head kbs-mono' }, t.groups.map((g) => h('span', {}, g.id + ' ' + g.label + ', turn ' + c.turn(t, g.id)))) : null);
      const list = c.tests.map((x) => {
        const b = thumb(x.id), k = c.counts(x), on = x.id === t.id;
        b.classList.toggle('kbs-on', on); b.setAttribute('aria-pressed', String(on));
        b.replaceChildren(scope(c, x, scopeGroups(c, x), fpsOf(c, x), { W: 180, H: 180, R: 82, off: 0, labels: false, live: false, kind: 'kbs-mini' }),
          h('span', { class: 'kbs-tinfo' }, h('span', { class: 'kbs-pack' }, x.id), h('span', { class: 'kbs-mono' }, stateOf(x)), h('span', { class: 'kbs-mono' }, k.seen + ' seen'), h('span', { class: 'kbs-mono' }, k.recorded + ' ' + recWord(x)),
            h('span', { class: 'kbs-mono' }, k.verified + ' verified'), k.false_positive ? h('span', { class: 'kbs-mono kbs-warn' }, B.kb.plural(k.false_positive, 'false positive')) : null));
        return b;
      });
      if (side3.children.length !== list.length || list.some((b, i) => side3.children[i] !== b)) side3.replaceChildren(...list);
      el.replaceChildren(...[top, progress(c), board(c, t), others(c, t)].filter(Boolean));
    }
    function compare(st) {
      const a = st.a, b = st.b, ta = a.test(st.test), tb = b.test(st.test);
      el.replaceChildren(h('div', { class: 'kbs-pair' }, side(a, ta, 'A'), side(b, tb, 'B')), compareProgress(a, b, ta), rows(a, ta, b, tb));
    }
    return { el, update(st) { if (st.mode === 'compare') compare(st); else one(st); } };
  } });
})();
