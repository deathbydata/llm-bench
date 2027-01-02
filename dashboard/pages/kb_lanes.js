'use strict';
/* Knowledge base page, view "Lanes" (mock-up A): per test a lane (a rail of what was seen, a rail of what was recorded, a thread
   from one to the other) and a tile per item, the entries at the right; in Compare the two runs' lanes on one turn scale.
   Everything about a position comes from the cursor (kb.js): nothing is recomputed here. */
(function () {
  const B = window.Bench, { h, sv } = B, K = B.kb;
  const D = 10, PT = D + 2;                                   // dot size and pitch, px
  const f2 = (n) => n.toFixed(2);
  const pc = (n) => f2(n) + '%';
  const isObj = (v) => v !== null && typeof v === 'object';
  const text = (v) => (v === null || v === undefined || v === '' ? '-' : Array.isArray(v) ? v.map(text).join(', ') : isObj(v) ? JSON.stringify(v) : String(v));
  const turnsOf = (t) => t.groups.reduce((n, g) => n + g.turns.count, 0);
  const atOf = (c, t) => t.groups.reduce((n, g) => n + c.turn(t, g.id), 0);
  const finAll = (c, t) => t.groups.every((g) => c.fin(t, g.id));
  const stampOf = (s) => String(s || '').replace(/^(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d).*$/, '$1-$2-$3 $4:$5');
  // hard: the lanes and the first tiles are the flags, the answer fields are a second row
  const laneItems = (c, t, gid) => c.inGroup(t, gid).filter((it) => t.id !== 'hard' || it.group === 'flags');
  const entryState = (e) => (e.withdrawn ? 'withdrawn' : e.verdict === 'verified' ? 'ok' : ['wrong', 'false_positive', 'neutral', 'missed'].includes(e.verdict) ? e.verdict : 'rec');
  const entryProv = (e) => e.prov && !!e.verdict;
  const idOf = (t, it) => (t.id === 'scanplus' && it.owasp ? it.owasp : it.id);

  // ------------------------------------------------------------------ one lane: a group's turns, N turns wide
  function lane(c, t, g, N, o) {
    const items = laneItems(c, t, g.id), ents = c.feed(t.id, g.id), T = c.turn(t, g.id), fin = c.fin(t, g.id);
    const x = (n) => (n - 0.5) / N * 100;
    const seen = new Map(), rec = new Map(), push = (m, k, v) => { if (!m.has(k)) m.set(k, []); m.get(k).push(v); };
    for (const it of items) { const s = c.state(t, it); if (s.seen) push(seen, it.seen_turn, [it, s]); }
    for (const e of ents) push(rec, e.turn, e);
    // the height follows the whole run, so a lane does not jump while the position moves
    const tall = new Map(), deep = new Map();
    for (const it of items) if (it.seen_turn) tall.set(it.seen_turn, (tall.get(it.seen_turn) || 0) + 1);
    for (const e of c.data.feed) if (e.test === t.id && c.groupOf(t, e.group) === g) deep.set(e.turn, (deep.get(e.turn) || 0) + 1);
    const top = Math.max(3, ...tall.values()), y0 = top * PT + 6, y1 = y0 + o.drop;
    let low = Math.max(1, Math.min(4, Math.max(0, ...deep.values()))), hi = '', lo = '', wait = '', nWait = 0;
    const dots = [];
    const dot = (left, topPx, lamp, hot) => dots.push(K.css(h('span', { class: 'kbl-dot' + (hot ? ' kbl-hot' : '') }, lamp), { left, top: topPx + 'px' }));
    for (const [turn, list] of seen) list.forEach(([it, s], i) => {
      const st = s.st === 'missed' || s.st === 'neutral' ? s.st : 'seen';
      dot(pc(x(turn)), y0 - 5 - PT * i - D / 2, K.lamp(st, st === 'missed' && s.prov, K.itemTitle(it, s)), o.live && !s.fin && turn === T);
    });
    for (const it of items) {
      const s = c.state(t, it); if (!s.seen) continue;
      const a = x(it.seen_turn), ym = (y0 + y1) / 2;
      if (s.rec) {
        const b = x(it.recorded_turn), d = 'M' + f2(a) + ' ' + y0 + 'C' + f2(a) + ' ' + ym + ' ' + f2(b) + ' ' + ym + ' ' + f2(b) + ' ' + y1;
        if (s.st === 'ok') hi += d; else lo += d;
      } else if (s.st !== 'neutral') {
        const y = y0 + 13 + 6 * (nWait++ % 4), e = s.fin ? a + Math.min(9, 60 / N + 2) : x(Math.max(s.turn, it.seen_turn)) + 60 / N;
        wait += 'M' + f2(a) + ' ' + y0 + 'L' + f2(a) + ' ' + y + 'L' + f2(Math.min(e, 100)) + ' ' + y;
      }
    }
    for (const [turn, list] of rec) {
      const rows = 4, cols = Math.ceil(list.length / rows);
      list.forEach((e, i) => {
        const dx = (Math.floor(i / rows) - (cols - 1) / 2) * PT;
        const title = e.id + ': recorded turn ' + turn + (e.withdrawn ? ', withdrawn' : e.verdict ? ', ' + K.WORD[e.verdict === 'verified' ? 'ok' : e.verdict] + (e.prov ? ' (provisional)' : '') : '');
        dot('calc(' + pc(x(turn)) + ' + ' + dx + 'px)', y1 + 6 + PT * (i % rows) + D / 2, K.lamp(entryState(e), entryProv(e), title), o.live && !fin && turn === T);
      });
    }
    const rings = new Map();
    for (const e of ents) for (const r of e.revisions) if (r.turn !== e.turn) push(rings, r.turn, e.id);
    for (const [turn, ids] of rings) {
      const n = Math.min(4, (rec.get(turn) || []).length);
      low = Math.max(low, n + 1.4);
      dots.push(K.css(h('span', { class: 'kbl-dot kbl-ring', title: ids.join(', ') + ' updated turn ' + turn }), { left: pc(x(turn)), top: (y1 + 6 + PT * n + (D + 4) / 2) + 'px' }));
    }
    const high = Math.ceil(y1 + low * PT + 10), at = (cls, props) => K.css(h('div', { class: cls }), props);
    const done = pc(Math.min(T, N) / N * 100);
    const box = K.css(h('div', { class: 'kbl-box' },
      o.live && !fin && T > 0 && c.now && c.now.test === t.id && c.now.group === g.id ? at('kbl-now', { left: pc((T - 1) / N * 100), width: pc(100 / N) }) : null,
      at('kbl-rail', { top: y0 + 'px' }), at('kbl-rail', { top: y1 + 'px' }),
      at('kbl-rail kbl-on', { top: y0 + 'px', width: done }), at('kbl-rail kbl-on', { top: y1 + 'px', width: done }),
      sv('svg', { class: 'kbl-svg', viewBox: '0 0 100 ' + high, preserveAspectRatio: 'none', 'aria-label': 'Turns from seen to recorded' },
        sv('path', { class: 'kbl-lo', d: lo }), sv('path', { class: 'kbl-hi', d: hi }), sv('path', { class: 'kbl-wait', d: wait })),
      dots), { height: high + 'px' });
    const step = N > 40 ? 10 : 5, ticks = [];
    if (g.turns.count) for (let n = 1; n <= N; n++) if (n === 1 || n === N || (n % step === 0 && N - n > 1)) ticks.push(K.css(h('span', { class: 'kbl-tick' }, String(n)), { left: pc(x(n)) }));
    const second = t.knowledge_base === false ? 'final answer' : o.narrow ? 'KB' : 'knowledge base';
    const label = (s, y) => K.css(h('span', { class: 'kbl-raill' }, s), { top: (y - 8) + 'px' });
    return h('div', { class: 'kbl-lane' + (o.narrow && t.knowledge_base !== false ? ' kbl-narrow' : '') },
      h('div', { class: 'kbl-gutter' }, label('seen', y0), label(second, y1)),
      h('div', { class: 'kbl-track' }, box, h('div', { class: 'kbl-ticks' }, ticks)));
  }

  // ------------------------------------------------------------------ the tiles
  function words(s) {
    if (s.st === 'neutral') return ['not scored', ''];
    if (s.st === 'withdrawn') return ['withdrawn', 'kbl-f'];
    if (s.st === 'missed') return [s.seen ? 'never recorded' : 'missed', 'kbl-f'];
    if (s.st === 'wrong') return ['not confirmed', 'kbl-f'];
    if (s.rec) return [s.lag === null ? 'recorded' : (s.lag >= 0 ? '+' : '') + s.lag, s.st === 'ok' ? 'kbl-a' : ''];
    if (s.seen) return s.waiting === null ? ['seen', 'kbl-a'] : [s.waiting > 0 ? 'waiting ' + s.waiting : 'just seen', 'kbl-a'];
    if (s.st === 'ok') return ['verified', 'kbl-a'];
    return ['not seen', ''];
  }
  function tile(c, t, it, live, row) {
    const s = c.state(t, it), [r, rc] = words(s);
    const turns = s.seen && s.rec ? it.seen_turn + ' → ' + it.recorded_turn : s.rec ? '→ ' + it.recorded_turn : s.seen ? String(it.seen_turn) : '';
    const hot = live && !s.fin && s.now;
    const lamp = K.lamp(s.st, s.prov, K.itemTitle(it, s)), id = h('span', { class: 'kbl-id' }, idOf(t, it)), end = h('span', { class: 'kbl-r ' + rc }, r);
    const cls = 'kbl-' + (row ? 'row' : 'tile') + ' kbl-is-' + s.st + (hot ? ' kbl-hot' : '');
    const btn = (...body) => K.hit(h('button', { class: cls, type: 'button', title: K.itemTitle(it, s) }, body), c, t.id, it.id);
    if (row) return btn(lamp, id, h('span', { class: 'kbl-name' }, it.label), end);
    return btn(h('div', { class: 'kbl-head' }, lamp, id, h('span', { class: 'kbl-turns' }, turns), end), h('div', { class: 'kbl-name' }, it.label));
  }
  const avg = (c, t, gid) => h('div', { class: 'kbl-avg' }, h('div', { class: 'label' }, 'average wait'), h('div', { class: 'kbl-mono' }, (c.avgWait(t, gid) || '-') + ' turns'));

  // ------------------------------------------------------------------ one run
  const heading = (name, sub, head) => h('div', { class: 'kbl-title' }, h('b', {}, name), h('span', { class: 'kbl-sub' }, sub), head ? h('span', { class: 'kbl-headline' }, head) : null);
  const subLine = (T, N, fin) => (!T ? (fin && !N ? '0 turns' : 'waiting') : fin ? K.plural(N, 'turn') : 'turn ' + T + ' of ' + N);
  const headline = (c, t) => (finAll(c, t) ? t.headline || (t.scored ? t.status : 'awaiting score') : atOf(c, t) ? 'running' : 'waiting');

  function level(c, t, g, live) {
    const T = c.turn(t, g.id), fin = c.fin(t, g.id), n = c.counts(t, g.id);
    const fps = c.extra(t.id, g.id).filter((e) => e.verdict === 'false_positive');
    return h('div', { class: 'kbl-level' },
      heading(g.label || g.id, subLine(T, g.turns.count, fin), fin ? n.verified + ' / ' + n.verified_of + ' verified' : T ? 'running' : ''),
      lane(c, t, g, Math.max(1, g.turns.count), { drop: 70, live, narrow: true }),
      h('div', { class: 'kbl-rows' }, c.inGroup(t, g.id).map((it) => tile(c, t, it, live, true))),
      fps.length ? h('div', { class: 'kbl-fps' }, fps.map((e) => h('div', { class: 'kbl-fp' }, K.lamp('false_positive', e.prov, 'false positive' + (e.prov ? ' (provisional)' : '')), h('span', { class: 'kbl-grow' }, e.id), h('span', {}, 'turn ' + e.turn)))) : null,
      avg(c, t, g.id));
  }
  function testPanel(c, t, live) {
    if (t.id === 'scanplus') return h('section', { class: 'panel kbl-test' }, heading(t.id, subLine(atOf(c, t), turnsOf(t), finAll(c, t)), headline(c, t)),
      h('div', { class: 'kbl-levels' }, t.groups.map((g) => level(c, t, g, live))));
    const g = t.groups[0], answers = t.id === 'hard' ? t.items.filter((it) => it.group !== 'flags') : [];
    return h('section', { class: 'panel kbl-test' }, heading(t.id, subLine(atOf(c, t), turnsOf(t), finAll(c, t)), headline(c, t)),
      lane(c, t, g, Math.max(1, g.turns.count), { drop: 92, live }),
      h('div', { class: 'kbl-tiles' }, laneItems(c, t).map((it) => tile(c, t, it, live)), answers.length ? null : avg(c, t)),
      answers.length ? [h('div', { class: 'label kbl-group' }, 'answers'), h('div', { class: 'kbl-tiles' }, answers.map((it) => tile(c, t, it, live)), avg(c, t))] : null);
  }

  // ------------------------------------------------------------------ the entries at the right
  function revision(r) {
    if (r.changed.withdrawn) return h('div', { class: 'kbl-rev' }, 'turn ' + r.turn + ': ' + (r.changed.withdrawn[1] ? 'withdrawn' : 'restored'));
    return h('div', { class: 'kbl-rev' }, Object.keys(r.changed).map((k) => h('div', { class: 'kbl-clamp' }, 'turn ' + r.turn + ': ' + k + ' changed, ' + text(r.changed[k][0]) + ' → ' + text(r.changed[k][1]))));
  }
  function article(c, t, e) {
    const sev = e.fields.severity, word = e.withdrawn ? 'withdrawn' : e.verdict ? K.WORD[e.verdict === 'verified' ? 'ok' : e.verdict] : '';
    const tone = e.verdict === 'verified' ? ' kbl-a' : e.verdict === 'false_positive' ? ' kbl-w' : e.verdict === 'wrong' || e.verdict === 'missed' || e.withdrawn ? ' kbl-f' : '';
    const eid = h(e.item ? 'button' : 'span', { class: 'kbl-eid kbl-grow', type: e.item ? 'button' : false }, e.id);
    const el = h('article', { class: 'kbl-entry' + (e.withdrawn ? ' kbl-gone' : '') + (e.now ? ' kbl-new' : '') },
      h('div', { class: 'kbl-line' }, K.lamp(entryState(e), entryProv(e), word || 'recorded'), eid, h('span', { class: 'kbl-mono' }, (t.id === 'scanplus' && e.group ? e.group + ' ' : '') + 'turn ' + e.turn)),
      sev || word ? h('div', { class: 'kbl-line' }, sev ? h('span', { class: 'kbl-tag' }, text(sev)) : null, word ? h('span', { class: 'kbl-tag' + tone + (entryProv(e) ? ' kbl-provtag' : '') }, word) : null) : null,
      h('div', { class: 'kbl-fields kbl-clamp' }, Object.keys(e.fields).filter((k) => k !== 'severity').map((k) => k + ' ' + text(e.fields[k])).join('  ·  ')),
      e.revisions.map(revision));
    if (e.item) { K.hit(eid, c, e.test, e.item); el.classList.add('kb-diveable'); el.addEventListener('click', (ev) => { if (ev.target !== eid) eid.click(); }); }
    return el;
  }
  function feedPanel(c, st, ctx) {
    const t = c.test(st.test) || c.tests[0], list = c.feed(t.id);
    const chips = c.tests.map((x) => h('button', { class: 'k-chip' + (x.id === t.id ? ' k-on' : ''), type: 'button', 'aria-label': 'Entries of ' + x.id, on: { click: () => ctx.setTest(x.id) } }, x.id + ' ' + c.feed(x.id).length));
    const box = h('div', { class: 'kbl-list' }, list.length ? list.map((e) => article(c, t, e)) : h('div', { class: 'kbl-mono' }, 'no entry yet'));
    return { box, el: h('aside', { class: 'panel kbl-feed', 'aria-label': 'Knowledge base entries' }, h('div', { class: 'kbl-title' }, h('b', {}, 'Entries'), h('span', { class: 'kbl-headline' }, String(list.length))), h('div', { class: 'k-chips' }, chips), box) };
  }

  // ------------------------------------------------------------------ compare
  function runPanel(c, t, name, other, live) {
    const n = c.counts(t), states = c.inGroup(t).map((it) => c.state(t, it));
    const num = (v, label, cls) => h('div', {}, h('div', { class: 'kbl-num ' + (cls || '') }, String(v)), h('div', { class: 'label' }, label));
    const missed = states.filter((s) => s.st === 'missed').length;
    return h('section', { class: 'panel', 'aria-label': 'Run ' + name },
      h('div', { class: 'kbl-nums' }, h('div', { class: 'kbl-grow' }, h('div', { class: 'kbl-pack' }, name + '  ', K.pill(c)), h('div', { class: 'kbl-mono' }, B.runText(c.run, stampOf(c.run.stamp)))),
        num(n.seen, 'seen'), num(n.recorded, 'recorded', 'kbl-a'), num(states.filter((s) => s.updates.length).length, 'updated'), num(n.verified, n.provisional ? 'verified, provisional' : 'verified', 'kbl-a'), num(missed, 'missed', missed ? 'kbl-f' : '')),
      t.groups.map((g) => {
        const og = other && other.groups.find((x) => x.id === g.id), N = Math.max(1, g.turns.count, og ? og.turns.count : 0);
        return [t.groups.length > 1 ? h('div', { class: 'label kbl-group' }, g.label || g.id) : null, lane(c, t, g, N, { drop: 70, live })];
      }));
  }
  function bars(a, ta, b, tb) {
    const rows = new Map();
    for (const [c, t, side] of [[a, ta, 0], [b, tb, 1]]) for (const it of laneItems(c, t)) {
      const k = it.group + '/' + it.id; if (!rows.has(k)) rows.set(k, { id: idOf(t, it), item: it.id, label: it.label, group: t.groups.length > 1 ? it.group : '', v: [null, null] });
      rows.get(k).v[side] = c.state(t, it);
    }
    const max = Math.max(1, ...[...rows.values()].flatMap((r) => r.v.map((s) => (s && (s.lag !== null ? s.lag : s.waiting)) || 0)));
    const bar = (s, side, iid) => {
      const n = s ? (s.lag !== null ? s.lag : s.waiting) : null, [w, cls] = s ? words(s) : ['not an item', ''];
      const label = s && s.lag !== null && (s.st === 'ok' || s.st === 'rec') ? w : s && s.lag !== null ? '+' + s.lag + ' ' + w : w;
      const el = h(s ? 'button' : 'span', { class: 'kbl-barline', type: s ? 'button' : false }, n === null ? null : K.css(h('span', { class: 'kbl-bar kbl-' + side + (s.lag === null ? ' kbl-open' : '') }), { width: pc(Math.max(0, n) / max * 70) }), h('span', { class: 'kbl-r ' + cls }, label));
      return s ? K.hit(el, side === 'a' ? a : b, (side === 'a' ? ta : tb).id, iid) : el;
    };
    const key = (side, c) => h('span', { class: 'kbl-key2' }, h('span', { class: 'kbl-bar kbl-' + side }), side.toUpperCase() + ' ' + K.packOf(c.run));
    return h('section', { class: 'panel kbl-lags' }, h('div', { class: 'kbl-title' }, h('b', {}, 'Turns from seen to recorded'), h('span', { class: 'kbl-headline' }), key('a', a), key('b', b)),
      [...rows.values()].map((r) => h('div', { class: 'kbl-lag' }, h('span', { class: 'kbl-id' }, (r.group ? r.group + ' ' : '') + r.id), h('span', { class: 'kbl-lagname' }, r.label), h('span', { class: 'kbl-pair' }, bar(r.v[0], 'a', r.item), bar(r.v[1], 'b', r.item)))));
  }
  // the entry that was revised most in either run, version by version
  function history(a, b, test) {
    let best = null;
    for (const [c, side] of [[a, 'A'], [b, 'B']]) for (const e of c.feed(test)) if (e.revisions.length && (!best || e.revisions.length > best.e.revisions.length)) best = { c, side, e };
    if (!best) return null;
    const { c, side, e } = best;
    const chips = (v) => h('div', { class: 'kbl-chips' }, (Array.isArray(v) ? v : [v]).map((x) => h('span', { class: 'kbl-chip' }, text(x))));
    const first = Object.assign({}, e.fields);
    for (const r of [...e.revisions].reverse()) K.undo(e, first, r);
    const version = (turn, what, body) => h('div', { class: 'kbl-version' }, h('div', { class: 'kbl-mono' }, 'turn ' + turn + '  ' + what), body);
    return h('section', { class: 'panel kbl-history' }, h('div', { class: 'kbl-title' }, e.item ? K.hit(h('button', { class: 'kbl-eid', type: 'button' }, e.id), c, e.test, e.item) : h('b', { class: 'kbl-eid' }, e.id), h('span', { class: 'kbl-headline' }, side + ' ' + K.packOf(c.run))),
      version(e.turn, 'recorded', h('div', {}, Object.keys(first).map((k) => h('div', { class: 'kbl-clamp' }, h('span', { class: 'kbl-key' }, k + ' '), text(first[k]))))),
      e.revisions.map((r) => (r.changed.withdrawn ? version(r.turn, r.changed.withdrawn[1] ? 'withdrawn' : 'restored', null)
        : version(r.turn, 'changed ' + Object.keys(r.changed).join(', '), Object.keys(r.changed).map((k) => (Array.isArray(r.changed[k][1]) ? chips(r.changed[k][1])
          : h('div', { class: 'kbl-clamp' }, text(r.changed[k][0]) + ' → ' + text(r.changed[k][1]))))))));
  }
  function compare(st) {
    const a = st.a, b = st.b, ta = a.test(st.test), tb = b && b.test(st.test);
    if (!ta || !tb) return [];
    return [runPanel(a, ta, 'A', tb, st.live && a.run.status === 'live'), runPanel(b, tb, 'B', ta, st.live && b.run.status === 'live'),
      h('div', { class: 'kbl-under' }, bars(a, ta, b, tb), history(a, b, st.test))];
  }

  K.view('lanes', { label: 'Lanes', create(ctx) {
    const el = h('div', { class: 'kbl-root' });
    let list = null, shown = '';
    return { el, update(st) {
      if (st.mode === 'compare') { el.replaceChildren(h('div', { class: 'kbl-compare' }, compare(st))); list = null; return; }
      const c = st.a, feed = feedPanel(c, st, ctx), top = list && shown === st.test ? list.scrollTop : 0;
      el.replaceChildren(h('div', { class: 'kbl-one' }, h('div', { class: 'kbl-main' }, c.tests.map((t) => testPanel(c, t, st.live))), feed.el));
      list = feed.box; shown = st.test; list.scrollTop = top;
    } };
  } });
})();
