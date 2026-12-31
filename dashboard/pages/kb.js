'use strict';
/* Knowledge base page (docs/contracts/kb-view.md): the shell. It fetches GET /api/kb/<id>, holds the run picker, the run strip,
   the scrubber and the Lanes / Scope toggle, and hands one shared state object to the active view (kb_lanes.js, kb_scope.js).
   A view registers itself with B.kb.view(id, { label, create(ctx) }) and create returns { el, update(st) }.
     ctx  { seek(pos), setTest(id) }
     st   { mode: 'one' | 'compare', a, b, test, live, pos, end, sig }   a and b are cursors (below); b is null outside Compare
   A view never fetches and never keeps the data. */
(function () {
  const B = window.Bench, { h, sv, S } = B;
  const TESTS = ['hard', 'scan', 'scanplus'], STORE = 'kb-view';
  const views = new Map();
  const isN = (v) => typeof v === 'number' && isFinite(v);

  // an entry's fields before revision r (newest undone first); a fact's plain value is under "value" in a revision, under its name in fields
  function undo(e, fields, r) {
    for (const k in r.changed) {
      if (k === 'withdrawn') continue;
      const old = r.changed[k][0], none = old === null || old === undefined;
      if (e.kind === 'fact' && k === 'value' && !(k in fields)) { for (const x in fields) delete fields[x]; if (!none) fields[e.id] = old; }
      else if (none) delete fields[k];
      else fields[k] = old;
    }
  }

  // ------------------------------------------------------------------ the cursor: one run's data at one position
  // Positions count turns in the order the run made them (0 = before the first turn). only = a test id: that test's turns alone.
  // A verdict is provisional until the group's last turn is reached with the official score in.
  function cursor(data, pos, only) {
    const tests = data.tests.filter((t) => !only || t.id === only);
    const first = (t) => { for (const g of t.groups) for (const x of g.turn_times) if (isN(x)) return x; return Infinity; };
    const order = tests.map((t, i) => [t, first(t), i]).sort((x, y) => (x[1] === y[1] ? x[2] - y[2] : x[1] < y[1] ? -1 : 1)).map((x) => x[0]);
    const steps = [], at = new Map(), base = new Map(), key = (t, g) => t + '/' + g;
    for (const t of order) for (const g of t.groups) {
      base.set(key(t.id, g.id), steps.length);
      for (let i = 0; i < g.turns.count; i++) steps.push({ test: t.id, group: g.id, turn: i + 1, time: isN(g.turn_times[i]) ? g.turn_times[i] : null });
    }
    const end = steps.length, p = pos === null || pos === undefined ? end : Math.max(0, Math.min(end, pos));
    for (let i = 0; i < p; i++) at.set(key(steps[i].test, steps[i].group), steps[i].turn);
    const groupOf = (t, id) => t.groups.find((g) => g.id === id) || t.groups[0];       // hard and scan items name a kind, not a group
    const turn = (t, id) => at.get(key(t.id, groupOf(t, id).id)) || 0;
    const over = (s) => s !== 'waiting' && s !== 'running';
    const fin = (t, id) => { const g = groupOf(t, id); return over(g.status) && (g.turns.count ? turn(t, id) >= g.turns.count : p >= end); };
    const by = (v, T) => isN(v) && v <= T;
    // withdrawn_turn is null again after a restore, so an entry's own revisions say whether it was withdrawn at turn T
    const goneAt = (e, T) => { const w = (e.revisions || []).filter((r) => r.turn <= T && r.changed.withdrawn).pop(); return w ? !!w.changed.withdrawn[1] : by(e.withdrawn_turn, T); };
    // an item's gone spells [from, to] (to null: still out): every way out of the knowledge base, also a value change
    const itemGone = (t, it, T) => (it.gone || []).find(([from, to]) => from <= T && (to === null || T < to));
    // where an item stands: st = off | seen | rec | ok | wrong | missed | withdrawn | neutral
    function state(t, it) {
      const T = turn(t, it.group), f = fin(t, it.group), seen = by(it.seen_turn, T), spell = itemGone(t, it, T), gone = !!spell, rec = by(it.recorded_turn, T) && !gone, v = it.verdict;
      let st = 'off';
      if (rec) st = v === 'verified' ? 'ok' : v === 'wrong' ? 'wrong' : v === 'neutral' ? 'neutral' : v === 'missed' && f ? 'missed' : 'rec';
      else if (f && (v === 'verified' || v === 'wrong' || v === 'missed' || v === 'neutral')) st = v === 'verified' ? 'ok' : v;
      else if (gone) st = 'withdrawn';
      else if (seen) st = 'seen';
      const verdict = st === 'ok' || st === 'wrong' || st === 'missed';
      return { st, seen, rec, withdrawn: gone, since: gone ? spell[0] : null, prov: verdict && (!f || !!it.verdict_provisional), fin: f, turn: T,
        waiting: seen && !rec && !gone && !f && it.scored !== false ? T - it.seen_turn : null,
        lag: seen && rec ? it.recorded_turn - it.seen_turn : null, updates: (it.updates || []).filter((u) => u <= T),
        now: T > 0 && (it.recorded_turn === T || it.seen_turn === T || (it.updates || []).includes(T)) };
    }
    // an entry as it was at this position (later revisions undone), null when it was not there yet
    function entry(e) {
      const t = tests.find((x) => x.id === e.test); if (!t) return null;
      const T = turn(t, e.group), f = fin(t, e.group); if (!by(e.turn, T)) return null;
      const fields = Object.assign({}, e.fields), revs = [];
      for (const r of [...(e.revisions || [])].reverse()) {
        if (r.turn <= T) { revs.unshift(r); continue; }
        undo(e, fields, r);
      }
      const gone = goneAt(e, T);
      return Object.assign({}, e, { fields, revisions: revs, withdrawn: gone, verdict: gone ? null : e.verdict, prov: !f || !!e.verdict_provisional, now: e.turn === T || revs.some((r) => r.turn === T) });
    }
    const pick = (list, tid, gid) => list.filter((e) => (!tid || e.test === tid) && (!gid || e.group === gid)).map(entry).filter(Boolean);
    const inGroup = (t, gid) => t.items.filter((it) => !gid || groupOf(t, it.group).id === gid);
    // the contract's counts, at this position; of a test or, with gid, of one group
    function counts(t, gid) {
      const src = gid ? groupOf(t, gid).counts : t.counts, hard = t.id === 'hard';
      const c = { seen: 0, recorded: 0, verified: 0, false_positive: 0, waiting: 0, provisional: 0, seen_of: src.seen_of, recorded_of: src.recorded_of, verified_of: src.verified_of };
      for (const it of inGroup(t, gid)) {
        const s = state(t, it), flag = hard && it.group === 'flags';
        if (s.seen && (!hard || flag)) c.seen++;
        if (s.waiting !== null && (!hard || flag)) c.waiting++;
        if (flag || it.scored === false) continue;
        if (s.rec) c.recorded++;
        if (s.st === 'ok') c.verified++;
        if (s.prov) c.provisional++;
      }
      for (const e of pick(data.extra, t.id, gid)) { if (e.verdict === 'false_positive') c.false_positive++; if (e.prov && (e.verdict === 'false_positive' || e.verdict === 'wrong')) c.provisional++; }
      return c;
    }
    function avgWait(t, gid) {
      const told = gid ? groupOf(t, gid).avg_wait : t.avg_wait; if (p >= end) return isN(told) ? told.toFixed(1) : null;
      const w = []; for (const it of inGroup(t, gid)) { const s = state(t, it); if (s.lag !== null && s.lag >= 0 && (t.id !== 'hard' || it.group === 'flags')) w.push(s.lag); }
      return w.length ? (w.reduce((x, y) => x + y, 0) / w.length).toFixed(1) : null;
    }
    const total = tests.map((t) => counts(t)).reduce((a, c) => { for (const k in c) a[k] = (a[k] || 0) + c[k]; return a; }, { seen: 0, recorded: 0, verified: 0, false_positive: 0, waiting: 0, provisional: 0, seen_of: 0, recorded_of: 0, verified_of: 0 });
    let time = 0; for (let i = 0; i < p; i++) if (steps[i].time !== null) time = steps[i].time;
    return { data, run: data.run, tests: order, steps, pos: p, end, time: p >= end && isN(data.run.elapsed) ? data.run.elapsed : time, now: p ? steps[p - 1] : null, total,
      turn, fin, state, entry, counts, avgWait, inGroup, groupOf,
      test: (id) => tests.find((t) => t.id === id) || null,
      x: (t, gid, n) => base.get(key(t.id, groupOf(t, gid).id)) - Math.min(...t.groups.map((g) => base.get(key(t.id, g.id)))) + n,       // turn n of a group as a turn of its test
      feed: (tid, gid) => pick(data.feed, tid, gid), extra: (tid, gid) => pick(data.extra, tid, gid) };
  }

  // ------------------------------------------------------------------ small helpers the views share
  const mmss = (s) => String(Math.floor(s / 60)).padStart(2, '0') + ':' + String(Math.floor(s % 60)).padStart(2, '0');
  const plural = (n, w, many) => n + ' ' + (n === 1 ? w : many || w + 's');
  function css(el, props) { for (const k in props) { if (k.startsWith('--')) el.style.setProperty(k, props[k]); else el.style[k] = props[k]; } return el; }
  const WORD = { off: 'not seen', seen: 'seen', rec: 'recorded', ok: 'verified', wrong: 'not confirmed', missed: 'missed', withdrawn: 'withdrawn', neutral: 'not scored', false_positive: 'false positive' };
  const lampClass = (st, prov) => 'kb-lamp kb-' + st + (prov ? ' kb-prov' : '');       // one shape per state; kb-prov = outlined
  const lamp = (st, prov, title) => h('span', { class: lampClass(st, prov), title: title || false });
  const itemTitle = (it, s) => it.id + ' ' + it.label + (s.seen ? ', seen turn ' + it.seen_turn : '') + (s.rec ? ', recorded turn ' + it.recorded_turn : '') + (s.withdrawn ? ', withdrawn turn ' + s.since : '') +
    (['ok', 'wrong', 'missed', 'neutral'].includes(s.st) ? ', ' + WORD[s.st] + (s.prov ? ' (provisional)' : '') : '');
  const packOf = (run) => (run.pack ? run.pack + (run.pack_version ? ':' + run.pack_version : '') : 'no pack');
  const pill = (c) => B.suitePill({ suite: c.run.pack, suite_v: c.run.pack_version });      // the run's pack (the server sends no dev flag here)
  B.kb = { view: (id, v) => views.set(id, v), cursor, undo, lamp, lampClass, itemTitle, css, mmss, plural, packOf, pill, WORD };

  // ------------------------------------------------------------------ the page
  const startOf = (f) => (f && f.run_start) || {};
  const testsOf = (f) => { const t = startOf(f).tests; return Array.isArray(t) ? t.filter((x) => TESTS.includes(x)) : []; };
  const stampOf = (f) => { const m = /^(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)/.exec(f.id); return m ? m[1] + '-' + m[2] + '-' + m[3] + ' ' + m[4] + ':' + m[5] : f.id; };
  const packIn = (f) => { const s = startOf(f); return s.suite ? s.suite + (s.suite_v ? ':' + s.suite_v : '') : ''; };
  const hasKb = (f) => testsOf(f).length > 0 || ((f.plan && f.plan.modules) || []).some((x) => TESTS.includes(x));
  const nameOf = (f) => startOf(f).served_name || startOf(f).model || '';
  const laneOf = (f) => (nameOf(f) !== (startOf(f).model || '') ? startOf(f).model : '');
  const runLabel = (f) => [stampOf(f), B.runText(f, nameOf(f)), laneOf(f) ? '[' + laneOf(f) + ']' : '', startOf(f).ctx || '', packIn(f), f.active ? 'live' : ''].filter(Boolean).join('  ');
  function viewId() {
    let v = S.kb.v; if (!views.has(v)) { try { v = localStorage.getItem(STORE); } catch (e) { v = ''; } }
    return views.has(v) ? v : 'lanes';
  }

  function view() {
    const K = S.kb;
    let files = [], listed = false, err = '', dead = false, busy = false, polls = 0, pos = null, speed = 1, timer = null, active = null, activeId = '', lastSt = '';
    const got = { a: { id: '', data: null, sig: '', err: '' }, b: { id: '', data: null, sig: '', err: '' } };
    B.onLeave(() => { dead = true; clearInterval(timer); });

    const btn = (text, click, cls, label) => h('button', { class: 'k-chip' + (cls ? ' ' + cls : ''), type: 'button', 'aria-label': label || false, on: { click } }, text);
    const press = (b, on) => { b.classList.toggle('k-on', on); b.setAttribute('aria-pressed', String(on)); };
    const modes = { one: btn('One run', () => setMode('one')), compare: btn('Compare', () => setMode('compare')) };
    const toggles = [...views.keys()].map((id) => [id, btn(views.get(id).label, () => { K.v = id; try { localStorage.setItem(STORE, id); } catch (e) { /* ignore */ } B.saveHash(); draw(); }, 'kb-view-' + id)]);
    const selA = h('select', { 'aria-label': 'Run', on: { change: () => { K.run = selA.value; pos = null; stop(); B.saveHash(); tick(); } } });
    const selB = h('select', { 'aria-label': 'Run B', on: { change: () => { K.b = selB.value; pos = null; stop(); B.saveHash(); tick(); } } });
    const lblA = h('span', {}, 'Run'), boxB = h('label', { class: 'kb-pick' }, 'Run B', selB), testBox = h('span', { class: 'k-chips kb-tests' });
    const strip = h('section', { class: 'panel kb-strip', 'aria-label': 'Run' });
    const playB = btn('Play', () => (timer ? stop(true) : play()), 'kb-play'), endB = btn('>|', () => { stop(); seek(null); }, 'kb-end', 'Newest turn');
    const speeds = [1, 2, 4, 8].map((n) => [n, btn(n + 'x', () => { speed = n; if (timer) play(); drawBar(); })]);
    const posT = h('span', { class: 'kb-mono' }), range = h('input', { type: 'range', class: 'kb-range', min: 0, max: 0, step: 1, 'aria-label': 'Turn', on: { input: () => { stop(); seek(Number(range.value)); } } });
    const fill = h('div', { class: 'kb-fill' }), head = h('div', { class: 'kb-head' }), segs = h('div', { class: 'kb-segs', 'aria-hidden': 'true' });
    const legend = h('div', { class: 'kb-legend' }, [['seen'], ['rec'], ['ok', true, 'verified, provisional'], ['ok'], ['wrong'], ['missed'], ['false_positive']].map(([s, p, t]) => h('span', {}, lamp(s, p), t || WORD[s])));
    const bar = h('section', { class: 'panel kb-bar', 'aria-label': 'Playback' }, h('div', { class: 'k-line' },
      h('span', { class: 'k-chips' }, btn('|<', () => { stop(); seek(0); }, '', 'First turn'), btn('<', () => { stop(); seek(at() - 1); }, '', 'Previous turn'), playB, btn('>', () => { stop(); seek(at() + 1); }, '', 'Next turn'), endB),
      h('span', { class: 'k-chips' }, speeds.map((x) => x[1])), posT, h('span', { class: 'spacer' }), legend), h('div', { class: 'kb-scrub' }, fill, segs, head, range));
    const body = h('div', { class: 'kb-body' }), note = h('div', { class: 'kb-note' });
    const root = h('div', { class: 'kb' }, h('div', { class: 'kb-top' }, h('h1', {}, 'Knowledge base'), h('span', { class: 'k-chips', role: 'group', 'aria-label': 'Mode' }, modes.one, modes.compare), h('span', { class: 'spacer' }),
      h('span', { class: 'k-chips kb-toggle', role: 'group', 'aria-label': 'View' }, toggles.map((x) => x[1]))),
      h('div', { class: 'kb-picks' }, testBox, h('label', { class: 'kb-pick' }, lblA, selA), boxB), note, strip, bar, body);

    // --- state
    let st = { mode: 'one', a: null, b: null, test: '', live: false, pos: 0, end: 0, sig: '' };
    const fileOf = (id) => files.find((f) => f.id === id) || null;
    const compare = () => K.mode === 'compare';
    const at = () => st.pos;
    function setMode(m) { K.mode = m; pos = null; stop(); B.saveHash(); tick(); draw(); }
    function seek(p) { pos = p === null || p >= st.end ? null : Math.max(0, p); draw(); }
    function setTest(id) { if (K.test === id) return; K.test = id; if (compare()) { pos = null; stop(); } B.saveHash(); draw(); }
    function stop(redraw) { clearInterval(timer); timer = null; if (redraw) drawBar(); }
    function play() { clearInterval(timer); if (st.pos >= st.end) pos = 0; timer = setInterval(() => { if (st.pos + 1 >= st.end) stop(); seek(st.pos + 1); }, 700 / speed); draw(); }
    const ctx = { seek: (p) => { stop(); seek(p); }, setTest };

    // the runs shown: the chosen one, else the live run, else the newest finished run (one with these tests first)
    const pickA = () => fileOf(K.run) || files.find((f) => f.active) || files.find((f) => testsOf(f).length) || files[0] || null;
    function pickB(a) {
      const f = fileOf(K.b); if (f) return f;
      const want = K.test || testsOf(a)[0], rest = files.filter((x) => a && x.id !== a.id);
      return rest.find((x) => testsOf(x).includes(want)) || rest[0] || null;
    }
    async function fetchRun(slot, f) {
      const g = got[slot], id = f ? f.id : '';
      if (g.id !== id) { g.id = id; g.data = null; g.sig = ''; g.err = ''; g.done = false; if (id) pos = null; }
      if (!id || (g.data && !f.active && g.done)) return;
      try {
        const d = await B.getJSON('/api/kb/' + encodeURIComponent(id)); if (g.id !== id) return;
        const sig = JSON.stringify(d); if (sig !== g.sig) { g.sig = sig; d.id = id; d.run.run_name = B.runName(f); g.data = d; }
        g.err = ''; g.done = !f.active && d.run.status !== 'live';       // the server may answer up to 2 s old while its data says live
      } catch (e) { if (g.id === id) g.err = String(e && e.message || e); }
    }
    async function tick(list) {
      if (dead) return; if (busy) { busy = 'again'; return; } busy = true;
      try {
        if (!listed || list) { files = (await B.getJSON('/api/live')).files; listed = true; }
        drawPicks();
        const a = pickA(); await fetchRun('a', a); if (compare()) await fetchRun('b', pickB(a)); err = '';
      } catch (e) { err = String(e && e.message || e); }
      const again = busy === 'again'; busy = false; if (dead) return;
      draw(); if (again) tick();
    }

    // --- drawing
    function drawPicks() {
      const a = pickA(), b = pickB(a);
      for (const [sel, open] of [[selA, a], [selB, b]]) {
        const list = files.filter((f) => hasKb(f) || (open && f.id === open.id));       // runs with a knowledge base, and the one open
        if (document.activeElement === sel) continue;       // an open list is not rebuilt under the pointer
        const sig = list.map((f) => f.id + (f.active ? '*' : '')).join('|'); if (sel._sig === sig) continue; sel._sig = sig;
        sel.replaceChildren(...list.map((f) => h('option', { value: f.id }, runLabel(f))));
      }
    }
    function drawBar() {
      press(playB, !!timer); playB.textContent = timer ? 'Pause' : 'Play';
      endB.textContent = st.live ? 'Live' : '>|'; press(endB, st.live && st.pos >= st.end); for (const [n, b] of speeds) press(b, n === speed);
      posT.textContent = 'turn ' + st.pos + ' of ' + st.end;
      range.max = String(st.end); if (range.value !== String(st.pos)) range.value = String(st.pos);
      const pct = (n) => (st.end ? n / st.end * 100 : 0).toFixed(2) + '%'; css(fill, { width: pct(st.pos) }); css(head, { left: pct(st.pos) });
      const c = !st.a || (st.b && st.b.end > st.a.end) ? st.b : st.a; if (!c || segs._for === st.sig) return; segs._for = st.sig; segs.replaceChildren();
      let last = '';
      c.steps.forEach((s, i) => { const k = s.test + '/' + s.group; if (k === last) return; last = k; segs.append(css(h('span', { class: 'kb-seg' }, s.group === s.test ? s.test : s.test + ' ' + s.group), { left: pct(i) })); });
      if (st.b || st.mode === 'compare') return;
      const n = new Map(), idx = new Map(c.steps.map((s, i) => [s.test + '/' + s.group + '/' + s.turn, i]));
      for (const e of c.data.feed) { const t = c.data.tests.find((x) => x.id === e.test); if (!t) continue; const i = idx.get(e.test + '/' + c.groupOf(t, e.group).id + '/' + e.turn); if (i !== undefined) n.set(i, (n.get(i) || 0) + 1); }
      for (const [i, k] of n) segs.append(css(h('i', { class: 'kb-tick' }), { left: pct(i + .2), width: pct(.6), height: Math.min(20, 3 + k * 1.15).toFixed(1) + 'px' }));
    }
    function drawStrip() {
      const c = st.a, T = c.total, run = c.run, atEnd = c.pos >= c.end;
      const num = (v, of, label, cls, sub) => h('div', { class: 'kb-num' }, h('div', { class: 'kb-big' + (cls ? ' ' + cls : '') }, String(v), of === null ? null : h('span', {}, ' / ' + of)), h('div', { class: 'label' }, label), sub ? h('div', { class: 'kb-sub' }, sub) : null);
      const where = !c.now ? 'before the first turn' : atEnd && !st.live ? 'finished' : c.now.test + (c.now.group === c.now.test ? '' : ' ' + c.now.group) + ', turn ' + c.now.turn;
      strip.replaceChildren(h('div', { class: 'kb-id' }, h('div', { class: 'k-line' }, h('span', { class: 'kb-badge' + (st.live && atEnd ? ' kb-live' : '') }, st.live && atEnd ? 'LIVE' : 'REPLAY'), h('span', { class: 'kb-mono' }, mmss(c.time)),
        T.provisional ? h('span', { class: 'kb-badge kb-provisional' }, 'provisional') : null),
        h('div', { class: 'kb-model' }, ...B.runTitle(run, run.model || ''), run.lane ? h('span', { class: 'badge lane', title: 'lane' }, run.lane) : null), h('div', { class: 'kb-mono' }, pill(c), run.context ? '  context ' + run.context : ''), h('div', { class: 'kb-mono' }, where)),
      num(T.seen, T.seen_of, 'seen'), num(T.recorded, T.recorded_of, 'recorded', 'kb-g'), num(T.verified, T.verified_of, 'verified', 'kb-g'), num(T.false_positive, null, 'false positives', T.false_positive ? 'kb-w' : 'kb-z'));
    }
    function recent() {
      const l = files.filter((f) => testsOf(f).length).slice(0, 8); if (!l.length) return null;
      return h('section', { class: 'panel' }, h('div', { class: 'label' }, 'Recent runs'), l.map((f) => h('div', { class: 'k-row kb-recent' }, h('span', {}, stampOf(f)), h('span', {}, ...B.runTitle(f, nameOf(f)), laneOf(f) ? h('span', { class: 'badge lane', title: 'lane' }, laneOf(f)) : null), h('span', {}, packIn(f)), h('span', {}, testsOf(f).join(', ')),
        h('button', { class: 'k-act k-pri', type: 'button', on: { click: () => { K.run = f.id; K.mode = 'one'; pos = null; B.saveHash(); tick(); } } }, f.active ? 'Watch' : 'Replay'))));
    }
    function empty(title, text) { return h('div', { class: 'kb-empty' }, h('div', { class: 'empty' }, h('h2', {}, title), h('p', {}, text), h('button', { class: 'btn', type: 'button', on: { click: () => B.go('launch') } }, 'Open Launch')), recent()); }
    function draw() {      // a repaint replaces the pack pills: keep the focus on the same one
      const pills = () => [...root.querySelectorAll('.suitepill')], nth = pills().indexOf(document.activeElement);
      paint(); if (nth >= 0 && pills()[nth]) pills()[nth].focus();
    }
    function paint() {
      if (dead) return;
      const cmp = compare(), v = viewId(), A = got.a, Bb = got.b, fa = fileOf(A.id);
      press(modes.one, !cmp); press(modes.compare, cmp); for (const [id, b] of toggles) press(b, id === v);
      lblA.textContent = cmp ? 'Run A' : 'Run'; boxB.hidden = testBox.hidden = !cmp;
      if (A.id && document.activeElement !== selA) selA.value = A.id; if (Bb.id && document.activeElement !== selB) selB.value = Bb.id;
      const problem = err || A.err || (cmp && Bb.err) || ''; note.hidden = !problem; note.textContent = problem ? 'Could not load the run: ' + problem : '';
      const have = A.data ? A.data.tests.map((t) => t.id) : [], show = (...n) => { for (const x of [strip, bar]) x.hidden = !n.includes(x); };
      const plain = (n, sig) => { show(); active = null; activeId = ''; if (lastSt === sig) return; lastSt = sig; body.replaceChildren(n()); };
      if (!A.data || (cmp && Bb.id && !Bb.data)) {
        if (listed && !files.length) plain(() => empty('No recorded run', 'Start a run with one of the tests hard, scan or scanplus.'), 'none');
        else if (!problem) plain(() => B.emptyState('Loading...'), 'loading');
        else plain(() => h('div', {}), 'error');
        return;
      }
      if (!have.length) { testBox.replaceChildren(); plain(() => empty('No agentic test in this run', 'This page shows the tests hard, scan and scanplus.'), 'notest' + A.id + files.length); return; }
      const cur = cursor(A.data, pos, ''), auto = cur.now ? cur.now.test : have[0], test = have.includes(K.test) ? K.test : cmp ? have[0] : auto;
      if (!cmp) st = { mode: 'one', a: cur, b: null, test, live: !!(fa && fa.active), pos: cur.pos, end: cur.end, sig: 'one' + A.id + A.sig.length + '/' + cur.end + '/' + A.data.feed.length };
      else {
        const a = cursor(A.data, pos, test), b = Bb.data && Bb.data.tests.some((t) => t.id === test) ? cursor(Bb.data, pos, test) : null, end = Math.max(a.end, b ? b.end : 0), fb = fileOf(Bb.id);
        st = { mode: 'compare', a, b, test, live: !!((fa && fa.active) || (fb && fb.active)), pos: pos === null ? end : Math.min(pos, end), end, sig: 'cmp' + A.id + Bb.id + test + a.end + '/' + (b ? b.end : '') };
        testBox.replaceChildren(h('span', { class: 'kb-mono' }, 'Test'), ...have.map((id) => { const x = btn(id, () => setTest(id)); press(x, id === test); return x; }));
      }
      show(...(cmp ? [bar] : [strip, bar]));
      if (!cmp) drawStrip();
      drawBar();
      if (cmp && !st.b) { const m = Bb.id ? 'Run B has no ' + test + ' test.' : 'No second run to compare with.'; plain(() => B.emptyState(m), m); bar.hidden = true; return; }
      const sig = [v, st.mode, A.id, Bb.id, st.pos, st.test, st.live, A.sig, cmp ? Bb.sig : ''].join('\n');
      if (sig === lastSt && active) return;       // a poll without news redraws nothing
      lastSt = sig;
      if (!active || activeId !== v) { active = views.get(v).create(ctx); activeId = v; body.replaceChildren(active.el); }
      active.update(st);
    }
    draw(); tick();
    const poll = setInterval(() => {      // a live run every 2 s, the list of runs every 10 s
      const live = [got.a.id, compare() ? got.b.id : ''].some((id) => { const f = fileOf(id); return f && f.active; }), list = ++polls % 5 === 0;
      if (live || list || err) tick(list);
    }, 2000);
    B.onLeave(() => clearInterval(poll));
    return root;
  }
  B.register({ id: 'kb', order: 1.5, group: 'OBSERVE', code: 'KB', label: 'Knowledge base', view, live: true });
})();
