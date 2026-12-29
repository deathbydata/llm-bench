'use strict';
// The notification bell: the first item of the header on every page, and its popover (alerts and phase updates).
// Not a page (it registers nothing with the router). API: GET /api/alerts[?dismissed=1], POST /api/alerts/dismiss {ids}
// (docs/contracts/alerts.md). Every event string is put on the page as text, never as markup.
(() => {
  const B = window.Bench, { h, sv } = B;
  const POLL_MS = 15000;                       // the header's own poll interval (the remote lock in app.js)
  const PAGES = ['tap', 'queue', 'live'];      // where Focus may go
  const bar = document.querySelector('header.bar');
  if (!bar) return;

  let events = [], unreviewed = { alerts: 0, updates: 0 }, loaded = false, failed = false, note = '';
  let open = false, chip = 'all', all = false, expanded = '', focused = '', gen = 0, sig = '';

  const str = (v) => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '');
  const icon = () => sv('svg', { class: 'al-ico', viewBox: '0 0 24 24', 'aria-label': '', role: 'presentation' },
    sv('path', { d: 'M6 9.5a6 6 0 0 1 12 0c0 5.5 2.2 7 2.2 7H3.8s2.2-1.5 2.2-7Z' }),
    sv('path', { d: 'M10 20a2.2 2.2 0 0 0 4 0' }));

  const mark = h('span', { 'aria-hidden': 'true' });
  const bell = h('button', { class: 'al-bell', id: 'albell', type: 'button', 'aria-expanded': 'false', 'aria-controls': 'alpop', on: { click: () => { if (open) close(); else show(); } } }, icon(), mark);
  const pop = h('div', { class: 'al-pop', id: 'alpop', role: 'dialog', 'aria-label': 'Notifications' });
  pop.hidden = true;
  const wrap = h('div', { class: 'al-wrap' }, bell, pop);
  bar.insertBefore(wrap, bar.firstChild);

  function drawBell() {
    const a = unreviewed.alerts, u = unreviewed.updates;
    mark.className = a ? 'al-count' : u ? 'al-newdot' : '';
    mark.textContent = a ? String(a) : '';
    mark.hidden = !a && !u;
    bell.setAttribute('aria-label', 'Notifications: ' + a + ' alert' + (a === 1 ? '' : 's') + ', ' + u + ' update' + (u === 1 ? '' : 's') + ' waiting');
    bell.setAttribute('aria-expanded', String(open));
  }

  function when(iso) {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return str(iso);
    const two = (n) => String(n).padStart(2, '0'), t = two(d.getHours()) + ':' + two(d.getMinutes());
    return d.toDateString() === new Date().toDateString() ? t : two(d.getMonth() + 1) + '-' + two(d.getDate()) + ' ' + t;
  }

  const inChip = (e) => chip === 'all' || (chip === 'alerts' ? e.kind === 'alert' : e.kind === 'update');
  const shown = () => events.filter((e) => inChip(e) && (all || !e.dismissed));
  const waiting = () => shown().filter((e) => !e.dismissed).map((e) => e.id);
  const canFocus = (e) => !!e.focus && PAGES.includes(e.focus.page);

  function row(e) {
    const gone = !!e.dismissed, exp = expanded === e.id, upd = e.kind === 'update';
    const sev = upd ? 'upd' : e.severity === 'red' ? 'red' : 'amber';
    const btn = (kind, cls, text, fn, props) => {
      const b = h('button', Object.assign({ class: cls, type: 'button', on: { click: fn } }, props), text);
      b.dataset.k = kind + ':' + e.id;
      return b;
    };
    const lines = Array.isArray(e.evidence) ? e.evidence.slice(0, 8) : [];
    const who = [str(e.lane) || str(e.route), str(e.model), str(e.caller)].filter(Boolean).join(' · ');
    const node = h('div', { class: 'al-row ' + sev + (gone ? ' done' : '') + (focused === e.id ? ' focused' : '') },
      h('span', { class: 'al-dot', title: upd ? 'Update' : sev === 'red' ? 'Severe' : 'Warning' }),
      h('div', {},
        h('div', { class: 'al-top' },
          btn('exp', 'al-name', str(e.title), () => { expanded = exp ? '' : e.id; draw(); }, { 'aria-expanded': String(exp) }),
          e.count > 1 ? h('span', { class: 'al-tag', title: 'repeated ' + e.count + ' times' }, '×' + e.count) : null,
          gone ? h('span', { class: 'al-tag gone' }, 'dismissed') : null,
          h('span', { class: 'al-time', title: 'first seen ' + B.fmtTime(str(e.time)) }, when(e.last_time || e.time))),
        str(e.number) ? h('div', { class: 'al-key' }, str(e.number)) : null,
        who ? h('div', { class: 'al-who' }, who) : null,
        exp ? h('div', { class: 'al-ev' }, lines.length ? lines.map((l) => h('div', {}, str(l))) : h('div', {}, 'No evidence recorded.')) : null,
        h('div', { class: 'al-acts' },
          canFocus(e) ? btn('focus', 'al-act pri', 'Focus', () => focusOn(e)) : null,
          gone ? null : btn('dismiss', 'al-act', 'Dismiss', () => dismiss([e.id])))));
    node.dataset.id = e.id;
    return node;
  }

  function draw() {
    drawBell();
    pop.hidden = !open;
    if (!open) return;
    const active = document.activeElement, had = pop.contains(active) ? active.dataset.k : '';
    const old = pop.querySelector('.al-list'), top = old ? old.scrollTop : 0;
    const a = unreviewed.alerts, u = unreviewed.updates, list = shown();
    const chips = [['all', 'All', a + u], ['alerts', 'Alerts', a], ['updates', 'Updates', u]].map(([k, t, n]) => {
      const c = h('button', { class: 'al-chip', type: 'button', 'aria-pressed': String(chip === k), on: { click: () => { chip = k; draw(); } } }, t + ' ' + n);
      c.dataset.k = 'chip:' + k;
      return c;
    });
    const empty = !loaded ? (failed ? 'Could not load notifications' : 'Loading...')
      : { all: 'Nothing waiting', alerts: 'No alerts waiting', updates: 'No updates waiting' }[chip];
    const clear = h('button', { class: 'al-act', type: 'button', disabled: !waiting().length, on: { click: () => dismiss(waiting()) } }, 'Dismiss all');
    clear.dataset.k = 'clear';
    const inc = h('button', { class: 'al-act', type: 'button', on: { click: () => { all = !all; draw(); poll(true); } } }, all ? 'Waiting only' : 'Include dismissed');
    inc.dataset.k = 'all';
    const body = h('div', { class: 'al-list' }, list.length ? list.map(row) : h('div', { class: 'al-none' }, icon(), h('span', {}, empty)));
    pop.replaceChildren(
      h('div', { class: 'al-head' }, h('b', {}, 'Notifications'), h('span', {}, a ? a + ' waiting' : '')),
      h('div', { class: 'al-filters' }, chips),
      body,
      ...(note ? [h('div', { class: 'al-note', role: 'status' }, note)] : []),
      h('div', { class: 'al-foot' }, clear, inc));
    body.scrollTop = top;
    if (had) {
      const back = [...pop.querySelectorAll('[data-k]')].find((x) => x.dataset.k === had);
      (back && !back.disabled ? back : pop.querySelector('.al-name') || bell).focus({ preventScroll: true });
    }
  }

  async function poll(force) {
    const mine = ++gen;       // a reply that a newer poll or a dismiss has overtaken is dropped
    let d = null;
    try { d = await B.getJSON('/api/alerts' + (all ? '?dismissed=1' : '')); } catch (e) { /* keep what is shown */ }
    if (mine !== gen) return;
    if (!d || !Array.isArray(d.events)) {
      failed = true;
      if (force || !loaded) draw();
      return;
    }
    const next = JSON.stringify([d.events, d.unreviewed]);
    const same = loaded && !failed && next === sig;
    sig = next; loaded = true; failed = false;
    events = d.events.filter((e) => e && typeof e.id === 'string');
    const n = d.unreviewed || {};
    unreviewed = { alerts: Number(n.alerts) || 0, updates: Number(n.updates) || 0 };
    if (!same || force) draw();      // an unchanged reply leaves the rows (and a text selection) alone
  }

  async function dismiss(ids) {
    if (!ids.length) return;
    gen++; sig = '';
    const set = new Set(ids), order = shown().map((e) => e.id), at = order.indexOf(ids[0]);
    for (const e of events) {
      if (!set.has(e.id) || e.dismissed) continue;
      e.dismissed = true;
      const k = e.kind === 'update' ? 'updates' : 'alerts';
      unreviewed[k] = Math.max(0, unreviewed[k] - 1);
    }
    if (set.has(focused)) focused = '';
    note = '';
    const single = ids.length === 1 && pop.contains(document.activeElement) && document.activeElement.dataset.k === 'dismiss:' + ids[0];
    draw();
    if (single) {       // the row left: go on to the one that took its place
      const names = pop.querySelectorAll('.al-name');
      (names[Math.min(at, names.length - 1)] || bell).focus({ preventScroll: true });
    } else if (open && !pop.contains(document.activeElement)) bell.focus({ preventScroll: true });
    let r = null;
    try { r = await B.ctl.api('/api/alerts/dismiss', { ids }); } catch (e) { /* offline */ }
    if (!r || !r.ok) note = 'Dismiss failed' + (r ? ' (HTTP ' + r.status + ')' : '') + '.';
    await poll(true);
  }

  function focusOn(e) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(e.focus.query || {})) q.set(k, str(v));
    q.set('tab', e.focus.page);
    focused = e.id;
    close();
    location.hash = q.toString();      // app.js reads the hash and draws the page
  }

  function show() { open = true; note = ''; draw(); poll(); }
  function close(keepFocus) {
    open = false; draw();
    if (!keepFocus) bell.focus({ preventScroll: true });
  }
  document.addEventListener('keydown', (ev) => { if (open && ev.key === 'Escape') { ev.preventDefault(); close(); } });
  // composedPath, not contains(): a click that redrew the popover has already removed its target
  document.addEventListener('click', (ev) => {
    if (!open || ev.composedPath().includes(wrap)) return;
    const a = document.activeElement;
    close(!!a && a !== document.body && !wrap.contains(a));      // a clicked control keeps the focus it took
  }, true);

  drawBell();
  poll();
  setInterval(() => poll(), POLL_MS);
})();
