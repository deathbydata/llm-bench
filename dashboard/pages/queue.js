'use strict';
/* Queue page: the status/running/waiting panel and the Finished list (B.queuePanels builds them). Relaunch hands the arguments to the Launch page.
   Polls /api/queue every 2 s while the page is open; every action posts to /api/control/queue/*.
   The status, running and waiting panels are rebuilt when the queue changes; the Finished list is updated IN PLACE, row by row keyed by item id,
   and has no scroll box of its own, so a poll never moves the page. */
(function (B) {
  const { h, go, onLeave, ctl, dayLabel, tags, glyph, resultText, rowActions, filterChips, keyedList } = B;
  const { cmdArgs, toCmd } = ctl;
  const LABEL = { timed_out: 'timed out', interrupted: 'interrupted (dashboard restart)' };
  const FINISHED = ['ok', 'failed', 'timed_out', 'cancelled', 'skipped', 'interrupted'];
  const HIDDEN = 'hidden until unlocked';
  const PAGE = 20;
  const extMin = (it) => (it.limit_extensions || []).reduce((a, x) => a + (Number(x && x.min) || 0), 0);      // minutes added to the limit when a test was retried or added
  const limitMin = (it) => (it.time_limit_min || 0) + extMin(it);
  const argText = (a) => toCmd(a || []).replace(/^llmbench ?/, '');
  const val = (a, f) => { const i = (a || []).indexOf(f); if (i >= 0 && i + 1 < a.length) return a[i + 1]; const p = (a || []).find((x) => x.startsWith(f + '=')); return p ? p.slice(f.length + 1) : ''; };
  function parts(a) {       // models, ctx, tests and the remaining flags of an argument list
    if (!a) return null;
    const rest = [];
    for (let i = 0; i < a.length; i++) {
      if (['--models', '--ctx', '--tests', '--suite'].includes(a[i])) { i++; continue; }
      if (/^--(models|ctx|tests|suite)=/.test(a[i])) continue;
      rest.push(a[i]);
    }
    return { models: val(a, '--models') || 'all', ctx: val(a, '--ctx') || '-', tests: val(a, '--tests') || 'all', suite: (val(a, '--suite') || 'baseline').replace(':', ' '), rest };
  }
  const FLAG_TAG = { '--hard-no-canary': 'no canary', '--no-continue': 'no continue', '--no-profile': 'no profile', '--quick': 'quick', '--force-json': 'force json' };
  function tagsOf(p) {      // test names, then the other flags as tags
    if (!p) return [];
    const t = p.tests.split(',').filter(Boolean), out = t.length ? t : ['all'];
    for (let i = 0; i < p.rest.length; i++) {
      const f = p.rest[i];
      if (!f.startsWith('--')) continue;
      if (FLAG_TAG[f]) { out.push(FLAG_TAG[f]); continue; }
      const v = p.rest[i + 1] && !p.rest[i + 1].startsWith('--') ? p.rest[++i] : '';
      out.push(f.slice(2) + (v ? ' ' + v : ''));
    }
    return out;
  }
  const dur = (s) => {
    if (typeof s !== 'number' || !(s >= 0)) return '-';
    const t = Math.round(s), sec = String(t % 60).padStart(2, '0');
    return t >= 3600 ? Math.floor(t / 3600) + ':' + String(Math.floor(t % 3600 / 60)).padStart(2, '0') + ':' + sec : Math.floor(t / 60) + ':' + sec;
  };
  const hm = (t) => { const d = new Date(t * 1000); return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0'); };
  const fill = (el, ...kids) => el.replaceChildren(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
  const num = (s) => { const n = parseFloat(s); return Number.isFinite(n) && String(s).trim() !== '' ? n : null; };
  const lim = (m) => (m ? (m >= 60 && m % 60 === 0 ? m / 60 + ' h' : m + ' m') : '-');
  const hours = (m) => (m >= 60 ? Math.floor(m / 60) + ' h ' + (m % 60 ? String(m % 60).padStart(2, '0') + ' m' : '').trim() : m + ' m');
  const finCat = (it) => (it.state === 'ok' ? 'ok' : it.state === 'cancelled' ? 'stopped' : 'failed');

  // one-line outcome of a result row: the per-test headline
  const SCORES = [['tools', 'tools', 'tools_ok', 'tools_total', 10], ['agent', 'agent', 'agent_score', null, 4], ['hard', 'hard', 'hard_score', 'hard_max', 10], ['scan', 'scan', 'scan_found', 'scan_total', 0],
    ['scanplus', 'scan+', 'scanplus_found', 'scanplus_total', 0], ['juiceshop', 'juice', 'juice_solved', 'juice_total', 0], ['cap', 'cap', 'cap_score', 'cap_total', 0]];
  function headline(r) {
    const out = [], mods = r.modules || [], n = (k) => (typeof r[k] === 'number' && isFinite(r[k]) ? r[k] : null);
    for (const [m, label, k, tk, dflt] of SCORES) {
      if (mods.length && !mods.includes(m)) continue;
      const v = n(k); if (v === null) continue;
      const t = (tk && n(tk)) || dflt;
      out.push({ label, x: v, y: t });
    }
    for (const m of ['sast', 'sqli', 'xss']) if ((!mods.length || mods.includes(m)) && n(m + '_f1') !== null) out.push({ text: m + ' F1 ' + n(m + '_f1').toFixed(2), tone: n(m + '_f1') === 0 ? 'zero' : 'ok' });
    return { scores: out.slice(0, 4), tps: n('gen_tps') };
  }
  function stoppedIn(r) {   // the module a user stop ended, when the result row says so
    const ms = r && r.module_status;
    if (!ms || typeof ms !== 'object') return '';
    return Object.keys(ms).find((k) => ms[k] === 'cancelled' || (ms[k] !== 'ok' && /user|force|stop/i.test(String(ms[k])))) || '';
  }

  // opts.fill(args, label): put an argument list into the Launch command field
  function build(opts) {
    let busyT = 0; let q = null, info = null, busy = false, editId = null, tickEl = null, sig = '', fsig = '';
    const lf = new Map();     // per running item id: {pid, id (recording), next, cur (module), modEl, aEl}
    let live = [], liveT = 0, calls = [], runRows = [], resT = 0, filter = 'all', shown = PAGE;
    const nowS = () => Date.now() / 1000;
    const msg = h('div', { class: 'note' });
    const status = h('div', {}), running = h('div', {}), waiting = h('div', {});
    const why = () => (info ? (info.control ? '' : (info.reason || 'read-only: restart with --control to launch runs')) : 'loading...');
    const btn = (label, fn, c, title) => { const b = h('button', { class: c === 'link' ? 'k-act' : 'btn ' + (c || ''), type: 'button', title: title || why(), on: { click: fn } }, label); b.disabled = !!why() || !!title; return b; };
    const linkBtn = (label, fn, c, title) => { const b = h('button', { class: 'k-act ' + (c || ''), type: 'button', title: title || false, on: { click: fn } }, label); if (title) b.disabled = true; return b; };
    async function post(path, body) {
      const r = await ctl.api('/api/control/queue/' + path, body || {});
      if (!r.ok) { msg.textContent = r.j.error || ('HTTP ' + r.status); return null; }
      msg.textContent = ''; q = r.j; paint(true); return r.j;
    }

    // add form and settings (built once)
    const fArgs = h('input', { type: 'text', class: 'wide mono', placeholder: '--models qwen --tests hard   (same syntax as the command box above)', 'aria-label': 'arguments' });
    const fNote = h('input', { type: 'text', class: 'wide', placeholder: 'note (optional)', 'aria-label': 'note' });
    const fTime = h('input', { type: 'number', min: 1, step: 1, 'aria-label': 'time limit (minutes)' });
    const fRam = h('input', { type: 'number', min: 0, step: 0.5, placeholder: 'default', 'aria-label': 'RAM override (GB)' });
    const fFront = h('input', { type: 'checkbox', id: 'qfront' });
    const fMsg = h('div', { class: 'note' });
    const fAdd = h('button', { class: 'btn', type: 'button', on: { click: async () => {
      fMsg.textContent = '';
      const args = cmdArgs(fArgs.value);
      if (!args.length) { fMsg.textContent = 'type the arguments first'; return; }
      const body = { args, note: fNote.value.trim(), front: fFront.checked, added_by: 'user' };
      if (num(fTime.value) !== null) body.time_limit_min = num(fTime.value);
      if (num(fRam.value) !== null) body.min_free_ram_gb = num(fRam.value);
      const r = await ctl.api('/api/control/queue/add', body);
      if (!r.ok) { fMsg.textContent = r.j.error || ('HTTP ' + r.status); return; }
      q = r.j; paint(true); fArgs.value = ''; fNote.value = ''; fMsg.textContent = 'added';
    } } }, 'Add item');
    const form = h('details', { class: 'qdet qadd' }, h('summary', {}, 'add an item with a time limit'), fArgs, fNote,
      h('div', { class: 'toolbar2' }, h('label', {}, 'time limit (min) ', fTime), h('label', {}, 'RAM override (GB, optional) ', fRam),
        h('label', { class: 'inline', for: 'qfront' }, fFront, ' add to front'), fAdd), fMsg);
    const SET = [['min_free_ram_gb', 'min free RAM (GB)'], ['settle_s', 'settle (s)'], ['precheck_wait_s', 'precheck wait (s)'], ['load_retry_wait_s', 'load retry wait (s)'], ['default_time_limit_min', 'default time limit (min)'], ['keep_finished', 'finished items kept'], ['max_parallel', 'runs at once (one per lane)'], ['scan_max', 'scan runs at once'], ['scan_min_free_ram_gb', 'min free RAM for a second scan (GB)']];
    const AUTO = ['max_parallel', 'scan_max'];      // 0 = automatic: shown as an empty field that reads "automatic"
    const sIn = new Map(SET.map(([k, l]) => [k, h('input', { type: 'number', step: 'any', placeholder: AUTO.includes(k) ? 'automatic' : false, 'aria-label': l })]));
    const sSave = h('button', { class: 'btn', type: 'button', on: { click: async () => {
      const body = {}; for (const [k] of SET) { const n = num(sIn.get(k).value); if (n !== null) body[k] = n; else if (AUTO.includes(k) && q && q.settings && q.settings[k] !== undefined) body[k] = 0; }
      if (await post('settings', body)) fillSettings(true);
    } } }, 'Save');
    const settings = h('details', { class: 'qdet qset' }, h('summary', {}, 'queue settings'), h('div', { class: 'qsetgrid' }, SET.map(([k, l]) => h('label', {}, l, sIn.get(k)))), sSave);
    function fillSettings(force) {
      const s = q && q.settings || {};
      for (const [k] of SET) { const el = sIn.get(k); if (s[k] !== undefined && (force || document.activeElement !== el)) el.value = AUTO.includes(k) && s[k] === 0 ? '' : s[k]; }
      if (document.activeElement !== fTime && (!fTime.value || force)) fTime.value = s.default_time_limit_min !== undefined ? s.default_time_limit_min : '';
    }
    const roWrap = () => { sSave.disabled = fAdd.disabled = !!why(); sSave.title = fAdd.title = why(); };

    // ------------------------------------------------------------ queue panel
    const runs = () => (q.running || (q.current ? [{ id: q.current, adopted: q.adopted }] : [])).map((r) => ({ r, it: (q.items || []).find((i) => i.id === r.id) })).filter((x) => x.it);
    function paintStatus() {
      const items = q.items || [], now = nowS();
      const ws = items.filter((i) => i.state === 'waiting'), run = runs();
      const nb = typeof q.not_before === 'number' && q.not_before > now ? Math.ceil(q.not_before - now) : 0;
      const state = q.broken ? 'broken' : q.paused ? 'paused' : q.current ? 'running' : (q.waiting_on || ws.length) ? 'waiting' : 'idle';
      const c = state === 'running' ? 'ok' : state === 'broken' ? 'fail' : state === 'idle' ? 'dim' : 'warn';
      const why2 = q.broken ? q.broken : q.paused ? (q.paused_reason || '') : '';
      const held = q.paused ? [] : q.waits && q.waits.length ? q.waits : !q.current && q.waiting_on ? [q.waiting_on] : [];
      const waitTexts = held.map((w) => {
        const item = items.find((i) => w && i.id === w.id) || ws[0], p = parts(item && item.args), wo = typeof w === 'object' ? w : {};
        const rs = wo.reasons || wo.reason || (typeof w === 'string' ? w : '');
        const rsT = Array.isArray(rs) ? rs.join('; ') : String(rs);
        const who = wo.models ? wo.models + ' at ' + (wo.ctx || '-') : p ? p.models + ' at ' + p.ctx + ', ' + p.suite : 'queue';
        return (item === ws[0] ? 'Next item (' : 'Item (') + who + ') is held: ' + rsT + (/is busy with another client/.test(rsT) ? '. Rechecked every 15 s until the lane is free.' : /one more scan beside a running one/.test(rsT) ? '. Rechecked every 15 s until there is enough free RAM.' : '. Retrying every 15 s; skipped after ' + (q.settings && q.settings.precheck_wait_s !== undefined ? q.settings.precheck_wait_s : '-') + ' s.');
      });
      if (!waitTexts.length && !q.paused && !q.current && nb) waitTexts.push('Next start in about ' + nb + ' s');
      const retry = ws.find((i) => i.attempts > 0), retryWait = !!(nb && retry);
      const total = ws.concat(run.map((x) => x.it)).reduce((a, i) => a + limitMin(i), 0);
      const restart = q.paused && items.some((i) => i.state === 'interrupted' && !items.some((o) => o !== i && FINISHED.includes(o.state) && (o.ended_t || 0) > (i.ended_t || 0)));
      fill(status, 
        h('div', { class: 'k-head' },
          h('div', { class: 'k-headl' }, h('span', { class: 'label' }, 'queue'), h('span', { class: 'k-state k-' + c }, '[' + state + ']'),
            h('span', { class: 'note' }, run.length + ' running · ' + ws.length + ' waiting' + (total ? ' · about ' + hours(total) + ' of limits' : '') + (q.runner_alive === false ? ' · runner not alive' : ''))),
          h('div', { class: 'k-headr' }, !q.current && retryWait ? btn('Cancel running item', () => { if (window.confirm('Cancel the running item?')) post('cancel', { id: retry.id }); }, '') : null,
            q.broken ? btn('Reset queue', () => { if (window.confirm('Reset the queue? This discards the queue file and starts empty.')) post('reset'); }) : null,
            q.paused ? btn('Resume', () => post('resume'), 'primary') : btn('Pause', () => post('pause')))),
        (q.lanes || []).length ? h('div', { class: 'note qlanes' }, 'lanes: ' + q.lanes.map((l) => l.lane + ' ' + (l.up === true ? 'up' : l.up === false ? 'down' : 'not asked yet')).join(' · ')) : null,
        why2 ? h('div', { class: 'note' }, why2) : null, waitTexts.map((t) => h('div', { class: 'note' }, t)),
        restart ? h('div', { class: 'note' }, 'The queue was paused by a dashboard restart. Press Resume to continue.') : null,
        q.last_error ? h('div', { class: 'note' }, 'last error: ' + q.last_error) : null);
    }
    async function pollModule(item, files) {       // current module of the item's call, read the way the Live monitor does: the last module_start event
      const st = lf.get(item.id);
      try {
        const f = files.filter((x) => item.pid && x.run_start.pid === item.pid && x.run_start.pid_created === item.proc_created)
          .sort((a, b) => b.last_t - a.last_t)[0];     // one process records each model / ctx / repeat: the newest
        if (!st || st.pid !== item.pid || !f) return;     // an older item's answer is dropped
        if (f.id !== st.id) { st.id = f.id; st.next = 0; st.cur = ''; }
        const d = await B.getJSON('/api/live/' + encodeURIComponent(f.id) + '?from=' + st.next);
        for (const e of d.events || []) if (e.ev === 'module_start') st.cur = e.module;
        if (d.events && d.events.length) st.next = d.next;
        if (st.modEl) st.modEl.textContent = st.cur ? 'now: ' + st.cur : '';
        if (st.aEl) st.aEl.href = '#tab=live&lf=' + encodeURIComponent(st.id);
      } catch (e) { /* the live feed is optional */ }
    }
    function paintRunning() {
      const list = runs(), ticks = [];
      for (const id of [...lf.keys()]) if (!list.some((x) => x.it.id === id)) lf.delete(id);
      tickEl = list.length ? { _upd() { for (const t of ticks) t(); } } : null;
      fill(running, list.map(({ r, it }, n) => {
        if (!lf.has(it.id) || lf.get(it.id).pid !== it.pid) lf.set(it.id, { pid: it.pid, id: '', next: 0, cur: '' });
        const st = lf.get(it.id), p = parts(it.args), lm = limitMin(it);
        const barEl = h('i', {}), lineEl = h('div', { class: 'note' });
        const fillArgs = () => (it.args ? opts.fill(it.args, 'queue item ' + (p ? p.models : '')) : null);
        ticks.push(() => {
          const el = it.started_t ? Date.now() / 1000 - it.started_t : null;
          lineEl.textContent = el === null ? '' : 'running ' + dur(el) + (lm ? ' of a ' + lm + ' min limit' : '');
          barEl.style.width = el !== null && lm ? Math.min(100, Math.max(1, el / (lm * 60) * 100)) + '%' : '0%';
        });
        ticks[n]();
        st.modEl = h('span', { class: 'k-muted', id: n ? false : 'qmod' }, st.cur ? 'now: ' + st.cur : '');
        st.aEl = it.call_id ? h('a', { class: 'k-act k-pri', id: n ? false : 'qlive', href: '#tab=live' + (st.id ? '&lf=' + encodeURIComponent(st.id) : '') }, 'Open in Live monitor') : null;
        const box = h('div', { class: 'qrun' }, it.note ? h('b', { class: 'k-bright run-name', title: it.note }, it.note) : null,
          h('div', { class: 'qrunrow' },
            h('div', { class: 'k-line' }, glyph('running'), p ? [h('b', { class: it.note ? 'run-model' : 'k-bright' }, p.models), h('span', { class: 'k-tag' }, p.suite), h('span', { class: 'k-dim' }, 'ctx ' + p.ctx), tags(tagsOf(p))] : h('span', { class: 'k-dim' }, HIDDEN),
              st.modEl, r.scan && typeof r.scan_block === 'number' ? h('span', { class: 'k-dim' }, 'port block ' + r.scan_block) : null, it.attempts > 1 ? h('span', { class: 'k-dim' }, 'attempt ' + it.attempts) : null, r.adopted ? h('span', { class: 'k-dim' }, 'adopted after restart') : null),
            h('div', { class: 'k-acts' }, st.aEl,
              linkBtn('Duplicate', fillArgs, '', it.args ? '' : HIDDEN), btn('Cancel running item', () => { if (window.confirm('Cancel the running item?')) post('cancel', { id: it.id }); }, 'link'))),
          h('div', { class: 'k-bar' }, barEl), lineEl);
        box.dataset.item = it.id;
        return box;
      }));
    }
    function paintWaiting() {
      const ws = (q.items || []).filter((i) => i.state === 'waiting');
      const rows = ws.map((it, idx) => {
        const p = parts(it.args);
        if (editId === it.id) {
          const eA = h('input', { type: 'text', class: 'wide mono', value: argText((it.args || []).filter((a) => String(a).split('=')[0] !== '--allow-remote')), 'aria-label': 'edit arguments' }), eN = h('input', { type: 'text', value: it.note || '', 'aria-label': 'edit note' });
          const eT = h('input', { type: 'number', min: 1, value: it.time_limit_min || '', 'aria-label': 'edit time limit (min)' }), eR = h('input', { type: 'number', min: 0, step: 0.5, value: it.min_free_ram_gb == null ? '' : it.min_free_ram_gb, 'aria-label': 'edit RAM (GB)' });
          return h('div', { class: 'qedit' }, h('span', { class: 'k-dim' }, String(idx + 1)), h('div', { class: 'qeditf' }, eA, h('div', { class: 'toolbar2' }, h('label', {}, 'note ', eN), h('label', {}, 'limit (min) ', eT), h('label', {}, 'RAM (GB) ', eR))),
            h('span', { class: 'k-acts' }, btn('save', async () => {
              const body = { id: it.id, args: cmdArgs(eA.value), note: eN.value.trim() };
              if (num(eT.value) !== null) body.time_limit_min = num(eT.value);
              if (num(eR.value) !== null) body.min_free_ram_gb = num(eR.value);
              if (await post('edit', body)) { editId = null; paint(true); }
            }, 'link'), btn('cancel', () => { editId = null; paint(true); }, 'link', '')));
        }
        const tg = tagsOf(p); if (it.min_free_ram_gb != null) tg.push('ram ' + it.min_free_ram_gb + ' GB');
        return h('div', { class: 'k-row qrow qwait' }, h('span', { class: 'k-dim' }, String(idx + 1)),
          h('div', { class: 'k-line' }, it.note ? h('b', { class: 'k-bright run-name run-head', title: it.note }, it.note) : null, h('b', { class: it.note ? 'run-model' : 'k-bright' }, p ? p.models : HIDDEN), p ? h('span', { class: 'k-tag' }, p.suite) : null, idx === 0 ? h('span', { class: 'k-tag' }, 'next') : null,
            it.attempts > 0 ? h('span', { class: 'k-tag k-warn', title: [it.reason, it.error].filter(Boolean).join(' / ') || (p ? '' : HIDDEN) }, 'retry, attempt ' + it.attempts) : null),
          h('span', { class: 'k-dim' }, p ? p.ctx : ''), tags(tg), h('span', { class: 'k-dim', title: it.time_limit_min ? it.time_limit_min + ' min' : '' }, lim(it.time_limit_min)),
          h('span', { class: 'k-acts' }, btn('up', () => post('move', { id: it.id, position: idx - 1 }), 'link', idx ? '' : 'already first'), btn('down', () => post('move', { id: it.id, position: idx + 1 }), 'link', idx < ws.length - 1 ? '' : 'already last'),
            btn('to top', () => post('move', { id: it.id, position: 0 }), 'link', idx ? '' : 'already first'), btn('edit', () => { editId = it.id; paint(true); }, 'link', p ? '' : HIDDEN),
            btn('duplicate', () => post('duplicate', { id: it.id, front: false }), 'link'), btn('remove', () => post('remove', { id: it.id }), 'link')));
      });
      fill(waiting, h('div', { class: 'label k-sub' }, 'waiting'), rows.length ? rows : h('div', { class: 'k-dim' }, 'nothing waiting'));
    }
    function paint(force) {
      if (!q) return;
      const nb = typeof q.not_before === 'number' && q.not_before > nowS();
      const s = JSON.stringify([q, info && info.control, nb ? Math.floor(nowS() / 5) : 0]);
      if (!force && s === sig) { paintFinished(); return; }
      if (!force && editId) { paintFinished(); return; }      // do not wipe an inline edit
      sig = s;
      try { paintStatus(); paintRunning(); paintWaiting(); fillSettings(false); roWrap(); paintFinished(); } catch (e) { msg.textContent = "queue paint failed: " + (e && e.message || e); }
    }

    // ------------------------------------------------------------ finished panel (in place)
    const rowsOf = (it) => {      // the result rows the item's call wrote
      if (!it.call_id) return [];
      const c = calls.find((x) => x.id === it.call_id), stamps = (c && c.end && c.end.stamps) || [];
      return runRows.filter((r) => stamps.some((st) => String(r.id).startsWith(st) || String(r.file || '').includes(st)));
    };
    const lfOf = (it, r) => {     // recording id of the item, or ''
      const id = r && typeof r.live_file === 'string' && r.live_file.endsWith('.jsonl') ? r.live_file.split('/').pop().slice(0, -6) : '';
      return id && live.some((x) => x.id === id) ? id : '';
    };
    function resultNodes(it, r) {
      const parts = [];
      if (it.state === 'ok' || it.state === 'cancelled') {
        if (it.state === 'cancelled') { const m = stoppedIn(r); parts.push({ text: 'stopped by you' + (m ? ' in ' + m : ''), tone: 'warn' }); }
        const hl = r ? headline(r) : null;
        if (hl) {
          parts.push(...hl.scores);
          if (hl.tps !== null && it.state === 'ok') parts.push(hl.tps.toFixed(1) + ' tok/s');
        }
        if (!parts.length) parts.push({ text: it.state === 'ok' ? 'no result' : 'cancelled before a result was written', tone: 'dim', title: it.state === 'ok' ? 'no result file for this call' : false });
      } else {
        const t = it.error || it.reason || LABEL[it.state] || it.state;
        parts.push({ text: t, tone: 'fail', clamp: true, title: t, pre: it.state !== 'failed' && (it.error || it.reason) && LABEL[it.state] ? LABEL[it.state] + ': ' : '' });
      }
      return resultText(parts);
    }
    function rowKey(it, r, lf) {
      return JSON.stringify([it.state, it.ended_t, it.started_t, it.args, it.error, it.reason, it.call_id, it.attempts, r && [r.id, r.live_file], lf, r && headline(r), r && stoppedIn(r), !!r]);
    }
    function buildRow(it, r, lf) {
      const p = parts(it.args), enc = encodeURIComponent;
      return [glyph(it.state), h('span', { class: 'k-muted' }, it.ended_t ? hm(it.ended_t) : '-'), h('span', {}, h('b', { class: 'k-bright', title: p ? p.models : '' }, p ? p.models : HIDDEN), p ? h('span', { class: 'k-tag' }, p.suite) : null),
        h('span', { class: 'k-dim' }, p ? p.ctx : ''), tags(tagsOf(p)), resultNodes(it, r),
        h('span', { class: 'k-muted k-r' }, it.started_t && it.ended_t ? dur(it.ended_t - it.started_t) : '-'),
        rowActions({ replay: lf ? { href: '#tab=live&lf=' + enc(lf) } : { off: 'no recording was made' },
          relaunch: r ? { href: '#tab=launch&rerun=' + enc(r.id) } : it.args ? { click: () => opts.fill(it.args, 'queue item ' + (p ? p.models : '')) } : { off: HIDDEN },
          detail: r ? { href: '#tab=detail&run=' + enc(r.id) } : { off: 'no result file for this call' } })];
    }
    const CHIPS = ['all', 'ok', 'failed', 'stopped'];
    const chips = filterChips(CHIPS.map((k) => [k, k]), filter, (k) => { filter = k; shown = PAGE; paintFinished(true); });
    const finCount = h('span', { class: 'note' }), finList = h('div', { class: 'qflist' }), finNone = h('div', { class: 'k-dim' }, 'nothing finished yet');
    const more = h('button', { class: 'btn', type: 'button', on: { click: () => { shown += PAGE; paintFinished(true); } } }), moreBox = h('div', { class: 'k-more' }, more);
    const clearBtn = h('button', { class: 'k-act', type: 'button', on: { click: () => post('clear-finished') } }, 'Clear finished');
    const finHead = h('div', { class: 'k-row k-cols' }, ['', 'Ended', 'Model', 'Ctx', 'Tests', 'Result', 'Took', ''].map((t, i) => h('span', { class: i === 6 ? 'k-r' : '' }, t)));
    const finished = h('div', { class: 'panel k-panel qfin' }, h('div', { class: 'k-head' }, h('div', { class: 'k-headl' }, h('span', { class: 'label' }, 'finished'), finCount, clearBtn),
      h('div', { class: 'k-headr' }, chips)), finHead, finList, finNone, moreBox);
    function paintFinished(force) {
      if (!q) return;
      const all = (q.items || []).filter((i) => FINISHED.includes(i.state)).sort((a, b) => (b.ended_t || b.added_t || 0) - (a.ended_t || a.added_t || 0));
      const cnt = { all: all.length, ok: 0, failed: 0, stopped: 0 };
      for (const i of all) cnt[finCat(i)]++;
      const today = all.filter((i) => i.ended_t && dayLabel(i.ended_t) === 'TODAY').length;
      finCount.textContent = today + ' today';
      chips.update(CHIPS.map((k) => [k, k === 'all' ? 'all' : k + ' ' + cnt[k]]), filter);
      const vis = all.filter((i) => filter === 'all' || finCat(i) === filter), page = vis.slice(0, shown);
      finNone.hidden = !!all.length; finHead.hidden = !all.length;
      const ctx = new Map(page.map((it) => { const r = rowsOf(it)[0] || null; return [it.id, { r, lf: lfOf(it, r) }]; }));
      keyedList(finList, page, { key: (it) => it.id, sig: (it) => rowKey(it, ctx.get(it.id).r, ctx.get(it.id).lf), build: (it) => buildRow(it, ctx.get(it.id).r, ctx.get(it.id).lf),
        group: (it) => (it.ended_t ? dayLabel(it.ended_t) : 'EARLIER') });
      const left = vis.length - page.length;
      moreBox.hidden = left <= 0; more.textContent = 'Show ' + PAGE + ' more';
    }

    // ------------------------------------------------------------ polling
    async function loadResults() {          // calls, runs and recordings, only while Finished has items with a call_id
      if (!(q.items || []).some((i) => i.call_id && FINISHED.includes(i.state))) return;
      if (Date.now() - liveT > 5000) { liveT = Date.now(); try { live = (await B.getJSON('/api/live')).files || []; } catch (e) { /* no recordings */ } }
      if (Date.now() - resT < 10000) return;
      resT = Date.now();
      try { calls = (await B.getJSON('/api/calls')).calls || []; } catch (e) { /* optional */ }
      try { runRows = (await B.getJSON('/api/runs')).rows || []; } catch (e) { /* optional */ }
    }
    async function pollRunning() {     // every tick: the recording appears, and its module moves on, while the queue itself stays unchanged
      const list = runs().map((x) => x.it).filter((i) => i.call_id);
      if (!list.length) return;
      try {
        const files = (await B.getJSON('/api/live')).files || [];
        await Promise.all(list.map((it) => pollModule(it, files)));
      } catch (e) { /* the live feed is optional */ }
    }
    async function tick() {
      if (busy && Date.now() - busyT < 20000) return; busy = true; busyT = Date.now();   // a hung fetch must not freeze the panel for good
      try {
        const i = await ctl.info(); if (i.ok) info = i.j;
        const r = await ctl.api('/api/queue');
        if (r.status === 404) { q = null; sig = ''; fill(running, ); fill(waiting, ); finished.hidden = true; fill(status, h('div', { class: 'label' }, 'queue'), h('div', { class: 'k-dim' }, 'The run queue is not available (start the dashboard with --control).')); }
        else if (r.ok) { q = r.j; finished.hidden = false; paint(false); pollRunning(); await loadResults(); paint(false); }   // paint the queue first: a slow /api/runs must not hold back waiting_on and the rows
        else msg.textContent = r.j.error || ('HTTP ' + r.status);
      } catch (e) { msg.textContent = 'queue poll failed: ' + (e && e.message || e); }
      busy = false;
    }
    const clock = setInterval(() => { if (tickEl && tickEl._upd) tickEl._upd(); }, 1000), timer = setInterval(tick, 2000);
    fill(status, h('div', { class: 'k-dim' }, 'loading...'));
    tick(); onLeave(() => { clearInterval(timer); clearInterval(clock); });
    const queuePanel = h('div', { class: 'panel k-panel', id: 'queue-panel' }, status, running, waiting, msg, form, settings);
    return { queuePanel, finished };
  }
  B.queuePanels = build;
  function view() {
    const qp = build({ fill: (args, label) => {
      const noConsent = args.filter((a) => String(a).split('=')[0] !== '--allow-remote');      // the Launch page asks for the hosted-endpoint tick anew
      try { sessionStorage.setItem('launchCmd', toCmd(noConsent)); sessionStorage.setItem('launchFrom', label || ''); } catch (e) { /* ignore */ }
      go('launch');
    } });
    return h('div', {}, qp.queuePanel, qp.finished);
  }
  B.register({ id: 'queue', order: 1.2, group: 'CONTROL', code: 'QU', label: 'Queue', view });
})(window.Bench);
