'use strict';
/* Queue page: benchmark runs started one at a time. Polls /api/queue every 2 s while visible; every action posts to /api/control/queue/*.
   The add form and the settings are built once so typing survives a poll; the status and the tables are rebuilt when the queue changes. */
(function (B) {
  const { h, fmtTime, go, onLeave, ctl } = B;
  const { cmdArgs, toCmd } = ctl;
  const OUT = { ok: 'ok', failed: 'err', timed_out: 'warn', cancelled: 'cancelled', skipped: 'skipped', interrupted: 'interrupted' };
  const LABEL = { timed_out: 'timed out', interrupted: 'interrupted (dashboard restart)' };
  const stLabel = (s) => (LABEL[s] || s || '').toUpperCase();
  const FINISHED = ['ok', 'failed', 'timed_out', 'cancelled', 'skipped', 'interrupted'];
  const HIDDEN = 'hidden until unlocked';
  const extMin = (it) => (it.limit_extensions || []).reduce((a, x) => a + (Number(x && x.min) || 0), 0);      // minutes added to the limit when a test was retried or added
  const argText = (a) => toCmd(a || []).replace(/^llmbench ?/, '');
  const val = (a, f) => { const i = (a || []).indexOf(f); if (i >= 0 && i + 1 < a.length) return a[i + 1]; const p = (a || []).find((x) => x.startsWith(f + '=')); return p ? p.slice(f.length + 1) : ''; };
  function parts(a) {       // models, ctx, tests and the remaining flags of an argument list
    if (!a) return null;
    const rest = [];
    for (let i = 0; i < a.length; i++) {
      if (['--models', '--ctx', '--tests'].includes(a[i])) { i++; continue; }
      if (/^--(models|ctx|tests)=/.test(a[i])) continue;
      rest.push(a[i]);
    }
    return { models: val(a, '--models') || 'all', ctx: val(a, '--ctx') || '-', tests: val(a, '--tests') || 'all', flags: argText(rest) };
  }
  const when = (t) => (t ? fmtTime(new Date(t * 1000).toISOString().slice(0, 19)) : '-');
  const dur = (s) => {
    if (typeof s !== 'number' || !(s >= 0)) return '-';
    const t = Math.round(s), sec = String(t % 60).padStart(2, '0');
    return t >= 3600 ? Math.floor(t / 3600) + ':' + String(Math.floor(t % 3600 / 60)).padStart(2, '0') + ':' + sec : Math.floor(t / 60) + ':' + sec;
  };
  const clamp = (text, cls) => h('div', { class: 'clamp2 ' + (cls || ''), title: text }, text);
  const num = (s) => { const n = parseFloat(s); return Number.isFinite(n) && String(s).trim() !== '' ? n : null; };

  function view() {
    let q = null, live = [], liveT = 0, info = null, busy = false, lfNext = 0, lfId = '', cur = '', editId = null, tickEl = null, sig = '';
    const nowS = () => Date.now() / 1000;
    const status = h('div', { class: 'panel' }), running = h('div', { class: 'panel' }), waiting = h('div', { class: 'panel' }), finished = h('div', { class: 'panel' });
    const msg = h('div', { class: 'note' });
    const why = () => (info ? (info.control ? '' : (info.reason || 'read-only: restart with --control to launch runs')) : 'loading...');
    const btn = (label, fn, cls, title) => { const b = h('button', { class: cls === 'link' ? 'link' : 'btn ' + (cls || ''), type: 'button', title: title || why(), on: { click: fn } }, label); b.disabled = !!why() || !!title; return b; };
    async function post(path, body) {
      const r = await ctl.api('/api/control/queue/' + path, body || {});
      if (!r.ok) { msg.textContent = r.j.error || ('HTTP ' + r.status); return null; }
      msg.textContent = ''; q = r.j; paint(true); return r.j;
    }

    // add form (built once)
    const fArgs = h('input', { type: 'text', class: 'wide mono', placeholder: '--models qwen --tests hard   (same syntax as the Launch command box)', 'aria-label': 'arguments' });
    const fNote = h('input', { type: 'text', class: 'wide', placeholder: 'note (optional)', 'aria-label': 'note' });
    const fTime = h('input', { type: 'number', min: 1, step: 1, 'aria-label': 'time limit (minutes)' });
    const fRam = h('input', { type: 'number', min: 0, step: 0.5, placeholder: 'default', 'aria-label': 'RAM override (GB)' });
    const fFront = h('input', { type: 'checkbox', id: 'qfront' });
    const fMsg = h('div', { class: 'note' });
    const fAdd = h('button', { class: 'btn primary', type: 'button', on: { click: async () => {
      fMsg.textContent = '';
      const args = cmdArgs(fArgs.value);
      if (!args.length) { fMsg.textContent = 'type the arguments first'; return; }
      const body = { args, note: fNote.value.trim(), front: fFront.checked, added_by: 'user' };
      if (num(fTime.value) !== null) body.time_limit_min = num(fTime.value);
      if (num(fRam.value) !== null) body.min_free_ram_gb = num(fRam.value);
      const r = await ctl.api('/api/control/queue/add', body);
      if (!r.ok) { fMsg.textContent = r.j.error || ('HTTP ' + r.status); return; }
      q = r.j; paint(true); fArgs.value = ''; fNote.value = ''; fMsg.textContent = 'added';
    } } }, 'Add to queue');
    const form = h('div', { class: 'panel' }, h('div', { class: 'label' }, 'add an item'), fArgs, fNote,
      h('div', { class: 'toolbar2' }, h('label', {}, 'time limit (min) ', fTime), h('label', {}, 'RAM override (GB, optional) ', fRam),
        h('label', { class: 'inline', for: 'qfront' }, fFront, ' add to front'), fAdd), fMsg);

    // settings (collapsed, built once)
    const SET = [['min_free_ram_gb', 'min free RAM (GB)'], ['settle_s', 'settle (s)'], ['precheck_wait_s', 'precheck wait (s)'], ['load_retry_wait_s', 'load retry wait (s)'], ['default_time_limit_min', 'default time limit (min)'], ['keep_finished', 'finished items kept']];
    const sIn = new Map(SET.map(([k, l]) => [k, h('input', { type: 'number', step: 'any', 'aria-label': l })]));
    const sSave = h('button', { class: 'btn', type: 'button', on: { click: async () => {
      const body = {}; for (const [k] of SET) { const n = num(sIn.get(k).value); if (n !== null) body[k] = n; }
      if (await post('settings', body)) fillSettings(true);
    } } }, 'Save');
    const settings = h('details', { class: 'panel' }, h('summary', {}, 'settings'), h('div', { class: 'params' }, SET.map(([k, l]) => h('label', {}, l, sIn.get(k)))), sSave);
    function fillSettings(force) {
      const s = q && q.settings || {};
      for (const [k] of SET) { const el = sIn.get(k); if (s[k] !== undefined && (force || document.activeElement !== el)) el.value = s[k]; }
      if (document.activeElement !== fTime && (!fTime.value || force)) fTime.value = s.default_time_limit_min !== undefined ? s.default_time_limit_min : '';
    }
    const roWrap = () => { sSave.disabled = fAdd.disabled = !!why(); sSave.title = fAdd.title = why(); };

    function paintStatus() {
      const items = q.items || [], now = nowS();
      const ws = items.filter((i) => i.state === 'waiting');
      const nWait = ws.length, nDone = items.filter((i) => FINISHED.includes(i.state)).length;
      const nb = typeof q.not_before === 'number' && q.not_before > now ? Math.ceil(q.not_before - now) : 0;
      const state = q.broken ? 'BROKEN' : q.paused ? 'PAUSED' : q.current ? 'RUNNING' : (q.waiting_on || nWait) ? 'WAITING' : 'IDLE';
      const badge = h('span', { class: 'badge ' + (q.broken ? 'err' : q.paused ? 'warn' : q.current ? 'live' : state === 'WAITING' ? 'warn' : '') }, state);
      const why2 = q.broken ? q.broken : q.paused ? (q.paused_reason || '') : '';
      let wait = '';
      if (!q.paused && !q.current && q.waiting_on) {
        const w = q.waiting_on, p = parts(ws[0] && ws[0].args), wo = typeof w === 'object' ? w : {};
        const rs = wo.reasons || wo.reason || (typeof w === 'string' ? w : '');
        const rsT = Array.isArray(rs) ? rs.join('; ') : String(rs);
        const who = wo.models ? wo.models + ' at ' + (wo.ctx || '-') : p ? p.models + ' at ' + p.ctx : 'queue';
        wait = 'Next item (' + who + ') is held: ' + rsT + '. Retrying every 15 s; skipped after ' + (q.settings && q.settings.precheck_wait_s !== undefined ? q.settings.precheck_wait_s : '-') + ' s.';
      } else if (!q.paused && !q.current && nb) wait = 'Next start in about ' + nb + ' s';
      const retryWait = !!(nb && ws[0] && ws[0].attempts > 0);
      const cancelOk = !!q.current || retryWait;
      const restart = q.paused && items.some((i) => i.state === 'interrupted' && !items.some((o) => o !== i && FINISHED.includes(o.state) && (o.ended_t || 0) > (i.ended_t || 0)));
      status.replaceChildren(h('div', { class: 'label' }, 'queue'),
        h('div', { class: 'toolbar2' }, badge, h('span', {}, why2), h('span', { class: 'meta' }, wait),
          h('span', { class: 'meta' }, nWait + ' waiting, ' + (q.current ? 1 : 0) + ' running, ' + nDone + ' finished' + (q.runner_alive === false ? ', runner not alive' : '')),
          q.paused ? btn('Resume', () => post('resume')) : btn('Pause', () => post('pause')),
          btn('Cancel running item', () => { if (window.confirm('Cancel the running item?')) post('cancel'); }, '', why() ? '' : (cancelOk ? '' : 'nothing is running')),
          btn('Clear finished', () => post('clear-finished')),
          q.broken ? btn('Reset queue', () => { if (window.confirm('Reset the queue? This discards the queue file and starts empty.')) post('reset'); }) : null),
        restart ? h('div', { class: 'note' }, 'The queue was paused by a dashboard restart. Press Resume to continue.') : '',
        q.last_error ? h('div', { class: 'note' }, 'last error: ' + q.last_error) : '');
    }

    async function liveFile(callId) {       // the live recording of a call id, or null
      const files = (await B.getJSON('/api/live')).files || [];
      return files.find((x) => x.call_id === callId) || null;
    }
    async function pollModule(item) {       // current module of the item's call, read the way the Live monitor does: the last module_start event
      try {
        const f = await liveFile(item.call_id);
        if (!f) return;
        if (f.id !== lfId) { lfId = f.id; lfNext = 0; cur = ''; }
        const d = await B.getJSON('/api/live/' + encodeURIComponent(f.id) + '?from=' + lfNext);
        for (const e of d.events || []) if (e.ev === 'module_start') cur = e.module;
        if (d.events && d.events.length) lfNext = d.next;
        const el = document.getElementById('qmod'); if (el) el.textContent = cur || '-';
      } catch (e) { /* the live feed is optional */ }
    }
    let resT = 0, calls = [], runRows = [];
    async function loadResults() {          // calls and runs, at most every 10 s, only while Finished has items with a call_id
      if (!(q.items || []).some((i) => i.call_id && FINISHED.includes(i.state)) || Date.now() - resT < 10000) return;
      resT = Date.now();
      try { calls = (await B.getJSON('/api/calls')).calls || []; } catch (e) { /* optional */ }
      try { runRows = (await B.getJSON('/api/runs')).rows || []; } catch (e) { /* optional */ }
    }
    function resultCell(it) {               // run detail links for the result files the item's call wrote
      if (!it.call_id) return '-';
      const c = calls.find((x) => x.id === it.call_id);
      const stamps = (c && c.end && c.end.stamps) || [];
      const rs = runRows.filter((r) => stamps.some((st) => String(r.id).startsWith(st) || String(r.file || '').includes(st)));
      if (!rs.length) return h('span', { class: 'dim', title: it.state === 'cancelled' ? 'cancelled before a result was written' : 'no result file for this call' }, 'no result');
      return rs.map((r) => h('button', { class: 'link', type: 'button', title: r.id, on: { click: () => go('detail', { run: r.id }) } }, rs.length === 1 ? 'run detail' : r.model + ' ' + r.ctx));
    }
    function paintRunning() {
      const it = q.current && (q.items || []).find((i) => i.id === q.current);
      tickEl = null;
      if (!it) { running.replaceChildren(h('div', { class: 'label' }, 'running'), h('div', { class: 'dim' }, 'nothing running')); return; }
      const p = parts(it.args);
      tickEl = h('b', {}, '');
      tickEl._upd = () => { tickEl.textContent = it.started_t ? dur(Date.now() / 1000 - it.started_t) : '-'; };
      tickEl._upd();
      running.replaceChildren(h('div', { class: 'label' }, 'running'),
        h('div', { class: 'chips' }, h('span', { class: 'badge live' }, it.state.toUpperCase()), q.adopted ? h('span', { class: 'tag' }, 'adopted after restart') : null, p ? [h('span', { class: 'tag' }, 'models ' + p.models), h('span', { class: 'tag' }, 'ctx ' + p.ctx), h('span', { class: 'tag' }, 'tests ' + p.tests), p.flags ? h('span', { class: 'tag' }, p.flags) : null] : h('span', { class: 'dim' }, HIDDEN)),
        it.note ? h('div', {}, it.note) : null,
        h('div', { class: 'toolbar2' }, h('span', {}, 'added by ', h('b', {}, it.added_by || '-')), h('span', {}, 'started ', h('b', {}, when(it.started_t))), h('span', {}, 'elapsed ', tickEl),
          h('span', {}, 'limit ', h('b', {}, it.time_limit_min ? it.time_limit_min + ' min' : '-'), extMin(it) ? ' (+' + extMin(it) + ' for retry)' : ''), h('span', {}, 'attempt ', h('b', {}, String(it.attempts || 1))),
          h('span', {}, 'module ', h('b', { id: 'qmod' }, cur || '-')),
          it.call_id ? h('button', { class: 'link', type: 'button', on: { click: () => go('live', lfId ? { lf: lfId } : {}) } }, 'open Live monitor') : null));
      if (it.call_id) pollModule(it);
    }

    const th = (...x) => h('thead', {}, h('tr', {}, x.map((t) => h('th', {}, t))));
    const argCell = (it) => { const p = parts(it.args); return p ? [p.models, p.ctx, p.tests, p.flags] : [HIDDEN, '', '', '']; };
    function paintWaiting() {
      const ws = (q.items || []).filter((i) => i.state === 'waiting');
      const rows = ws.map((it, idx) => {
        const p = parts(it.args), a = argCell(it);
        if (editId === it.id) {
          const eA = h('input', { type: 'text', class: 'wide mono', value: argText(it.args) }), eN = h('input', { type: 'text', value: it.note || '' });
          const eT = h('input', { type: 'number', min: 1, value: it.time_limit_min || '' }), eR = h('input', { type: 'number', min: 0, step: 0.5, value: it.min_free_ram_gb == null ? '' : it.min_free_ram_gb });
          return h('tr', {}, h('td', {}, String(idx + 1)), h('td', { colspan: 4 }, eA), h('td', {}, eN), h('td', {}, eT), h('td', {}, eR), h('td', {}, it.added_by || '-'),
            h('td', {}, btn('Save', async () => {
              const body = { id: it.id, args: cmdArgs(eA.value), note: eN.value.trim() };
              if (num(eT.value) !== null) body.time_limit_min = num(eT.value);
              if (num(eR.value) !== null) body.min_free_ram_gb = num(eR.value);
              if (await post('edit', body)) { editId = null; paint(true); }
            }, 'link'), ' ', btn('Cancel', () => { editId = null; paint(true); }, 'link', '')));
        }
        return h('tr', {}, h('td', {}, String(idx + 1), idx === 0 ? h('span', { class: 'tag' }, 'next') : null), h('td', {}, a[0]), h('td', {}, a[1]), h('td', {}, a[2]), h('td', { class: 'mono' }, a[3]),
          h('td', {}, it.note || (p ? '' : HIDDEN), it.attempts > 0 ? h('span', { class: 'tag', title: [it.reason, it.error].filter(Boolean).join(' / ') || (p ? '' : HIDDEN) }, 'retry, attempt ' + it.attempts) : null), h('td', {}, it.time_limit_min ? String(it.time_limit_min) : '-'), h('td', {}, it.min_free_ram_gb == null ? '-' : String(it.min_free_ram_gb)), h('td', {}, it.added_by || '-'),
          h('td', { class: 'qact' }, btn('Up', () => post('move', { id: it.id, position: idx - 1 }), 'link', idx ? '' : 'already first'), ' ', btn('Down', () => post('move', { id: it.id, position: idx + 1 }), 'link', idx < ws.length - 1 ? '' : 'already last'), ' ',
            btn('To top', () => post('move', { id: it.id, position: 0 }), 'link', idx ? '' : 'already first'), ' ', btn('Edit', () => { editId = it.id; paint(true); }, 'link', p ? '' : HIDDEN), ' ',
            btn('Duplicate', () => post('duplicate', { id: it.id, front: false }), 'link'), ' ', btn('Remove', () => post('remove', { id: it.id }), 'link')));
      });
      waiting.replaceChildren(h('div', { class: 'label' }, 'waiting'), rows.length ? h('div', { class: 'tablewrap' }, h('table', { class: 'queue' }, th('#', 'Models', 'Ctx', 'Tests', 'Flags', 'Note', 'Limit (min)', 'RAM (GB)', 'Added by', ''), h('tbody', {}, rows))) : h('div', { class: 'dim' }, 'nothing waiting'), (q.items || []).length ? '' : h('div', { class: 'dim' }, 'Nothing queued. Add an item below or use Add to queue on the Launch page.'));
    }
    let finLz = null;
    function paintFinished() {
      const fs = (q.items || []).filter((i) => FINISHED.includes(i.state)).sort((a, b) => (b.ended_t || b.added_t || 0) - (a.ended_t || a.added_t || 0));
      const keep = q.settings && q.settings.keep_finished;
      const detail = (it) => {
        const l = [];
        if (it.error) l.push(clamp(it.error, 'qerr'));
        if (it.reason && it.reason !== it.error) l.push(clamp(it.reason, 'qreason'));
        if (!l.length) return it.state === 'cancelled' ? 'cancelled by request' : (it.args ? '' : HIDDEN);
        return l;
      };
      const rowFor = (it) => {
        const a = argCell(it), f = it.call_id ? live.find((x) => x.call_id === it.call_id) : null;
        const open = f ? h('button', { class: 'link', type: 'button', title: f.id, on: { click: () => go('live', { lf: f.id }) } }, 'open')
          : (() => { const b = h('button', { class: 'link', type: 'button', title: 'no recording for this run' }, 'open'); b.disabled = true; return b; })();
        return h('tr', {}, h('td', {}, h('span', { class: 'badge ' + (OUT[it.state] || '') }, stLabel(it.state))), h('td', {}, detail(it)), h('td', {}, a[0]), h('td', {}, a[1]), h('td', {}, a[2]),
          h('td', {}, when(it.started_t)), h('td', {}, when(it.ended_t)), h('td', {}, it.started_t && it.ended_t ? dur(it.ended_t - it.started_t) : '-'), h('td', {}, it.attempts > 1 ? String(it.attempts) : ''),
          h('td', {}, it.note ? clamp(it.note) : ''),
          h('td', {}, it.argv ? h('code', { title: it.argv.join(' ') }, argText(it.argv)) : h('span', { class: 'dim' }, HIDDEN)),
          h('td', {}, it.call_id ? open : '-'), h('td', { class: 'qres' }, resultCell(it)),
          h('td', {}, btn('Duplicate', () => post('duplicate', { id: it.id, front: false }), 'link')));
      };
      if (finLz) finLz.destroy();
      const fbody = h('tbody', {}), rows = fs; finLz = B.lazyRows(fbody, fs, rowFor, { batch: 60, key: 'queue-finished' });
      finished.replaceChildren(h('div', { class: 'label' }, 'finished'), rows.length ? h('div', { class: 'tablewrap' }, h('table', { class: 'queue' }, th('Outcome', 'Reason', 'Models', 'Ctx', 'Tests', 'Started', 'Ended', 'Duration', 'Attempts', 'Note', 'Command', 'Run', 'Result', ''), fbody), finLz.foot) : h('div', { class: 'dim' }, 'nothing finished yet'),
        keep ? h('div', { class: 'dim qcap' }, 'showing the last ' + keep + '; older items are dropped') : '');
    }
    function paint(force) {
      if (!q) return;
      const s = JSON.stringify([q, info && info.control, live.map((x) => x.id), Math.floor(nowS() / 5), calls.length, runRows.length]);
      if (!force && s === sig) return;
      if (!force && editId) return;      // do not wipe an inline edit
      sig = s; paintStatus(); paintRunning(); paintWaiting(); paintFinished(); fillSettings(false); roWrap();
    }
    async function tick() {
      if (busy) return; busy = true;
      try {
        const i = await ctl.info(); if (i.ok) info = i.j;
        const r = await ctl.api('/api/queue');
        if (r.status === 404) { q = null; sig = ''; for (const p of [running, waiting, finished]) p.replaceChildren(); status.replaceChildren(h('div', { class: 'label' }, 'queue'), h('div', { class: 'dim' }, 'The run queue is not available (start the dashboard with --control).')); }
        else if (r.ok) {
          q = r.j;
          if ((q.items || []).some((i) => i.call_id && FINISHED.includes(i.state)) && Date.now() - liveT > 5000) {
            liveT = Date.now();
            try { live = (await B.getJSON('/api/live')).files || []; } catch (e) { /* no recordings */ }
          }
          await loadResults();
          paint(false);
        }
        else msg.textContent = r.j.error || ('HTTP ' + r.status);
      } catch (e) { msg.textContent = 'poll failed: ' + (e && e.message || e); }
      busy = false;
    }
    const clock = setInterval(() => { if (tickEl && tickEl._upd) tickEl._upd(); }, 1000), timer = setInterval(tick, 2000);
    status.replaceChildren(h('div', { class: 'dim' }, 'loading...'));
    tick(); onLeave(() => { clearInterval(timer); clearInterval(clock); });
    return h('div', {}, status, msg, running, waiting, finished, form, settings);
  }
  B.register({ id: 'queue', order: 1.2, group: 'CONTROL', code: 'QU', label: 'Queue', view });
})(window.Bench);
