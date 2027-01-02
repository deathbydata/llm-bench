'use strict';
/* Settings page: global parameters, rendered entirely from the schema that GET /api/settings returns (new keys need no page change).
   Nothing is saved until Save. A second section holds the run-queue settings, saved through the queue's own route. */
(function (B) {
  const { h, ctl } = B;
  const NOTE = 'Changes apply to the next run that starts; a run in progress keeps the settings it started with.';
  const RO = 'Settings can be changed only on the PC that runs the dashboard.';
  const QSET = [['min_free_ram_gb', 'min free RAM (GB)'], ['settle_s', 'settle (s)'], ['precheck_wait_s', 'precheck wait (s)'], ['load_retry_wait_s', 'load retry wait (s)'], ['default_time_limit_min', 'default time limit (min)'], ['keep_finished', 'finished items kept'], ['max_parallel', 'runs at once (one per lane)']];
  const num = (s) => { const n = parseFloat(s); return Number.isFinite(n) && String(s).trim() !== '' ? n : null; };
  const show = (v) => (typeof v === 'boolean' ? (v ? 'on' : 'off') : String(v));

  function view() {
    const root = h('div', { class: 'st' });
    let data = null, edits = {}, etag = '', rows = new Map(), bSave = null, bReset = null, sumEl = null, msgEl = null;

    const eff = (k) => (k in edits ? edits[k] : data.values[k]);
    const stored = (k) => data.values[k];
    // problem text for an int value ('' when fine)
    function check(f, v) {
      if (f.type !== 'int') return '';
      if (typeof v !== 'number' || !Number.isInteger(v)) return 'Enter a whole number.';
      if (typeof f.min === 'number' && v < f.min) return 'Must be at least ' + f.min + '.';
      if (typeof f.max === 'number' && v > f.max) return 'Must be at most ' + f.max + '.';
      return '';
    }
    const range = (f) => (typeof f.min === 'number' || typeof f.max === 'number' ? ' (' + (typeof f.min === 'number' ? f.min : '...') + ' to ' + (typeof f.max === 'number' ? f.max : '...') + ')' : '');
    function setMsg(text, bad) { msgEl.textContent = text || ''; msgEl.className = 'ce-msg' + (bad ? ' bad' : ''); }

    function refresh() {
      let nChg = 0, nBad = 0; const lines = [];
      for (const f of data.schema) {
        const r = rows.get(f.key); if (!r) continue;
        const v = eff(f.key), bad = check(f, v);
        r.err.textContent = bad; r.err.hidden = !bad;
        if (bad) nBad++;
        if (f.key in edits && edits[f.key] !== stored(f.key)) { nChg++; lines.push(f.label + ': ' + show(stored(f.key)) + ' -> ' + show(v)); }
        r.mark.hidden = v === f.default;
      }
      sumEl.textContent = nChg === 0 ? 'no changes' : nChg + (nChg === 1 ? ' change' : ' changes') + ': ' + lines.join('; ');
      bSave.disabled = !data.writable || nChg === 0 || nBad > 0;
      bReset.disabled = !data.writable;
    }
    function setEdit(f, v) {
      if (v === stored(f.key)) delete edits[f.key]; else edits[f.key] = v;
      setMsg('', false); refresh();
    }

    function control(f, disabled) {
      const id = 'st-' + f.key;
      if (f.type === 'bool') {
        const c = h('input', { type: 'checkbox', id, class: 'st-switch', checked: !!eff(f.key), disabled });
        c.addEventListener('change', () => setEdit(f, c.checked));
        return { el: c, set: (v) => { c.checked = !!v; } };
      }
      const c = h('input', { type: 'number', id, step: 1, disabled });
      if (typeof f.min === 'number') c.min = f.min;
      if (typeof f.max === 'number') c.max = f.max;
      c.value = eff(f.key);
      c.addEventListener('input', () => { const n = num(c.value); setEdit(f, n === null ? c.value : n); });
      return { el: c, set: (v) => { c.value = v; } };
    }

    const head = () => h('div', {}, h('h2', {}, 'Settings'), h('p', { class: 'note' }, NOTE));

    function paint(extra) {
      rows = new Map();
      const dis = !data.writable;
      const groups = [];
      for (const f of data.schema) {
        const name = f.group || 'General';
        let g = groups.find((x) => x.name === name);
        if (!g) { g = { name, fields: [] }; groups.push(g); }
        g.fields.push(f);
      }
      bSave = h('button', { class: 'btn primary', type: 'button', on: { click: save } }, 'Save');
      bReset = h('button', { class: 'btn', type: 'button', on: { click: () => {
        for (const f of data.schema) { if (f.default !== stored(f.key)) edits[f.key] = f.default; else delete edits[f.key]; rows.get(f.key).ctl.set(f.default); }
        setMsg('Form reset to defaults. Press Save to keep them.', false); refresh();
      } } }, 'Reset to defaults');
      sumEl = h('span', { class: 'ce-hint' });
      msgEl = h('span', { class: 'ce-msg', role: 'status' });
      const secs = groups.map((g) => h('div', { class: 'ce-sec' }, h('div', { class: 'label' }, g.name), g.fields.map((f) => {
        const c = control(f, dis), err = h('div', { class: 'ce-hint warn', role: 'alert' }), mark = h('span', { class: 'badge warn' }, 'changed from default');
        err.hidden = true; mark.hidden = true;
        rows.set(f.key, { ctl: c, err, mark });
        return h('div', { class: 'ce-field st-row' },
          h('div', { class: 'st-ctl' }, c.el, h('label', { class: 'st-lab', for: 'st-' + f.key }, f.label), mark),
          f.help ? h('div', { class: 'ce-hint' }, f.help) : null,
          h('div', { class: 'ce-hint' }, 'default: ' + show(f.default) + range(f)), err);
      })));
      const probs = (data.problems || []).map((p) => h('div', { class: 'ce-conflict' }, p));
      const unk = (data.unknown || []).length ? h('div', { class: 'ce-sec' }, h('div', { class: 'label' }, 'Other keys in ' + (data.path || 'settings.json')), h('div', { class: 'ce-hint' }, 'Kept as they are: ' + data.unknown.join(', '))) : null;
      const gp = h('div', { class: 'panel' }, h('div', { class: 'label' }, 'Global parameters'),
        dis ? h('p', { class: 'ce-hint warn' }, RO) : null, probs, secs, unk,
        dis ? null : h('div', { class: 'ce-bar' }, sumEl, msgEl, h('div', { class: 'ce-barbtns' }, bReset, bSave)));
      root.replaceChildren(head(), gp, queueSection());
      refresh();
      if (extra) setMsg(extra.text, extra.bad);
    }

    async function save() {
      const values = {};
      for (const k in edits) if (edits[k] !== stored(k)) values[k] = edits[k];
      bSave.disabled = true;
      const r = await ctl.api('/api/control/settings/save', { etag, values });
      if (r.status === 409) {
        const keep = edits;
        const g = await ctl.api('/api/settings');
        if (g.ok) { data = g.j; etag = g.j.etag; }
        edits = {}; for (const k in keep) if (keep[k] !== stored(k)) edits[k] = keep[k];
        paint({ text: 'The settings file changed since this page loaded. The values were reloaded; your edits are still pending. Check them, then press Save.', bad: true });
        return;
      }
      if (!r.ok) { setMsg(r.j.error || ('HTTP ' + r.status), true); refresh(); return; }
      data = r.j; etag = r.j.etag; edits = {};
      paint({ text: 'Saved. Applies to the next run that starts; a run in progress keeps the settings it started with.', bad: false });
    }

    // ------------------------------------------------------------ run queue section (same fields as the Queue page)
    let qinfo = null, qd = null;
    const qIn = new Map(QSET.map(([k, l]) => [k, h('input', { type: 'number', step: 'any', id: 'stq-' + k, 'aria-label': 'queue ' + l })]));
    const qMsg = h('div', { class: 'note', role: 'status' });
    function fillQ() { for (const [k] of QSET) if (qd && qd[k] !== undefined) qIn.get(k).value = qd[k]; }
    const qSave = h('button', { class: 'btn', type: 'button', on: { click: async () => {
      const body = {}; for (const [k] of QSET) { const n = num(qIn.get(k).value); if (n !== null) body[k] = n; }
      const r = await ctl.api('/api/control/queue/settings', body);
      if (!r.ok) { qMsg.textContent = r.j.error || ('HTTP ' + r.status); return; }
      qd = r.j.settings || qd; fillQ(); qMsg.textContent = 'Saved. ' + NOTE;
    } } }, 'Save queue settings');
    function queueSection() {
      const off = !(qinfo && qinfo.control);
      qSave.disabled = off; qSave.title = off ? ((qinfo && qinfo.reason) || 'read-only: restart with --control to launch runs') : '';
      for (const el of qIn.values()) el.disabled = off;
      fillQ();
      return h('div', { class: 'panel' }, h('div', { class: 'label' }, 'Run queue'),
        h('p', { class: 'ce-hint' }, 'How the queue waits for memory and how many finished items it keeps. The Queue page has the same controls.'),
        h('div', { class: 'params' }, QSET.map(([k, l]) => h('label', { for: 'stq-' + k }, l, qIn.get(k)))), qSave, qMsg);
    }

    async function load() {
      const gate = (t) => root.replaceChildren(head(), h('div', { class: 'panel' }, h('p', {}, t)));
      try {
        const i = await ctl.info(); qinfo = i.ok ? i.j : null;
        const q = await ctl.api('/api/queue'); qd = q.ok ? (q.j.settings || {}) : null;
        const r = await ctl.api('/api/settings');
        if (r.status === 404) { gate('Control is off: start the dashboard with --control to use the settings page.'); return; }
        if (!r.ok) { gate(r.j.error || ('HTTP ' + r.status)); return; }
        data = r.j; etag = r.j.etag; paint();
      } catch (e) { gate('Could not load the settings: ' + (e && e.message || e)); }
    }
    root.replaceChildren(h('div', { class: 'panel' }, h('div', { class: 'dim' }, 'loading...')));
    load();
    return root;
  }
  B.register({ id: 'settings', order: 1.4, group: 'CONTROL', code: 'ST', label: 'Settings', view });
})(window.Bench);
