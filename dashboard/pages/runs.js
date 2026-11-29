'use strict';
/* page module: registers itself with the router in app.js (see Bench.register) */
(function (B) {
  const { h, sv, add, S, num, isBool, fmt, mlabel, modLabel, modOrder, cfgKey, cfgLabel, cfgLabelKey, fmtTime, trunc, cmp, emptyState, HINT, hintFor, statusBadge, modsOf, configs, go, update, getJSON, lazy, pre, kvList, valText } = B;

  function ratio(r, mod) {
    const tp = num(r, mod + '_tp'); if (tp === undefined) return null;
    const mx = (S.reg.get(mod + '_tp') || {}).max;
    const f1 = num(r, mod + '_f1');
    return { main: tp + (mx ? '/' + mx : ''), sub: f1 === undefined ? '' : 'F1 ' + f1.toFixed(3), sort: tp };
  }
  const COLS = [
    { id: 'ts', label: 'Time', sort: (r) => r.ts, cell: (r) => h('button', { class: 'link', on: { click: () => go('detail', { run: r.id }) } }, fmtTime(r.ts)) },
    { id: 'model', label: 'Model', sort: (r) => r.model, cell: (r) => r.model },
    { id: 'ctx', label: 'Ctx', num: 1, sort: (r) => r.ctx, cell: (r) => String(r.ctx) },
    { id: 'mods', label: 'Modules', sort: (r) => modsOf(r).length, cell: (r) => modsOf(r).map((m) => h('span', { class: 'badge', title: modLabel(m) }, m)) },
    { id: 'gen', label: 'Gen tok/s', num: 1, sort: (r) => num(r, 'gen_tps'), cell: (r) => fmt('gen_tps', num(r, 'gen_tps')) },
    { id: 'pp', label: 'Prefill tok/s 25/50/80 | recall', sort: (r) => num(r, 'pp_80'), cell: (r) => {
      const ks = ['25', '50', '80']; const have = ks.filter((k) => num(r, 'pp_' + k) !== undefined || num(r, 'recall_' + k) !== undefined);
      if (!have.length) return '';
      const pps = ks.map((k) => num(r, 'pp_' + k) === undefined ? '-' : fmt('pp_' + k, num(r, 'pp_' + k))).join(' / ');
      const rec = ks.map((k) => num(r, 'recall_' + k) === undefined ? '-' : (num(r, 'recall_' + k) ? 'Y' : 'N')).join('');
      return [pps, h('span', { class: 'sub' }, 'recall ' + rec)];
    } },
    { id: 'tools', label: 'Tools /10', num: 1, sort: (r) => num(r, 'tools_ok'), cell: (r) => num(r, 'tools_ok') === undefined ? '' : num(r, 'tools_ok') + '/' + (r.tools_total || 10) },
    { id: 'agent', label: 'Agent /4', num: 1, sort: (r) => num(r, 'agent_score'), cell: (r) => num(r, 'agent_score') === undefined ? '' : num(r, 'agent_score') + '/4' },
    { id: 'hard', label: 'Hard /10 (flags /11)', num: 1, sort: (r) => num(r, 'hard_score'), cell: (r) => {
      if (num(r, 'hard_score') === undefined) return '';
      const f = num(r, 'hard_flags_seen');
      return [num(r, 'hard_score') + '/10', f === undefined ? null : h('span', { class: 'sub' }, 'flags ' + f + '/11')];
    } },
    ...['sast', 'sqli', 'xss'].map((m) => ({ id: m, label: m.toUpperCase() === 'SQLI' ? 'SQLi TP, F1' : m.toUpperCase() + ' TP, F1', num: 1,
      sort: (r) => { const x = ratio(r, m); return x ? x.sort : undefined; },
      cell: (r) => { const x = ratio(r, m); return x ? [x.main, h('span', { class: 'sub' }, x.sub)] : ''; } })),
    { id: 'scan', label: 'Scan found', num: 1, sort: (r) => num(r, 'scan_found'), cell: (r) => num(r, 'scan_found') === undefined ? '' : num(r, 'scan_found') + '/' + (num(r, 'scan_total') || 7) },
    { id: 'status', label: 'Status', sort: (r) => r.status === 'ok' ? 0 : 1, cell: (r) => r.status === 'ok' ? '' : [statusBadge(r), r.status === 'error' ? h('span', { class: 'sub' }, trunc(r.error, 70)) : null] },
  ];

  function filterRows() {
    const f = S.f;
    return S.rows.filter((r) => {
      if (f.model && r.model !== f.model) return false;
      if (f.ctx && String(r.ctx) !== f.ctx) return false;
      if (f.mod && !modsOf(r).includes(f.mod)) return false;
      const d = (r.ts || '').slice(0, 10);
      if (f.from && d < f.from) return false;
      if (f.to && d > f.to) return false;
      if (f.hide && r.status !== 'ok') return false;
      return true;
    });
  }
  function selectEl(label, value, options, onchange) {
    const sel = h('select', { on: { change: (e) => onchange(e.target.value) } }, h('option', { value: '' }, 'all'),
      options.map((o) => h('option', { value: String(o), selected: String(o) === value }, String(o))));
    sel.value = value;
    return h('label', {}, label, sel);
  }
  function viewRuns() {
    if (!S.rows.length) return emptyState('No benchmark results found in ' + S.dir + '. Run', 'run-bench.cmd');
    const models = [...new Set(S.rows.map((r) => r.model))].sort();
    const ctxs = [...new Set(S.rows.map((r) => r.ctx))].sort((a, b) => a - b);
    const mods = [...new Set(S.rows.flatMap(modsOf))].sort((a, b) => modOrder(a) - modOrder(b) || a.localeCompare(b));
    const tb = h('div', { class: 'toolbar' },
      selectEl('Model', S.f.model, models, (v) => { S.f.model = v; update(); }),
      selectEl('Context', S.f.ctx, ctxs, (v) => { S.f.ctx = v; update(); }),
      selectEl('Module run', S.f.mod, mods, (v) => { S.f.mod = v; update(); }),
      h('label', {}, 'From', h('input', { type: 'date', value: S.f.from, on: { change: (e) => { S.f.from = e.target.value; update(); } } })),
      h('label', {}, 'To', h('input', { type: 'date', value: S.f.to, on: { change: (e) => { S.f.to = e.target.value; update(); } } })),
      h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: S.f.hide, on: { change: (e) => { S.f.hide = e.target.checked; update(); } } }), 'hide errors/cancelled'),
      h('button', { class: 'btn', type: 'button', on: { click: () => { S.f = { model: '', ctx: '', mod: '', from: '', to: '', hide: false }; update(); } } }, 'Clear filters'),
      h('span', { class: 'spacer' }),
      h('span', { class: 'meta' }, S.sel.length + ' selected'),
      h('button', { class: 'btn', type: 'button', disabled: !S.sel.length, on: { click: () => { S.sel = []; update(); } } }, 'Clear selection'),
      h('button', { class: 'btn primary', type: 'button', disabled: S.sel.length < 2, on: { click: () => go('compare') } }, 'Compare selected'));
    const rows = filterRows();
    const col = COLS.find((c) => c.id === S.rs) || COLS[0];
    rows.sort((a, b) => cmp(col.sort(a), col.sort(b), S.rd) || cmp(a.ts, b.ts, 'desc'));
    const head = h('tr', {}, h('th', {}, 'Cmp'), COLS.map((c) => h('th', {
      class: 'sortable' + (c.num ? ' num' : ''), tabindex: 0, scope: 'col', title: 'Sort by ' + c.label,
      'aria-label': 'Sort by ' + c.label,
      on: { click: () => { if (S.rs === c.id) S.rd = S.rd === 'asc' ? 'desc' : 'asc'; else { S.rs = c.id; S.rd = 'desc'; } update(); },
        keydown: (e) => { if (e.key === 'Enter') e.target.click(); } } },
      c.label + (S.rs === c.id ? (S.rd === 'asc' ? ' ▲' : ' ▼') : ''))));
    const body = rows.map((r) => {
      const on = S.sel.includes(r.id);
      return h('tr', { class: (r.status !== 'ok' ? r.status : '') + (on ? ' sel' : '') },
        h('td', {}, h('input', { type: 'checkbox', checked: on, 'aria-label': 'select run ' + r.id, on: { change: (e) => {
          if (e.target.checked) { if (S.sel.length >= 6) { e.target.checked = false; S.note = 'At most 6 runs can be compared.'; update(); return; } S.sel.push(r.id); }
          else S.sel = S.sel.filter((x) => x !== r.id);
          S.note = ''; update(); } } })),
        COLS.map((c) => h('td', { class: c.num ? 'num' : '' }, c.cell(r))));
    });
    const missing = ['hard', 'sast', 'sqli', 'xss', 'scan'].filter((m) => !S.rows.some((r) => modsOf(r).includes(m)));
    return h('div', {}, tb,
      S.note ? h('div', { class: 'note' }, S.note) : null,
      rows.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, head), h('tbody', {}, body)))
        : emptyState('No rows match the filters.'),
      h('p', { class: 'note' }, rows.length + ' of ' + S.rows.length + ' rows. Blank cells mean the module was not run.'),
      missing.length ? h('p', { class: 'note' }, 'No results yet for: ' + missing.map((m) => m + ' (' + hintFor(m) + ')').join('; ')) : null);
  }


  B.register({ id: 'runs', order: 3, group: 'OBSERVE', code: 'RN', label: 'Runs', view: viewRuns, needsRuns: true });
})(window.Bench);
