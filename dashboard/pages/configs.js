'use strict';
/* page module: registers itself with the router in app.js (see Bench.register) */
(function (B) {
  const { h, sv, add, S, num, isBool, fmt, mlabel, modLabel, modOrder, cfgKey, cfgLabel, cfgLabelKey, fmtTime, trunc, cmp, emptyState, HINT, hintFor, statusBadge, modsOf, configs, go, update, getJSON, lazy, pre, kvList, valText } = B;

  function viewConfigs() {
    if (!S.rows.length) return emptyState('No benchmark results yet. Run', 'run-bench.cmd');
    const cfgs = configs(S.split).filter((c) => c.ok.length);
    const speed = S.metrics.filter((m) => m.headline === 'speed'), quality = S.metrics.filter((m) => m.headline === 'quality');
    const extra = S.cx.map((k) => S.reg.get(k)).filter(Boolean);
    const groups = [['Speed', speed], ['Quality', quality], ['Extra', extra]].map(([n, ms]) => [n, ms.filter((m) => cfgs.some((c) => c.ok.some((r) => num(r, m.key) !== undefined)) || n === 'Extra')]).filter(([, ms]) => ms.length);
    const allCols = groups.flatMap(([, ms]) => ms);
    const stat = (c, key) => {
      const rs = c.ok.filter((r) => num(r, key) !== undefined).sort((a, b) => cmp(a.ts, b.ts, 'desc'));
      if (!rs.length) return null;
      const vs = rs.map((r) => num(r, key));
      return { latest: vs[0], n: vs.length, min: Math.min(...vs), max: Math.max(...vs), row: rs[0] };
    };
    const stats = cfgs.map((c) => ({ c, st: new Map(allCols.map((m) => [m.key, stat(c, m.key)])) }));
    const shade = new Map();
    for (const m of allCols) {
      const vs = stats.map((x) => (x.st.get(m.key) || {}).latest).filter((v) => v !== undefined);
      const lo = Math.min(...vs), hi = Math.max(...vs);
      shade.set(m.key, (v) => (m.direction === 'neutral' || vs.length < 2 || hi === lo || v === undefined) ? '' :
        ' shade-' + Math.min(4, Math.floor((m.direction === 'higher' ? (v - lo) / (hi - lo) : (hi - v) / (hi - lo)) * 5)));
    }
    if (S.cs) stats.sort((a, b) => cmp(S.cs === '_name' ? a.c.label : S.cs === '_runs' ? a.c.ok.length : (a.st.get(S.cs) || {}).latest,
      S.cs === '_name' ? b.c.label : S.cs === '_runs' ? b.c.ok.length : (b.st.get(S.cs) || {}).latest, S.cd));
    const sortTh = (key, text, cls, title) => h('th', { class: 'sortable ' + (cls || ''), tabindex: 0, scope: 'col', title: title || text,
      on: { click: () => { if (S.cs === key) S.cd = S.cd === 'asc' ? 'desc' : 'asc'; else { S.cs = key; S.cd = 'desc'; } update(); },
        keydown: (e) => { if (e.key === 'Enter') e.target.click(); } } }, text + (S.cs === key ? (S.cd === 'asc' ? ' ▲' : ' ▼') : ''));
    const arrow = (m) => m.direction === 'higher' ? ' ↑' : m.direction === 'lower' ? ' ↓' : '';
    const hdr1 = h('tr', {}, h('th', { colspan: 2 }, ''), groups.map(([n, ms]) => h('th', { colspan: ms.length, class: 'num' }, n)));
    const hdr2 = h('tr', {}, sortTh('_name', 'Configuration'), sortTh('_runs', 'Runs', 'num'),
      allCols.map((m) => sortTh(m.key, m.label + (m.unit ? ' (' + m.unit + ')' : '') + arrow(m), 'num wrap', m.key + (m.direction === 'neutral' ? ' (not ranked)' : ' (' + m.direction + ' is better)'))));
    const rows = stats.map(({ c, st }) => h('tr', {}, h('td', {}, c.label), h('td', { class: 'num' }, String(c.ok.length)),
      allCols.map((m) => { const s = st.get(m.key);
        if (!s) return h('td', { class: 'num dim' }, '');
        return h('td', { class: 'num' + shade.get(m.key)(s.latest), title: 'latest run ' + fmtTime(s.row.ts) },
          h('button', { class: 'link', on: { click: () => go('detail', { run: s.row.id }) } }, fmt(m.key, s.latest)),
          h('span', { class: 'sub' }, 'n=' + s.n + (s.n > 1 ? ' - ' + fmt(m.key, s.min) + '–' + fmt(m.key, s.max) : ''))); })));
    const addable = S.metrics.filter((m) => m.headline === null && !S.cx.includes(m.key));
    const tb = h('div', { class: 'toolbar' },
      h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: S.split, on: { change: (e) => { S.split = e.target.checked; update(); } } }), 'split by config fingerprint'),
      h('label', {}, 'Add metric column', h('select', { on: { change: (e) => { if (e.target.value) { S.cx = S.cx.concat([e.target.value]); update(); } } } },
        h('option', { value: '' }, 'choose...'), addable.map((m) => h('option', { value: m.key }, modLabel(m.module) + ': ' + m.label)))),
      S.cx.length ? h('button', { class: 'btn', type: 'button', on: { click: () => { S.cx = []; update(); } } }, 'Remove extra columns') : null);
    return h('div', {}, tb, h('p', { class: 'note' }, 'Cells show the latest successful run; below it the number of runs and the min-max range. Shading ranks configurations within a column (darker = better; arrows show the direction; neutral metrics are not shaded). Errors and cancelled runs are excluded.'),
      cfgs.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, hdr1, hdr2), h('tbody', {}, rows))) : emptyState('No successful runs yet.'));
  }


  B.register({ id: 'configs', order: 6, group: 'EVALUATE', code: 'CF', label: 'Configurations', view: viewConfigs, needsRuns: true });
})(window.Bench);
