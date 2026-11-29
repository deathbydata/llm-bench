'use strict';
/* page module: registers itself with the router in app.js (see Bench.register) */
(function (B) {
  const { h, sv, add, S, num, isBool, fmt, mlabel, modLabel, modOrder, cfgKey, cfgLabel, cfgLabelKey, fmtTime, trunc, cmp, emptyState, HINT, hintFor, statusBadge, modsOf, configs, go, update, getJSON, lazy, pre, kvList, valText } = B;

  function cfgDiffRows(runs) {
    const defs = [
      ['Run time', (r) => fmtTime(r.ts)], ['Status', (r) => r.status === 'ok' ? 'ok' : r.status + (r.error && r.status === 'error' ? ': ' + trunc(r.error, 80) : '')],
      ['Model', (r) => r.model], ['Context', (r) => r.ctx],
      ['Modules run', (r) => modsOf(r).join(', ')], ['Tests (declared)', (r) => r.tests || ''],
      ['Temperature', (r) => r.temperature], ['Seed', (r) => r.seed], ['Repeat', (r) => r.repeat],
      ['Config fingerprint', (r) => r.config_fp || ''],
    ];
    const extra = new Set();
    for (const r of runs) for (const k of Object.keys(r)) {
      if (/args|server|cmd/i.test(k) && k !== 'module_status' && (typeof r[k] === 'string' || Array.isArray(r[k]) || (r[k] && typeof r[k] === 'object'))) extra.add(k);
    }
    for (const k of extra) defs.push(['Server: ' + k, (r) => r[k] === undefined ? '' : (typeof r[k] === 'string' ? r[k] : JSON.stringify(r[k]))]);
    if (runs.some((r) => r.module_fps)) {
      const mods = new Set(runs.flatMap((r) => Object.keys(r.module_fps || {})));
      for (const m of [...mods].sort()) defs.push(['Module fingerprint: ' + m, (r) => (r.module_fps || {})[m] || '']);
    }
    return defs.map(([label, fn]) => {
      const vals = runs.map((r) => { const v = fn(r); return v === undefined || v === null ? '' : String(v); });
      return { label, vals, diff: new Set(vals).size > 1 };
    });
  }
  function viewCompare() {
    const runs = S.sel.map((id) => S.rows.find((r) => r.id === id)).filter(Boolean);
    if (runs.length < 2) return emptyState('Select 2 to 6 runs on the Runs tab (checkboxes), then press "Compare selected". Selected so far: ' + runs.length + '.');
    const cols = runs.length;
    const thead = h('tr', {}, h('th', {}, 'Metric'), runs.map((r, i) => h('th', { class: 'num wrap' }, (i === 0 ? 'A (base) ' : String.fromCharCode(65 + i) + ' '),
      h('span', { class: 'sub' }, r.model + ' @ ' + r.ctx), h('span', { class: 'sub' }, fmtTime(r.ts)))));
    const body = [];
    body.push(h('tr', { class: 'group' }, h('td', { colspan: cols + 1 }, 'Configuration (cells that differ are highlighted)')));
    for (const d of cfgDiffRows(runs)) body.push(h('tr', {}, h('td', {}, d.label), d.vals.map((v) => h('td', { class: 'num wrap' + (d.diff ? ' diff' : '') }, v))));
    const present = S.metrics.filter((m) => runs.some((r) => num(r, m.key) !== undefined));
    const byMod = new Map();
    for (const m of present) { if (!byMod.has(m.module)) byMod.set(m.module, []); byMod.get(m.module).push(m); }
    const mods = [...byMod.keys()].sort((a, b) => modOrder(a) - modOrder(b) || a.localeCompare(b));
    for (const mod of mods) {
      body.push(h('tr', { class: 'group' }, h('td', { colspan: cols + 1 }, modLabel(mod))));
      for (const m of byMod.get(mod)) {
        const vals = runs.map((r) => num(r, m.key));
        const have = vals.filter((v) => v !== undefined);
        let best;
        if (m.direction !== 'neutral' && have.length >= 2 && new Set(have).size > 1) best = m.direction === 'higher' ? Math.max(...have) : Math.min(...have);
        const base = vals[0], bool = isBool(m.key);
        body.push(h('tr', {}, h('td', { title: m.key }, mlabel(m.key)), vals.map((v, i) => {
          if (v === undefined) return h('td', { class: 'num dim' }, '');
          let dl = null;
          if (i > 0 && base !== undefined && !bool) {
            const d = v - base, pct = base !== 0 ? d / Math.abs(base) * 100 : null;
            const good = m.direction === 'neutral' || d === 0 ? '' : ((d > 0) === (m.direction === 'higher') ? ' good' : ' bad');
            const txt = (d > 0 ? '+' : d < 0 ? '−' : '') + fmt(m.key, Math.abs(d)) + (pct === null ? '' : ' (' + (pct > 0 ? '+' : pct < 0 ? '−' : '') + Math.abs(pct).toFixed(1) + '%)');
            dl = h('span', { class: 'sub delta' + good }, d === 0 ? '= same as A' : txt + ' vs A');
          }
          return h('td', { class: 'num' }, h('span', { class: best !== undefined && v === best ? 'best' : '' }, fmt(m.key, v)), dl);
        })));
      }
    }
    if (!present.length) body.push(h('tr', {}, h('td', { colspan: cols + 1 }, 'No numeric results in the selected runs.')));
    return h('div', {}, h('p', { class: 'note' }, 'Best value per row is starred (by the metric\'s direction; neutral metrics are not ranked). Differences are shown against run A. Blank = module not run.'),
      h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, thead), h('tbody', {}, body))));
  }


  B.register({ id: 'compare', order: 4, group: 'EVALUATE', code: 'CP', label: 'Compare', view: viewCompare, needsRuns: true });
})(window.Bench);
