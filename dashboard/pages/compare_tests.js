'use strict';
/* Compare > Tests: one module, one row per individual case, one column per run (or per configuration with a pass
   rate).  Outcomes come from GET /api/cases, which returns every module's per-case results in one shape. */
(function (B) {
  const { h, S, modLabel, modOrder, modsOf, fmtTime, getJSON, update, go, trunc } = B, C = B.compare, { st, set } = C;
  const SYM = { pass: '+', fail: 'x', partial: '~', none: '·' }, WORD = { pass: 'pass', fail: 'FAIL', partial: 'partial', none: 'no data' };
  const cache = new Map();

  function fetchCases(module, runs) {
    const key = module + '|' + runs.map((r) => r.id).sort().join(',');
    let c = cache.get(key);
    if (!c) {
      c = { loading: true }; cache.set(key, c);
      getJSON('/api/cases?module=' + encodeURIComponent(module) + '&ids=' + encodeURIComponent(runs.map((r) => r.id).join(','))).then((d) => { c.loading = false; c.runs = d.runs || {}; if (S.tab === 'compare') update(); })
        .catch((e) => { c.loading = false; c.error = String(e && e.message || e); if (S.tab === 'compare') update(); });
    }
    return c;
  }

  function tabTests(f) {
    const mods = [...new Set(f.ok.flatMap((r) => modsOf(r)))].filter((m) => C.scoredModules().includes(m)).sort((a, b) => modOrder(a) - modOrder(b) || a.localeCompare(b));
    if (!mods.length) return B.emptyState('None of the shown runs finished a module with individual cases (tools, agent, hard, sast, sqli, xss, scan, scanplus, juiceshop).');
    if (!mods.includes(st.tm)) st.tm = mods[0];
    const all = f.ok.filter((r) => modsOf(r).includes(st.tm)).sort((a, b) => (a.ts < b.ts ? 1 : -1)), runs = all.slice(0, 200);
    const sel = (value, opts, label, fn) => h('label', {}, label, h('select', { 'aria-label': label, on: { change: (e) => fn(e.target.value) } }, opts.map(([k, t]) => h('option', { value: k, selected: k === value }, t))));
    const tb = h('div', { class: 'toolbar' }, sel(st.tm, mods.map((m) => [m, modLabel(m) + ' (' + f.ok.filter((r) => modsOf(r).includes(m)).length + ' runs)']), 'Module', (v) => set({ tm: v })),
      sel(st.tcol, [['run', 'one per run'], ['config', 'one per configuration (pass rate)']], 'Columns', (v) => set({ tcol: v })),
      sel(st.tsort, [['case', 'case order'], ['failed', 'most failed first'], ['differ', 'cases that differ between columns first']], 'Sort rows', (v) => set({ tsort: v })),
      h('span', { class: 'meta' }, SYM.pass + ' pass   ' + SYM.fail + ' fail   ' + SYM.partial + ' partial   ' + SYM.none + ' no per-case data'));
    const c = fetchCases(st.tm, runs);
    if (c.loading) return h('div', {}, tb, B.emptyState('Loading the cases of ' + runs.length + ' runs...'));
    if (c.error) return h('div', {}, tb, B.emptyState('Could not load the cases: ' + c.error));
    const data = (r) => c.runs[r.id] || { cases: null, note: 'no per-case data recorded for this run' };
    const withData = runs.filter((r) => data(r).cases), without = runs.filter((r) => !data(r).cases);
    // case list: union, in the order of the first run that has each case
    const order = [], label = new Map();
    for (const r of withData) for (const x of data(r).cases) if (!label.has(x.id)) { label.set(x.id, x.label); order.push(x.id); }
    const outcome = new Map(withData.map((r) => [r.id, new Map(data(r).cases.map((x) => [x.id, x]))]));
    const colsRun = runs.map((r) => ({ key: r.id, runs: [r], head: [h('button', { class: 'link', type: 'button', title: 'open run detail', on: { click: () => go('detail', { run: r.id }) } }, ...B.runTitle(r, B.shown(r) + ' @ ' + r.ctx)), ...B.laneBadges(r.lane_key ? [r.model] : []), h('span', { class: 'sub' }, fmtTime(r.ts)),
      h('span', { class: 'sub' }, trunc(C.settingText(r), 40)), data(r).cases ? null : h('span', { class: 'sub warn' }, 'no per-case data recorded for this run')] }));
    const colsCfg = C.groupConfigs(runs).map((g) => ({ key: g.key, runs: g.runs, head: [g.label, h('span', { class: 'sub' }, trunc(g.sub, 60)), h('span', { class: 'sub' }, g.runs.length + ' run' + (g.runs.length === 1 ? '' : 's') +
      (g.runs.some((r) => !data(r).cases) ? ', ' + g.runs.filter((r) => !data(r).cases).length + ' without per-case data' : ''))] }));
    const cols = st.tcol === 'config' ? colsCfg : colsRun;
    const cellOf = (col, id) => {      // -> { kind, text, title, run }
      const got = col.runs.map((r) => ({ r, x: outcome.has(r.id) ? outcome.get(r.id).get(id) : undefined })).filter((y) => y.x);
      if (!got.length) return { kind: 'none', text: SYM.none, title: col.runs.some((r) => outcome.has(r.id)) ? 'this case is not in the run\'s results' : 'no per-case data recorded', run: col.runs[0] };
      if (col.runs.length === 1) return { kind: got[0].x.outcome, text: SYM[got[0].x.outcome] || '?', title: WORD[got[0].x.outcome] + (got[0].x.detail ? ': ' + got[0].x.detail : ''), run: got[0].r };
      const np = got.filter((y) => y.x.outcome === 'pass').length, pp = got.filter((y) => y.x.outcome === 'partial').length;
      return { kind: np === got.length ? 'pass' : np + pp === 0 ? 'fail' : 'partial', text: np + '/' + got.length, title: np + ' of ' + got.length + ' runs passed' + (pp ? ', ' + pp + ' partial' : ''), run: (got.find((y) => y.x.outcome !== 'pass') || got[0]).r };
    };
    let rows = order.map((id, i) => {
      const cells = cols.map((col) => cellOf(col, id));
      const res = withData.map((r) => outcome.get(r.id).get(id)).filter(Boolean), np = res.filter((x) => x.outcome === 'pass').length, pp = res.filter((x) => x.outcome === 'partial').length;
      return { id, i, cells, np, pp, n: res.length, rate: res.length ? np / res.length : 0, differ: new Set(cells.filter((x) => x.kind !== 'none').map((x) => x.text)).size > 1 };
    });
    if (st.tsort === 'failed') rows.sort((a, b) => a.rate - b.rate || a.i - b.i);
    if (st.tsort === 'differ') rows.sort((a, b) => (b.differ ? 1 : 0) - (a.differ ? 1 : 0) || a.i - b.i);
    const sources = [...new Set(withData.map((r) => data(r).source).filter(Boolean))], extra = [...new Set(withData.map((r) => data(r).note).filter(Boolean))];
    const gBody = h('tbody', {}), gLz = B.lazyRows(gBody, rows, (row) => h('tr', {}, h('td', { class: 'wrap', title: row.id }, label.get(row.id)),
        h('td', { class: 'num', title: row.np + ' passed' + (row.pp ? ', ' + row.pp + ' partial' : '') + ' of ' + row.n + ' runs with data' }, row.n ? Math.round(row.rate * 100) + '%' : '', h('span', { class: 'sub' }, row.np + '/' + row.n + (row.pp ? ' (+' + row.pp + ' partial)' : ''))),
        row.cells.map((x) => h('td', { class: 'tc tc-' + x.kind, title: x.title }, h('button', { class: 'link', type: 'button', 'aria-label': x.title + ' - open run detail', on: { click: () => go('detail', { run: x.run.id }) } }, x.text)))), { batch: 60 });
    const grid = order.length ? h('div', {}, h('div', { class: 'tablewrap' }, h('table', { class: 'testgrid dyn-cols' }, h('thead', {}, h('tr', {}, h('th', {}, 'Case'), h('th', { class: 'num' }, 'Pass rate'), cols.map((col) => h('th', { class: 'wrap' }, col.head)))),
      gBody)), gLz.foot)
      : B.emptyState('No per-case data recorded for ' + (runs.length === 1 ? 'this run' : 'any of these ' + runs.length + ' runs') + ' of ' + modLabel(st.tm) + '.' + (without.length ? ' Reason: ' + (data(without[0]).note || '') : ''));
    return h('div', {}, tb,
      h('p', { class: 'note' }, modLabel(st.tm) + ': ' + order.length + ' cases, ' + withData.length + ' of ' + runs.length + ' runs with per-case data' + (all.length > runs.length ? ' (showing the newest ' + runs.length + ' of ' + all.length + ')' : '') +
        (sources.length ? '. Source: ' + sources.join('; ') : '') + '. A cell opens the run\'s detail page' + (['sast', 'sqli', 'xss'].includes(st.tm) ? ' (its "Code review cases" section has the model\'s answer for each case)' : '') + '.'),
      without.length && order.length ? h('div', { class: 'near' }, 'No per-case data recorded for ' + without.length + ' run' + (without.length === 1 ? '' : 's') + ': ' + trunc(without.map((r) => B.runText(r, B.shown(r) + ' @ ' + r.ctx + ' ' + fmtTime(r.ts))).join('; '), 300) + '. ' + (data(without[0]).note || '')) : null,
      extra.length ? h('p', { class: 'note' }, extra.join('; ')) : null, grid);
  }
  C.tabs.tests = tabTests;
})(window.Bench);
