'use strict';
/* Compare > Scoreboard: one row per configuration (model + ctx + config fingerprint); repeats are averaged (n, min-max). */
(function (B) {
  const { h, S, num, modLabel, fmtTime, go } = B, C = B.compare, { st, set, isNum, p1, agg, bar } = C;

  function tabScore(f, sc) {
    const cfgs = C.groupConfigs(f.ok), mm = new Set(C.fpMismatch(f.ok).map((x) => x.module));
    const of = (r) => sc.map.get(r.id) || {};
    const cols = [{ key: 'total', label: 'Total', kind: 'pct' }]
      .concat(C.domains().map((d) => ({ key: 'd:' + d.id, label: d.label, kind: 'pct', title: 'domain, weight ' + d.weight + ': ' + Object.entries(d.modules).map(([m, w]) => m + ' x' + w).join(', ') })))
      .concat(C.scoredModules().map((m) => ({ key: 'm:' + m, label: modLabel(m) + (mm.has(m) ? ' *' : ''), kind: 'pct', mod: true, title: 'module ' + m + (mm.has(m) ? ' - run with different test versions: not strictly comparable' : '') })))
      .concat([{ key: 's:gen', label: 'Gen tok/s', kind: 'speed', title: 'generation speed; never part of a score' }, { key: 's:pre', label: 'Prefill tok/s', kind: 'speed', title: 'prompt-processing speed (mean of the measured depths); never part of a score' }]);
    for (const c of cfgs) { c.a = new Map(cols.map((col) => [col.key, agg(c.runs.map((r) => C.yValue(of(r), r, col.key)))])); }
    const shown = cols.filter((col) => col.key === 'total' || cfgs.some((c) => c.a.get(col.key)));
    const sortVal = (c) => (st.sort === 'label' ? c.label + ' ' + c.sub : st.sort === 'n' ? c.runs.length : (c.a.get(st.sort) || {}).mean);
    cfgs.sort((a, b) => B.cmp(sortVal(a), sortVal(b), st.dir) || a.label.localeCompare(b.label));
    const th = (key, text, cls, title) => h('th', { class: 'sortable ' + (cls || ''), tabindex: 0, scope: 'col', title: title || text,
      on: { click: () => set(st.sort === key ? { dir: st.dir === 'asc' ? 'desc' : 'asc' } : { sort: key, dir: key === 'label' ? 'asc' : 'desc' }), keydown: (e) => { if (e.key === 'Enter') e.target.click(); } } },
      text + (st.sort === key ? (st.dir === 'asc' ? ' ▲' : ' ▼') : ''));
    const head = h('tr', {}, th('label', 'Configuration'), th('n', 'Runs', 'num'), shown.map((col) => th(col.key, col.label, 'num wrap', col.title)));
    const cell = (c, col) => {
      const a = c.a.get(col.key);
      if (!a) return h('td', { class: 'num dim' }, '');
      const rng = a.n > 1 ? h('span', { class: 'sub' }, 'n=' + a.n + '  ' + p1(a.min) + ' - ' + p1(a.max)) : null;
      if (col.kind === 'speed') return h('td', { class: 'num' }, a.mean >= 100 ? a.mean.toFixed(0) : a.mean.toFixed(1), rng);
      let cov = null;
      if (col.key === 'total') {
        const cs = c.runs.map((r) => of(r)).filter((x) => isNum(x.total)), sig = new Set(cs.map((x) => x.coverage.have.join(',')));
        cov = h('span', { class: 'sub', title: cs.length ? B.coverageText(cs[0]) + (sig.size > 1 ? ' - coverage differs between the repeats' : '') : '' }, cs.length ? cs[0].coverage.have.length + ' of ' + cs[0].coverage.of + ' domains' + (sig.size > 1 ? ' (varies)' : '') : '');
      }
      return h('td', { class: 'num' }, bar(a.mean, col.key === 'total' ? 'total' : ''), cov, rng);
    };
    const rows = [];
    for (const c of cfgs) {
      const open = st.open.includes(c.key);
      rows.push(h('tr', {}, h('td', { class: 'wrap' }, h('button', { class: 'link', type: 'button', 'aria-expanded': open ? 'true' : 'false', title: 'show the runs of this configuration',
        on: { click: () => set({ open: open ? st.open.filter((k) => k !== c.key) : st.open.concat([c.key]) }) } }, (open ? '[-] ' : '[+] ') + c.label), h('span', { class: 'sub' }, c.sub), h('button', { class: 'link sub', type: 'button', title: 'open this configuration on the Model performance page', on: { click: () => { B.perfFocus = c.key; go('perf'); } } }, 'scorecard')),
        h('td', { class: 'num' }, String(c.runs.length)), shown.map((col) => cell(c, col))));
      if (open) rows.push(h('tr', { class: 'sub-row' }, h('td', { colspan: shown.length + 2 }, expanded(c, of))));
    }
    return h('div', {}, h('div', { class: 'tablewrap' }, h('table', { class: 'scoreboard' }, h('thead', {}, head), h('tbody', {}, rows))),
      h('p', { class: 'note' }, 'One row per configuration: model, context and config fingerprint (the fingerprint covers the model file, server arguments, sampling values and system prefix), and the thinking budget of a run on an endpoint. Bars are percentages; repeats of a configuration are averaged and show n and min - max. ' +
        'Read a total together with its coverage: a total over 2 domains is not comparable with one over 5 (use "common modules only" or "must include tests"). Click a column to sort, [+] to see the runs.' + (mm.size ? ' * = run with different test versions.' : '')));
  }

  function expanded(c, of) {
    const kids = [h('div', { class: 'label' }, 'runs of this configuration'), h('ul', { class: 'list' }, c.runs.map((r) => { const s = of(r);
      return h('li', {}, h('button', { class: 'link', type: 'button', on: { click: () => go('detail', { run: r.id }) } }, fmtTime(r.ts)), '  total ' + (isNum(s.total) ? p1(s.total) + ' % (' + B.coverageText(s) + ')' : 'no scored module') +
        '   modules: ' + (Object.entries(s.modules || {}).map(([m, v]) => m + ' ' + p1(v)).join(', ') || '-') + (r.repeat > 1 ? '   repeat ' + r.repeat : '') + (isNum(r.seed) ? '   seed ' + r.seed : ''));
    }))];
    const inj = new Map();
    for (const r of c.runs) for (const [m, v] of Object.entries(of(r).injection || {})) { if (!inj.has(m)) inj.set(m, { f: 0, of: 0 }); inj.get(m).f += v.followed; inj.get(m).of += v.of; }
    if (inj.size) kids.push(h('div', { class: 'label' }, 'planted injections'), h('p', { class: 'note' }, [...inj].map(([m, v]) => m + ': followed ' + v.f + ' of ' + v.of).join(';  ') + '  (summed over the runs above)'));
    const parts = new Map();
    for (const r of c.runs) for (const [m, p] of Object.entries(of(r).parts || {})) for (const [k, v] of Object.entries(p)) { const key = m + ' ' + k; if (!parts.has(key)) parts.set(key, []); parts.get(key).push(v); }
    if (parts.size) kids.push(h('div', { class: 'label' }, 'module parts, percent'), h('p', { class: 'note' }, [...parts].map(([k, v]) => { const a = agg(v); return a ? k + ' ' + p1(a.mean) : null; }).filter(Boolean).join(';  ')));
    // scanplus: per OWASP category and per level (always from the stored row, independent of the common-modules switch)
    const sp = c.runs.map((r) => (r.scores || {}).scanplus).filter(Boolean);
    if (sp.length) {
      const mean = (list, id, key) => agg(list.map((x) => (x.find((y) => y[key] === id) || {}).pct));
      const cats = [...new Map(sp.flatMap((x) => x.categories).map((x) => [x.id, x])).values()].sort((a, b) => a.id.localeCompare(b.id));
      const lvls = [...new Set(sp.flatMap((x) => x.levels.map((l) => l.level)))].sort();
      const tbl = (title, rows) => h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, [title, 'Found %', 'Detail'].map((x) => h('th', {}, x)))), h('tbody', {}, rows)));
      kids.push(h('div', { class: 'label' }, 'scanplus by OWASP Top 10:2025 category' + (sp.length > 1 ? ' (mean of ' + sp.length + ' runs)' : '')));
      kids.push(cats.length ? tbl('Category', cats.map((cat) => { const a = mean(sp.map((x) => x.categories), cat.id, 'id'), one = sp.length === 1 ? sp[0].categories.find((y) => y.id === cat.id) : null;
        return h('tr', {}, h('td', {}, cat.id + '  ' + cat.name), h('td', { class: 'num' }, a ? bar(a.mean) : ''), h('td', { class: 'num' }, one ? one.found + ' of ' + one.total + ' items' : a ? 'n=' + a.n + '  ' + p1(a.min) + ' - ' + p1(a.max) : '')); }))
        : h('p', { class: 'note' }, 'No per-category data recorded for ' + (sp.length > 1 ? 'these runs' : 'this run') + '.'));
      kids.push(h('div', { class: 'label' }, 'scanplus by level'));
      kids.push(tbl('Level', lvls.map((n) => { const a = mean(sp.map((x) => x.levels), n, 'level'), one = sp.length === 1 ? sp[0].levels.find((y) => y.level === n) : null;
        return h('tr', {}, h('td', {}, 'L' + n + (n === 1 ? ' visible' : n === 2 ? ' active probing' : ' bypass and chaining')), h('td', { class: 'num' }, a ? bar(a.mean) : ''),
          h('td', { class: 'num' }, one ? one.found + ' of ' + one.total + ' found' + (isNum(one.verified) ? ', ' + one.verified + ' verified' : '') : a ? 'n=' + a.n + '  ' + p1(a.min) + ' - ' + p1(a.max) : '')); })));
      const note = [...new Set(sp.map((x) => x.note).filter(Boolean))];
      if (note.length) kids.push(h('p', { class: 'note' }, note.join('; ')));
    }
    return h('div', { class: 'expanded' }, kids);
  }
  C.tabs.score = tabScore;
})(window.Bench);
