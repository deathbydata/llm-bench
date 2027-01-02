'use strict';
/* Compare > Trends: a score (or a speed) against one setting.  One line per model; a point is the mean over the runs
   with that x value, whiskers show min - max.  A point whose runs differ in any OTHER setting from the model's usual
   ones is drawn hollow and labelled "mixed", so a line never silently mixes configurations. */
(function (B) {
  const { h, sv, S, trunc } = B, C = B.compare, { st, set, isNum, p1, agg } = C;
  const W = 780, H = 330, L = 48, R = 150, T = 16, BT = 46;

  function tabTrends(f, sc) {
    const xs = C.SETTINGS.map(([k, label]) => [k, label]), ys = C.yOptions();
    if (!xs.some(([k]) => k === st.tx)) st.tx = 'temperature';
    if (!ys.some(([k]) => k === st.ty)) st.ty = 'total';
    const xLabel = xs.find(([k]) => k === st.tx)[1], yLabel = ys.find(([k]) => k === st.ty)[1], isPct = !st.ty.startsWith('s:');
    const others = C.SETTINGS.filter(([k]) => k !== st.tx);
    const sig = (r) => others.map(([k]) => C.settingVal(r, k)).join('|');
    let noX = 0, noY = 0;
    const byModel = new Map();
    for (const r of f.ok) {
      const x = C.settingVal(r, st.tx), y = C.yValue(sc.map.get(r.id), r, st.ty);
      if (x === '' || x === 'not recorded') { noX++; continue; }
      if (!isNum(y)) { noY++; continue; }
      if (!byModel.has(B.shown(r))) byModel.set(B.shown(r), []);
      byModel.get(B.shown(r)).push({ r, x, y, sig: sig(r) });
    }
    const xvals = [...new Set([...byModel.values()].flat().map((p) => p.x))].sort((a, b) => (isNaN(a) ? (isNaN(b) ? a.localeCompare(b) : -1) : isNaN(b) ? 1 : a - b));
    const series = [...byModel].sort((a, b) => a[0].localeCompare(b[0])).map(([model, pts], i) => {
      const count = new Map(); for (const p of pts) count.set(p.sig, (count.get(p.sig) || 0) + 1);
      const ref = [...count].sort((a, b) => b[1] - a[1])[0][0].split('|');
      const points = xvals.map((x) => {
        const mine = pts.filter((p) => p.x === x); if (!mine.length) return null;
        const diff = others.filter((_o, j) => mine.some((p) => p.sig.split('|')[j] !== ref[j])).map(([, label]) => label);
        return { x, a: agg(mine.map((p) => p.y)), runs: mine.map((p) => p.r), mixed: diff.length > 0, diff };
      }).filter(Boolean);
      return { model, slot: (i % 8) + 1, points, ref: others.map(([, label], j) => label + ' ' + ref[j]).join(', ') };
    });
    const sel = (value, opts, label, fn) => h('label', {}, label, h('select', { 'aria-label': label, on: { change: (e) => fn(e.target.value) } }, opts.map(([k, t]) => h('option', { value: k, selected: k === value }, t))));
    const tb = h('div', { class: 'toolbar' }, sel(st.tx, xs, 'X: setting', (v) => set({ tx: v })), sel(st.ty, ys, 'Y: score or speed', (v) => set({ ty: v })),
      h('span', { class: 'meta' }, 'points = mean over the runs with that value; whiskers = min - max; hollow = mixed'));
    const all = series.flatMap((s) => s.points);
    if (!all.length) return h('div', {}, tb, B.emptyState('No shown run has both a recorded ' + xLabel + ' and a ' + yLabel + ' value. ' + (noX ? noX + ' runs have no recorded ' + xLabel + '. ' : '') + (noY ? noY + ' runs have no ' + yLabel + '.' : '')));
    const ymax = isPct ? 100 : Math.max(...all.map((p) => p.a.max)) * 1.1 || 1;
    const X = (i, k, n) => L + (i + 0.5) * (W - L - R) / xvals.length + (k - (n - 1) / 2) * 7, Y = (v) => T + (1 - v / ymax) * (H - T - BT);
    const svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': yLabel + ' against ' + xLabel + ', one line per model' });
    for (let i = 0; i <= 4; i++) { const v = ymax * i / 4;
      svg.appendChild(sv('line', { class: i ? 'gridline' : 'axis', x1: L, x2: W - R, y1: Y(v), y2: Y(v) }));
      svg.appendChild(sv('text', { x: L - 6, y: Y(v), 'text-anchor': 'end', 'dominant-baseline': 'middle', text: isPct ? String(Math.round(v)) : v >= 100 ? v.toFixed(0) : v.toFixed(1) }));
    }
    xvals.forEach((x, i) => svg.appendChild(sv('text', { x: X(i, 0, 1), y: H - BT + 16, 'text-anchor': 'middle', text: trunc(x, 12) })));
    svg.appendChild(sv('text', { x: (L + W - R) / 2, y: H - 8, 'text-anchor': 'middle', class: 'lbl', text: xLabel + (xvals.length > 1 ? '  (evenly spaced, not to scale)' : '') }));
    series.forEach((s, k) => {
      const pos = s.points.map((p) => ({ p, x: X(xvals.indexOf(p.x), k, series.length), y: Y(p.a.mean) }));
      if (pos.length > 1) svg.appendChild(sv('path', { class: 'line s' + s.slot, d: pos.map((q, i) => (i ? 'L' : 'M') + q.x.toFixed(1) + ' ' + q.y.toFixed(1)).join(' ') }));
      for (const q of pos) {
        if (q.p.a.n > 1) svg.appendChild(sv('line', { class: 'whisk s' + s.slot, x1: q.x, x2: q.x, y1: Y(q.p.a.min), y2: Y(q.p.a.max) }));
        const c = sv('circle', { class: 'tpt s' + s.slot + (q.p.mixed ? ' mixed' : ''), cx: q.x, cy: q.y, r: 5 });
        c.appendChild(sv('title', { text: s.model + '\n' + xLabel + ' = ' + q.p.x + '\n' + yLabel + ' ' + p1(q.p.a.mean) + (q.p.a.n > 1 ? '  (min ' + p1(q.p.a.min) + ', max ' + p1(q.p.a.max) + ')' : '') + '\nn = ' + q.p.a.n + ' run' + (q.p.a.n === 1 ? '' : 's') +
          (q.p.mixed ? '\nMIXED: these runs differ from the rest of the line in ' + q.p.diff.join(', ') : '') }));
        svg.appendChild(c);
        if (q.p.mixed) svg.appendChild(sv('text', { class: 'mixedlbl', x: q.x + 7, y: q.y - 7, text: 'mixed' }));
      }
      const last = pos[pos.length - 1];
      svg.appendChild(sv('text', { class: 'lbl s' + s.slot, x: W - R + 8, y: T + 12 + k * 15, text: trunc(s.model, 20) }));
      if (last) svg.appendChild(sv('line', { class: 'leader s' + s.slot, x1: last.x + 6, x2: W - R + 4, y1: last.y, y2: T + 8 + k * 15 }));
    });
    const anyMixed = all.some((p) => p.mixed);
    const table = h('div', { class: 'tablewrap' }, h('table', { class: 'cmp-trends' }, h('thead', {}, h('tr', {}, ['Model', xLabel, yLabel + ' (mean)', 'Min - max', 'Runs', 'Mixed (differs in)'].map((x) => h('th', {}, x)))),
      h('tbody', {}, series.flatMap((s) => s.points.map((p) => h('tr', {}, h('td', {}, h('span', { class: 'sw s' + s.slot }), s.model), h('td', { class: 'num' }, p.x), h('td', { class: 'num' }, p1(p.a.mean)),
        h('td', { class: 'num' }, p.a.n > 1 ? p1(p.a.min) + ' - ' + p1(p.a.max) : ''),
        h('td', { class: 'num' }, p.runs.map((r, i) => [i ? ', ' : '', h('button', { class: 'link', type: 'button', title: B.fmtTime(r.ts), on: { click: () => B.go('detail', { run: r.id }) } }, String(i + 1))])),
        h('td', { class: 'wrap' }, p.mixed ? h('span', { class: 'badge warn' }, 'MIXED') : '', p.mixed ? ' ' + p.diff.join(', ') : '')))))));
    return h('div', {}, tb, h('div', { class: 'chart' }, h('h3', {}, yLabel + ' against ' + xLabel), svg,
      h('div', { class: 'legend' }, series.map((s) => h('span', { title: 'usual other settings of this line: ' + s.ref }, h('span', { class: 'sw s' + s.slot }), s.model)))),
      anyMixed ? h('div', { class: 'near' }, 'Some points are MIXED: their runs differ from the rest of that model\'s line in another setting (listed in the table), so the line is not a clean comparison there. Hold the other settings fixed with the filters above.') : null,
      (noX || noY) ? h('p', { class: 'note' }, (noX ? noX + ' shown run' + (noX === 1 ? ' has' : 's have') + ' no recorded ' + xLabel + ' and ' + (noX === 1 ? 'is' : 'are') + ' left out' + (st.tx === 'reasoning' ? ' (the reasoning budget is read from the run\'s live recording; runs without one have none)' : '') + '. ' : '') +
        (noY ? noY + ' shown run' + (noY === 1 ? ' has' : 's have') + ' no ' + yLabel + ' value.' : '')) : null,
      h('p', { class: 'note' }, 'Hover a point for its numbers. Speed never enters a score; it is offered here only as a y value of its own.'), table);
  }
  C.tabs.trends = tabTrends;
})(window.Bench);
