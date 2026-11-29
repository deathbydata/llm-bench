'use strict';
/* page module: registers itself with the router in app.js (see Bench.register) */
(function (B) {
  const { h, sv, add, S, num, isBool, fmt, mlabel, modLabel, modOrder, cfgKey, cfgLabel, cfgLabelKey, fmtTime, trunc, cmp, emptyState, HINT, hintFor, statusBadge, modsOf, configs, go, update, getJSON, lazy, pre, kvList, valText } = B;

  function niceStep(range, n) { const raw = range / n, p = Math.pow(10, Math.floor(Math.log10(raw))), f = raw / p; return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p; }
  function tsMs(ts) { const t = Date.parse(ts); return isNaN(t) ? 0 : t; }
  function fmtAxisTime(ms) { const d = new Date(ms), p = (n) => String(n).padStart(2, '0'); return p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()); }

  function lineChart(mkey, series) {
    const W = 680, H = 300, L = 54, T = 12, B = 34, direct = series.length <= 4, R = direct ? 130 : 18;
    const m = S.reg.get(mkey) || { max: null };
    const all = series.flatMap((s) => s.points);
    let vmax = Math.max(...all.map((p) => p.v), 0);
    let ymax, ticks = [];
    if (m.max) { ymax = Math.max(m.max, vmax); } else { const st = niceStep(vmax || 1, 5); ymax = Math.ceil((vmax || 1) / st) * st; }
    const step = niceStep(ymax, 5);
    for (let v = 0; v <= ymax + 1e-9; v += step) ticks.push(v);
    let t0 = Math.min(...all.map((p) => p.t)), t1 = Math.max(...all.map((p) => p.t));
    if (t1 === t0) { t0 -= 3600e3; t1 += 3600e3; }
    const X = (t) => L + (t - t0) / (t1 - t0) * (W - L - R), Y = (v) => T + (1 - v / ymax) * (H - T - B);
    const svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': mlabel(mkey) + ' over time' });
    for (const v of ticks) {
      svg.appendChild(sv('line', { class: 'gridline', x1: L, x2: W - R, y1: Y(v), y2: Y(v) }));
      svg.appendChild(sv('text', { x: L - 6, y: Y(v), 'text-anchor': 'end', 'dominant-baseline': 'middle', text: fmt(mkey, +v.toFixed(6)) }));
    }
    svg.appendChild(sv('line', { class: 'axis', x1: L, x2: W - R, y1: Y(0), y2: Y(0) }));
    for (let i = 0; i <= 3; i++) {
      const t = t0 + (t1 - t0) * i / 3;
      svg.appendChild(sv('text', { x: X(t), y: H - 12, 'text-anchor': i === 0 ? 'start' : i === 3 ? 'end' : 'middle', text: fmtAxisTime(t) }));
    }
    const cross = sv('line', { class: 'cross', x1: 0, x2: 0, y1: T, y2: H - B }); cross.style.display = 'none'; svg.appendChild(cross);
    const pts = [];
    for (const s of series) {
      const d = s.points.map((p, i) => (i ? 'L' : 'M') + X(p.t).toFixed(1) + ' ' + Y(p.v).toFixed(1)).join(' ');
      if (s.points.length > 1) svg.appendChild(sv('path', { class: 'line s' + s.slot, d }));
      for (const p of s.points) { svg.appendChild(sv('circle', { class: 'pt s' + s.slot, cx: X(p.t), cy: Y(p.v), r: 4.5 })); pts.push({ x: X(p.t), y: Y(p.v), p, s }); }
    }
    if (direct) { // end labels, nudged apart
      const ends = series.map((s) => { const p = s.points[s.points.length - 1]; return { s, x: X(p.t), y: Y(p.v) }; }).sort((a, b) => a.y - b.y);
      for (let i = 1; i < ends.length; i++) if (ends[i].y - ends[i - 1].y < 13) ends[i].y = ends[i - 1].y + 13;
      for (const e of ends) svg.appendChild(sv('text', { class: 'lbl', x: Math.min(e.x + 9, W - R + 4), y: e.y, 'dominant-baseline': 'middle', text: trunc(e.s.label, 20) }));
    }
    const tip = h('div', { class: 'tip hidden' });
    const box = h('div', { class: 'chart' }, h('h3', {}, mlabel(mkey)), svg, tip,
      series.length >= 2 ? h('div', { class: 'legend' }, series.map((s) => h('span', {}, h('span', { class: 'sw s' + s.slot }), s.label))) : null);
    svg.addEventListener('mousemove', (e) => {
      const rect = svg.getBoundingClientRect(), k = W / rect.width;
      const mx = (e.clientX - rect.left) * k, my = (e.clientY - rect.top) * k;
      let best = null, bd = 28 * 28;
      for (const q of pts) { const d = (q.x - mx) ** 2 + (q.y - my) ** 2; if (d < bd) { bd = d; best = q; } }
      if (!best) { tip.classList.add('hidden'); cross.style.display = 'none'; return; }
      cross.setAttribute('x1', best.x); cross.setAttribute('x2', best.x); cross.style.display = '';
      tip.textContent = '';
      tip.appendChild(h('div', {}, h('b', {}, best.s.label)));
      tip.appendChild(h('div', {}, fmtTime(best.p.row.ts)));
      tip.appendChild(h('div', {}, mlabel(mkey) + ': ' + fmt(mkey, best.p.v)));
      tip.classList.remove('hidden');
      const bw = box.getBoundingClientRect();
      const px = best.x / k + (rect.left - bw.left), py = best.y / k + (rect.top - bw.top);
      tip.style.left = Math.min(px + 12, bw.width - tip.offsetWidth - 4) + 'px';
      tip.style.top = Math.max(py - tip.offsetHeight - 10, 4) + 'px';
    });
    svg.addEventListener('mouseleave', () => { tip.classList.add('hidden'); cross.style.display = 'none'; });
    return box;
  }

  function viewTime() {
    if (!S.rows.length) return emptyState('No benchmark results yet. Run', 'run-bench.cmd');
    const cfgs = configs(S.split);
    const valid = new Set(cfgs.map((c) => c.key));
    let sel = S.cfg.filter((k) => valid.has(k)).slice(0, 8);
    if (!sel.length) { const c = cfgs.filter((c) => c.ok.length >= 2).sort((a, b) => b.ok.length - a.ok.length)[0] || cfgs[0]; sel = c ? [c.key] : []; }
    let mets = S.met.filter((k) => S.reg.has(k));
    if (!mets.length) mets = [S.reg.has('gen_tps') ? 'gen_tps' : (S.metrics[0] || {}).key].filter(Boolean);
    const toggle = (arr, k, on) => on ? arr.concat(arr.includes(k) ? [] : [k]) : arr.filter((x) => x !== k);
    const cfgPick = h('div', { class: 'cfgpick' }, cfgs.map((c) => h('label', { class: 'inline' },
      h('input', { type: 'checkbox', checked: sel.includes(c.key), on: { change: (e) => {
        if (e.target.checked && sel.length >= 8) { e.target.checked = false; S.note = 'At most 8 configurations can be overlaid.'; update(); return; }
        S.cfg = toggle(sel, c.key, e.target.checked); S.note = ''; update(); } } }),
      c.label + ' (' + c.ok.length + ')')));
    const byMod = new Map();
    for (const m of S.metrics) { if (!byMod.has(m.module)) byMod.set(m.module, []); byMod.get(m.module).push(m); }
    const metPick = [...byMod.keys()].sort((a, b) => modOrder(a) - modOrder(b) || a.localeCompare(b)).map((mod) =>
      h('details', { open: byMod.get(mod).some((m) => mets.includes(m.key)) }, h('summary', {}, modLabel(mod) + ' (' + byMod.get(mod).length + ')'),
        h('div', { class: 'cfgpick' }, byMod.get(mod).map((m) => h('label', { class: 'inline' },
          h('input', { type: 'checkbox', checked: mets.includes(m.key), on: { change: (e) => { S.met = toggle(mets, m.key, e.target.checked); update(); } } }), m.label)))));
    const head = h('div', { class: 'toolbar', }, h('div', {}, h('div', { class: 'meta' }, 'Configurations (runs with results) - tick several to overlay'), cfgPick),
      h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: S.split, on: { change: (e) => { S.split = e.target.checked; S.cfg = []; update(); } } }), 'split by config fingerprint'));
    const metBox = h('div', { class: 'toolbar' }, h('div', {}, h('div', { class: 'meta' }, 'Metrics (one chart each; every chart has its own axis)'), metPick));
    const charts = h('div', { class: 'charts' });
    const chosen = cfgs.filter((c) => sel.includes(c.key));
    sel.forEach((k, i) => { const c = chosen.find((x) => x.key === k); if (c) c.slot = i % 8 + 1; });
    for (const mk of mets) {
      const series = chosen.map((c) => ({ label: c.label, slot: c.slot, points: c.ok.filter((r) => num(r, mk) !== undefined)
        .map((r) => ({ t: tsMs(r.ts), v: num(r, mk), row: r })).sort((a, b) => a.t - b.t) })).filter((s) => s.points.length);
      charts.appendChild(series.length ? lineChart(mk, series) : h('div', { class: 'chart' }, h('h3', {}, mlabel(mk)),
        emptyState('No results for this metric in the selected configurations.' + (S.reg.get(mk) && HINT[S.reg.get(mk).module] ? ' Run ' : ''), S.reg.get(mk) && HINT[S.reg.get(mk).module] ? HINT[S.reg.get(mk).module] : '')));
    }
    const excl = chosen.flatMap((c) => c.rows.filter((r) => r.status !== 'ok'));
    const plotted = chosen.flatMap((c) => c.ok.slice().sort((a, b) => cmp(a.ts, b.ts, 'desc')).map((r) => h('tr', {},
      h('td', {}, h('button', { class: 'link', on: { click: () => go('detail', { run: r.id }) } }, fmtTime(r.ts))),
      h('td', {}, c.label), mets.map((m) => h('td', { class: 'num' }, fmt(m, num(r, m)))))));
    const tbl = chosen.length ? h('div', {}, h('h2', {}, 'Runs plotted (data table)'),
      h('div', { class: 'tablewrap' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Configuration'), mets.map((m) => h('th', { class: 'num' }, mlabel(m))))),
        h('tbody', {}, plotted)))) : null;
    return h('div', {}, head, metBox, S.note ? h('div', { class: 'note' }, S.note) : null, charts,
      h('h2', {}, 'Excluded: errors and cancelled runs (' + excl.length + ')'),
      excl.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('tbody', {}, excl.map((r) => h('tr', { class: r.status }, h('td', {}, fmtTime(r.ts)), h('td', {}, cfgLabel(r, S.split)), h('td', {}, statusBadge(r)), h('td', { class: 'wrap' }, r.status === 'error' ? trunc(r.error, 200) : '')))))) : h('p', { class: 'note' }, 'None for the selected configurations.'),
      tbl);
  }


  B.register({ id: 'time', order: 5, group: 'EVALUATE', code: 'OT', label: 'Over time', view: viewTime, needsRuns: true });
})(window.Bench);
