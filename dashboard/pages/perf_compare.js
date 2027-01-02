'use strict';
/* Model performance, side by side: B.perf.compare(items, { onRemove, domains, labels }) returns the compare element.
   items are configurations and single runs (built in perf.js); domains is data.scoring.domains, labels the module names.
   Deltas are against the baseline column (the first unless set).  The toggles and the baseline outlive a repaint. */
(function (B) {
  const { fmtDur } = B;
  const view = { base: null, shared: false, diff: false, stats: false };
  const isNum = (v) => typeof v === 'number' && isFinite(v);
  const wmean = (pairs) => { const p = pairs.filter((x) => isNum(x[0])); const w = p.reduce((a, x) => a + x[1], 0); return w ? p.reduce((a, x) => a + x[0] * x[1], 0) / w : null; };

  B.perf.compare = function (items, opts) {
    const { h, p1, p0, kfmt, clamp, openInCompare } = B.perf.util;
    const domains = opts.domains || [], labels = opts.labels || {};
    const scoring = domains.filter((d) => d.kind !== 'injection');
    const of = domains.filter((d) => d.weight).length;
    const root = h('div', { class: 'px-cmp' });
    const point = (v) => (isNum(v) ? { mean: v, min: v, max: v, n: 1 } : null);
    const statLine = (it, m) => {
      if (!it.stats) return 'no per-run statistics';
      const s = it.stats[m] || {}, out = [];
      if (s.seconds) out.push(fmtDur(s.seconds.mean));
      if (s.turns) out.push(p0(s.turns.mean) + ' turns');
      if (s.gen_tokens) out.push(kfmt(s.gen_tokens.mean) + ' gen');
      if (s.prompt_tokens) out.push(kfmt(s.prompt_tokens.mean) + ' processed');
      return out.length ? out.join('  \u00b7  ') : 'no recording';
    };
    function draw() {
      const held = document.activeElement && root.contains(document.activeElement) ? document.activeElement.getAttribute('data-f') : null;
      const base = items.find((i) => i.id === view.base) || items[0];
      const mods = [...new Set(scoring.flatMap((d) => Object.keys(d.modules)))];
      const shared = mods.filter((m) => items.every((it) => it.mo[m]));
      const domShared = (it, d) => wmean(Object.keys(d.modules).filter((m) => shared.includes(m)).map((m) => [it.mo[m].mean, d.modules[m]]));
      const totShared = (it) => wmean(scoring.map((d) => [domShared(it, d), d.weight]));
      const numRow = (label, kind, get, note, sub) => {
        const vals = items.map(get), have = vals.filter(Boolean).map((v) => v.mean), bv = get(base);
        const best = have.length > 1 && new Set(have.map(p1)).size > 1 ? Math.max(...have) : null;
        const equal = have.length === items.length && new Set(have.map(p1)).size === 1;
        const cells = items.map((it, i) => {
          const v = vals[i];
          if (!v) return h('td', {}, h('span', { class: 'px-sub' }, 'not run'));
          const d = it !== base && bv ? v.mean - bv.mean : null, star = best !== null && p1(v.mean) === p1(best);
          const bar = h('div', { class: 'pm-track' + (it === base ? '' : ' other'), role: 'img', 'aria-label': p1(v.mean) + ' percent' });
          const fill = h('div', { class: 'pm-fill' }); fill.style.width = Math.max(1, clamp(v.mean)).toFixed(1) + '%'; bar.appendChild(fill);
          if (v.max > v.min) { const r = h('div', { class: 'pm-range' }); r.style.left = v.min.toFixed(1) + '%'; r.style.width = (v.max - v.min).toFixed(1) + '%'; bar.appendChild(r); }
          const flat = d !== null && Math.abs(d) < 0.05;
          return h('td', {}, h('div', { class: 'px-cell' }, h('span', { class: 'px-cval' + (star ? ' best' : '') }, (star ? '\u2605 ' : '') + p1(v.mean)), bar,
            h('span', { class: 'px-delta ' + (d === null || flat ? '' : d > 0 ? 'up' : 'down') }, d === null ? '' : flat ? '= 0.0' : (d > 0 ? '\u25b2 +' : '\u25bc \u2212') + p1(Math.abs(d)))),
            sub && view.stats ? h('div', { class: 'px-sub' }, sub(it)) : null);
        });
        return { equal, tr: h('tr', { class: 'px-r-' + kind }, h('th', { scope: 'row' }, label, note ? h('div', { class: 'px-sub' }, note) : null), cells) };
      };
      const txtRow = (label, get) => {
        const b = get(base);
        return { label, equal: items.every((it) => get(it) === b), tr: h('tr', { class: 'px-r-meta' }, h('th', { scope: 'row' }, label), items.map((it) => h('td', { class: get(it) === b ? '' : 'px-amber' }, (get(it) === b ? '' : '\u2260 ') + get(it)))) };
      };
      const meta = [txtRow('Context', (i) => String(i.ctx)), txtRow('Suite', (i) => i.suite || 'no suite'), txtRow('Settings', (i) => i.settings || 'not recorded'), txtRow('Runs', (i) => String(i.n)),
        txtRow('Coverage', (i) => i.cov + ' of ' + of + ' domains'), txtRow('Speed', (i) => (isNum(i.tps) ? p1(i.tps) + ' tok/s' : 'not measured'))];
      const differing = meta.slice(0, 3).filter((r) => !r.equal).map((r) => r.label.toLowerCase());
      let rows = meta.slice();
      rows.push(view.shared
        ? numRow('Total on the ' + shared.length + ' shared test' + (shared.length === 1 ? '' : 's'), 'total', (it) => point(totShared(it)), shared.length ? shared.map((m) => labels[m] || m).join(', ') : 'These have no test in common')
        : numRow('Total', 'total', (it) => it.total, 'as scored, each over its own coverage'));
      for (const d of domains) {
        const inj = d.kind === 'injection';
        if (view.shared && inj) continue;
        const mine = inj ? [] : Object.keys(d.modules).filter((m) => (view.shared ? shared.includes(m) : items.some((it) => it.mo[m])));
        if (view.shared ? !mine.length : !items.some((it) => isNum(it.d[d.id]))) continue;
        rows.push(numRow(d.label, 'dom', (it) => point(view.shared ? domShared(it, d) : it.d[d.id])));
        for (const m of mine) rows.push(numRow(labels[m] || m, 'mod', (it) => it.mo[m] || null, '', (it) => statLine(it, m)));
      }
      if (view.diff) rows = rows.filter((r) => !r.equal);
      const toggle = (key, label) => h('button', { class: 'px-pill', type: 'button', 'data-f': 't|' + key, 'aria-pressed': String(view[key]), on: { click: () => { view[key] = !view[key]; draw(); } } }, label);
      const nc = items.filter((i) => i.kind === 'config').length;
      const head = h('tr', {}, h('th', { scope: 'col' }, h('span', { class: 'px-sub' }, 'Deltas are against the baseline column')), items.map((it) => h('th', { scope: 'col', class: it === base ? 'base' : '' },
        h('div', {}, h('span', { class: 'badge' + (it.kind === 'run' ? ' warn' : '') }, it.kind === 'run' ? 'SINGLE RUN' : 'CONFIG \u00b7 ' + it.n + (it.n === 1 ? ' RUN' : ' RUNS')), it === base ? h('span', { class: 'px-base' }, 'BASELINE') : null),
        h('div', { class: 'px-ctitle' }, it.title), h('div', { class: 'px-sub' }, it.sub),
        h('div', {}, it === base ? null : h('button', { class: 'btn', type: 'button', 'data-f': 'base|' + it.id, on: { click: () => { view.base = it.id; draw(); } } }, 'Set as baseline'),
          h('button', { class: 'btn', type: 'button', 'aria-label': 'remove ' + it.title, on: { click: () => opts.onRemove(it.id) } }, 'Remove')))));
      root.replaceChildren(
        h('div', { class: 'px-bar' }, h('h2', {}, 'Side by side'), h('span', { class: 'px-count' }, items.length + ' compared: ' + nc + ' configurations, ' + (items.length - nc) + ' single runs'), h('span', { class: 'px-gap' }),
          toggle('shared', 'Shared tests only'), toggle('diff', 'Hide equal rows'), toggle('stats', 'Time and tokens'),
          h('button', { class: 'btn primary px-open-compare', type: 'button', title: 'replace the selection made on the Runs page with the runs of these columns', on: { click: () => openInCompare(items.flatMap((i) => i.runs)) } }, 'Open in Compare')),
        differing.length ? h('div', { class: 'px-unlike' }, h('b', {}, 'NOT LIKE FOR LIKE'), ' These differ in ' + differing.join(', ') + '. They are compared anyway; switch on Shared tests only for a total over the same tests.') : h('span', {}),
        h('div', { class: 'tablewrap px-wrap' }, h('table', { class: 'px-table px-ctable dyn-cols' }, h('thead', {}, head), h('tbody', {}, rows.map((r) => r.tr)))),
        h('p', { class: 'note' }, 'Bar: mean. Line on a bar: range between runs. \u25b2 + above the baseline, \u25bc \u2212 below it, \u2605 best in the row, \u2260 differs from the baseline.'));
      if (held) { const el = [...root.querySelectorAll('[data-f]')].find((x) => x.getAttribute('data-f') === held); if (el) el.focus({ preventScroll: true }); }
    }
    draw();
    return root;
  };
})(window.Bench);
