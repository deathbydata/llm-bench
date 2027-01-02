'use strict';
/* Model performance, By model view: B.perf.modelView(ctx) returns the view element (perf.js calls it on every repaint).
   A model list (search, sort, pin the best configuration), the selected model's tiles, its configurations by test, its
   runs over time and the compare view of the shared pins.  ctx is perf.js's data, state, pin functions and scorecard. */
(function (B) {
  const SORTS = [['best', 'Best total'], ['runs', 'Most runs'], ['last', 'Most recent']];
  let q = '', scroll = 0, ctx = null, search = null;
  const isNum = (v) => typeof v === 'number' && isFinite(v);
  const uniq = (a) => [...new Set(a)];
  const heat = (v) => (!isNum(v) ? 'none' : 'h' + (v < 20 ? 0 : v < 40 ? 1 : v < 60 ? 2 : v < 80 ? 3 : 4));
  const total = (c) => (c.total ? c.total.mean : -1);
  const when = (t) => String(t).slice(0, 16).replace('T', ' ');

  function models(configs) {
    const by = new Map();
    for (const c of configs) { const n = B.shown(c); if (!by.has(n)) by.set(n, []); by.get(n).push(c); }
    return [...by.entries()].map(([name, cs]) => {
      cs.sort((a, b) => total(b) - total(a));
      return { name: String(name), cs, best: cs[0], runs: cs.reduce((a, c) => a + c.n_ok, 0), last: cs.flatMap((c) => c.times.map(String)).sort().pop() || '' };
    });
  }

  B.perf.modelView = function (c0) {
    ctx = c0;
    const { h, p1, clamp } = B.perf.util;
    const { data, st, update, pinned, togglePin, domains, labels, items } = ctx;
    const btn = (cls, text, fn, attrs) => h('button', Object.assign({ class: cls, type: 'button', on: { click: fn } }, attrs || {}), text);
    const all = models(data.configs);
    if (!all.length) return B.emptyState('No finished run yet.');
    if (!search) search = h('input', { type: 'search', class: 'px-search pm-search', 'aria-label': 'Search models', 'data-f': 'mm|search',
      on: { input: (e) => { q = e.target.value; ctx.update({}); } } });
    search.setAttribute('placeholder', 'Search ' + all.length + ' models');

    // ---- the model list
    const key = st.mSort;
    const shown = all.filter((m) => m.name.toLowerCase().includes(q.trim().toLowerCase()))
      .sort((a, b) => (key === 'runs' ? b.runs - a.runs : key === 'last' ? b.last.localeCompare(a.last) : total(b.best) - total(a.best)) || a.name.localeCompare(b.name));
    const cur = all.find((m) => m.name === st.mSel) || shown[0] || all[0];
    const list = h('div', { class: 'pm-list' }, shown.map((m) => {
      const on = m.name === cur.name, pid = 'c:' + m.best.key, p = pinned(pid), t = m.best.total;
      const fill = h('div', { class: 'pm-fill' }); fill.style.width = clamp(t ? t.mean : 0).toFixed(1) + '%';
      return h('div', { class: 'pm-item' + (on ? ' on' : '') },
        btn('pm-pick', [h('span', { class: 'pm-line' }, h('span', { class: 'pm-name' }, m.name), h('b', {}, t ? p1(t.mean) : 'no score')),
          h('span', { class: 'pm-line' }, h('span', { class: 'pm-track' }, fill), h('span', { class: 'px-sub' }, m.cs.length + ' cfg \u00b7 ' + m.runs + (m.runs === 1 ? ' run' : ' runs')))],
          () => update({ mSel: m.name, mSuite: '', open: null }), { 'aria-current': on ? 'true' : 'false', title: m.name, 'data-f': 'mm|model|' + m.name, 'data-model': m.name }),
        btn('pm-add', p ? '\u2713' : '+', () => togglePin(pid), { 'aria-label': 'pin the best configuration of ' + m.name, 'aria-pressed': String(p), title: 'pin its best configuration to compare', 'data-f': 'mm|add|' + m.name }));
    }), shown.length ? null : h('p', { class: 'px-sub' }, 'No model matches.'));
    list.addEventListener('scroll', () => { scroll = list.scrollTop; });
    const nav = h('nav', { class: 'pm-nav', 'aria-label': 'Models' }, search,
      h('div', { class: 'pm-sorts', role: 'group', 'aria-label': 'sort models' }, SORTS.map(([k, label]) => btn('px-pill', label, () => update({ mSort: k }), { 'aria-pressed': String(key === k), 'data-f': 'mm|sort|' + k }))), list);

    // ---- header and tiles
    const cs = cur.cs, best = cur.best, of = best.coverage.of;
    const scored = cs.filter((c) => c.total);
    const tps = cs.map((c) => c.speed.gen_tps && c.speed.gen_tps.mean).filter(isNum);
    const su0 = B.suiteTag(best);
    const tile = (label, v, sub) => h('div', { class: 'pm-tile' }, h('div', { class: 'px-lab' }, label), h('div', { class: 'pm-val' }, v), h('div', { class: 'px-sub' }, sub));
    const tiles = h('div', { class: 'pm-tiles' },
      tile('BEST TOTAL', best.total ? p1(best.total.mean) : 'n/a', best.total ? 'ctx ' + best.ctx + (su0 ? ' \u00b7 ' + su0 : '') + ' \u00b7 ' + best.coverage.have.length + ' of ' + of + ' domains' : 'no scored run'),
      tile('MEDIAN TOTAL', scored.length ? p1(scored.map(total).sort((a, b) => a - b)[Math.floor((scored.length - 1) / 2)]) : 'n/a', 'over its ' + scored.length + ' scored configuration' + (scored.length === 1 ? '' : 's')),
      tile('BROADEST COVERAGE', Math.max(...cs.map((c) => c.coverage.have.length)) + ' of ' + of, 'domains in one configuration'),
      tile('SPEED', tps.length ? p1(Math.max(...tps)) : 'n/a', tps.length ? 'tok/s generated, best' : 'not measured'));

    // ---- configurations by test
    const suites = uniq(cs.map((c) => B.suiteTag(c))).sort();
    const chips = [['', 'All ' + cs.length]].concat(suites.map((s) => [s || '-', s || 'no suite']));
    const chip = chips.some(([k]) => k === st.mSuite) ? st.mSuite : '';
    const mods = uniq(domains.filter((d) => d.kind !== 'injection').flatMap((d) => Object.keys(d.modules)));
    const rows = cs.filter((c) => !chip || (chip === '-' ? !B.suiteTag(c) : B.suiteTag(c) === chip)).map((c) => {
      const su = B.suiteTag(c), id = 'c:' + c.key, fp = String(c.config_fp || '').slice(0, 7);
      return h('tr', { 'data-key': c.key, class: 'pm-row' + (st.open === c.key ? ' open' : '') },
        h('td', {}, h('input', { type: 'checkbox', checked: pinned(id), 'data-f': 'pin|' + id, 'aria-label': 'pin ctx ' + c.ctx + (su ? ' ' + su : '') + ' to compare', on: { change: () => togglePin(id) } })),
        h('td', { class: 'px-conf' }, h('div', { class: 'px-name' }, btn('px-open', 'ctx ' + c.ctx, () => update({ open: st.open === c.key ? null : c.key }), { 'data-f': 'mm|open|' + c.key, 'aria-expanded': String(st.open === c.key) }),
          su ? h('span', { class: 'badge ok' }, su) : null, h('span', { class: 'px-sub' }, fp)), h('div', { class: 'px-sub' }, c.settings || 'settings not recorded')),
        h('td', { class: 'px-num pm-total' }, c.total ? p1(c.total.mean) : 'no score'),
        mods.map((m) => { const a = c.modules[m]; return h('td', { class: 'px-d' }, h('span', { class: 'px-heat ' + heat(a && a.mean) }, a ? p1(a.mean) : '\u2013')); }),
        h('td', { class: 'px-num' }, String(c.n_ok)));
    });
    const grid = h('div', { class: 'tablewrap px-wrap' }, h('table', { class: 'px-table pm-grid dyn-cols' }, h('thead', {}, h('tr', {},
      ['Pin', 'Configuration', 'Total \u25bc'].concat(mods.map((m) => labels[m] || m), ['Runs']).map((x, i) => h('th', { scope: 'col', class: i > 2 ? 'px-d' : '' }, x)))), h('tbody', {}, rows)));

    // ---- runs over time
    const byId = new Map(B.S.rows.map((r) => [r.id, r]));
    const runs = [];
    for (const c of cs) c.runs.forEach((rid, i) => {
      const r = byId.get(rid), v = r && r.scores && r.scores.total, t = Date.parse(String(c.times[i]));
      if (isNum(v) && isNum(t)) runs.push({ rid, c, v, t, time: when(c.times[i]) });
    });
    const lo = Math.min(...runs.map((r) => r.t)), hi = Math.max(...runs.map((r) => r.t));
    const colour = (su) => 'var(--s' + (suites.indexOf(su) % 7 + 1) + ')';
    const dots = runs.map((r) => {
      const su = B.suiteTag(r.c), id = 'r:' + r.rid, p = pinned(id);
      const text = r.time + ', total ' + p1(r.v) + ', ctx ' + r.c.ctx + (su ? ', ' + su : '');
      const d = btn('pm-dot', null, () => togglePin(id), { 'aria-label': text, title: text, 'aria-pressed': String(p), 'data-f': 'dot|' + r.rid });
      d.style.left = (hi > lo ? 2 + 96 * (r.t - lo) / (hi - lo) : 50).toFixed(1) + '%'; d.style.bottom = clamp(r.v).toFixed(1) + '%';
      if (!p) d.style.borderColor = colour(su);
      return d;
    });
    const legend = suites.map((s) => { const sw = h('i', { class: 'pm-sw' }); sw.style.borderColor = colour(s); return h('span', {}, sw, s || 'no suite'); });
    const chart = !runs.length ? h('p', { class: 'px-sub' }, 'No scored run.') : h('div', { class: 'pm-chart' },
      h('div', { class: 'pm-plot' }, [100, 50, 0].map((v) => { const y = h('span', { class: 'pm-y' }, String(v)); y.style.bottom = v + '%'; return y; }), dots),
      h('div', { class: 'pm-axis' }, h('span', {}, runs.length ? when(new Date(lo).toISOString()).slice(0, 10) : ''), h('span', {}, new Date(hi).toISOString().slice(0, 10))),
      h('div', { class: 'pm-legend' }, legend, h('span', {}, h('i', { class: 'pm-sw on' }), 'pinned')));

    // ---- compare, and the scorecard of an opened configuration
    const open = cs.find((c) => c.key === st.open);
    const main = h('div', { class: 'pm-body' },
      h('div', { class: 'px-bar' }, h('h2', { class: 'pm-title' }, cur.name), h('span', { class: 'px-count' }, cs.length + (cs.length === 1 ? ' configuration, ' : ' configurations, ') + cur.runs + ' finished runs, last run ' + when(cur.last) + (best.remote ? ', hosted endpoint' : ''))),
      tiles,
      h('div', { class: 'px-bar pm-chips' }, h('h3', {}, 'Configurations by test'), chips.map(([k, label]) => btn('px-pill', label, () => update({ mSuite: k }), { 'aria-pressed': String(chip === k), 'data-f': 'mm|suite|' + k }))),
      grid,
      h('h3', {}, 'Runs over time'), h('p', { class: 'note' }, 'Each dot is one run, placed by its total. Select a dot to pin that run alone.'), chart,
      h('div', { class: 'px-bar pm-cmphead' }, h('h3', {}, 'Compare'), h('span', { class: 'px-count' }, items.length + ' pinned'), items.length ? btn('btn', 'Clear pins', () => update({ pins: [] }), { 'data-f': 'mm|clear' }) : null),
      items.length > 1 ? B.perf.compare(items, { onRemove: ctx.unpin, domains, labels })
        : h('div', { class: 'pm-hint' }, 'Tick configurations in the table, select runs in the chart, or use + beside another model. Two or more open here side by side.'));
    queueMicrotask(() => { list.scrollTop = scroll; });
    return h('div', { class: 'pm-model' }, nav, main, open ? ctx.card(open) : null);
  };
})(window.Bench);
