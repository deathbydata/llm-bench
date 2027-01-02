'use strict';
/* Model performance: the Explorer over every configuration (model + context + config fingerprint + suite) the server
   aggregates (GET /api/configs, fetched once without filters and refreshed every 60 s).  Search, filters, the fixed views,
   sorting and grouping all happen here.  A row opens the scorecard in a side panel; configurations and single runs can be
   pinned and compared side by side (pages/perf_compare.js).  State is kept in localStorage under 'perf2'. */
(function (B) {
  const { S, go, getJSON, onLeave, fmtDur, trunc } = B;
  // B.h refuses attributes outside its list; data-*, aria-sort and aria-live are set here
  function h(tag, props, ...kids) {
    const plain = {}, extra = [];
    for (const k in props || {}) if (/^(data-|aria-sort$|aria-live$)/.test(k)) extra.push(k); else plain[k] = props[k];
    const n = B.h(tag, plain, ...kids);
    for (const k of extra) if (props[k] !== null && props[k] !== undefined) n.setAttribute(k, String(props[k]));
    return n;
  }
  const BASE = { q: '', suite: '', ctx: '', cov: 0, minRuns: 0, week: false, noscore: false };
  const DEF = Object.assign({ mode: 'explorer', view: 'list', sort: 't', dir: -1, group: false, limit: 40, open: null, pins: [], exp: [], drill: [], mSel: '', mSort: 'best', mSuite: '' }, BASE);
  const st = Object.assign({}, DEF);
  try {
    const o = JSON.parse(localStorage.getItem('perf2') || '{}');
    for (const k in DEF) if (k === 'open' ? typeof o[k] === 'string' : typeof o[k] === typeof DEF[k] && Array.isArray(o[k]) === Array.isArray(DEF[k])) st[k] = o[k];
  } catch (e) { /* ignore */ }
  const save = () => { try { localStorage.setItem('perf2', JSON.stringify(st)); } catch (e) { /* ignore */ } };
  const isNum = (v) => typeof v === 'number' && isFinite(v);
  const p1 = (v) => (isNum(v) ? (Math.round(v * 10) / 10).toFixed(1) : '');
  const p0 = (v) => (isNum(v) ? String(Math.round(v)) : '');
  const kfmt = (v) => (!isNum(v) ? '' : v >= 100000 ? Math.round(v / 1000) + 'k' : v >= 1000 ? (v / 1000).toFixed(1) + 'k' : String(Math.round(v)));
  const clamp = (v) => Math.max(0, Math.min(100, v));
  const fp7 = (c) => String(c.config_fp || '').slice(0, 7);
  const setText = (c) => c.settings || 'settings not recorded';
  const subLine = (c) => ['ctx ' + c.ctx, setText(c), fp7(c) || 'older runs: grouped by model and context'].join('  \u00b7  ');
  const uniq = (a) => [...new Set(a)];
  const VIEWS = [['all', 'All', {}], ['wide', 'Broad coverage', { cov: 4 }], ['big', 'Context 64k and up', { ctx: '65536+' }], ['rep', 'Repeated, 3+ runs', { minRuns: 3 }],
    ['week', 'Run in the last 7 days', { week: true }], ['noscore', 'No score', { noscore: true }]];

  function statText(s) {       // the recorded time / turns / tokens of a test or case, as one quiet line
    const a = s || {}, out = [];
    if (a.seconds) out.push('time ' + fmtDur(a.seconds.mean));
    if (a.turns) out.push(p0(a.turns.mean) + ' turns');
    if (a.gen_tokens) out.push(kfmt(a.gen_tokens.mean) + ' gen');
    if (a.prompt_tokens) out.push(kfmt(a.prompt_tokens.mean) + ' processed');
    return out.join('  \u00b7  ');
  }
  // a percentage as a thin bar: the fill is the mean, the overlaid line is the min - max range of the runs
  function meter(a, cls) {
    const track = h('div', { class: 'pm-track ' + (cls || ''), role: 'img', 'aria-label': p1(a.mean) + ' percent' + (a.n > 1 ? ', range ' + p0(a.min) + ' to ' + p0(a.max) : '') });
    const fill = h('div', { class: 'pm-fill' }); fill.style.width = clamp(a.mean).toFixed(1) + '%'; track.appendChild(fill);
    if (a.n > 1 && a.max > a.min) { const r = h('div', { class: 'pm-range', title: 'range of the ' + a.n + ' runs: ' + p1(a.min) + ' to ' + p1(a.max) }); r.style.left = a.min.toFixed(1) + '%'; r.style.width = Math.max(1, a.max - a.min).toFixed(1) + '%'; track.appendChild(r); }
    return track;
  }
  const heat = (v) => (!isNum(v) ? 'none' : 'h' + (v < 20 ? 0 : v < 40 ? 1 : v < 60 ? 2 : v < 80 ? 3 : 4));
  const openInCompare = (ids) => { S.sel = uniq(ids).slice(0, 200); B.compare.set({ useSel: true, tab: 'score', models: [], ctx: '', from: '', to: '', tests: [] }); go('compare'); };

  B.perf = B.perf || {};
  B.perf.util = { h, p1, p0, kfmt, clamp, openInCompare };

  function view() {
    let data = null, err = '', loading = false, token = 0;
    const cases = new Map();      // key|module -> { loading } | { data } | { error }
    const set = (patch) => { Object.assign(st, patch); save(); };
    const update = (patch) => { set(patch); paint(); };
    const pinned = (id) => st.pins.includes(id);
    const togglePin = (id) => update({ pins: pinned(id) ? st.pins.filter((p) => p !== id) : st.pins.concat([id]) });
    const btn = (cls, text, fn, attrs) => h('button', Object.assign({ class: cls, type: 'button', on: { click: fn } }, attrs || {}), text);

    // ---- the parts that are built once (so typing and focus survive a repaint)
    const summary = h('p', { class: 'note' });
    const modeBtns = [['explorer', 'Explorer'], ['model', 'By model']].map(([id, label]) => btn('px-pill', label, () => update({ mode: id, view: 'list' }), { 'data-mode': id }));
    const search = h('input', { type: 'search', class: 'px-search', value: st.q, 'aria-label': 'Search configurations', placeholder: 'Search model, suite, setting or fingerprint. Try: qwen 3a   ctx:65536   total>70',
      on: { input: (e) => update({ q: e.target.value, limit: 40 }) } });
    const sel = (label, key) => h('select', { 'aria-label': label, on: { change: (e) => update({ [key]: key === 'cov' ? +e.target.value : e.target.value, limit: 40 }) } });
    const selSuite = sel('suite', 'suite'), selCtx = sel('context', 'ctx'), selCov = sel('coverage', 'cov');
    const groupBtn = btn('px-pill', 'One row per model', () => update({ group: !st.group, exp: [] }));
    const viewBtns = VIEWS.map(([id, label, patch]) => btn('px-pill', label, () => update(Object.assign({}, BASE, { q: st.q, limit: 40 }, patch)), { 'data-view': id }));
    const count = h('span', { class: 'px-count', 'aria-live': 'polite' }), clear = btn('btn', 'Clear filters', () => { search.value = ''; update(Object.assign({ limit: 40 }, BASE)); });
    const tableHost = h('div', { class: 'px-main' }), sideHost = h('div', { class: 'px-sidehost' });
    const controls = h('div', {}, h('div', { class: 'px-bar' }, h('label', { class: 'px-searchbox' }, search, h('kbd', { 'aria-hidden': 'true' }, '/')), selSuite, selCtx, selCov, groupBtn),
      h('div', { class: 'px-bar' }, h('span', { class: 'px-lab' }, 'VIEWS'), viewBtns, h('span', { class: 'px-gap' }), count, clear));
    const explorer = h('div', {}, controls, h('div', { class: 'px-split' }, tableHost, sideHost));
    const other = h('div', {}), tray = h('div', {});
    const root = h('div', { class: 'perf' }, h('div', { class: 'px-head' }, h('div', { class: 'px-modes', role: 'group', 'aria-label': 'view' }, modeBtns), summary), explorer, other, tray);

    function load() {
      const my = ++token; loading = true;
      getJSON('/api/configs').then((d) => { if (my !== token) return; data = d; err = ''; loading = false; cases.clear(); options(); paint(); })
        .catch((e) => { if (my !== token) return; err = String(e && e.message || e); loading = false; paint(); });
    }
    function options() {
      const fill = (el, list, cur) => {
        if (!list.some((o) => o[0] === String(cur))) list.push([String(cur), String(cur)]);
        el.replaceChildren(...list.map(([v, l]) => h('option', { value: v }, l))); el.value = String(cur);
      };
      const cs = data.configs;
      fill(selSuite, [['', 'All suites'], ['-', 'No suite']].concat(uniq(cs.map((c) => B.suiteTag(c)).filter(Boolean)).sort().map((s) => [s, s])), st.suite);
      fill(selCtx, [['', 'Any context'], ['65536+', '64k and up']].concat(uniq(cs.map((c) => c.ctx)).sort((a, b) => a - b).map((x) => [String(x), 'ctx ' + x])), st.ctx);
      fill(selCov, [['0', 'Any coverage'], ['2', '2+ domains'], ['3', '3+ domains'], ['4', '4+ domains'], ['5', 'All 5 domains']], st.cov);
    }

    // ---- filter, sort, group
    function match(c) {
      if (st.noscore ? c.total : !c.total) return false;
      const su = B.suiteTag(c);
      if (st.suite === '-' ? su : st.suite && su !== st.suite) return false;
      if (st.ctx === '65536+' ? c.ctx < 64000 : st.ctx && String(c.ctx) !== st.ctx) return false;
      if (c.coverage.have.length < st.cov || c.n_ok < st.minRuns) return false;
      if (st.week && !(lastRun(c) >= new Date(Date.now() - 7 * 864e5).toISOString().slice(0, 10))) return false;
      const hay = [B.shown(c), ...B.laneNames(c), su, c.settings, c.config_fp, 'ctx:' + c.ctx].join(' ').toLowerCase();
      return st.q.toLowerCase().split(/\s+/).filter(Boolean).every((w) => {
        const g = /^total([<>])(\d+(?:\.\d+)?)$/.exec(w);
        return g ? !!c.total && (g[1] === '>' ? c.total.mean > +g[2] : c.total.mean < +g[2]) : hay.includes(w);
      });
    }
    const lastRun = (c) => c.times.reduce((a, t) => (String(t) > a ? String(t) : a), '').slice(0, 10);
    const val = (c, k) => (k === 'm' ? String(B.shown(c)).toLowerCase() : k === 't' ? c.total && c.total.mean : k === 'n' ? c.n_ok
      : k === 'tps' ? c.speed.gen_tps && c.speed.gen_tps.mean : k === 'last' ? lastRun(c) : c.domains[k.slice(2)] && c.domains[k.slice(2)].mean);
    function cmp(a, b) {
      const x = val(a, st.sort), y = val(b, st.sort), nx = x === null || x === undefined, ny = y === null || y === undefined;
      const tie = (b.total ? b.total.mean : -1) - (a.total ? a.total.mean : -1);
      if (nx || ny) return (nx - ny) || tie;
      return (x < y ? -1 : x > y ? 1 : 0) * st.dir || tie;
    }
    function listed() {
      const hit = data.configs.filter(match).sort(cmp);
      if (!st.group) return { hit, list: hit.map((c) => ({ c })) };
      const seen = new Map(); for (const c of hit) { const n = B.shown(c); if (!seen.has(n)) seen.set(n, []); seen.get(n).push(c); }
      const list = [];
      seen.forEach((cs, m) => { list.push({ c: cs[0], more: cs.length - 1, m }); if (st.exp.includes(m)) cs.slice(1).forEach((c) => list.push({ c, child: true })); });
      return { hit, list };
    }
    function focus() {        // a Leaderboard or Compare link: open that scorecard, and make sure its row is listed
      const key = B.perfFocus; B.perfFocus = null;
      const c = data.configs.find((x) => x.key === key); if (!c) return null;
      set({ mode: 'explorer', view: 'list', open: key });
      if (!match(c)) { set(Object.assign({}, BASE, { noscore: !c.total })); search.value = ''; options(); }
      if (st.group && !st.exp.includes(B.shown(c))) set({ exp: st.exp.concat([B.shown(c)]) });
      const i = listed().list.findIndex((r) => r.c.key === key);
      if (i >= st.limit) set({ limit: i + 1 });
      return key;
    }

    // ---- the table
    function table(domains) {
      const { hit, list } = listed();
      const all = data.configs.filter((c) => (st.noscore ? !c.total : c.total));
      count.textContent = hit.length + ' of ' + all.length + (st.noscore ? ' configurations without a score, ' : ' configurations, ') + uniq(hit.map(B.shown)).length + ' models';
      clear.hidden = !Object.keys(BASE).some((k) => st[k] !== BASE[k]);
      const heads = [['m', 'Configuration'], ['t', 'Total']].concat(domains.map((d) => ['d:' + d.id, d.label]), [['n', 'Runs'], ['tps', 'tok/s'], ['last', 'Last run']]);
      const thead = h('tr', {}, h('th', { scope: 'col', 'data-col': 'pin' }, 'Pin'), heads.map(([k, label]) => h('th', { scope: 'col', 'data-col': label, class: 'px-' + k.slice(0, 1), 'aria-sort': st.sort === k ? (st.dir < 0 ? 'descending' : 'ascending') : 'none' },
        btn('px-sort', label + (st.sort === k ? (st.dir < 0 ? ' \u25bc' : ' \u25b2') : ''), () => update(st.sort === k ? { dir: -st.dir } : { sort: k, dir: k === 'm' ? 1 : -1 }), { 'data-f': 'sort|' + k }))));
      const rows = list.slice(0, st.limit).map(({ c, child, more, m }) => {
        const su = B.suiteTag(c), id = 'c:' + c.key, t = c.total;
        return h('tr', { 'data-key': c.key, class: 'px-row' + (st.open === c.key ? ' open' : '') + (child ? ' child' : '') },
          h('td', {}, h('input', { type: 'checkbox', checked: pinned(id), 'data-f': 'pin|' + id, 'aria-label': 'pin ' + B.shown(c) + ' at ' + c.ctx + (su ? ' ' + su : '') + ' to compare', on: { change: () => togglePin(id) } })),
          h('td', { class: 'px-conf' }, h('div', { class: 'px-name' }, btn('px-open', String(B.shown(c)), () => update({ open: st.open === c.key ? null : c.key }), { 'data-f': 'open|' + c.key, 'aria-expanded': st.open === c.key ? 'true' : 'false' }), ...B.laneBadges(B.laneNames(c)),
              su ? h('span', { class: 'badge ok' }, su) : null, c.remote ? h('span', { class: 'badge', title: 'run on a hosted endpoint' }, 'REMOTE') : null,
              c.approx_runs ? h('span', { class: 'badge warn', title: 'runs with an approximate (replayed) score' }, 'APPROX ' + c.approx_runs) : null,
              more > 0 ? btn('chipbtn', (st.exp.includes(m) ? 'hide ' : '+') + more + (more === 1 ? ' other configuration' : ' other configurations'), () => update({ exp: st.exp.includes(m) ? st.exp.filter((x) => x !== m) : st.exp.concat([m]) }), { 'data-f': 'more|' + m, 'aria-expanded': st.exp.includes(m) ? 'true' : 'false' }) : null),
            h('div', { class: 'px-sub' }, subLine(c))),
          h('td', { class: 'px-total' }, t ? [h('div', { class: 'px-tline' }, h('b', {}, p1(t.mean)), meter(t)), h('div', { class: 'px-cov' + (c.coverage.varies ? ' varies' : '') }, c.coverage.have.length + ' of ' + c.coverage.of + ' domains' + (c.coverage.varies ? ', varies' : ''))] : h('span', { class: 'px-sub' }, 'no score')),
          domains.map((d) => { const a = c.domains[d.id]; return h('td', { class: 'px-d' }, h('span', { class: 'px-heat ' + heat(a && a.mean) }, a ? p1(a.mean) : '\u2013')); }),
          h('td', { class: 'px-num' }, String(c.n_ok), c.n_failed ? h('span', { class: 'px-failed' }, ' +' + c.n_failed + ' failed') : null),
          h('td', { class: 'px-num' }, c.speed.gen_tps ? p1(c.speed.gen_tps.mean) : ''),
          h('td', { class: 'px-num px-last' }, lastRun(c)));
      });
      return [h('div', { class: 'tablewrap px-wrap' }, h('table', { class: 'px-table' }, h('thead', {}, thead), h('tbody', {}, rows))),
        hit.length ? null : B.emptyState(data.configs.length ? 'No configuration matches. Clear a filter or shorten the search.' : 'No finished run yet.'),
        list.length > st.limit ? h('div', { class: 'px-more' }, btn('btn', 'Show 40 more (' + (list.length - st.limit) + ' left)', () => update({ limit: st.limit + 40 }), { 'data-f': 'more' })) : null];
    }

    // ---- the scorecard
    function drill(c, m) {
      const key = c.key + '|' + m; let e = cases.get(key);
      if (!e) {
        e = { loading: true }; cases.set(key, e);
        const q = new URLSearchParams({ key: c.key, module: m });
        getJSON('/api/config-cases?' + q.toString()).then((d) => { e.loading = false; e.data = d; paint(); }).catch((x) => { e.loading = false; e.error = String(x && x.message || x); paint(); });
      }
      if (e.loading) return h('div', { class: 'pc-drill dim' }, 'Loading cases...');
      if (e.error) return h('div', { class: 'pc-drill dim' }, 'Could not load the cases: ' + e.error);
      const d = e.data;
      if (!d.cases.length) return h('div', { class: 'pc-drill dim' }, 'No per-case data recorded for the ' + d.runs + ' run(s) of this module. ' + (d.note || ''));
      return h('div', { class: 'pc-drill' }, h('div', { class: 'pc-head' }, d.cases.length + ' cases  -  pass rate over ' + d.with_data + ' of ' + d.runs + ' run(s)'),
        d.cases.map((x) => { const sym = x.pass === x.n ? '+' : x.pass + x.partial === 0 ? 'x' : '~', s = statText(x.stats);
          return h('div', { class: 'pc-case', title: x.label }, h('span', { class: 'pc-name' }, h('span', { class: 'pc-sym s-' + (sym === '+' ? 'pass' : sym === 'x' ? 'fail' : 'part') }, sym), ' ' + trunc(x.label, 46)),
            meter({ mean: x.rate || 0, min: 0, max: 0, n: 1 }, 'thin'), h('span', { class: 'pc-val' }, x.pass + '/' + x.n),
            x.partial || s ? h('div', { class: 'pc-stats' }, [x.partial ? x.partial + ' partial' : '', s].filter(Boolean).join('  \u00b7  ')) : null); }),
        d.note ? h('div', { class: 'note' }, d.note) : null);
    }
    function scorecard(c, domains, labels) {
      const su = B.suiteTag(c), t = c.total, id = 'c:' + c.key;
      const runsText = c.n_ok + (c.n_ok === 1 ? ' run' : ' runs') + (t && t.n > 1 ? ', ' + p0(t.min) + ' to ' + p0(t.max) : '');
      const doms = domains.map((d) => { const a = c.domains[d.id];
        return h('div', { class: 'px-dom' + (a ? '' : ' off'), title: d.label + (a ? ': ' + p1(a.mean) + ' % (n=' + a.n + (a.n > 1 ? ', ' + p0(a.min) + ' to ' + p0(a.max) : '') + ')' : ': no run finished a module of this domain') + '  [weight ' + d.weight + ']' },
          h('span', { class: 'px-dlab' }, d.label), a ? meter(a) : h('div', { class: 'pm-track none' }), h('span', { class: 'px-dval' }, a ? p1(a.mean) : 'not run')); });
      const tests = [];
      for (const m of uniq(domains.filter((d) => d.kind !== 'injection').flatMap((d) => Object.keys(d.modules)))) {
        const a = c.modules[m]; if (!a) continue;
        const key = c.key + '|' + m, open = st.drill.includes(key), s = statText(a.stats);
        tests.push(h('div', { class: 'px-test' }, h('div', { class: 'px-tline' },
          h('button', { class: 'pc-name link', type: 'button', 'data-f': 'mod|' + m, 'aria-expanded': open ? 'true' : 'false', title: labels[m] || m, on: { click: () => update({ drill: open ? st.drill.filter((k) => k !== key) : st.drill.concat([key]) }) } }, (open ? '[-] ' : '[+] ') + (labels[m] || m)),
          a.mixed ? h('span', { class: 'badge warn', title: 'its runs used ' + a.versions.length + ' different versions of this test (module fingerprints differ): the mean mixes them' }, 'MIXED VERSIONS') : null,
          meter(a), h('b', {}, p1(a.mean))),
          h('div', { class: 'px-sub' }, 'n=' + a.n + (a.n > 1 && a.max > a.min ? '  ' + p0(a.min) + ' to ' + p0(a.max) : '') + '  \u00b7  ' + (s || 'no recording'))));
        if (open) tests.push(drill(c, m));
      }
      const inj = Object.entries(c.injection || {});
      const speed = [c.speed.gen_tps ? 'gen ' + p1(c.speed.gen_tps.mean) + ' tok/s' : '', c.speed.prefill_tps ? 'prefill ' + p0(c.speed.prefill_tps.mean) + ' tok/s' : '', c.run_s ? 'run time ' + fmtDur(c.run_s.mean) : ''].filter(Boolean);
      const byId = new Map(S.rows.map((r) => [r.id, r]));
      const runs = c.runs.map((rid, i) => {
        const r = byId.get(rid), v = r && r.scores && r.scores.total, when = String(c.times[i]).slice(0, 16).replace('T', ' '), pid = 'r:' + rid;
        return h('label', { class: 'px-run' }, h('input', { type: 'checkbox', checked: pinned(pid), 'data-f': 'pin|' + pid, 'aria-label': 'pin the run of ' + when, on: { change: () => togglePin(pid) } }),
          h('span', {}, when), h('b', {}, isNum(v) ? p1(v) : 'no score'));
      });
      return h('aside', { class: 'px-side', 'aria-label': 'Scorecard', 'data-key': c.key },
        h('header', {}, h('div', {}, h('h3', {}, String(B.shown(c)), ...B.laneBadges(B.laneNames(c)), su ? h('span', { class: 'badge ok' }, su) : null, c.remote ? h('span', { class: 'badge', title: 'run on a hosted endpoint' }, 'REMOTE') : null,
          c.approx_runs ? h('span', { class: 'badge warn', title: 'runs with an approximate (replayed) score' }, 'APPROX ' + c.approx_runs) : null), h('div', { class: 'px-sub' }, subLine(c))),
          btn('btn px-close', '\u00d7', () => update({ open: null }), { 'aria-label': 'Close scorecard' })),
        t ? h('div', { class: 'px-hero' }, h('div', { class: 'px-big' }, p1(t.mean)), h('div', { class: 'px-sub' }, h('div', {}, 'total %'), h('div', { class: 'px-herocov', title: c.coverage.have.map(B.domLabel).join(', ') }, c.coverage.have.length + ' of ' + c.coverage.of + ' domains' + (c.coverage.varies ? ' (varies)' : '')), h('div', { class: 'px-heroruns' }, runsText)))
          : h('p', { class: 'px-sub' }, c.n_ok ? 'No scored module in its ' + c.n_ok + ' finished run(s) (speed or prefill only).' : S.rows.some((r) => r.lane_key === c.key && r.served_changed) ? 'No run counts: the lane\'s model changed during the run.' : 'No finished run.'),
        c.n_failed ? h('div', { class: 'px-failnote', title: c.failed.map((f) => String(f.time).replace('T', ' ') + ': ' + f.error).join('\n') }, c.n_failed + ' failed excluded') : null,
        h('div', { class: 'px-doms' }, doms),
        tests.length ? [h('h4', {}, 'Tests'), tests] : null,
        inj.length ? h('div', { class: 'px-inj' }, 'Injection resistance: ' + inj.map(([m, v]) => m + ' followed ' + v.followed + ' of ' + v.of).join(';  ')) : null,
        speed.length ? h('div', { class: 'px-inj' }, speed.join('   ') + '   (speed is never part of a score)') : null,
        h('h4', {}, 'Runs \u00b7 pin one to compare it alone'), runs,
        h('div', { class: 'px-actions' }, btn('btn primary', pinned(id) ? 'Unpin this configuration' : 'Pin to compare', () => togglePin(id), { 'data-f': 'pincfg' }),
          btn('btn px-runs', 'Its runs in Compare', () => openInCompare(c.runs))));
    }

    // ---- pins
    function items() {      // what the pins point at today: configurations, and single runs from the result rows
      const byId = new Map(S.rows.map((r) => [r.id, r]));
      return st.pins.map((id) => {
        const ref = id.slice(2);
        const c = data.configs.find((x) => (id[0] === 'c' ? x.key === ref : x.runs.includes(ref)));
        if (!c) return null;
        const su = B.suiteTag(c), base = { id, title: String(B.shown(c)), ctx: c.ctx, suite: su, settings: c.settings || '' };
        const sub = 'ctx ' + c.ctx + (su ? '  \u00b7  ' + su : '');
        if (id[0] === 'c') {
          const d = {}, mo = c.modules, stats = {};
          for (const k in c.domains) d[k] = c.domains[k].mean;
          for (const m in mo) stats[m] = mo[m].stats;
          return Object.assign(base, { kind: 'config', when: '', sub: sub + (fp7(c) ? '  \u00b7  ' + fp7(c) : ''), n: c.n_ok, cov: c.coverage.have.length, tps: c.speed.gen_tps ? c.speed.gen_tps.mean : null,
            total: c.total, d, mo, stats, runs: c.runs, short: su || 'ctx ' + c.ctx });
        }
        const r = byId.get(ref); if (!r || !r.scores) return null;
        const sc = r.scores, mo = {}, when = String(r.time).slice(0, 16).replace('T', ' '), one = (v) => (isNum(v) ? { mean: v, min: v, max: v, n: 1 } : null);
        for (const m in sc.modules || {}) if (one(sc.modules[m])) mo[m] = one(sc.modules[m]);
        const d = {}; for (const k in sc.domains || {}) if (isNum(sc.domains[k])) d[k] = sc.domains[k];
        return Object.assign(base, { kind: 'run', when, sub: 'run of ' + when + '  \u00b7  ' + sub, n: 1, cov: Object.keys(d).length, tps: sc.speed && isNum(sc.speed.gen_tps) ? sc.speed.gen_tps : null,
          total: one(sc.total), d, mo, stats: null, runs: [ref], short: 'run ' + when });
      }).filter(Boolean);
    }
    const unpin = (id) => update({ pins: st.pins.filter((p) => p !== id) });
    function paintTray(list) {
      if (!list.length || st.view === 'compare') { tray.replaceChildren(); return; }
      tray.replaceChildren(h('div', { class: 'px-tray' }, h('span', { class: 'px-lab' }, 'PINNED'),
        list.map((it) => h('span', { class: 'px-chip' }, it.title + ', ' + it.short, btn('px-x', '\u00d7', () => unpin(it.id), { 'aria-label': 'unpin ' + it.title + ', ' + it.short }))),
        h('span', { class: 'px-gap' }), btn('btn', 'Clear', () => update({ pins: [] })),
        list.length > 1 ? btn('btn primary px-go', 'Compare ' + list.length, () => update({ view: 'compare' })) : h('span', {}, 'Pin one more to compare')));
    }

    function paint() {
      const held = document.activeElement && root.contains(document.activeElement) ? document.activeElement.getAttribute('data-f') : null;
      modeBtns.forEach((b) => b.setAttribute('aria-pressed', String(b.getAttribute('data-mode') === st.mode)));
      groupBtn.setAttribute('aria-pressed', String(st.group));
      viewBtns.forEach((b, i) => { const want = Object.assign({}, BASE, VIEWS[i][2]); b.setAttribute('aria-pressed', String(Object.keys(BASE).every((k) => k === 'q' || st[k] === want[k]))); });
      if (err || !data) {
        explorer.hidden = true; tray.replaceChildren();
        other.replaceChildren(B.emptyState(err ? 'Could not load /api/configs: ' + err : 'Loading...')); return;
      }
      const domains = data.scoring.domains, labels = data.modules || {}, focused = B.perfFocus ? focus() : null;
      const scored = data.configs.filter((c) => c.total);
      summary.textContent = data.ok + ' finished run' + (data.ok === 1 ? '' : 's') + ' in ' + data.configs.length + ' configuration' + (data.configs.length === 1 ? '' : 's') + ' (' + scored.length + ' with a score) of ' + uniq(data.configs.map(B.shown)).length + ' models. ' +
        (data.failed ? data.failed + ' failed or cancelled run' + (data.failed === 1 ? ' is' : 's are') + ' excluded from every number. ' : '') +
        data.recorded + ' of the ' + data.ok + ' finished runs have a live recording (time, turns and tokens come from it).' + (data.scoring.error ? '  ' + data.scoring.error : '');
      const list = items(), comparing = st.view === 'compare' && list.length > 1;
      if (st.view === 'compare' && !comparing) set({ view: 'list' });
      explorer.hidden = comparing || st.mode !== 'explorer';
      if (comparing) {
        other.replaceChildren(h('div', {}, btn('btn px-back', 'Back to the list', () => update({ view: 'list' }))),
          B.perf.compare(list, { onRemove: unpin, domains, labels }));
      } else if (st.mode === 'model') {
        other.replaceChildren(B.perf.modelView ? B.perf.modelView({ data, togglePin, pinned, st, update, unpin, items: list, domains, labels, card: (c) => scorecard(c, domains, labels) }) : B.emptyState('Coming in the next unit'));
      } else {
        other.replaceChildren();
        tableHost.replaceChildren(...table(domains).filter(Boolean));
        const open = data.configs.find((c) => c.key === st.open);
        sideHost.replaceChildren(...(open ? [scorecard(open, domains, labels)] : []));
      }
      paintTray(list);
      if (held) { const el = [...root.querySelectorAll('[data-f]')].find((x) => x.getAttribute('data-f') === held); if (el) el.focus({ preventScroll: true }); }
      if (focused) setTimeout(() => { const el = [...tableHost.querySelectorAll('tr[data-key]')].find((r) => r.getAttribute('data-key') === focused); if (el && el.scrollIntoView) el.scrollIntoView({ block: 'center' }); }, 0);
    }
    const slash = (e) => {
      const t = e.target;
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || explorer.hidden || (t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable))) return;
      e.preventDefault(); search.focus();
    };
    document.addEventListener('keydown', slash);
    paint(); load();
    const t = setInterval(() => { if (!loading && document.visibilityState !== 'hidden') load(); }, 60000);
    onLeave(() => { clearInterval(t); token++; document.removeEventListener('keydown', slash); });
    return root;
  }
  B.register({ id: 'perf', order: 3.5, group: 'EVALUATE', code: 'MP', label: 'Model performance', view, needsRuns: true });
})(window.Bench);
