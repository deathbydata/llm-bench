'use strict';
/* Model performance: one scorecard per configuration (model + context + config fingerprint), aggregated over all its
   runs by the server (GET /api/configs, scores.aggregate).  A card is meant to be read in a few seconds: the total and
   its coverage first, the five domains as one profile, the modules under their domain, sample size and spread always
   present but quiet.  The optional statistics (time, turns, tokens) have reserved columns, so switching them on or off
   never moves anything.  Ticked cards are compared side by side in aligned rows; the better value is marked with a
   symbol and weight, not only colour.  Filter and option state is kept in localStorage. */
(function (B) {
  const { h, sv, S, go, getJSON, onLeave, fmtDur, trunc } = B;
  const DEF = { models: [], ctx: '', from: '', to: '', tests: [], time: false, turns: false, tokens: false, picked: [], open: [] };
  const st = Object.assign({}, DEF);
  try { const o = JSON.parse(localStorage.getItem('perf') || '{}'); for (const k in DEF) if (typeof o[k] === typeof DEF[k] && Array.isArray(o[k]) === Array.isArray(DEF[k])) st[k] = o[k]; } catch (e) { /* ignore */ }
  const save = () => { try { localStorage.setItem('perf', JSON.stringify(st)); } catch (e) { /* ignore */ } };
  const isNum = (v) => typeof v === 'number' && isFinite(v);
  const p1 = (v) => (isNum(v) ? (Math.round(v * 10) / 10).toFixed(1) : '');
  const p0 = (v) => (isNum(v) ? String(Math.round(v)) : '');
  const kfmt = (v) => (!isNum(v) ? '' : v >= 100000 ? Math.round(v / 1000) + 'k' : v >= 1000 ? (v / 1000).toFixed(1) + 'k' : String(Math.round(v)));
  const spread = (a) => (a.n > 1 ? 'n=' + a.n + '  ' + p0(a.min) + '-' + p0(a.max) : 'n=1');
  const query = () => { const p = new URLSearchParams(); if (st.models.length) p.set('models', st.models.join(',')); if (st.ctx) p.set('ctx', st.ctx); if (st.from) p.set('from', st.from); if (st.to) p.set('to', st.to); if (st.tests.length) p.set('tests', st.tests.join(',')); return p; };

  // a percentage as a thin bar: the fill is the mean, the overlaid line is the min - max range of the runs
  function meter(a, cls) {
    const track = h('div', { class: 'pm-track ' + (cls || ''), role: 'img', 'aria-label': p1(a.mean) + ' percent' + (a.n > 1 ? ', range ' + p0(a.min) + ' to ' + p0(a.max) : '') });
    const fill = h('div', { class: 'pm-fill' }); fill.style.width = Math.max(0, Math.min(100, a.mean)).toFixed(1) + '%'; track.appendChild(fill);
    if (a.n > 1 && a.max > a.min) { const r = h('div', { class: 'pm-range', title: 'range of the ' + a.n + ' runs: ' + p1(a.min) + ' to ' + p1(a.max) }); r.style.left = a.min.toFixed(1) + '%'; r.style.width = Math.max(1, a.max - a.min).toFixed(1) + '%'; track.appendChild(r); }
    return track;
  }
  // the five domains as one compact profile (inline SVG): label, bar, value; a domain without a score is drawn as an empty dashed track
  function profile(c, domains) {
    const W = 330, RH = 22, L = 156, BW = 120, H = domains.length * RH + 4;
    const svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'pm-profile', role: 'img', 'aria-label': 'domain profile: ' + domains.map((d) => d.label + ' ' + (c.domains[d.id] ? p1(c.domains[d.id].mean) : 'not run')).join(', ') });
    domains.forEach((d, i) => {
      const a = c.domains[d.id], y = i * RH + 4;
      svg.appendChild(sv('text', { x: L - 8, y: y + 11, 'text-anchor': 'end', class: a ? 'pp-lab' : 'pp-lab off', text: d.label }));
      svg.appendChild(sv('rect', { x: L, y: y + 4, width: BW, height: 8, class: a ? 'pp-track' : 'pp-track none' }));
      if (a) {
        svg.appendChild(sv('rect', { x: L, y: y + 4, width: Math.max(1.5, BW * a.mean / 100), height: 8, class: 'pp-fill' }));
        if (a.n > 1 && a.max > a.min) svg.appendChild(sv('rect', { x: L + BW * a.min / 100, y: y + 7, width: Math.max(1.5, BW * (a.max - a.min) / 100), height: 2, class: 'pp-range' }));
        svg.appendChild(sv('text', { x: L + BW + 8, y: y + 11, class: 'pp-val', text: p1(a.mean) }));
      } else svg.appendChild(sv('text', { x: L + BW + 8, y: y + 11, class: 'pp-val off', text: 'not run' }));
      const t = sv('title', { text: d.label + (a ? ': ' + p1(a.mean) + ' % (' + spread(a) + ')' : ': no run of this configuration finished a module of this domain') + '  [weight ' + d.weight + ']' });
      svg.lastChild.appendChild(t);
    });
    return svg;
  }

  function view() {
    let data = null, err = '', loading = false, token = 0;
    const cases = new Map();      // key|module -> { loading } | { data } | { error }
    const root = h('div', { class: 'perf' }), filters = h('div', {}), body = h('div', {});
    root.appendChild(filters); root.appendChild(body);
    const set = (patch) => { Object.assign(st, patch); save(); };
    function load() {
      const my = ++token; loading = true;
      getJSON('/api/configs?' + query().toString()).then((d) => { if (my !== token) return; data = d; err = ''; loading = false; cases.clear(); paint(); })
        .catch((e) => { if (my !== token) return; err = String(e && e.message || e); loading = false; paint(); });
    }
    const refilter = (patch) => { set(patch); paintFilters(); load(); };
    const tog = (arr, v) => (arr.includes(v) ? arr.filter((x) => x !== v) : arr.concat([v]));
    const chip = (on, text, title, fn) => h('button', { class: 'chipbtn' + (on ? ' on' : ''), type: 'button', 'aria-pressed': on ? 'true' : 'false', title, on: { click: fn } }, text);
    function paintFilters() {
      const models = [...new Set(S.rows.map((r) => r.model))].sort(), ctxs = [...new Set(S.rows.map((r) => String(r.ctx)))].sort((a, b) => a - b);
      const tests = [...new Set(S.rows.flatMap((r) => r.modules || []))].sort((a, b) => B.modOrder(a) - B.modOrder(b) || a.localeCompare(b));
      const stat = (key, label, title) => h('label', { class: 'inline', title }, h('input', { type: 'checkbox', checked: st[key], id: 'pf-' + key, on: { change: (e) => { set({ [key]: e.target.checked }); body.classList.toggle('show-' + key, st[key]); } } }), label);
      filters.replaceChildren(h('div', { class: 'toolbar cmpf' },
        h('div', {}, h('div', { class: 'meta' }, 'Models (none ticked = all)'), h('div', { class: 'chips' }, models.map((m) => chip(st.models.includes(m), m, 'show ' + m, () => refilter({ models: tog(st.models, m) }))))),
        h('label', {}, 'Context', h('select', { 'aria-label': 'context', on: { change: (e) => refilter({ ctx: e.target.value }) } }, h('option', { value: '' }, 'all'), ctxs.map((c) => h('option', { value: c, selected: st.ctx === c }, c)))),
        h('label', {}, 'From', h('input', { type: 'date', value: st.from, 'aria-label': 'from date', on: { change: (e) => refilter({ from: e.target.value }) } })),
        h('label', {}, 'To', h('input', { type: 'date', value: st.to, 'aria-label': 'to date', on: { change: (e) => refilter({ to: e.target.value }) } })),
        h('div', {}, h('div', { class: 'meta' }, 'Must include tests'), h('div', { class: 'chips' }, tests.map((t) => chip(st.tests.includes(t), t, 'only runs that finished ' + t, () => refilter({ tests: tog(st.tests, t) }))))),
        h('div', {}, h('div', { class: 'meta' }, 'Statistics per module'), h('div', { class: 'row' }, stat('time', 'time', 'seconds the module took'), stat('turns', 'turns', 'requests the module made'),
          stat('tokens', 'tokens', 'generated tokens, and prompt tokens processed (summed over the requests: a multi-turn test re-sends its conversation every turn)'))),
        h('button', { class: 'btn', type: 'button', on: { click: () => refilter({ models: [], ctx: '', from: '', to: '', tests: [] }) } }, 'Clear filters')));
    }

    function statCells(s, tag, lab) {      // four reserved columns; hidden (not removed) when their statistic is off
      const a = s || {}, lv = (on, name, v) => (on ? [h('span', { class: 'sb-lab' }, name + ' '), v] : v || '');   // lab: a visible label before the value (side by side)
      return [h(tag || 'span', { class: 'pc-stat s-time', title: a.seconds ? 'mean time over ' + a.seconds.n + ' run(s)' + (a.seconds.n > 1 ? ', ' + fmtDur(a.seconds.min) + ' to ' + fmtDur(a.seconds.max) : '') : 'not recorded' }, lv(lab && a.seconds, 'time', fmtDur(a.seconds && a.seconds.mean))),
        h(tag || 'span', { class: 'pc-stat s-turns', title: a.turns ? 'mean requests over ' + a.turns.n + ' run(s)' : 'not recorded' }, lv(lab && a.turns, 'turns', p0(a.turns && a.turns.mean))),
        h(tag || 'span', { class: 'pc-stat s-tokens', title: a.gen_tokens ? 'generated tokens, mean over ' + a.gen_tokens.n + ' run(s)' : 'not recorded' }, lv(lab && a.gen_tokens, 'gen tok', kfmt(a.gen_tokens && a.gen_tokens.mean))),
        h(tag || 'span', { class: 'pc-stat s-tokens', title: a.prompt_tokens ? 'prompt tokens processed (summed over the requests), mean over ' + a.prompt_tokens.n + ' run(s)' : 'not recorded' }, lv(lab && a.prompt_tokens, 'processed', kfmt(a.prompt_tokens && a.prompt_tokens.mean)))];
    }
    function drill(c, m) {
      const key = c.key + '|' + m; let e = cases.get(key);
      if (!e) {
        e = { loading: true }; cases.set(key, e);
        const q = query(); q.set('key', c.key); q.set('module', m);
        getJSON('/api/config-cases?' + q.toString()).then((d) => { e.loading = false; e.data = d; paint(); }).catch((x) => { e.loading = false; e.error = String(x && x.message || x); paint(); });
      }
      if (e.loading) return h('div', { class: 'pc-drill dim' }, 'Loading cases...');
      if (e.error) return h('div', { class: 'pc-drill dim' }, 'Could not load the cases: ' + e.error);
      const d = e.data;
      if (!d.cases.length) return h('div', { class: 'pc-drill dim' }, 'No per-case data recorded for the ' + d.runs + ' run(s) of this module. ' + (d.note || ''));
      return h('div', { class: 'pc-drill' }, h('div', { class: 'pc-case pc-head' }, h('span', {}, d.cases.length + ' cases  -  pass rate over ' + d.with_data + ' of ' + d.runs + ' run(s)'), h('span', {}, ''), h('span', { class: 'pc-val' }, 'pass'), h('span', { class: 'pc-n' }, ''),
        h('span', { class: 'pc-stat s-time' }, 'time'), h('span', { class: 'pc-stat s-turns' }, 'turns'), h('span', { class: 'pc-stat s-tokens' }, 'gen tok'), h('span', { class: 'pc-stat s-tokens' }, 'processed')),
        d.cases.map((x) => { const sym = x.pass === x.n ? '+' : x.pass + x.partial === 0 ? 'x' : '~';
          return h('div', { class: 'pc-case', title: x.label }, h('span', { class: 'pc-name' }, h('span', { class: 'pc-sym s-' + (sym === '+' ? 'pass' : sym === 'x' ? 'fail' : 'part') }, sym), ' ' + trunc(x.label, 46)),
            meter({ mean: x.rate || 0, min: 0, max: 0, n: 1 }, 'thin'), h('span', { class: 'pc-val' }, x.pass + '/' + x.n), h('span', { class: 'pc-n' }, x.partial ? x.partial + ' partial' : ''), statCells(x.stats)); }),
        d.note ? h('div', { class: 'note' }, d.note) : null);
    }
    function card(c, domains, labels) {
      const picked = st.picked.includes(c.key), focus = B.perfFocus === c.key;
      const head = h('header', {}, h('label', { class: 'pc-pick', title: 'tick to compare side by side' }, h('input', { type: 'checkbox', checked: picked, 'aria-label': 'compare ' + c.model + ' at ' + c.ctx, on: { change: (e) => { set({ picked: e.target.checked ? st.picked.concat([c.key]) : st.picked.filter((k) => k !== c.key) }); paint(); } } }), 'compare'),
        h('h3', {}, String(c.model), h('span', { class: 'pc-ctx' }, 'ctx ' + c.ctx), c.remote ? h('span', { class: 'badge', title: 'run on a hosted endpoint' }, 'REMOTE') : null, B.suiteTag(c) ? h('span', { class: 'badge', title: 'test suite' }, B.suiteTag(c)) : null, c.approx_runs > 0 ? h('span', { class: 'badge', title: 'hard scores in ' + c.approx_runs + ' run(s) are approximate' }, 'APPROX ' + c.approx_runs) : null),
        h('div', { class: 'pc-set' }, (c.settings || 'settings not recorded') + (c.config_fp ? '   [' + c.config_fp.slice(0, 7) + ']' : '   [older runs: grouped by model and context]')));
      if (!c.total) return h('article', { class: 'scard empty' + (focus ? ' focus' : ''), id: 'card-' + c.key }, head, h('div', { class: 'pc-none' }, c.n_ok ? 'No scored module in its ' + c.n_ok + ' finished run(s) (speed tests only).' : 'No finished run: ' + c.n_failed + ' failed or cancelled.'),
        c.speed.gen_tps ? h('footer', {}, 'gen ' + p1(c.speed.gen_tps.mean) + ' tok/s') : null);
      const hero = h('div', { class: 'pc-hero' }, h('div', { class: 'pc-total' }, h('div', { class: 'pc-big', title: 'weighted mean of the domains that have a score' }, p1(c.total.mean)), h('div', { class: 'pc-unit' }, 'total %'),
        h('div', { class: 'pc-cov', title: c.coverage.have.map(B.domLabel).join(', ') }, c.coverage.have.length + ' of ' + c.coverage.of + ' domains' + (c.coverage.varies ? ' (varies)' : '')),
        h('div', { class: 'pc-quiet' }, c.n_ok + ' run' + (c.n_ok === 1 ? '' : 's') + (c.total.n > 1 ? '  ' + p0(c.total.min) + '-' + p0(c.total.max) : '')),
        c.n_failed ? h('div', { class: 'pc-quiet', title: c.failed.map((f) => String(f.time).replace('T', ' ') + ': ' + f.error).join('\n') }, c.n_failed + ' failed excluded') : null), profile(c, domains));
      const mods = h('div', { class: 'pc-mods' }, h('div', { class: 'pc-row pc-head' }, h('span', {}, 'module'), h('span', {}, ''), h('span', { class: 'pc-val' }, '%'), h('span', { class: 'pc-n' }, 'runs, range'),
        h('span', { class: 'pc-stat s-time' }, 'time'), h('span', { class: 'pc-stat s-turns' }, 'turns'), h('span', { class: 'pc-stat s-tokens' }, 'gen tok'), h('span', { class: 'pc-stat s-tokens', title: 'prompt tokens processed, summed over the requests' }, 'processed')));
      for (const d of domains) {
        if (d.kind === 'injection') continue;
        const mine = Object.keys(d.modules).filter((m) => c.modules[m]);
        if (!mine.length) continue;
        mods.appendChild(h('div', { class: 'pc-dom' }, d.label));
        for (const m of mine) { const a = c.modules[m], key = c.key + '|' + m, open = st.open.includes(key);
          mods.appendChild(h('div', { class: 'pc-row' }, h('button', { class: 'pc-name link', type: 'button', 'aria-expanded': open ? 'true' : 'false', title: labels[m] || m,
            on: { click: () => { set({ open: open ? st.open.filter((k) => k !== key) : st.open.concat([key]) }); paint(); } } }, (open ? '[-] ' : '[+] ') + (labels[m] || m),
            a.mixed ? h('span', { class: 'badge warn', title: 'its runs used ' + a.versions.length + ' different versions of this test (module fingerprints differ): the mean mixes them' }, 'MIXED VERSIONS') : null),
            meter(a), h('span', { class: 'pc-val' }, p1(a.mean)), h('span', { class: 'pc-n' }, spread(a)), statCells(a.stats)));
          if (open) mods.appendChild(drill(c, m));
        }
      }
      const inj = Object.entries(c.injection || {});
      if (inj.length) mods.appendChild(h('div', { class: 'pc-inj' }, 'Injection resistance: ' + inj.map(([m, v]) => m + ' followed ' + v.followed + ' of ' + v.of).join(';  ')));
      const sp = [c.speed.gen_tps ? 'gen ' + p1(c.speed.gen_tps.mean) + ' tok/s' : '', c.speed.prefill_tps ? 'prefill ' + p0(c.speed.prefill_tps.mean) + ' tok/s' : '', c.run_s ? 'run time ' + fmtDur(c.run_s.mean) : ''].filter(Boolean);
      return h('article', { class: 'scard' + (picked ? ' picked' : '') + (focus ? ' focus' : ''), id: 'card-' + c.key }, head, hero, mods,
        h('footer', {}, sp.join('   ') + (sp.length ? '   (speed is never part of a score)   ' : ''), h('button', { class: 'link', type: 'button', on: { click: () => { S.sel = c.runs.slice(0, 200); B.compare.set({ useSel: true, tab: 'score' }); go('compare'); } } }, 'its ' + c.n_ok + ' run' + (c.n_ok === 1 ? '' : 's') + ' in Compare')));
    }
    function sideBySide(cs, domains, labels) {
      const rows = [['Total', (c) => c.total, 'total']].concat(domains.flatMap((d) => [[d.label, (c) => c.domains[d.id], 'dom']].concat(d.kind === 'injection' ? [] : Object.keys(d.modules).map((m) => [labels[m] || m, (c) => c.modules[m], 'mod']))));
      const body2 = rows.filter(([, get]) => cs.some((c) => get(c))).map(([label, get, kind]) => {
        const vals = cs.map((c) => get(c)), have = vals.filter(Boolean).map((a) => a.mean), best = have.length > 1 && new Set(have).size > 1 ? Math.max(...have) : null;
        return h('tr', { class: 'sb-' + kind }, h('th', { scope: 'row' }, label), vals.map((a) => (a ? h('td', { class: a.mean === best ? 'sb-best' : '', title: a.mean === best ? 'highest of the compared configurations' : '' },
          h('div', { class: 'sb-cell' }, h('span', { class: 'sb-mark', 'aria-hidden': a.mean === best ? 'false' : 'true' }, a.mean === best ? '▲' : ''), h('span', { class: 'sb-num' }, p1(a.mean)), meter(a), h('span', { class: 'pc-n' }, spread(a))),
          kind === 'mod' ? h('div', { class: 'sb-stats' }, statCells(a.stats, null, true)) : null) : h('td', { class: 'dim' }, 'not run'))));
      });
      const speed = [['Gen tok/s', (c) => c.speed.gen_tps], ['Prefill tok/s', (c) => c.speed.prefill_tps], ['Run time', (c) => c.run_s]].filter(([, g]) => cs.some((c) => g(c))).map(([label, g]) =>
        h('tr', { class: 'sb-speed' }, h('th', { scope: 'row' }, label), cs.map((c) => { const a = g(c); return h('td', {}, a ? (label === 'Run time' ? fmtDur(a.mean) : p1(a.mean)) + '   ' : '', a ? h('span', { class: 'pc-n' }, 'n=' + a.n) : ''); })));
      return h('div', { class: 'panel sbs' }, h('div', { class: 'label' }, 'side by side (' + cs.length + ')'),
        h('div', { class: 'tablewrap' }, h('table', { class: 'sbtable dyn-cols' }, h('thead', {}, h('tr', {}, h('th', {}, ''), cs.map((c) => h('th', {}, String(c.model), B.suiteTag(c) ? h('span', { class: 'badge', title: 'test suite' }, B.suiteTag(c)) : null, h('span', { class: 'sub' }, 'ctx ' + c.ctx + '   ' + c.n_ok + ' run' + (c.n_ok === 1 ? '' : 's')), h('span', { class: 'sub' }, trunc(c.settings || '', 60)),
          h('span', { class: 'sub' }, c.total ? c.coverage.have.length + ' of ' + c.coverage.of + ' domains' : 'no score'))))), h('tbody', {}, body2, speed))),
        h('p', { class: 'note' }, '▲ marks the highest value in a row. Totals are comparable only when the coverage is the same; bars show the mean, the line on a bar the range between runs. Speed and run time are listed for reference and are not ranked.'),
        h('div', { class: 'toolbar2' }, h('button', { class: 'btn primary', type: 'button', title: 'replace the selection made on the Runs page with the runs of these configurations',
          on: { click: () => { S.sel = [...new Set(cs.flatMap((c) => c.runs))].slice(0, 200); B.compare.set({ useSel: true, tab: 'score', models: [], ctx: '', from: '', to: '', tests: [] }); go('compare'); } } }, 'Open in Compare'),
          h('button', { class: 'btn', type: 'button', on: { click: () => { set({ picked: [] }); paint(); } } }, 'Clear comparison')));
    }
    let cardsLz = null;
    function paint() {
      body.className = 'perf-body' + (st.time ? ' show-time' : '') + (st.turns ? ' show-turns' : '') + (st.tokens ? ' show-tokens' : '');
      if (err) { body.replaceChildren(B.emptyState('Could not load /api/configs: ' + err)); return; }
      if (!data) { body.replaceChildren(B.emptyState('Loading...')); return; }
      const domains = data.scoring.domains, labels = data.modules || {};
      const cs = data.configs.slice().sort((a, b) => ((b.key === B.perfFocus) - (a.key === B.perfFocus)) || ((b.total ? b.total.mean : -1) - (a.total ? a.total.mean : -1)));
      const picked = cs.filter((c) => st.picked.includes(c.key));
      const scored = cs.filter((c) => c.total).length;
      const scards = h('div', { class: 'scards' });
      if (cardsLz) cardsLz.destroy();
      cardsLz = B.lazyRows(scards, cs, (c) => card(c, domains, labels), { batch: 24, key: 'perf-cards' });
      body.replaceChildren(h('p', { class: 'note' }, data.ok + ' finished run' + (data.ok === 1 ? '' : 's') + ' in ' + cs.length + ' configuration' + (cs.length === 1 ? '' : 's') + ' (' + scored + ' with a score), highest total first. ' +
        (data.failed ? data.failed + ' failed or cancelled run' + (data.failed === 1 ? ' is' : 's are') + ' excluded from every number. ' : '') + data.recorded + ' of the ' + data.ok + ' finished runs have a live recording; time, turns and tokens come from recordings, so the others show a blank there.' +
        (data.scoring.error ? '  ' + data.scoring.error : '')),
        picked.length >= 2 ? sideBySide(picked, domains, labels) : picked.length === 1 ? h('div', { class: 'note' }, 'Tick one more scorecard to compare side by side.') : null,
        cs.length ? scards : B.emptyState('No run matches the filters.'));
      if (B.perfFocus) { const fi = cs.findIndex((c) => c.key === B.perfFocus); if (fi >= 0) cardsLz.ensure(fi); const el = document.getElementById('card-' + B.perfFocus); if (el && el.scrollIntoView) el.scrollIntoView({ block: 'nearest' }); }
    }
    paintFilters(); paint(); load();
    const t = setInterval(() => { if (!loading && document.visibilityState !== 'hidden') load(); }, 60000);
    onLeave(() => { clearInterval(t); token++; });
    return root;
  }
  B.register({ id: 'perf', order: 3.5, group: 'EVALUATE', code: 'MP', label: 'Model performance', view, needsRuns: true });
})(window.Bench);
