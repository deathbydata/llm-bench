'use strict';
/* Leaderboard: configurations ranked by their mean score (or single runs), for the total, a domain, a module, one case's
   pass rate, or a speed.  Ranks are computed by the server on request (GET /api/leaderboard, scores.leaderboard) among
   comparable results only: the same modules in the same test versions; other versions get their own, labelled list.
   Below the ranking: who leads each individual test (per module, and per case of the chosen module). */
(function (B) {
  const { h, S, go, getJSON, onLeave, fmtDur, trunc } = B;
  const DEF = { by: 'total', unit: 'config', time: false, turns: false, tokens: false, strict: false, dev: false };
  const st = Object.assign({}, DEF);
  try { const o = JSON.parse(localStorage.getItem('board') || '{}'); for (const k in DEF) if (typeof o[k] === typeof DEF[k]) st[k] = o[k]; } catch (e) { /* ignore */ }
  const save = () => { try { localStorage.setItem('board', JSON.stringify(st)); } catch (e) { /* ignore */ } };
  const isNum = (v) => typeof v === 'number' && isFinite(v);
  const p1 = (v) => (isNum(v) ? (Math.round(v * 10) / 10).toFixed(1) : '');
  const kfmt = (v) => (!isNum(v) ? '' : v >= 100000 ? Math.round(v / 1000) + 'k' : v >= 1000 ? (v / 1000).toFixed(1) + 'k' : String(Math.round(v)));

  function view() {
    let data = null, err = '', token = 0;
    const root = h('div', { class: 'board' }), bar = h('div', {}), body = h('div', {});
    root.appendChild(bar); root.appendChild(body);
    const set = (patch) => { Object.assign(st, patch); save(); };
    const kind = () => st.by.split(':')[0], module = () => (['m', 'c'].includes(kind()) ? st.by.split(':')[1] : '');
    function load() {
      const my = ++token;
      getJSON('/api/leaderboard?by=' + encodeURIComponent(st.by) + '&unit=' + st.unit + (st.strict ? '&strict=1' : '') + (st.dev ? '&dev=1' : '')).then((d) => { if (my !== token) return; data = d; err = ''; paintBar(); paint(); })
        .catch((e) => { if (my !== token) return; if (st.by !== 'total') { set({ by: 'total' }); load(); return; } err = String(e && e.message || e); paint(); });
    }
    const rankBy = (by) => { set({ by }); paintBar(); load(); };
    function paintBar() {
      const sc = (data && data.scoring) || S.scoring || { domains: [] }, labels = (data && data.modules) || S.modules || {};
      const mods = []; for (const d of sc.domains) if (d.kind !== 'injection') for (const m of Object.keys(d.modules)) if (!mods.includes(m)) mods.push(m);
      const opts = [['total', 'Total %']].concat(sc.domains.map((d) => ['d:' + d.id, 'Domain: ' + d.label])).concat(mods.map((m) => ['m:' + m, 'Module: ' + (labels[m] || m)]))
        .concat([['s:gen', 'Speed: generation tok/s (not a score)'], ['s:pre', 'Speed: prefill tok/s (not a score)']]);
      const cur = kind() === 'c' ? 'm:' + module() : st.by, cases = (data && data.cases) || [];
      const opt = (key, label, title) => h('label', { class: 'inline', title }, h('input', { type: 'checkbox', checked: st[key], id: 'lb-' + key, on: { change: (e) => { set({ [key]: e.target.checked }); body.classList.toggle('lb-' + key, st[key]); } } }), label);
      bar.replaceChildren(h('div', { class: 'toolbar' },
        h('label', {}, 'Rank by', h('select', { 'aria-label': 'rank by', on: { change: (e) => rankBy(e.target.value) } }, opts.map(([k, t]) => h('option', { value: k, selected: k === cur }, t)))),
        module() ? h('label', {}, 'Single case', h('select', { 'aria-label': 'single case', on: { change: (e) => rankBy(e.target.value ? 'c:' + module() + ':' + e.target.value : 'm:' + module()) } },
          h('option', { value: '' }, cases.length ? 'whole module (' + cases.length + ' cases)' : 'whole module (no per-case data)'), cases.map((c) => h('option', { value: c.id, selected: st.by === 'c:' + module() + ':' + c.id }, trunc(c.label, 60))))) : null,
        h('label', {}, 'Rank', h('select', { 'aria-label': 'what is ranked', on: { change: (e) => { set({ unit: e.target.value }); load(); } } }, h('option', { value: 'config', selected: st.unit === 'config' }, 'configurations, by mean score'),
          h('option', { value: 'run', selected: st.unit === 'run' }, 'single runs'))),
        h('div', {}, h('div', { class: 'meta' }, 'Optional columns'), h('div', { class: 'row' }, opt('time', 'time to test', 'seconds the test took (the whole run for the total)'), opt('turns', 'turns', 'requests made'),
          opt('tokens', 'tokens', 'generated tokens, and prompt tokens processed (summed over requests)')),
          h('label', { class: 'inline', title: 'off: suites still in development are left out; on: they are ranked too' }, h('input', { type: 'checkbox', checked: st.dev, id: 'lb-dev', on: { change: (e) => { set({ dev: e.target.checked }); load(); } } }), 'include dev suites'),
          h('label', { class: 'inline', title: 'off: one list ranks everything and marks entries from another test version; on: separate lists per test version' },
            h('input', { type: 'checkbox', checked: st.strict, id: 'lb-strict', on: { change: (e) => { set({ strict: e.target.checked }); load(); } } }), 'strict: only rank results from the same test versions'))));
    }
    function table(g, speed) {
      const isCase = kind() === 'c';
      const head = h('tr', {}, ['Rank', st.unit === 'run' ? 'Run' : 'Model and configuration', speed ? 'tok/s' : isCase ? 'Pass rate %' : 'Score %', 'Runs', 'Range'].map((x, i) => h('th', { class: i === 0 || i > 1 ? 'num' : '' }, x)),
        h('th', { class: 'num opt o-time', title: 'time to test' }, 'TTT'), h('th', { class: 'num opt o-turns' }, 'Turns'), h('th', { class: 'num opt o-tokens' }, 'Gen tok'), h('th', { class: 'num opt o-tokens', title: 'prompt tokens processed, summed over the requests' }, 'Processed tok'));
      const top = Math.max(...g.entries.map((e) => e.score), speed ? 1 : 100);
      const rowFor = (e) => { const s = e.stats || {}; const f = h('div', { class: 'pm-fill' }); f.style.width = Math.max(0, Math.min(100, e.score / top * 100)).toFixed(1) + '%';
        return h('tr', { class: e.rank === 1 ? 'first' : '' }, h('td', { class: 'rank' }, String(e.rank), e.tied ? h('span', { class: 'tie' }, 'tie') : null),
          h('td', { class: 'wrap' }, h('button', { class: 'link', type: 'button', title: st.unit === 'run' ? 'open this run' : 'open its scorecard on the Model performance page',
            on: { click: () => { if (st.unit === 'run') go('detail', { run: e.key }); else { B.perfFocus = e.config; go('perf'); } } } }, ...B.runTitle(st.unit === 'run' ? S.rows.find((x) => x.id === e.key) : null, B.shown(e) + ' @ ' + e.ctx + (B.suiteTag(e) ? ' \u00b7 ' + B.suiteTag(e) : ''))), ...B.laneBadges(B.laneNames(e)), e.remote ? h('span', { class: 'badge', title: 'run on a hosted endpoint' }, 'REMOTE') : null, e.approx_runs > 0 ? h('span', { class: 'badge', title: 'hard scores in ' + e.approx_runs + ' run(s) are approximate' }, 'APPROX ' + e.approx_runs) : null,
            h('span', { class: 'sub' }, (e.settings || 'settings not recorded') + (e.config_fp ? '  [' + e.config_fp.slice(0, 7) + ']' : '') + (st.unit === 'run' ? '  ' + String(e.time || '').replace('T', ' ') : '')),
            e.mixed ? h('span', { class: 'badge warn', title: 'its runs used different versions of this test' }, 'MIXED VERSIONS') : null,
            e.comparable === false ? h('span', { class: 'badge warn', title: e.note || 'not strictly comparable' }, 'NOTE') : null, e.comparable === false ? h('span', { class: 'sub note-text' }, e.note || '') : null),
          h('td', {}, h('div', { class: 'lb-score' }, h('b', {}, p1(e.score)), h('div', { class: 'pm-track', role: 'img', 'aria-label': p1(e.score) }, f))),
          h('td', { class: 'num' }, h('span', { class: 'lb-n' }, String(e.n)), e.single && st.unit !== 'run' ? h('span', { class: 'badge warn', title: 'a single run: no idea of its spread' }, 'SINGLE RUN') : null),
          h('td', { class: 'num' }, e.n > 1 && !isCase ? p1(e.min) + ' - ' + p1(e.max) : ''),
          h('td', { class: 'num opt o-time' }, s.seconds ? fmtDur(s.seconds.mean) : ''), h('td', { class: 'num opt o-turns' }, s.turns ? String(Math.round(s.turns.mean)) : ''),
          h('td', { class: 'num opt o-tokens' }, s.gen_tokens ? kfmt(s.gen_tokens.mean) : ''), h('td', { class: 'num opt o-tokens' }, s.prompt_tokens ? kfmt(s.prompt_tokens.mean) : '')); };
      const tbody = h('tbody', {}), lz = B.lazyRows(tbody, g.entries, rowFor, { batch: 60 });
      return h('div', { class: 'tablewrap' }, h('table', { class: 'board' }, h('thead', {}, head), tbody), lz.foot);
    }
    function paint() {
      body.className = 'board-body' + (st.time ? ' lb-time' : '') + (st.turns ? ' lb-turns' : '') + (st.tokens ? ' lb-tokens' : '');
      if (err) { body.replaceChildren(B.emptyState('Could not load the leaderboard: ' + err)); return; }
      if (!data) { body.replaceChildren(B.emptyState('Loading...')); return; }
      const speed = kind() === 's', labels = data.modules || {}, kids = [];
      const n = data.groups.reduce((a, g) => a + g.entries.length, 0);
      kids.push(h('p', { class: 'note' }, n + (st.unit === 'run' ? ' runs' : ' configurations') + ' ranked' + (data.failed ? '; ' + data.failed + ' failed or cancelled run' + (data.failed === 1 ? ' is' : 's are') + ' unranked' : '') + '. ' +
        (speed ? 'Speed is its own list and never part of a score rank. ' : (data.strict ? 'Strict: only comparable results share a list: the same modules in the same test versions (module fingerprints). ' : 'All results are ranked in one list. ')) +
        'Equal scores share a rank (1, 1, 3); inside a tie the shorter time comes first when a time is recorded. The run count is beside every entry: a single run says little.'));
      const nc = data.strict ? 0 : (data.not_comparable || 0);
      if (nc > 0) kids.push(h('p', { class: 'note', id: 'lb-nc' }, nc + ' of ' + n + ' entries use a different test version or module set (marked NOTE); their ranks are indicative, not strictly comparable.'));
      if (!data.groups.length) kids.push(B.emptyState('No finished run has a value for this.'));
      data.groups.forEach((g, i) => { kids.push(h('h3', {}, (data.groups.length > 1 ? (i === 0 ? 'Largest comparable group: ' : 'Other test version or module set: ') : '') + (speed ? 'all runs with this speed' : g.label) + '  (' + g.entries.length + ')')); kids.push(table(g, speed)); });
      // individual tests
      const ml = data.module_leaders || [];
      if (ml.length) {
        kids.push(h('h2', {}, 'Leaders by individual test'));
        kids.push(h('div', { class: 'tablewrap' }, h('table', { class: 'leaders' }, h('thead', {}, h('tr', {}, ['Module', '1st', '2nd', '3rd', 'Configurations ranked', ''].map((x) => h('th', {}, x)))),
          h('tbody', {}, ml.map((m) => h('tr', {}, h('td', {}, labels[m.module] || m.module), [0, 1, 2].map((k) => { const e = m.top[k];
            return h('td', { class: 'wrap' }, e ? [h('button', { class: 'link', type: 'button', on: { click: () => { B.perfFocus = e.config; go('perf'); } } }, B.shown(e) + ' @ ' + e.ctx + (B.suiteTag(e) ? ' \u00b7 ' + B.suiteTag(e) : '')), ...B.laneBadges(B.laneNames(e)), ' ' + p1(e.score) + ' ',
              h('span', { class: 'sub' }, 'rank ' + e.rank + ', n=' + e.n + (e.settings ? ', ' + trunc(e.settings, 40) : ''))] : ''); }),
            h('td', { class: 'num' }, String(m.entries), m.other_groups ? h('span', { class: 'sub' }, '+' + m.other_groups + ' other version group' + (m.other_groups === 1 ? '' : 's')) : null),
            h('td', {}, h('button', { class: 'btn', type: 'button', on: { click: () => rankBy('m:' + m.module) } }, 'rank by this'))))))));
      }
      const cl = data.case_leaders || [];
      if (module()) {
        kids.push(h('h3', {}, 'Each case of ' + (labels[module()] || module()) + ': best pass rate'));
        const clBody = h('tbody', {}), clLz = B.lazyRows(clBody, cl, (c) => h('tr', {}, h('td', { class: 'wrap', title: c.id }, trunc(c.label, 70)), h('td', { class: 'num' }, p1(c.best)),
            h('td', { class: 'wrap' }, c.leaders === c.configs && c.configs > 1 ? 'all ' + c.configs : c.top.map((e) => B.shown(e) + ' @ ' + e.ctx + (B.suiteTag(e) ? ' \u00b7 ' + B.suiteTag(e) : '')).join(', ') + (c.leaders > c.top.length ? ' and ' + (c.leaders - c.top.length) + ' more' : '')),
            h('td', { class: 'num' }, p1(c.mean)), h('td', { class: 'num' }, String(c.configs)),
            h('td', {}, h('button', { class: 'btn', type: 'button', on: { click: () => rankBy('c:' + module() + ':' + c.id) } }, 'rank by this'))), { batch: 60 });
        kids.push(cl.length ? h('div', {}, h('div', { class: 'tablewrap' }, h('table', { class: 'leaders' }, h('thead', {}, h('tr', {}, ['Case', 'Best pass rate %', 'Held by', 'Mean over configurations %', 'Configurations', ''].map((x) => h('th', {}, x)))), clBody)), clLz.foot)
          : h('p', { class: 'note' }, 'No per-case data recorded for this module in the largest comparable group.'));
      } else if (ml.length) kids.push(h('p', { class: 'note' }, 'Choose a module under "Rank by" to see who leads each of its individual cases.'));
      body.replaceChildren(...kids);
    }
    paintBar(); paint(); load();
    const t = setInterval(() => { if (document.visibilityState !== 'hidden') load(); }, 60000);
    onLeave(() => { clearInterval(t); token++; });
    return root;
  }
  B.register({ id: 'board', order: 3.7, group: 'EVALUATE', code: 'LB', label: 'Leaderboard', view, needsRuns: true });
})(window.Bench);
