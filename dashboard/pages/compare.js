'use strict';
/* Compare page: four tabs over one set of filters.  This file holds the shell (state, filters, tab bar, shared helpers
   in Bench.compare) and the Details tab; compare_score.js, compare_trends.js and compare_tests.js add the other tabs.
   Scores come from the server (scores.py, attached to every run as r.scores); nothing is scored in the browser, the
   page only averages repeats.  Tab and filter state is kept in sessionStorage so a refresh keeps it. */
(function (B) {
  const { h, S, num, isBool, fmt, mlabel, modLabel, modOrder, fmtTime, trunc, emptyState, modsOf, go, update, getJSON } = B;

  // ------------------------------------------------------------------ state
  const DEF = { tab: 'score', models: [], ctx: '', from: '', to: '', tests: [], status: 'ok', common: false, useSel: true,
    sort: 'total', dir: 'desc', open: [], tx: 'temperature', ty: 'total', tm: '', tcol: 'run', tsort: 'case' };
  const st = Object.assign({}, DEF);
  try { const o = JSON.parse(sessionStorage.getItem('cmp') || '{}'); for (const k in DEF) if (typeof o[k] === typeof DEF[k] && Array.isArray(o[k]) === Array.isArray(DEF[k])) st[k] = o[k]; } catch (e) { /* ignore */ }
  const save = () => { try { sessionStorage.setItem('cmp', JSON.stringify(st)); } catch (e) { /* ignore */ } };
  const set = (patch) => { Object.assign(st, patch); save(); update(); };

  // ------------------------------------------------------------------ shared helpers
  const isNum = (v) => typeof v === 'number' && isFinite(v);
  const p1 = (v) => (isNum(v) ? (Math.round(v * 10) / 10).toFixed(1) : '');
  const domains = () => (S.scoring ? S.scoring.domains : []);
  const scoredModules = () => { const out = []; for (const d of domains()) if (d.kind !== 'injection') for (const m of Object.keys(d.modules)) if (!out.includes(m)) out.push(m); return out; };
  function agg(vals) {      // mean / min / max / n of the numbers in vals
    const v = vals.filter(isNum);
    return v.length ? { mean: v.reduce((a, b) => a + b, 0) / v.length, min: Math.min(...v), max: Math.max(...v), n: v.length } : null;
  }
  // the settings that tell configurations apart (recorded per run; older runs lack some: '' then)
  const SETTINGS = [['ctx', 'ctx', (r) => r.ctx], ['temperature', 'temperature', (r) => r.temperature], ['top_p', 'top-p', (r) => r.top_p], ['top_k', 'top-k', (r) => r.top_k], ['min_p', 'min-p', (r) => r.min_p],
    ['repeat_penalty', 'repeat penalty', (r) => r.repeat_penalty], ['reasoning', 'reasoning budget', (r) => r.reasoning], ['profile', 'model profile', (r) => (r.profile === undefined ? undefined : r.profile ? 'on' : 'off')],
    ['send_reasoning', 'send reasoning', (r) => (r.send_reasoning === undefined ? undefined : r.send_reasoning ? 'on' : 'off')],
    ['effort', 'thinking effort', (r) => r.effort || 'not sent']];
  const SAMP = new Set(['top_p', 'top_k', 'min_p', 'repeat_penalty']);
  function settingVal(r, key) {      // display value: a sampling value that was not sent reads 'not sent', an unrecorded one ''
    const v = SETTINGS.find((s) => s[0] === key)[2](r);
    if (v === null || v === undefined) return SAMP.has(key) ? 'not sent' : key === 'temperature' ? '' : 'not recorded';
    return String(v);
  }
  function settingText(r) {
    const parts = [];
    if (isNum(r.temperature)) parts.push('temp ' + r.temperature);
    for (const k of SAMP) if (isNum(r[k])) parts.push(SETTINGS.find((s) => s[0] === k)[1] + ' ' + r[k]);
    if (r.profile !== undefined) parts.push(r.profile ? 'profile on' + (r.system_prefix ? ' + prefix' : '') : 'no profile');
    if (r.reasoning !== null && r.reasoning !== undefined) parts.push('reasoning ' + r.reasoning);
    if (r.send_reasoning) parts.push('reasoning sent back');
    if (r.effort) parts.push('effort ' + r.effort);
    return parts.join(', ');
  }
  // the server's key (scores.config_key), which the scorecard link looks up: a run on an endpoint has its thinking budget in it
  const cfgKey = (r) => r.lane_key || r.model + '|' + r.ctx + '|' + (r.config_fp || 'no-fingerprint') + (r.remote && Number.isInteger(r.reasoning_budget) ? ', thinking budget ' + r.reasoning_budget : '') + (B.suiteTag(r) ? '|s:' + r.suite + ' ' + (r.suite_v || '1') : '');
  function groupConfigs(runs) {
    const m = new Map();
    for (const r of runs) { const k = cfgKey(r); if (!m.has(k)) m.set(k, { key: k, model: B.shown(r), lane: !!r.lane_key, ctx: r.ctx, fp: r.lane_key ? '' : r.config_fp || '', runs: [] }); m.get(k).runs.push(r); }
    for (const c of m.values()) { c.runs.sort((a, b) => (a.ts < b.ts ? 1 : -1)); c.label = c.model + ' @ ' + c.ctx + (B.suiteTag(c.runs[0]) ? ' \u00b7 ' + B.suiteTag(c.runs[0]) : ''); c.sub = (settingText(c.runs[0]) || 'settings not recorded') + (c.fp ? '  [' + c.fp.slice(0, 7) + ']' : c.lane ? '  [lane: ' + [...new Set(c.runs.map((r) => r.model))].join(', ') + ']' : '  [no fingerprint: older runs, grouped by model and ctx]'); }
    return [...m.values()];
  }
  function bar(v, cls) {      // a percentage as a bar with the number printed
    return h('div', { class: 'sbar' + (cls ? ' ' + cls : ''), role: 'img', 'aria-label': p1(v) + ' percent' }, (() => { const f = h('div', { class: 'sbar-fill' }); f.style.width = Math.max(0, Math.min(100, v)).toFixed(1) + '%'; return f; })(), h('span', {}, p1(v)));
  }

  // ------------------------------------------------------------------ filters -> runs
  function filtered() {
    const sel = st.useSel && S.sel.length ? new Set(S.sel) : null;
    const pass = S.rows.filter((r) => (!sel || sel.has(r.id)) && (!st.models.length || st.models.includes(B.shown(r))) && (!st.ctx || String(r.ctx) === st.ctx)
      && (!st.from || (r.ts || '').slice(0, 10) >= st.from) && (!st.to || (r.ts || '').slice(0, 10) <= st.to) && st.tests.every((t) => modsOf(r).includes(t)));
    const done = pass.filter((r) => r.status === 'ok');
    return { ok: done.filter((r) => !r.served_changed), changed: done.filter((r) => r.served_changed), bad: pass.filter((r) => r.status !== 'ok'), sel };
  }
  // scores per run: the server's default ones, or (common modules only) a recomputation fetched once per run set
  const cache = new Map();
  function scoresFor(runs) {      // -> { map: Map(id -> scores), common: [modules] | null } or { loading } / { error }
    if (!st.common) return { map: new Map(runs.map((r) => [r.id, r.scores || {}])), common: null };
    const ids = runs.map((r) => r.id).sort();
    if (!ids.length) return { map: new Map(), common: [] };
    if (ids.length > 200) return { error: '"common modules only" handles at most 200 runs at a time; narrow the filters (now ' + ids.length + ').' };
    const key = ids.join(',');
    let c = cache.get(key);
    if (!c) {
      c = { loading: true }; cache.set(key, c);
      getJSON('/api/scores?common=1&ids=' + encodeURIComponent(key)).then((d) => { c.loading = false; c.map = new Map(Object.entries(d.scores)); c.common = d.common || []; if (S.tab === 'compare') update(); })
        .catch((e) => { c.loading = false; c.error = String(e && e.message || e); if (S.tab === 'compare') update(); });
    }
    return c;
  }
  function fpMismatch(runs) {      // modules that the shown runs ran with different test versions (module_fps)
    const seen = new Map();
    for (const r of runs) for (const [m, fp] of Object.entries(r.module_fps || {})) if (modsOf(r).includes(m)) { if (!seen.has(m)) seen.set(m, new Set()); seen.get(m).add(fp); }
    return [...seen].filter(([, s]) => s.size > 1).map(([m, s]) => ({ module: m, n: s.size }));
  }
  function yValue(sc, r, key) {      // 'total' | 'd:<domain>' | 'm:<module>' | 's:gen' | 's:pre'
    if (key === 's:gen') return num(r, 'gen_tps');
    if (key === 's:pre') return r.scores && r.scores.speed ? r.scores.speed.prefill_tps : undefined;
    if (!sc) return undefined;
    return key === 'total' ? sc.total : key.startsWith('d:') ? (sc.domains || {})[key.slice(2)] : (sc.modules || {})[key.slice(2)];
  }
  function yOptions() {
    return [['total', 'Total %']].concat(domains().map((d) => ['d:' + d.id, d.label + ' %'])).concat(scoredModules().map((m) => ['m:' + m, modLabel(m) + ' %']))
      .concat([['s:gen', 'Generation tok/s'], ['s:pre', 'Prefill tok/s']]);
  }

  // ------------------------------------------------------------------ filter bar
  function filterBar(f) {
    const models = [...new Set(S.rows.map(B.shown))].sort(), ctxs = [...new Set(S.rows.map((r) => String(r.ctx)))].sort((a, b) => a - b);
    const tests = [...new Set(S.rows.flatMap((r) => modsOf(r)))].sort((a, b) => modOrder(a) - modOrder(b) || a.localeCompare(b));
    const tog = (arr, v) => (arr.includes(v) ? arr.filter((x) => x !== v) : arr.concat([v]));
    const chip = (on, text, title, fn) => h('button', { class: 'chipbtn' + (on ? ' on' : ''), type: 'button', 'aria-pressed': on ? 'true' : 'false', title, on: { click: fn } }, text);
    return h('div', { class: 'toolbar cmpf' },
      h('div', {}, h('div', { class: 'meta' }, 'Models (none ticked = all)'), h('div', { class: 'chips' }, models.map((m) => chip(st.models.includes(m), m, 'show ' + m, () => set({ models: tog(st.models, m) }))))),
      h('label', {}, 'Context', h('select', { 'aria-label': 'context', on: { change: (e) => set({ ctx: e.target.value }) } }, h('option', { value: '' }, 'all'), ctxs.map((c) => h('option', { value: c, selected: st.ctx === c }, c)))),
      h('label', {}, 'From', h('input', { type: 'date', value: st.from, 'aria-label': 'from date', on: { change: (e) => set({ from: e.target.value }) } })),
      h('label', {}, 'To', h('input', { type: 'date', value: st.to, 'aria-label': 'to date', on: { change: (e) => set({ to: e.target.value }) } })),
      h('div', {}, h('div', { class: 'meta' }, 'Must include tests'), h('div', { class: 'chips' }, tests.map((t) => chip(st.tests.includes(t), t, 'only runs that finished ' + t, () => set({ tests: tog(st.tests, t) }))))),
      h('label', { class: 'inline', title: 'Recompute every score over the modules that all shown runs have a score for' }, h('input', { type: 'checkbox', checked: st.common, on: { change: (e) => set({ common: e.target.checked }) } }), 'common modules only'),
      S.sel.length ? h('label', { class: 'inline', title: 'The runs ticked on the Runs page' }, h('input', { type: 'checkbox', checked: st.useSel, on: { change: (e) => set({ useSel: e.target.checked }) } }), 'only the ' + S.sel.length + ' selected on Runs') : null,
      h('button', { class: 'btn', type: 'button', on: { click: () => set({ models: [], ctx: '', from: '', to: '', tests: [], common: false }) } }, 'Clear filters'));
  }
  function notes(f, sc) {
    const out = [];
    const line = (cls, text) => out.push(h('div', { class: cls }, text));
    line('note', f.ok.length + ' run' + (f.ok.length === 1 ? '' : 's') + ' compared' + (f.sel ? ' (limited to the ' + S.sel.length + ' selected on the Runs page)' : '') + '. ' +
      (f.bad.length ? f.bad.length + ' error / cancelled run' + (f.bad.length === 1 ? '' : 's') + ' match the filters and ' + (f.bad.length === 1 ? 'is' : 'are') + ' excluded from every score: ' +
        trunc(f.bad.map((r) => B.runText(r, B.shown(r) + ' @ ' + r.ctx + ' ' + fmtTime(r.ts)) + ' (' + r.status + ')').join('; '), 400) : 'No error or cancelled run matches the filters.'));
    if (f.changed.length) line('near', 'Left out of every score because the lane\'s model changed during the run: ' + trunc(f.changed.map((r) => r.served_name + ' \u2192 ' + r.served_end + ' (lane ' + r.model + ', ' + fmtTime(r.ts) + ')').join('; '), 400));
    const mm = fpMismatch(f.ok);
    if (mm.length) line('near', 'Not strictly comparable: ' + mm.map((x) => x.module + ' was run with ' + x.n + ' different test versions').join('; ') + ' (the test content or scoring changed between these runs; see the module fingerprints on the Details tab).');
    if (st.common && sc && sc.common) line(sc.common.length ? 'note' : 'near', sc.common.length ? 'Common modules only: every score below uses only ' + sc.common.join(', ') + ' (the modules all ' + f.ok.filter((r) => Object.keys((r.scores || {}).modules || {}).length).length + ' scored runs share).'
      : 'Common modules only: the shown runs share no scored module, so nothing can be scored. Narrow the filters (e.g. "must include tests").');
    if (S.scoring && S.scoring.error) line('near', 'Scoring weights: ' + S.scoring.error);
    return out;
  }
  function weightsPanel() {
    const sc = S.scoring; if (!sc) return null;
    return h('details', {}, h('summary', {}, 'Weights in use (scoring.json)' + (sc.error ? '  -  BUILT-IN DEFAULTS IN EFFECT' : '')),
      h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Domain', 'Weight', 'Built from (weight)'].map((x) => h('th', {}, x)))),
        h('tbody', {}, sc.domains.map((d) => h('tr', {}, h('td', {}, d.label), h('td', { class: 'num' }, String(d.weight)),
          h('td', { class: 'wrap' }, (d.kind === 'injection' ? 'injections NOT followed in: ' : '') + Object.entries(d.modules).map(([m, w]) => m + ' (' + w + ')').join(', '))))))),
      h('p', { class: 'note' }, 'Module %: tools = correct calls / 10; agent = answer fields / 4; hard = answer fields / 10 (weight ' + sc.hard_parts.answer + ') and ATT&CK techniques / 6 (weight ' + sc.hard_parts.attack +
        '); sast, sqli, xss = (vulnerabilities found + clean files left alone) / all; scan = found / 7; scanplus = found / 10 per level, levels weighted ' + [1, 2, 3].map((n) => sc.scanplus_levels[n] ?? 0).join(' / ') +
        '; juiceshop = challenges solved / all. A module that did not finish ok has no score (not 0). Domain % = weighted mean of its modules that have a score. Total % = weighted mean of the domains that have a score, so always read it with its coverage. Speed is shown next to the scores and never enters them.'),
      sc.comment ? h('p', { class: 'note' }, sc.comment) : null);
  }

  // ------------------------------------------------------------------ Details tab: the side-by-side table for the runs selected on the Runs page
  function cfgDiffRows(runs) {
    const defs = [
      ['Run time', (r) => fmtTime(r.ts)], ['Status', (r) => r.status === 'ok' ? 'ok' : r.status + (r.error && r.status === 'error' ? ': ' + trunc(r.error, 80) : '')],
      ['Model', (r) => B.shown(r)], ['Context', (r) => r.ctx],
      ['Modules run', (r) => modsOf(r).join(', ')], ['Tests (declared)', (r) => r.tests || ''],
      ['Temperature', (r) => r.temperature], ['Other sampling', (r) => B.samplingText(r, true)],
      ['Model profile', (r) => r.profile === undefined ? '' : r.profile ? 'applied' : 'none'],
      ['System prefix', (r) => B.prefixText(r) + (r.system_prefix_fp ? ' [' + r.system_prefix_fp + ']' : '')],
      ['Reasoning budget', (r) => r.reasoning ?? ''], ['Earlier reasoning sent back', (r) => (r.send_reasoning === undefined ? '' : r.send_reasoning ? 'yes (--send-reasoning)' : 'no')], ['Thinking effort', (r) => r.effort || 'not sent'],
      ['Seed', (r) => r.seed], ['Repeat', (r) => r.repeat],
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
  function tabDetails() {
    const picked = S.sel.map((id) => S.rows.find((r) => r.id === id)).filter(Boolean), runs = picked.slice(0, 6);
    if (runs.length < 2) return emptyState('The Details tab compares 2 to 6 individual runs side by side: tick them on the Runs page (checkboxes), then press "Compare selected". Selected so far: ' + runs.length + '.');
    const cols = runs.length;
    const thead = h('tr', {}, h('th', {}, 'Metric'), runs.map((r, i) => h('th', { class: 'num wrap' }, (i === 0 ? 'A (base) ' : String.fromCharCode(65 + i) + ' '),
      h('span', { class: 'sub' }, ...B.runTitle(r, B.shown(r) + ' @ ' + r.ctx), ...B.rowBadges(r)), h('span', { class: 'sub' }, fmtTime(r.ts)))));
    const body = [];
    // summary scores first (error / cancelled runs have none)
    const okRuns = runs.filter((r) => r.status === 'ok'), sc = scoresFor(okRuns), of = (r) => (sc.map && r.status === 'ok' ? sc.map.get(r.id) : null);
    body.push(h('tr', { class: 'group' }, h('td', { colspan: cols + 1 }, 'Summary scores, percent' + (st.common ? ' (common modules only' + (sc.common ? ': ' + (sc.common.join(', ') || 'none shared') : '') + ')' : '') + (sc.loading ? ' - loading...' : sc.error ? ' - ' + sc.error : ''))));
    const srow = (label, key, title) => {
      const vals = runs.map((r) => yValue(of(r), r, key));
      if (!vals.some(isNum)) return;
      const have = vals.filter(isNum), best = have.length >= 2 && new Set(have).size > 1 ? Math.max(...have) : undefined, base = vals[0];
      body.push(h('tr', {}, h('td', { title: title || '' }, label), vals.map((v, i) => {
        if (!isNum(v)) return h('td', { class: 'num dim' }, '');
        const d = i > 0 && isNum(base) ? v - base : null;
        return h('td', { class: 'num' }, h('span', { class: best !== undefined && v === best ? 'best' : '' }, p1(v)),
          key === 'total' ? h('span', { class: 'sub', title: B.coverageText(of(runs[i])) }, of(runs[i]).coverage.have.length + ' of ' + of(runs[i]).coverage.of + ' domains') : null,
          d === null ? null : h('span', { class: 'sub delta' + (d > 0 ? ' good' : d < 0 ? ' bad' : '') }, d === 0 ? '= same as A' : (d > 0 ? '+' : '−') + p1(Math.abs(d)) + ' vs A'));
      })));
    };
    srow('Total', 'total', 'weighted mean of the domains that have a score; compare only with equal coverage');
    for (const d of domains()) srow('Domain: ' + d.label, 'd:' + d.id, 'weight ' + d.weight);
    for (const m of scoredModules()) srow('Module: ' + modLabel(m), 'm:' + m);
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
    const bad = runs.filter((r) => r.status !== 'ok'), mm = fpMismatch(okRuns);
    return h('div', {}, h('p', { class: 'note' }, (picked.length > 6 ? 'Showing the first 6 of the ' + picked.length + ' selected runs (the side-by-side table takes at most 6). ' : '') + 'The ' + runs.length + ' runs selected on the Runs page, side by side. Best value per row is starred (by the metric\'s direction; neutral metrics are not ranked). Differences are shown against run A. Blank = module not run.' +
      (bad.length ? ' ' + bad.length + ' of them ended in error or were cancelled and have no summary scores.' : '')),
      mm.length ? h('div', { class: 'near' }, 'Not strictly comparable: ' + mm.map((x) => x.module + ' was run with ' + x.n + ' different test versions').join('; ') + '.') : null,
      h('div', { class: 'tablewrap' }, h('table', { class: 'cmp-details dyn-cols' }, h('thead', {}, thead), h('tbody', {}, body))));
  }

  // ------------------------------------------------------------------ page
  const TABS = [['score', 'Scoreboard'], ['trends', 'Trends'], ['tests', 'Tests'], ['details', 'Details']];
  const C = B.compare = { st, set, save, tabs: { details: tabDetails }, isNum, p1, agg, bar, domains, scoredModules, SETTINGS, settingVal, settingText, groupConfigs, cfgKey, filtered, scoresFor, fpMismatch, yValue, yOptions };
  function viewCompare() {
    if (!S.rows.length) return emptyState('No benchmark results yet. Run', 'run-bench.cmd');
    if (!TABS.some(([id]) => id === st.tab)) st.tab = 'score';
    const f = filtered(), sc = st.tab === 'details' ? null : scoresFor(f.ok);
    const tabbar = h('div', { class: 'tabs', role: 'tablist' }, TABS.map(([id, label]) => h('button', { class: 'tabbtn', type: 'button', role: 'tab', 'aria-selected': st.tab === id ? 'true' : 'false', on: { click: () => set({ tab: id }) } }, label)));
    let body;
    if (st.tab === 'details') body = tabDetails();
    else if (sc.error) body = emptyState(sc.error);
    else if (sc.loading) body = emptyState('Recomputing scores over the common modules...');
    else if (!f.ok.length) body = emptyState('No successful run matches the filters.');
    else body = (C.tabs[st.tab] || (() => emptyState('This tab did not load.')))(f, sc);
    return h('div', {}, tabbar, st.tab === 'details' ? h('div', { class: 'toolbar cmpf' }, h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: st.common, on: { change: (e) => set({ common: e.target.checked }) } }), 'common modules only (summary scores)')) : filterBar(f),
      st.tab === 'details' ? null : notes(f, sc), body, weightsPanel());
  }
  B.register({ id: 'compare', order: 4, group: 'EVALUATE', code: 'CP', label: 'Compare', view: viewCompare, needsRuns: true });
})(window.Bench);
