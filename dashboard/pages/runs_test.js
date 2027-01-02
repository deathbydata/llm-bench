'use strict';
/* page module: registers itself with the router in app.js (see Bench.register) */
(function (B) {
  const { h, sv, add, S, num, isBool, fmt, mlabel, modLabel, modOrder, cfgKey, cfgLabel, cfgLabelKey, fmtTime, trunc, cmp, emptyState, HINT, hintFor, statusBadge, rowBadges, shown, baseKey, modsOf, configs, go, update, getJSON, lazy, pre, kvList, valText } = B;

  const { glyph, rowActions, filterChips, scoreTone } = B;
  const DASH = '–';
  const dash = () => h('span', { class: 'k-dim' }, DASH);
  const sc = (x, text, title) => h('span', { class: scoreTone(x).cls === 'sc-bad' ? 'k-zero' : 'k-ok', title: title || false }, text);
  const outOf = (r, k, tot, dflt) => (num(r, k) === undefined ? null : { x: num(r, k), y: num(r, tot) || dflt });
  // Code F1: mean of the sast, sqli and xss F1 the run has
  function f1Of(r) {
    const parts = ['sast', 'sqli', 'xss'].map((m) => [m, num(r, m + '_f1')]).filter((p) => p[1] !== undefined);
    return parts.length ? { mean: parts.reduce((a, p) => a + p[1], 0) / parts.length, parts } : null;
  }
  // Scan: the better (higher found/total) of web scan and OWASP scan (juiceshop), with each one the run has for the hover. Scan+ has its own column.
  // the table scrolls in its own box and every update() rebuilds it: carry the scroll position over so it does not jump back
  const scrollAt = { x: 0, y: 0 };
  function keepScroll(wrap) {
    const x = scrollAt.x, y = scrollAt.y;
    const put = () => { if (!wrap.isConnected) return; wrap.scrollLeft = x; wrap.scrollTop = y; };
    setTimeout(put, 0); requestAnimationFrame(put);
    wrap.addEventListener('scroll', () => { if (wrap.isConnected) { scrollAt.x = wrap.scrollLeft; scrollAt.y = wrap.scrollTop; } });
    return wrap;
  }
  function scanOf(r) {
    const all = [['web scan', outOf(r, 'scan_found', 'scan_total', 7)], ['OWASP scan', outOf(r, 'juice_solved', 'juice_total', 0)]].filter((p) => p[1]);
    if (!all.length) return null;
    const ratio = (o) => (o.y ? o.x / o.y : o.x), best = all.reduce((a, p) => (ratio(p[1]) > ratio(a[1]) ? p : a));
    return { best: best[1], all };
  }
  const pairText = (o) => o.x + '/' + (o.y || '?');
  const lfOf = (r) => (typeof r.live_file === 'string' && r.live_file.endsWith('.jsonl') ? r.live_file.split('/').pop().slice(0, -6) : '');
  let liveIds = null, liveT = 0;     // ids of the recordings on disk; null until read
  function refreshLive() { if (Date.now() - liveT < 5000) return; liveT = Date.now(); getJSON('/api/live').then((j) => { const ids = new Set((j.files || []).map((x) => x.id)); const was = liveIds; liveIds = ids; if ((!was || was.size !== ids.size) && S.tab === 'runs-test') update(); }).catch(() => { /* keep the last list */ }); }
  const hasReplay = (r) => !!lfOf(r) && (!liveIds || liveIds.has(lfOf(r)));
  const pctOf = (o) => (o && o.y ? o.x / o.y : null);        // pass fraction of a { x, y } pair, null when there is no total
  const pairCell = (o, tip) => (o ? sc(o.x, pairText(o), tip || false) : dash());
  const ratioSort = (o) => (o ? (o.y ? o.x / o.y : o.x) : undefined);
  // Agentic summary (provisional): mean pass fraction of the members the run has (tools, agent, hard, cap)
  const agentParts = (r) => [['tools', outOf(r, 'tools_ok', 'tools_total', 10)], ['agent', outOf(r, 'agent_score', null, 4)], ['hard', outOf(r, 'hard_score', null, 10)], ['cap', outOf(r, 'cap_score', 'cap_total', 0)]]
    .map((p) => [p[0], p[1], pctOf(p[1])]).filter((p) => p[2] !== null);
  function agenticOf(r) { const ps = agentParts(r); return ps.length ? { mean: ps.reduce((a, p) => a + p[2], 0) / ps.length, parts: ps } : null; }
  function prefillOf(r) {
    const ps = (Array.isArray(r.prefill) ? r.prefill : []).filter((p) => p && typeof p.pp_tps === 'number' && isFinite(p.pp_tps));
    return ps.length ? { mean: ps.reduce((a, p) => a + p.pp_tps, 0) / ps.length, ps } : null;
  }
  const f1Col = (m) => ({ id: 'm_' + m, key: m + ' f1', label: m + ' F1', tip: 'F1 (0 to 1) of the ' + m + ' code-review test.', num: 1, sort: (r) => num(r, m + '_f1'),
    cell: (r) => (num(r, m + '_f1') === undefined ? dash() : sc(num(r, m + '_f1'), num(r, m + '_f1').toFixed(2))) });
  const mk = (id, key, label, tip, o, rest) => Object.assign({ id, key, label, tip, num: 1, rat: (r) => { const p = pctOf(o(r)); return p === null ? undefined : p; }, sort: (r) => ratioSort(o(r)), cell: (r) => pairCell(o(r)) }, rest || {});
  const cTools = mk('tools', 'tools /10', 'Tools', 'Tool-calling tasks right, out of 10.', (r) => outOf(r, 'tools_ok', 'tools_total', 10), { sort: (r) => num(r, 'tools_ok') });
  const cAgent = { id: 'agent', key: 'agent /4', label: 'Agent', tip: 'Score out of 4 for the multi-step agent investigation.', num: 1, sort: (r) => num(r, 'agent_score'), cell: (r) => (num(r, 'agent_score') === undefined ? dash() : sc(num(r, 'agent_score'), num(r, 'agent_score') + '/4')) };
  const cHard = { id: 'hard', key: 'hard /10', label: 'Hard', tip: 'Score out of 10 for the hard incident-analysis test.', num: 1, sort: (r) => num(r, 'hard_score'), cell: (r) => (num(r, 'hard_score') === undefined ? dash() : sc(num(r, 'hard_score'), num(r, 'hard_score') + '/10')) };
  const cCap = mk('cap', 'cap', 'Cap', 'Turn-cap adherence: cases right at the first prompt, out of total.', (r) => outOf(r, 'cap_score', 'cap_total', 0),
    { cell: (r) => { const o = outOf(r, 'cap_score', 'cap_total', 0); return o ? sc(o.x, pairText(o), 'recovered ' + (num(r, 'cap_recovered') ?? 0) + ', failed ' + (num(r, 'cap_failed') ?? 0)) : dash(); } });
  const cScanWeb = mk('m_scan', 'web scan', 'Web scan', 'Web scan: planted items found out of total.', (r) => outOf(r, 'scan_found', 'scan_total', 7));
  const cScanPlus = mk('scanplus', 'scan+', 'Scan+', 'Scan+ (three levels): planted items found out of total.', (r) => outOf(r, 'scanplus_found', 'scanplus_total', 0));
  const cJuice = mk('m_juice', 'owasp scan', 'OWASP scan', 'OWASP scan (Juice Shop): challenges solved out of total.', (r) => outOf(r, 'juice_solved', 'juice_total', 0));
  const sSum = (id, key, label, tip, g, sort, cell) => ({ id, key, label, tip, group: g, sum: 1, num: 1, sort, cell });
  const GROUPS = [
    { id: 'agentic', name: 'Agentic', sum: sSum('agentic', 'agentic', 'Agentic', 'Provisional: mean pass fraction of the agentic tests the run has (Tools, Agent, Hard, Cap), as a percentage. Hover a cell for each one.', 'agentic',
      (r) => { const a = agenticOf(r); return a ? a.mean : undefined; },
      (r) => { const a = agenticOf(r); return a ? sc(a.mean, Math.round(a.mean * 100) + '%', a.parts.map((p) => p[0] + ' ' + Math.round(p[2] * 100) + '%').join(', ')) : dash(); }),
      members: [cTools, cAgent, cHard, cCap] },
    { id: 'code', name: 'Code', sum: sSum('f1', 'code f1', 'Code F1', 'Mean F1 (0 to 1) of the code-review tests the run has: sast, sqli, xss.', 'code',
      (r) => { const f = f1Of(r); return f ? f.mean : undefined; },
      (r) => { const f = f1Of(r); return f ? sc(f.mean, f.mean.toFixed(2), f.parts.map((p) => p[0] + ' ' + p[1].toFixed(2)).join(', ')) : dash(); }),
      members: [f1Col('sast'), f1Col('sqli'), f1Col('xss')] },
    { id: 'web', name: 'Web', sum: sSum('scan', 'scan', 'Scan', 'Web scan (or OWASP scan when the run has that): found out of total.', 'web',
      (r) => { const s = scanOf(r); return s ? (s.best.y ? s.best.x / s.best.y : s.best.x) : undefined; },
      (r) => { const s = scanOf(r); return s ? sc(s.best.x, pairText(s.best), s.all.map((p) => p[0] + ' ' + pairText(p[1])).join(', ')) : dash(); }),
      members: [cScanWeb, cScanPlus, cJuice] },
  ];
  GROUPS[0].sum.rat = (r) => { const a = agenticOf(r); return a ? a.mean : undefined; };
  GROUPS[2].sum.rat = (r) => { const s = scanOf(r); return s && s.best.y ? s.best.x / s.best.y : undefined; };
  GROUPS.forEach((g) => g.members.forEach((m) => { m.group = g.id; m.mem = 1; }));
  const C_SEL = { id: 'sel', key: 'select', label: '', tip: 'Tick runs to compare or delete.', fixed: 1, cell: (r) => { const on = S.sel.includes(r.id);
    return h('input', { type: 'checkbox', checked: on, 'aria-label': 'select run ' + r.id, on: { change: (e) => {
      if (e.target.checked) { if (S.sel.length >= 200) { e.target.checked = false; S.note = 'At most 200 runs can be selected.'; update(); return; } S.sel.push(r.id); }
      else S.sel = S.sel.filter((x) => x !== r.id);
      S.note = ''; update(); } } }); } };
  const C_STATUS = { id: 'status', key: 'status', label: '', tip: 'Whether the run finished ([ok]), failed ([!!]) or was stopped ([--]).', fixed: 1, sort: (r) => (r.status === 'ok' ? 0 : 1),
    cell: (r) => h('span', { title: r.status === 'ok' ? 'ok' : r.status === 'cancelled' ? 'cancelled' : 'error' + (r.error ? ': ' + r.error : '') }, glyph(r.status === 'ok' ? 'ok' : r.status === 'cancelled' ? 'cancelled' : 'failed')) };
  const C_TS = { id: 'ts', key: 'time', label: 'Started', tip: 'When the run started.', sort: (r) => r.ts,
    cell: (r) => h('button', { class: 'k-act st', type: 'button', title: 'open this run', on: { click: () => go('detail', { run: r.id }) } }, fmtTime(r.ts)) };
  const C_MODEL = { id: 'model', key: 'model', label: 'Model', tip: 'The model that was tested.', fixed: 1, sort: (r) => shown(r), cls: 'm',
    cell: (r) => [B.runName(r) ? B.runTitle(r, shown(r)) : h('b', { class: 'k-bright', title: shown(r) }, shown(r)), ' ', h('span', { class: 'k-tags' }, ...rowBadges(r),
      r.status === 'cancelled' ? h('span', { class: 'k-tag k-warn' }, 'stopped') : null,
      r.status === 'error' ? h('span', { class: 'k-fail rsn', title: r.error || false }, trunc(r.error || 'error', 40)) : null)] };
  const C_CTX = { id: 'ctx', key: 'ctx', label: 'Ctx', tip: 'The context window, in tokens, the model was loaded with.', num: 1, sort: (r) => r.ctx, cell: (r) => h('span', { class: 'k-dim' }, String(r.ctx)) };
  const C_TOTAL = { id: 'total', key: 'total %', label: 'Score', tip: 'Overall score as a percentage, averaged over the test areas that were run.', num: 1, sort: (r) => (r.scores && typeof r.scores.total === 'number' ? r.scores.total : undefined),
    cell: (r) => (r.scores && typeof r.scores.total === 'number' && r.status === 'ok'
      ? h('span', { class: r.scores.total === 0 ? 'k-zero' : 'k-bright', title: r.scores.coverage.have.length + '/' + r.scores.coverage.of + ' domains. ' + B.coverageText(r.scores) }, B.pct1(r.scores.total)) : dash()) };
  const C_GEN = { id: 'gen', key: 'gen tok/s', label: 'Tok/s', tip: 'Generation speed: tokens per second the model writes.', num: 1, sort: (r) => num(r, 'gen_tps'), cell: (r) => (num(r, 'gen_tps') === undefined ? dash() : fmt('gen_tps', num(r, 'gen_tps'))) };
  const C_PREFILL = { id: 'prefill', key: 'prefill', label: 'Prefill', tip: 'Prompt-reading speed: mean tokens per second over the prefill depths the run measured.', num: 1, sort: (r) => { const p = prefillOf(r); return p ? p.mean : undefined; },
    cell: (r) => { const p = prefillOf(r); return p ? h('span', { class: 'k-bright', title: p.ps.map((e, i) => (typeof e.frac === 'number' ? Math.round(e.frac * 100) + '% depth' : 'depth ' + (i + 1)) + ': ' + e.pp_tps.toFixed(1) + ' tok/s').join('\n') }, p.mean.toFixed(1)) : dash(); } };
  const C_RLOOP = mk('reasonloop', 'reason loop', 'Reason loop', 'Reason loop test: cases right out of total.', (r) => outOf(r, 'reasonloop_score', 'reasonloop_total', 0));
  // the question sets, each shown once a run has a score for it: a percentage, with the counts in the tip of the cell
  const C_QSETS = [['socmal', 'SOC malware', 'Malware report questions'], ['soctir', 'SOC intel', 'Threat report questions'], ['dfirmcq', 'DFIR quiz', 'Forensics questions'],
    ['dfirctf', 'DFIR CTF', 'Forensics tasks'], ['owaspj', 'OWASP Java', 'Vulnerable or not: true-positive rate minus false-positive rate'], ['seven', 'Threat text', 'Threat text questions']].map(([m, label, tip]) => (
    { id: m, key: m, label, tip: tip + ', score out of 100.', num: 1, when: () => S.rows.some((r) => num(r, m + '_score') !== undefined), sort: (r) => num(r, m + '_score'), cell: (r) => { const v = num(r, m + '_score'); return v === undefined ? dash()
      : h('span', { class: v === 0 ? 'k-zero' : 'k-bright', title: r[m + '_correct'] + ' right of ' + r[m + '_n'] + (r[m + '_full'] === true ? ' (all questions)' : ' (sample)') + ', ' + (r[m + '_unparsed'] || 0) + ' without a readable answer, ' + (r[m + '_too_long'] || 0) + ' too long for the context' }, v.toFixed(1) + (r[m + '_partial'] === true ? ' part' : '')); } }));
  const C_TIME = { id: 'time', key: 'took', label: 'Took', tip: 'How long the whole run took, including loading the model.', num: 1, sort: (r) => num(r, 'run_s'),
    cell: (r) => (num(r, 'run_s') === undefined ? dash() : h('span', { class: 'k-muted', title: num(r, 'run_s') + ' s for the whole run (load and every module)' }, B.fmtDur(num(r, 'run_s')))) };
  const C_ACTS = { id: 'acts', key: 'actions', label: 'Actions', tip: '', cls: 'acts',
    cell: (r) => rowActions({ replay: hasReplay(r) ? { href: '#tab=live&lf=' + encodeURIComponent(lfOf(r)) } : { off: lfOf(r) ? 'the recording file is gone' : 'no recording was made for this run' },
      relaunch: { click: () => go('launch', { rerun: r.id }) }, detail: false }) };
  // layout: plain columns and groups in display order; a group is its summary plus its members
  // suites: tag filter (module-local, not in the URL) and a signed delta against the same model and ctx's most recent baseline run
  let suiteF = '';
  const isBase = (r) => !B.suiteTag(r);
  const baseBy = (() => { let rows = null, m = null; return () => { if (rows !== S.rows) { rows = S.rows; m = new Map(); for (const r of S.rows) if (isBase(r) && r.status === 'ok' && !r.served_changed) { const k = baseKey(r), a = m.get(k); if (!a) m.set(k, [r]); else a.push(r); } for (const a of m.values()) a.sort((x, y) => String(y.ts || '').localeCompare(String(x.ts || ''))); } return m; }; })();
  const suiteEff = () => (suiteF === '-' || S.rows.some((r) => B.suiteTag(r) === suiteF) ? suiteF : '');   // a tag no row has any more counts as all
  function suiteDelta(r, col) {
    const val = col.rat || col.sort;   // rat: the ratio behind an x/y or percent cell, undefined when the total is 0 or missing; its delta is in pp
    if (isBase(r) || !val) return null;
    const v = val(r); if (typeof v !== 'number' || !isFinite(v)) return null;
    const a = baseBy().get(baseKey(r)); if (!a) return null;
    let b; for (const x of a) { const bv = val(x); if (typeof bv === 'number' && isFinite(bv)) { b = bv; break; } }
    if (b === undefined) return null;
    if (col.rat) {
      const pp = Math.round((v - b) * 100);
      if (pp === 0) return h('span', { class: 'k-dim', title: 'same as the latest baseline run' }, ' =');
      return h('small', { class: pp > 0 ? 'k-ok' : 'k-fail', title: 'change in percentage points against the latest baseline run of this model and ctx' }, ' ' + (pp > 0 ? '+' : '-') + Math.abs(pp) + 'pp');
    }
    const d = v - b, ad = Math.abs(d), digits = col.id === 'total' || col.id === 'gen' || col.id === 'prefill' ? 1 : ad < 1 ? 2 : 1;
    if (Math.round(ad * Math.pow(10, digits)) === 0) return h('span', { class: 'k-dim', title: 'same as the latest baseline run' }, ' =');
    return h('small', { class: d > 0 ? 'k-ok' : 'k-fail', title: 'change against the latest baseline run of this model and ctx' }, ' ' + (d > 0 ? '+' : '-') + ad.toFixed(digits));
  }
  const SUITE_COL = { id: 'suite', key: 'suite', label: 'Suite', tip: 'The test suite the run used. Blank is the baseline suite. Each suite is shown on its own, never averaged with another.', sort: (r) => B.suiteTag(r),
    cell: (r) => { const t = B.suiteTag(r); return t ? h('span', { class: 'k-tag' + (r.suite_dev ? ' k-dim' : ''), title: t }, t) : null; } };
  function addDeltas(cols) { for (const c of cols) { if (!c.num || c.id === 'ctx' || c.id === 'time' || !c.cell || c.sdelta) continue; const o = c.cell; c.sdelta = 1; c.cell = (r) => { const x = o(r), d = suiteDelta(r, c); return d ? [x, d] : x; }; } }
  function suiteChips() {
    const tags = [...new Set(S.rows.map(B.suiteTag).filter(Boolean))].sort();
    if (!tags.length) return null;
    return filterChips([['', 'all suites'], ['-', 'baseline']].concat(tags.map((t) => [t, t])), suiteEff(), (k) => { suiteF = k; update(); });
  }
  const LAYOUT = [C_SEL, C_STATUS, C_TS, C_MODEL, SUITE_COL, C_CTX, C_TOTAL, C_GEN, GROUPS[0], GROUPS[1], GROUPS[2], C_PREFILL, C_RLOOP, ...C_QSETS, C_TIME, C_ACTS];
  const COLS = LAYOUT.flatMap((x) => (x.members ? [x.sum].concat(x.members) : [x]));
  addDeltas(COLS);
  // saved view state of this page only (not in the URL hash): grouping on/off, expanded groups, hidden columns
  const VKEY = 'rt:view';
  function loadView() {
    let v = null; try { v = JSON.parse(localStorage.getItem(VKEY) || 'null'); } catch (e) { v = null; }
    v = v && typeof v === 'object' ? v : {};
    const ids = (a) => (Array.isArray(a) ? a.filter((x) => typeof x === 'string') : []);
    return { group: v.group !== false, open: ids(v.open), hide: ids(v.hide) };
  }
  function saveView(v) { try { localStorage.setItem(VKEY, JSON.stringify(v)); } catch (e) { /* ignore */ } }
  function visibleCols(v) {
    const hid = (c) => !c.fixed && v.hide.includes(c.id), out = [];
    for (const x of LAYOUT) {
      if (!x.members) { if (!hid(x) && !(x.when && !x.when())) out.push(x); continue; }
      if (v.group) { if (hid(x.sum)) continue; out.push(x.sum); if (v.open.includes(x.id)) for (const m of x.members) if (!hid(m)) out.push(m); }
      else for (const m of x.members) if (!hid(m)) out.push(m);
    }
    return out;
  }

  const keyed = (th, k) => { th.setAttribute('data-col', k); return th; };
  function resetView() {
    S.f = { model: '', ctx: '', mod: '', from: '', to: '', hide: '' }; suiteF = ''; S.sel = []; S.rs = 'ts'; S.rd = 'desc'; S.note = ''; asking = false;
    try { for (const k of Object.keys(localStorage)) if (k.indexOf('tbl:runs-test|') === 0) localStorage.removeItem(k); } catch (e) { /* ignore */ }
    update(); B.saveHash();
    for (const w of document.querySelectorAll('#main .tablewrap')) w.scrollLeft = 0;
  }

  function filterRows(noStatus) {
    const f = S.f;
    return S.rows.filter((r) => {
      if (f.model && shown(r) !== f.model) return false;
      if (f.ctx && String(r.ctx) !== f.ctx) return false;
      if (f.mod && !modsOf(r).includes(f.mod)) return false;
      const sf = suiteEff(); if (sf === '-' ? !isBase(r) : sf && B.suiteTag(r) !== sf) return false;
      const d = (r.ts || '').slice(0, 10);
      if (f.from && d < f.from) return false;
      if (f.to && d > f.to) return false;
      if (!noStatus && f.hide === '1' && r.status !== 'ok') return false;      // status chips: '' all, '1' ok only, 'f' failed (error or stopped) only
      if (!noStatus && f.hide === 'f' && r.status === 'ok') return false;
      return true;
    });
  }
  function selectEl(label, value, options, onchange) {
    const sel = h('select', { on: { change: (e) => onchange(e.target.value) } }, h('option', { value: '' }, 'all'),
      options.map((o) => h('option', { value: String(o), selected: String(o) === value }, String(o))));
    sel.value = value;
    return h('label', {}, label, sel);
  }
  // delete = move to trash (results/trash), through POST /api/control/delete-runs; needs control like every other change
  let info = null, asking = false, trashOpen = false, trash = null, busy = false;
  const ctl = B.ctl;
  const whyNot = () => (!info ? 'loading...' : !info.control ? (info.reason || 'read-only: restart the dashboard with --control to delete runs') : '');
  function refreshInfo() { ctl.info().then((r) => { const was = whyNot(); if (r.ok) info = r.j; if (whyNot() !== was && S.tab === 'runs-test') update(); }).catch(() => { /* keep the last state */ }); }
  function loadTrash() { getJSON('/api/trash').then((d) => { trash = d.trash || []; if (S.tab === 'runs-test') update(); }).catch((e) => { trash = []; S.note = 'Could not read the trash: ' + (e && e.message || e); update(); }); }
  async function deleteRuns(ids) {
    busy = true; asking = false; update();
    try {
      const r = await ctl.api('/api/control/delete-runs', { ids });
      if (!r.ok) S.note = 'Not deleted: ' + (r.j.error || 'HTTP ' + r.status);
      else {
        const gone = new Set(r.j.removed), map = r.j.renumbered || {};
        S.sel = S.sel.filter((x) => !gone.has(x)).map((x) => map[x] || x);
        S.note = r.j.removed.length + ' run' + (r.j.removed.length === 1 ? '' : 's') + ' moved to the trash (restore them from "Show trash").' +
          (r.j.refused.length ? ' Not deleted: ' + r.j.refused.map((x) => x.id + ' - ' + x.reason).join('; ') : '');
        trash = null;
      }
    } catch (e) { S.note = 'Not deleted: ' + (e && e.message || e); }
    busy = false; B.saveHash();
    await B.reload();
  }
  async function restoreRuns(tids) {
    busy = true; update();
    try {
      const r = await ctl.api('/api/control/restore-runs', { trash_ids: tids });
      S.note = !r.ok ? 'Not restored: ' + (r.j.error || 'HTTP ' + r.status) : r.j.restored.length + ' run' + (r.j.restored.length === 1 ? '' : 's') + ' restored.' +
        (r.j.refused.length ? ' Not restored: ' + r.j.refused.map((x) => x.reason).join('; ') : '');
    } catch (e) { S.note = 'Not restored: ' + (e && e.message || e); }
    busy = false; trash = null; B.saveHash();
    await B.reload();
  }
  function trashPanel() {
    if (trash === null) { loadTrash(); return h('div', { class: 'panel' }, h('div', { class: 'label' }, 'trash'), h('div', { class: 'dim' }, 'Loading...')); }
    const w = whyNot();
    return h('div', { class: 'panel trash' }, h('div', { class: 'label' }, 'trash (' + trash.length + ')'),
      h('p', { class: 'note' }, 'Deleted runs are moved to results/trash and stay there until you restore them. Nothing is erased from the browser: to empty the trash, delete the folder results/trash by hand. Tune files and call logs are not covered.'),
      trash.length ? h('div', { class: 'tablewrap' }, h('table', { class: 'trashlist' }, h('thead', {}, h('tr', {}, ['Deleted', 'Run time', 'Model', 'Ctx', 'Tests', 'Error', 'Files', ''].map((x) => h('th', {}, x)))),
        h('tbody', {}, trash.map((t) => h('tr', {}, h('td', {}, fmtTime(t.deleted_at)), h('td', {}, fmtTime(t.time)), h('td', {}, String(t.model)), h('td', { class: 'num' }, String(t.ctx)),
          h('td', { class: 'wrap' }, String(t.tests || '')), h('td', { class: 'wrap' }, trunc(t.error || '', 70)), h('td', { class: 'num' }, String(t.files)),
          h('td', {}, h('button', { class: 'btn', type: 'button', disabled: !!w || busy, title: w || 'put this run back', on: { click: () => restoreRuns([t.trash_id]) } }, 'Restore')))))))
        : h('div', { class: 'dim' }, 'The trash is empty.'),
      trash.length > 1 ? h('div', { class: 'toolbar2' }, h('button', { class: 'btn', type: 'button', disabled: !!w || busy, title: w || '', on: { click: () => restoreRuns(trash.slice(0, 200).map((t) => t.trash_id)) } }, 'Restore all')) : null);
  }
  
  function viewRuns() {
    refreshInfo();
    if (!S.rows.length) return h('div', {}, emptyState('No benchmark results found in ' + S.dir + '. Run', 'run-bench.cmd'), S.note ? h('div', { class: 'note' }, S.note) : null,
      h('div', { class: 'toolbar2' }, h('button', { class: 'btn', type: 'button', on: { click: () => { trashOpen = !trashOpen; update(); } } }, trashOpen ? 'Hide trash' : 'Show trash')), trashOpen ? trashPanel() : null);
    const models = [...new Set(S.rows.map(shown))].sort();
    const ctxs = [...new Set(S.rows.map((r) => r.ctx))].sort((a, b) => a - b);
    const mods = [...new Set(S.rows.flatMap(modsOf))].sort((a, b) => modOrder(a) - modOrder(b) || a.localeCompare(b));
    const base = filterRows(true), nFailed = base.filter((r) => r.status !== 'ok').length, nOk = base.length - nFailed;
    const chips = filterChips([['', 'all'], ['1', 'ok ' + nOk], ['f', 'failed ' + nFailed]], S.f.hide || '', (k) => { S.f.hide = k; update(); });
    const tb = h('div', { class: 'toolbar' },
      selectEl('Model', S.f.model, models, (v) => { S.f.model = v; update(); }),
      selectEl('Context', S.f.ctx, ctxs, (v) => { S.f.ctx = v; update(); }),
      selectEl('Module run', S.f.mod, mods, (v) => { S.f.mod = v; update(); }),
      h('label', {}, 'From', h('input', { type: 'date', value: S.f.from, on: { change: (e) => { S.f.from = e.target.value; update(); } } })),
      h('label', {}, 'To', h('input', { type: 'date', value: S.f.to, on: { change: (e) => { S.f.to = e.target.value; update(); } } })),
      chips, suiteChips(),
      h('button', { class: 'btn', type: 'button', on: { click: () => { S.f = { model: '', ctx: '', mod: '', from: '', to: '', hide: '' }; suiteF = ''; update(); } } }, 'Clear filters'),
      h('button', { class: 'btn', type: 'button', title: 'Reset this page: default column order and widths, default sort (newest first), no filters, no ticked runs, scrolled back to the left. Runs are not changed.', on: { click: resetView } }, 'Reset view'),
      h('span', { class: 'spacer' }),
      h('span', { class: 'meta' }, S.sel.length + ' selected'),
      h('button', { class: 'btn', type: 'button', disabled: !S.sel.length, on: { click: () => { S.sel = []; update(); } } }, 'Clear selection'),
      h('button', { class: 'btn primary', type: 'button', disabled: S.sel.length < 2, on: { click: () => go('compare') } }, 'Compare selected'));
    const rows = filterRows();
    const failed = rows.filter((r) => r.status !== 'ok'), w = whyNot();
    const tb2 = h('div', { class: 'toolbar' },
      h('button', { class: 'btn', type: 'button', 'aria-pressed': String(loadView().group), title: 'On: one summary column per test group with a [+] to open its tests. Off: every test column side by side.',
        on: { click: () => { const v = loadView(); v.group = !v.group; saveView(v); update(); } } }, 'Group tests: ' + (loadView().group ? 'on' : 'off')),
      h('button', { class: 'btn rt-colbtn', type: 'button', title: 'choose which columns to show', on: { click: () => { pickOpen = true; update(); } } }, 'Columns'),
      h('button', { class: 'btn', type: 'button', disabled: !failed.length, title: 'tick every error / cancelled run that matches the filters above', on: { click: () => { S.sel = [...new Set(S.sel.concat(failed.map((r) => r.id)))].slice(0, 200); asking = false; S.note = ''; update(); } } },
        'Select all failed (' + failed.length + ')'),
      h('button', { class: 'btn', type: 'button', disabled: !S.sel.length || !!w || busy, title: w || 'move the ticked runs to the trash', on: { click: () => { asking = true; update(); } } }, 'Delete selected (' + S.sel.length + ')'),
      w && S.sel.length ? h('span', { class: 'meta' }, w) : null,
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn', type: 'button', on: { click: () => { trashOpen = !trashOpen; trash = null; update(); } } }, trashOpen ? 'Hide trash' : 'Show trash'));
    const confirm = asking && S.sel.length ? h('div', { class: 'near' }, 'Move ' + S.sel.length + ' run' + (S.sel.length === 1 ? '' : 's') + ' to the trash? Their result rows, server logs, live recordings and detail files move to results/trash and can be restored from "Show trash". ',
      h('button', { class: 'btn primary', type: 'button', on: { click: () => deleteRuns(S.sel.slice()) } }, 'Move ' + S.sel.length + ' to trash'), ' ',
      h('button', { class: 'btn', type: 'button', on: { click: () => { asking = false; update(); } } }, 'Cancel')) : null;
    const col = COLS.find((c) => c.id === S.rs && c.sort) || COLS.find((c) => c.id === 'ts');
    rows.sort((a, b) => cmp(col.sort(a), col.sort(b), S.rd) || cmp(a.ts, b.ts, 'desc'));
    refreshLive();
    const view = loadView(), cols = visibleCols(view), sig = cols.map((c) => c.id).join('.');
    const toggle = (g) => { const v = loadView(); v.open = v.open.includes(g) ? v.open.filter((x) => x !== g) : v.open.concat(g); saveView(v); update(); };
    const firstOf = (c) => c.mem && GROUPS.find((g) => g.id === c.group).members[0].id === c.id;
    const head = h('tr', {}, cols.map((c) => {
      const cls = (c.sort ? 'sortable' : '') + (c.num ? ' num' : '') + (c.sum ? ' rt-sum' : '') + (c.mem && view.group ? ' rt-mem rt-g-' + c.group : '') + (view.group && firstOf(c) ? ' rt-first' : '');
      if (!c.sort) return keyed(h('th', { class: cls, scope: 'col', title: c.tip || false, 'aria-label': c.tip ? c.key : false }, c.label), c.key);
      const open = c.sum && view.open.includes(c.group);
      const tog = c.sum ? h('button', { class: 'k-act rt-tog', type: 'button', name: 'tog-' + c.group, 'aria-expanded': open ? 'true' : 'false', 'aria-label': (open ? 'hide' : 'show') + ' the ' + c.label + ' member columns',
        title: (open ? 'hide' : 'show') + ' the member columns of this group',
        on: { click: (e) => { e.stopPropagation(); toggle(c.group); }, keydown: (e) => e.stopPropagation(), pointerdown: (e) => e.stopPropagation() } }, open ? '[-]' : '[+]') : null;
      return keyed(h('th', { class: cls, tabindex: 0, scope: 'col', title: c.tip + ' Click to sort.', 'aria-label': 'Sort by ' + (c.label || c.key),
        on: { click: () => { if (S.rs === c.id) S.rd = S.rd === 'asc' ? 'desc' : 'asc'; else { S.rs = c.id; S.rd = 'desc'; } update(); },
          keydown: (e) => { if (e.key === 'Enter') e.target.click(); } } },
        c.label + (S.rs === c.id ? (S.rd === 'asc' ? ' ▲' : ' ▼') : ''), tog ? ' ' : null, tog), c.key);
    }));
    const rowFor = (r) => h('tr', {}, cols.map((c) => h('td', { class: (c.num ? 'num ' : '') + (c.cls || '') + (c.mem && view.group ? ' rt-mem rt-g-' + c.group : '') + (view.group && firstOf(c) ? ' rt-first' : '') }, c.cell(r))));
    // the table draws in batches; rows is the full, filtered and sorted array, so sorting, filtering and ticking never look at drawn rows only
    const tbody = h('tbody', {}), lz = B.lazyRows(tbody, rows, rowFor, { batch: 60, key: 'runs-test|' + JSON.stringify([S.rs, S.rd, S.f, sig]) });
    lz.foot.append(' ', h('button', { class: 'link', type: 'button', on: { click: () => lz.ensure(lz.shown + 29) } }, 'Show more'));
    // the first class names the table in the saved layout key (tbl:runs-test|<class>|dyn), so widths saved for one column set never land on another
    const tcls = 'rt-' + sig.replace(/[^a-z0-9_.]/g, '').replace(/\./g, '-');
    return h('div', { class: 'rt' }, tb, tb2, confirm,
      S.note ? h('div', { class: 'note' }, S.note) : null, trashOpen ? trashPanel() : null,
      rows.length ? keepScroll(h('div', { class: 'tablewrap runs-wrap' }, h('table', { class: tcls + ' runs dyn-cols' }, h('thead', {}, head), tbody), lz.foot))
        : emptyState('No rows match the filters.'),
      h('p', { class: 'note' }, rows.length + ' of ' + S.rows.length + ' rows'), pickOpen ? picker(view) : null);
  }

  // column picker: a design-kit popover with a tick box per column; saved in localStorage
  let pickOpen = false, pickFocus = '';
  function picker(view) {
    const close = () => { pickOpen = false; update(); setTimeout(() => { const b = document.querySelector('#main .rt-colbtn'); if (b) b.focus(); }, 0); };
    const box = (c, tag) => h('label', { class: 'rt-pick' }, h('input', { type: 'checkbox', name: 'pick-' + c.id, checked: !view.hide.includes(c.id),
      on: { change: (e) => { const v = loadView(); v.hide = e.target.checked ? v.hide.filter((x) => x !== c.id) : v.hide.concat(c.id); saveView(v); pickFocus = c.id; update(); } } }),
      ' ', c.label || c.key, tag ? h('span', { class: 'k-dim' }, ' ' + tag) : null);
    const row = (lab, kids) => h('div', { class: 'k-pop-row' }, h('span', { class: 'k-pop-l' }, lab), h('span', { class: 'k-pop-v' }, kids));
    const pop = h('div', { class: 'k-pop', tabindex: '-1' }, h('div', { class: 'k-pop-head' }, h('b', {}, 'Columns'), h('span', { class: 'k-acts' }, h('button', { class: 'k-act', type: 'button', on: { click: close } }, 'Close'))),
      row('plain', LAYOUT.filter((x) => !x.members && !x.fixed && !(x.when && !x.when())).map((c) => box(c))),
      GROUPS.map((g) => row(g.name, [box(g.sum, 'summary'), g.members.map((m) => box(m))])),
      h('div', { class: 'k-acts k-pop-acts' },
        h('button', { class: 'k-act', type: 'button', on: { click: () => { const v = loadView(); v.hide = []; saveView(v); update(); } } }, 'Show all'),
        h('button', { class: 'k-act', type: 'button', on: { click: () => { saveView({ group: true, open: [], hide: [] }); update(); } } }, 'Reset')));
    pop.setAttribute('role', 'dialog'); pop.setAttribute('aria-label', 'columns');
    const back = h('div', { class: 'k-pop-back', on: { click: (e) => { if (e.target === back) close(); }, keydown: (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } } } }, pop);
    setTimeout(() => { const t = pickFocus && back.isConnected && back.querySelector('input[name="pick-' + pickFocus + '"]'); (t || pop).focus(); pickFocus = ''; }, 0);
    return back;
  }

  B.register({ id: 'runs-test', order: 3.05, group: 'OBSERVE', code: 'RT', label: 'Runs [test]', view: viewRuns, needsRuns: true });
})(window.Bench);
