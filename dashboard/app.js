'use strict';
/* LLM bench results dashboard.
   All API data is untrusted text.  The DOM is built only with createElement / createElementNS /
   textContent / a small allow-list of setAttribute names.  No HTML strings are ever parsed. */
(function () {
  // ------------------------------------------------------------------ DOM helpers
  const SAFE_ATTRS = new Set(['class', 'id', 'type', 'title', 'colspan', 'for', 'name', 'aria-label',
    'aria-selected', 'aria-pressed', 'aria-current', 'aria-hidden', 'aria-expanded', 'aria-controls', 'role', 'tabindex', 'min', 'max', 'step', 'rows', 'maxlength', 'placeholder', 'scope', 'autocomplete', 'size']);
  function add(node, kids) {
    for (const k of kids) {
      if (k === null || k === undefined || k === false) continue;
      if (Array.isArray(k)) add(node, k);
      else if (k instanceof Node) node.appendChild(k);
      else node.appendChild(document.createTextNode(String(k)));
    }
  }
  function h(tag, props, ...kids) {
    const n = document.createElement(tag);
    for (const key in (props || {})) {
      const v = props[key];
      if (v === undefined || v === null || v === false) continue;
      if (key === 'text') n.textContent = String(v);
      else if (key === 'on') { for (const ev in v) n.addEventListener(ev, v[ev]); }
      else if (key === 'value' || key === 'checked' || key === 'disabled' || key === 'selected' || key === 'open' || key === 'multiple') n[key] = v;
      else if (SAFE_ATTRS.has(key)) n.setAttribute(key, String(v));
      else if (key === 'href' && String(v).startsWith('#')) n.setAttribute(key, String(v)); // in-page links only
      else throw new Error('attribute not allowed: ' + key);
    }
    add(n, kids);
    return n;
  }
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const SVG_ATTRS = new Set(['x', 'y', 'x1', 'y1', 'x2', 'y2', 'cx', 'cy', 'r', 'd', 'width', 'height', 'viewBox',
    'class', 'text-anchor', 'role', 'aria-label', 'transform', 'dominant-baseline', 'points', 'preserveAspectRatio', 'pathLength']);
  function sv(tag, props, ...kids) {
    const n = document.createElementNS(SVG_NS, tag);
    for (const key in (props || {})) {
      const v = props[key];
      if (v === undefined || v === null) continue;
      if (key === 'text') n.textContent = String(v);
      else if (SVG_ATTRS.has(key)) n.setAttribute(key, String(v));
      else throw new Error('svg attribute not allowed: ' + key);
    }
    add(n, kids);
    return n;
  }
  const MODULE_ORDER_FALLBACK = ['gen', 'prefill', 'tools', 'agent', 'hard', 'cap', 'sast', 'sqli', 'xss', 'reasonloop', 'scan', 'scanplus', 'juiceshop', 'socmal', 'soctir', 'dfirmcq', 'dfirctf', 'owaspj', 'seven'];

  // ------------------------------------------------------------------ state
  const S = {
    rows: [], metrics: [], reg: new Map(), modules: {}, order: [], dir: '', loaded: false, error: '', scoring: null,
    tab: 'live', doc: '', lf: '', rq: '', sel: [], run: '', cfg: [], met: [], split: true, cx: [],
    f: { model: '', ctx: '', mod: '', from: '', to: '', hide: '' }, rerun: '',
    rs: 'ts', rd: 'desc', cs: '', cd: 'desc', note: '', p: '', v: '',
    kb: { v: '', run: '', b: '', mode: 'one', test: '' },      // Knowledge base page: view, run, compare run, mode, test
    tap: '',      // Prompt stream page: the picked tap
    mon: '',      // Agent monitor page: the monitor's own address hash
  };

  function readHash() {
    const p = new URLSearchParams(location.hash.replace(/^#/, ''));
    const list = (k) => (p.get(k) || '').split(',').filter(Boolean);
    S.tab = pages.has(p.get('tab')) ? p.get('tab') : 'live';
    S.doc = (p.get('doc') || '').slice(0, 80);
    S.lf = p.get('lf') || ''; S.lt = (p.get('lt') || '').slice(0, 40); S.rq = p.get('rq') || '';
    S.sel = list('sel').slice(0, 200);
    S.run = p.get('run') || '';
    S.cfg = list('cfg');
    S.met = list('met');
    S.cx = list('cx');
    S.split = p.get('split') !== '0';
    S.f = { model: p.get('model') || '', ctx: p.get('ctx') || '', mod: p.get('mod') || '', from: p.get('from') || '',
      to: p.get('to') || '', hide: p.get('hide') === '1' || p.get('hide') === 'f' ? p.get('hide') : '' };
    S.rerun = p.get('rerun') || '';
    S.p = (p.get('p') || '').slice(0, 80); S.v = (p.get('v') || '').slice(0, 8);
    S.kb = { v: (p.get('kv') || '').slice(0, 20), run: (p.get('kr') || '').slice(0, 201), b: (p.get('kb') || '').slice(0, 201), mode: p.get('km') === 'compare' ? 'compare' : 'one', test: (p.get('kt') || '').slice(0, 20) };
    S.tap = (p.get('tp') || '').slice(0, 201);
    S.mon = (p.get('m') || '').slice(0, 2000);
    S.rs = p.get('rs') || 'ts'; S.rd = p.get('rd') === 'asc' ? 'asc' : 'desc';
    S.cs = p.get('cs') || ''; S.cd = p.get('cd') === 'asc' ? 'asc' : 'desc';
  }
  function serialize() {
    const p = new URLSearchParams();
    p.set('tab', S.tab);
    if (S.tab === 'docs' && S.doc) p.set('doc', S.doc);
    if (S.sel.length) p.set('sel', S.sel.join(','));
    if (S.run) p.set('run', S.run);
    if (S.lf) p.set('lf', S.lf);
    if (S.lt && S.tab === 'live') p.set('lt', S.lt);
    if (S.rq) p.set('rq', S.rq);
    if (S.cfg.length) p.set('cfg', S.cfg.join(','));
    if (S.met.length) p.set('met', S.met.join(','));
    if (S.cx.length) p.set('cx', S.cx.join(','));
    if (!S.split) p.set('split', '0');
    for (const k of ['model', 'ctx', 'mod', 'from', 'to']) if (S.f[k]) p.set(k, S.f[k]);
    if (S.f.hide) p.set('hide', S.f.hide === true ? '1' : S.f.hide);
    if (S.rerun && S.tab === 'launch') p.set('rerun', S.rerun);
    if (S.tab === 'prompts' && S.p) { p.set('p', S.p); if (S.v) p.set('v', S.v); }
    if (S.tab === 'kb') { for (const [k, v] of [['kv', S.kb.v], ['kr', S.kb.run], ['kb', S.kb.b], ['kt', S.kb.test]]) if (v) p.set(k, v); if (S.kb.mode === 'compare') p.set('km', 'compare'); }
    if (S.tab === 'tap' && S.tap) p.set('tp', S.tap);
    if (S.tab === 'monitor' && S.mon) p.set('m', S.mon);
    if (S.rs !== 'ts' || S.rd !== 'desc') { p.set('rs', S.rs); p.set('rd', S.rd); }
    if (S.cs) { p.set('cs', S.cs); p.set('cd', S.cd); }
    return '#' + p.toString();
  }
  function saveHash() { try { history.replaceState(null, '', serialize()); } catch (e) { /* ignore */ } }
  function go(tab, extra) { // navigation that creates a history entry
    S.tab = tab; Object.assign(S, extra || {});
    location.hash = serialize();
  }
  function update() { saveHash(); render(); }

  // ------------------------------------------------------------------ data helpers
  function num(r, k) { const v = r[k]; return typeof v === 'number' && isFinite(v) ? v : (typeof v === 'boolean' ? +v : undefined); }
  const boolCache = new Map();
  function isBool(key) {
    if (boolCache.has(key)) return boolCache.get(key);
    let any = false, all = true;
    for (const r of S.rows) { const v = num(r, key); if (v === undefined) continue; any = true; if (v !== 0 && v !== 1) { all = false; break; } }
    const m = S.reg.get(key);
    const frac = /(^|_)(f1|precision)$|^(sast|sqli|xss)_recall$/.test(key);
    const res = any && all && !frac && !(m && m.unit && m.unit !== '');
    boolCache.set(key, res); return res;
  }
  function fmt(key, v) {
    if (v === undefined || v === null || v === '') return '';
    if (isBool(key)) return v ? 'yes' : 'no';
    const m = S.reg.get(key);
    if (Number.isInteger(v)) return String(v);
    if (m && m.max === 1) return v.toFixed(3);
    const a = Math.abs(v);
    return a >= 100 ? v.toFixed(0) : a >= 10 ? v.toFixed(1) : v.toFixed(2);
  }
  function mlabel(key) {
    const m = S.reg.get(key); if (!m) return key;
    return m.label + (m.unit ? ' (' + m.unit + ')' : '');
  }
  function modLabel(m) { return S.modules[m] || m; }
  function modOrder(m) { const i = S.order.indexOf(m); return i < 0 ? (m === 'system' ? 50 : m === 'run' ? 60 : 70) : i; }
  function suiteTag(r) { return r && r.suite && r.suite !== 'baseline' ? r.suite + (r.suite_v ? ' ' + r.suite_v : '') + (r.suite_dev ? ' dev' : '') : ''; }
  // a lane's run (#254) is named by the model it served and grouped by the server's own key, whatever lane ran it
  const shown = (x) => x.shown_model || x.model;
  // a run's own name (run_name, display only) is its title, with the model muted beside it; runText is the plain-text form
  const runName = (x) => (x && typeof x.run_name === 'string' ? x.run_name : '');
  const runTitle = (x, rest) => (runName(x) ? [h('span', { class: 'run-name', title: runName(x) }, runName(x)), ' ', h('span', { class: 'run-model' }, rest)] : [rest]);
  const runText = (x, rest) => (runName(x) ? runName(x) + ' (' + rest + ')' : rest);
  const baseKey = (r) => (r.lane_key ? r.lane_key.split('|s:')[0] : r.model + '|' + r.ctx);
  function laneNames(e) {      // the lane entries behind a configuration or leaderboard entry; [] when it is no lane's
    if (shown(e) === e.model) return [];
    const ids = new Set((e.runs || []).concat('failed' in e ? e.failed.map((f) => f.id) : []));
    const names = [...new Set(S.rows.filter((r) => ids.has(r.id)).map((r) => r.model))];
    return names.length ? names : [e.model];
  }
  const laneBadges = (names) => names.map((n) => h('span', { class: 'badge lane', title: 'lane ' + n + ': the name shown is the model it served' }, n));
  function cfgKey(r, split) { if (r.lane_key) return r.lane_key; return r.model + '|' + r.ctx + (split && r.config_fp ? '|' + r.config_fp : '') + (suiteTag(r) ? '|s:' + r.suite + ' ' + (r.suite_v || '1') : ''); }
  function cfgLabel(r, split) { if (r.lane_key) return cfgLabelKey(r.lane_key); return r.model + ' @ ' + r.ctx + (split && r.config_fp ? ' [' + String(r.config_fp).slice(0, 7) + ']' : '') + (suiteTag(r) ? ' \u00b7 ' + suiteTag(r) : ''); }
  function cfgLabelKey(k) { const p = k.split('|'), su = p.slice(2).find((x) => x.indexOf('s:') === 0), fp = p.slice(2).find((x) => x.indexOf('s:') !== 0); return p[0] + ' @ ' + p[1] + (fp ? ' [' + (fp.indexOf(' ') < 0 ? fp.slice(0, 7) : fp) + ']' : '') + (su ? ' \u00b7 ' + su.slice(2) : ''); }
  function fmtTime(ts) { return (ts || '').replace('T', ' '); }
  function trunc(s, n) { s = String(s); return s.length > n ? s.slice(0, n) + '...' : s; }
  function cmp(a, b, dir) { // nulls last regardless of direction
    const an = a === undefined || a === null || a === '', bn = b === undefined || b === null || b === '';
    if (an && bn) return 0; if (an) return 1; if (bn) return -1;
    const c = typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b));
    return dir === 'asc' ? c : -c;
  }
  function emptyState(msg, cmdText) {
    return h('div', { class: 'empty' }, msg, cmdText ? [' ', h('code', {}, cmdText)] : null);
  }
  const HINT = {
    gen: 'run-bench.cmd', prefill: 'run-bench.cmd', tools: 'run-bench.cmd', agent: 'run-bench.cmd',
    hard: 'run-bench.cmd --tests hard', sast: 'run-bench.cmd --tests sast', sqli: 'run-bench.cmd --tests sqli',
    xss: 'run-bench.cmd --tests xss', scan: 'run-bench.cmd --tests scan',
  };
  function hintFor(m) { return HINT[m] || ('run-bench.cmd --tests ' + m); }
  function statusBadge(r) {
    if (r.status === 'cancelled') return h('span', { class: 'badge cancelled' }, 'CANCELLED');
    if (r.status === 'error') return h('span', { class: 'badge err', title: r.error }, 'ERROR');
    return null;
  }

  // Run badges: one declarative table. A rule is (row) => null | {label, title, cls?} | [that, ...]; cls 'warn' only for an unrecovered failure.
  // A new badge is one line here. The standard is in docs/dashboard.md ("Run badges"). Rules run in this order.
  const NL = String.fromCharCode(10);
  const perMod = (r, suffix) => Object.keys(r).filter((k) => k.endsWith(suffix) && Number(r[k]) > 0 && !(suffix === '_attempts' && /_oos_attempts$/.test(k))).map((k) => [k.slice(0, -suffix.length), Number(r[k])]);
  const perModTxt = (list) => list.map((x) => x[0] + ' ' + x[1]).join(', ');
  const sumOf = (list) => list.reduce((a, x) => a + x[1], 0);
  const flagMods = (r, suffix) => Object.keys(r).filter((k) => k.endsWith(suffix) && r[k] && !(suffix === '_held_s' && !(Number(r[k]) > 0))).map((k) => k.slice(0, -suffix.length));
  const pct = (a, b) => Math.round(a * 10) / 10 + '% → ' + Math.round(b * 10) / 10 + '%';   // scores.lenient strict/lenient are percent (0-100), as scores.py gives them
  const STRICT_OF = (k) => (k === 'tools_lenient' ? 'tools_ok' : k.slice(0, -8));
  const LOWER_IS_BETTER = /_(fp|parse_fail)_lenient$/;
  function lenientBadge(r) {
    const sl = r.scores && r.scores.lenient && typeof r.scores.lenient === 'object' ? r.scores.lenient : null;
    const ra = perMod(r, '_lenient_reask'), raTxt = ra.length ? NL + 'answers recovered by re-asking after an empty final: ' + perModTxt(ra) : '';
    if (sl) {      // the key is there (scores.py always writes it): it decides, empty = no badge unless a re-ask answer was scored; the _lenient fields below are for rows without it
      if (!Object.keys(sl).length) return ra.length ? { label: 'lenient', title: 'format faults were tolerated' + raTxt } : null;
      return { label: 'lenient', title: 'format faults were tolerated; the score shows the higher of strict and lenient' + NL + Object.keys(sl).map((m) => {
        const x = sl[m] || {}, f = x.fields && typeof x.fields === 'object' ? x.fields : {}, ft = Object.keys(f).filter((k) => Array.isArray(f[k])).map((k) => k + ' ' + f[k][0] + ' → ' + f[k][1]).join(', ');
        return m + ' ' + pct(x.strict, x.lenient) + (ft ? ' (' + ft + ')' : '');
      }).join(NL) + raTxt };
    }
    const up = Object.keys(r).filter((k) => k.endsWith('_lenient') && typeof r[k] === 'number' && typeof r[STRICT_OF(k)] === 'number' && (LOWER_IS_BETTER.test(k) ? r[k] < r[STRICT_OF(k)] : r[k] > r[STRICT_OF(k)]));
    return up.length || ra.length ? { label: 'lenient', title: 'format faults were tolerated' + (up.length ? '; lenient beat strict on: ' + up.map((k) => STRICT_OF(k) + ' ' + r[STRICT_OF(k)] + ' → ' + r[k]).join(', ') : '') + raTxt } : null;
  }
  function finalBadge(r) {
    const fm = perMod(r, '_final_missed').filter((x) => !/_natural$/.test(x[0])), fu = perMod(r, '_final_unrecovered').filter((x) => !/_natural$/.test(x[0]));
    const nm = perMod(r, '_natural_final_missed'), nu = perMod(r, '_natural_final_unrecovered');
    const U = (Number(r.final_unrecovered) || sumOf(fu)) + sumOf(nu), M = (Number(r.final_missed) || sumOf(fm)) + sumOf(nm);
    if (!(U > 0) && !(M > 0)) return null;
    const detail = (a, b, n) => (a.length || b.length ? NL + n + ': ' + (perModTxt(a) || 'none') + ' missed' + (b.length ? ', ' + perModTxt(b) + ' unrecovered' : '') : '');
    const emp = {};
    Object.keys(r).filter((k) => /_final_missed_kinds$/.test(k) && Array.isArray(r[k])).forEach((k) => { const n = r[k].filter((x) => x === 'empty').length; if (n > 0) { const m = k.replace(/_natural_final_missed_kinds$/, '').replace(/_final_missed_kinds$/, ''); emp[m] = (emp[m] || 0) + n; } });
    const empL = Object.keys(emp).map((m) => [m, emp[m]]), E = sumOf(empL);
    const split = detail(fm, fu, 'forced final') + detail(nm, nu, 'natural final') + (E > 0 ? NL + 'empty final (no reply text): ' + perModTxt(empL) : '');
    const eTxt = E > 0 ? ' · ' + E + ' empty' : '';
    return U > 0 ? { label: 'final missed ' + U + eTxt, cls: 'warn', title: 'the model failed to give a final answer ' + U + ' times even after re-asking' + split }
      : { label: 're-asked ' + M + eTxt, title: 'the model missed the final answer ' + M + ' times and gave it when re-asked' + split };
  }
  const BADGE_RULES = [
    (r) => r.served_name && { label: r.model, cls: 'lane', title: 'lane ' + r.model + ': the name shown is the model it served' },
    (r) => r.served_changed && { label: 'model changed: ' + r.served_name + ' \u2192 ' + r.served_end, cls: 'warn', title: 'the lane served ' + r.served_name + ' at the start and ' + r.served_end + ' at the end: the run is left out of rankings and averages' },
    (r) => r.remote && { label: 'REMOTE', title: 'hosted endpoint: ' + (r.endpoint_host || '?') + ', model ' + (r.api_model || '?') },
    (r) => r.force_json === true && { label: 'JSON', title: 'sast, sqli and xss answers were constrained to a JSON schema' },
    (r) => r.continue === false && { label: 'NO CONTINUE', title: 'Continuation was off for this run; not comparable with runs where it was on' },
    (r) => { const n = typeof r.continuations === 'number' ? r.continuations : sumOf(perMod(r, '_continuations')); return n > 0 && { label: 'continued ' + n, title: n + ' replies were cut off at the token limit and continued' }; },
    (r) => r.hard_no_canary === true && { label: 'NO CANARY', title: 'hard test run without canaries' },
    (r) => {
      if (!(r.hard_approx || r.scanplus_approx)) return null;
      const tl = [];
      if (r.hard_approx) { tl.push(r.hard_approx_note || 'approximate hard scores'); Object.keys(r).filter((k) => /^hard_.*_original$/.test(k)).forEach((k) => tl.push('original ' + k.slice(5, -9) + ': ' + r[k])); }
      if (r.scanplus_approx) { tl.push(r.scanplus_approx_note || 'approximate scan+ results'); if (r.scanplus_replayed_levels) tl.push('replayed levels: ' + r.scanplus_replayed_levels); Object.keys(r).filter((k) => /^scanplus_.*_original$/.test(k)).forEach((k) => tl.push('original ' + k.slice(9, -9) + ': ' + r[k])); }
      return { label: 'APPROX', title: tl.join(NL) };
    },
    (r) => r.fork && { label: r.fork_diverged ? 'FORK (diverged)' : 'FORK', title: 'forked from ' + (r.fork_of || '?') + ' at request ' + (r.fork_request_n ?? '?') + ', module ' + (r.fork_module || '?') + ', mode ' + (r.fork_mode || '?') },
    (r) => { const m = flagMods(r, '_ended_by_user'); return m.length && { label: 'ENDED BY USER ' + m.join(', '), title: 'ended by the user before the planned end: ' + m.join(', ') }; },
    (r) => { const m = flagMods(r, '_force_ended'); return m.length && { label: 'FORCE-ENDED ' + m.join(', '), title: 'not scored' }; },
    (r) => { const m = flagMods(r, '_held_s'); return m.length && { label: 'HELD', title: 'held: ' + m.map((x) => x + ' ' + r[x + '_held_s'] + ' s').join(', ') }; },
    (r) => {
      const part = [];
      if (r.scan_partial) part.push('scan' + (r.scan_error ? ': ' + r.scan_error : ''));
      [1, 2, 3].forEach((n) => { if (r['scanplus_l' + n + '_partial']) part.push('scan+ level ' + n + (r['scanplus_l' + n + '_error'] ? ': ' + r['scanplus_l' + n + '_error'] : '')); });
      ['socmal', 'soctir', 'dfirmcq', 'dfirctf', 'owaspj', 'seven'].filter((m) => r[m + '_partial'] === true).forEach((m) => part.push(m + (r[m + '_partial_error'] ? ': ' + r[m + '_partial_error'] : '')));
      return part.length && { label: 'PARTIAL', title: 'partial result: ' + part.join(NL) };
    },
    finalBadge,
    lenientBadge,
    (r) => { const n = typeof r.empty_retries === 'number' ? r.empty_retries : sumOf(perMod(r, '_empty_retries')); return n > 0 && { label: 'empty retry ' + n, title: n + ' empty replies were retried' + (perMod(r, '_empty_retries').length ? ' (' + perModTxt(perMod(r, '_empty_retries')) + ')' : '') }; },
    (r) => { const l = perMod(r, '_refused'); return l.length && { label: 'refused ' + sumOf(l), cls: 'warn', title: sumOf(l) + " replies refused by the provider's content filter (per module): " + perModTxt(l) }; },
    (r) => { const l = perMod(r, '_loop_stopped'); return l.length && { label: 'loop stopped ' + sumOf(l), cls: 'warn', title: 'ended by the cut-off guard after tool calls cut off at the token cap in a repetition loop (per module): ' + perModTxt(l) }; },
    (r) => { const l = ['sast', 'sqli', 'xss'].filter((s) => Number(r[s + '_parse_fail']) > 0).map((s) => [s, Number(r[s + '_parse_fail'])]); return l.length && { label: 'parse fail ' + sumOf(l), title: 'answers that did not parse as JSON: ' + perModTxt(l) }; },
    (r) => { const l = Object.keys(r).filter((k) => /lenient_error$/.test(k) && r[k]); return l.length && { label: 'lenient error', title: l.map((k) => k + ': ' + r[k]).join(NL) }; },
    (r) => r.run_edited === true && { label: 'EDITED', title: 'edited while it ran: ' + ((Array.isArray(r.run_edits) ? r.run_edits : []).map((x) => x.op + ' ' + x.module).join(', ') || 'see Run edits') + '. Scores use the last attempt of each test.' },
    (r) => perMod(r, '_attempts').filter((x) => x[1] > 1).map((x) => ({ label: x[0] + ' ×' + x[1], title: x[0] + ' ran ' + x[1] + ' times; only the last attempt is scored' })),
    (r) => { const l = perMod(r, '_oos_attempts'); return l.length && { label: 'out of scope ' + sumOf(l), title: sumOf(l) + ' requests outside the allowed scope (per module): ' + perModTxt(l) }; },
    (r) => r.speed_estimated && { label: 'EST. SPEED', title: 'generation speed is an estimate' },
  ];
  function rowBadges(r) {
    const out = [];
    for (const rule of BADGE_RULES) for (const b of [].concat(rule(r) || [])) out.push(h('span', { class: 'badge' + (b.cls ? ' ' + b.cls : ''), title: b.title }, b.label));
    return out;
  }

  // ------------------------------------------------------------------ loading
  async function load() {
    try {
      const resp = await fetch('/api/runs', { cache: 'no-store' });
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      const d = await resp.json();
      S.rows = d.rows.slice().sort((a, b) => cmp(a.ts, b.ts, 'desc') || cmp(a.id, b.id, 'desc'));
      S.metrics = d.metrics; S.reg = new Map(d.metrics.map((m) => [m.key, m]));
      S.modules = d.modules || {}; S.order = d.module_order || MODULE_ORDER_FALLBACK; S.dir = d.results_dir || ''; S.scoring = d.scoring || null;
      boolCache.clear(); S.error = ''; S.loaded = true;
      $('status').textContent = S.rows.length + ' rows - updated ' + new Date().toLocaleTimeString();
    } catch (e) { S.error = String(e && e.message || e); $('status').textContent = 'load failed'; }
  }

  function modsOf(r) { return r.modules || []; }
  function configs(split) {
    const m = new Map();
    for (const r of S.rows) {
      const k = cfgKey(r, split);
      if (!m.has(k)) m.set(k, { key: k, label: cfgLabel(r, split), rows: [], ok: [] });
      const c = m.get(k); c.rows.push(r); if (r.status === 'ok' && !r.served_changed) c.ok.push(r);
    }
    return [...m.values()].sort((a, b) => a.label.localeCompare(b.label));
  }
  async function getJSON(path) {
    const resp = await fetch(path, { cache: 'no-store' });
    if (!resp.ok) throw new Error('HTTP ' + resp.status + ' for ' + path);
    return resp.json();
  }
  function lazy(summaryText, loader, open) {
    const body = h('div', {}, h('span', { class: 'dim' }, 'Loading...'));
    let done = false;
    const d = h('details', { open: !!open }, h('summary', {}, summaryText), body);
    const go1 = async () => {
      if (done) return; done = true;
      try { const out = await loader(); body.textContent = ''; add(body, [out]); }
      catch (e) { body.textContent = 'Failed to load: ' + (e && e.message || e); }
    };
    d.addEventListener('toggle', () => { if (d.open) go1(); });
    if (open) go1();
    return d;
  }
  function pre(text, cls) { return h('pre', { class: cls || '' }, text); }
  function kvList(pairs) { return h('dl', { class: 'kv' }, pairs.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])); }
  function valText(v) { return typeof v === 'string' ? v : JSON.stringify(v, null, 1); }
  // summary scores (computed by the server, scores.py): text helpers shared by Runs, Run detail and Compare
  function fmtDur(s) {      // seconds -> m:ss or h:mm:ss; '' when not recorded
    if (typeof s !== 'number' || !isFinite(s) || s < 0) return '';
    s = Math.round(s);
    const hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = String(s % 60).padStart(2, '0');
    return hh ? hh + ':' + String(mm).padStart(2, '0') + ':' + ss : mm + ':' + ss;
  }
  const ordinal = (n) => n + (n % 100 >= 11 && n % 100 <= 13 ? 'th' : ['th', 'st', 'nd', 'rd'][n % 10] || 'th');
  const pct1 = (v) => (typeof v === 'number' && isFinite(v) ? (Math.round(v * 10) / 10).toFixed(1) : '');
  const domLabel = (id) => { const d = S.scoring && S.scoring.domains.find((x) => x.id === id); return d ? d.label : id; };
  function coverageText(sc) {       // '3 of 5 domains (Tool use, Code review, Investigation; missing: Scanning, Injection resistance)'
    const c = sc && sc.coverage; if (!c) return '';
    return c.have.length + ' of ' + c.of + ' domains' + (c.have.length ? ' (' + c.have.map(domLabel).join(', ') + (c.missing.length ? '; missing: ' + c.missing.map(domLabel).join(', ') : '') + ')' : '');
  }
  // per-model profile: sampling values of a result row, a run_start "sampling" object or a config entry (older runs have none)
  const SAMPLING = [['temperature', 'temperature', '--temp', 0, 2, 0.05], ['top_p', 'top-p', '--top-p', 0, 1, 0.05], ['top_k', 'top-k', '--top-k', 0, 1000, 1],
    ['min_p', 'min-p', '--min-p', 0, 1, 0.01], ['repeat_penalty', 'repeat penalty', '--repeat-penalty', 0, 3, 0.05]];      // key, label, flag, min, max, step
  function samplingText(o, skipTemp) {
    return SAMPLING.filter(([k]) => o && typeof o[k] === 'number' && !(skipTemp && k === 'temperature')).map(([k, label]) => label + ' ' + o[k]).join(', ');
  }
  function prefixText(o) {      // '' when the run predates profiles
    if (!o || o.profile === undefined && o.system_prefix === undefined) return '';
    return o.system_prefix ? 'yes (' + String(o.system_prefix).length + ' chars)' : 'no';
  }

  // ------------------------------------------------------------------ live feed (shared by the live pages)
  // Polls /api/live and /api/live/<id>?from=N every 2 s; calls cb(feed, changed).  Stops when the page is left.
  function liveFeed(want, cb, ms) {
    const f = { files: [], id: '', file: null, events: [], next: 0, err: '', loaded: false, activity: null, gpu: null };
    let busy = false;
    async function tick() {
      if (busy) return; busy = true;
      let changed = false;
      try {
        f.files = (await getJSON('/api/live')).files;
        const w = want();
        const pick = f.files.find((x) => x.id === w) || f.files.find((x) => x.active) || f.files[0] || null;
        if ((pick ? pick.id : '') !== f.id) { f.id = pick ? pick.id : ''; f.events = []; f.next = 0; changed = true; }
        f.file = pick;
        let d = { events: [] };
        do {
          if (!f.id) break;
          d = await getJSON('/api/live/' + encodeURIComponent(f.id) + '?from=' + f.next);
          if (d.events.length) { for (const e of d.events) f.events.push(e); f.next = d.next; changed = true; }
        } while (d.events.length >= 2000);
        f.activity = d.activity || null; f.gpu = d.gpu || null;     // only sent for an active run
        const sig = [!!(pick && pick.held), (pick && pick.ending) || null, (pick && pick.force_ending) || null];   // run-control signal files
        if (sig[0] !== f.held || sig[1] !== f.ending || sig[2] !== f.force_ending) changed = true;
        f.held = sig[0]; f.ending = sig[1]; f.force_ending = sig[2];
        f.err = ''; f.loaded = true;
      } catch (e) { f.err = String(e && e.message || e); }
      busy = false;
      cb(f, changed);
    }
    tick();
    const t = setInterval(tick, ms || 2000);
    onLeave(() => clearInterval(t));
    return f;
  }
  // long text clipped to n lines with an expand/collapse button; text is only ever set via textContent
  function clipText(text, n) {
    text = String(text == null ? '' : text);
    const lines = text.split('\n');
    const el = h('pre', { class: 'clip' }, lines.length > n ? lines.slice(0, n).join('\n') : text);
    if (lines.length <= n) return el;
    let open = false;
    const btn = h('button', { class: 'link', type: 'button' }, 'expand (' + lines.length + ' lines)');
    btn.addEventListener('click', () => { open = !open; el.textContent = open ? text : lines.slice(0, n).join('\n'); btn.textContent = open ? 'collapse' : 'expand (' + lines.length + ' lines)'; });
    return h('div', {}, el, btn);
  }
  // a response's stored reasoning: first lines collapsed, "Show all (N characters)" expands in place; the open state is kept per key so a card redraw keeps it
  const reasonOpen = new Set();
  const REASON_CAP = 20000;       // recorder.py MAX_TEXT: stored reasoning is clipped here
  function reasoningNode(text, key, n) {
    text = String(text == null ? '' : text); n = n || 6;
    const short = text.split('\n').slice(0, n).join('\n').slice(0, 700), cuts = short.length < text.length;
    const el = h('pre', { class: 'clip' }, short), note = text.length >= REASON_CAP ? h('div', { class: 'dim' }, 'stored text was cut at 20,000 characters') : null;
    if (!cuts) return h('div', {}, el, note);
    const btn = h('button', { class: 'link', type: 'button' });
    const paint = () => { const o = reasonOpen.has(key); el.textContent = o ? text : short; btn.textContent = o ? 'Show less' : 'Show all (' + text.length.toLocaleString('en-US') + ' characters)'; el.setAttribute('data-open', o ? '1' : '0'); };
    btn.addEventListener('click', () => { if (reasonOpen.has(key)) reasonOpen.delete(key); else reasonOpen.add(key); paint(); });
    paint();
    return h('div', {}, el, btn, note);
  }
  function msgNode(m, n) {
    const calls = (m.tool_calls || []).map((c) => (c.function ? c.function.name + '(' + trunc(c.function.arguments || '', 160) + ')' : String(c.name || '')));
    return h('div', { class: 'msg' }, h('div', { class: 'lbl' }, String(m.role || '?').toUpperCase() + (m.content_len ? ' (' + m.content_len + ' chars, clipped)' : '')),
      m.content ? clipText(m.content, n || 12) : null, calls.length ? h('pre', { class: 'clip dim' }, calls.join('\n')) : null);
  }
  function mark(ok, near) { return near ? '[~]' : ok === undefined ? '[ ]' : ok ? '[x]' : '[!]'; }

  // ------------------------------------------------------------------ control helper (shared by Launch and Query builder)
  function splitArgs(s) {       // shell-like split (single and double quotes), mirrors python shlex for the simple cases
    const out = []; let cur = '', has = false, q = '';
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (q) { if (c === q) q = ''; else if (c === '\\' && q === '"' && i + 1 < s.length) cur += s[++i]; else cur += c; }
      else if (c === '"' || c === "'") { q = c; has = true; }
      else if (/\s/.test(c)) { if (has || cur) { out.push(cur); cur = ''; has = false; } }
      else cur += c;
    }
    if (has || cur) out.push(cur);
    return out;
  }
  const quote = (a) => (/^[\w.,:=/+@%-]+$/.test(a) ? a : "'" + a.replace(/'/g, "'\\''") + "'");
  const PROGS = ['llmbench', 'run-bench', 'run-bench.cmd', 'bench_fit', 'bench_fit.py'];
  const ctl = {
    token: '', splitArgs,
    toCmd: (args) => ['llmbench'].concat(args.map(quote)).join(' '),
    cmdArgs(s) { const a = splitArgs(s); if (a.length && PROGS.includes(a[0].toLowerCase())) a.shift(); return a; },
    async api(path, body) {
      const opt = body === undefined ? { cache: 'no-store' } : { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Bench-Token': ctl.token }, body: JSON.stringify(body) };
      const r = await fetch(path, opt); let j = null; try { j = await r.json(); } catch (e) { /* not JSON */ }
      return { ok: r.ok, status: r.status, j: j || {} };
    },
    async info() { const r = await ctl.api('/api/control/info'); if (r.ok) ctl.token = r.j.token; return r; },
    // reason a call cannot be started now ('' = it can); emptyMsg is returned last when there is nothing to run
    why(info, emptyMsg) {
      if (!info) return 'loading...';
      if (!info.control) return info.reason || 'read-only: restart with --control to launch runs';      // reason: set for a remote device (--lan)
      if (info.active) return 'a call is running';
      if (info.port_busy) return 'port 8090 is in use (a benchmark or llama-server is running)';
      return emptyMsg || '';
    },
  };

  // The run's test pack: a green pill, and a dialog saying what the pack is.  s: {suite, suite_v, suite_dev}.  /api/suites is read once per page visit.
  let packs = null, packsP = null;      // packs: null until read, [] when it could not be
  const packList = () => packsP || (onLeave(() => { packs = packsP = null; }), packsP = ctl.api('/api/suites').then((r) => (r.ok && r.j.suites) || [], () => []).then((l) => (packs = l)));
  const packOf = (spec) => (packs || []).find((p) => (p.suite === 'baseline' ? 'baseline' : p.suite + ':' + p.version) === spec);
  const packSpec = (s) => (suiteTag(s) ? s.suite + ':' + (s.suite_v || '1') : 'baseline');
  const packTitle = (spec) => { const t = ((packOf(spec) || {}).summary || ''), m = /^.*?[.!?](?=\s|$)/.exec(t); return m ? m[0] : t; };
  function suitePill(s) {
    const spec = packSpec(s), pill = h('button', { class: 'badge ok suitepill', type: 'button', title: packTitle(spec), on: { click: () => packList().then(() => packDialog(s, pill)) } }, (suiteTag(s) || 'baseline').toUpperCase());
    if (!packs) packList().then(() => { pill.title = packTitle(spec); });
    return pill;
  }
  function packDialog(s, opener) {
    const nth = [...document.querySelectorAll('.suitepill')].indexOf(opener);      // a repaint may replace the pill while the dialog is open
    if (document.querySelector('.suitedlg')) return;
    const spec = packSpec(s), own = packOf(spec), base = spec === 'baseline', none = 'The description of this pack is not available on this dashboard.';
    const chain = [], seen = new Set([spec]);
    for (let p = own, b; p && !base; p = packOf(b)) { b = p.base || 'baseline'; if (seen.has(b)) break; seen.add(b); chain.push([b, packOf(b)]); }
    const set = Object.entries((own && own.settings) || {});
    const dlg = h('dialog', { class: 'aboutdlg suitedlg', 'aria-label': 'Test pack' },
      h('div', { class: 'label' }, 'test pack'),
      h('h2', { class: 'aboutname' }, base ? 'baseline' : s.suite + ' ' + (s.suite_v || '1'), s.suite_dev && !base ? h('span', { class: 'badge' }, 'DEV') : null),
      h('p', { class: 'suite-sum' }, (own && own.summary) || none),
      ...(own && own.summary ? [h('div', { class: 'label' }, 'Settings this pack sets'),
        set.length ? h('dl', { class: 'suite-set' }, set.map(([k, v]) => [h('dt', {}, k), h('dd', {}, JSON.stringify(v))])) : h('p', { class: 'dim' }, 'none')] : []),
      ...(chain.length ? [h('div', { class: 'label' }, 'Built on'), h('ul', { class: 'suite-chain' }, chain.map(([b, p]) => h('li', {}, h('b', {}, b.replace(':', ' ')), ' ', (p && p.summary) || none)))] : []),
      h('div', { class: 'aboutbtns' }, h('button', { class: 'navitem', type: 'button', on: { click: () => dlg.close() } }, 'Close')));
    dlg.addEventListener('close', () => { dlg.remove(); const b = opener.isConnected ? opener : document.querySelectorAll('.suitepill')[nth]; if (b) b.focus(); });
    document.body.appendChild(dlg);
    if (dlg.showModal) dlg.showModal(); else dlg.open = true;
  }

  // ------------------------------------------------------------------ router, nav, shell
  const pages = new Map(), leave = [];
  const GROUPS = ['OBSERVE', 'EVALUATE', 'CONTROL'];
  function onLeave(fn) { leave.push(fn); }
  function register(p) { pages.set(p.id, p); }
  const $ = (id) => document.getElementById(id);
  function navCollapsed() { try { return localStorage.getItem('nav') === 'collapsed'; } catch (e) { return false; } }
  function applyNav() {
    const c = navCollapsed();
    $('shell').classList.toggle('nav-collapsed', c);
    const b = $('navtoggle');
    if (b) { b.setAttribute('aria-expanded', c ? 'false' : 'true'); b.setAttribute('aria-label', c ? 'Expand navigation' : 'Collapse navigation'); b.textContent = c ? '>>' : '<<'; }
  }
  function buildNav() {
    const nav = $('nav'); nav.textContent = '';
    const cur = S.tab === 'detail' ? 'runs' : S.tab;
    nav.appendChild(h('div', { class: 'navtop' }, h('span', { class: 'brand' }, 'llm-bench ', h('span', { class: 'accent' }, '// ops')),
      h('button', { id: 'navtoggle', class: 'navtoggle', type: 'button', 'aria-controls': 'nav', on: { click: () => { try { localStorage.setItem('nav', navCollapsed() ? 'open' : 'collapsed'); } catch (e) { /* ignore */ } applyNav(); } } }, '<<')));
    for (const g of GROUPS) {
      const items = [...pages.values()].filter((p) => p.group === g && !p.hidden).sort((a, b) => a.order - b.order);
      nav.appendChild(h('div', { class: 'navgroup' }, h('div', { class: 'navlabel' }, g), h('div', { class: 'navrule', 'aria-hidden': 'true' }),
        items.map((p) => h('button', { class: 'navitem', type: 'button', title: p.label, 'aria-label': p.label, 'aria-current': cur === p.id ? 'page' : false, on: { click: () => go(p.id) } },
          h('span', { class: 'navcode', 'aria-hidden': 'true' }, p.code), h('span', { class: 'navtext' }, p.label)))));
    }
    nav.appendChild(h('div', { class: 'navfoot' }, h('button', { id: 'docsbtn', class: 'navitem', type: 'button', title: 'Docs', 'aria-label': 'Docs', 'aria-current': S.tab === 'docs' ? 'page' : false, on: { click: () => go('docs', { doc: '' }) } },
      h('span', { class: 'navcode', 'aria-hidden': 'true' }, 'DC'), h('span', { class: 'navtext' }, 'Docs')), h('button', { id: 'aboutbtn', class: 'navitem', type: 'button', title: 'About', 'aria-label': 'About', on: { click: openAbout } },
      h('span', { class: 'navcode', 'aria-hidden': 'true' }, '?'), h('span', { class: 'navtext' }, ABOUT ? 'About v' + ABOUT.version : 'About'))));
    applyNav();
  }
  let ABOUT = null, aboutAsked = false;
  function loadAbout() {
    if (aboutAsked) return; aboutAsked = true;
    fetch('/api/about', { cache: 'no-store' }).then((r) => r.json()).then((j) => { ABOUT = j; const b = $('aboutbtn'); if (b) b.querySelector('.navtext').textContent = 'About v' + j.version; }).catch(() => { aboutAsked = false; });
  }
  function openAbout() {
    const opener = $('aboutbtn');
    const a = ABOUT || {};
    const dlg = h('dialog', { class: 'aboutdlg', 'aria-label': 'About llm-bench' },
      h('div', { class: 'label' }, 'about'),
      h('h2', { class: 'aboutname' }, a.name || 'llm-bench', a.version ? ' v' + a.version : ''),
      h('div', { class: 'aboutmeta' }, 'commit ' + (a.commit || 'unknown') + ' on ' + (a.branch || 'unknown')),
      h('p', {}, 'Security capability testing harness for language models (local GGUF models on llama.cpp and hosted API endpoints), with a dashboard for running, comparing and inspecting results.'),
      h('div', { class: 'aboutbtns' },
        h('button', { class: 'navitem', type: 'button', on: { click: () => { dlg.close(); go('changelog'); } } }, 'View changelog'),
        h('button', { class: 'navitem', type: 'button', on: { click: () => dlg.close() } }, 'Close')));
    dlg.addEventListener('close', () => { dlg.remove(); const b = $('aboutbtn') || opener; if (b) b.focus(); });
    document.body.appendChild(dlg);
    if (dlg.showModal) dlg.showModal(); else dlg.open = true;
  }
  function render() {
    for (const f of leave.splice(0)) { try { f(); } catch (e) { /* ignore */ } }
    buildNav(); loadAbout();
    const p = pages.get(S.tab) || pages.get('live');
    const main = $('main'); main.textContent = '';
    $('crumb').textContent = ((p.group || (p.parent && pages.get(p.parent).group) || '').toLowerCase() + ' / ' + p.label).replace(/^ \/ /, '');
    if (p.needsRuns) {
      if (S.error) { main.appendChild(emptyState('Could not load /api/runs: ' + S.error)); return; }
      if (!S.loaded) { main.appendChild(emptyState('Loading...')); return; }
    }
    try { main.appendChild(p.view()); } catch (e) { main.appendChild(emptyState('Rendering failed: ' + (e && e.message || e))); if (window.console) console.error(e); }
  }
  let timer = null;
  function setAuto(on) {
    if (timer) { clearInterval(timer); timer = null; }
    try { sessionStorage.setItem('auto', on ? '1' : '0'); } catch (e) { /* ignore */ }
    if (on) timer = setInterval(async () => { await load(); const p = pages.get(S.tab); if (p && p.needsRuns && S.tab !== 'detail') render(); }, 30000);
  }
  // ------------------------------------------------------------------ remote unlock (header; only shown to a device that is not the dashboard's own machine)
  // The password is read from the field, sent once and the field is cleared: it is never kept in a variable, storage or the URL.
  let lockSig = '';
  async function refreshLock(note) {
    const box = $('lock'); if (!box) return;
    let info = null;
    try { const r = await ctl.info(); if (r.ok) info = r.j; } catch (e) { /* offline: leave the header as it is */ }
    if (!info) return;
    const state = info.remote_session ? 'open' : info.login_available ? 'locked' : info.reason && !info.control ? 'readonly' : 'local';
    if (state === lockSig && !note) return;
    lockSig = state;
    const post = async (path, body) => { const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); let j = {}; try { j = await r.json(); } catch (e) { /* not JSON */ } return { ok: r.ok, j }; };
    const after = (text) => { lockSig = ''; refreshLock(text || ' ').then(() => { const p = pages.get(S.tab); if (p && p.needsRuns) render(); }); };
    if (state === 'locked') {
      const pw = h('input', { type: 'password', 'aria-label': 'dashboard password', placeholder: 'dashboard password', autocomplete: 'off', maxlength: 1024 });
      const msg = h('span', { class: 'warn' }, note && note.trim() ? note : '');
      const go1 = async () => { const v = pw.value; pw.value = ''; if (!v) return; msg.textContent = '...'; try { const r = await post('/api/login', { password: v }); if (r.ok) after('control unlocked'); else msg.textContent = r.j.error || 'login failed'; } catch (e) { msg.textContent = 'login failed: ' + (e && e.message || e); } };
      pw.addEventListener('keydown', (e) => { if (e.key === 'Enter') go1(); });
      box.replaceChildren(pw, ' ', h('button', { class: 'btn', type: 'button', title: 'The password and the session are sent unencrypted over your local network (plain HTTP).', on: { click: go1 } }, 'Unlock control'),
        h('span', {}, ' sent unencrypted over your local network '), msg);
    } else if (state === 'open') {
      box.replaceChildren('control unlocked on this device ', h('button', { class: 'btn', type: 'button', title: 'log this device out', on: { click: async () => { try { await post('/api/logout', {}); } catch (e) { /* ignore */ } ctl.token = ''; after('locked'); } } }, 'Lock'));
    } else box.replaceChildren(state === 'readonly' ? 'read-only on this device' : '');
  }
  // ------------------------------------------------------------------ lazy lists: draw a first batch, add more near the end
  // nearEnd(el, fn): calls fn() whenever el comes within 600 px of the viewport or of its nearest scrolling ancestor, and
  // again after each call while it stays there.  Returns a stop function.  Without IntersectionObserver it never fires.
  function scroller(el) {
    for (let p = el.parentElement; p && p !== document.body && p !== document.documentElement; p = p.parentElement) {
      const o = getComputedStyle(p).overflowY; if ((o === 'auto' || o === 'scroll') && p.scrollHeight > p.clientHeight + 1) return p;
    }
    return null;
  }
  function nearEnd(el, fn) {
    let io = null, dead = false, tries = 0, timer = 0;
    const watch = () => { if (io) { io.unobserve(el); io.observe(el); } };
    const start = () => {
      timer = 0; if (dead) return;
      if (!el.isConnected) { if (++tries < 200) timer = setTimeout(start, 30); return; }
      io = new IntersectionObserver((es) => { if (dead) return; if (!el.isConnected) { stop(); return; } if (es.some((e) => e.isIntersecting)) fn(); }, { root: scroller(el), rootMargin: '600px 0px' });
      io.observe(el);
    };
    function stop() { dead = true; clearTimeout(timer); if (io) io.disconnect(); io = null; }
    if (window.IntersectionObserver) start();
    return { stop, again: watch };
  }
  const lazyKeep = new Map(); let lazyTab = '';
  function lazyRows(container, items, renderItem, opts) {
    opts = opts || {};
    const batch = opts.batch || 60;
    if (lazyTab !== S.tab) { lazyKeep.clear(); lazyTab = S.tab; }
    let list = items || [], shown = 0, dead = false;
    const info = h('span', { class: 'lazy-info dim' }), all = h('button', { class: 'link', type: 'button', on: { click: () => api.renderAll() } }, 'Show all');
    const foot = h('div', { class: 'lazy-foot' }, info, ' ', all); foot.hidden = true;
    const hostIn = !/^(TBODY|THEAD|TABLE|TR|UL|OL)$/.test(container.tagName);
    if (hostIn) container.appendChild(foot);
    const draw = (to) => {
      to = Math.min(list.length, to); const ref = foot.parentNode === container ? foot : null, frag = document.createDocumentFragment();
      for (; shown < to; shown++) add(frag, [renderItem(list[shown], shown)]);
      container.insertBefore(frag, ref); status();
    };
    const status = () => {
      if (opts.key) lazyKeep.set(opts.key, shown);
      foot.hidden = shown >= list.length;
      info.textContent = 'Showing ' + shown + ' of ' + list.length;
    };
    let ne = null;
    const more = () => { if (!dead && shown < list.length) { draw(shown + batch); if (ne) ne.again(); } };
    function clear() { for (const k of [...container.childNodes]) if (k !== foot) container.removeChild(k); shown = 0; }
    const api = {
      foot,
      get shown() { return shown; }, get total() { return list.length; },
      reset(next) { list = next || []; clear(); draw(Math.max(batch, opts.key && lazyKeep.get(opts.key) || 0)); },
      renderAll() { draw(list.length); },
      ensure(i) { if (i >= shown) draw(Math.min(list.length, i + 1 + Math.floor(batch / 2))); },
      destroy() { dead = true; if (ne) ne.stop(); ne = null; },
    };
    if (!window.IntersectionObserver) batchAll(); else { draw(Math.max(batch, opts.key && lazyKeep.get(opts.key) || 0)); ne = nearEnd(foot, more); }
    function batchAll() { draw(list.length); }
    onLeave(() => api.destroy());
    return api;
  }
  function lazySection(el, build) {
    let done = false;
    const go1 = () => { if (done) return; done = true; build(); };
    if (el.tagName === 'DETAILS') { el.addEventListener('toggle', () => { if (el.open) go1(); }); if (el.open) go1(); return; }
    if (!window.IntersectionObserver) { go1(); return; }
    let n = null;
    n = nearEnd(el, () => { go1(); if (n) n.stop(); });
  }
  // ------------------------------------------------------------------ shared table helper: resizable and reorderable columns
  // Applied to every <table> under #main as it appears (pages rebuild their tables on every render, so the saved layout
  // is re-applied each time).  Drag a column's right edge to resize it; drag a header sideways to move the column.
  // A drag never sorts: the click that ends it is swallowed.  Keyboard, on a focusable header: Alt+Left / Alt+Right
  // moves the column, Alt+Shift+Left / Right resizes it.  The layout is kept per table in localStorage under a stable
  // table id and per-column keys (the header text), so a column added later does not scramble a saved layout.
  // Tables whose columns are the data (class "dyn-cols": one column per run or configuration) and tables with a
  // grouped header row are resizable only.
  const TBL = 'tbl:';
  function tableLayout(id) { try { const o = JSON.parse(localStorage.getItem(TBL + id) || 'null'); return o && typeof o === 'object' ? o : null; } catch (e) { return null; } }
  function enhanceTable(t) {
    if (t.__cols) { if (t.__sync) t.__sync(); return; }
    if (!t.tHead || !t.tHead.rows.length) return;
    const hr = t.tHead.rows[t.tHead.rows.length - 1], n = hr.cells.length;
    if (n < 2) return;
    t.__cols = true;
    const dyn = t.classList.contains('dyn-cols'), canMove = !dyn && t.tHead.rows.length === 1 && ![...hr.cells].some((c) => c.colSpan > 1);
    const seen = new Map();
    const keyOf = (th, i) => { if (dyn) return 'c' + i;
      let k = (th.getAttribute('data-col') || (th.firstChild && th.firstChild.nodeType === 3 ? th.firstChild.textContent : th.textContent)).replace(/[\u25B2\u25BC*]/g, '').trim().toLowerCase().slice(0, 60) || 'col' + i;
      seen.set(k, (seen.get(k) || 0) + 1); return seen.get(k) > 1 ? k + '#' + seen.get(k) : k; };
    const orig = [...hr.cells].map(keyOf);
    let cur = orig.slice();
    const id = S.tab + '|' + (t.className.replace(/\b(dyn-cols)\b/g, '').trim().split(/\s+/)[0] || 'table') + '|' + (dyn ? 'dyn' : orig[0]);
    const rawRows = () => [...t.querySelectorAll('tbody > tr, tfoot > tr')].filter((r) => r.parentNode.parentNode === t && r.cells.length === n && ![...r.cells].some((c) => c.colSpan > 1));
    const marked = new WeakSet();       // rows already in the current column order and widths; rows a lazy list adds later are fixed by __sync
    const rows = () => { const rs = rawRows(); for (const r of rs) marked.add(r); return [hr].concat(rs); };
    const tools = h('div', { class: 'tbl-tools' }, h('button', { class: 'link', type: 'button', title: 'forget the saved column order and widths of this table', on: { click: () => reset() } }, 'Reset columns'));
    const host = t.parentNode && t.parentNode.classList && t.parentNode.classList.contains('tablewrap') ? t.parentNode : t;
    function store(patch) { const o = Object.assign({ order: null, widths: {} }, tableLayout(id) || {}, patch); try { localStorage.setItem(TBL + id, JSON.stringify(o)); } catch (e) { /* ignore */ } showTools(); }
    function showTools() { const o = tableLayout(id), on = !!(o && ((o.order && o.order.length) || Object.keys(o.widths || {}).length)); tools.hidden = !on;
      if (on && !tools.parentNode && host.parentNode) host.parentNode.insertBefore(tools, host.nextSibling); }
    function setOrder(order) {      // order: keys; unknown current keys keep their place after their original left neighbour
      const want = order.filter((k, i) => cur.includes(k) && order.indexOf(k) === i);
      for (const k of orig) if (!want.includes(k)) { const left = orig[orig.indexOf(k) - 1], at = left === undefined ? -1 : want.indexOf(left); want.splice(at + 1, 0, k); }
      if (want.join('\u0001') === cur.join('\u0001')) return;
      const perm = want.map((k) => cur.indexOf(k));
      for (const r of rows()) { const cells = [...r.cells]; for (const i of perm) r.appendChild(cells[i]); }
      cur = want;
    }
    function setWidth(key, px) {
      const i = cur.indexOf(key); if (i < 0) return;
      for (const r of rows()) { const c = r.cells[i]; if (!c) continue;
        if (px) { c.style.width = c.style.minWidth = c.style.maxWidth = px + 'px'; c.classList.add('col-sized'); } else { c.style.width = c.style.minWidth = c.style.maxWidth = ''; c.classList.remove('col-sized'); } }
    }
    function reset() { for (const k of cur) setWidth(k, 0); setOrder(orig); try { localStorage.removeItem(TBL + id); } catch (e) { /* ignore */ } showTools(); }
    const saved = tableLayout(id);
    if (saved) { if (canMove && Array.isArray(saved.order)) setOrder(saved.order); for (const [k, px] of Object.entries(saved.widths || {})) if (px > 0) setWidth(k, px); }
    showTools();
    t.__sync = () => {
      const fresh = rawRows().filter((r) => !marked.has(r)); if (!fresh.length) return;
      const perm = cur.map((k) => orig.indexOf(k)), ws = widths();
      for (const r of fresh) { marked.add(r);
        if (perm.some((x, i) => x !== i)) { const cells = [...r.cells]; for (const i of perm) r.appendChild(cells[i]); }
        for (const [k, px] of Object.entries(ws)) { const i = cur.indexOf(k), c = i < 0 ? null : r.cells[i]; if (c && px > 0) { c.style.width = c.style.minWidth = c.style.maxWidth = px + 'px'; c.classList.add('col-sized'); } } }
    };
    let swallow = false;
    t.addEventListener('click', (e) => { if (swallow) { e.stopPropagation(); e.preventDefault(); swallow = false; } }, true);
    const widths = () => Object.assign({}, (tableLayout(id) || {}).widths || {});
    [...hr.cells].forEach((th) => {
      const key = () => cur[[...hr.cells].indexOf(th)];
      const grip = h('span', { class: 'col-grip', 'aria-hidden': 'true', title: 'drag to resize this column' });
      th.appendChild(grip);
      grip.addEventListener('click', (e) => e.stopPropagation());
      grip.addEventListener('pointerdown', (e) => {
        if (e.button) return; e.preventDefault(); e.stopPropagation();
        const x0 = e.clientX, w0 = th.getBoundingClientRect().width, k = key(), prev = widths()[k] || 0; let w = w0, moved = false;
        grip.classList.add('on'); t.classList.add('col-dragging');
        const move = (m) => { moved = true; w = Math.max(36, Math.round(w0 + m.clientX - x0)); setWidth(k, w); };
        const stop = () => { document.removeEventListener('pointermove', move); document.removeEventListener('pointerup', up); document.removeEventListener('pointercancel', cancel); grip.classList.remove('on'); t.classList.remove('col-dragging'); };
        const cancel = () => { stop(); if (t.isConnected) setWidth(k, prev); };
        const up = () => { stop(); if (!t.isConnected) return;
          if (moved) { if (w !== Math.round(w0)) { const ws = widths(); ws[k] = w; store({ widths: ws }); } swallow = true; setTimeout(() => { swallow = false; }, 0); } };
        document.addEventListener('pointermove', move); document.addEventListener('pointerup', up); document.addEventListener('pointercancel', cancel);
      });
      if (canMove) th.addEventListener('pointerdown', (e) => {
        if (e.button || e.target === grip || (e.target.closest && e.target.closest('input, select, textarea'))) return;
        const x0 = e.clientX; let drag = false, target = null, after = false;
        const clear = () => { for (const c of hr.cells) c.classList.remove('col-drop-l', 'col-drop-r', 'col-move'); };
        const move = (m) => {
          if (!drag && Math.abs(m.clientX - x0) < 8) return;
          drag = true; clear(); th.classList.add('col-move');
          target = [...hr.cells].find((c) => { const b = c.getBoundingClientRect(); return m.clientX >= b.left && m.clientX < b.right; }) || null;
          if (target && target !== th) { const b = target.getBoundingClientRect(); after = m.clientX > b.left + b.width / 2; target.classList.add(after ? 'col-drop-r' : 'col-drop-l'); }
        };
        const stop = () => { document.removeEventListener('pointermove', move); document.removeEventListener('pointerup', up); document.removeEventListener('pointercancel', cancel); clear(); t.classList.remove('col-dragging'); };
        const cancel = () => stop();
        const up = () => { stop();
          if (!drag || !t.isConnected) return;
          swallow = true; setTimeout(() => { swallow = false; }, 0);
          if (!target || target === th) return;
          const k = key(), order = cur.filter((x) => x !== k), at = order.indexOf(cur[[...hr.cells].indexOf(target)]) + (after ? 1 : 0);
          order.splice(at, 0, k); setOrder(order); store({ order: cur.slice() }); };
        t.classList.add('col-dragging');
        document.addEventListener('pointermove', move); document.addEventListener('pointerup', up); document.addEventListener('pointercancel', cancel);
      });
      th.addEventListener('keydown', (e) => {
        if (!e.altKey || (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight')) return;
        e.preventDefault(); e.stopPropagation();
        const k = key(), i = cur.indexOf(k), d = e.key === 'ArrowLeft' ? -1 : 1;
        if (e.shiftKey) { const w = Math.max(36, Math.round(th.getBoundingClientRect().width) + d * 16); setWidth(k, w); const ws = widths(); ws[k] = w; store({ widths: ws }); }
        else if (canMove && i + d >= 0 && i + d < cur.length) { const order = cur.slice(); order.splice(i, 1); order.splice(i + d, 0, k); setOrder(order); store({ order: cur.slice() }); th.focus(); }
      });
    });
  }
  function watchTables() {
    const main = $('main'); if (!main || !window.MutationObserver) return;
    let queued = false;
    const run = () => { queued = false; for (const t of main.querySelectorAll('table')) { try { enhanceTable(t); } catch (e) { if (window.console) console.error(e); } } };
    new MutationObserver(() => { if (!queued) { queued = true; (window.requestAnimationFrame || setTimeout)(run); } }).observe(main, { childList: true, subtree: true });
    run();
  }
  function start() {
    watchTables();
    refreshLock(); setInterval(() => refreshLock(), 15000);
    window.addEventListener('hashchange', () => { readHash(); render(); });
    $('refresh').addEventListener('click', async () => { await load(); render(); });
    $('auto').addEventListener('change', (e) => setAuto(e.target.checked));
    try { if (sessionStorage.getItem('auto') === '1') { $('auto').checked = true; setAuto(true); } } catch (e) { /* ignore */ }
    readHash(); render();
    load().then(() => { const p = pages.get(S.tab); if (p && p.needsRuns) render(); });
  }
  // the thinking budget a run will use, one read-only line per model (info.models[].reasoning_effective, live from the settings)
  function budgetLines(models) {
    const out = [];
    for (const m of models || []) {
      const e = m.reasoning_effective || {}, v = e.value === null || e.value === undefined ? null : e.value;
      const t = v === null ? 'none' : (v === -1 ? 'no limit' : v + ' tokens') + (e.source === 'global' ? ' (global setting)' : m.reasoning_pin ? ' (pinned on this model)' : " (this model's own setting)");
      out.push(h('div', { class: 'meta' }, 'Thinking budget' + (models.length > 1 ? ' for ' + m.name : '') + ': ' + t + ' '));
    }
    if (out.length) out[out.length - 1].append(h('button', { class: 'link', type: 'button', on: { click: () => go('settings') } }, 'change in Settings'));
    return out;
  }
  // the llmbench command that would repeat a recorded run: {args, cmd, notes}.  models = info.models (optional): with it, a run that ran
  // without its model profile gets --no-profile.  Not derived: --repeat (the row holds the repeat index only), --scanplus-no-guard,
  // --quick, --no-record, --rerun; --allow-remote is never added.
  function cmdFromRun(r, models) {
    const a = ['--models', String(r.model)], notes = [];
    if (r.ctx !== undefined && r.ctx !== null && r.ctx !== '') a.push('--ctx', String(r.ctx));
    const mods = (r.modules && r.modules.length ? r.modules : String(r.tests || '').split(',')).filter((x) => x && x !== 'none');
    if (mods.length) a.push('--tests', mods.join(','));
    const m = (models || []).find((x) => x.name === r.model);
    if (r.profile === false) {
      if (m && (m.sampling && Object.keys(m.sampling).length || m.system_prefix)) a.push('--no-profile');
      else if (!models) notes.push('--no-profile not derived');
      for (const [k, , flag] of SAMPLING) if (typeof r[k] === 'number' && !(k === 'temperature' && r[k] === 0)) a.push(flag, String(r[k]));
    }
    if (r.suite && r.suite !== 'baseline') { a.push('--suite', r.suite + ':' + r.suite_v); if (r.guard === true) a.push('--guard'); }
    if (r.hard_guard === true && mods.includes('hard')) a.push('--hard-guard');
    if (r.hard_no_canary === true && mods.includes('hard')) a.push('--hard-no-canary');
    if (mods.some((x) => r[x + '_full'] === true)) a.push('--qset-full');
    if (r.force_json === true) a.push('--force-json');
    if (r.send_reasoning === true) a.push('--send-reasoning');
    if (typeof r.effort === 'string' && r.effort) a.push('--effort', r.effort);
    if (r['continue'] === false) a.push('--no-continue');
    if (mods.includes('scanplus') && typeof r.scanplus_levels === 'string' && /^[123](,[123])*$/.test(r.scanplus_levels) && r.scanplus_levels !== '1,2,3') a.push('--scanplus-levels', r.scanplus_levels);
    const off = typeof r.seed === 'number' ? r.seed - 42 - ((Number(r.repeat) || 1) - 1) : 0;
    if (off) a.push('--seed-offset', String(off));
    return { args: a, cmd: ctl.toCmd(a), notes };
  }
  // the same for a run still going (no result row yet): a run_start event, mapped to the row shape cmdFromRun reads
  function cmdFromStart(st, models) {
    const s = st.settings || {}, sl = s.scanplus_levels;
    return cmdFromRun(Object.assign({}, st.sampling || {}, { model: st.model, ctx: st.ctx, modules: st.tests || [], profile: st.profile, temperature: st.temperature, seed: st.seed, repeat: s.repeat, hard_guard: s.hard_guard, hard_no_canary: s.hard_no_canary,
      force_json: st.force_json, send_reasoning: st.send_reasoning, effort: st.effort, 'continue': s['continue'], scanplus_levels: Array.isArray(sl) ? sl.join(',') : sl }), models);
  }
  // ---- design kit helpers (docs/design.md): terminal-style lists, classes k-* in app.css
  const scoreTone = (x, y) => ({ cls: x === 0 ? 'sc-bad' : 'sc-ok', pass: y > 0 && x === y });      // one rule for score colour: red only at zero; pass = full marks (Live monitor section headers only)
  const GLYPHS = { ok: ['[ok]', 'ok'], failed: ['[!!]', 'fail'], timed_out: ['[!!]', 'fail'], interrupted: ['[!!]', 'fail'], cancelled: ['[--]', 'warn'], skipped: ['[--]', 'warn'], paused: ['[--]', 'warn'],
    running: ['[>]', 'ok'], waiting: ['[..]', 'dim'] };
  function glyph(state) { const [t, c] = GLYPHS[state] || GLYPHS.failed; return h('span', { class: 'k-glyph k-' + c }, t); }
  const tags = (list) => h('span', { class: 'k-tags' }, list.map((t) => h('span', { class: 'k-tag' }, t)));
  // parts: {label, x, y} score (red at x === 0, else green) | {text, tone: ok|zero|fail|warn|dim, title, clamp, pre (dim prefix)} | plain string (dim); joined by a dim dot
  function resultText(parts) {
    const out = [];
    for (const p of parts.filter(Boolean)) {
      if (out.length) out.push(h('span', { class: 'k-dim' }, ' · '));
      const o = typeof p === 'string' ? { text: p, tone: 'dim' } : p;
      const text = o.label !== undefined ? o.label + ' ' + o.x + (o.y ? '/' + o.y : '') : o.text;
      const tone = o.label !== undefined ? (scoreTone(o.x, o.y).cls === 'sc-bad' ? 'zero' : 'ok') : (o.tone || 'dim');
      if (o.pre) out.push(h('span', { class: 'k-dim' }, o.pre));
      out.push(h('span', { class: 'k-' + tone + (o.clamp ? ' k-clamp' : ''), title: o.title || false }, text));
    }
    return h('span', {}, out);
  }
  // each spec: {href} link | {click} button | {off: 'why'} quiet disabled form
  function rowActions({ replay, relaunch, detail }) {
    const one = (label, spec, pri, offText) => {
      spec = spec || {};
      if (spec.href) return h('a', { class: 'k-act' + (pri ? ' k-pri' : ''), href: spec.href }, label);
      if (spec.click) return h('button', { class: 'k-act' + (pri ? ' k-pri' : ''), type: 'button', on: { click: spec.click } }, label);
      return offText ? h('span', { class: 'k-act k-off', title: spec.off || false }, offText) : h('button', { class: 'k-act', type: 'button', disabled: true, title: spec.off || false }, label);
    };
    return h('span', { class: 'k-acts' }, one('Replay', replay, true, 'no replay'), one('Relaunch', relaunch, false, ''), detail === false ? null : one('Detail', detail, false, 'no detail'));
  }
  const dayKey = (d) => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
  function dayLabel(ts) {
    const d = new Date(ts * 1000), now = new Date(), y = new Date(now.getTime() - 86400000);
    return dayKey(d) === dayKey(now) ? 'TODAY' : dayKey(d) === dayKey(y) ? 'YESTERDAY' : dayKey(d);
  }
  // options: [[key, label], ...]; the returned element has update(options, current) to change labels and the selected chip in place
  function filterChips(options, current, onPick) {
    const els = new Map(), box = h('span', { class: 'k-chips' });
    function update(opts, cur) {
      for (const [k, label] of opts) {
        let b = els.get(k);
        if (!b) { b = h('button', { class: 'k-chip', type: 'button', on: { click: () => onPick(k) } }); els.set(k, b); box.append(b); }
        if (b.textContent !== label) b.textContent = label;
        b.classList.toggle('k-on', cur === k); b.setAttribute('aria-pressed', String(cur === k));
      }
    }
    update(options, current); box.update = update;
    return box;
  }
  // In-place keyed list. items: array; key(item) -> id; sig(item) -> string (a row's children are rebuilt only when it changes); build(item) -> children; update(rowEl, item) optional, runs every pass;
  // group(item) -> label puts a k-day label before each new group (label nodes are cached). Rows are reordered with insertBefore, never replaceChildren, so a poll does not move the page.
  function keyedList(container, items, { key, sig, build, update, group, rowClass }) {
    const st = container._kl || (container._kl = { rows: new Map(), days: new Map() }), want = [], seen = new Set();
    let last = null;
    for (const it of items) {
      if (group) { const g = group(it); if (g !== last) { last = g; if (!st.days.has(g)) st.days.set(g, h('div', { class: 'k-day' }, g)); want.push(st.days.get(g)); } }
      const k = key(it), s = sig ? sig(it) : '';
      let e = st.rows.get(k);
      if (!e) { e = { el: h('div', { class: rowClass || 'k-row' }), sig: null }; st.rows.set(k, e); }
      if (e.sig !== s) { e.el.replaceChildren(...[].concat(build(it))); e.sig = s; }
      if (update) update(e.el, it);
      seen.add(k); want.push(e.el);
    }
    for (const k of [...st.rows.keys()]) if (!seen.has(k)) st.rows.delete(k);
    let ref = container.firstChild;
    for (const n of want) { if (n === ref) ref = ref.nextSibling; else container.insertBefore(n, ref); }
    while (ref) { const nx = ref.nextSibling; container.removeChild(ref); ref = nx; }
    return want.length;
  }
  window.Bench = { h, glyph, tags, resultText, rowActions, dayLabel, filterChips, keyedList, scoreTone, budgetLines, cmdFromRun, cmdFromStart, sv, add, S, num, isBool, fmt, mlabel, modLabel, modOrder, cfgKey, cfgLabel, cfgLabelKey, suiteTag, suitePill, fmtTime, trunc, cmp, emptyState, HINT, hintFor,
    statusBadge, rowBadges, shown, runName, runTitle, runText, baseKey, laneNames, laneBadges, modsOf, configs, go, update, saveHash, getJSON, lazy, lazyRows, lazySection, nearEnd, pre, kvList, valText, fmtDur, ordinal, reload: async () => { await load(); render(); }, pct1, domLabel, coverageText, SAMPLING, samplingText, prefixText, liveFeed, clipText, reasoningNode, msgNode, mark, register, onLeave, ctl };
  window.addEventListener('DOMContentLoaded', start);
})();
