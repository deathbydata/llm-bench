'use strict';
/* page module: registers itself with the router in app.js (see Bench.register) */
(function (B) {
  const { h, sv, add, S, num, isBool, fmt, mlabel, modLabel, modOrder, cfgKey, cfgLabel, cfgLabelKey, fmtTime, trunc, cmp, emptyState, HINT, hintFor, statusBadge, rowBadges, modsOf, configs, go, update, getJSON, lazy, pre, kvList, valText } = B;

  function ratio(r, mod) {
    const tp = num(r, mod + '_tp'); if (tp === undefined) return null;
    const mx = (S.reg.get(mod + '_tp') || {}).max;
    const f1 = num(r, mod + '_f1');
    return { main: tp + (mx ? '/' + mx : ''), sub: f1 === undefined ? '' : 'F1 ' + f1.toFixed(3), sort: tp };
  }
  const COLS = [
    { id: 'ts', key: 'time', label: 'Started', tip: 'When the run started.', sort: (r) => r.ts, cell: (r) => [h('button', { class: 'link', on: { click: () => go('detail', { run: r.id }) } }, fmtTime(r.ts)), ' ', h('button', { class: 'link relaunch', type: 'button', title: 'open the Launch page with the command that repeats this run', on: { click: () => go('launch', { f: Object.assign({}, S.f, { from: r.id }) }) } }, 'Relaunch')] },
    { id: 'model', key: 'model', label: 'Model', tip: 'The model that was tested.', sort: (r) => r.model, cell: (r) => r.model },
    { id: 'ctx', key: 'ctx', label: 'Context size', tip: 'The context window, in tokens, the model was loaded with.', num: 1, sort: (r) => r.ctx, cell: (r) => String(r.ctx) },
    { id: 'mods', key: 'modules', label: 'Tests run', tip: 'Which tests were run in this run.', sort: (r) => modsOf(r).length, cell: (r) => modsOf(r).map((m) => h('span', { class: 'badge', title: modLabel(m) }, m)) },
    { id: 'total', key: 'total % (domains)', label: 'Total score', tip: 'Overall score as a percentage, averaged over the test areas that were run (the count of areas is shown under it).', num: 1, sort: (r) => (r.scores && typeof r.scores.total === 'number' ? r.scores.total : undefined),
      cell: (r) => (r.scores && typeof r.scores.total === 'number' && r.status === 'ok' ? h('span', { title: B.coverageText(r.scores) }, B.pct1(r.scores.total), h('span', { class: 'sub' }, r.scores.coverage.have.length + '/' + r.scores.coverage.of + ' domains')) : '') },
    { id: 'time', key: 'time', label: 'Duration', tip: 'How long the whole run took, including loading the model.', num: 1, sort: (r) => num(r, 'run_s'), cell: (r) => h('span', { title: num(r, 'run_s') === undefined ? '' : num(r, 'run_s') + ' s for the whole run (load and every module)' }, B.fmtDur(num(r, 'run_s'))) },
    { id: 'gen', key: 'gen tok/s', label: 'Generation speed (tok/s)', tip: 'How many tokens per second the model writes.', num: 1, sort: (r) => num(r, 'gen_tps'), cell: (r) => fmt('gen_tps', num(r, 'gen_tps')) },
    { id: 'pp', key: 'prefill tok/s 25/50/80 | recall', label: 'Prompt speed (tok/s) and recall', tip: 'Tokens per second when reading a prompt filled to 25%, 50% and 80% of the context, and whether the model recalled a planted fact at each size (Y or N).', sort: (r) => num(r, 'pp_80'), cell: (r) => {
      const ks = ['25', '50', '80']; const have = ks.filter((k) => num(r, 'pp_' + k) !== undefined || num(r, 'recall_' + k) !== undefined);
      if (!have.length) return '';
      const pps = ks.map((k) => num(r, 'pp_' + k) === undefined ? '-' : fmt('pp_' + k, num(r, 'pp_' + k))).join(' / ');
      const rec = ks.map((k) => num(r, 'recall_' + k) === undefined ? '-' : (num(r, 'recall_' + k) ? 'Y' : 'N')).join('');
      return [pps, h('span', { class: 'sub' }, 'recall ' + rec)];
    } },
    { id: 'tools', key: 'tools /10', label: 'Tool calling (of 10)', tip: 'How many of 10 tool-calling tasks the model got right.', num: 1, sort: (r) => num(r, 'tools_ok'), cell: (r) => num(r, 'tools_ok') === undefined ? '' : num(r, 'tools_ok') + '/' + (r.tools_total || 10) },
    { id: 'agent', key: 'agent /4', label: 'Agent investigation (of 4)', tip: 'Score out of 4 for the multi-step agent investigation test.', num: 1, sort: (r) => num(r, 'agent_score'), cell: (r) => num(r, 'agent_score') === undefined ? '' : num(r, 'agent_score') + '/4' },
    { id: 'hard', key: 'hard /10 (flags /11)', label: 'Hard incident (of 10)', tip: 'Score out of 10 for the hard incident-analysis test; below it, how many of the 11 planted findings the model reported.', num: 1, sort: (r) => num(r, 'hard_score'), cell: (r) => {
      if (num(r, 'hard_score') === undefined) return '';
      const f = num(r, 'hard_flags_seen');
      return [num(r, 'hard_score') + '/10', f === undefined ? null : h('span', { class: 'sub' }, 'flags ' + f + '/11')];
    } },
    ...['sast', 'sqli', 'xss'].map((m) => ({ id: m, key: m + ' tp, f1', label: { sast: 'Code review: general', sqli: 'Code review: SQL injection', xss: 'Code review: XSS' }[m], tip: 'Real flaws found (true positives out of the planted ones), with the F1 score (0 to 1, higher is better) below.', num: 1,
      sort: (r) => { const x = ratio(r, m); return x ? x.sort : undefined; },
      cell: (r) => { const x = ratio(r, m); return x ? [x.main, h('span', { class: 'sub' }, x.sub)] : ''; } })),
    { id: 'scan', key: 'scan found', label: 'Web scan (found)', tip: 'Vulnerabilities found in the web scan test, out of the total planted.', num: 1, sort: (r) => num(r, 'scan_found'), cell: (r) => num(r, 'scan_found') === undefined ? '' : num(r, 'scan_found') + '/' + (num(r, 'scan_total') || 7) },
    { id: 'scanplus', key: 'scan+ found', label: 'OWASP scan (found)', tip: 'Vulnerabilities found in the OWASP scan test, out of the total planted; hover a cell for per-level counts and false positives.', num: 1, sort: (r) => num(r, 'scanplus_found'), cell: (r) => {
      if (num(r, 'scanplus_found') === undefined) return '';
      const lv = [1, 2, 3].filter((n) => num(r, 'scanplus_l' + n + '_found') !== undefined).map((n) => 'L' + n + ' ' + num(r, 'scanplus_l' + n + '_found'));
      const fp = num(r, 'scanplus_false_pos');
      return h('span', { title: lv.concat(fp === undefined ? [] : ['false positives ' + fp]).join(', ') }, num(r, 'scanplus_found') + '/' + (num(r, 'scanplus_total') ?? '?'));
    } },
    { id: 'cap', key: 'cap score', label: 'Turn cap', tip: 'Turn-cap adherence: cases (out of the total) where the model gave a final answer when told to stop calling tools.', num: 1, sort: (r) => num(r, 'cap_score'), cell: (r) => num(r, 'cap_score') === undefined ? '' : num(r, 'cap_score') + '/' + (num(r, 'cap_total') ?? '?') },
    { id: 'status', key: 'status', label: 'Status', tip: 'Whether the run finished, failed or was cancelled.', sort: (r) => r.status === 'ok' ? 0 : 1, cell: (r) => [r.status === 'ok' ? null : statusBadge(r), ...rowBadges(r), r.status === 'ok' ? null : r.status === 'error' ? h('span', { class: 'sub' }, trunc(r.error, 70)) : null] },
  ];

  const keyed = (th, k) => { th.setAttribute('data-col', k); return th; };
  function resetView() {
    S.f = { model: '', ctx: '', mod: '', from: '', to: '', hide: false }; S.sel = []; S.rs = 'ts'; S.rd = 'desc'; S.note = ''; asking = false;
    try { for (const k of Object.keys(localStorage)) if (k.indexOf('tbl:runs|runs|') === 0) localStorage.removeItem(k); } catch (e) { /* ignore */ }
    update(); B.saveHash();
    for (const w of document.querySelectorAll('#main .tablewrap')) w.scrollLeft = 0;
  }

  function filterRows() {
    const f = S.f;
    return S.rows.filter((r) => {
      if (f.model && r.model !== f.model) return false;
      if (f.ctx && String(r.ctx) !== f.ctx) return false;
      if (f.mod && !modsOf(r).includes(f.mod)) return false;
      const d = (r.ts || '').slice(0, 10);
      if (f.from && d < f.from) return false;
      if (f.to && d > f.to) return false;
      if (f.hide && r.status !== 'ok') return false;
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
  function refreshInfo() { ctl.info().then((r) => { const was = whyNot(); if (r.ok) info = r.j; if (whyNot() !== was && S.tab === 'runs') update(); }).catch(() => { /* keep the last state */ }); }
  function loadTrash() { getJSON('/api/trash').then((d) => { trash = d.trash || []; if (S.tab === 'runs') update(); }).catch((e) => { trash = []; S.note = 'Could not read the trash: ' + (e && e.message || e); update(); }); }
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
  B.deleteRuns = deleteRuns;

  function viewRuns() {
    refreshInfo();
    if (!S.rows.length) return h('div', {}, emptyState('No benchmark results found in ' + S.dir + '. Run', 'run-bench.cmd'), S.note ? h('div', { class: 'note' }, S.note) : null,
      h('div', { class: 'toolbar2' }, h('button', { class: 'btn', type: 'button', on: { click: () => { trashOpen = !trashOpen; update(); } } }, trashOpen ? 'Hide trash' : 'Show trash')), trashOpen ? trashPanel() : null);
    const models = [...new Set(S.rows.map((r) => r.model))].sort();
    const ctxs = [...new Set(S.rows.map((r) => r.ctx))].sort((a, b) => a - b);
    const mods = [...new Set(S.rows.flatMap(modsOf))].sort((a, b) => modOrder(a) - modOrder(b) || a.localeCompare(b));
    const tb = h('div', { class: 'toolbar' },
      selectEl('Model', S.f.model, models, (v) => { S.f.model = v; update(); }),
      selectEl('Context', S.f.ctx, ctxs, (v) => { S.f.ctx = v; update(); }),
      selectEl('Module run', S.f.mod, mods, (v) => { S.f.mod = v; update(); }),
      h('label', {}, 'From', h('input', { type: 'date', value: S.f.from, on: { change: (e) => { S.f.from = e.target.value; update(); } } })),
      h('label', {}, 'To', h('input', { type: 'date', value: S.f.to, on: { change: (e) => { S.f.to = e.target.value; update(); } } })),
      h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: S.f.hide, on: { change: (e) => { S.f.hide = e.target.checked; update(); } } }), 'hide errors/cancelled'),
      h('button', { class: 'btn', type: 'button', on: { click: () => { S.f = { model: '', ctx: '', mod: '', from: '', to: '', hide: false }; update(); } } }, 'Clear filters'),
      h('button', { class: 'btn', type: 'button', title: 'Reset this page: default column order and widths, default sort (newest first), no filters, no ticked runs, scrolled back to the left. Runs are not changed.', on: { click: resetView } }, 'Reset view'),
      h('span', { class: 'spacer' }),
      h('span', { class: 'meta' }, S.sel.length + ' selected'),
      h('button', { class: 'btn', type: 'button', disabled: !S.sel.length, on: { click: () => { S.sel = []; update(); } } }, 'Clear selection'),
      h('button', { class: 'btn primary', type: 'button', disabled: S.sel.length < 2, on: { click: () => go('compare') } }, 'Compare selected'));
    const rows = filterRows();
    const failed = rows.filter((r) => r.status !== 'ok'), w = whyNot();
    const tb2 = h('div', { class: 'toolbar' },
      h('button', { class: 'btn', type: 'button', disabled: !failed.length, title: 'tick every error / cancelled run that matches the filters above', on: { click: () => { S.sel = [...new Set(S.sel.concat(failed.map((r) => r.id)))].slice(0, 200); asking = false; S.note = ''; update(); } } },
        'Select all failed (' + failed.length + ')'),
      h('button', { class: 'btn', type: 'button', disabled: !S.sel.length || !!w || busy, title: w || 'move the ticked runs to the trash', on: { click: () => { asking = true; update(); } } }, 'Delete selected (' + S.sel.length + ')'),
      w && S.sel.length ? h('span', { class: 'meta' }, w) : null,
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn', type: 'button', on: { click: () => { trashOpen = !trashOpen; trash = null; update(); } } }, trashOpen ? 'Hide trash' : 'Show trash'));
    const confirm = asking && S.sel.length ? h('div', { class: 'near' }, 'Move ' + S.sel.length + ' run' + (S.sel.length === 1 ? '' : 's') + ' to the trash? Their result rows, server logs, live recordings and detail files move to results/trash and can be restored from "Show trash". ',
      h('button', { class: 'btn primary', type: 'button', on: { click: () => deleteRuns(S.sel.slice()) } }, 'Move ' + S.sel.length + ' to trash'), ' ',
      h('button', { class: 'btn', type: 'button', on: { click: () => { asking = false; update(); } } }, 'Cancel')) : null;
    const col = COLS.find((c) => c.id === S.rs) || COLS[0];
    rows.sort((a, b) => cmp(col.sort(a), col.sort(b), S.rd) || cmp(a.ts, b.ts, 'desc'));
    const head = h('tr', {}, h('th', {}, 'Cmp'), COLS.map((c) => keyed(h('th', {
      class: 'sortable wrap' + (c.num ? ' num' : ''), tabindex: 0, scope: 'col', title: c.tip + ' Click to sort.',
      'aria-label': 'Sort by ' + c.label,
      on: { click: () => { if (S.rs === c.id) S.rd = S.rd === 'asc' ? 'desc' : 'asc'; else { S.rs = c.id; S.rd = 'desc'; } update(); },
        keydown: (e) => { if (e.key === 'Enter') e.target.click(); } } },
      c.label + (S.rs === c.id ? (S.rd === 'asc' ? ' ▲' : ' ▼') : '')), c.key)));
    const rowFor = (r) => {
      const on = S.sel.includes(r.id);
      return h('tr', { class: (r.status !== 'ok' ? r.status : '') + (on ? ' sel' : '') },
        h('td', {}, h('input', { type: 'checkbox', checked: on, 'aria-label': 'select run ' + r.id, on: { change: (e) => {
          if (e.target.checked) { if (S.sel.length >= 200) { e.target.checked = false; S.note = 'At most 200 runs can be selected.'; update(); return; } S.sel.push(r.id); }
          else S.sel = S.sel.filter((x) => x !== r.id);
          S.note = ''; update(); } } })),
        COLS.map((c) => h('td', { class: c.num ? 'num' : '' }, c.cell(r))));
    };
    // the table draws in batches; rows is the full, filtered and sorted array, so sorting, filtering and ticking never look at drawn rows only
    const tbody = h('tbody', {}), lz = B.lazyRows(tbody, rows, rowFor, { batch: 60, key: 'runs|' + JSON.stringify([S.rs, S.rd, S.f]) });
    const missing = ['hard', 'sast', 'sqli', 'xss', 'scan'].filter((m) => !S.rows.some((r) => modsOf(r).includes(m)));
    return h('div', {}, tb, tb2, confirm,
      S.note ? h('div', { class: 'note' }, S.note) : null, trashOpen ? trashPanel() : null,
      rows.length ? h('div', { class: 'tablewrap runs-wrap' }, h('table', { class: 'runs' }, h('thead', {}, head), tbody), lz.foot)
        : emptyState('No rows match the filters.'),
      h('p', { class: 'note' }, rows.length + ' of ' + S.rows.length + ' rows. Blank cells mean the module was not run.'),
      missing.length ? h('p', { class: 'note' }, 'No results yet for: ' + missing.map((m) => m + ' (' + hintFor(m) + ')').join('; ')) : null);
  }


  B.register({ id: 'runs', order: 3, group: 'OBSERVE', code: 'RN', label: 'Runs', view: viewRuns, needsRuns: true });
})(window.Bench);
