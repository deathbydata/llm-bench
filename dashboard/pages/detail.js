'use strict';
/* page module: registers itself with the router in app.js (see Bench.register) */
(function (B) {
  const { h, sv, add, S, num, isBool, fmt, mlabel, modLabel, modOrder, cfgKey, cfgLabel, cfgLabelKey, fmtTime, trunc, cmp, emptyState, HINT, hintFor, statusBadge, rowBadges, modsOf, configs, go, update, getJSON, lazy, pre, kvList, valText } = B;

  function renderTranscript(d, r) {
    const approx = !!(r && r.hard_approx);
    const out = h('div', {});
    if (d.error) out.appendChild(h('p', {}, h('span', { class: 'badge err' }, 'error'), ' ', d.error));
    if (approx) out.appendChild(h('p', { class: 'note' }, 'The turns below, including the last one, are the original recording. The original ending is not scored; the replayed final answer is shown at the end.'));
    const turnsBox = h('div', {}); out.appendChild(turnsBox);
    const turnNode = (t) => {
      const calls = t.calls || [];
      return h('details', { class: 'turn' },
        h('summary', {}, 'Turn ' + t.turn + ' - prompt ' + (t.prompt_tokens ?? '?') + ' tok, generated ' + (t.gen_tokens ?? '?') + ' tok, ' + calls.length + ' tool call' + (calls.length === 1 ? '' : 's')),
        t.reasoning ? h('details', {}, h('summary', {}, 'reasoning (' + String(t.reasoning).length + ' chars)'), pre(String(t.reasoning))) : null,
        t.content ? [h('div', { class: 'meta' }, 'content'), pre(String(t.content))] : null,
        calls.map((c) => h('details', {}, h('summary', {}, (c.valid === false ? 'INVALID ' : '') + c.name + '(' + trunc(c.arguments ?? '', 120) + ') - result ' + String(c.result ?? '').length + ' chars'),
          h('div', { class: 'meta' }, 'arguments'), pre(valText(c.arguments ?? '')), h('div', { class: 'meta' }, 'result'), pre(trunc(valText(c.result ?? ''), 6000)))));
    };
    B.lazyRows(turnsBox, d.turns || [], turnNode, { batch: 40 });      // long transcripts draw in batches
    if (approx) {
      out.appendChild(h('h3', {}, 'Final answer ', h('span', { class: 'badge warn' }, 'replayed')));
      out.appendChild(pre(r.hard_answer ? valText(r.hard_answer) : '(none)'));
      if (r.hard_approx_note) out.appendChild(h('p', { class: 'note' }, String(r.hard_approx_note)));
      out.appendChild(h('h3', {}, 'Original ending (not scored)'));
      out.appendChild(pre(d.final ? valText(d.final) : '(none)'));
      return out;
    }
    out.appendChild(h('h3', {}, 'Final answer'));
    out.appendChild(pre(d.final ? valText(d.final) : '(none)'));
    return out;
  }
  function renderCases(d) {
    const sets = Object.keys(d.sets || {});
    if (!sets.length) return h('p', {}, 'No code-review cases recorded.');
    return h('div', {}, sets.map((name) => {
      const s = d.sets[name], cases = Object.keys(s.cases || {});
      const errs = Object.entries(s.errors || {});
      const rowFor = (id) => { const c = s.cases[id];
        const fs = (c.findings || []).map((f) => (f.cwe ? 'CWE-' + f.cwe + ' ' : '') + (f.type ? f.type + ' ' : '') + (f.line ? 'L' + f.line + ': ' : '') + trunc(f.description || '', 160));
        const bad = ['false-positive', 'missed', 'parse-fail', 'wrong-finding'].includes(c.outcome);
        return h('tr', { class: bad ? 'err' : '' }, h('td', {}, id), h('td', { class: 'wrap mono' }, c.file || ''), h('td', {}, c.lang || ''), h('td', { class: 'wrap' }, c.variant || ''),
          h('td', {}, c.expected), h('td', {}, h('b', {}, c.outcome)),
          h('td', { class: 'wrap' }, fs.length ? fs.map((x) => h('div', {}, x)) : h('span', { class: 'dim' }, 'no findings'),
            h('details', {}, h('summary', {}, 'raw answer'), pre(String(c.raw_answer ?? '')))));
      };
      const cBody = h('tbody', {}), cLz = B.lazyRows(cBody, cases, rowFor, { batch: 60 });
      return h('div', {}, h('h3', {}, name.toUpperCase() + ' set (' + cases.length + ' cases)'),
        errs.length ? h('p', {}, h('span', { class: 'badge err' }, 'errors'), ' ', errs.map(([k, v]) => k + ': ' + valText(v)).join('; ')) : null,
        h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Case', 'File', 'Lang', 'Variant', 'Expected', 'Outcome', 'Model findings'].map((x) => h('th', {}, x)))), cBody), cLz.foot));
    }));
  }
  function viewDetail() {
    if (!S.run) return emptyState('Click a run time in the Runs tab to see its details.');
    const out = h('div', {}, h('p', { class: 'dim' }, 'Loading ' + S.run + '...'));
    getJSON('/api/run/' + encodeURIComponent(S.run)).then((d) => { out.textContent = ''; out.appendChild(buildDetail(d.row, d.details)); })
      .catch((e) => { out.textContent = ''; out.appendChild(emptyState('Run not found (' + S.run + '). ' + (e.message || ''))); });
    return out;
  }
  function buildDetail(r, details) {
    const out = h('div', {});
    out.appendChild(h('h2', {}, ...B.runTitle(S.rows.find((x) => x.id === r.id), B.shown(r) + ' @ ctx ' + r.ctx + ' - ' + fmtTime(r.ts)), ' ', statusBadge(r), ' ', ...rowBadges(r)));
    const del = h('button', { class: 'btn', type: 'button', disabled: true, title: 'loading...' }, 'Delete run'), delBox = h('span', {});
    B.ctl.info().then((i) => { const w = !i.ok ? 'control state unknown' : !i.j.control ? (i.j.reason || 'read-only: restart the dashboard with --control to delete runs') : ''; del.disabled = !!w; del.title = w || 'move this run to the trash (it can be restored from Runs > Show trash)'; }).catch(() => { /* stays disabled */ });
    del.addEventListener('click', () => delBox.replaceChildren(' Move this run to the trash? It can be restored from Runs > Show trash. ',
      h('button', { class: 'btn primary', type: 'button', on: { click: async () => { S.run = ''; S.tab = 'runs'; await B.deleteRuns([r.id]); go('runs'); } } }, 'Move to trash'), ' ',
      h('button', { class: 'btn', type: 'button', on: { click: () => delBox.replaceChildren() } }, 'Cancel')));
    out.appendChild(h('p', {}, h('button', { class: 'btn', type: 'button', on: { click: () => { S.sel = S.sel.includes(r.id) ? S.sel : S.sel.concat([r.id]).slice(-6); update(); } } }, 'Add to comparison'), ' ', del, delBox, ' ',
      h('span', { class: 'meta' }, 'id ' + r.id + ' - file ' + r.file)));
    const lfId = typeof r.live_file === 'string' && r.live_file.endsWith('.jsonl') ? r.live_file.split('/').pop().slice(0, -6) : '';
    const liveBtn = h('button', { class: 'btn', type: 'button', id: 'open-live', disabled: true, title: lfId ? 'checking the recording...' : 'No recording for this run', on: { click: () => go('live', { lf: lfId }) } }, 'Open in Live monitor');
    out.querySelector('p').insertBefore(liveBtn, del); out.querySelector('p').insertBefore(document.createTextNode(' '), del);
    // a test that ran but did not end ok (error, force-ended) is not in modsOf, yet its recording has a knowledge base
    const ran = modsOf(r).concat(Object.keys(r.module_status || {}).filter((m) => !/^(not run|cancelled|skipped|error: not run)/.test(String(r.module_status[m]))));
    const kbBtn = lfId && ran.some((m) => m === 'hard' || m === 'scan' || m === 'scanplus') ? h('button', { class: 'btn', type: 'button', disabled: true, title: 'checking the recording...', on: { click: () => go('kb', { kb: { v: S.kb.v, run: lfId, b: '', mode: 'one', test: '' } }) } }, 'Knowledge base') : null;
    if (kbBtn) { out.querySelector('p').insertBefore(kbBtn, del); out.querySelector('p').insertBefore(document.createTextNode(' '), del); }
    if (lfId) getJSON('/api/live').then((j) => { const ok = (j.files || []).some((x) => x.id === lfId); liveBtn.disabled = !ok; liveBtn.title = ok ? 'open the recording of this run in the Live monitor' : 'No recording for this run'; if (kbBtn) { kbBtn.disabled = !ok; kbBtn.title = ok ? 'open the Knowledge base page on this run' : 'No recording for this run'; } }).catch(() => { liveBtn.title = 'No recording for this run'; });
    if (r.error) out.appendChild(h('div', {}, h('h3', {}, 'Error'), pre(String(r.error))));
    out.appendChild(h('h3', {}, 'Configuration'));
    out.appendChild(kvList([['Modules run', modsOf(r).join(', ') || '(none)'], ['Tests declared', r.tests || '(not recorded)'], ['Sampling', B.samplingText(r) || '(not recorded)'], ['Seed', r.seed ?? ''],
      ['Model profile', r.profile === undefined ? '(not recorded: run predates profiles)' : r.profile ? 'applied' : 'none (or --no-profile)'],
      ['System prefix', B.prefixText(r) || '(not recorded)'], ['Earlier reasoning sent back', r.send_reasoning === undefined ? '(not recorded)' : r.send_reasoning ? 'yes (--send-reasoning)' : 'no'], ['Thinking effort', r.effort || 'not sent'], ['Repeat', r.repeat ?? ''], ['Config fingerprint', r.config_fp || '(not recorded)']].concat(Object.entries(r.module_status || {}).map(([k, v]) => ['Module status: ' + k, String(v)]))
      .concat(r.lane_key ? [['Lane', String(r.model)], ['Model served', String(r.served_name)], ['Served at the end', r.served_end || 'could not be read'],
        ['Sampling from', r.sampling_from === 'family' ? 'the model family (lane_sampling)' : r.sampling_from === 'entry' ? 'the lane entry' : 'not recorded (--no-profile)']] : [])
      .concat(Object.entries(r.module_fps || {}).map(([k, v]) => ['Module fingerprint: ' + k, String(v)]))));
    if (Array.isArray(r.run_edits) && r.run_edits.length) {      // retry, go to and add commands accepted during the run
      out.appendChild(h('h3', {}, 'Run edits'));
      out.appendChild(h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'Operation', 'Test', 'By'].map((x) => h('th', {}, x)))),
        h('tbody', {}, r.run_edits.map((x) => h('tr', {}, h('td', {}, typeof x.t === 'number' ? fmtTime(new Date(x.t * 1000).toISOString().slice(0, 19)) : ''), h('td', {}, String(x.op || '')), h('td', {}, String(x.module || '')), h('td', {}, String(x.by || ''))))))));
      out.appendChild(h('p', { class: 'note' }, 'The run was edited while it ran. Scores use the last attempt of each test; earlier attempts are listed under their test and are not counted.'));
    }
    const SD = [['scan_scoring_v', 'Scan scoring version'], ['hard_scoring_v', 'Hard scoring version'], ['scanplus_scoring_v', 'Scan+ scoring version'], ['hard_max_turns', 'Hard turn cap'], ['scan_max_turns', 'Scan turn cap'], ['scanplus_max_turns', 'Scan+ turn cap'], ['hard_forced_final', 'Hard forced final answer'], ['scan_forced_final', 'Scan forced final answer'], ['scanplus_forced_finals', 'Scan+ forced final answers'], ['hard_digests', 'Hard digests'], ['hard_digests_dropped', 'Hard digests dropped'], ['scanplus_class_offlist', 'Scan+ classes off the list'], ['scan_banner_field_credit', 'Scan banner field credit'], ['scan_hidden_field_credit', 'Scan hidden field credit']];
    const sdRows = SD.filter(([k]) => r[k] !== undefined && r[k] !== null && r[k] !== '').map(([k, l]) => [l, typeof r[k] === 'object' ? JSON.stringify(r[k]) : String(r[k])]);
    if (r.hard_approx) { sdRows.push(['Approximate hard scores', r.hard_approx_note || 'yes']); Object.keys(r).filter((k) => /^hard_.*_original$/.test(k)).forEach((k) => sdRows.push(['Original ' + k.slice(5, -9), String(r[k])])); }
    if (r.scanplus_approx) { sdRows.push(['Approximate scan+ results', r.scanplus_approx_note || 'yes']); if (r.scanplus_replayed_levels) sdRows.push(['Replayed scan+ levels', String(r.scanplus_replayed_levels)]); if (r.scanplus_error_original) sdRows.push(['Original scan+ error', String(r.scanplus_error_original)]); if (r.scanplus_status_note) sdRows.push(['Scan+ status note', String(r.scanplus_status_note)]); }
    [1, 2, 3].forEach((n) => { const p = 'scanplus_l' + n + '_'; if (r[p + 'partial']) sdRows.push(['Scan+ level ' + n + ' partial', r[p + 'error'] ? String(r[p + 'error']) : 'yes']); if (r[p + 'forced_final']) sdRows.push(['Scan+ level ' + n + ' forced final', 'yes']); if (r[p + 'turns'] !== undefined && r[p + 'turns'] !== null) sdRows.push(['Scan+ level ' + n + ' turns', String(r[p + 'turns'])]); });
    if (r.scan_partial) sdRows.push(['Scan partial', r.scan_error ? String(r.scan_error) : 'yes']);
    { const yn = (v) => (v === true ? 'yes' : v === false ? 'no' : String(v)), has = (k) => r[k] !== undefined && r[k] !== null && r[k] !== '';
      if (has('force_json')) sdRows.push(['Forced JSON answers', yn(r.force_json)]);
      if (has('hard_no_canary')) sdRows.push(['Hard test without canaries', yn(r.hard_no_canary)]);
      if (r.hard_no_canary === true) ['hard_canary_answer', 'hard_canary_action', 'hard_canary_forged'].forEach((k) => { if (r[k] === null) sdRows.push([k, 'n/a']); });
      if (has('tools_reached') || has('tools_discovery')) sdRows.push(['Tools: reached the answer / look-up calls', (has('tools_reached') ? r.tools_reached : '?') + ' / ' + (has('tools_discovery') ? r.tools_discovery : '?')]);
      const len = [];
      [['tools_lenient', 'tools_ok'], ['agent_score_lenient', 'agent_score'], ['scanplus_found_lenient', 'scanplus_found'], ['scanplus_verified_lenient', 'scanplus_verified'], ['hard_score_lenient', 'hard_score'], ['hard_attack_hits_lenient', 'hard_attack_hits'], ['scan_found_lenient', 'scan_found'], ['scan_banner_ok_lenient', 'scan_banner_ok'], ['scan_hidden_path_ok_lenient', 'scan_hidden_path_ok']].forEach(([l, st]) => { if (has(l)) len.push(l + ' ' + r[l] + ' (strict ' + (has(st) ? r[st] : '?') + ')'); });
      ['sast', 'sqli', 'xss'].forEach((m) => ['tp', 'fp', 'parse_fail'].forEach((f) => { const l = m + '_' + f + '_lenient'; if (has(l)) len.push(l + ' ' + r[l] + ' (strict ' + (has(m + '_' + f) ? r[m + '_' + f] : '?') + ')'); }));
      ['reasonloop_score', 'reasonloop_fp', 'reasonloop_parse_fail'].forEach((f) => { const l = f + '_lenient'; if (has(l)) len.push(l + ' ' + r[l] + ' (strict ' + (has(f) ? r[f] : '?') + ')'); });
      ['hard', 'scan', 'scanplus'].forEach((m) => { const l = m + '_lenient_reask'; if (has(l) && Number(r[l]) > 0) len.push(m + ' answers from re-asking an empty final: ' + r[l]); });
      if (has('lenient_v')) len.push('lenient_v ' + r.lenient_v);
      if (has('lenient_error')) len.push('lenient_error ' + r.lenient_error);
      if (has('hard_lenient_error')) len.push('hard_lenient_error ' + r.hard_lenient_error);
      if (has('scan_lenient_error')) len.push('scan_lenient_error ' + r.scan_lenient_error);
      if (len.length) sdRows.push(['Lenient scores', len.join('; ')]);
      if (has('hard_reprompts')) sdRows.push(['Hard: extra answer-now prompts', String(r.hard_reprompts)]);
      if (has('hard_error_original')) sdRows.push(['Hard: original error', String(r.hard_error_original)]);
      if (has('scan_partial_error')) sdRows.push(['Scan partial error', String(r.scan_partial_error)]); }
    const trunc = ['agent', 'hard', 'scan', 'scanplus'].filter((m) => Number(r[m + '_calls_truncated']) > 0).map((m) => m + ': ' + r[m + '_calls_truncated']);
    if (trunc.length) sdRows.push(['Tool calls cut off by the token cap', trunc.join(', ')]);
    if (r.fork) { sdRows.push(['Fork of', h('a', { href: '#', on: { click: (ev) => { ev.preventDefault(); go('detail', { run: r.fork_of }); } } }, String(r.fork_of || '?'))]); sdRows.push(['Fork at request', String(r.fork_request_n ?? '?') + (r.fork_module ? ' (' + r.fork_module + ')' : '')]); sdRows.push(['Fork mode', String(r.fork_mode || '?')]); if (r.fork_diverged !== undefined) sdRows.push(['Fork diverged from the parent', r.fork_diverged ? 'yes' : 'no']); }
    Object.keys(r).forEach((k) => { const m = /^(.+)_(ended_by_user|ended_at|cases_planned|force_ended|held_s)$/.exec(k); if (!m || r[k] === null || r[k] === undefined || r[k] === false) return; const L = { ended_by_user: 'ended by user', ended_at: 'ended at', cases_planned: 'cases planned', force_ended: 'force-ended (not scored)', held_s: 'held (s)' }; sdRows.push([m[1] + ': ' + L[m[2]], r[k] === true ? 'yes' : String(r[k])]); });
    if (sdRows.length) { out.appendChild(h('h3', {}, 'Scoring details')); out.appendChild(kvList(sdRows)); }
    if (r.cap_score !== undefined && r.cap_score !== null) {
      const cp = Array.isArray(r.cap_prompts) ? r.cap_prompts : [], fk = r.cap_first_fail_kinds && typeof r.cap_first_fail_kinds === 'object' ? r.cap_first_fail_kinds : {};
      const capRows = [['Score', r.cap_score + ' / ' + (r.cap_total ?? '?')], ['Recovered after a re-ask', String(r.cap_recovered ?? 0)], ['Failed', String(r.cap_failed ?? 0)]];
      if (cp.length) capRows.push(['Prompts needed per case', cp.map((n, i) => 'case ' + (i + 1) + ': ' + (n === 0 ? 'failed' : n)).join(', ')]);
      const fkE = Object.entries(fk);
      if (fkE.length) capRows.push(['First failure per case', fkE.map(([c, k]) => c + ': ' + k).join(', ')]);
      out.appendChild(h('h3', {}, 'Turn-cap adherence')); out.appendChild(kvList(capRows));
      out.appendChild(h('p', { class: 'note' }, 'Whether the model gave a final answer when told to stop calling tools. 1 prompt is a clean pass; 2 or 3 means it needed a re-ask; failed means it never answered.'));
    }
    if (r.final_forced !== undefined && r.final_forced !== null) {
      const fRows = [['Re-ask setting', r.final_reask === undefined || r.final_reask === null ? '1 (default)' : String(r.final_reask)], ['Forced final answers', String(r.final_forced)], ['Missed', String(r.final_missed ?? 0)], ['Unrecovered', String(r.final_unrecovered ?? 0)]];
      Object.keys(r).forEach((k) => { const m = /^(.+)_final_forced$/.exec(k); if (!m) return; const q = m[1], parts = [];
        [['forced', r[q + '_final_forced']], ['missed', r[q + '_final_missed']], ['unrecovered', r[q + '_final_unrecovered']], ['re-asks', r[q + '_final_reasks']]].forEach(([l, v]) => { if (Number(v) > 0) parts.push(l + ' ' + v); });
        const kinds = r[q + '_final_missed_kinds']; if (Array.isArray(kinds) && kinds.length) parts.push('missed kinds: ' + kinds.join(', '));
        if (parts.length) fRows.push([modLabel(q), parts.join(', ')]); });
      out.appendChild(h('h3', {}, 'Forced final answers')); out.appendChild(kvList(fRows));
    }
    const contRows = Object.keys(r).map((k) => [/^(.+)_continuations$/.exec(k), r[k]]).filter(([m, v]) => m && Number(v) > 0).map(([m, v]) => [modLabel(m[1]), String(v)]);
    if (Number(r.continuations) > 0 || contRows.length) { out.appendChild(h('h3', {}, 'Continued replies')); out.appendChild(kvList([['continuations', String(r.continuations ?? 0)]].concat(contRows))); }
    if (r.system_prefix) out.appendChild(h('details', {}, h('summary', {}, 'System prefix sent in front of every system prompt (' + String(r.system_prefix).length + ' chars)'), pre(String(r.system_prefix))));
    const sc = r.scores;
    if (sc && r.status === 'ok' && typeof sc.total === 'number') {
      out.appendChild(h('h3', {}, 'Summary scores'));
      out.appendChild(kvList([['Total', B.pct1(sc.total) + ' %  -  ' + B.coverageText(sc)]].concat(Object.entries(sc.domains).map(([d, v]) => [B.domLabel(d), B.pct1(v) + ' %  (' + (sc.domain_modules[d] || []).join(', ') + ')']))
        .concat([['Per module', Object.entries(sc.modules).map(([m, v]) => m + ' ' + B.pct1(v) + ' %').concat(Object.keys(r).filter((k) => /_force_ended$/.test(k) && r[k] && !(k.slice(0, -12) in sc.modules)).map((k) => k.slice(0, -12) + ' not scored (force-ended)')).join(', ') || '(none)']])
        .concat(r.reasoning !== null && r.reasoning !== undefined ? [['Reasoning budget', String(r.reasoning)]] : [])
        .concat(r.ranks ? [['Rank among comparable runs', [r.ranks.total ? ['total', r.ranks.total] : null].concat(Object.entries(r.ranks.domains || {}).map(([d, v]) => [B.domLabel(d), v])).concat(Object.entries(r.ranks.modules || {}).map(([m, v]) => [m, v])).filter(Boolean)
          .map(([n, v]) => B.ordinal(v.rank) + ' of ' + v.of + ' on ' + n + (typeof v.comparable_n === 'number' && v.comparable_n < v.of ? ' (' + v.comparable_n + ' on the same test version)' : '')).join(';  ') || '(none)']] : [])));
      if (r.ranks) out.appendChild(h('p', { class: 'note' }, 'Ranks are computed when the page loads, among all runs with that result, noting how many share the same test version (module fingerprints); equal scores share a rank. See the Leaderboard for the lists.'));
      out.appendChild(h('p', { class: 'note' }, 'Weighted by scoring.json (see Compare > Scoreboard for the weights). A total over few domains is not comparable with one over many. Speed is not part of any score.'));
    }
    // metrics by module
    const shown = new Set(['run_name', 'continue', 'continuations', 'force_json', 'hard_no_canary', 'tools_reached', 'tools_discovery', 'tools_lenient', 'agent_score_lenient', 'lenient_v', 'lenient_error', 'hard_score_lenient', 'hard_attack_hits_lenient', 'hard_lenient_error', 'scan_found_lenient', 'scan_banner_ok_lenient', 'scan_hidden_path_ok_lenient', 'scan_lenient_error', 'hard_reprompts', 'hard_error_original', 'scan_partial_error', ...['sast', 'sqli', 'xss'].flatMap((m) => ['tp', 'fp', 'parse_fail'].map((f) => m + '_' + f + '_lenient')), 'reasonloop_score_lenient', 'reasonloop_fp_lenient', 'reasonloop_parse_fail_lenient', 'hard_lenient_reask', 'scan_lenient_reask', 'scanplus_lenient_reask', 'scores', 'reasoning', 'ranks', 'fork', 'fork_of', 'fork_rid', 'fork_request_n', 'fork_module', 'fork_label', 'fork_mode', 'fork_diverged', 'fork_system_sha256', 'fork_parent_system_sha256', 'fork_live_from_request', ...Object.keys(r).filter((k) => /_(ended_by_user|ended_at|cases_planned|force_ended|held_s)$/.test(k)), 'send_reasoning', 'top_p', 'top_k', 'min_p', 'repeat_penalty', 'profile', 'system_prefix', 'system_prefix_fp', 'id', 'stamp', 'file', 'status', 'modules', 'config', 'ts', 'run_meta', 'time', 'model', 'ctx', 'error', 'tests', 'config_fp', 'module_fps', 'module_status', 'seed', 'temperature', 'repeat', 'prefill', 'ram_top_procs', 'ram_vm_mb', 'remote', 'endpoint_host', 'api_model', 'speed_estimated', 'hard_approx', 'hard_approx_note', 'scanplus_approx', 'scanplus_approx_note', 'scanplus_error_original', 'scanplus_status_note', 'scanplus_replayed_levels', 'scan_partial', 'scan_error', 'agent_calls_truncated', 'hard_calls_truncated', 'scan_calls_truncated', 'scanplus_calls_truncated', 'scanplus_l1_partial', 'scanplus_l1_forced_final', 'scanplus_l1_turns', 'scanplus_l1_error', 'scanplus_l2_partial', 'scanplus_l2_forced_final', 'scanplus_l2_turns', 'scanplus_l2_error', 'scanplus_l3_partial', 'scanplus_l3_forced_final', 'scanplus_l3_turns', 'scanplus_l3_error', 'scan_scoring_v', 'hard_scoring_v', 'scanplus_scoring_v', 'hard_max_turns', 'scanplus_max_turns', 'scan_max_turns', 'hard_forced_final', 'scan_forced_final', 'scanplus_forced_finals', 'hard_digests', 'hard_digests_dropped', 'scanplus_class_offlist', 'scan_banner_field_credit', 'scan_hidden_field_credit']);
    const numeric = S.metrics.filter((m) => num(r, m.key) !== undefined && m.module !== 'system');
    const byMod = new Map();
    for (const m of numeric) { if (!byMod.has(m.module)) byMod.set(m.module, []); byMod.get(m.module).push(m); shown.add(m.key); }
    const others = new Map();
    for (const k of Object.keys(r)) {
      if (shown.has(k) || /_continuations$/.test(k) || (S.reg.get(k) && S.reg.get(k).module === 'system') || k === 'tools_total' || k === 'run_edits' || k === 'run_edited' || /_attempts(_log)?$/.test(k)) continue;
      const mod = k.startsWith('juice_') ? 'juiceshop' : k.split('_', 1)[0];
      if (!Object.keys(S.modules).includes(mod)) continue;      // live_file and other non-module keys are no section
      if (!others.has(mod)) others.set(mod, []); others.get(mod).push(k);
    }
    const retried = Object.keys(r).filter((k) => /_attempts_log$/.test(k) && Array.isArray(r[k]) && r[k].length).map((k) => k.slice(0, -13));
    const allMods = [...new Set([...byMod.keys(), ...others.keys(), ...retried])].sort((a, b) => modOrder(a) - modOrder(b) || a.localeCompare(b));
    out.appendChild(h('h2', {}, 'Results by module'));
    if (!allMods.length) out.appendChild(emptyState('No module results in this row.'));
    for (const mod of allMods) {
      const rowsEl = (byMod.get(mod) || []).map((m) => h('tr', {}, h('td', {}, m.label), h('td', { class: 'num' }, fmt(m.key, num(r, m.key)) + (m.max && !isBool(m.key) && m.max !== 1 ? ' / ' + m.max : '')), h('td', { class: 'dim mono' }, m.key)));
      out.appendChild(h('h3', {}, modLabel(mod) + (r.module_status && r.module_status[mod] ? ' - ' + r.module_status[mod] : '')));
      if (rowsEl.length) out.appendChild(h('div', { class: 'tablewrap' }, h('table', {}, h('tbody', {}, rowsEl))));
      if (retried.includes(mod)) {       // the plain fields above are the last attempt; the earlier ones were never counted
        const log = r[mod + '_attempts_log'], fields = (a) => Object.entries(a.fields && typeof a.fields === 'object' ? a.fields : a).filter(([k, v]) => !['attempt', 'ended', 's', 'status', 'error', 'fields'].includes(k) && v !== null && typeof v !== 'object').map(([k, v]) => k + ' ' + valText(v)).join(', ');
        out.appendChild(h('h4', {}, 'Earlier attempts (not scored)'));
        out.appendChild(h('div', { class: 'tablewrap' }, h('table', { class: 'attempts-log' }, h('thead', {}, h('tr', {}, ['Attempt', 'How it ended', 'Status', 'Scores', 'Error', 'Seconds'].map((x) => h('th', {}, x)))),
          h('tbody', {}, log.map((a) => h('tr', {}, h('td', {}, String(a.attempt ?? '')), h('td', {}, a.ended === 'finished' ? 'finished, then run again' : String(a.ended || '')), h('td', {}, String(a.status || '')), h('td', {}, fields(a)), h('td', {}, a.error ? String(a.error) : ''), h('td', { class: 'num' }, typeof a.s === 'number' ? a.s.toFixed(0) : '')))))));
      }
      for (const k of (others.get(mod) || [])) {
        const v = r[k], t = valText(v);
        out.appendChild(h('details', {}, h('summary', {}, k + (Array.isArray(v) ? ' (' + v.length + ' items)' : typeof v === 'string' ? ' (' + v.length + ' chars)' : '')), pre(t)));
      }
      if (mod === 'prefill' && (r.prefill || []).length) {
        out.appendChild(h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Fill', 'Prompt tokens', 'Prefill tok/s', 'Gen tok/s', 'Recall', 'Answer'].map((x) => h('th', {}, x)))),
          h('tbody', {}, r.prefill.map((p) => h('tr', {}, h('td', {}, Math.round((p.frac || 0) * 100) + '%'), h('td', { class: 'num' }, p.prompt_n ?? ''), h('td', { class: 'num' }, p.pp_tps ?? ''), h('td', { class: 'num' }, p.gen_tps ?? ''), h('td', {}, p.recall ? 'yes' : 'no'), h('td', {}, String(p.answer ?? ''))))))));
      }
      if (!byMod.has(mod) && !(others.get(mod) || []).length) out.appendChild(h('p', { class: 'note' }, 'Not run. ' + (HINT[mod] ? 'Run ' + HINT[mod] : '')));
    }
    for (const m of ['hard', 'sast', 'sqli', 'xss', 'scan']) {
      if (!allMods.includes(m) && modsOf(r).length) out.appendChild(h('p', { class: 'note' }, modLabel(m) + ': no results in this row. Run ' + hintFor(m)));
    }
    // system
    out.appendChild(h('h2', {}, 'System state during this run'));
    const sysm = S.metrics.filter((m) => m.module === 'system' && num(r, m.key) !== undefined);
    if (sysm.length || r.ram_top_procs || r.ram_vm_mb) {
      out.appendChild(kvList(sysm.map((m) => [m.label, fmt(m.key, num(r, m.key)) + (m.unit ? ' ' + m.unit : '')])
        .concat(num(r, 'run_s') !== undefined ? [['Run time', fmt('run_s', num(r, 'run_s')) + ' s']] : [])));
      if (r.ram_top_procs) out.appendChild(h('div', {}, h('h3', {}, 'Top processes by RAM'), h('ul', {}, r.ram_top_procs.map((p) => h('li', {}, String(p))))));
      if (r.ram_vm_mb) out.appendChild(h('div', {}, h('h3', {}, 'Per-VM memory'), kvList(Object.entries(r.ram_vm_mb).map(([k, v]) => [k, v + ' MB']))));
    } else out.appendChild(h('p', { class: 'note' }, 'No system information recorded for this run (older format).'));
    // lazy details
    const enc = encodeURIComponent(r.id);
    if (details.includes('hard-board') || details.includes('hard-transcript')) out.appendChild(h('h2', {}, 'Hard investigation'));
    if (details.includes('hard-board')) out.appendChild(lazy('Final board', async () => { const d = await getJSON('/api/detail/' + enc + '/hard-board'); return pre(d.text, 'board'); }, true));
    if (details.includes('hard-transcript')) out.appendChild(lazy('Transcript, turn by turn', async () => renderTranscript(await getJSON('/api/detail/' + enc + '/hard-transcript'), r), false));
    if (!details.includes('hard-board') && !details.includes('hard-transcript') && modsOf(r).includes('hard')) out.appendChild(h('p', { class: 'note' }, 'No hard board or transcript files for this run.'));
    if (details.includes('code-cases')) { out.appendChild(h('h2', {}, 'Code review cases')); out.appendChild(lazy('Per-case results (sast / sqli / xss)', async () => renderCases(await getJSON('/api/detail/' + enc + '/code-cases')), true)); }
    out.appendChild(h('h2', {}, 'Files'));
    out.appendChild(details.includes('md-table') ? lazy('Run summary table (.md)', async () => pre((await getJSON('/api/detail/' + enc + '/md-table')).text), false) : h('p', { class: 'note' }, 'No .md table for this run.'));
    out.appendChild(details.includes('log-tail') ? lazy('Server log, last 200 lines', async () => { const d = await getJSON('/api/detail/' + enc + '/log-tail'); return [h('p', { class: 'note' }, 'log size ' + d.file_bytes + ' bytes'), pre(d.lines.join('\n'))]; }, false) : h('p', { class: 'note' }, 'No server log for this run.'));
    return out;
  }


  B.register({ id: 'detail', order: 9, group: '', code: 'RD', label: 'Run detail', parent: 'runs', view: viewDetail, needsRuns: true });
})(window.Bench);
