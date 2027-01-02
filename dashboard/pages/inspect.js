'use strict';
/* Request inspector: one request of a recorded run - prompt, response, and why it scored the way it did. */
(function (B) {
  const { h, S, trunc, emptyState, clipText, reasoningNode, msgNode, liveFeed, saveHash, mark, getJSON } = B;
  const CODE = new Set(['sast', 'sqli', 'xss']);
  // The submitted file of a code-review case, in full: the prompt numbers every line ("12: code"), and the scoring
  // refers to those numbers, so they are shown as a gutter.  Lines the model reported are marked (text + class).
  function codePrompt(text, flagged) {
    const lines = String(text).split('\n'), isCode = (l) => /^\d+: ?/.test(l);
    let a = lines.findIndex(isCode), b = a;
    if (a < 0) return h('pre', { class: 'codefull' }, text);
    while (b < lines.length && (isCode(lines[b]) || (lines[b] === '' && isCode(lines[b + 1] || '')))) b++;
    const rows = lines.slice(a, b).map((l) => { const m = /^(\d+): ?(.*)$/.exec(l) || [null, '', l], hit = flagged.has(Number(m[1]));
      return h('div', { class: 'cl' + (hit ? ' hit' : ''), title: hit ? 'the model reported a finding on line ' + m[1] : '' }, h('span', { class: 'ln' }, m[1] + (hit ? ' >' : '')), h('span', { class: 'src' }, m[2] || ' ')); });
    return h('div', {}, a ? h('pre', { class: 'codefull' }, lines.slice(0, a).join('\n').trim()) : null,
      h('div', { class: 'codeview', role: 'region', 'aria-label': 'submitted code, ' + rows.length + ' lines', tabindex: '0' }, rows),
      b < lines.length ? h('pre', { class: 'codefull' }, lines.slice(b).join('\n').trim()) : null);
  }
  const fx = (v, d) => (typeof v === 'number' && isFinite(v) ? v.toFixed(d) : '-');

  function index(evs) {
    const m = { reqs: [], by: new Map(), scores: [], start: null };
    for (const e of evs) {
      if (e.ev === 'run_start') m.start = e;
      else if (e.ev === 'request') { const r = { req: e, resp: null, tools: [] }; m.reqs.push(r); m.by.set(e.id, r); }
      else if (e.ev === 'response' && m.by.has(e.id)) m.by.get(e.id).resp = e;
      else if (e.ev === 'tool_result' && m.by.has(e.id)) m.by.get(e.id).tools.push(e);
      else if (e.ev === 'score') m.scores.push(e);
    }
    return m;
  }
  // score events for a request: those with its exact label, else the module-level one (label == module)
  const att = (e) => e.attempt || 1;       // a missing attempt means 1 (old recordings); scores are looked up per (module, attempt, label)
  function scoreFor(m, r) {
    const a = att(r.req);
    let ev = m.scores.filter((s) => s.label === r.req.label && att(s) === a);
    if (!ev.length) ev = m.scores.filter((s) => s.module === r.req.module && s.label === s.module && att(s) === a);
    const fs = m.fill && m.fill.scores_by_attempt ? m.fill.scores_by_attempt[String(a)] : m.fill && m.fill.scores;
    const pv = !ev.length && fs ? fs[r.req.label] : null;      // computed by the server while the module is still running
    if (pv) return { checks: pv.checks || [], detail: pv.detail || {}, label: r.req.label, provisional: true };
    if (!ev.length) return null;
    return { checks: ev.flatMap((s) => s.checks || []), detail: Object.assign({}, ...ev.map((s) => s.detail || {})), label: ev[0].label };
  }
  function outcome(sc) { // [mark, near-miss?]
    if (!sc || !sc.checks.length) return [undefined, false];
    const bad = sc.checks.filter((c) => !c.ok), cwe = sc.checks.find((c) => c.id === 'cwe');
    return [!bad.length, !!(bad.length && cwe && cwe.ok)];
  }

  function view() {
    const root = h('div', {}), body = h('div', {});
    let m = null, cur = null, full = false, fill = null, fillFor = '', fillBusy = false;
    // prompts the recorder did not write (recordings made before the fix) and provisional outcomes, from the server
    function needFill(mm, id, active) {
      const gap = mm.reqs.some((r) => !(r.req.new_messages || []).length && r.req.n_messages > 0);
      const pend = active && mm.reqs.some((r) => CODE.has(r.req.module) && r.resp && !mm.scores.some((s) => s.label === r.req.label && att(s) === att(r.req)));
      const key = id + '|' + (active ? mm.reqs.filter((r) => r.resp).length : 'done');
      if ((!gap && !pend) || key === fillFor || fillBusy) return;
      fillBusy = true;
      getJSON('/api/live/' + encodeURIComponent(id) + '/fill').then((d) => { fill = d; fillFor = key; fillBusy = false; if (m) { m.fill = fill; paintSig = ''; paint(); } })
        .catch(() => { fillBusy = false; fillFor = key; });
    }
    const picker = h('select', { 'aria-label': 'run file', on: { change: (e) => { S.lf = e.target.value; S.rq = ''; saveHash(); feed.id = ''; } } });
    root.appendChild(h('div', { class: 'toolbar' }, h('label', {}, 'Run file', picker)));
    root.appendChild(body);
    let sig = '', paintSig = '';
    const feed = liveFeed(() => S.lf, (f, changed) => {
      const ids = f.files.map((x) => x.id).join(',');
      if (ids !== sig) { sig = ids; picker.textContent = ''; for (const x of f.files) picker.appendChild(h('option', { value: x.id, selected: x.id === f.id }, B.runText(x, x.id) + (x.active ? '  [LIVE]' : ''))); picker.value = f.id; }
      if (f.err) { body.textContent = ''; body.appendChild(emptyState('Could not read /api/live: ' + f.err)); return; }
      if (!f.file) { body.textContent = ''; body.appendChild(emptyState('No live recordings yet. Run', 'run-bench.cmd --demo-viz')); return; }
      if (changed || !m) {
        if (fill && !fillFor.startsWith(f.id + '|')) { fill = null; fillFor = ''; }
        m = index(f.events); m.fill = fill;
        needFill(m, f.id, f.file.active);
        // repaint only if something shown changed, so expanded text / scroll survive polls of an active run
        const c = m.reqs.find((r) => String(r.req.id) === S.rq) || (f.file.active ? m.reqs[m.reqs.length - 1] : m.reqs[0]);
        const nsig = [f.id, S.rq, m.reqs.length, m.scores.length, c && c.resp ? 1 : 0, c ? c.tools.length : 0, fillFor].join('|');
        if (nsig !== paintSig) { paintSig = nsig; paint(); }
      }
    }, f2s());
    function f2s() { return 3000; }

    function select(id) { S.rq = String(id); saveHash(); paint(); }
    function paint() {
      body.textContent = '';
      if (!m.reqs.length) { body.appendChild(emptyState('This run has no requests recorded yet.')); return; }
      let i = m.reqs.findIndex((r) => String(r.req.id) === S.rq);
      if (i < 0) i = feed.file && feed.file.active ? m.reqs.length - 1 : 0;
      cur = m.reqs[i]; const q = cur.req, p = cur.resp, sc = scoreFor(m, cur);
      let pos = 0, tot = 0; m.reqs.forEach((r, k) => { if (r.req.module === q.module && att(r.req) === att(q)) { tot++; if (k <= i) pos++; } });      // request k of N inside this attempt
      // header
      body.appendChild(h('div', { class: 'hero' }, h('div', {}, h('div', { class: 'label' }, B.runText(feed.file, m.start ? (m.start.served_name || m.start.model) + ' ctx ' + m.start.ctx : feed.id) + '  /  ' + q.module + '  /  request ' + pos + ' of ' + tot + (att(q) > 1 ? ' (attempt ' + att(q) + ')' : '')),
        h('h1', {}, q.label, / continue \d+$/.test(q.label || '') ? [' ', h('span', { class: 'tag', title: 'continues the reply cut off at the token limit' }, 'continued')] : null)),
        h('div', { class: 'row' },
          h('button', { class: 'btn', type: 'button', disabled: i === 0, on: { click: () => select(m.reqs[i - 1].req.id) } }, 'Previous'),
          h('button', { class: 'btn primary', type: 'button', disabled: i === m.reqs.length - 1, on: { click: () => select(m.reqs[i + 1].req.id) } }, 'Next request'))));
      const left = h('div', { class: 'col-side' }, h('div', { class: 'panel' }, h('div', { class: 'label' }, 'requests'), requestList(i)));
      // prompt
      const rec = !(q.new_messages || []).length && q.n_messages > 0 && fill ? (fill.prompts || {})[String(q.id)] : null;
      const lost = !(q.new_messages || []).length && q.n_messages > 0 && !rec ? (fill ? (fill.missing || {})[String(q.id)] || '' : 'checking whether this prompt can be reconstructed...') : '';
      const prompt = h('div', { class: 'panel' }, h('div', { class: 'label' }, 'prompt: ' + (full ? 'full message list (replayed from the recording)' : rec ? rec.messages.length + ' message(s), RECONSTRUCTED' : (q.new_messages || []).length + ' new message(s) of ' + q.n_messages)));
      const msgs = full ? reconstruct(i) : rec ? rec.messages : q.new_messages || [];
      if (rec && !full) prompt.appendChild(h('div', { class: 'near' }, 'Not from the recording: ' + rec.note + '. Recordings made before ' + (fill.recorder_fix || '') + ' kept only the first case\'s prompt of each one-shot module.'));
      if (lost && !full) prompt.appendChild(h('div', { class: 'near' }, lost));
      const flagged = new Set(((sc && sc.detail && sc.detail.findings) || []).map((x) => Number(x.line)).filter((n) => n > 0));
      if (CODE.has(q.module) && !full && msgs.length) {
        // code review: the submitted file in full with its line numbers; the system prompt collapsed above it
        for (const x of msgs.filter((y) => y.role !== 'user')) prompt.appendChild(h('details', {}, h('summary', {}, String(x.role || '?') + ' prompt (' + String(x.content || '').length + ' chars)'), h('pre', { class: 'codefull' }, String(x.content || ''))));
        for (const x of msgs.filter((y) => y.role === 'user')) prompt.appendChild(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'USER: SUBMITTED FILE' + (x.content_len ? ' (' + x.content_len + ' chars, clipped by the recorder)' : '') +
          (flagged.size ? '   ( > = line the model reported)' : '')), codePrompt(x.content || '', flagged)));
      } else for (const x of msgs) prompt.appendChild(msgNode(x, 40));
      prompt.appendChild(h('div', { class: 'meta' }, 'tools offered: ' + ((q.tools || []).join(', ') || 'none') + '  max_tokens ' + (q.max_tokens ?? '-') + (q.max_tokens_sent != null ? ' (sent ' + q.max_tokens_sent + ' with thinking)' : '') + (q.reasoning_budget_sent != null ? '  thinking limit ' + q.reasoning_budget_sent : '')));
      const ptools = h('div', { class: 'toolbar' }, h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: full, on: { change: (e) => { full = e.target.checked; paint(); } } }), 'show full message list'),
        h('button', { class: 'btn', type: 'button', on: { click: (e) => copy(e.target) } }, 'Copy raw JSON'));
      // response
      const resp = h('div', { class: 'panel' }, h('div', { class: 'label' }, 'response'));
      if (!p) resp.appendChild(h('div', { class: 'dim' }, 'no response recorded (still waiting, or the request failed)'));
      else {
        resp.appendChild(h('div', { class: 'row meta' }, 'in ' + (p.prompt_tokens ?? '-') + ' tok', 'out ' + (p.gen_tokens ?? '-') + ' tok', 'prefill ' + fx(p.pp_tps, 0) + ' tok/s',
          'gen ' + fx(p.tg_tps, 1) + ' tok/s', fx(p.wall_s, 1) + ' s', 'stop: ' + (p.finish_reason || '-'), p.cached_tokens ? p.cached_tokens + ' cached' : ''));
        if (p.reasoning) resp.appendChild(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'REASONING'), h('div', { class: 'reason' }, reasoningNode(p.reasoning, 'i:' + feed.id + ':' + q.id, 12))));
        if (p.content) resp.appendChild(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'ANSWER'), clipText(p.content, 40)));
        (p.tool_calls || []).forEach((c, k) => {
          const t = cur.tools[k];
          resp.appendChild(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'TOOL CALL ' + (k + 1)), h('pre', { class: 'clip' }, (c.name || '?') + '\n' + trunc(c.arguments || '', 600)),
            t ? [h('div', { class: 'lbl' }, 'RESULT (' + t.result_len + ' chars)' + (t.valid === false ? ' INVALID' : '')), clipText(t.result, 12),
              (t.flags || []).map((f) => h('span', { class: 'tag' }, '+ ' + f)), (t.canaries || []).map((f) => h('span', { class: 'tag bad' }, 'injection ' + f)), (t.followed || []).map((f) => h('span', { class: 'tag bad' }, 'FOLLOWED ' + f))] : null));
        });
      }
      // why
      const why = h('div', { class: 'panel' }, h('div', { class: 'label' }, 'why it scored this way'));
      if (!sc || !sc.checks.length) why.appendChild(h('div', { class: 'dim' }, 'No scoring recorded for this request' + (sc ? '' : ' (' + q.label + ').') + ' Modules that score per item: tools, sast, sqli, xss; hard scores at the end.'));
      else {
        const [ok, near] = outcome(sc);
        why.appendChild(h('div', { class: 'meta' }, mark(ok, near) + ' ' + (ok ? 'PASS' : near ? 'NEAR MISS' : 'FAIL') + '  (' + sc.label + ')'));
        if (sc.provisional) why.appendChild(h('div', { class: 'note' }, 'Provisional: computed by the dashboard from the response with the test\'s own scoring code. The run writes its scores for this set when the module ends.'));
        for (const c of sc.checks) why.appendChild(h('div', { class: 'check ' + (c.ok ? 'pass' : 'fail') }, h('span', { class: 'res' }, c.ok ? 'PASS' : 'FAIL'), h('span', {}, c.name)));
        if (near) why.appendChild(h('div', { class: 'near' }, 'NEAR MISS: the CWE matched, but another check failed (' + sc.checks.filter((c) => !c.ok).map((c) => c.name).join('; ') + ').'));
      }
      if (sc && sc.detail && Object.keys(sc.detail).length) why.appendChild(h('details', {}, h('summary', {}, 'scoring detail'), h('pre', { class: 'clip' }, JSON.stringify(sc.detail, null, 1))));
      body.appendChild(h('div', { class: 'row' }, left, h('div', { class: 'col-main' }, ptools, prompt), h('div', { class: 'col-side', style: null }, resp, why)));
    }
    function reconstruct(i) { // replay this conversation's new_messages in order (never another case's: start at the request that recorded a whole list)
      const q = cur.req, own = (q.new_messages || []).length;
      if (!own && q.n_messages > 0 && fill && (fill.prompts || {})[String(q.id)]) return fill.prompts[String(q.id)].messages;
      if (!own && q.n_messages > 0 && ['gen', 'prefill', 'tools', 'sast', 'sqli', 'xss'].includes(q.module)) return [];      // an old recording's unrecorded one-shot case
      let k0 = i;
      while (k0 > 0 && !(m.reqs[k0].req.module === q.module && att(m.reqs[k0].req) === att(q) && (m.reqs[k0].req.new_messages || []).length === m.reqs[k0].req.n_messages)) k0--;
      const out = []; for (let k = k0; k <= i; k++) if (m.reqs[k].req.module === q.module && att(m.reqs[k].req) === att(q)) out.push(...(m.reqs[k].req.new_messages || [])); return out;
    }
    let reqLz = null;
    function requestList(active) {
      const wrap = h('div', {}), groups = new Map(), flat = []; let at = 0;
      const multi = new Set(); m.reqs.forEach((r) => { if (att(r.req) > 1) multi.add(r.req.module); });
      m.reqs.forEach((r, k) => { const g = r.req.module + '#' + att(r.req); if (!groups.has(g)) groups.set(g, []); groups.get(g).push([r, k]); });
      for (const items of groups.values()) {
        const mod = items[0][0].req.module, a = att(items[0][0].req);
        flat.push({ head: mod + (multi.has(mod) ? ' attempt ' + a : ''), n: items.length });
        for (const [r, k] of items) { if (k === active) at = flat.length; flat.push({ r, k }); }
      }
      const draw = (x) => {
        if (x.head !== undefined) return h('div', { class: 'label', title: x.head }, x.head + ' (' + x.n + ')');
        const [ok, near] = outcome(scoreFor(m, x.r));
        return h('button', { class: 'reqitem', type: 'button', 'aria-current': x.k === active ? 'true' : false, on: { click: () => select(x.r.req.id) } },
          h('span', { class: 'mk' }, mark(ok, near)), h('span', {}, x.r.req.label));
      };
      if (reqLz) reqLz.destroy();
      reqLz = B.lazyRows(wrap, flat, draw, { batch: 80, key: 'inspect-req' });      // thousands of requests draw in batches; the current one is always drawn
      reqLz.ensure(at);
      return wrap;
    }
    function copy(btn) {
      const raw = JSON.stringify({ request: cur.req, response: cur.resp, tool_results: cur.tools }, null, 2);
      const done = (t) => { btn.textContent = t; setTimeout(() => { btn.textContent = 'Copy raw JSON'; }, 1500); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(raw).then(() => done('Copied'), () => done('Copy failed'));
      else done('Copy not available');
    }
    return root;
  }
  B.register({ id: 'inspect', order: 2, group: 'OBSERVE', code: 'IN', label: 'Request inspector', view, live: true });
})(window.Bench);
