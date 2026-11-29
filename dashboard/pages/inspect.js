'use strict';
/* Request inspector: one request of a recorded run - prompt, response, and why it scored the way it did. */
(function (B) {
  const { h, S, trunc, emptyState, clipText, msgNode, liveFeed, saveHash, mark } = B;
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
  function scoreFor(m, r) {
    let ev = m.scores.filter((s) => s.label === r.req.label);
    if (!ev.length) ev = m.scores.filter((s) => s.module === r.req.module && s.label === s.module);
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
    let m = null, cur = null, full = false;
    const picker = h('select', { 'aria-label': 'run file', on: { change: (e) => { S.lf = e.target.value; S.rq = ''; saveHash(); feed.id = ''; } } });
    root.appendChild(h('div', { class: 'toolbar' }, h('label', {}, 'Run file', picker)));
    root.appendChild(body);
    let sig = '', paintSig = '';
    const feed = liveFeed(() => S.lf, (f, changed) => {
      const ids = f.files.map((x) => x.id).join(',');
      if (ids !== sig) { sig = ids; picker.textContent = ''; for (const x of f.files) picker.appendChild(h('option', { value: x.id, selected: x.id === f.id }, x.id + (x.active ? '  [LIVE]' : ''))); picker.value = f.id; }
      if (f.err) { body.textContent = ''; body.appendChild(emptyState('Could not read /api/live: ' + f.err)); return; }
      if (!f.file) { body.textContent = ''; body.appendChild(emptyState('No live recordings yet. Run', 'run-bench.cmd --demo-viz')); return; }
      if (changed || !m) {
        m = index(f.events);
        // repaint only if something shown changed, so expanded text / scroll survive polls of an active run
        const c = m.reqs.find((r) => String(r.req.id) === S.rq) || (f.file.active ? m.reqs[m.reqs.length - 1] : m.reqs[0]);
        const nsig = [f.id, S.rq, m.reqs.length, m.scores.length, c && c.resp ? 1 : 0, c ? c.tools.length : 0].join('|');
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
      // header
      body.appendChild(h('div', { class: 'hero' }, h('div', {}, h('div', { class: 'label' }, (m.start ? m.start.model + ' ctx ' + m.start.ctx : feed.id) + '  /  ' + q.module + '  /  request ' + (i + 1) + ' of ' + m.reqs.length),
        h('h1', {}, q.label)),
        h('div', { class: 'row' },
          h('button', { class: 'btn', type: 'button', disabled: i === 0, on: { click: () => select(m.reqs[i - 1].req.id) } }, 'Previous'),
          h('button', { class: 'btn primary', type: 'button', disabled: i === m.reqs.length - 1, on: { click: () => select(m.reqs[i + 1].req.id) } }, 'Next request'))));
      const left = h('div', { class: 'col-side' }, h('div', { class: 'panel' }, h('div', { class: 'label' }, 'requests'), requestList(i)));
      // prompt
      const prompt = h('div', { class: 'panel' }, h('div', { class: 'label' }, 'prompt: ' + (full ? 'full message list (reconstructed)' : (q.new_messages || []).length + ' new message(s) of ' + q.n_messages)));
      const msgs = full ? reconstruct(i) : q.new_messages || [];
      for (const x of msgs) prompt.appendChild(msgNode(x, 40));
      prompt.appendChild(h('div', { class: 'meta' }, 'tools offered: ' + ((q.tools || []).join(', ') || 'none') + '  max_tokens ' + (q.max_tokens ?? '-')));
      const ptools = h('div', { class: 'toolbar' }, h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: full, on: { change: (e) => { full = e.target.checked; paint(); } } }), 'show full message list'),
        h('button', { class: 'btn', type: 'button', on: { click: (e) => copy(e.target) } }, 'Copy raw JSON'));
      // response
      const resp = h('div', { class: 'panel' }, h('div', { class: 'label' }, 'response'));
      if (!p) resp.appendChild(h('div', { class: 'dim' }, 'no response recorded (still waiting, or the request failed)'));
      else {
        resp.appendChild(h('div', { class: 'row meta' }, 'in ' + (p.prompt_tokens ?? '-') + ' tok', 'out ' + (p.gen_tokens ?? '-') + ' tok', 'prefill ' + fx(p.pp_tps, 0) + ' tok/s',
          'gen ' + fx(p.tg_tps, 1) + ' tok/s', fx(p.wall_s, 1) + ' s', 'stop: ' + (p.finish_reason || '-'), p.cached_tokens ? p.cached_tokens + ' cached' : ''));
        if (p.reasoning) resp.appendChild(h('div', { class: 'msg' }, h('div', { class: 'lbl' }, 'REASONING'), h('div', { class: 'reason' }, clipText(p.reasoning, 12))));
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
        for (const c of sc.checks) why.appendChild(h('div', { class: 'check ' + (c.ok ? 'pass' : 'fail') }, h('span', { class: 'res' }, c.ok ? 'PASS' : 'FAIL'), h('span', {}, c.name)));
        if (near) why.appendChild(h('div', { class: 'near' }, 'NEAR MISS: the CWE matched, but another check failed (' + sc.checks.filter((c) => !c.ok).map((c) => c.name).join('; ') + ').'));
      }
      if (sc && sc.detail && Object.keys(sc.detail).length) why.appendChild(h('details', {}, h('summary', {}, 'scoring detail'), h('pre', { class: 'clip' }, JSON.stringify(sc.detail, null, 1))));
      body.appendChild(h('div', { class: 'row' }, left, h('div', { class: 'col-main' }, ptools, prompt), h('div', { class: 'col-side', style: null }, resp, why)));
    }
    function reconstruct(i) { // replay the module's earlier new_messages in order
      const out = []; for (let k = 0; k <= i; k++) if (m.reqs[k].req.module === cur.req.module) out.push(...(m.reqs[k].req.new_messages || [])); return out;
    }
    function requestList(active) {
      const wrap = h('div', {}), groups = new Map();
      m.reqs.forEach((r, k) => { if (!groups.has(r.req.module)) groups.set(r.req.module, []); groups.get(r.req.module).push([r, k]); });
      for (const [mod, items] of groups) {
        wrap.appendChild(h('div', { class: 'label', title: mod }, mod + ' (' + items.length + ')'));
        for (const [r, k] of items) {
          const [ok, near] = outcome(scoreFor(m, r));
          wrap.appendChild(h('button', { class: 'reqitem', type: 'button', 'aria-current': k === active ? 'true' : false, on: { click: () => select(r.req.id) } },
            h('span', { class: 'mk' }, mark(ok, near)), h('span', {}, r.req.label)));
        }
      }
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
