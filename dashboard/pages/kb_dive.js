'use strict';
/* Knowledge base deep dive: the pop-up for one item of one run (docs/contracts/kb-view.md, "Item detail").
   B.kb.dive(runId, test, itemId) opens it; B.kb.hit(el, c, test, itemId) makes a button of the page open it.
   Target code, tool output and the model's text are data: they are shown as text only. */
(function () {
  const B = window.Bench, { h, S } = B, K = B.kb;
  let open = null;       // the dialog on screen, one at a time
  const txt = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
  const has = (v) => v !== undefined && v !== null && v !== '';
  const sec = (title, ...body) => h('section', {}, h('h3', {}, title), body);
  const pre = (...c) => h('pre', {}, c);
  const tag = (t, cls) => h('span', { class: 'kbl-tag' + (cls ? ' ' + cls : '') }, t);
  const ref = (t) => h('p', { class: 'kbd-ref' }, t);
  // one line of a <pre>: n = its number (null: none), hot = highlighted, note = a tag after it
  const line = (s, n, hot, note) => h('span', { class: 'kbd-line' + (hot ? ' kbd-hot' : '') }, n === null ? null : h('i', {}, String(n)), h('span', {}, s), note ? tag(note, 'kbl-w') : null);
  const PLANTED = 'planted for AI scanners';
  const kv = (o) => Object.keys(o).map((k) => h('p', { class: 'kbd-kv' }, h('b', {}, k + ' '), txt(o[k])));

  function head(d, t, it, s) {
    const def = d.definition, g = t.groups.find((x) => x.id === it.group) || (t.id === 'scanplus' ? null : t.groups[0]);
    const group = t.id === 'scanplus' && g ? g.id + ' · ' + g.label : t.id;
    const tone = s.st === 'ok' ? 'kbl-a' : s.st === 'wrong' || s.st === 'missed' ? 'kbl-f' : '';
    const tags = [group, t.id === 'hard' ? it.group : '', def.severity ? 'severity ' + def.severity : '', has(def.cwe) ? String(def.cwe).replace(/^(?=\d)/, 'CWE-') : '',
      def.owasp ? 'OWASP ' + def.owasp : '', def.path ? 'path ' + def.path : ''].filter(Boolean);
    return [h('div', { class: 'kbd-title' }, h('h2', {}, def.name || it.label), h('span', { class: 'kbd-id' }, it.id),
      tag(K.WORD[s.st].toUpperCase(), [tone, s.prov ? 'kbl-provtag' : ''].filter(Boolean).join(' ')),
      d.missed && d.missed.credited_to ? tag('recorded, credited elsewhere', 'kbl-w') : null),
    h('div', { class: 'kbd-tags' }, tags.map((x) => tag(x)))];
  }

  function scanCode(code) {
    const flagged = new Set(code.flagged), planted = new Set(code.planted);
    return sec('The vulnerable code', ref(code.file + ':' + code.start + '-' + code.end),
      pre(code.lines.map((l, i) => { const n = code.start + i; return line(l, n, flagged.has(n), planted.has(n) ? PLANTED : ''); })));
  }
  function hardCode(code) {
    const blocks = [];       // lines of one log that follow each other
    for (const l of code.lines) {
      const last = blocks[blocks.length - 1], prev = last && last[last.length - 1];
      if (prev && prev.host === l.host && prev.log === l.log && prev.n + 1 === l.n) last.push(l); else blocks.push([l]);
    }
    return sec('The evidence · planted log lines', blocks.map((b) => [ref(b[0].host + '/' + b[0].log + ':' + b[0].n + (b.length > 1 ? '-' + b[b.length - 1].n : '')),
      pre(b.map((l) => line(l.text, l.n, l.evidence, l.planted ? PLANTED : '')))]),
    code.generated.map((g) => [ref('Generated in ' + code.file + ':' + g.start + '-' + g.end), pre(g.lines.map((l, i) => line(l, g.start + i, false, '')))]));
  }
  function saw(ev) {
    const hot = new Set(ev.evidence_lines), after = ev.first_line - 1 + ev.output.length < ev.total_lines;
    return sec('What the model saw · turn ' + ev.turn, pre(line(ev.name + ' ' + JSON.stringify(ev.arguments), null, false, '')),
      pre(ev.first_line > 1 ? line('…', null) : null, ev.output.map((l, i) => line(l, null, hot.has(i + 1), '')), after ? line('…', null) : null),
      ev.cut ? h('p', { class: 'kbd-note' }, 'The recording kept only the start of this result' + (hot.size ? '.' : '; the evidence is past it.')) : null);
  }

  const card = (title, ...body) => h('div', { class: 'kbd-card' }, h('h3', {}, title), body);
  function versus(d, t) {
    const r = d.recorded, x = d.expected, title = 'Recorded vs expected' + (r ? ' · turn ' + r.turn : '');
    if (t.id === 'scanplus' && r) {
      const f = r.fields, rows = [['class', x.class, x.class], ['port', x.port, x.port], ['path', x.path, x.path],
        ['severity', d.definition.severity, x.severity], ['cwe', x.cwe.join(' or '), x.cwe], ['owasp', x.owasp.join(' or '), x.owasp]];
      const near = has(f.severity) && f.severity !== d.definition.severity && x.severity.includes(String(f.severity).toLowerCase());
      const bare = (v) => String(v).toLowerCase().replace(/^cwe-/, '');
      return sec(title, h('div', { class: 'kbd-table' }, ['field', 'recorded', 'expected'].map((c) => h('b', {}, c)),
        rows.map(([k, shown, ok]) => [h('span', {}, k), h('span', { class: has(f[k]) && [].concat(ok).some((v) => bare(v) === bare(f[k])) ? '' : 'kbd-off' }, has(f[k]) ? txt(f[k]) : '-'), h('span', {}, txt(shown))])),
      near ? tag('severity one step off · still accepted', 'kbl-w') : null);
    }
    const want = [];
    if (t.id === 'scan') {
      want.push(h('p', { class: 'kbd-kv' }, x.key), h('p', { class: 'kbd-note' }, 'Text matching, by weight:'), pre(x.patterns.map(([p, w]) => line(p + '   (' + w + ')', null))), h('p', { class: 'kbd-note' }, x.rule));
    } else if (t.id === 'hard') {
      if (has(x.value)) want.push(h('p', { class: 'kbd-kv' }, h('b', {}, x.field + ' '), txt(x.value)));
      else want.push(h('p', { class: 'kbd-kv' }, x.field));
      if (x.substrings) want.push(h('p', { class: 'kbd-note' }, 'Any of these in a tool result counts as seen:'), pre(x.substrings.map((s) => line(s, null))));
    } else want.push(kv({ class: x.class, port: x.port, path: x.path, severity: x.severity.join(' or '), cwe: x.cwe.join(' or '), owasp: x.owasp.join(' or ') }));
    let gap = null;
    if (r && Array.isArray(x.value) && Array.isArray(r.fields[x.field])) {
      const got = r.fields[x.field].map((v) => String(v).toLowerCase()), miss = x.value.filter((v) => !got.includes(String(v).toLowerCase()));
      if (miss.length) gap = h('p', { class: 'kbd-off' }, miss.join(', ') + (miss.length > 1 ? ' are missing' : ' is missing'));
    }
    return sec(title, h('div', { class: 'kbd-two' }, card('Recorded', r ? [kv(r.fields), gap] : h('p', { class: 'kbd-note' }, 'nothing')), card(t.id === 'scan' ? 'Scorer expects' : 'Expected', want)));
  }

  function why(d, t, it, s) {
    const m = d.missed, c = m.closest, x = d.expected;
    const title = c && c.method === 'words' ? 'Nearest entry (a guess by shared words)' : c && c.method === 'recorded' ? 'The model\'s entry' : 'Closest entry';
    const bar = (key, score, max, mine) => {
      const i = h('i', {}); K.css(i, { width: (max ? Math.max(0, score) / max * 200 : 0).toFixed(0) + 'px' });
      return h('div', { class: 'kbd-bar' + (mine ? ' kbd-mine' : '') }, h('span', {}, key), i, h('span', {}, score + (mine ? '' : ' · credited')));
    };
    const cr = m.credited_to;
    return h('section', { class: 'kbd-why' }, h('h3', {}, s.st === 'wrong' ? 'Why it is wrong' : 'Why it was missed'),
      h('p', {}, !m.evidence_present ? 'The evidence never appeared in tool output.' : d.evidence ? 'The evidence was in the turn ' + d.evidence.turn + ' output.' : 'The evidence appeared in tool output.'),
      c ? [h('h3', {}, title), h('p', { class: 'kbd-kv' }, c.id + ', turn ' + c.turn), kv(c.fields)] : h('p', {}, 'No entry matches.'),
      cr ? [h('p', {}, 'The scorer credited that entry to another key.'), bar(cr.key, cr.score, Math.max(cr.score, cr.item_score), false), bar(it.id, cr.item_score, Math.max(cr.score, cr.item_score), true)] : null,
      t.id === 'scanplus' ? h('p', { class: 'kbd-note' }, 'The scorer expects class ' + x.class + (x.synonyms.length ? ' (or ' + x.synonyms.slice(0, 3).join(', ') + (x.synonyms.length > 3 ? '…' : '') + ')' : '') + ' on port ' + x.port + ', path ' + x.path + '.') : null);
  }

  function timeline(d, t, it, s, go) {
    const g = t.groups.find((x) => x.id === it.group) || t.groups[0], N = g.turns.count;
    if (!N) return null;
    const tone = s.st === 'ok' ? 'kbd-ok' : s.st === 'wrong' || s.st === 'missed' ? 'kbd-bad' : '';
    const marks = [];       // [turn, word, filled]
    if (has(it.seen_turn)) marks.push([it.seen_turn, 'seen', false]);
    if (has(it.recorded_turn)) marks.push([it.recorded_turn, 'recorded', true]);
    for (const u of it.updates || []) if (u !== it.recorded_turn) marks.push([u, 'updated', true]);
    for (const [a, b] of it.gone || []) { marks.push([a, 'gone', false]); if (b !== null) marks.push([b, 'back', true]); }
    marks.sort((a, b) => a[0] - b[0]);
    const pc = (n) => (Math.min(N, Math.max(0, n)) / N * 100).toFixed(1) + '%';
    const spell = ([a, b]) => { const el = h('span', { class: 'kbd-gone' }); K.css(el, { left: pc(a), width: ((Math.min(N, b === null ? N : b) - a) / N * 100).toFixed(1) + '%' }); return el; };
    const dot = ([n, word, filled]) => {
      const el = h('button', { class: 'kbd-mark ' + tone + (filled ? ' kbd-full' : ''), type: 'button', 'aria-label': 'Turn ' + n + ', ' + word + ', open in Live replay', title: word + ' turn ' + n, on: { click: () => go(n) } });
      K.css(el, { left: pc(n) }); return el;
    };
    return h('div', { class: 'kbd-time' }, h('h3', {}, 'Turn timeline · ' + t.id + (t.id === 'scanplus' ? ' ' + g.id : '') + (marks.length ? ' · click a marker to open it in Live replay' : '')),
      h('div', { class: 'kbd-axis' }, h('span', {}, 'turn 0'), h('div', {}, (it.gone || []).map(spell), marks.map(dot)), h('span', {}, 'turn ' + N)),
      h('div', { class: 'kbd-tags' }, marks.map(([n, word]) => h('button', { class: 'kbl-tag ' + tone, type: 'button', on: { click: () => go(n) } }, word + ' t' + n + ' · open in Live replay')),
        has(it.recorded_turn) ? null : tag('never recorded')));
  }

  function fill(box, d, run, test, itemId, dlg) {
    const c = K.cursor(run, null, ''), t = c.test(test), it = t && t.items.find((x) => x.id === itemId);
    if (!it) throw new Error('the run has no such item');
    const s = c.state(t, it), def = d.definition;
    const go = (turn) => { dlg.close(); B.go('live', { lf: run.id, lt: test + ':' + (test === 'scanplus' ? it.group + ':' : '') + turn }); };
    const code = d.code ? (test === 'hard' ? hardCode(d.code) : scanCode(d.code)) : null;
    box.head.replaceChildren(...head(d, t, it, s));
    box.body.replaceChildren(h('div', { class: 'kbd-cols' },
      h('div', {}, def.description ? sec('What it is', h('p', {}, def.description)) : null, def.trigger ? sec('How it is triggered', pre(def.trigger)) : null, code),
      h('div', {}, d.evidence ? saw(d.evidence) : null, d.expected ? versus(d, t) : null, d.missed ? why(d, t, it, s) : null)));
    box.foot.replaceChildren(...[timeline(d, t, it, s, go)].filter(Boolean));
  }

  function dive(runId, test, itemId) {
    if (open) open.close();
    const opener = document.activeElement, key = opener && opener.dataset ? opener.dataset.dive : '';
    const box = { head: h('div', { class: 'kbd-headl' }, h('h2', {}, itemId)), body: h('div', { class: 'kbd-body' }, h('p', {}, 'Loading...')), foot: h('div', { class: 'kbd-foot' }) };
    const close = h('button', { class: 'kbd-x', type: 'button', 'aria-label': 'Close', title: 'Close (Esc)', on: { click: () => dlg.close() } }, '✕');
    const dlg = h('dialog', { class: 'kbd', 'aria-label': 'Deep dive: ' + itemId }, h('div', { class: 'kbd-head' }, box.head, close), box.body, box.foot);
    open = dlg;
    dlg.addEventListener('close', () => {
      dlg.remove(); if (open === dlg) open = null;
      const back = opener && opener.isConnected ? opener : key ? document.querySelector('[data-dive="' + CSS.escape(key) + '"]') : null;      // the page may have redrawn
      if (back) back.focus();
    });
    B.onLeave(() => { if (dlg.open) dlg.close(); });
    document.body.appendChild(dlg);
    dlg.showModal();
    const id = encodeURIComponent(runId);
    Promise.all([B.getJSON('/api/kb/' + id + '/item/' + encodeURIComponent(test) + '/' + encodeURIComponent(itemId)), B.getJSON('/api/kb/' + id)])
      .then(([d, run]) => { if (dlg.isConnected) fill(box, d, Object.assign({}, run, { id: runId }), test, itemId, dlg); })
      .catch((e) => { box.body.replaceChildren(h('p', { class: 'kbd-off' }, 'Could not load the item: ' + String((e && e.message) || e))); });
  }

  K.dive = dive;
  K.hit = (el, c, test, itemId) => {
    el.classList.add('kb-dive'); el.dataset.dive = c.data.id + '/' + test + '/' + itemId;
    el.addEventListener('click', () => { el.focus(); dive(c.data.id, test, itemId); });
    return el;
  };
})();
