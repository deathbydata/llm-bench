'use strict';
/* Prompt stream page (docs/contracts/prompt-stream.md; routes in prompttap-log.md): the gateway's and prompttap's logs as a
   stream of calls. It reads GET /api/tap and GET /api/tap/<id>?tail=<k> then ?after=<n>. Everything in a log is untrusted:
   text goes in through h() as text nodes, and no class name or link is made from it. */
(function () {
  const B = window.Bench, { h, S } = B;
  const MAX_TURNS = 500, CUT_CHARS = 600, CUT_LINES = 12, LIVE_S = 10, DEAD_S = 1860;     // DEAD_S: longer than any one call may be silent
  const isN = (v) => typeof v === 'number' && isFinite(v);
  const isO = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
  const list = (v) => (Array.isArray(v) ? v : []);
  const str = (v) => (typeof v === 'string' ? v : v === null || v === undefined ? '' : JSON.stringify(v));

  const secs = (ms) => (ms >= 1000 ? (ms / 1000).toFixed(1) + ' s' : Math.round(ms) + ' ms');
  const when = (t) => { const d = new Date(str(t)); return isNaN(d.getTime()) ? '' : d; };
  const argsText = (v) => (typeof v === 'string' ? v : str(v));
  const argsKey = (v) => { if (typeof v !== 'string') return str(v); try { return JSON.stringify(JSON.parse(v)); } catch (e) { return v; } };
  // what the client sends back of a reply: its text and tool calls (reasoning is often dropped)
  function echoKey(m) {
    const parts = list(isO(m) ? m.parts : null).filter(isO);
    return JSON.stringify([parts.filter((p) => p.type === 'text').map((p) => str(p.content)).join('\n').trim(),
      parts.filter((p) => p.type === 'tool_call').map((p) => [str(p.name), argsKey(p.arguments)])]);
  }

  // long text is cut, with a button that shows the rest
  function clip(text) {
    let cut = text.length > CUT_CHARS ? text.slice(0, CUT_CHARS) : text;
    const lines = cut.split('\n'); if (lines.length > CUT_LINES) cut = lines.slice(0, CUT_LINES).join('\n');
    const body = h('div', { class: 'tp-text', text: cut });
    if (cut === text) return body;
    let all = false;
    const more = 'show all (' + text.length + ' characters)';
    const b = h('button', { class: 'k-act', type: 'button', on: { click: () => { all = !all; body.textContent = all ? text : cut; b.textContent = all ? 'show less' : more; } } }, more);
    return h('div', {}, body, b);
  }
  const fold = (title, ...kids) => h('details', { class: 'tp-fold' }, h('summary', {}, title), ...kids);

  function part(p) {
    if (!isO(p)) return clip(str(p));
    if (p.type === 'text') return clip(str(p.content));
    if (p.type === 'reasoning') return fold('reasoning', clip(str(p.content)));
    if (p.type === 'tool_call') return fold('tool call: ' + str(p.name), clip(argsText(p.arguments)));
    if (p.type === 'tool_call_response') return h('div', {}, h('div', { class: 'tp-dim' }, 'tool response ' + str(p.id)), clip(argsText(p.response)));
    if (p.type === 'uri') return clip(str(p.uri));
    if (p.type === 'blob') return h('div', { class: 'tp-dim' }, 'media omitted, ' + str(p['lab.omitted_chars']) + ' chars');
    return h('div', { class: 'tp-dim' }, '[' + str(p.type === '_OTHER' ? p.type_original : p.type) + ']');
  }
  function message(m) {
    if (!isO(m)) return h('div', { class: 'tp-msg' }, clip(str(m)));
    const role = str(m.role);
    return h('div', { class: 'tp-msg' + (role === 'user' ? ' tp-user' : '') }, h('div', { class: 'label' }, role), list(m.parts).map(part));
  }
  // the body of a system or tools fold
  function defs(kind, value) {
    if (kind !== 'tools') return h('div', { class: 'tp-text tp-blob' }, list(value).map(part));
    return h('div', { class: 'tp-text tp-blob' }, list(value).map((t) => (isO(t)
      ? h('div', {}, str(t.name) + '  ' + str(t.description || ''), t.parameters === undefined ? null : h('div', { class: 'tp-dim' }, str(t.parameters))) : h('div', {}, str(t)))));
  }

  function view() {
    let files = [], filesSig = '', cur = '', gen = 0, busyGen = -1, listing = false, dead = false, follow = true, lastY = 0, log = null;

    const sel = h('select', { 'aria-label': 'Tap', on: { change: () => { S.tap = sel.value; B.saveHash(); open(sel.value); } } });
    const selA = h('select', { 'aria-label': 'Agent', on: { change: () => filter() } });
    const selM = h('select', { 'aria-label': 'Model', on: { change: () => filter() } });
    const liveMark = h('span', { class: 'tp-live' }, 'LIVE');
    const followB = h('button', { class: 'k-chip', type: 'button', on: { click: () => { follow = true; drawFollow(); toBottom(); } } }, 'Follow');
    const note = h('div', { class: 'tp-note' }), problem = h('div', { class: 'tp-warn' }), older = h('div', { class: 'tp-dim' }), stream = h('div', { class: 'tp-stream' });
    const olderB = h('button', { class: 'k-act', type: 'button', on: { click: () => open(cur, true) } }, 'load earlier calls');
    const bar = h('div', { class: 'tp-bar' }, h('label', { class: 'tp-pick' }, 'Log', sel), liveMark, h('label', { class: 'tp-pick' }, 'Agent', selA), h('label', { class: 'tp-pick' }, 'Model', selM), h('span', { class: 'spacer' }), followB);
    const none = B.emptyState('No prompt logs. Start one with', 'uv run --no-project python prompttap.py --upstream http://127.0.0.1:8080/v1');
    const root = h('div', { class: 'tp' }, h('h1', {}, 'Prompt stream'), note, problem, none, bar, older, stream);
    none.hidden = bar.hidden = older.hidden = note.hidden = problem.hidden = liveMark.hidden = true;

    const fileOf = (id) => files.find((f) => f.id === id) || null;
    const drawFollow = () => { followB.classList.toggle('k-on', follow); followB.setAttribute('aria-pressed', String(follow)); };
    const toBottom = () => window.scrollTo(0, document.documentElement.scrollHeight);
    function onScroll() {
      const y = window.scrollY, bottom = window.innerHeight + y >= document.documentElement.scrollHeight - 40;
      if (bottom) follow = true; else if (y < lastY) follow = false;
      lastY = y; drawFollow();
    }
    function say(text) { note.textContent = text; note.hidden = !text; }

    // --- the open log
    function resetOptions(select, all) { select.replaceChildren(h('option', { value: '' }, all)); }
    function addOption(select, seen, value) { if (value && !seen.has(value)) { seen.add(value); select.append(h('option', { value }, value)); } }
    // `whole`: from the first line, with every call kept
    function open(id, whole) {
      cur = id; gen++; follow = !whole; drawFollow();
      log = { next: 0, turns: new Map(), shown: [], agents: new Map(), blobs: new Map(), wanted: new Map(), seenA: new Set(), seenM: new Set(), dropped: 0, bad: 0, caughtUp: false, asked: false, whole: !!whole, dead: !!(fileOf(id) || {}).dead };
      stream.replaceChildren(); older.hidden = true; say('');
      resetOptions(selA, 'all agents'); resetOptions(selM, 'all models');
      poll();
    }
    const visible = (t) => (!selA.value || t.agent === selA.value) && (!selM.value || t.model === selM.value);
    function filter() { for (const t of log.shown) t.el.hidden = !visible(t); }

    // system instructions or tool definitions: one line, filled in when it is opened
    function blobFold(title, kind, hash) {
      const body = h('div', {}), d = fold(title, body), L = log;
      const fill = () => {
        if (!d.open) return;
        if (L.blobs.has(hash)) body.replaceChildren(defs(kind, L.blobs.get(hash)));
        else body.replaceChildren(h('div', { class: 'tp-text tp-blob' }, L.wanted.get(hash) ? 'loading...' : 'text not in the log'));
      };
      d.addEventListener('toggle', () => { if (d.open) { want(hash, fill); fill(); } });
      return d;
    }

    // a definition the records did not carry (before the tail) is asked for once; null in `wanted` is a 404, not asked again
    function want(hash, fill) {
      const L = log;
      if (L.blobs.has(hash) || !/^[0-9a-f]{16}$/.test(hash)) return;
      let waiting = L.wanted.get(hash);
      if (waiting === null) return;
      if (waiting) { if (!waiting.includes(fill)) waiting.push(fill); return; }
      L.wanted.set(hash, waiting = [fill]);
      B.getJSON('/api/tap/' + encodeURIComponent(cur) + '/blob/' + hash).then((d) => {
        L.blobs.set(hash, d.value); L.wanted.delete(hash);
        for (const f of waiting) f();
      }, (x) => {
        if (String(x && x.message).startsWith('HTTP 404 ')) L.wanted.set(hash, null); else L.wanted.delete(hash);
        for (const f of waiting) f();
      });
    }

    // a call's card, empty: fillSent and draw fill it from the call's latest line
    function newTurn(r) {
      const head = h('div', { class: 'tp-head' }), meta = h('div', { class: 'tp-meta' }), sent = h('div', {}), reply = h('div', { class: 'tp-reply' }), errors = h('div', {});
      const el = h('article', { class: 'panel tp-turn' }, head, meta, sent, reply, errors);
      return { span: r.span_id, el, head, meta, sent, reply, errors };
    }

    // what a later line can change of the sent part
    const sentKey = (a) => JSON.stringify(['gen_ai.conversation.id', 'gen_ai.request.model', 'lab.messages.base', 'gen_ai.input.messages', 'lab.system.hash', 'lab.tools.hash'].map((k) => a[k]));

    // what this call added to its agent's conversation; `before` is the agent's state ahead of this call, when it is filled again
    function fillSent(turn, a, before) {
      const sent = turn.sent;
      turn.agent = str(a['gen_ai.conversation.id']); turn.model = str(a['gen_ai.request.model']); turn.key = sentKey(a);
      let s = log.agents.get(turn.agent);
      if (!s) { s = { known: 0, gap: false, system: '', tools: '', reply: null }; log.agents.set(turn.agent, s); }
      if (before) Object.assign(s, before);
      turn.before = { ...s }; turn.state = s;
      sent.replaceChildren();

      for (const [kind, label, key] of [['system', 'system prompt', 'gen_ai.system_instructions'], ['tools', 'tools', 'gen_ai.tool.definitions']]) {
        const hash = str(a['lab.' + kind + '.hash']);
        if (!hash || hash === s[kind]) continue;
        sent.append(blobFold(label + (s[kind] ? ' changed' : '') + '  ' + hash + (Array.isArray(a[key]) ? '  ' + a[key].length + (kind === 'tools' ? ' tools' : ' parts') : ''), kind, hash));
        s[kind] = hash;
      }
      if (!Array.isArray(a['gen_ai.input.messages'])) return;      // not a chat call, or its request could not be recorded
      const base = isN(a['lab.messages.base']) ? a['lab.messages.base'] : 0;
      let fresh = a['gen_ai.input.messages'];
      if (!base) s.gap = false; else if (base > s.known) s.gap = true;
      if (s.gap) sent.append(h('div', { class: 'tp-warn' }, 'earlier messages not loaded'));
      s.known = base + fresh.length;
      if (s.reply && fresh.length && isO(fresh[0]) && fresh[0].role === 'assistant' && echoKey(fresh[0]) === s.reply) fresh = fresh.slice(1);
      sent.append(...fresh.map(message));
    }

    // a later line brought other content (a bare start line's end line): fill this card again, and the agent's later cards after it
    function refill(turn) {
      const agent = str(turn.a['gen_ai.conversation.id']);
      const later = log.shown.slice(log.shown.indexOf(turn) + 1).filter((t) => t.agent === agent);
      let before = agent === turn.agent ? turn.before : later.length ? later[0].before : null;
      for (const t of [turn, ...later]) {
        const open = [...t.el.querySelectorAll('details')].map((d) => d.open);
        fillSent(t, t.a, before); draw(t, t.r, t.a); before = null;
        t.el.querySelectorAll('details').forEach((d, i) => { if (open[i]) d.open = true; });
      }
      addOption(selA, log.seenA, turn.agent); addOption(selM, log.seenM, turn.model);
      turn.el.hidden = !visible(turn);
    }

    // the call as its latest line says: a start line is replaced in place by the end line
    function draw(turn, r, a) {
      const running = r.status === 'started', failed = r.status === 'error';
      const got = str(a['gen_ai.response.model']), finish = list(a['gen_ai.response.finish_reasons']).map(str).join(', ');
      const d = when(r.start_time);
      turn.redraw = running ? () => draw(turn, r, a) : null;
      const badge = (text, warn) => h('span', { class: warn ? 'badge warn' : 'badge' }, text);
      turn.head.replaceChildren(h('span', {}, d ? d.toLocaleTimeString() : ''), h('span', { class: 'tp-model' }, (turn.model || str(a['gen_ai.operation.name'])) + (got && got !== turn.model ? ' -> ' + got : '')),
        ...[turn.agent ? h('span', { class: 'tp-dim' }, 'agent ' + turn.agent) : null, running ? badge(log.dead ? 'unfinished' : 'running') : null, failed ? badge('error', true) : null, a['lab.messages.rewritten'] ? badge('rewritten') : null, a['lab.partial'] ? badge('partial', true) : null].filter(Boolean),
        h('span', { class: 'spacer' }), h('span', { class: 'tp-state' }, running ? (log.dead ? 'no end line' : 'waiting') : finish ? 'finish: ' + finish : failed ? 'error' : 'done'));
      const n = (label, v) => (isN(v) ? label + ' ' + v : ''), t = (label, v) => (isN(v) ? label + ' ' + secs(v) : ''), w = (label, v) => (v ? label + ' ' + str(v) : '');
      turn.meta.textContent = [w('lane', a['lab.lane']), w('caller', a['lab.caller']), w('route', a['lab.route']), n('in', a['gen_ai.usage.input_tokens']), n('out', a['gen_ai.usage.output_tokens']),
        n('cached', a['gen_ai.usage.cache_read.input_tokens']), t('total', a['lab.duration_ms']), t('first token', a['lab.ttft_ms'])].filter(Boolean).join('   ');
      turn.errors.replaceChildren(...(r.error_message ? [h('div', { class: 'tp-err' }, clip(str(r.error_message)))] : []));
      const out = list(a['gen_ai.output.messages']).filter(isO);
      turn.reply.replaceChildren(...(out.length ? [h('div', { class: 'label' }, 'reply'), ...out.flatMap((m) => list(m.parts).map(part))] : []));
      if (out.length) turn.state.reply = echoKey(out[out.length - 1]);
    }

    function apply(r) {
      if (!isO(r) || typeof r.span_id !== 'string') return;
      const a = isO(r.attributes) ? r.attributes : {};
      for (const [kind, key] of [['system', 'gen_ai.system_instructions'], ['tools', 'gen_ai.tool.definitions']]) {
        if (a[key] !== undefined) log.blobs.set(str(a['lab.' + kind + '.hash']), a[key]);
      }
      let turn = log.turns.get(r.span_id);
      if (turn === null) return;      // the end of a call already dropped from the page
      if (turn) {
        turn.r = r; turn.a = a;
        if (sentKey(a) === turn.key) draw(turn, r, a); else refill(turn);
        return;
      }
      turn = newTurn(r);
      turn.r = r; turn.a = a;
      fillSent(turn, a, null);
      draw(turn, r, a);
      log.turns.set(turn.span, turn); log.shown.push(turn);
      addOption(selA, log.seenA, turn.agent); addOption(selM, log.seenM, turn.model);
      turn.el.hidden = !visible(turn);
      stream.append(turn.el);
      while (!log.whole && log.shown.length > MAX_TURNS) {
        const old = log.shown.shift(); old.el.remove(); log.turns.set(old.span, null); log.dropped++;
      }
    }

    async function poll() {
      const g = gen, L = log;
      if (dead || !cur || busyGen === g) return;
      busyGen = g;
      try {
        let more = true, got = 0;
        while (more) {
          const d = await B.getJSON('/api/tap/' + encodeURIComponent(cur) + (L.asked ? '?after=' + L.next : L.whole ? '?after=0' : '?tail=' + MAX_TURNS));
          if (dead || g !== gen) return;
          if (d.old) {      // asked again later: a converted log is read from the start
            stream.replaceChildren(h('div', { class: 'tp-warn' }, 'This log is in the retired format. Convert it with devtools/tapconvert.py.'));
            older.hidden = true; L.old = true; say(''); return;
          }
          if (L.old) { L.old = false; stream.replaceChildren(); }
          L.asked = true; if (isN(d.skipped)) L.dropped += d.skipped;
          if (isN(d.bad)) L.bad += d.bad;
          for (const r of list(d.records)) { try { apply(r); } catch (x) { L.bad++; } got++; }
          more = !!d.more && isN(d.next) && d.next > L.next;
          if (isN(d.next)) L.next = d.next;
        }
        older.hidden = !L.dropped && !L.bad;
        older.replaceChildren([L.dropped ? L.dropped + ' older calls not shown' : '', L.bad ? L.bad + ' unreadable lines' : ''].filter(Boolean).join('   '), ...(L.dropped ? [' ', olderB] : []));
        const f = fileOf(cur);
        if (follow && ((f && f.live) || (L.caughtUp && got))) toBottom();
        L.caughtUp = true; say('');
      } catch (e) {
        if (!dead && g === gen) say('Could not load the log: ' + String(e && e.message || e));
      } finally {
        if (busyGen === g) busyGen = -1;
      }
    }

    // --- the list of logs
    function optionText(f) {
      const d = isN(f.mtime) ? new Date(f.mtime * 1000).toLocaleString() : '';
      return [d, str(f.name), '[' + str(f.source) + ']', str(f.calls) + ' calls', str(f.agents) + ' agents', f.old ? 'retired format' : '', f.running ? str(f.running) + (f.dead ? ' unfinished' : ' running') : '', f.live ? 'live' : ''].filter(Boolean).join('  ');
    }
    async function pollList() {
      if (dead || listing) return;
      listing = true;
      try {
        const d = await B.getJSON('/api/tap'); if (dead) return;
        files = list(d.files).filter(isO).map((f) => Object.assign({}, f, { live: isN(f.mtime) && isN(d.now) && d.now - f.mtime < LIVE_S, dead: isN(f.mtime) && isN(d.now) && d.now - f.mtime > DEAD_S })).sort((a, b) => Number(b.live) - Number(a.live));      // the server sends newest first
        const trouble = 'problem' in d ? str(d.problem) : '';
        problem.textContent = trouble; problem.hidden = !trouble;
        none.hidden = files.length > 0; bar.hidden = !files.length;
        const sig = JSON.stringify(files.map((f) => [f.id, f.live, f.dead, f.calls, f.agents, f.running, f.old]));
        if (sig !== filesSig && document.activeElement !== sel) {      // an open list is not rebuilt under the pointer
          filesSig = sig;
          sel.replaceChildren(...files.map((f) => h('option', { value: str(f.id) }, optionText(f))));
        }
        if (!cur && files.length) open(fileOf(S.tap) ? S.tap : files[0].id);
        if (cur) sel.value = cur;
        const f = fileOf(cur); liveMark.hidden = !(f && f.live);
        if (f && log.dead !== f.dead) { log.dead = f.dead; for (const t of log.shown) if (t.redraw) t.redraw(); }
      } catch (e) {
        if (!dead) say('Could not load the list of logs: ' + String(e && e.message || e));
      } finally {
        listing = false;
      }
    }

    function tick() { if (!document.hidden) { pollList(); poll(); } }
    const timer = setInterval(tick, 2000);
    window.addEventListener('scroll', onScroll, { passive: true });
    B.onLeave(() => { dead = true; clearInterval(timer); window.removeEventListener('scroll', onScroll); });
    drawFollow(); pollList();
    return root;
  }
  B.register({ id: 'tap', order: 1.7, group: 'OBSERVE', code: 'PS', label: 'Prompt stream', view, live: true });
})();
