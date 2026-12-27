'use strict';
/* Prompt stream page (docs/contracts/prompttap-log.md): the prompttap logs as a stream of turns, one per request.
   It reads GET /api/tap and GET /api/tap/<id>?tail=<k> then ?after=<n>, and only ever appends. Everything in a log is untrusted:
   text goes in through h() as text nodes, and no class name or link is made from it. */
(function () {
  const B = window.Bench, { h, S } = B;
  const MAX_TURNS = 500, CUT_CHARS = 600, CUT_LINES = 12;
  const isN = (v) => typeof v === 'number' && isFinite(v);
  const isO = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
  const list = (v) => (Array.isArray(v) ? v : []);
  const str = (v) => (typeof v === 'string' ? v : v === null || v === undefined ? '' : JSON.stringify(v));

  // the text of a message content: a string, null or a list of parts; a part without text (an image) is named, not dumped
  function textOf(c) {
    if (!Array.isArray(c)) return str(c);
    return c.map((p) => (typeof p === 'string' ? p : isO(p) && typeof p.text === 'string' ? p.text : '[' + str(isO(p) ? p.type : p) + ']')).join('\n');
  }
  // tool calls as sent ({function: {name, arguments}}) or as logged from a reply ({name, arguments})
  const calls = (v) => list(v).filter(isO).map((c) => { const f = isO(c.function) ? c.function : c; return { name: str(f.name), args: str(f.arguments) }; });
  function hashOf(s) {
    let a = 0xdeadbeef, b = 0x41c6ce57;
    for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); }
    return (a >>> 0).toString(36) + '.' + (b >>> 0).toString(36) + '.' + s.length;
  }
  const argsKey = (s) => { try { return JSON.stringify(JSON.parse(s)); } catch (e) { return s; } };
  const replyKey = (content, toolCalls) => hashOf(JSON.stringify([textOf(content).trim(), calls(toolCalls).map((c) => [c.name, argsKey(c.args)])]));
  const isSystem = (m) => isO(m) && typeof m.hash === 'string' && m.content === undefined;

  const secs = (ms) => (ms >= 1000 ? (ms / 1000).toFixed(1) + ' s' : Math.round(ms) + ' ms');
  const clock = (t) => (isN(t) && t > 0 ? new Date(t * 1000).toLocaleTimeString() : '');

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
  const toolFold = (c) => fold('tool call: ' + c.name, clip(c.args));

  function message(m) {
    if (!isO(m)) return h('div', { class: 'tp-msg' }, clip(str(m)));
    const role = str(m.role), text = textOf(m.content), thought = str(m.reasoning_content || m.reasoning || '');
    const who = [role, str(m.name || ''), str(m.tool_call_id || '')].filter(Boolean).join('  ');
    return h('div', { class: 'tp-msg' + (role === 'user' ? ' tp-user' : '') }, h('div', { class: 'label' }, who),
      thought ? fold('reasoning', clip(thought)) : null, text ? clip(text) : null, calls(m.tool_calls).map(toolFold));
  }

  function view() {
    let files = [], filesSig = '', cur = '', gen = 0, busyGen = -1, listing = false, dead = false, follow = true, lastY = 0, log = null;

    const sel = h('select', { 'aria-label': 'Tap', on: { change: () => { S.tap = sel.value; B.saveHash(); open(sel.value); } } });
    const selS = h('select', { 'aria-label': 'Session', on: { change: () => filter() } });
    const selM = h('select', { 'aria-label': 'Model', on: { change: () => filter() } });
    const liveMark = h('span', { class: 'tp-live' }, 'LIVE');
    const followB = h('button', { class: 'k-chip', type: 'button', on: { click: () => { follow = true; drawFollow(); toBottom(); } } }, 'Follow');
    const note = h('div', { class: 'tp-note' }), older = h('div', { class: 'tp-dim' }), stream = h('div', { class: 'tp-stream' });
    const bar = h('div', { class: 'tp-bar' }, h('label', { class: 'tp-pick' }, 'Tap', sel), liveMark, h('label', { class: 'tp-pick' }, 'Session', selS), h('label', { class: 'tp-pick' }, 'Model', selM), h('span', { class: 'spacer' }), followB);
    const none = B.emptyState('No tap logs. Start one with', 'uv run --no-project python prompttap.py --upstream http://127.0.0.1:8080/v1');
    const root = h('div', { class: 'tp' }, h('h1', {}, 'Prompt stream'), note, none, bar, older, stream);
    none.hidden = bar.hidden = older.hidden = note.hidden = liveMark.hidden = true;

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
    function open(id) {
      cur = id; gen++; follow = true; drawFollow();
      log = { next: 0, turns: new Map(), shown: [], sessions: new Map(), blobs: new Map(), wanted: new Map(), seenS: new Set(), seenM: new Set(), dropped: 0, bad: 0, caughtUp: false, asked: false };
      stream.replaceChildren(); older.hidden = true; say('');
      resetOptions(selS, 'all sessions'); resetOptions(selM, 'all models');
      poll();
    }
    const visible = (t) => (!selS.value || t.session === selS.value) && (!selM.value || t.model === selM.value);
    function filter() { for (const t of log.shown) t.el.hidden = !visible(t); }

    // a system prompt or the tool definitions: one line, the text filled in when it is opened
    function blobFold(title, hash) {
      const body = h('div', {}), d = fold(title, body), L = log;
      const text = () => (L.blobs.has(hash) ? L.blobs.get(hash) : L.wanted.get(hash) ? 'loading...' : 'text not in the log');
      const fill = () => { if (body.firstChild) body.firstChild.textContent = text(); };
      want(hash, fill);
      d.addEventListener('toggle', () => {
        if (!d.open) return;
        want(hash, fill);       // again after a fetch that failed for another reason than 404
        if (!body.firstChild) body.append(h('div', { class: 'tp-text tp-blob' }));
        fill();
      });
      return d;
    }

    // a blob the reply did not carry (before the tail) is asked for once; null in `wanted` is a 404, not asked again
    function want(hash, fill) {
      const L = log;
      if (L.blobs.has(hash) || !/^[0-9a-f]{16}$/.test(hash)) return;
      let waiting = L.wanted.get(hash);
      if (waiting === null) return;
      if (waiting) { waiting.push(fill); return; }
      L.wanted.set(hash, waiting = [fill]);
      B.getJSON('/api/tap/' + encodeURIComponent(cur) + '/blob/' + hash).then((d) => {
        L.blobs.set(hash, str(d.text)); L.wanted.delete(hash);
        for (const f of waiting) f();
      }, (x) => {
        if (String(x && x.message).startsWith('HTTP 404 ')) L.wanted.set(hash, null); else L.wanted.delete(hash);
        for (const f of waiting) f();
      });
    }

    function request(e) {
      const session = typeof e.session === 'string' ? e.session : '', model = str(e.model || '');
      const head = h('span', { class: 'tp-state' }, 'waiting'), meta = h('div', { class: 'tp-meta' }), sent = h('div', {}), reply = h('div', { class: 'tp-reply' }), errors = h('div', {});
      const el = h('article', { class: 'panel tp-turn' }, h('div', { class: 'tp-head' }, h('span', { class: 'tp-id' }, '#' + str(e.id)), h('span', {}, clock(e.t)), h('span', { class: 'tp-model' }, model),
        session ? h('span', { class: 'tp-dim' }, 'session ' + session) : null, h('span', { class: 'spacer' }), head), meta, sent, reply, errors);
      const turn = { id: e.id, session, model, el, head, meta, reply, errors, replyKey: null, answered: false };

      let s = log.sessions.get(session);
      if (!s) { s = { hashes: [], last: null, system: '', tools: '' }; log.sessions.set(session, s); }
      const sys = isO(e.system) ? e.system : null, tools = isO(e.tools) ? e.tools : null;
      if (sys && str(sys.hash) !== s.system) {
        sent.append(blobFold((s.system ? 'system prompt changed' : 'system prompt') + '  ' + str(sys.hash) + '  ' + str(sys.chars) + ' characters', str(sys.hash)));
        s.system = str(sys.hash);
      }
      if (tools && str(tools.hash) !== s.tools) {
        sent.append(blobFold((s.tools ? 'tools changed' : 'tools') + '  ' + str(tools.hash) + '  ' + list(tools.names).length + ' tools', str(tools.hash)));
        s.tools = str(tools.hash);
      }
      if (Array.isArray(e.messages)) {
        // without a session there is no earlier request to compare with
        const msgs = e.messages, hashes = msgs.map((m) => (isSystem(m) ? 'system' : hashOf(JSON.stringify(m))));
        const before = session ? s.hashes : [];
        let same = 0; while (same < before.length && same < hashes.length && before[same] === hashes[same]) same++;
        if (same < before.length) sent.append(h('div', { class: 'tp-warn' }, 'history changed from message ' + (same + 1)));
        let echo = session && s.last ? s.last.replyKey : null;
        for (const m of msgs.slice(same)) {
          if (isSystem(m)) continue;
          if (echo && isO(m) && m.role === 'assistant' && replyKey(m.content, m.tool_calls) === echo) { echo = null; continue; }
          sent.append(message(m));
        }
        s.hashes = hashes; s.last = turn;
      } else if (!model) sent.append(h('div', { class: 'tp-dim' }, str(e.method) + ' ' + str(e.path)));

      log.turns.set(e.id, turn); log.shown.push(turn);
      addOption(selS, log.seenS, session); addOption(selM, log.seenM, model);
      el.hidden = !visible(turn);
      stream.append(el);
      while (log.shown.length > MAX_TURNS) {
        const old = log.shown.shift(); old.el.remove(); if (log.turns.get(old.id) === old) log.turns.delete(old.id); log.dropped++;
      }
    }

    function response(e, turn) {
      const u = isO(e.usage) ? e.usage : {}, tm = isO(e.timings) ? e.timings : {};
      const first = (...v) => v.find(isN);
      const tin = first(u.prompt_tokens, u.input_tokens, tm.prompt_n), tout = first(u.completion_tokens, u.output_tokens, tm.predicted_n);
      turn.answered = true; turn.replyKey = replyKey(e.content, e.tool_calls);
      turn.head.textContent = e.finish_reason ? 'finish: ' + str(e.finish_reason) : 'done';
      turn.meta.textContent = [tin === undefined ? '' : 'in ' + tin, tout === undefined ? '' : 'out ' + tout, isN(e.ttfb_ms) ? 'first byte ' + secs(e.ttfb_ms) : '', isN(e.ms) ? 'total ' + secs(e.ms) : ''].filter(Boolean).join('   ');
      if (e.status !== 200) turn.errors.append(h('div', { class: 'tp-err' }, 'status ' + str(e.status)));
      if (e.partial) turn.errors.append(h('div', { class: 'tp-err' }, 'partial: the reply was cut off'));
      if (e.error) turn.errors.append(h('div', { class: 'tp-err' }, clip(str(e.error))));
      const thought = str(e.reasoning || ''), text = textOf(e.content), made = calls(e.tool_calls);
      if (thought || text || made.length) turn.reply.append(h('div', { class: 'label' }, 'reply'), ...(thought ? [fold('reasoning', clip(thought))] : []), ...(text ? [clip(text)] : []), ...made.map(toolFold));
    }

    function apply(e) {
      if (!isO(e)) return;
      if (e.ev === 'blob') log.blobs.set(str(e.hash), str(e.text));
      else if (e.ev === 'request') request(e);
      else if (e.ev === 'bad_line') log.bad++;
      else if (e.ev === 'response' || e.ev === 'error') {
        const turn = log.turns.get(e.id); if (!turn) return;       // its request was dropped as too old
        if (e.ev === 'response') response(e, turn);
        else {
          turn.errors.append(h('div', { class: 'tp-err' }, 'error ' + str(e.kind) + ': ', clip(str(e.message))));
          if (!turn.answered) turn.head.textContent = 'error';
        }
      }
    }

    async function poll() {
      const g = gen, L = log;
      if (dead || !cur || busyGen === g) return;
      busyGen = g;
      try {
        let more = true, got = 0;
        while (more) {
          const d = await B.getJSON('/api/tap/' + encodeURIComponent(cur) + (L.asked ? '?after=' + L.next : '?tail=' + MAX_TURNS));
          if (dead || g !== gen) return;
          L.asked = true; if (isN(d.skipped)) L.dropped += d.skipped;
          for (const e of list(d.events)) { try { apply(e); } catch (x) { L.bad++; } got++; }
          more = !!d.more && isN(d.next) && d.next > L.next;
          if (isN(d.next)) L.next = d.next;
        }
        older.hidden = !L.dropped && !L.bad;
        older.textContent = [L.dropped ? L.dropped + ' older turns not shown' : '', L.bad ? L.bad + ' unreadable lines' : ''].filter(Boolean).join('   ');
        const f = fileOf(cur);
        if (follow && ((f && f.live) || (L.caughtUp && got))) toBottom();
        L.caughtUp = true; say('');
      } catch (e) {
        if (!dead && g === gen) say('Could not load the log: ' + String(e && e.message || e));
      } finally {
        if (busyGen === g) busyGen = -1;
      }
    }

    // --- the list of taps
    async function pollList() {
      if (dead || listing) return;
      listing = true;
      try {
        const d = await B.getJSON('/api/tap'); if (dead) return;
        files = list(d.files).filter(isO).sort((a, b) => Number(!!b.live) - Number(!!a.live));      // the server sends newest first
        none.hidden = files.length > 0; bar.hidden = !files.length;
        const sig = JSON.stringify(files.map((f) => [f.id, f.live, f.requests]));
        if (sig !== filesSig && document.activeElement !== sel) {      // an open list is not rebuilt under the pointer
          filesSig = sig;
          sel.replaceChildren(...files.map((f) => h('option', { value: str(f.id) }, [isN(f.start) ? new Date(f.start * 1000).toLocaleString() : '', str(f.name), f.requests === null ? '' : str(f.requests) + ' requests', f.live ? 'live' : ''].filter(Boolean).join('  '))));
        }
        if (!cur && files.length) open(fileOf(S.tap) ? S.tap : files[0].id);
        if (cur) sel.value = cur;
        const f = fileOf(cur); liveMark.hidden = !(f && f.live);
      } catch (e) {
        if (!dead) say('Could not load the list of taps: ' + String(e && e.message || e));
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
