'use strict';
/* Launch page: type a request (or a raw command), review the llmbench command, run it, tail it, reuse past calls.
   The DOM is built once; polls only update the nodes that changed, so the input, the command field, focus and scroll survive. */
(function (B) {
  const { h, fmtTime, go, onLeave } = B;
  const HIDDEN = new Set(['--viz', '--color', '--config']);       // flags the server adds itself
  const FLAGLESS = new Set(['--no-keys']);

  const { ctl } = B, { cmdArgs, toCmd } = ctl;
  function cleanArgv(argv) {
    const out = [];
    for (let i = 0; i < argv.length; i++) {
      if (HIDDEN.has(argv[i])) { i++; continue; }
      if (FLAGLESS.has(argv[i])) continue;
      out.push(argv[i]);
    }
    return out;
  }
  const dur = (s) => (typeof s === 'number' ? Math.floor(s / 60) + ':' + String(Math.round(s % 60)).padStart(2, '0') : '-');

  function view() {
    let info = null, calls = [], cur = '', off = 0, timer = null, busy = false, sig = '', msig = '', trans = 0;
    const box = h('input', { type: 'text', class: 'wide', placeholder: 'e.g. run the hard test on qwen at 64k, skip what is already run   (or paste a command)', 'aria-label': 'request' });
    const cmd = h('input', { type: 'text', class: 'wide mono', 'aria-label': 'llmbench command (editable)' });
    const skipBox = h('input', { type: 'checkbox', id: 'skipdone' });
    const understood = h('div', { class: 'chips' }), ignored = h('div', { class: 'note' }), notes = h('div', { class: 'note' });
    const msg = h('div', { class: 'note' }), reason = h('span', { class: 'meta' });
    const run = h('button', { class: 'btn primary', type: 'button', disabled: true }, 'Run');
    const stop = h('button', { class: 'btn', type: 'button' }, 'Stop');
    const modelChips = h('div', { class: 'chips' }), testChips = h('div', { class: 'chips' });
    const con = h('pre', { class: 'console', 'aria-label': 'console output', tabindex: '0' });
    const conTitle = h('span', { class: 'label' }, 'console');
    const filter = h('input', { type: 'text', placeholder: 'filter history', 'aria-label': 'filter history' });
    const hist = h('div', { class: 'hist' });

    const api = ctl.api;
    function setRerun(args, never) {
      const a = args.slice(), i = a.indexOf('--rerun');
      if (i >= 0) a.splice(i, 2);
      if (never) a.push('--rerun', 'never');
      return a;
    }
    function applyTranslation(t) {
      let args = t.args;
      if (skipBox.checked) args = setRerun(args, true);
      cmd.value = toCmd(args);
      understood.replaceChildren(...t.understood.map((u) => h('span', { class: 'tag' }, u)));
      ignored.textContent = t.ignored.length ? 'ignored words: ' + t.ignored.join(' ') : '';
      notes.textContent = t.notes.join('  |  ');
      refreshButtons();
    }
    let deb = 0;
    function translateSoon() {
      clearTimeout(deb);
      deb = setTimeout(async () => {
        const my = ++trans, text = box.value;
        if (!text.trim()) { applyTranslation({ args: [], understood: [], ignored: [], notes: [] }); return; }
        try { const r = await api('/api/control/translate', { text }); if (my === trans && r.ok) applyTranslation(r.j); else if (!r.ok) msg.textContent = r.j.error || ('HTTP ' + r.status); } catch (e) { msg.textContent = String(e); }
      }, 300);
    }
    onLeave(() => clearTimeout(deb));
    box.addEventListener('input', translateSoon);
    cmd.addEventListener('input', refreshButtons);
    skipBox.addEventListener('change', () => { cmd.value = toCmd(setRerun(cmdArgs(cmd.value), skipBox.checked)); refreshButtons(); });
    function addWord(w) { box.value = (box.value.trim() + ' ' + w).trim() + ' '; box.focus(); translateSoon(); }
    function chip(name, title) { return h('button', { class: 'chipbtn', type: 'button', title, on: { click: () => addWord(name) } }, name); }

    const why = () => ctl.why(info, !cmdArgs(cmd.value).length && !box.value.trim() ? 'type a request first' : '');
    function refreshButtons() {
      const w = why(); run.disabled = !!w; reason.textContent = w;
      stop.disabled = !(info && info.control && info.active);
      stop.style.display = info && info.active ? '' : 'none';
    }
    async function launch(args, text) {
      msg.textContent = '';
      const r = await api('/api/control/launch', { args, text: text || null });
      if (!r.ok) { msg.textContent = (r.j.error || 'HTTP ' + r.status); return; }
      cur = r.j.id; off = 0; con.textContent = ''; conTitle.textContent = 'console  ' + cur;
      msg.textContent = 'started ' + cur; tick();
    }
    run.addEventListener('click', () => launch(cmdArgs(cmd.value), box.value.trim() || null));
    stop.addEventListener('click', async () => { const r = await api('/api/control/stop', {}); msg.textContent = r.j.message || r.j.error || ''; });
    filter.addEventListener('input', () => { sig = ''; paintHistory(); });

    function paintHistory() {
      const q = filter.value.toLowerCase();
      const rows = calls.map((c) => {
        const args = cleanArgv(c.start.argv || []), text = c.start.text || '';
        return { c, args, text, line: toCmd(args) };
      }).filter((r) => !q || (r.text + ' ' + r.line + ' ' + r.c.status + ' ' + r.c.start.source).toLowerCase().includes(q));
      const s = q + '|' + rows.map((r) => r.c.id + r.c.status).join(',');
      if (s === sig) return; sig = s;
      hist.replaceChildren(...(rows.length ? rows.map((r) => h('div', { class: 'histrow' },
        h('div', { class: 'hmeta' }, fmtTime(new Date(r.c.start.t * 1000).toISOString().slice(0, 19)) + ' UTC', h('span', { class: 'badge ' + (r.c.status === 'ok' ? 'ok' : r.c.status === 'running' ? 'live' : r.c.status === 'error' ? 'err' : 'cancelled') }, r.c.status.toUpperCase()),
          h('span', { class: 'badge' }, r.c.start.source || 'cli'), dur(r.c.end && r.c.end.seconds)),
        r.text ? h('div', {}, r.text) : null, h('code', {}, r.line),
        h('div', {}, h('button', { class: 'link', type: 'button', on: { click: () => { box.value = r.text; cmd.value = r.line; skipBox.checked = r.args.join(' ').includes('--rerun never'); understood.replaceChildren(); ignored.textContent = ''; notes.textContent = ''; refreshButtons(); box.focus(); } } }, 'load'), ' ',
          h('button', { class: 'link', type: 'button', on: { click: () => launch(r.args, r.text) } }, 'run again'), ' ',
          r.c.has_output ? h('button', { class: 'link', type: 'button', on: { click: () => { cur = r.c.id; off = 0; con.textContent = ''; conTitle.textContent = 'console  ' + cur; tick(); } } }, 'console') : null)))
        : [h('div', { class: 'dim' }, 'no calls yet')]));
    }

    async function tick() {
      if (busy) return; busy = true;
      try {
        const i = await api('/api/control/info');
        if (i.ok) {
          info = i.j; ctl.token = info.token;
          const ms = info.models.map((m) => m.name).join(',') + '|' + info.tests.join(',');
          if (ms !== msig) {
            msig = ms;
            modelChips.replaceChildren(...info.models.map((m) => chip(m.name, 'ctx ' + m.ctx.join(', '))));
            testChips.replaceChildren(...info.tests.concat(Object.keys(info.aliases)).map((t) => chip(t, info.aliases[t] ? t + ' = ' + info.aliases[t].join(',') : t)));
          }
          if (info.active && info.active !== cur && !con.textContent) { cur = info.active; off = 0; conTitle.textContent = 'console  ' + cur; }
        }
        const c = await api('/api/calls');
        if (c.ok) { calls = c.j.calls || []; paintHistory(); }
        if (cur) {
          const o = await api('/api/call/' + encodeURIComponent(cur) + '/output?from=' + off);
          if (o.ok && o.j.text) {
            const bottom = con.scrollTop + con.clientHeight >= con.scrollHeight - 8;
            con.appendChild(document.createTextNode(o.j.text)); off = o.j.next;
            if (bottom) con.scrollTop = con.scrollHeight;
          }
        }
        refreshButtons();
      } catch (e) { msg.textContent = 'poll failed: ' + (e && e.message || e); }
      busy = false;
    }
    const pre = (() => { try { const c = sessionStorage.getItem('launchCmd'); sessionStorage.removeItem('launchCmd'); return c; } catch (e) { return null; } })();
    if (pre) cmd.value = pre;      // sent from the Query builder
    tick(); timer = setInterval(tick, 2000); onLeave(() => clearInterval(timer));

    return h('div', {},
      h('div', { class: 'panel launch' }, h('div', { class: 'label' }, 'request'), box,
        h('div', { class: 'label' }, 'command (editable; this is what runs)'), cmd, understood, ignored, notes,
        h('div', { class: 'label' }, 'models'), modelChips, h('div', { class: 'label' }, 'tests'), testChips,
        h('div', { class: 'toolbar2' }, h('label', { class: 'inline', for: 'skipdone' }, skipBox, ' skip modules already run on this configuration'),
          run, stop, reason, h('button', { class: 'link', type: 'button', on: { click: () => go('live') } }, 'open Live monitor')), msg),
      h('div', { class: 'panel' }, conTitle, con),
      h('div', { class: 'panel' }, h('div', { class: 'label' }, 'history'), filter, hist));
  }
  B.register({ id: 'launch', order: 1, group: 'CONTROL', code: 'LN', label: 'Launch', view });
})(window.Bench);
