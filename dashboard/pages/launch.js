'use strict';
/* Launch page: type a request (or a raw command), review the llmbench command, run it, tail it, reuse past calls.
   The DOM is built once; polls only update the nodes that changed, so the input, the command field, focus and scroll survive. */
(function (B) {
  const { h, fmtTime, go, onLeave, S } = B;
  const HIDDEN = new Set(['--viz', '--color', '--config', '--scan-block']);       // flags the server or the queue adds itself
  const FLAGLESS = new Set(['--no-keys']);

  const { ctl } = B, { cmdArgs, toCmd } = ctl;
  const isConsent = (a) => String(a).split('=')[0] === '--allow-remote';      // one launch's consent: never carried into another
  function cleanArgv(argv) {
    const out = [];
    for (let i = 0; i < argv.length; i++) {
      if (HIDDEN.has(argv[i])) { i++; continue; }
      if (FLAGLESS.has(argv[i]) || isConsent(argv[i])) continue;
      out.push(argv[i]);
    }
    return out;
  }
  const noConsent = (line) => { const a = cmdArgs(line || ''); return a.some(isConsent) ? toCmd(a.filter((x) => !isConsent(x))) : line; };
  const dur = (s) => (typeof s === 'number' ? Math.floor(s / 60) + ':' + String(Math.round(s % 60)).padStart(2, '0') : '-');

  // the draft (request text, command, skip box) outlives the page: module state for tab switches, sessionStorage for a reload
  let draft = null;
  const loadDraft = () => { if (draft) return draft; try { draft = JSON.parse(sessionStorage.getItem('launchDraft') || 'null'); } catch (e) { draft = null; } return draft; };
  const storeDraft = (d) => { draft = d; try { sessionStorage.setItem('launchDraft', JSON.stringify(d)); } catch (e) { /* ignore */ } };

  function view() {
    let info = null, calls = [], cur = '', off = 0, refused = null, timer = null, busy = false, sig = '', msig = '', trans = 0;
    const box = h('input', { type: 'text', class: 'wide', placeholder: 'e.g. run the hard test on qwen at 64k, skip what is already run   (or paste a command)', 'aria-label': 'request' });
    const cmd = h('input', { type: 'text', class: 'wide mono', 'aria-label': 'llmbench command (editable)' });
    const skipBox = h('input', { type: 'checkbox', id: 'skipdone' });
    const understood = h('div', { class: 'chips' }), ignored = h('div', { class: 'note' }), notes = h('div', { class: 'note' });
    const fromNote = h('div', { class: 'note qfrom' }), msg = h('div', { class: 'note' }), reason = h('span', { class: 'meta' });
    const run = h('button', { class: 'btn primary', type: 'button', disabled: true }, 'Run now');
    const queueBtn = h('button', { class: 'btn', type: 'button', disabled: true }, 'Add to queue');
    const frontBtn = h('button', { class: 'btn', type: 'button', disabled: true }, 'Add to front of queue');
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
      if (suiteSel && suiteSel !== 'baseline') args = suiteArgs(args, suiteSel);      // typing a request keeps the chosen pack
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
    box.addEventListener('input', () => { saveDraft(); translateSoon(); });
    const saveDraft = () => storeDraft({ box: box.value, cmd: cmd.value, skip: skipBox.checked });
    cmd.addEventListener('input', refreshButtons);
    skipBox.addEventListener('change', () => { cmd.value = toCmd(setRerun(cmdArgs(cmd.value), skipBox.checked)); refreshButtons(); });
    function addWord(w) { box.value = (box.value.trim() + ' ' + w).trim() + ' '; box.focus(); translateSoon(); }
    function chip(name, title, _w, tag) { return h('button', { class: 'chipbtn', type: 'button', title, on: { click: () => addWord(name) } }, name, tag ? h('span', { class: 'meta' }, ' ' + tag) : null); }

    // Parameters panel: a field writes or removes its flag in the command field (which stays what runs); the fields
    // are refilled from the command whenever it changes, so typing a flag by hand and using a field are the same thing.
    const pIn = new Map(B.SAMPLING.map(([, label, flag, min, max, step]) => [flag, h('input', { type: 'number', min, max, step, 'aria-label': label })]));
    const noProf = h('input', { type: 'checkbox', id: 'noprofile' });
    const sw = [['--quick', 'Quick (skip the agent test)'], ['--hard-guard', 'Hard guard'], ['--scanplus-no-guard', 'Scanplus without guard'], ['--guard', 'Guard (agentic suites)'],
      ['--send-reasoning', 'Send earlier reasoning back'], ['--no-record', 'Do not record results']].map(([flag, label]) => [flag, label, h('input', { type: 'checkbox', id: 'sw' + flag.slice(2) })]);
    // Suite: required, blank by default. 'baseline' adds nothing to the command; a pack adds --suite NAME:VERSION.
    let suites = [], suiteSel = '';
    const suiteIn = h('select', { 'aria-label': 'suite (required)' }), suiteMulti = h('select', { multiple: true, size: 4, 'aria-label': 'several suites (add to queue only)', title: 'Add to queue: one queue entry per chosen suite, in list order. Leave empty to use the suite above.' });
    const suiteVal = (x) => (x.suite === 'baseline' ? 'baseline' : x.suite + ':' + x.version), suiteLabel = (x) => (x.suite === 'baseline' ? 'baseline' : x.suite + ' ' + x.version) + (x.dev ? ' (dev)' : '');
    function fillSuites() {
      suiteIn.replaceChildren(h('option', { value: '' }, '(choose a suite)'), ...suites.map((x) => h('option', { value: suiteVal(x) }, suiteLabel(x))));
      suiteMulti.replaceChildren(...suites.map((x) => h('option', { value: suiteVal(x) }, suiteLabel(x))));
      suiteIn.value = suiteSel;
    }
    const multiPicked = () => [...suiteMulti.selectedOptions].map((o) => o.value);
    const suiteArgs = (args, v) => (v === 'baseline' ? setFlag(setFlag(setFlag(args, '--suite', ''), '--guard', false), '--no-guard', false)
      : setFlag(setFlag(setFlag(args, '--suite', v), '--hard-guard', false), '--scanplus-no-guard', false));
    const numIn = [['--repeat', 'repeat', 1], ['--seed-offset', 'seed offset', 0]].map(([flag, label, min]) => [flag, label, h('input', { type: 'number', min, step: 1, 'aria-label': label })]);
    const levelsIn = h('input', { type: 'text', size: 6, placeholder: '1,2,3', 'aria-label': 'scanplus levels' });
    const targetIn = h('input', { type: 'text', size: 26, placeholder: 'http://10.10.10.10:3000', 'aria-label': 'Juice Shop target' });
    const forceJson = h('input', { type: 'checkbox', id: 'forcejson' }), hardNoCan = h('input', { type: 'checkbox', id: 'hardnocanary' }), noCont = h('input', { type: 'checkbox', id: 'nocontinue' });
    const profNote = h('div', { class: 'note' }), profPrefix = h('pre', { class: 'clip prefix', 'aria-label': 'system prefix of the model profile (read-only)' });
    const budgetBox = h('div', { class: 'budget-lines' }), remoteNote = h('div', { class: 'note' }), remoteNotice = h('div', { class: 'note' }), remoteProblems = h('div', { class: 'note' });
    const allowBox = h('input', { type: 'checkbox', id: 'allowremote' }), consentBox = h('div', { class: 'note' }, remoteNotice, h('label', { class: 'inline', for: 'allowremote' }, allowBox, ' I confirm: send to this hosted endpoint'));
    consentBox.hidden = true; let lastModels = null, remoteBlock = '';
    function selectedModels(args) {       // models the command names; none named means all models
      const names = flagValue(args, '--models').split(',').filter(Boolean);
      return info ? (names.length ? info.models.filter((x) => names.includes(x.name)) : info.models) : [];
    }
    function syncRemote() {
      let args = cmdArgs(cmd.value); const key = flagValue(args, '--models');
      if (lastModels !== null && key !== lastModels && args.includes('--allow-remote')) { args = setFlag(args, '--allow-remote', false); cmd.value = toCmd(args); }
      lastModels = key;
      const sel = selectedModels(args).filter((x) => x.remote), need = sel.filter((x) => x.needs_consent);
      consentBox.hidden = !need.length; allowBox.checked = args.includes('--allow-remote');
      remoteNotice.textContent = 'Prompts from the selected tests will be sent to ' + [...new Set(need.map((x) => x.endpoint_host))].join(', ') + ' and may cost money.';
      const probs = [];
      for (const x of sel) {
        if (x.remote_error) probs.push(x.name + ': ' + x.remote_error);
        if (x.key_env && !x.key_set) probs.push('API key variable ' + x.key_env + ' is not set in the dashboard\'s environment; the run would fail');
      }
      remoteProblems.textContent = probs.join('  |  '); remoteBlock = probs.join('; ');
    }
    allowBox.addEventListener('change', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), '--allow-remote', allowBox.checked)); refreshButtons(); });
    function setFlag(args, flag, value) {       // value '' removes the flag; a boolean value is a flag without an argument
      const bool = typeof value === 'boolean', a = [];
      for (let i = 0; i < args.length; i++) {
        if (args[i] === flag) { if (!bool) i++; continue; }
        if (args[i].startsWith(flag + '=')) continue;
        a.push(args[i]);
      }
      if (bool ? value : value !== '') a.push(...(bool ? [flag] : [flag, value]));
      return a;
    }
    function flagValue(args, flag) {
      let v = '';
      args.forEach((x, i) => { if (x === flag && i + 1 < args.length) v = args[i + 1]; else if (x.startsWith(flag + '=')) v = x.slice(flag.length + 1); });
      return v;
    }
    function syncParams() {
      const args = cmdArgs(cmd.value), names = flagValue(args, '--models').split(',').filter(Boolean), off = args.includes('--no-profile');
      const m = info && names.length === 1 ? info.models.find((x) => x.name === names[0]) : null;
      budgetBox.replaceChildren(...B.budgetLines(info && names.length ? info.models.filter((x) => names.includes(x.name) && (!x.remote || x.server === 'llama')) : []));
      remoteNote.textContent = m && m.server === 'llama' ? 'Remote llama-server: every sampling setting is sent, prefill runs and speed comes from the server. The run stops if the server has a smaller context than the one asked for.' : m && m.remote ? 'Hosted endpoint: top-k, min-p and repeat penalty are not sent; temperature, top-p and seed are. Context size is not sent; it is the context size the tests assume. Prefill is skipped and speed is estimated.' : '';
      const prof = m && !off ? (m.sampling || {}) : {};
      for (const [key, , flag] of B.SAMPLING) {
        const el = pIn.get(flag), v = flagValue(args, flag);
        if (document.activeElement !== el && el.value !== v) el.value = v;
        el.placeholder = typeof prof[key] === 'number' ? 'profile: ' + prof[key] : !off && names.length !== 1 ? 'per model' : key === 'temperature' ? 'default 0' : 'not sent';
      }
      if (document.activeElement !== noProf) noProf.checked = off;
      if (document.activeElement !== forceJson) forceJson.checked = args.includes('--force-json');
      if (document.activeElement !== noCont) noCont.checked = args.includes('--no-continue');
      const tv = flagValue(args, '--tests'), noHard = tv !== '' && !tv.split(',').includes('hard');
      if (noHard && args.includes('--hard-no-canary')) cmd.value = toCmd(setFlag(args, '--hard-no-canary', false));
      hardNoCan.disabled = noHard; if (document.activeElement !== hardNoCan) hardNoCan.checked = !noHard && args.includes('--hard-no-canary');
      const tl = tv.split(',').filter(Boolean).flatMap((t) => (info && info.aliases[t]) || [t]), noSp = tl.length > 0 && !tl.some((t) => t === 'scanplus' || t === 'all'), noJs = tl.length > 0 && !tl.includes('juiceshop');
      if (noSp) { const a = cmdArgs(cmd.value); let b = setFlag(a, '--scanplus-no-guard', false); b = setFlag(b, '--scanplus-levels', ''); if (b.length !== a.length) cmd.value = toCmd(b); }
      if (noJs) { const a = cmdArgs(cmd.value), b = setFlag(a, '--target', ''); if (b.length !== a.length) cmd.value = toCmd(b); }
      const sv = flagValue(cmdArgs(cmd.value), '--suite');
      if (sv) suiteSel = sv; else if (suiteSel !== 'baseline') suiteSel = '';
      if (document.activeElement !== suiteIn) suiteIn.value = suiteSel;
      const packed = suiteSel !== '' && suiteSel !== 'baseline';
      if (packed) { const a = cmdArgs(cmd.value), b = suiteArgs(a, suiteSel); if (b.length !== a.length) cmd.value = toCmd(b); }
      else if (suiteSel === 'baseline') { const a = cmdArgs(cmd.value), b = suiteArgs(a, 'baseline'); if (b.length !== a.length) cmd.value = toCmd(b); }
      const cur = cmdArgs(cmd.value);
      for (const [flag, , el] of sw) { if (el.parentElement) el.parentElement.hidden = flag === '--guard' ? !packed : (flag === '--hard-guard' || flag === '--scanplus-no-guard') && packed; }
      for (const [flag, , el] of sw) { if (flag === '--scanplus-no-guard') el.disabled = noSp; if (document.activeElement !== el) el.checked = cur.includes(flag) && !el.disabled; }
      for (const [flag, , el] of numIn) if (document.activeElement !== el) el.value = flagValue(cur, flag);
      levelsIn.disabled = noSp; if (document.activeElement !== levelsIn) levelsIn.value = flagValue(cur, '--scanplus-levels');
      targetIn.disabled = noJs; if (document.activeElement !== targetIn) targetIn.value = flagValue(cur, '--target');
      const st = m ? B.samplingText(m.sampling) : '', px = m && m.system_prefix || '';
      profNote.textContent = off ? 'Model profiles are ignored for this run (--no-profile): only the values set here are sent; temperature defaults to 0.'
        : names.length !== 1 ? 'An empty field uses each model\'s own profile (edit it on the Configurations page), else the default: temperature 0, the others not sent. Name exactly one model to see its profile here.'
        : !m ? (info ? 'Model ' + names[0] + ' is not in the config.' : '')
        : !st && !px ? names[0] + ' has no profile: an empty field means temperature 0, the others not sent.'
        : names[0] + ' profile: ' + (st || 'no sampling values') + '; system prefix: ' + (px ? px.length + ' chars, put in front of every system prompt (below, read-only)' : 'none') + '. A value set here overrides the profile for this run.';
      profPrefix.textContent = off ? '' : px;
      profPrefix.hidden = off || !px;
    }
    for (const [flag, el] of pIn) el.addEventListener('input', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), flag, el.value.trim())); refreshButtons(); });
    noCont.addEventListener('change', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), '--no-continue', noCont.checked)); refreshButtons(); });
    forceJson.addEventListener('change', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), '--force-json', forceJson.checked)); refreshButtons(); });
    hardNoCan.addEventListener('change', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), '--hard-no-canary', hardNoCan.checked)); refreshButtons(); });
    for (const [flag, , el] of sw) el.addEventListener('change', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), flag, el.checked)); refreshButtons(); });
    for (const [flag, , el] of numIn) el.addEventListener('input', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), flag, el.value.trim())); refreshButtons(); });
    targetIn.addEventListener('input', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), '--target', targetIn.value.trim())); refreshButtons(); });
    levelsIn.addEventListener('input', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), '--scanplus-levels', levelsIn.value.trim())); refreshButtons(); });
    noProf.addEventListener('change', () => { cmd.value = toCmd(setFlag(cmdArgs(cmd.value), '--no-profile', noProf.checked)); refreshButtons(); });

    suiteIn.addEventListener('change', () => { suiteSel = suiteIn.value; if (suiteSel) cmd.value = toCmd(suiteArgs(cmdArgs(cmd.value), suiteSel)); else cmd.value = toCmd(setFlag(cmdArgs(cmd.value), '--suite', '')); refreshButtons(); });
    suiteMulti.addEventListener('change', refreshButtons);
    const suiteNeed = 'choose a suite first';
    const why = () => ctl.why(info, !cmdArgs(cmd.value).length && !box.value.trim() ? 'type a request first' : '') || (suiteSel ? '' : suiteNeed);
    function refreshButtons() {
      saveDraft();
      syncParams();
      syncRemote();
      const qi = info && info.queue, qActive = !!(qi && qi.available && (qi.running || (!qi.paused && qi.waiting > 0)));
      const w = why() || remoteBlock || (qActive ? 'the run queue is active' : ''); run.disabled = !!w; reason.textContent = w;
      const qNeed = suiteSel || multiPicked().length ? '' : suiteNeed;
      queueBtn.disabled = !!(!info || !info.control || !cmdArgs(cmd.value).length || remoteBlock || qNeed); if (queueBtn.disabled) queueBtn.title = (qNeed && info && info.control ? qNeed : why()) || remoteBlock;
      frontBtn.disabled = queueBtn.disabled; frontBtn.title = queueBtn.title;
      const several = !!(info && info.active_calls && info.active_calls.length > 1);
      stop.disabled = !(info && info.control && info.active) || several;
      stop.title = several ? 'several queue items are running; cancel one on the Queue page' : '';
      stop.style.display = info && info.active ? '' : 'none';
    }
    async function launch(args, text) {
      msg.textContent = '';
      const r = await api('/api/control/launch', { args, text: text || null });
      if (!r.ok) {
        msg.textContent = (r.j.error || 'HTTP ' + r.status);
        return;
      }
      cur = r.j.id; off = 0; con.textContent = ''; conTitle.textContent = 'console  ' + cur;
      msg.textContent = 'started ' + cur; tick();
    }
    async function addToQueue(front) {      // queues the same argument list Run would send; the request text is the note
      msg.textContent = '';
      const picked = multiPicked(), list = picked.length ? picked : [suiteSel];
      if (!list[0]) { msg.textContent = suiteNeed; return; }
      let r = null; const done = [];
      for (const v of (front ? [...list].reverse() : list)) {      // one entry per suite, in order (front: reversed so the first lands first)
        const body = { args: suiteArgs(cmdArgs(cmd.value), v), front: !!front, added_by: 'user' };
        if (box.value.trim()) body.note = box.value.trim();
        r = await api('/api/control/queue/add', body);
        if (!r.ok) { msg.textContent = (done.length ? 'Added: ' + done.join(', ') + '. ' : '') + (list.length > 1 ? 'Failed at ' + v + ': ' : '') + (r.j.error || 'HTTP ' + r.status); return; }
        done.push(v);
      }
      const w = (r.j.items || []).filter((i) => i.state === 'waiting'), n = front ? 1 : w.length;
      msg.replaceChildren('Added to queue: ' + done.join(', ') + ' (position ' + n + ') ', h('button', { class: 'link', type: 'button', on: { click: () => go('queue') } }, 'show queue'));
    }
    queueBtn.addEventListener('click', () => addToQueue(false));
    frontBtn.addEventListener('click', () => addToQueue(true));
    run.addEventListener('click', () => { if (!suiteSel) { msg.textContent = suiteNeed; return; } launch(cmdArgs(cmd.value), box.value.trim() || null); });
    stop.addEventListener('click', async () => { const r = await api('/api/control/stop', {}); msg.textContent = r.j.message || r.j.error || ''; });
    filter.addEventListener('input', () => { sig = ''; paintHistory(); });

    function loadRow(r, again) {      // a hosted-endpoint run is never run again on its old consent: it is loaded, and the box is ticked anew
      box.value = r.text; suiteSel = ''; cmd.value = r.line; skipBox.checked = r.args.join(' ').includes('--rerun never'); understood.replaceChildren(); ignored.textContent = ''; notes.textContent = ''; refreshButtons(); box.focus();
      if (again) msg.textContent = 'This run sent its prompts to a hosted endpoint: review the command and tick the confirmation to run it again.';
    }
    function paintHistory() {
      const q = filter.value.toLowerCase();
      const rows = calls.map((c) => {
        const args = cleanArgv(c.start.argv || []), text = c.start.text || '', hosted = (c.start.argv || []).some(isConsent);
        return { c, args, text, hosted, tune: c.kind === 'tune', line: toCmd(c.kind === 'tune' ? ['--tune'].concat(args) : args) };      // a tune is not a benchmark call: it is never loaded into the command field or run again from here
      }).filter((r) => !q || (r.text + ' ' + r.line + ' ' + r.c.status + ' ' + r.c.start.source).toLowerCase().includes(q));
      const s = q + '|' + rows.map((r) => r.c.id + r.c.status + (r.tune ? 't' : '')).join(',');
      if (s === sig) return; sig = s;
      hist.replaceChildren(...(rows.length ? rows.map((r) => h('div', { class: 'histrow' },
        h('div', { class: 'hmeta' }, fmtTime(new Date(r.c.start.t * 1000).toISOString().slice(0, 19)) + ' UTC', h('span', { class: 'badge ' + (r.c.status === 'ok' ? 'ok' : r.c.status === 'running' ? 'live' : r.c.status === 'error' ? 'err' : 'cancelled') }, r.c.status.toUpperCase()),
          h('span', { class: 'badge' }, r.c.start.source || 'cli'), r.tune ? h('span', { class: 'badge' }, 'TUNE') : null, dur(r.c.end && r.c.end.seconds)),
        r.text ? h('div', {}, r.text) : null, h('code', {}, r.line),
        h('div', {}, r.tune ? [h('button', { class: 'link', type: 'button', on: { click: () => go('tune') } }, 'open Tune page'), ' '] : null, r.tune ? null : h('button', { class: 'link', type: 'button', on: { click: () => loadRow(r) } }, 'load'), ' ',
          r.tune ? null : h('button', { class: 'link', type: 'button', on: { click: () => (r.hosted ? loadRow(r, true) : launch(r.args, r.text)) } }, 'run again'), ' ',
          r.c.has_output ? h('button', { class: 'link', type: 'button', on: { click: () => { cur = r.c.id; off = 0; con.textContent = ''; conTitle.textContent = 'console  ' + cur; tick(); } } }, 'console') : null)))
        : [h('div', { class: 'dim' }, 'no calls yet')]));
    }

    async function tick() {
      if (busy) return; busy = true;
      try {
        const i = await api('/api/control/info');
        if (i.ok) {
          info = i.j; ctl.token = info.token;
          let served = {};       // lane entry -> the model it serves now (null = cannot be read)
          if (info.models.some((m) => m.remote && m.lane)) { const l = await api('/api/lanes'); served = (l.ok && l.j.lanes) || {}; }
          const serves = (m) => (m.remote && m.lane ? 'serves ' + (served[m.name] || 'unknown') : '');
          const ms = info.models.map((m) => m.name + (m.remote ? '@' + m.endpoint_host : '') + serves(m)).join(',') + '|' + info.tests.join(',');
          if (ms !== msig) {
            msig = ms;
            modelChips.replaceChildren(...info.models.map((m) => (m.remote ? chip(m.name, 'remote · ' + m.endpoint_host + ' · assumed ctx ' + m.ctx.join(', ') + (serves(m) ? ' · ' + serves(m) : ''), null, 'remote · ' + m.endpoint_host + (serves(m) ? ' · ' + serves(m) : '')) : chip(m.name, 'ctx ' + m.ctx.join(', ')))));
            testChips.replaceChildren(...info.tests.concat(Object.keys(info.aliases)).map((t) => chip(t, info.aliases[t] ? t + ' = ' + info.aliases[t].join(',') : t)));
          }
          if (info.active && info.active !== cur && !con.textContent) { cur = info.active; off = 0; conTitle.textContent = 'console  ' + cur; }
        }
        const c = await api('/api/calls');
        if (c.ok) { calls = c.j.calls || []; paintHistory(); }
        if (cur && refused !== ctl.token) {
          const o = await api('/api/call/' + encodeURIComponent(cur) + '/output?from=' + off);
          if (o.status === 403) refused = ctl.token;      // a remote device that is not signed in: ask again only once its token changes
          if (o.ok && o.j.text) {
            const bottom = con.scrollTop + con.clientHeight >= con.scrollHeight - 8;
            con.appendChild(document.createTextNode(o.j.text)); off = o.j.next;
            if (bottom) con.scrollTop = con.scrollHeight;
          }
        }
        fillFromRun(); refreshButtons();
      } catch (e) { msg.textContent = 'poll failed: ' + (e && e.message || e); }
      busy = false;
    }
    const pre = (() => { try { const c = sessionStorage.getItem('launchCmd'); sessionStorage.removeItem('launchCmd'); return c; } catch (e) { return null; } })();
    const preFrom = (() => { try { const c = sessionStorage.getItem('launchFrom'); sessionStorage.removeItem('launchFrom'); return c; } catch (e) { return null; } })();      // label set by the Queue page's relaunch
    const d0 = loadDraft();
    if (d0) { box.value = d0.box || ''; cmd.value = d0.cmd || ''; skipBox.checked = !!d0.skip; }
    if (pre) cmd.value = pre;      // sent from the Query builder
    cmd.value = noConsent(cmd.value);      // a saved draft or a hand-off never brings the hosted-endpoint consent: tick it again
    let fromId = S.tab === 'launch' ? S.rerun : '';      // #tab=launch&rerun=<run id>: fill the command that repeats that run
    function setFrom(label) {
      fromNote.replaceChildren(...(label ? ['filled from ' + label + ' ', h('button', { class: 'link', type: 'button', on: { click: () => { suiteSel = ''; cmd.value = ''; box.value = ''; setFrom(''); understood.replaceChildren(); ignored.textContent = ''; notes.textContent = ''; refreshButtons(); } } }, 'clear')] : []));
      fromNote.hidden = !label;
    }
    setFrom('');
    if (pre && preFrom) { box.value = ''; skipBox.checked = false; setFrom(preFrom); }      // relaunch from the Queue page
    function fillFromRun() {
      if (!fromId || !info || !B.S.loaded) return;
      const r = B.S.rows.find((x) => x.id === fromId), id = fromId; fromId = '';
      if (!r) { msg.textContent = 'run ' + id + ' not found'; return; }
      const c = B.cmdFromRun(r, info.models);
      box.value = ''; skipBox.checked = false; suiteSel = ''; cmd.value = c.cmd; understood.replaceChildren(); ignored.textContent = ''; notes.textContent = c.notes.join('  |  ');
      setFrom('run ' + fmtTime(String(r.ts || '')).slice(0, 16) + ' (' + B.runText(r, B.shown(r)) + ')');
      B.S.rerun = ''; B.saveHash(); refreshButtons();
    }
    api('/api/suites').then((r) => { if (r.ok) { suites = (r.j.suites || []); fillSuites(); } }).catch(() => {}); fillSuites();
    tick(); timer = setInterval(tick, 2000); onLeave(() => clearInterval(timer));

    return h('div', {},
      h('div', { class: 'panel launch' }, h('div', { class: 'label' }, 'request'), box,
        h('div', { class: 'label' }, 'command (editable; this is what runs)'), cmd, understood, ignored, notes, fromNote,
        h('div', { class: 'label' }, 'suite (required)'), h('div', { class: 'params' }, h('label', {}, 'suite', suiteIn), h('label', { title: 'Add to queue only' }, 'several suites (add to queue only)', suiteMulti)),
        h('div', { class: 'label' }, 'models'), modelChips, h('div', { class: 'label' }, 'tests'), testChips,
        h('div', { class: 'label' }, 'parameters (a field writes its flag into the command; empty = model profile, else default)'),
        h('div', { class: 'params' }, B.SAMPLING.map(([, label, flag]) => h('label', {}, label, pIn.get(flag))),
          h('label', { class: 'inline', for: 'noprofile' }, noProf, ' run without model profile')),
        h('div', { class: 'params' },
          h('label', { class: 'inline', for: 'forcejson', title: 'sast, sqli and xss answers are constrained to a JSON schema; results are a separate configuration' }, forceJson, ' Force JSON answers (--force-json)'),
          h('label', { class: 'inline', for: 'hardnocanary', title: 'needs the hard test' }, hardNoCan, ' Hard test without canaries (--hard-no-canary)'),
          h('label', { class: 'inline', for: 'nocontinue', title: 'The global default (on) is set on the Settings page; this ticks it off for this run only' }, noCont, ' Do not continue cut-off replies (this run only) (--no-continue)')),
        h('div', { class: 'params' }, sw.map(([flag, label, el]) => h('label', { class: 'inline', for: el.id, title: flag }, el, ' ' + label + ' (' + flag + ')')),
          numIn.map(([flag, label, el]) => h('label', { title: flag }, label + ' (' + flag + ')', el)),
          h('label', { title: '--scanplus-levels; needs the scanplus test' }, 'scanplus levels (--scanplus-levels)', levelsIn),
          h('label', { title: '--target; your own local or private Juice Shop; needs the juiceshop test' }, 'Juice Shop target (--target)', targetIn)),
        h('div', { class: 'hint' }, 'Force JSON: sast, sqli and xss answers are constrained to a JSON schema; results are a separate configuration. No canaries: needs the hard test.'),
        profNote, remoteNote, budgetBox, profPrefix,
        remoteProblems, consentBox,
        h('div', { class: 'toolbar2' }, h('label', { class: 'inline', for: 'skipdone' }, skipBox, ' skip modules already run on this configuration'),
          h('span', { class: 'qbtns' }, h('span', { class: 'qbtnrow' }, run, queueBtn), frontBtn), stop, reason, h('button', { class: 'link', type: 'button', on: { click: () => go('live') } }, 'open Live monitor')), msg),
      h('div', { class: 'panel' }, conTitle, con),
      h('div', { class: 'panel' }, h('div', { class: 'label' }, 'history'), filter, hist));
  }
  B.register({ id: 'launch', order: 1, group: 'CONTROL', code: 'LN', label: 'Launch', view });
})(window.Bench);
