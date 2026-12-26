'use strict';
/* Query builder: click / drag boxes from the palette into a chain; the chain becomes an llmbench command.
   The chain is the only state (kept in localStorage).  The chain is re-rendered only when boxes are added, moved or removed;
   typing in a box's input only updates the command, so focus and caret survive.  Polling only touches the palette when it changes. */
(function (B) {
  const { h, go, onLeave, ctl } = B;
  const KIND = { model: 'MODEL', test: 'TEST', ctx: 'CTX', opt: 'OPT' };
  const CTXS = [['16k', 16384], ['32k', 32768], ['64k', 65536], ['128k', 131072]];
  // num: default value of an editable number; args: command-line words
  const OPTS = {
    quick: { label: 'quick', args: ['--quick'] },
    repeat: { label: 'repeat', num: 2, min: 1, whole: true },
    temp: { label: 'temp', num: 0.7, min: 0 },
    rerun: { label: 'skip already run', args: ['--rerun', 'never'] },
    guard: { label: 'hard guard', args: ['--hard-guard'] },
    sp1: { label: 'scanplus 1' }, sp2: { label: 'scanplus 2' }, sp3: { label: 'scanplus 3' },
    spng: { label: 'scanplus no guard', args: ['--scanplus-no-guard'] },
    norec: { label: 'no record', args: ['--no-record'] },
    nocan: { label: 'no canaries', args: ['--hard-no-canary'] },
    nocont: { label: 'no continue', args: ['--no-continue'] },
    fjson: { label: 'force json', args: ['--force-json'] },
    seed: { label: 'seed offset', num: 0, min: 0, whole: true, flag: '--seed-offset' },
    sendr: { label: 'send reasoning', args: ['--send-reasoning'] },
    nprof: { label: 'no profile', args: ['--no-profile'] },
  };
  const keyOf = (x) => (x.k === 'ctx' ? 'ctx' : x.k + ':' + x.id);
  const nameOf = (x) => (x.k === 'ctx' ? 'ctx' : x.k === 'opt' ? OPTS[x.id].label : x.id);
  const hasNum = (x) => x.k === 'ctx' || (x.k === 'opt' && 'num' in OPTS[x.id]);

  function load() {
    try {
      const a = JSON.parse(localStorage.getItem('qb') || '[]'), seen = new Set(), out = [];
      for (const x of Array.isArray(a) ? a : []) {
        if (!x || !KIND[x.k] || typeof x.id !== 'string' || (x.k === 'opt' && !OPTS[x.id])) continue;
        const it = { k: x.k, id: x.id };
        if (x.k === 'test') it.mode = x.mode === 'skip' ? 'skip' : 'run';
        if (hasNum(it)) it.val = String(x.val == null ? '' : x.val).slice(0, 12);
        if (!seen.has(keyOf(it))) { seen.add(keyOf(it)); out.push(it); }
      }
      return out;
    } catch (e) { return []; }
  }

  // chain -> { args, problems }
  function build(chain) {
    const ids = (k, mode) => chain.filter((x) => x.k === k && (x.mode || 'run') === (mode || 'run')).map((x) => x.id);
    const args = [], problems = [], val = (x) => String(x.val == null ? '' : x.val).trim();
    const models = ids('model'), run = ids('test'), skip = ids('test', 'skip');
    if (models.length) args.push('--models', models.join(','));
    const c = chain.find((x) => x.k === 'ctx');
    if (c) { if (/^[1-9]\d*$/.test(val(c))) args.push('--ctx', val(c)); else problems.push('ctx must be a whole number of tokens'); }
    if (run.length) args.push('--tests', run.join(','));
    if (skip.length) args.push('--skip', skip.join(','));
    for (const x of chain) {
      if (x.k !== 'opt' || x.id.startsWith('sp') && x.id !== 'spng') continue;
      const o = OPTS[x.id];
      if (!('num' in o)) { args.push(...o.args); continue; }
      const v = val(x), n = Number(v);
      if (v === '' || !isFinite(n) || n < o.min || (o.whole && !Number.isInteger(n))) problems.push(o.label + ' needs ' + (o.whole ? 'a whole number >= ' : 'a number >= ') + o.min);
      else args.push(o.flag || '--' + (x.id === 'temp' ? 'temp' : 'repeat'), String(n));
    }
    const lv = [1, 2, 3].filter((n) => chain.some((x) => x.id === 'sp' + n));
    if (lv.length) args.push('--scanplus-levels', lv.join(','));
    return { args, problems };
  }

  function view() {
    let chain = load(), info = null, sig = '', dragSrc = null, flash = '', focus = '', flashT = 0;
    const save = () => { try { localStorage.setItem('qb', JSON.stringify(chain)); } catch (e) { /* ignore */ } };
    const palette = h('div', { class: 'qb-palette' }), list = h('ul', { class: 'qb-chain', 'aria-label': 'Query chain' });
    const empty = h('p', { class: 'qb-empty' }, 'Click boxes on the left (or drag them here) to start joining them into a command.');
    const cmdBox = h('code', { class: 'qb-cmd' }), probs = h('div', { class: 'note' }), msg = h('div', { class: 'note' }), reason = h('span', { class: 'meta' });
    const run = h('button', { class: 'btn primary', type: 'button', disabled: true }, 'Run'), budgetBox = h('div', { class: 'budget-lines' });

    function refresh() {       // command, validation, button state; never touches the chain DOM
      const r = build(chain), w = ctl.why(info, chain.length ? '' : 'add boxes first') || (r.problems.length ? 'fix the values above' : '');
      cmdBox.textContent = ctl.toCmd(r.args); probs.textContent = r.problems.join('  |  ');
      const mi = r.args.indexOf('--models'), names = mi >= 0 && r.args[mi + 1] ? String(r.args[mi + 1]).split(',') : [];
      budgetBox.replaceChildren(...B.budgetLines(info ? info.models.filter((x) => (!x.remote || x.server === 'llama') && names.includes(x.name)) : []));
      run.disabled = !!w; reason.textContent = w; run.onclick = () => launch(r.args);
      save();
    }
    async function launch(args) {
      msg.textContent = '';
      const r = await ctl.api('/api/control/launch', { args, text: null });
      if (!r.ok) { msg.textContent = r.j.error || 'HTTP ' + r.status; return; }
      go('launch');
    }
    function addItem(it, at) {
      const i = chain.findIndex((x) => keyOf(x) === keyOf(it));
      if (i >= 0) { if (it.k === 'ctx' || it.k === 'opt') chain[i] = it; flash = keyOf(it); }
      else { chain.splice(at == null ? chain.length : at, 0, it); focus = keyOf(it); }
      draw();
    }
    function move(from, to) { to = Math.max(0, Math.min(chain.length - 1, to)); if (from === to) return; const [x] = chain.splice(from, 1); chain.splice(to, 0, x); focus = keyOf(x); draw(); }
    function dropAt(at) {
      const s = dragSrc; dragSrc = null; if (!s) return;
      if (s.from !== undefined) move(s.from, s.from < at ? at - 1 : at); else addItem(s.it, at);
    }

    function boxEl(it, i) {
      const skipped = it.k === 'test' && it.mode === 'skip', key = keyOf(it);
      const li = h('li', { class: 'qb-box k-' + it.k + (skipped ? ' is-skip' : ''), 'aria-label': KIND[it.k].toLowerCase() + ' ' + nameOf(it) + (skipped ? ', skip' : '') + ', box ' + (i + 1) + ' of ' + chain.length });
      li.draggable = true; li.dataset.key = key;
      li.append(h('span', { class: 'qb-kind' }, KIND[it.k] + (skipped ? ' SKIP' : it.k === 'test' ? ' RUN' : '')));
      if (it.k === 'test') li.append(h('button', { class: 'qb-name', type: 'button', 'aria-pressed': skipped, title: 'click to switch RUN / SKIP', on: { click: () => { it.mode = skipped ? 'run' : 'skip'; focus = key; draw(); } } }, it.id));
      else li.append(h('span', { class: 'qb-name' }, nameOf(it)));
      if (hasNum(it)) {
        const inp = h('input', { type: 'number', class: 'qb-num', 'aria-label': nameOf(it) + (it.k === 'ctx' ? ' tokens' : ' value'), min: it.k === 'ctx' ? 1 : OPTS[it.id].min, value: it.val });
        inp.addEventListener('input', () => { it.val = inp.value; refresh(); });
        li.append(inp);
      }
      li.append(h('button', { class: 'qb-x', type: 'button', 'aria-label': 'remove ' + nameOf(it), title: 'remove', on: { click: () => { chain.splice(chain.indexOf(it), 1); draw(); } } }, 'x'));
      li.addEventListener('keydown', (e) => {
        if (e.target.tagName === 'INPUT') return;
        const at = chain.indexOf(it);
        if (e.key === 'ArrowLeft') { e.preventDefault(); move(at, at - 1); }
        else if (e.key === 'ArrowRight') { e.preventDefault(); move(at, at + 1); }
        else if (e.key === 'Delete') { e.preventDefault(); chain.splice(at, 1); draw(); }
      });
      li.addEventListener('dragstart', (e) => { dragSrc = { from: chain.indexOf(it) }; e.dataTransfer.setData('text/plain', key); e.dataTransfer.effectAllowed = 'move'; });
      li.addEventListener('dragend', () => { dragSrc = null; });
      li.addEventListener('dragover', (e) => { if (dragSrc) e.preventDefault(); });
      li.addEventListener('drop', (e) => { e.preventDefault(); e.stopPropagation(); dropAt(chain.indexOf(it)); });
      return li;
    }
    function draw() {       // rebuild the chain; restore focus / flash on the box that was just added, moved or replaced
      list.replaceChildren(...chain.map(boxEl)); empty.style.display = chain.length ? 'none' : '';
      const f = focus, fl = flash; focus = flash = '';
      const find = (k) => [...list.children].find((c) => c.dataset.key === k);
      if (f) { const b = find(f); const t = b && b.querySelector('button, input'); if (t) t.focus(); }
      if (fl) { const b = find(fl); if (b) { b.classList.add('qb-flash'); clearTimeout(flashT); flashT = setTimeout(() => b.classList.remove('qb-flash'), 800); } }
      refresh();
    }
    onLeave(() => clearTimeout(flashT));

    // ---- palette: click, Enter or drag a box to add it; boxes with a value carry an editable number next to them
    function pbox(k, id, text, hint, v, editable) {
      const inp = editable ? h('input', { type: 'number', class: 'qb-num', 'aria-label': text + ' value', min: k === 'ctx' ? 1 : OPTS[id].min, value: v }) : null;
      const item = () => { const it = { k, id: k === 'ctx' ? 'ctx' : id }; if (k === 'test') it.mode = 'run'; if (v !== undefined) it.val = String(inp ? inp.value : v); return it; };
      const btn = h('button', { class: 'qb-p k-' + k, type: 'button', title: hint || text, on: { click: () => addItem(item()) } },
        h('span', { class: 'qb-kind' }, KIND[k]), ' ' + text, hint && hint.length <= 16 ? h('span', { class: 'qb-hint' }, ' ' + hint) : null);
      btn.draggable = true;
      btn.addEventListener('dragstart', (e) => { dragSrc = { it: item() }; e.dataTransfer.setData('text/plain', text); e.dataTransfer.effectAllowed = 'copy'; });
      return h('span', { class: 'qb-pb' }, btn, inp);
    }
    const group = (title, kids) => h('div', { class: 'qb-group' }, h('div', { class: 'label' }, title), h('div', { class: 'qb-boxes' }, kids));
    function paintPalette() {
      const ms = info ? info.models : [], ts = info ? info.tests.concat(Object.keys(info.aliases)) : [];
      palette.replaceChildren(
        group('models', ms.length ? ms.map((m) => pbox('model', m.name, m.name, (m.ctx || []).map((c) => Math.round(c / 1024) + 'k').join('/'))) : [h('span', { class: 'dim' }, info ? 'no models configured' : 'loading...')]),
        group('tests', ts.map((t) => pbox('test', t, t, info.aliases[t] ? '= ' + info.aliases[t].join(',') : ''))),
        group('context', CTXS.map(([l, n]) => pbox('ctx', l, l, '', n)).concat([pbox('ctx', 'custom', 'custom', '', 8192, true)])),
        group('options', Object.keys(OPTS).map((id) => pbox('opt', id, OPTS[id].label, '', OPTS[id].num, 'num' in OPTS[id]))));
    }
    async function tick() {
      try {
        const r = await ctl.info();
        if (r.ok) { info = r.j; const s = info.models.map((m) => m.name + (m.ctx || []).join('.')).join(',') + '|' + info.tests.join(',') + '|' + Object.keys(info.aliases).join(','); if (s !== sig) { sig = s; paintPalette(); } refresh(); }
      } catch (e) { msg.textContent = 'poll failed: ' + (e && e.message || e); }
    }

    list.addEventListener('dragover', (e) => { if (dragSrc) e.preventDefault(); });
    list.addEventListener('drop', (e) => { e.preventDefault(); dropAt(chain.length); });
    const copy = h('button', { class: 'btn', type: 'button', on: { click: async () => { try { await navigator.clipboard.writeText(cmdBox.textContent); msg.textContent = 'copied'; } catch (e) { msg.textContent = 'copy failed: select the command and copy it by hand'; } } } }, 'Copy command');
    const toLaunch = h('button', { class: 'btn', type: 'button', on: { click: () => { try { sessionStorage.setItem('launchCmd', cmdBox.textContent); } catch (e) { /* ignore */ } go('launch'); } } }, 'Send to Launch page');
    const clear = h('button', { class: 'btn', type: 'button', on: { click: () => { chain = []; draw(); } } }, 'Clear');
    paintPalette(); draw(); tick();
    const timer = setInterval(tick, 3000); onLeave(() => clearInterval(timer));
    return h('div', { class: 'qb' }, h('div', { class: 'panel' }, palette),
      h('div', { class: 'panel' }, h('div', { class: 'label' }, 'chain'), list, empty,
        h('div', { class: 'label' }, 'command'), cmdBox, probs, budgetBox,
        h('div', { class: 'toolbar2' }, run, toLaunch, copy, clear, reason), msg));
  }
  B.register({ id: 'builder', order: 2, group: 'CONTROL', code: 'QB', label: 'Query builder', view });
})(window.Bench);
