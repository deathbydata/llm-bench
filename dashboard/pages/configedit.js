'use strict';
/* Config editor page: edit the models configuration (models.json) from the PC that runs the dashboard.
   Master-detail: a grouped list of entries and an editor for the selected one. Every change goes through /api/control/config/*, each call carrying
   the etag of the file as last loaded. The editor is built once per selection so typing keeps focus; derive() refreshes only the computed parts. */
(function (B) {
  const { onLeave, ctl } = B;
  function h(tag, props, ...kids) {      // B.h, but data-* attributes (which B.h refuses) are set here
    const p = {}, dd = {};
    for (const k in (props || {})) (k.startsWith('data-') ? dd : p)[k] = props[k];
    const n = B.h(tag, p, ...kids);
    for (const k in dd) n.setAttribute(k, String(dd[k]));
    return n;
  }
  const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,79}$/;
  const NEG = /^-(\d+\.?\d*|\.\d+)$/;
  const CTX_MIN = 512, CTX_MAX = 2000000, QUICK = [8192, 16384, 32768, 65536];
  const SAMP = [['temperature', 'temperature', '0 to 2, often 0 to 1'], ['top_p', 'top_p', '0 to 1'], ['top_k', 'top_k', 'whole number, 0 = off'], ['min_p', 'min_p', '0 to 1'], ['repeat_penalty', 'repeat_penalty', '1 = off, usually 1 to 1.3']];
  const MANAGED = ['path', 'endpoint', 'api_model', 'api_key_env', 'max_tokens_field', 'drop_fields', 'mmproj', 'ctx', 'args', 'sampling', 'system_prefix', 'final_reask', 'reasoning_budget_pin'];
  const HOSTED = 'Hosted endpoints';
  const BLOCKED = "Editing is only possible on the PC that runs the dashboard";
  let KEEP = null;      // unsaved edits kept while the person visits another page

  const isFlag = (t) => t.startsWith('-') && !NEG.test(t);
  const flagKey = (t) => t.split('=')[0];
  const quote = (a) => (/^[\w.,:=/+@%-]+$/.test(a) ? a : "'" + a.replace(/'/g, "'\\''") + "'");
  function rowsOf(tokens) {         // a token starting with - begins a row; the next token is its value unless it is another flag; the rest are raw rows
    const rows = [];
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (isFlag(t)) {
        const r = { flag: t, val: null };
        if (i + 1 < tokens.length && !isFlag(tokens[i + 1])) r.val = tokens[++i];
        rows.push(r);
      } else rows.push({ flag: null, val: t });
    }
    return rows;
  }
  const tokensOf = (rows) => { const o = []; for (const r of rows) { if (r.flag !== null) o.push(r.flag); if (r.val !== null) o.push(r.val); } return o; };
  const rowText = (r) => tokensOf([r]).map(quote).join(' ');
  const clone = (x) => JSON.parse(JSON.stringify(x));
  const fileOf = (p) => String(p || '').split(/[\\/]/).pop() || String(p || '');
  const gb = (x) => (typeof x === 'number' ? x.toFixed(1) + ' GB' : '');

  function toDraft(name, e) {
    const s = e.sampling || {}, samp = {};
    for (const [k] of SAMP) samp[k] = s[k] === undefined || s[k] === null ? '' : String(s[k]);
    const extra = {}; for (const k of Object.keys(e)) if (!MANAGED.includes(k)) extra[k] = e[k];
    return { name, kind: e.endpoint !== undefined ? 'remote' : 'local', path: e.path || '', mmproj: e.mmproj || '', endpoint: e.endpoint || '', api_model: e.api_model || '', api_key_env: e.api_key_env || '',
      max_tokens_field: e.max_tokens_field || '', drop_fields: (e.drop_fields || []).join(', '), ctx: (e.ctx || []).slice(), rows: rowsOf(e.args || []), raw: false, rawText: '', hadArgs: 'args' in e,
      samp, prefix: e.system_prefix || '', reask: e.final_reask === undefined || e.final_reask === null ? '1' : String(e.final_reask), pin: e.reasoning_budget_pin === true, extra };
  }
  const blank = () => toDraft('', { ctx: [32768], path: '' });
  function curTokens(d) { return d.raw ? (d.rawText === '' ? [] : d.rawText.split(/\r?\n/)) : tokensOf(d.rows); }
  const curRows = (d) => (d.raw ? rowsOf(curTokens(d)) : d.rows);
  const ctxOk = (c) => typeof c === 'number' && Number.isInteger(c) && c >= CTX_MIN && c <= CTX_MAX;
  function toEntry(d) {
    const e = Object.assign({}, d.extra);
    if (d.kind === 'local') { delete e.server; e.path = d.path.trim(); if (d.mmproj.trim()) e.mmproj = d.mmproj.trim(); }
    else {
      e.endpoint = d.endpoint.trim(); e.api_model = d.api_model.trim();
      if (d.api_key_env.trim()) e.api_key_env = d.api_key_env.trim();
      if (d.max_tokens_field.trim()) e.max_tokens_field = d.max_tokens_field.trim();
      const df = d.drop_fields.split(',').map((x) => x.trim()).filter(Boolean); if (df.length) e.drop_fields = df;
    }
    e.ctx = d.ctx.slice();
    const tk = curTokens(d); if (tk.length || d.hadArgs) e.args = tk;
    const s = {}; for (const [k] of SAMP) if (d.samp[k].trim() !== '') s[k] = Number(d.samp[k]);
    if (Object.keys(s).length) e.sampling = s;
    if (d.prefix !== '') e.system_prefix = d.prefix;
    if (d.pin) e.reasoning_budget_pin = true;     // absent means false
    if (d.reask !== '1') e.final_reask = Number(d.reask);    // absent means 1, so the default is never written
    return e;
  }
  function validate(d, names, self) {      // field -> message; rows -> messages by row index (row mode)
    const err = {}, rowErr = [];
    if (!NAME_RE.test(d.name)) err.name = 'Use letters, digits and . _ + - only, starting with a letter or digit (up to 80 characters).';
    else if (d.name !== self && names.includes(d.name)) err.name = 'An entry named "' + d.name + '" already exists.';
    if (d.kind === 'local') { if (!d.path.trim()) err.path = 'A model file path is required.'; }
    else {
      if (!d.endpoint.trim()) err.endpoint = 'An endpoint URL is required.';
      else if (/^[a-z][a-z0-9+.-]*:\/\/[^\/?#]*@/i.test(d.endpoint.trim())) err.endpoint = "Do not put a user name, password or key in the URL: name the key's environment variable in the field below.";
      if (!d.api_model.trim()) err.api_model = 'The model name sent to the endpoint is required.';
    }
    if (!d.ctx.length) err.ctx = 'Add at least one context size.';
    else { const bad = d.ctx.filter((c) => !ctxOk(c)); if (bad.length) err.ctx = 'Context sizes are whole numbers from 512 to 2,000,000. Not valid: ' + bad.join(', ') + '.'; }
    for (const [k, l] of SAMP) { const v = d.samp[k].trim(); if (v !== '' && !Number.isFinite(Number(v))) err['samp_' + k] = l + ' must be a number or empty.'; }
    if (d.raw) { curTokens(d).forEach((t, i) => { if (t === '' && !err.args) err.args = 'Line ' + (i + 1) + ' is empty: every line is one argument.'; }); }
    else d.rows.forEach((r, i) => { if ((r.flag !== null && r.flag === '') || (r.val !== null && r.val === '')) { rowErr[i] = 'Empty argument: fill it in or remove the row.'; err.args = err.args || 'Some arguments are empty.'; } });
    return { err, rowErr, ok: !Object.keys(err).length };
  }
  function diff(o, c) {       // before/after in plain words
    const out = [], one = (l, a, b) => { if (a !== b) out.push(l + ': ' + (a === '' ? '(empty)' : a) + ' -> ' + (b === '' ? '(empty)' : b)); };
    one('name', o.name, c.name); one('runs on', o.kind === 'local' ? 'local model file' : 'hosted endpoint', c.kind === 'local' ? 'local model file' : 'hosted endpoint');
    for (const k of ['path', 'mmproj', 'endpoint', 'api_model', 'api_key_env', 'max_tokens_field', 'drop_fields']) if ((o.kind === c.kind || (k === 'path' || k === 'mmproj') === (c.kind === 'local')) && true) one(k, String(o[k]).trim(), String(c[k]).trim());
    if (o.ctx.join(',') !== c.ctx.join(',')) out.push('ctx: ' + o.ctx.join(', ') + ' -> ' + c.ctx.join(', '));
    const ot = curTokens(o), ct = curTokens(c);
    if (ot.join('\n') !== ct.join('\n')) {
      const O = rowsOf(ot), C = rowsOf(ct), rm = O.map(rowText), ad = C.map(rowText);
      for (const t of C.map(rowText)) { const i = rm.indexOf(t); if (i >= 0) { rm.splice(i, 1); const j = ad.indexOf(t); ad.splice(j, 1); } }
      const used = new Set();
      for (const rt of rm.slice()) {
        const f = flagKey(rt.split(' ')[0]), j = ad.findIndex((a, n) => !used.has(n) && flagKey(a.split(' ')[0]) === f);
        if (j >= 0 && rt.startsWith('-')) { used.add(j); out.push('args: ' + rt + ' -> ' + ad[j]); rm.splice(rm.indexOf(rt), 1); }
      }
      const ad2 = ad.filter((a, n) => !used.has(n));
      for (const t of ad2) out.push('args: added ' + t);
      for (const t of rm) out.push('args: removed ' + t);
      if (!ad2.length && !rm.length && !used.size) out.push('args: reordered');
    }
    for (const [k] of SAMP) one(k, o.samp[k].trim(), c.samp[k].trim());
    one('re-ask forced final', o.reask, c.reask);
    one('keep own thinking budget', String(!!o.pin), String(!!c.pin));
    if (o.prefix !== c.prefix) out.push('system prefix: ' + o.prefix.length + ' -> ' + c.prefix.length + ' characters');
    return out;
  }

  function view() {
    let data = null, info = null, etag = '', sel = null, isNew = false, d = blank(), o = clone(d), filter = '', conflict = false, inUse = null, showBackups = false, msg = '', note = '', ui = null;
    const head = h('div', { class: 'panel ce-head' }), banner = h('div', { class: 'ce-banner' });
    const listBox = h('div', { class: 'ce-list' }), filt = h('input', { type: 'text', class: 'wide', placeholder: 'Filter by name, file or argument', 'aria-label': 'filter entries' });
    filt.setAttribute('spellcheck', 'false');
    const listPane = h('div', { class: 'ce-listpane' }, h('button', { class: 'btn primary ce-new', type: 'button', on: { click: () => choose(null, true) } }, 'New entry'), filt, listBox);
    const wrap = h('details', { class: 'ce-listwrap', open: true }, h('summary', {}, 'Entries'), listPane);
    const editor = h('div', { class: 'ce-editor', tabindex: '0' });
    const body = h('div', { class: 'ce-body' }, wrap, editor);
    const root = h('div', { class: 'ce' }, head, banner, body);
    const mq = window.matchMedia('(max-width: 999px)');
    const names = () => (data ? data.models.map((m) => m.name) : []);
    const dirty = () => !!ui && (sel !== null || isNew) && JSON.stringify(clone(d)) !== JSON.stringify(o);
    const saved = () => (data && sel !== null ? data.models.find((m) => m.name === sel) : null);
    const guard = () => !dirty() || window.confirm('You have unsaved changes' + (d.name ? ' to "' + d.name + '"' : '') + '. Discard them?');
    const onUnload = (e) => { if (dirty()) { e.preventDefault(); e.returnValue = ''; } };
    window.addEventListener('beforeunload', onUnload);
    onLeave(() => { window.removeEventListener('beforeunload', onUnload); KEEP = dirty() ? { sel, isNew, d: clone(d), o: clone(o) } : null; });

    function gate(text) { root.replaceChildren(h('div', { class: 'panel' }, h('div', { class: 'label' }, 'Config editor'), h('p', {}, text))); }
    async function api(path, b) { const r = await ctl.api('/api/control/config/' + path, Object.assign({ etag }, b)); return r; }
    function adopt(j) { data = j; etag = j.etag; }

    // ---------------------------------------------------------------- header, backups
    function paintHead() {
      const active = (info && info.active) || (data && data.models.some((m) => m.used_by && (m.used_by.running || m.used_by.waiting > 0)));
      head.replaceChildren(h('div', { class: 'toolbar2 ce-headrow' }, h('span', { class: 'label' }, 'Config editor'), h('span', { class: 'mono' }, fileOf(data.file)), h('span', { class: 'meta', title: data.file }, data.models.length + (data.models.length === 1 ? ' model' : ' models')),
        h('button', { class: 'btn', type: 'button', 'aria-expanded': String(showBackups), on: { click: () => { showBackups = !showBackups; paintHead(); } } }, 'Backups'),
        data.writable === false ? h('span', { class: 'badge warn' }, 'read-only file') : null),
        active ? h('div', { class: 'note' }, 'A benchmark is running. Changes apply to runs that start after you save.') : null,
        note ? h('div', { class: 'note' }, note) : null,
        showBackups ? backupsPanel() : null);
    }
    function backupsPanel() {
      const bs = (data.backups || []).slice().sort((a, b) => b.t - a.t);
      const when = (t) => new Date((t > 1e11 ? t : t * 1000)).toLocaleString();
      return h('div', { class: 'ce-backups' }, h('div', { class: 'label' }, 'Backups, newest first'),
        bs.length ? bs.map((b) => h('div', { class: 'ce-backup' }, h('span', {}, when(b.t)), h('span', { class: 'meta' }, b.name),
          h('button', { class: 'btn', type: 'button', on: { click: () => restore(b) } }, 'Restore'))) : h('div', { class: 'dim' }, 'No backups yet. One is made before each change.'));
    }
    async function restore(b) {
      if (!guard()) return;
      if (!window.confirm('Restore the backup from ' + new Date((b.t > 1e11 ? b.t : b.t * 1000)).toLocaleString() + '? The current file is backed up first.')) return;
      const r = await api('restore-backup', { backup: b.name });
      if (!r.ok) { if (r.status === 409 && r.j.etag) conflict = true; msg = r.j.error || ('HTTP ' + r.status); paintBanner(); if (ui) ui.setMsg(msg); else note = msg; paintHead(); return; }
      adopt(r.j); note = 'Restored. The previous file was backed up.'; showBackups = false;
      const still = sel !== null && names().includes(sel);
      if (!still) { sel = null; isNew = false; }
      loadSel(); paintHead(); paintList(); paintBanner();
    }

    // ---------------------------------------------------------------- list
    function groupsOf() {
      const f = filter.trim().toLowerCase(), g = new Map();
      for (const m of data.models) {
        const e = m.entry, hay = [m.name, e.path || '', e.endpoint || '', e.api_model || '', (e.args || []).join(' ')].join(' ').toLowerCase();
        if (f && !hay.includes(f)) continue;
        const key = m.remote ? HOSTED : fileOf(e.path);
        if (!g.has(key)) g.set(key, { title: key, remote: !!m.remote, exists: m.file_exists, gb: m.file_gb, items: [] });
        g.get(key).items.push(m);
      }
      return [...g.values()].sort((a, b) => (a.remote - b.remote) || a.title.localeCompare(b.title));
    }
    function paintList() {
      const kids = [];
      if (isNew) kids.push(h('div', { class: 'ce-group' }, rowEl({ name: d.name || '(new entry)', entry: { ctx: d.ctx }, remote: d.kind === 'remote', problems: [], used_by: {} }, true)));
      const gs = groupsOf();
      for (const g of gs) {
        kids.push(h('div', { class: 'ce-group' }, h('div', { class: 'ce-gtitle', title: g.title }, h('span', { class: 'mono' }, g.title),
          g.remote ? null : h('span', { class: 'meta' }, ' ' + gb(g.gb)), !g.remote && g.exists === false ? h('span', { class: 'badge err' }, 'file missing') : null),
          g.items.slice().sort((a, b) => a.name.localeCompare(b.name)).map((m) => rowEl(m, false))));
      }
      if (!gs.length && !isNew) kids.push(h('div', { class: 'dim' }, filter ? 'No entry matches the filter.' : 'No entries yet.'));
      listBox.replaceChildren(...kids);
    }
    function rowEl(m, fresh) {
      const e = m.entry, u = m.used_by || {}, profile = e.sampling || e.system_prefix, cur = fresh || (m.name === sel && !isNew), mark = cur && dirty();
      return h('button', { class: 'ce-item' + (cur ? ' sel' : ''), type: 'button', 'data-name': m.name, 'aria-current': cur ? 'true' : null, on: { click: () => { if (!fresh) choose(m.name, false); } } },
        h('span', { class: 'ce-iname' }, m.name), h('span', { class: 'ce-ictx' }, (e.ctx || []).map((c) => h('span', { class: 'ce-chip' }, String(c)))),
        h('span', { class: 'ce-marks' }, m.remote ? h('span', { class: 'badge' }, 'REMOTE') : null, profile ? h('span', { class: 'badge' }, 'profile') : null,
          (m.problems || []).length ? h('span', { class: 'ce-dot bad', title: m.problems.join('\n'), 'aria-label': 'problems: ' + m.problems.join('; ') }, '') : null,
          u.running || u.waiting > 0 ? h('span', { class: 'badge warn' }, 'in use') : null,
          mark ? h('span', { class: 'ce-dot edit', title: 'unsaved edits', 'aria-label': 'unsaved edits' }, '') : null));
    }
    filt.addEventListener('input', () => { filter = filt.value; paintList(); });

    function choose(name, fresh) {
      if (!guard()) return;
      sel = fresh ? null : name; isNew = !!fresh; msg = ''; inUse = null; conflict = false; paintBanner(); loadSel(); paintList();
      if (mq.matches) wrap.open = false;
    }
    function loadSel() {
      const m = saved();
      if (m) { d = toDraft(m.name, m.entry); } else if (isNew) d = blank(); else d = blank();
      o = clone(d); buildEditor();
    }

    // ---------------------------------------------------------------- editor
    function paintBanner() {
      banner.replaceChildren(conflict ? h('div', { class: 'ce-conflict', role: 'alert' }, h('strong', {}, 'The configuration was changed outside this page. '),
        h('button', { class: 'btn', type: 'button', on: { click: reloadKeep } }, 'Reload (keeps your edits to this entry)')) : null);
    }
    async function reloadKeep() {
      const r = await ctl.api('/api/config-editor');
      if (!r.ok) { msg = r.j.error || ('HTTP ' + r.status); if (ui) ui.setMsg(msg); return; }
      const mine = dirty() ? clone(d) : null, was = clone(o), was_sel = sel;
      adopt(r.j); conflict = false; inUse = null; msg = '';
      const m = saved();
      if (m) {
        d = toDraft(m.name, m.entry); o = clone(d);
        if (mine) {      // re-apply the fields the person changed
          const fields = ['name', 'kind', 'path', 'mmproj', 'endpoint', 'api_model', 'api_key_env', 'max_tokens_field', 'drop_fields', 'ctx', 'prefix', 'reask', 'pin'];
          for (const k of fields) if (JSON.stringify(mine[k]) !== JSON.stringify(was[k])) d[k] = mine[k];
          if (curTokens(mine).join('\n') !== curTokens(was).join('\n')) { d.rows = clone(mine.raw ? rowsOf(curTokens(mine)) : mine.rows); d.raw = false; }
          for (const [k] of SAMP) if (mine.samp[k] !== was.samp[k]) d.samp[k] = mine.samp[k];
        }
      } else if (mine) { sel = null; isNew = true; d = mine; o = blank(); o.name = ''; note = 'The entry "' + was_sel + '" no longer exists in the file; it can be saved as a new entry.'; }
      else { sel = null; isNew = false; d = blank(); o = clone(d); }
      buildEditor(); paintHead(); paintList(); paintBanner();
    }

    function buildEditor() {
      if (sel === null && !isNew) { ui = null; editor.replaceChildren(h('div', { class: 'ce-empty dim' }, 'Select an entry on the left, or press "New entry".')); return; }
      const errEls = {}, E = (k) => (errEls[k] = h('div', { class: 'ce-err', role: 'status' }));
      const field = (label, hint, ctrl, key) => h('div', { class: 'ce-field' }, h('label', {}, h('span', { class: 'ce-flabel' }, label), ctrl), h('div', { class: 'ce-hint' }, hint), key ? E(key) : null);
      const text = (key, cls, ph) => { const i = h('input', { type: 'text', class: 'wide ' + (cls || ''), value: d[key], placeholder: ph || '', 'aria-label': key }); i.setAttribute('spellcheck', 'false'); i.addEventListener('input', () => { d[key] = i.value; derive(); }); return i; };
      const sec = (title, ...k) => h('section', { class: 'ce-sec' }, h('div', { class: 'label' }, title), ...k);

      // name
      const nameIn = text('name', 'mono', 'for example qwen3-8b-q4');
      const secName = sec('Name', field('Entry name', 'This is the name you pass to --models. Changing it renames the entry.', nameIn, 'name'));
      // runs on
      const kindBtn = (v, l) => h('button', { class: 'btn ce-seg', type: 'button', 'data-kind': v, on: { click: () => { d.kind = v; paintKind(); derive(); } } }, l);
      const kb = [kindBtn('local', 'Local model file'), kindBtn('remote', 'Hosted endpoint')];
      const pathIn = text('path', 'mono', 'C:\\models\\name.gguf'), pathSt = h('div', { class: 'ce-hint', 'data-role': 'pathstatus' });
      const localBox = h('div', {}, field('Model file (path)', 'The GGUF file llama-server loads. A relative path is read from the models folder.', pathIn, 'path'), pathSt,
        field('Projector file (mmproj)', 'only for vision models; leave empty otherwise', text('mmproj', 'mono'), 'mmproj'));
      const envSt = h('div', { class: 'ce-hint', 'data-role': 'envstatus' });
      const remoteBox = h('div', {}, field('Endpoint URL', 'The OpenAI-compatible base URL, for example https://api.example.com/v1.', text('endpoint', 'mono'), 'endpoint'),
        field('Model name at the endpoint', 'Sent as "model" in every request.', text('api_model', 'mono'), 'api_model'),
        field('API key variable', 'The NAME of an environment variable that holds the key.', text('api_key_env', 'mono'), 'api_key_env'), envSt,
        h('div', { class: 'ce-hint' }, 'The key itself is never stored in the configuration and never shown here.'),
        field('Max tokens field (optional)', 'The request field that limits the reply length, when the endpoint does not use max_tokens.', text('max_tokens_field', 'mono'), 'max_tokens_field'),
        field('Fields to drop (optional)', 'Request fields the endpoint rejects, comma separated, for example top_k, min_p.', text('drop_fields', 'mono'), 'drop_fields'));
      function paintKind() { kb.forEach((b) => { const on = b.dataset.kind === d.kind; b.classList.toggle('primary', on); b.setAttribute('aria-pressed', String(on)); }); localBox.hidden = d.kind !== 'local'; remoteBox.hidden = d.kind !== 'remote'; }
      const secRun = sec('Runs on', h('div', { class: 'ce-segs' }, kb), localBox, remoteBox);
      // ctx
      const chips = h('div', { class: 'ce-chips' }), ctxIn = h('input', { type: 'text', placeholder: 'e.g. 24576', 'aria-label': 'add context size' }), ctxErr = E('ctx');
      const addCtx = (v) => { const s = String(v).trim().replace(/[,_ ]/g, ''); if (!s) return; const n = /^\d+$/.test(s) ? Number(s) : s; if (!d.ctx.includes(n)) d.ctx.push(n); d.ctx.sort((a, b) => (typeof a === 'number' ? a : Infinity) - (typeof b === 'number' ? b : Infinity)); ctxIn.value = ''; paintCtx(); derive(); };
      function paintCtx() { chips.replaceChildren(...d.ctx.map((c) => h('span', { class: 'ce-chip big' + (ctxOk(c) ? '' : ' bad') }, String(c), h('button', { class: 'ce-x', type: 'button', 'aria-label': 'remove context size ' + c, title: 'remove', on: { click: () => { d.ctx = d.ctx.filter((x) => x !== c); paintCtx(); derive(); } } }, 'x')))); }
      ctxIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); addCtx(ctxIn.value); } });
      const secCtx = sec('Context sizes', h('div', { class: 'ce-hint' }, 'Each size is benchmarked as its own run. Whole numbers from 512 to 2,000,000 tokens.'), chips,
        h('div', { class: 'toolbar2' }, ctxIn, h('button', { class: 'btn', type: 'button', on: { click: () => addCtx(ctxIn.value) } }, 'Add'), QUICK.map((q) => h('button', { class: 'btn', type: 'button', 'data-quick': q, on: { click: () => addCtx(q) } }, String(q)))), ctxErr);
      // args
      const rowsBox = h('div', { class: 'ce-rows' }), rawIn = h('textarea', { class: 'wide mono', rows: 8, 'aria-label': 'arguments, one per line' }), argErr = E('args');
      rawIn.setAttribute('spellcheck', 'false');
      rawIn.addEventListener('input', () => { d.rawText = rawIn.value; derive(); });
      const modeBtn = h('button', { class: 'btn', type: 'button', 'aria-pressed': 'false', on: { click: () => { if (d.raw) { d.rows = rowsOf(curTokens(d)); d.raw = false; } else { d.rawText = tokensOf(d.rows).join('\n'); d.raw = true; } paintArgs(); derive(); } } }, 'Raw');
      const addFlag = h('input', { type: 'text', class: 'mono', placeholder: '--flag', 'aria-label': 'new argument flag' }), addVal = h('input', { type: 'text', class: 'mono', placeholder: 'value (optional)', 'aria-label': 'new argument value' }), addErr = h('div', { class: 'ce-err' });
      const doAdd = () => {
        const f = addFlag.value.trim(), v = addVal.value;
        if (!f && !v) return;
        if (f && !isFlag(f)) { addErr.textContent = 'A flag starts with - (for example --cache-ram).'; return; }
        addErr.textContent = ''; d.rows.push(f ? { flag: f, val: v === '' ? null : v } : { flag: null, val: v }); addFlag.value = ''; addVal.value = ''; paintRows(); derive(); addFlag.focus();
      };
      for (const i of [addFlag, addVal]) { i.setAttribute('spellcheck', 'false'); i.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); doAdd(); } }); }
      let rowEls = [];
      function paintRows() {
        rowEls = d.rows.map((r, i) => {
          const note2 = h('span', { class: 'ce-over' }), err = h('span', { class: 'ce-err' });
          const mk = (key, ph, label) => { const x = h('input', { type: 'text', class: 'mono', value: r[key] === null ? '' : r[key], placeholder: ph, 'aria-label': label }); x.setAttribute('spellcheck', 'false'); x.addEventListener('input', () => { r[key] = (x.value === '' && key === 'val' && r.flag !== null) ? null : x.value; derive(); }); return x; };
          const move = (dx) => () => { const j = i + dx; if (j < 0 || j >= d.rows.length) return; d.rows.splice(j, 0, d.rows.splice(i, 1)[0]); paintRows(); derive(); };
          const el = h('div', { class: 'ce-row' + (r.flag === null ? ' raw' : '') },
            r.flag === null ? h('span', { class: 'ce-rawtag', title: 'a token that is not a flag or a flag value' }, 'raw') : mk('flag', '--flag', 'flag ' + (i + 1)), mk('val', r.flag === null ? 'token' : 'value (none)', 'value ' + (i + 1)),
            h('span', { class: 'ce-rowbtns' }, h('button', { class: 'btn', type: 'button', title: 'move up', 'aria-label': 'move up', on: { click: move(-1) } }, '^'), h('button', { class: 'btn', type: 'button', title: 'move down', 'aria-label': 'move down', on: { click: move(1) } }, 'v'),
              h('button', { class: 'btn', type: 'button', title: 'remove this argument', 'aria-label': 'remove argument', on: { click: () => { d.rows.splice(i, 1); paintRows(); derive(); } } }, 'x')), note2, err);
          return { el, note: note2, err };
        });
        rowsBox.replaceChildren(...rowEls.map((x) => x.el), d.rows.length ? '' : h('div', { class: 'dim' }, 'No arguments: the base arguments apply unchanged.'));
      }
      const baseBox = h('div', { class: 'ce-base' });
      function paintArgs() { modeBtn.textContent = d.raw ? 'Rows' : 'Raw'; modeBtn.setAttribute('aria-pressed', String(d.raw)); rowsBox.hidden = addRow.hidden = d.raw; rawIn.hidden = !d.raw; if (d.raw) rawIn.value = d.rawText; else paintRows(); }
      const addRow = h('div', { class: 'ce-addrow' }, addFlag, addVal, h('button', { class: 'btn', type: 'button', on: { click: doAdd } }, 'Add argument'));
      const preview = h('div', { class: 'ce-preview mono', 'data-role': 'preview' });
      const secArgs = sec('Server arguments', h('div', { class: 'ce-hint' }, 'Passed to llama-server after the base arguments, so a flag here replaces the same flag in the base.'),
        h('div', { class: 'ce-args' }, h('div', {}, h('div', { class: 'toolbar2' }, h('span', { class: 'ce-sub' }, 'This entry'), modeBtn), rowsBox, addRow, addErr, rawIn, argErr), baseBox),
        h('div', { class: 'ce-sub' }, 'Effective command'), preview, h('div', { class: 'ce-hint' }, 'The benchmark adds the model, the context size and the port itself.'));
      // sampling
      const sampIn = {}, secSamp = sec('Sampling profile', h('div', { class: 'ce-hint' }, 'Optional. Leave a field empty to use the server default. A profile makes results comparable only with runs that used the same one.'),
        h('div', { class: 'ce-samp' }, SAMP.map(([k, l, hint]) => { const i = h('input', { type: 'number', step: 'any', value: d.samp[k], 'aria-label': l }); sampIn[k] = i; i.addEventListener('input', () => { d.samp[k] = i.value; derive(); }); return field(l, hint, i, 'samp_' + k); })));
      const pre = h('textarea', { class: 'wide', rows: 4, 'aria-label': 'system prefix' }), preN = h('span', { class: 'meta' });
      pre.value = d.prefix; pre.addEventListener('input', () => { d.prefix = pre.value; derive(); });
      const secPre = sec('System prefix', h('div', { class: 'ce-hint' }, 'Optional text placed at the start of every system prompt for this entry.'), pre, preN);
      const reaskSel = h('select', { 'aria-label': 're-ask forced final' }, ...[['0', '0 (off)'], ['1', '1 (default)'], ['2', '2']].map(([v, l]) => h('option', { value: v }, l)));
      reaskSel.value = d.reask; reaskSel.addEventListener('change', () => { d.reask = reaskSel.value; derive(); });
      const secReask = sec('Re-ask forced final', field('Re-ask forced final', 'How many times a forced final answer is asked again when the model gives none. Default 1; the key is only written when you change it.', reaskSel));
      const pinBox = h('input', { type: 'checkbox', 'aria-label': 'keep own thinking budget' });
      pinBox.checked = !!d.pin; pinBox.addEventListener('change', () => { d.pin = pinBox.checked; derive(); });
      const secPin = sec('Thinking budget', field("Keep this model's own thinking budget (ignore the global setting)", "Ticked: this entry's own --reasoning-budget is used even when the global thinking budget is on. Only written when ticked.", pinBox));
      // info about the saved entry
      const infoBox = h('div', { class: 'ce-info' });
      // action bar
      const chgList = h('div', { class: 'ce-chglist' }), chgSum = h('summary', {}, '0 changes'), chg = h('details', { class: 'ce-chg' }, chgSum, chgList);
      const msgEl = h('span', { class: 'ce-msg', role: 'status' }), extra = h('span', { class: 'ce-extra' });
      const bSave = h('button', { class: 'btn primary', type: 'button', on: { click: doSave } }, 'Save'), bRev = h('button', { class: 'btn', type: 'button', on: { click: () => { if (!dirty() || window.confirm('Discard your unsaved changes?')) { msg = ''; inUse = null; loadSel(); paintList(); } } } }, 'Revert'),
        bDup = h('button', { class: 'btn', type: 'button', on: { click: doDup } }, 'Duplicate'), bDel = h('button', { class: 'btn danger', type: 'button', on: { click: () => doDel(false) } }, 'Delete');
      const bar = h('div', { class: 'ce-bar' }, chg, msgEl, extra, h('span', { class: 'ce-barbtns' }, bSave, bRev, bDup, bDel));

      function derive() {
        const v = validate(d, names(), sel), c = diff(o, d), has = dirty();
        for (const k in errEls) errEls[k].textContent = v.err[k] || '';
        errEls.args.textContent = v.err.args || '';
        // path / env status
        if (d.kind === 'local') {
          const p = d.path.trim(), m = data.models.find((x) => !x.remote && x.entry.path === p);
          pathSt.textContent = !p ? '' : m ? (m.file_exists ? 'File found' + (m.file_gb ? ', ' + gb(m.file_gb) : '') + '.' : 'File not found: it can still be saved.') : 'Not checked yet: the file is looked up after you save.';
          pathSt.className = 'ce-hint' + (m && !m.file_exists ? ' warn' : '');
        } else {
          const m = saved(), same = m && m.entry.api_key_env === d.api_key_env.trim();
          envSt.textContent = !d.api_key_env.trim() ? 'No key variable: requests are sent without a key.' : same ? (m.key_env_set ? "set in the dashboard's environment" : 'not set in the dashboard\'s environment') : 'Checked after you save.';
        }
        // arguments: base overlay, overrides, preview
        const rows = curRows(d), mine = new Set(rows.filter((r) => r.flag !== null).map((r) => flagKey(r.flag))), base = rowsOf(data.base.base_args || []);
        const bmap = new Map(base.filter((r) => r.flag !== null).map((r) => [flagKey(r.flag), r]));
        baseBox.replaceChildren(h('div', { class: 'ce-sub' }, 'Base arguments (every model)'), h('div', { class: 'ce-hint' }, 'Read-only. Set in the configuration file under base_args.'),
          ...(base.length ? base.map((r) => h('div', { class: 'ce-brow mono' + (r.flag !== null && mine.has(flagKey(r.flag)) ? ' struck' : '') }, rowText(r), r.flag !== null && mine.has(flagKey(r.flag)) ? h('span', { class: 'ce-over' }, ' overridden by this entry') : null)) : [h('div', { class: 'dim' }, 'none')]));
        if (!d.raw) rowEls.forEach((x, i) => { const r = d.rows[i], b = r && r.flag !== null && r.flag !== '' ? bmap.get(flagKey(r.flag)) : null; x.note.textContent = b ? 'overrides base: ' + (b.val === null ? b.flag : b.val) : ''; x.err.textContent = v.rowErr[i] || ''; });
        const pv = [h('span', {}, data.base.llama_server || 'llama-server')];
        for (const r of base) pv.push(' ', h('span', { class: r.flag !== null && mine.has(flagKey(r.flag)) ? 'struck' : '' }, rowText(r)));
        for (const r of rows) pv.push(' ', h('span', { class: 'mine' }, rowText(r)));
        preview.replaceChildren(...pv);
        preN.textContent = d.prefix.length + ' characters';
        // action bar
        chgSum.textContent = c.length + (c.length === 1 ? ' change' : ' changes');
        chgList.replaceChildren(...c.map((x) => h('div', { class: 'mono' }, x)), c.length ? '' : h('div', { class: 'dim' }, 'Nothing changed.'));
        const can = v.ok && has && data.writable !== false && !conflict;
        bSave.disabled = !can; bSave.title = data.writable === false ? 'the file is read-only' : !v.ok ? 'fix the marked fields first' : !has ? 'no unsaved changes' : conflict ? 'reload first' : 'Ctrl+S';
        bRev.disabled = !has; bDup.disabled = isNew; bDel.disabled = isNew;
        const m0 = saved(); infoBox.replaceChildren(
          m0 && (m0.problems || []).length ? h('div', { class: 'ce-problems' }, m0.problems.map((p) => h('div', {}, 'Problem: ' + p))) : null,
          m0 && m0.used_by && (m0.used_by.running || m0.used_by.waiting > 0) ? h('div', { class: 'note' }, 'In use: ' + (m0.used_by.running ? m0.used_by.running + ' running' : '') + (m0.used_by.running && m0.used_by.waiting ? ', ' : '') + (m0.used_by.waiting ? m0.used_by.waiting + ' waiting in the queue' : '') + '. Renaming or deleting it is refused while it is in use.') : null);
        paintList();
      }
      async function doSave() {
        const v = validate(d, names(), sel); if (!v.ok) return;
        msg = ''; setMsg('Saving...');
        const body = { name: d.name, entry: toEntry(d) }; if (sel !== null && sel !== d.name) body.rename_from = sel;
        const r = await api('save-entry', body);
        if (!r.ok) { if (r.status === 409 && r.j.etag && !r.j.running) { conflict = true; paintBanner(); } setMsg(r.j.error || ('HTTP ' + r.status), true); derive(); return; }
        adopt(r.j); sel = d.name; isNew = false; conflict = false; msg = 'Saved.'; loadSel(); paintHead(); paintList(); paintBanner();
      }
      async function doDup() {
        if (sel === null || !guard()) return;
        const nn = window.prompt('Name for the copy of "' + sel + '"', sel + '-copy'); if (!nn) return;
        const r = await api('duplicate', { name: sel, new_name: nn.trim() });
        if (!r.ok) { if (r.status === 409 && r.j.etag) { conflict = true; paintBanner(); } setMsg(r.j.error || ('HTTP ' + r.status), true); return; }
        adopt(r.j); sel = nn.trim(); msg = 'Duplicated as "' + sel + '".'; loadSel(); paintHead(); paintList();
      }
      async function doDel(force) {
        if (sel === null) return;
        if (!force && !window.confirm('Delete the entry "' + sel + '" from the configuration? You can bring it back from Backups.')) return;
        const body = { name: sel }; if (force) body.force = true;
        const r = await api('delete-entry', body);
        if (!r.ok) {
          if (r.status === 409 && r.j.etag && !r.j.items) { conflict = true; paintBanner(); setMsg(r.j.error, true); return; }
          setMsg(r.j.error || ('HTTP ' + r.status), true);
          if (r.status === 409 && r.j.items) { inUse = r.j; extra.replaceChildren(h('button', { class: 'btn danger', type: 'button', on: { click: () => doDel(true) } }, 'Delete anyway')); }
          return;
        }
        adopt(r.j); const gone = sel; sel = null; isNew = false; note = 'Deleted "' + gone + '".'; loadSel(); paintHead(); paintList();
      }
      function setMsg(t, bad) { msgEl.textContent = t; msgEl.className = 'ce-msg' + (bad ? ' bad' : ''); if (!bad || !inUse) extra.replaceChildren(); }
      ui = { setMsg, derive };

      editor.onkeydown = (e) => { if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) { e.preventDefault(); if (!bSave.disabled) doSave(); } };
      editor.replaceChildren(h('div', { class: 'ce-edhead' }, h('span', { class: 'label' }, isNew ? 'New entry' : 'Editing'), h('span', { class: 'mono' }, isNew ? '' : sel)), infoBox, secName, secRun, secCtx, secArgs, secSamp, secPre, secReask, secPin, bar);
      editor.scrollTop = 0; paintKind(); paintCtx(); paintArgs(); setMsg(msg, false); derive();
    }

    // ---------------------------------------------------------------- load
    async function load() {
      try {
        const i = await ctl.info(); info = i.ok ? i.j : null;
        if (!info || !info.config_editor) { gate(BLOCKED); return; }
        const r = await ctl.api('/api/config-editor');
        if (r.status === 403) { gate(BLOCKED); return; }
        if (r.status === 404) { gate('Control is off: start the dashboard with --control to use the config editor.'); return; }
        if (!r.ok) { gate(r.j.error || ('HTTP ' + r.status)); return; }
        adopt(r.j);
        if (KEEP && (KEEP.isNew || names().includes(KEEP.sel))) {
          sel = KEEP.sel; isNew = KEEP.isNew; d = KEEP.d; o = KEEP.o; note = 'Your unsaved edits to this entry were kept.'; buildEditor();
        } else { buildEditor(); }
        KEEP = null; paintHead(); paintList(); paintBanner();
        if (mq.matches && sel !== null) wrap.open = false;
      } catch (e) { gate('Could not load the configuration: ' + (e && e.message || e)); }
    }
    root.replaceChildren(h('div', { class: 'panel' }, h('div', { class: 'dim' }, 'loading...')));
    load().then(() => { if (data) root.replaceChildren(head, banner, body); });
    return root;
  }
  B.register({ id: 'configedit', order: 1.3, group: 'CONTROL', code: 'CE', label: 'Config editor', view });
})(window.Bench);
