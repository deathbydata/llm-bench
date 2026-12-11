'use strict';
/* Prompts page: saved system prompts (names with numbered versions). Reads GET /api/prompts and /api/prompts/<name>; writes go to /api/control/prompts/<op>.
   Everything stored is user data and is rendered as text only. Hash: #tab=prompts&p=<name>&v=<n>. */
(function (B) {
  const { h, ctl } = B;
  const MAXL = 3000;
  const chars = (s) => [...s].length;
  const secs = (iso) => { const t = Date.parse(iso); return Number.isFinite(t) ? t / 1000 : 0; };
  const pad = (n) => String(n).padStart(2, '0');
  const when = (iso) => { const s = secs(iso); if (!s) return String(iso || ''); const d = new Date(s * 1000); return B.dayLabel(s) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()); };
  const size = (n) => (n < 1024 ? n + ' B' : (n / 1024).toFixed(1) + ' KB');
  const enc = encodeURIComponent;

  // plain longest-common-subsequence over lines; null when too long. rows: {l, r, kind} with kind 'same' or 'chg' (l or r null = no line on that side)
  function diffLines(a, b) {
    const A = a.split('\n'), Z = b.split('\n');
    if (A.length > MAXL || Z.length > MAXL) return null;
    let s = 0; while (s < A.length && s < Z.length && A[s] === Z[s]) s++;
    let ea = A.length, eb = Z.length; while (ea > s && eb > s && A[ea - 1] === Z[eb - 1]) { ea--; eb--; }
    const n = ea - s, m = eb - s, w = m + 1, T = new Uint16Array((n + 1) * w);
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) T[i * w + j] = A[s + i] === Z[s + j] ? T[(i + 1) * w + j + 1] + 1 : Math.max(T[(i + 1) * w + j], T[i * w + j + 1]);
    const rows = []; for (let k = 0; k < s; k++) rows.push({ l: A[k], r: A[k], kind: 'same' });
    let i = 0, j = 0, del = [], add = [];
    const flush = () => { const c = Math.max(del.length, add.length); for (let k = 0; k < c; k++) rows.push({ l: k < del.length ? del[k] : null, r: k < add.length ? add[k] : null, kind: 'chg' }); del = []; add = []; };
    while (i < n || j < m) {
      if (i < n && j < m && A[s + i] === Z[s + j]) { flush(); rows.push({ l: A[s + i], r: Z[s + j], kind: 'same' }); i++; j++; }
      else if (j >= m || (i < n && T[(i + 1) * w + j] >= T[i * w + j + 1])) { del.push(A[s + i]); i++; }
      else { add.push(Z[s + j]); j++; }
    }
    flush();
    for (let k = ea; k < A.length; k++) rows.push({ l: A[k], r: A[k], kind: 'same' });
    return rows;
  }

  function view() {
    let data = null, info = null, detail = null, missing = '', filter = '', cmp = null;
    const cache = new Map();
    const root = h('div', {});
    const listPanel = h('div', { class: 'panel k-panel pr' }), selPanel = h('div', { class: 'panel k-panel pr' }), cmpPanel = h('div', { class: 'panel k-panel pr' });
    const formSlot = h('div', {}), listRows = h('div', {}), skipLine = h('div', { class: 'k-dim' }), errLine = h('div', { class: 'k-fail' });
    const verRows = h('div', {}), detBox = h('div', {}), selHead = h('div', { class: 'k-head' }), selForm = h('div', {});
    selPanel.append(selHead, selForm, h('div', { class: 'k-row k-cols pr-v' }, ['Version', 'Saved', 'By', 'Size', 'Note'].map((t) => h('span', {}, t))), verRows, detBox);
    cmpPanel.hidden = true; selPanel.hidden = true;
    const filterIn = h('input', { type: 'text', class: 'k-field', placeholder: 'filter', 'aria-label': 'filter prompts', on: { input: () => { filter = filterIn.value.trim().toLowerCase(); paintList(); } } });
    const bNew = h('button', { class: 'k-act k-pri', type: 'button', on: { click: () => openForm('new') } }, 'New prompt');
    const count = h('span', { class: 'note' });
    listPanel.append(h('div', { class: 'k-head' }, h('div', { class: 'k-headl' }, h('span', { class: 'label' }, 'prompts'), count), h('div', { class: 'k-headr' }, filterIn, bNew)),
      errLine, formSlot, h('div', { class: 'k-row k-cols pr-l' }, ['Name', 'Versions', 'Saved', 'Note', 'Size', ''].map((t) => h('span', {}, t))), listRows, skipLine);
    root.append(listPanel, selPanel, cmpPanel);

    const why = () => (info ? (info.control ? '' : (info.reason || 'read-only: restart with --control to change saved prompts')) : 'loading...');
    const wbtn = (label, fn, cls) => { const b = h('button', { class: 'k-act ' + (cls || ''), type: 'button', title: why() || false, on: { click: fn } }, label); b.disabled = !!why(); return b; };
    const abtn = (label, fn) => h('button', { class: 'k-act', type: 'button', on: { click: fn } }, label);
    const limit = () => (data && data.limits && data.limits.text_max) || 20000;
    const selName = () => B.S.p || '';
    const selVer = () => { const n = parseInt(B.S.v, 10); return (detail && (detail.versions.find((v) => v.n === n) || detail.versions[detail.versions.length - 1])) || null; };
    const names = () => (data ? data.prompts.map((p) => p.name) : []);

    // ---- data
    async function getDetail(name) {
      if (cache.has(name)) return cache.get(name);
      const r = await ctl.api('/api/prompts/' + enc(name));
      if (!r.ok) return null;
      cache.set(name, r.j); return r.j;
    }
    async function loadList() {
      const r = await ctl.api('/api/prompts');
      if (!r.ok) { errLine.textContent = r.j.error || ('HTTP ' + r.status); return; }
      errLine.textContent = ''; data = r.j; paintList();
    }
    async function loadSel() {
      const name = selName(); detail = null; missing = '';
      if (!name) { selPanel.hidden = true; cmpPanel.hidden = true; return; }
      detail = await getDetail(name);
      if (!detail) missing = 'No saved prompt named "' + name + '".';
      selPanel.hidden = false; paintSel();
    }
    async function reload() { cache.clear(); await loadList(); await loadSel(); if (cmp) await paintCmp(); }
    function pick(name, n) { B.S.p = name; B.S.v = n ? String(n) : ''; B.saveHash(); cmp = null; cmpPanel.hidden = true; selForm.replaceChildren(); loadSel(); paintList(); }
    function pickVer(n) { B.S.v = String(n); B.saveHash(); paintSel(); }

    // ---- forms
    function counter(ta) {
      const c = h('span', { class: 'k-dim' });
      const upd = () => { const n = chars(ta.value); c.textContent = n + ' / ' + limit(); c.className = n > limit() ? 'k-fail' : 'k-dim'; };
      ta.addEventListener('input', upd); upd(); return c;
    }
    // slot: the element the form lives in; run(err) returns true on success
    function mkForm(slot, title, kids, submit, run) {
      const err = h('span', { class: 'k-fail pr-err' });
      const go = h('button', { class: 'btn', type: 'button', on: { click: async () => { go.disabled = true; err.textContent = ''; try { if (await run(err)) slot.replaceChildren(); } finally { go.disabled = false; } } } }, submit);
      slot.replaceChildren(h('div', { class: 'pr-form' }, h('div', { class: 'label' }, title), kids, h('div', { class: 'pr-btns' }, go, abtn('Cancel', () => slot.replaceChildren()), err)));
    }
    async function write(op, body, err) {
      if (why()) { err.textContent = why(); return null; }
      const r = await ctl.api('/api/control/prompts/' + op, body);
      if (!r.ok) { err.textContent = r.j.error || ('HTTP ' + r.status); return null; }
      return r.j;
    }
    const field = (label, el) => h('label', { class: 'pr-fld' }, h('span', { class: 'k-dim' }, label), el);
    function openForm(kind) {
      const name = selName(), v = selVer();
      if (kind === 'new') {
        const nm = h('input', { type: 'text', class: 'k-field', 'aria-label': 'new prompt name' }), ta = h('textarea', { class: 'k-field', rows: 8, 'aria-label': 'prompt text' }), nt = h('input', { type: 'text', class: 'k-field', 'aria-label': 'note' });
        mkForm(formSlot, 'new prompt', [field('Name', nm), field('Text', ta), counter(ta), field('Note', nt)], 'Save', async (err) => {
          const body = { name: nm.value, text: ta.value }; if (nt.value) body.note = nt.value;
          const j = await write('save', body, err); if (!j) return false;
          B.S.p = j.name; B.S.v = String(j.version); B.saveHash(); await reload(); return true;
        });
        return;
      }
      if (!detail) return;
      if (kind === 'edit' && v) {
        const ta = h('textarea', { class: 'k-field', rows: 12, value: v.text, 'aria-label': 'prompt text' }), nt = h('input', { type: 'text', class: 'k-field', 'aria-label': 'note' });
        mkForm(selForm, 'edit "' + name + '" v' + v.n + ' as a new version', [ta, counter(ta), field('Note', nt)], 'Save as new version', async (err) => {
          const body = { name, text: ta.value }; if (nt.value) body.note = nt.value;
          const j = await write('save', body, err); if (!j) return false;
          B.S.v = String(j.version); B.saveHash(); await reload(); return true;
        });
      } else if (kind === 'rename') {
        const nm = h('input', { type: 'text', class: 'k-field', value: name, 'aria-label': 'new name' });
        mkForm(selForm, 'rename "' + name + '"', [field('New name', nm)], 'Rename', async (err) => {
          const j = await write('rename', { name, new_name: nm.value }, err); if (!j) return false;
          B.S.p = j.name; B.saveHash(); await reload(); return true;
        });
      } else if (kind === 'dup' || kind === 'dupv') {
        const nm = h('input', { type: 'text', class: 'k-field', 'aria-label': 'new name' });
        const one = kind === 'dupv' && v;
        mkForm(selForm, one ? 'duplicate "' + name + '" v' + v.n + ' to a new prompt' : 'duplicate all versions of "' + name + '"', [field('New name', nm)], 'Duplicate', async (err) => {
          const body = { name, new_name: nm.value }; if (one) body.version = v.n;
          const j = await write('duplicate', body, err); if (!j) return false;
          B.S.p = j.name; B.S.v = ''; B.saveHash(); await reload(); return true;
        });
      } else if (kind === 'delv' && v) {
        mkForm(selForm, 'delete', [h('div', {}, 'Delete version ' + v.n + ' of "' + name + '"? The version is moved to the trash folder (prompts/.trash); it is not erased.')], 'Delete version ' + v.n, async (err) => {
          const j = await write('delete', { name, version: v.n }, err); if (!j) return false;
          if (j.versions_left === 0) B.S.p = '';
          B.S.v = ''; B.saveHash(); await reload(); return true;
        });
      } else if (kind === 'delp') {
        const c = detail.versions.length;
        mkForm(selForm, 'delete', [h('div', {}, 'Delete the prompt "' + name + '" with all ' + c + (c === 1 ? ' version' : ' versions') + '? The file is moved to the trash folder (prompts/.trash); it is not erased.')], 'Delete prompt', async (err) => {
          const j = await write('delete', { name }, err); if (!j) return false;
          B.S.p = ''; B.S.v = ''; B.saveHash(); await reload(); return true;
        });
      }
    }

    // ---- painting
    function paintList() {
      if (!data) return;
      const rows = data.prompts.filter((p) => !filter || p.name.toLowerCase().includes(filter));
      count.textContent = data.count === rows.length ? data.count + (data.count === 1 ? ' prompt' : ' prompts') : rows.length + ' of ' + data.count;
      const sel = selName();
      if (!rows.length) { listRows.replaceChildren(h('div', { class: 'k-dim pr-empty' }, data.count ? 'no prompt matches the filter' : 'no saved prompts yet')); listRows._kl = null; }
      else {
        if (listRows.firstChild && listRows.firstChild.classList.contains('pr-empty')) listRows.replaceChildren();
        B.keyedList(listRows, rows, { key: (p) => p.name, sig: (p) => JSON.stringify([p, p.name === sel]), rowClass: 'k-row pr-l',
          build: (p) => [h('button', { class: 'k-act pr-nm ' + (p.name === sel ? 'k-ok' : 'k-bright'), type: 'button', title: p.name, on: { click: () => pick(p.name) } }, p.name),
            h('span', { class: 'k-muted' }, String(p.versions)), h('span', { class: 'k-muted' }, when(p.latest_t)), h('span', { class: 'k-dim pr-clip', title: p.latest_note || false }, p.latest_note || ''),
            h('span', { class: 'k-muted' }, size(p.bytes)), h('span', { class: 'k-acts' }, abtn('Open', () => pick(p.name)))] });
      }
      const sk = data.skipped || [];
      skipLine.hidden = !sk.length;
      skipLine.textContent = sk.length ? 'skipped, unreadable: ' + sk.map((s) => s.name || s.file).join(', ') : '';
    }
    function sourceLine(src) {
      if (!src || !Object.keys(src).length) return h('span', { class: 'k-dim' }, 'none');
      const parts = [];
      if (src.recording !== undefined) parts.push(h('span', {}, 'recording ' + src.recording + ' '), h('a', { class: 'k-act k-pri', href: '#tab=live&lf=' + enc(src.recording) }, 'Replay'));
      for (const [k, label] of [['rid', 'request'], ['module', 'test'], ['attempt', 'attempt'], ['model', 'model']]) if (src[k] !== undefined) parts.push(h('span', { class: 'k-muted' }, (parts.length ? ' · ' : '') + label + ' ' + src[k]));
      return h('span', {}, parts);
    }
    function paintSel() {
      selHead.replaceChildren(); verRows.replaceChildren(); verRows._kl = null; detBox.replaceChildren();
      if (!detail) { selHead.append(h('div', { class: 'k-headl' }, h('span', { class: 'k-warn' }, missing))); return; }
      const name = selName(), v = selVer(), vs = detail.versions.slice().reverse();
      selHead.append(h('div', { class: 'k-headl' }, h('span', { class: 'label' }, 'prompt'), h('span', { class: 'k-bright pr-name' }, name), h('span', { class: 'note' }, vs.length + (vs.length === 1 ? ' version' : ' versions'))),
        h('div', { class: 'k-headr k-acts' }, wbtn('Rename', () => openForm('rename')), wbtn('Duplicate', () => openForm('dup')), abtn('Compare', () => openCompare()), wbtn('Delete prompt', () => openForm('delp')), abtn('Close', () => pick('', 0))));
      B.keyedList(verRows, vs, { key: (x) => String(x.n), sig: (x) => JSON.stringify([x, v && x.n === v.n]), rowClass: 'k-row pr-v',
        build: (x) => [h('button', { class: 'k-act ' + (v && x.n === v.n ? 'k-ok' : 'k-bright'), type: 'button', on: { click: () => pickVer(x.n) } }, 'v' + x.n), h('span', { class: 'k-muted' }, when(x.t)),
          h('span', { class: 'k-muted' }, x.saved_by || ''), h('span', { class: 'k-muted' }, chars(x.text) + ' chars'), h('span', { class: 'k-dim pr-clip', title: x.note || false }, x.note || '')] });
      if (!v) return;
      detBox.append(h('div', { class: 'pr-meta' },
        h('span', { class: 'k-dim' }, 'version'), h('span', { class: 'k-bright' }, 'v' + v.n), h('span', { class: 'k-dim' }, 'saved'), h('span', {}, when(v.t)), h('span', { class: 'k-dim' }, 'saved by'), h('span', {}, v.saved_by || ''),
        h('span', { class: 'k-dim' }, 'note'), h('span', {}, v.note || ''), h('span', { class: 'k-dim' }, 'source'), sourceLine(v.source)),
        h('pre', { class: 'k-text', 'aria-label': 'prompt text' }, v.text),
        h('div', { class: 'k-acts pr-vacts' }, wbtn('Edit as new version', () => openForm('edit'), 'k-pri'), wbtn('Duplicate version', () => openForm('dupv')), wbtn('Delete version', () => openForm('delv'))));
    }

    // ---- compare
    async function openCompare() {
      if (!cmpPanel.hidden) { cmpPanel.hidden = true; cmp = null; return; }
      const v = selVer(), vs = detail.versions, i = v ? vs.findIndex((x) => x.n === v.n) : 0;
      cmp = { a: { name: selName(), n: vs[Math.max(0, i - 1)].n }, b: { name: selName(), n: v ? v.n : vs[vs.length - 1].n } };
      cmpPanel.hidden = false; await paintCmp();
    }
    async function paintCmp() {
      if (!cmp) return;
      const da = await getDetail(cmp.a.name), db = await getDetail(cmp.b.name);
      const side = (s, d, label) => {
        const vs = d ? d.versions : [];
        if (!vs.find((x) => x.n === s.n) && vs.length) s.n = vs[vs.length - 1].n;
        const sn = h('select', { 'aria-label': label + ' prompt' }, names().map((n) => h('option', { value: n }, n)));
        const sv = h('select', { 'aria-label': label + ' version' }, vs.slice().reverse().map((x) => h('option', { value: String(x.n) }, 'v' + x.n)));
        sn.value = s.name; sv.value = String(s.n);
        sn.addEventListener('change', () => { s.name = sn.value; s.n = 0; paintCmp(); });
        sv.addEventListener('change', () => { s.n = parseInt(sv.value, 10); paintCmp(); });
        return h('span', { class: 'pr-pick' }, sn, sv);
      };
      const ta = da && da.versions.find((x) => x.n === cmp.a.n), tb = db && db.versions.find((x) => x.n === cmp.b.n);
      const out = h('div', { class: 'k-diff' });
      if (!ta || !tb) out.append(h('div', { class: 'k-dim' }, 'nothing to compare'));
      else {
        const rows = diffLines(ta.text, tb.text);
        if (!rows) out.append(h('div', { class: 'k-warn' }, 'too long to compare'));
        else for (const r of rows) {
          const l = r.kind === 'same' ? 'k-dim' : (r.l === null ? '' : 'k-fail'), rr = r.kind === 'same' ? 'k-dim' : (r.r === null ? '' : 'k-ok');
          out.append(h('div', { class: 'k-dl ' + l }, r.l === null ? '' : (r.l === '' ? ' ' : r.l)), h('div', { class: 'k-dl ' + rr }, r.r === null ? '' : (r.r === '' ? ' ' : r.r)));
        }
      }
      cmpPanel.replaceChildren(h('div', { class: 'k-head' }, h('div', { class: 'k-headl' }, h('span', { class: 'label' }, 'compare')), h('div', { class: 'k-headr' }, side(cmp.a, da, 'left'), h('span', { class: 'k-dim' }, 'to'), side(cmp.b, db, 'right'), abtn('Close', () => { cmpPanel.hidden = true; cmp = null; }))), out);
    }

    (async () => {
      try { const i = await ctl.info(); info = i.ok ? i.j : { control: false, reason: 'control is not available' }; } catch (e) { info = { control: false, reason: 'control is not available' }; }
      if (why()) { bNew.disabled = true; bNew.title = why(); }
      await loadList(); await loadSel();
    })();
    return root;
  }
  B.register({ id: 'prompts', order: 1.25, group: 'CONTROL', code: 'PR', label: 'Prompts', view });
})(window.Bench);
