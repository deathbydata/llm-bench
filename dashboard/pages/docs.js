'use strict';
/* Docs page: README.md and docs/*.md from /api/docs, shown rendered or raw.  A small markdown renderer that builds DOM nodes only (never HTML). */
(function (B) {
  const { h } = B;
  const MODE_KEY = 'docs.mode';
  let LIST = null;       // [{name, title, file}] from /api/docs
  let pendingAnchor = ''; // anchor to scroll to once the next document is shown

  function getMode() { try { return localStorage.getItem(MODE_KEY) === 'raw' ? 'raw' : 'rendered'; } catch (e) { return 'rendered'; } }
  function setMode(m) { try { localStorage.setItem(MODE_KEY, m); } catch (e) { /* ignore */ } }

  function slugOf(text) { return text.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').trim().replace(/\s/g, '-'); }

  // ---- links
  function resolveDoc(href, fromFile) {
    // a relative link to another listed document: returns {name, anchor} or null
    const m = /^([^#]*)(?:#(.*))?$/.exec(href);
    const pathPart = m[1], anchor = m[2] || '';
    if (!pathPart) return null;
    const base = fromFile.split('/').slice(0, -1);
    const out = pathPart.startsWith('/') ? [] : base.slice();
    for (const seg of pathPart.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') { if (!out.length) return null; out.pop(); } else out.push(seg);
    }
    const file = out.join('/');
    const d = (LIST || []).find((x) => x.file === file);
    return d ? { name: d.name, anchor } : null;
  }
  function openDoc(name, anchor) {
    pendingAnchor = anchor || '';
    if (B.S.doc === name && B.S.tab === 'docs') { scrollToAnchor(pendingAnchor); pendingAnchor = ''; return; }
    B.go('docs', { doc: name });
  }
  let curDoc = null;      // the rendered document on screen: its lazy list and the index of each block that has an id
  function scrollToAnchor(a) {
    if (!a) return;
    let id = a; try { id = decodeURIComponent(a); } catch (e) { /* keep raw */ }
    const find = () => document.getElementById('d-' + id.toLowerCase()) || document.getElementById('d-' + id);
    let el = find();
    if (!el && curDoc) {       // the target block may not be drawn yet: draw up to it first
      const i = curDoc.idx.has('d-' + id.toLowerCase()) ? curDoc.idx.get('d-' + id.toLowerCase()) : curDoc.idx.get('d-' + id);
      if (i !== undefined) { curDoc.lz.ensure(i); el = find(); }
    }
    if (el) el.scrollIntoView({ block: 'start' });
  }
  function link(text, href, ctx) {
    const kids = inline(text, ctx);
    if (/^https?:\/\//i.test(href)) {
      const a = h('a', { class: 'dlink' }, kids);
      a.href = href; a.setAttribute('target', '_blank'); a.setAttribute('rel', 'noopener noreferrer');
      return a;
    }
    if (href.startsWith('#')) {
      const a = h('a', { class: 'dlink', on: { click: (e) => { e.preventDefault(); scrollToAnchor(href.slice(1)); } } }, kids);
      a.href = href;
      return a;
    }
    if (!/^[a-z][a-z0-9+.-]*:/i.test(href)) {
      const t = resolveDoc(href, ctx.file);
      if (t) {
        const a = h('a', { class: 'dlink', on: { click: (e) => { e.preventDefault(); openDoc(t.name, t.anchor); } } }, kids);
        a.href = '#tab=docs&doc=' + encodeURIComponent(t.name);
        return a;
      }
    }
    return h('span', {}, kids); // any other scheme or an unknown target: plain text
  }

  // ---- inline
  const INL = /`([^`]+)`|\*\*(.+?)\*\*|\[((?:[^\[\]]|\[[^\]]*\])+)\]\(\s*([^)\s]+)(?:\s+"[^"]*")?\s*\)/g;
  function inline(text, ctx) {
    const out = [];
    let last = 0, m;
    const re = new RegExp(INL.source, 'g');   // own instance: inline() recurses
    while ((m = re.exec(text))) {
      if (m.index > last) out.push(text.slice(last, m.index));
      if (m[1] !== undefined) out.push(h('code', {}, m[1]));
      else if (m[2] !== undefined) out.push(h('strong', {}, inline(m[2], ctx)));
      else out.push(link(m[3], m[4], ctx));
      last = re.lastIndex;
    }
    if (last < text.length) out.push(text.slice(last));
    return out;
  }

  // ---- blocks
  const RE_FENCE = /^\s*(```+|~~~+)\s*([\w+-]*)\s*$/;
  const RE_HEAD = /^(#{1,6})\s+(.*?)\s*#*\s*$/;
  const RE_HR = /^\s{0,3}([-*_])(\s*\1){2,}\s*$/;
  const RE_LI = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;
  const RE_SEP = /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$/;
  function cells(line) {
    let s = line.trim();
    if (s.startsWith('|')) s = s.slice(1);
    if (s.endsWith('|') && !s.endsWith('\\|')) s = s.slice(0, -1);
    return s.split(/(?<!\\)\|/).map((c) => c.replace(/\\\|/g, '|').trim());
  }
  function startsBlock(line, next) {
    return RE_FENCE.test(line) || RE_HEAD.test(line) || RE_HR.test(line) || RE_LI.test(line) || /^\s*>/.test(line)
      || (line.includes('|') && next !== undefined && RE_SEP.test(next) && next.includes('-'));
  }
  function blocks(lines, ctx, root) {
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (!line.trim()) { i++; continue; }
      let m = RE_FENCE.exec(line);
      if (m) {
        const fence = m[1], code = [];
        i++;
        while (i < lines.length && !(lines[i].trim().startsWith(fence[0].repeat(fence.length)) && !lines[i].trim().replace(new RegExp('^' + fence[0] + '+'), '').trim())) code.push(lines[i++]);
        i++;
        const c = h('code', {}, code.join('\n'));
        root.appendChild(h('pre', { class: 'dcode' }, c));
        continue;
      }
      m = RE_HEAD.exec(line);
      if (m) {
        const lvl = m[1].length, node = h('h' + lvl, {}, inline(m[2], ctx));
        let slug = slugOf(node.textContent), id = slug, n = 0;
        while (ctx.ids.has(id)) id = slug + '-' + (++n);
        ctx.ids.add(id);
        node.id = 'd-' + id;
        if (lvl === 2) ctx.toc.push({ id: 'd-' + id, text: node.textContent });
        root.appendChild(node);
        i++; continue;
      }
      if (RE_HR.test(line)) { root.appendChild(h('hr', {})); i++; continue; }
      if (line.includes('|') && i + 1 < lines.length && RE_SEP.test(lines[i + 1]) && lines[i + 1].includes('-')) {
        const head = cells(line), rows = [];
        i += 2;
        while (i < lines.length && lines[i].trim() && lines[i].includes('|')) rows.push(cells(lines[i++]));
        root.appendChild(h('div', { class: 'dtable' }, h('table', {},
          h('thead', {}, h('tr', {}, head.map((c) => h('th', {}, inline(c, ctx))))),
          h('tbody', {}, rows.map((r) => h('tr', {}, head.map((_, k) => h('td', {}, inline(r[k] || '', ctx)))))))));
        continue;
      }
      if (/^\s*>/.test(line)) {
        const q = [];
        while (i < lines.length && /^\s*>/.test(lines[i])) q.push(lines[i++].replace(/^\s*>\s?/, ''));
        const bq = h('blockquote', {});
        blocks(q, ctx, bq);
        root.appendChild(bq);
        continue;
      }
      m = RE_LI.exec(line);
      if (m) {
        const baseIndent = m[1].length, ordered = /\d/.test(m[2]);
        const items = [];
        while (i < lines.length) {
          const l = lines[i];
          const lm = RE_LI.exec(l);
          if (lm && lm[1].length <= baseIndent + 1) { items.push({ text: lm[3], ordered: /\d/.test(lm[2]), kids: [] }); i++; continue; }
          if (lm && items.length) { items[items.length - 1].kids.push({ text: lm[3], ordered: /\d/.test(lm[2]) }); i++; continue; }
          if (!l.trim()) {
            let j = i; while (j < lines.length && !lines[j].trim()) j++;
            if (j < lines.length && (RE_LI.test(lines[j]) || /^\s{2,}\S/.test(lines[j])) && !RE_FENCE.test(lines[j])) { i = j; continue; }
            break;
          }
          if (/^\s+\S/.test(l) && items.length) {
            const it = items[items.length - 1];
            if (it.kids.length) it.kids[it.kids.length - 1].text += ' ' + l.trim(); else it.text += ' ' + l.trim();
            i++; continue;
          }
          break;
        }
        const list = h(ordered ? 'ol' : 'ul', {}, items.map((it) => {
          const li = h('li', {}, inline(it.text, ctx));
          if (it.kids.length) li.appendChild(h(it.kids[0].ordered ? 'ol' : 'ul', {}, it.kids.map((k) => h('li', {}, inline(k.text, ctx)))));
          return li;
        }));
        root.appendChild(list);
        continue;
      }
      const para = [line.trim()];
      i++;
      while (i < lines.length && lines[i].trim() && !startsBlock(lines[i], lines[i + 1])) para.push(lines[i++].trim());
      root.appendChild(h('p', {}, inline(para.join(' '), ctx)));
    }
  }
  function render(text, file) {
    const ctx = { file, ids: new Set(), toc: [] };
    const root = h('div', { class: 'docs-md' }), nodes = [];
    blocks(text.replace(/\r\n?/g, '\n').split('\n'), ctx, { appendChild: (n) => nodes.push(n) });
    const idx = new Map(); nodes.forEach((n, i) => { if (n.id) idx.set(n.id, i); else if (n.querySelectorAll) for (const e of n.querySelectorAll('[id]')) if (!idx.has(e.id)) idx.set(e.id, i); });
    const lz = B.lazyRows(root, nodes, (n) => n, { batch: 40 });
    curDoc = { lz, idx };
    if (ctx.toc.length > 1) {
      const toc = h('details', { class: 'docs-toc', open: true }, h('summary', {}, 'On this page'),
        h('ul', {}, ctx.toc.map((t) => h('li', {}, (() => {
          const a = h('a', { class: 'dlink', on: { click: (e) => { e.preventDefault(); scrollToAnchor(t.id.slice(2)); } } }, t.text);
          a.href = '#' + t.id; return a;
        })()))));
      const first = root.querySelector('h1');
      if (first && first.nextSibling) root.insertBefore(toc, first.nextSibling); else root.insertBefore(toc, root.firstChild);
    }
    return root;
  }

  // ---- page
  function copyText(text, btn) {
    const done = () => { btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = 'Copy'; }, 1500); };
    const fallback = () => {
      const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); done(); } catch (e) { btn.textContent = 'Copy failed'; }
      ta.remove();
    };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, fallback); else fallback();
  }
  function view() {
    const listBox = h('nav', { class: 'docs-list', 'aria-label': 'Documents' });
    const pane = h('section', { class: 'docs-pane' }, h('p', { class: 'aboutmeta' }, 'loading'));
    const wrap = h('div', { class: 'docs' }, listBox, pane);
    function show(entry) {
      let mode = getMode(), doc = null;
      const body = h('div', { class: 'docs-body' });
      const bR = h('button', { class: 'btn', type: 'button', 'aria-pressed': 'true', on: { click: () => set('rendered') } }, 'Rendered');
      const bW = h('button', { class: 'btn', type: 'button', 'aria-pressed': 'false', on: { click: () => set('raw') } }, 'Raw');
      const copy = h('button', { class: 'btn', type: 'button' }, 'Copy');
      copy.addEventListener('click', () => { if (doc) copyText(doc.text, copy); });
      function paint() {
        bR.setAttribute('aria-pressed', String(mode === 'rendered')); bW.setAttribute('aria-pressed', String(mode === 'raw'));
        copy.hidden = mode !== 'raw';
        body.textContent = '';
        if (!doc) { body.appendChild(h('p', { class: 'aboutmeta' }, 'loading')); return; }
        if (mode === 'raw') body.appendChild(h('pre', { class: 'docs-raw' }, doc.text));
        else { body.appendChild(render(doc.text, doc.file)); }
      }
      function set(m) { mode = m; setMode(m); paint(); }
      const bar = h('div', { class: 'docs-bar' }, h('div', { class: 'label' }, entry.file),
        h('div', { class: 'docs-switch', role: 'group', 'aria-label': 'View' }, copy, bR, bW));
      pane.textContent = ''; pane.appendChild(bar); pane.appendChild(body);
      paint();
      fetch('/api/docs/' + encodeURIComponent(entry.name), { cache: 'no-store' }).then((r) => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }).then((d) => {
        doc = d; paint();
        if (pendingAnchor) { scrollToAnchor(pendingAnchor); pendingAnchor = ''; }
      }).catch((e) => { body.textContent = ''; body.appendChild(h('p', { class: 'aboutmeta' }, 'could not load the document: ' + (e && e.message || e))); });
    }
    fetch('/api/docs', { cache: 'no-store' }).then((r) => r.json()).then((j) => {
      LIST = j.docs || [];
      if (!LIST.length) { pane.textContent = 'No documents found.'; return; }
      const cur = LIST.find((d) => d.name === B.S.doc) || LIST[0];
      for (const d of LIST) {
        const a = h('a', { class: 'docs-item', 'aria-current': d === cur ? 'page' : false, title: d.file,
          on: { click: (e) => { e.preventDefault(); pendingAnchor = ''; B.go('docs', { doc: d.name }); } } }, d.title || d.name);
        a.href = '#tab=docs&doc=' + encodeURIComponent(d.name);
        listBox.appendChild(a);
      }
      show(cur);
    }).catch(() => { pane.textContent = 'could not load /api/docs'; });
    return wrap;
  }
  B.register({ id: 'docs', order: 10, group: 'CONTROL', code: 'DC', label: 'Docs', hidden: true, view });
})(window.Bench);
