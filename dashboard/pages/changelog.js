'use strict';
/* Changelog page: shows CHANGELOG.md from /api/about with a small line-based renderer (DOM nodes only, never HTML). */
(function (B) {
  const { h } = B;
  const TAG = '[scores change]';
  const INLINE = new RegExp('(\\*\\*\\[scores change\\]\\*\\*|\\[scores change\\]|\\*\\*[^*]+\\*\\*|`[^`]+`)');
  function inline(text) {
    const out = [];
    for (const part of text.split(INLINE)) {
      if (!part) continue;
      if (part === TAG || part === '**' + TAG + '**') out.push(h('span', { class: 'badge err' }, 'scores change'));
      else if (part.length > 4 && part.startsWith('**') && part.endsWith('**')) out.push(h('strong', {}, part.slice(2, -2)));
      else if (part.length > 2 && part.startsWith('`') && part.endsWith('`')) out.push(h('code', {}, part.slice(1, -1)));
      else out.push(part);
    }
    return out;
  }
  function render(text) {
    const root = h('div', { class: 'chlog' }), blocks = [];
    let para = [], list = null;
    const flush = () => {
      if (para.length) blocks.push(h('p', {}, inline(para.join(' ')))); para = [];
      list = null;
    };
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.replace(/\s+$/, '');
      if (!line.trim()) { flush(); continue; }
      const hd = line.startsWith('### ') ? 3 : line.startsWith('## ') ? 2 : line.startsWith('# ') ? 1 : 0;
      if (hd) { flush(); blocks.push(h('h' + hd, {}, inline(line.slice(hd + 1)))); continue; }
      const li = line.trimStart();
      if (li.startsWith('- ')) {
        if (para.length) { blocks.push(h('p', {}, inline(para.join(' ')))); para = []; }
        if (!list) { list = h('ul', {}); blocks.push(list); }
        list.appendChild(h('li', {}, inline(li.slice(2)))); continue;
      }
      if (list) list = null;
      para.push(line.trim());
    }
    flush();
    B.lazyRows(root, blocks, (n) => n, { batch: 40 });      // a long changelog draws in batches
    return root;
  }
  function view() {
    const head = h('div', { class: 'label' }, 'changelog');
    const meta = h('div', { class: 'aboutmeta' }, 'loading');
    const body = h('div', {});
    fetch('/api/about', { cache: 'no-store' }).then((r) => r.json()).then((a) => {
      meta.textContent = 'version ' + (a.version || 'unknown') + ', commit ' + (a.commit || 'unknown') + ', branch ' + (a.branch || 'unknown');
      body.textContent = '';
      body.appendChild(a.changelog ? render(a.changelog) : h('p', {}, 'No changelog found.'));
    }).catch(() => { meta.textContent = 'could not load /api/about'; });
    return h('div', { class: 'panel' }, head, meta, body);
  }
  B.register({ id: 'changelog', order: 9, group: 'CONTROL', code: 'CL', label: 'Changelog', view });
})(window.Bench);
