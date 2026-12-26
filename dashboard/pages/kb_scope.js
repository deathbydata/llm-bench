'use strict';
(function () {
  const B = window.Bench, { h } = B;
  B.kb.view('scope', { label: 'Scope', create(ctx) { const el = h('div', { class: 'kb-scope' }); return { el, update(st) { el.textContent = st.mode + ' ' + st.pos; } }; } });
})();
