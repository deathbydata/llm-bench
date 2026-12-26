'use strict';
(function () {
  const B = window.Bench, { h } = B;
  B.kb.view('lanes', { label: 'Lanes', create(ctx) { const el = h('div', { class: 'kb-lanes' }); return { el, update(st) { el.textContent = st.mode + ' ' + st.pos; } }; } });
})();
