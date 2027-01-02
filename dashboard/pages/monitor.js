'use strict';
/* Agent monitor page: the agent live monitor in a frame. It reads GET /api/monitor/info: {enabled, running, url}; url is only
   given to the dashboard's own PC. The monitor's own address hash travels in the dashboard's hash as `m`. */
(function () {
  const B = window.Bench, { h, S } = B;
  const LOCAL = /^http:\/\/127\.0\.0\.1:\d+\/$/;

  function view() {
    const head = h('div', { class: 'mon-head' }, h('h1', {}, 'Agent monitor'));
    const body = h('div', { class: 'mon-body' }, B.emptyState('Loading...'));
    const show = (...nodes) => body.replaceChildren(...nodes);
    // Retry reloads the whole page: the policy that lets the monitor be framed is sent with the page itself
    const retry = () => h('button', { class: 'btn', type: 'button', on: { click: () => location.reload() } }, 'Retry');
    const notRunning = () => { const e = B.emptyState('Not running'); e.appendChild(retry()); show(e); };
    function draw(info) {
      if (!info || !info.enabled) return show(B.emptyState('Not set up. Enable this block in settings.json:', 'agent_monitor'));
      if (!info.running) return notRunning();
      if (typeof info.url !== 'string' || !LOCAL.test(info.url)) return show(B.emptyState('Opens on this PC only'));
      const src = info.url + (S.mon ? '#' + S.mon : '');
      // h() refuses href and src to other origins; this address passed LOCAL above
      head.appendChild(Object.assign(h('a', {}, 'Open in its own tab'), { href: src, target: '_blank', rel: 'noopener' }));
      show(Object.assign(h('iframe', { class: 'mon-frame' }), { src, title: 'Agent monitor', allowFullscreen: true }));
    }
    fetch('/api/monitor/info', { cache: 'no-store' }).then((r) => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }).then(draw, notRunning);
    return h('div', { class: 'mon' }, head, body);
  }
  B.register({ id: 'monitor', order: 1.8, group: 'OBSERVE', code: 'AM', label: 'Agent monitor', view });
})();
