'use strict';
/* Tune page: start a series of short trials for one model (tune.py), follow it, read the result, reopen past tunes.
   The DOM is built once; polls only update the nodes whose data changed, so inputs, focus and scroll survive.
   All state comes from /api/control/info, /api/tune and /api/tune/<id>, so a browser refresh loses nothing. */
(function (B) {
  const { h, go, onLeave, ctl } = B;
  const LABEL = { prefix: 'system prefix', temperature: 'temperature', top_p: 'top-p', repeat_penalty: 'repeat penalty', reasoning: 'reasoning budget' };
  const mmss = (s) => { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
  const isNum = (v) => typeof v === 'number' && isFinite(v);
  const fv = (p, v) => (p === 'prefix' ? (v ? 'on' : 'off') : v === null || v === undefined ? (p === 'reasoning' ? 'not set' : 'not sent') : String(v));
  const f3 = (v) => (isNum(v) ? v.toFixed(3) : '-');
  const when = (t) => (isNum(t) ? new Date(t * 1000).toLocaleString() : '');
  const BADGE = { ok: 'ok', running: 'live', failed: 'err', error: 'err', aborted: 'err', cancelled: 'cancelled', stale: 'cancelled' };
  const badge = (st) => h('span', { class: 'badge ' + (BADGE[st] || '') }, String(st).toUpperCase());

  function derive(evs) {
    const m = { start: null, end: null, trials: new Map(), verdicts: [], cur: null, lastT: 0 };
    for (const e of evs) {
      if (isNum(e.t)) m.lastT = Math.max(m.lastT, e.t);
      if (e.ev === 'tune_start') m.start = e;
      else if (e.ev === 'trial_start') { m.trials.set(e.i, { i: e.i, param: e.param, value: e.value, setting: e.setting, runs: e.runs, t0: e.t, status: 'running' }); m.cur = e.i; }
      else if (e.ev === 'trial_end') { m.trials.set(e.i, Object.assign(m.trials.get(e.i) || {}, e)); if (m.cur === e.i) m.cur = null; }
      else if (e.ev === 'param_done') m.verdicts.push(e);
      else if (e.ev === 'tune_end') m.end = e;
    }
    return m;
  }
  const trialName = (t) => (t.param === null || t.param === undefined ? 'baseline (current settings)' : (LABEL[t.param] || t.param) + ' = ' + fv(t.param, t.value));
  const settingText = (s) => (s ? Object.keys(LABEL).map((p) => LABEL[p] + ' ' + fv(p, s[p])).join(', ') : '');

  function view() {
    let info = null, files = [], cur = '', d = derive([]), busy = false, follow = false, conFor = '', off = 0, refused = null;
    let msig = '', fsig = '', tsig = '', vsig = '', rsig = '', built = false;
    try { cur = sessionStorage.getItem('tuneId') || ''; } catch (e) { /* ignore */ }
    const setCur = (id) => { cur = id; try { sessionStorage.setItem('tuneId', id); } catch (e) { /* ignore */ } tsig = vsig = rsig = ''; };

    // ---- form
    const selModel = h('select', { 'aria-label': 'model' });
    const ctxIn = h('input', { type: 'number', min: 512, step: 1024, 'aria-label': 'context size' });
    const ctxChips = h('span', { class: 'chips' });
    const seedsIn = h('input', { type: 'number', min: 1, max: 5, step: 1, value: '3', 'aria-label': 'seeds per trial at temperature above 0' });
    const boxes = new Map(), paramsEl = h('div', { class: 'params' });
    const countEl = h('div', { class: 'note' }), profEl = h('div', { class: 'note' }), sizeNote = h('p', { class: 'note' });
    const start = h('button', { class: 'btn primary', type: 'button', disabled: true }, 'Start tune');
    const stop = h('button', { class: 'btn', type: 'button' }, 'Stop');
    const reason = h('span', { class: 'meta' }), msg = h('div', { class: 'note' });
    // ---- current tune
    const title = h('div', { class: 'label' }, 'tune'), progress = h('div', {}), tableWrap = h('div', {}), verdictsEl = h('div', {}), resultEl = h('div', {});
    const apply = h('button', { class: 'btn primary', type: 'button' }, 'Apply to profile'), applyMsg = h('span', { class: 'meta' });
    const con = h('pre', { class: 'console', 'aria-label': 'console output', tabindex: '0' }), conTitle = h('span', { class: 'label' }, 'console');
    const past = h('div', { class: 'hist' });

    const curModel = () => (info ? info.models.find((m) => m.name === selModel.value) : null);
    const chosen = () => [...boxes].filter(([, b]) => b.checked && !b.disabled).map(([p]) => p);
    function onModel() {
      const m = curModel(); if (!m) return;
      ctxIn.value = String((m.ctx || [])[0] || 32768);
      ctxChips.replaceChildren(...(m.ctx || []).map((c) => h('button', { class: 'chipbtn', type: 'button', on: { click: () => { ctxIn.value = String(c); refresh(); } } }, String(c))));
      const pb = boxes.get('prefix');
      if (pb) { pb.disabled = !m.system_prefix; }
      refresh();
    }
    selModel.addEventListener('change', onModel);
    ctxIn.addEventListener('input', () => refresh());
    seedsIn.addEventListener('input', () => refresh());

    function buildForm() {
      const ms = info.models.map((m) => m.name).join(',');
      if (ms !== msig) {
        msig = ms;
        const keep = selModel.value;
        selModel.replaceChildren(...info.models.map((m) => h('option', m.remote ? { value: m.name, disabled: true } : { value: m.name }, m.name + (m.remote ? ' (hosted endpoint: cannot be tuned)' : ''))));
        if (info.models.some((m) => m.name === keep && !m.remote)) selModel.value = keep; else { const f = info.models.find((m) => !m.remote); selModel.value = f ? f.name : ''; }
        if (selModel.value !== keep || !ctxIn.value) onModel();
      }
      if (!built && info.tune) {
        built = true;
        for (const p of info.tune.params) {
          const b = h('input', { type: 'checkbox', checked: true, id: 'tp-' + p });
          b.addEventListener('change', () => refresh());
          boxes.set(p, b);
          paramsEl.appendChild(h('label', { class: 'inline', for: 'tp-' + p, title: 'candidates: ' + info.tune.candidates[p].map((v) => fv(p, v)).join(', ') }, b, ' ' + LABEL[p]));
        }
        const c = info.tune.cases;
        sizeNote.textContent = 'How to read the scores: each trial runs three small test sets, tools (' + c.tools + ' prompts), sqli (' + c.sqli_files + ' files, ' + c.sqli + ' scored items) and agent (one incident, ' +
          c.agent + ' answer fields). The score is the mean of the three fractions, so one tools case is ' + (100 / c.tools / 3).toFixed(1) + ' points of 100, one sqli item ' + (100 / c.sqli / 3).toFixed(1) +
          ' and one agent field ' + (100 / c.agent / 3).toFixed(1) + '. A difference of one case is noise, not a result. A setting only counts as better when its mean beats the current best by more than ' +
          Math.round(info.tune.min_gain * 100) + ' points and by more than the spread between seeds. Speed (tok/s) is shown but never picks a winner. Batch size, GPU layers and threads are not tuned here.';
        onModel();
      }
    }
    function refresh() {
      const m = curModel(), ps = chosen(), seeds = Number(seedsIn.value), ctx = Number(ctxIn.value);
      const bad = !m ? 'pick a model' : !ps.length ? 'select at least one parameter' : !(Number.isInteger(ctx) && ctx >= 512) ? 'context size must be a whole number of at least 512'
        : !(Number.isInteger(seeds) && seeds >= 1 && seeds <= 5) ? 'seeds must be 1 to 5' : m.tune_trials === null ? 'this model\'s profile in the config is not valid' : '';
      if (m && m.tune_trials) {
        const parts = ps.map((p) => m.tune_trials[p] + ' ' + LABEL[p]), n = 1 + ps.reduce((a, p) => a + m.tune_trials[p], 0);
        countEl.textContent = 'Up to ' + n + ' trials: 1 baseline' + (parts.length ? ' + ' + parts.join(' + ') : '') + '. A trial at temperature 0 runs the three test sets once, a trial at temperature above 0 runs them ' +
          (Number.isInteger(seeds) ? seeds : '?') + ' times (different seeds). top-p is skipped while the best temperature is 0 (it cannot change a greedy pick). Only a reasoning-budget trial reloads the model.';
        const st = B.samplingText(m.sampling);
        profEl.textContent = 'Starts from the current profile of ' + m.name + ': ' + (st || 'no sampling values (temperature 0)') + '; system prefix ' + (m.system_prefix ? 'on (' + m.system_prefix.length + ' chars)' : 'none') +
          '; reasoning budget ' + fv('reasoning', m.reasoning) + '.' + (m.system_prefix ? '' : ' "system prefix" cannot be tuned: this model has none (add one on the Configurations page).');
      } else { countEl.textContent = ''; profEl.textContent = ''; }
      const w = ctl.why(info, bad);
      start.disabled = !!w; reason.textContent = w;
      const tuning = !!(info && info.active && info.active_kind === 'tune');
      stop.disabled = !(info && info.control && tuning);
      stop.style.display = tuning ? '' : 'none';
      const aw = ctl.why(info, '');
      apply.disabled = !!aw; apply.title = aw || 'save the recommended sampling values as this model\'s profile';
    }
    start.addEventListener('click', async () => {
      msg.textContent = '';
      const r = await ctl.api('/api/control/tune', { model: selModel.value, ctx: Number(ctxIn.value), params: chosen(), seeds: Number(seedsIn.value) });
      if (!r.ok) { msg.textContent = r.j.error || 'HTTP ' + r.status; return; }
      msg.textContent = 'started ' + r.j.id; follow = true; con.textContent = ''; conFor = r.j.id; off = 0; conTitle.textContent = 'console  ' + r.j.id; tick();
    });
    stop.addEventListener('click', async () => { const r = await ctl.api('/api/control/stop', {}); msg.textContent = r.j.message || r.j.error || ''; });
    apply.addEventListener('click', async () => {
      const e = d.end, s = d.start; if (!e || !s) return;
      applyMsg.textContent = 'saving...';
      try {
        const r = await ctl.api('/api/control/model-profile', { model: s.model, sampling: e.recommended_sampling || {} });
        applyMsg.textContent = r.ok ? 'saved to the profile of ' + s.model + ': ' + (B.samplingText(r.j.sampling) || 'no sampling values') : 'not saved: ' + (r.j.error || 'HTTP ' + r.status);
      } catch (x) { applyMsg.textContent = 'not saved: ' + (x && x.message || x); }
    });

    // ---- painting the selected tune
    const running = () => { const f = files.find((x) => x.id === cur); return !!(d.start && !d.end && (d.start.call_id ? info && info.active === d.start.call_id : f && f.active)); };
    function paintProgress() {
      const s = d.start;
      if (!s) { title.textContent = 'tune'; progress.textContent = cur ? 'loading ' + cur + '...' : 'No tune yet. Pick a model above and press Start tune.'; return; }
      const run = running(), now = Date.now() / 1000, done = [...d.trials.values()].filter((t) => t.status !== 'running');
      const st = d.end ? d.end.status : run ? 'running' : 'stopped without an end record';
      title.textContent = 'tune  ' + s.model + ' @ ctx ' + s.ctx + '  -  ' + when(s.t) + '  -  ' + String(st).toUpperCase();
      const t = d.cur !== null ? d.trials.get(d.cur) : null;
      let line = 'trial ' + (t ? t.i : done.length) + ' of up to ' + s.trials_max;
      if (t && run) line += ': ' + trialName(t) + (t.runs > 1 ? ' (' + t.runs + ' seeds)' : '') + ', ' + mmss(now - t.t0) + ' so far';
      line += '   elapsed ' + mmss((d.end ? d.end.t : run ? now : d.lastT) - s.t);
      if (run && done.length) {
        const avg = done.reduce((a, x) => a + (x.seconds || 0), 0) / done.length, left = Math.max(0, s.trials_max - done.length);
        line += '   ETA about ' + mmss(Math.max(0, avg * left - (t ? now - t.t0 : 0))) + ' (at most: assumes all ' + s.trials_max + ' trials run)';
      } else if (run) line += '   ETA after the first trial';
      if (d.end && d.end.reason) line += '   ' + d.end.reason;
      progress.textContent = line;
    }
    function paintTable() {
      const ts = [...d.trials.values()], sig = cur + '|' + ts.map((t) => t.i + t.status).join(',');
      if (sig === tsig) return; tsig = sig;
      const c = (d.start && d.start.cases) || {};
      const cell = (v, n) => h('td', { class: 'num', title: isNum(v) ? (v * 100).toFixed(1) + '%' : '' }, isNum(v) ? String(Math.round(v * n * 10) / 10) + '/' + n : '-');
      tableWrap.replaceChildren(ts.length ? h('div', { class: 'tablewrap' }, h('table', { class: 'tune-trials' }, h('thead', {}, h('tr', {}, ['#', 'Setting tried', 'Tools', 'SQLi', 'Agent', 'Score', 'Min - max', 'tok/s', 'Seconds', 'Status'].map((x) => h('th', {}, x)))),
        h('tbody', {}, ts.map((t) => h('tr', { class: t.status === 'failed' ? 'err' : '', title: settingText(t.setting) }, h('td', { class: 'num' }, String(t.i)), h('td', {}, trialName(t)),
          cell(t.tools, c.tools), cell(t.sqli, c.sqli), cell(t.agent, c.agent), h('td', { class: 'num' }, h('b', {}, f3(t.score))),
          h('td', { class: 'num' }, t.runs > 1 && t.status === 'ok' ? f3(t.min) + ' - ' + f3(t.max) + ' (' + t.runs + ' seeds)' : t.status === 'ok' ? 'one run' : ''),
          h('td', { class: 'num' }, isNum(t.tps) ? t.tps.toFixed(1) : '-'), h('td', { class: 'num' }, isNum(t.seconds) ? t.seconds.toFixed(0) : ''),
          h('td', { class: 'wrap' }, badge(t.status), t.status === 'failed' ? ' ' + (t.reason || '') : '')))))) : h('div', { class: 'dim' }, d.start ? 'no trial has started yet' : ''));
    }
    function paintVerdicts() {
      const sig = cur + '|' + d.verdicts.length;
      if (sig === vsig) return; vsig = sig;
      verdictsEl.replaceChildren(...(d.verdicts.length ? [h('div', { class: 'label' }, 'verdict per parameter'), h('ul', { class: 'list' }, d.verdicts.map((v) => h('li', {}, h('b', {}, LABEL[v.param] || v.param), ': ' + v.verdict,
        (v.candidates || []).length ? h('span', { class: 'meta' }, '   [' + v.candidates.map((c) => fv(v.param, c.value) + ': ' + c.outcome + (isNum(c.score) ? ' (' + f3(c.score) + ' vs ' + f3(c.vs) + ')' : '')).join('; ') + ']') : null)))] : []));
    }
    function paintResult() {
      const e = d.end, s = d.start, sig = cur + '|' + (e ? e.status : '');
      if (sig === rsig) return; rsig = sig; applyMsg.textContent = '';
      if (!e || !s) { resultEl.replaceChildren(); return; }
      const kids = [h('div', { class: 'label' }, 'result')], ch = e.changed || [], base = e.baseline || {}, rec = e.recommended || {};
      const diff = ch.map((p) => LABEL[p] + ' ' + fv(p, base[p]) + ' -> ' + fv(p, rec[p])).join(', ');
      if (e.status !== 'ok') {
        kids.push(h('p', {}, 'This tune did not finish (' + e.status + (e.reason ? ': ' + e.reason : '') + '), so there is no recommendation.' +
          (ch.length ? ' Up to the point where it stopped, these changes were clearly better: ' + diff + ' (score ' + f3(e.recommended_score) + ' vs baseline ' + f3(e.baseline_score) + ').' : '') + ' Nothing can be applied from an unfinished tune.'));
      } else if (!ch.length) {
        kids.push(h('p', {}, h('b', {}, 'No tested setting was clearly better.'), ' The current settings are as good as any tested (baseline score ' + f3(e.baseline_score) + '). There is nothing to apply.'));
      } else {
        const sampCh = ch.filter((p) => p === 'temperature' || p === 'top_p' || p === 'repeat_penalty');
        kids.push(h('p', {}, h('b', {}, 'Recommended: ' + diff + '.'), ' Score ' + f3(e.recommended_score) + ' against ' + f3(e.baseline_score) + ' for the current settings (baseline).'));
        kids.push(h('p', { class: 'note' }, 'Full recommended setting: ' + settingText(rec)));
        if (sampCh.length) kids.push(h('div', { class: 'toolbar2' }, apply, h('span', { class: 'meta' }, 'saves sampling = ' + JSON.stringify(e.recommended_sampling || {}) + ' for ' + s.model + ' (values at their defaults are left out; the system prefix text is not touched)'), applyMsg));
        if (e.prefix_off) kids.push(h('p', {}, h('b', {}, 'System prefix: '), 'the trials scored clearly better WITHOUT this model\'s system prefix. Nothing is changed automatically. To use that, run with --no-profile (which also drops the profile\'s sampling values, so pass them as flags), or clear the prefix on the Configurations page.'));
        if (e.args_line) kids.push(h('div', {}, h('p', {}, h('b', {}, 'Reasoning budget: '), 'the browser may not edit server arguments. Put this line in the "' + s.model + '" entry of the models config:'), h('pre', { class: 'clip' }, '"args": ' + e.args_line)));
      }
      resultEl.replaceChildren(...kids);
    }
    function paintPast() {
      const sig = cur + '|' + files.map((f) => f.id + f.status + f.trials_done).join(',');
      if (sig === fsig) return; fsig = sig;
      past.replaceChildren(...(files.length ? files.map((f) => h('div', { class: 'histrow' }, h('div', { class: 'hmeta' }, when(f.t), badge(f.status), (f.trials_done ?? 0) + ' of up to ' + (f.trials_max ?? '?') + ' trials'),
        h('div', {}, (f.model || '?') + ' @ ctx ' + (f.ctx ?? '?') + (f.status === 'ok' && f.changed ? (f.changed.length ? '   clearly better: ' + f.changed.map((p) => LABEL[p] || p).join(', ') : '   no clear difference') : '')),
        h('div', {}, f.id === cur ? h('span', { class: 'meta' }, 'shown above') : h('button', { class: 'link', type: 'button', on: { click: () => { follow = false; setCur(f.id); tick(); } } }, 'open'))))
        : [h('div', { class: 'dim' }, 'no tunes yet')]));
    }

    async function tick() {
      if (busy) return; busy = true;
      try {
        const i = await ctl.info();
        if (i.ok) { info = i.j; buildForm(); }
        const l = await ctl.api('/api/tune');
        if (l.ok) {
          files = l.j.files || [];
          const act = info && info.active && files.find((f) => f.call_id === info.active);
          if (follow && act) { setCur(act.id); follow = false; }
          if (!files.some((f) => f.id === cur)) setCur(act ? act.id : files.length ? files[0].id : '');
        }
        if (cur) { const e = await ctl.api('/api/tune/' + encodeURIComponent(cur)); d = derive(e.ok ? e.j.events || [] : []); } else d = derive([]);
        const cid = d.start && d.start.call_id || '';
        if (cid !== conFor && !follow) { conFor = cid; off = 0; con.textContent = ''; conTitle.textContent = cid ? 'console  ' + cid : 'console'; }
        if (conFor && refused !== ctl.token) {
          const o = await ctl.api('/api/call/' + encodeURIComponent(conFor) + '/output?from=' + off);
          if (o.status === 403) refused = ctl.token;      // a remote device that is not signed in: ask again only once its token changes
          if (o.ok && o.j.text) {
            const bottom = con.scrollTop + con.clientHeight >= con.scrollHeight - 8;
            con.appendChild(document.createTextNode(o.j.text)); off = o.j.next;
            if (bottom) con.scrollTop = con.scrollHeight;
          }
        }
        paintProgress(); paintTable(); paintVerdicts(); paintResult(); paintPast(); refresh();
      } catch (e) { msg.textContent = 'poll failed: ' + (e && e.message || e); }
      busy = false;
    }
    tick(); const timer = setInterval(tick, 2000); onLeave(() => clearInterval(timer));

    return h('div', {},
      h('div', { class: 'panel launch' }, h('div', { class: 'label' }, 'tune one model'),
        h('div', { class: 'params' }, h('label', {}, 'model', selModel), h('label', {}, 'context size', ctxIn), h('label', {}, 'seeds (temperature above 0)', seedsIn), ctxChips),
        h('div', { class: 'label' }, 'parameters to tune'), paramsEl, profEl, countEl,
        h('div', { class: 'toolbar2' }, start, stop, reason, h('button', { class: 'link', type: 'button', on: { click: () => go('configs') } }, 'edit model profiles')), msg, sizeNote),
      h('div', { class: 'panel' }, title, progress, tableWrap, verdictsEl, resultEl),
      h('div', { class: 'panel' }, conTitle, con),
      h('div', { class: 'panel' }, h('div', { class: 'label' }, 'past tunes'), past));
  }
  B.register({ id: 'tune', order: 1.5, group: 'CONTROL', code: 'TN', label: 'Tune', view });
})(window.Bench);
