/* VEYRS Console -- SOAR module (security orchestration).
 *
 * Playbooks (list, visual editor in plain SVG: palette, drag to move, drag a
 * port onto a node to connect, properties panel, inline validation), versions
 * and diff, run history with per-step status, approvals, and the Configure
 * page (limits, kill switch, signed webhooks). Plain JS on the console
 * contract (window.VEYRS): no framework, no inline handler or style, every
 * value escaped, every UI string through VEYRS.t (i18n/en/soar.json).
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') return;

  const t = (s, v) => VEYRS.t(s, v);
  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || t('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const qp = (params, k) => (params && typeof params.get === 'function' ? params.get(k) : (params || {})[k]) || null;
  const fmt = s => (s ? VEYRS.fmtDate(s) : '—');
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const json = v => esc(JSON.stringify(v === undefined ? null : v, null, 2));

  const RUN_PILL = { queued: 'st-queued', running: 'st-running', waiting: 'st-warn', waiting_approval: 'st-warn',
    succeeded: 'st-succeeded', failed: 'st-failed', cancelled: 'st-cancelled', killed: 'st-failed',
    retrying: 'st-warn', skipped: 'st-neutral', refused: 'st-failed', pending: 'st-warn', approved: 'st-ok',
    rejected: 'st-failed', timed_out: 'st-failed', reverted: 'st-ok' };
  const RUN_LABEL = { queued: 'Queued', running: 'Running', waiting: 'Waiting', waiting_approval: 'Waiting for approval',
    succeeded: 'Succeeded', failed: 'Failed', cancelled: 'Cancelled', killed: 'Killed', retrying: 'Retrying',
    skipped: 'Skipped', refused: 'Refused', pending: 'Pending', approved: 'Approved', rejected: 'Rejected',
    timed_out: 'Timed out', reverted: 'Reverted' };
  const statePill = s => `<span class="pill ${RUN_PILL[s] || 'st-neutral'}">${esc(t(RUN_LABEL[s] || VEYRS.titleCase(s || '—')))}</span>`;
  const CLASS_LABEL = { 'read-only': 'Read-only', analytical: 'Analytical', recommendation: 'Recommendation',
    'authorized-automated': 'Authorized automated', 'requires-approval': 'Requires approval' };
  const classPill = c => `<span class="pill soar-cls soar-c-${esc(c || 'unknown')}">${esc(t(CLASS_LABEL[c] || c || '—'))}</span>`;

  let catalogueCache = null;
  async function catalogue() {
    if (!catalogueCache) catalogueCache = await VEYRS.get('/soar/catalogue');
    return catalogueCache;
  }

  /* ── Playbooks ───────────────────────────────────────────────────────── */
  async function playbooksPage(el) {
    el.innerHTML = loading();
    let data, runs, settings, approvals;
    try {
      [data, runs, settings, approvals] = await Promise.all([
        VEYRS.get('/soar/playbooks'), VEYRS.get('/soar/runs?limit=1'), VEYRS.get('/soar/settings'),
        VEYRS.get('/soar/approvals?state=pending')]);
    } catch (e) { el.innerHTML = ''; fail(e); return; }
    const items = data.items || [];
    const states = runs.states || {};
    const killBanner = settings.kill_switch
      ? `<div class="card soar-kill"><strong>${esc(t('The SOAR kill switch is on'))}</strong>
          <span class="small">${esc(t('No playbook runs or starts in this organization.'))} ${esc(settings.kill_reason || '')}</span></div>` : '';
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('Playbooks'))}</h1>
        <p>${esc(t('Versioned automation for alerts, cases, Sentinel incidents and KEV findings. Every step declares what it may do; only a Sentinel proposal can lead to an infrastructure change.'))}</p></div>
        <div class="page-actions">
          ${can('soar:admin') ? `<button class="btn" id="soar-starters">${esc(t('Add starter playbooks'))}</button>` : ''}
          ${can('soar:write') ? `<button class="btn btn-primary" id="soar-new">${esc(t('New playbook'))}</button>` : ''}
        </div></div>
      ${killBanner}
      <div class="kpis">
        ${VEYRS.kpi({ label: esc(t('Playbooks')), value: VEYRS.fmtNum(items.length), hint: esc(t('{n} switched on', { n: items.filter(p => p.enabled).length })) })}
        ${VEYRS.kpi({ label: esc(t('Active runs')), value: VEYRS.fmtNum((states.queued || 0) + (states.running || 0) + (states.waiting || 0) + (states.waiting_approval || 0)) })}
        ${VEYRS.kpi({ label: esc(t('Waiting for approval')), value: VEYRS.fmtNum((approvals.items || []).length), tone: (approvals.items || []).length ? 'warn' : '' })}
        ${VEYRS.kpi({ label: esc(t('Failed runs')), value: VEYRS.fmtNum((states.failed || 0) + (states.killed || 0)), tone: states.failed ? 'crit' : '' })}
      </div>
      <div class="card mt-4" id="soar-list"></div>`;
    el.querySelector('#soar-list').innerHTML = VEYRS.table([
      { label: t('Name'), cell: p => `<strong>${esc(p.name)}</strong><div class="small muted mono">${esc(p.slug)}</div>` },
      { label: t('State'), cell: p => p.enabled ? `<span class="pill st-ok">${esc(t('On'))}</span>` : `<span class="pill st-neutral">${esc(t('Off'))}</span>` },
      { label: t('Version'), cell: p => p.current_version ? `v${esc(p.current_version)}${p.draft_differs ? ` <span class="pill st-warn">${esc(t('Draft changed'))}</span>` : ''}` : `<span class="pill st-warn">${esc(t('Not published'))}</span>` },
      { label: t('Triggers'), data: true, cell: p => esc((p.triggers || []).join(', ')) },
      { label: t('Runs'), num: true, cell: p => VEYRS.fmtNum(p.run_count) },
      { label: t('Last run'), cell: p => fmt(p.last_run_at) },
    ], items, { onRow: true, emptyTitle: t('No playbook yet'), emptyHint: t('Create one, or add the starter playbooks.') });
    el.querySelectorAll('#soar-list tr[data-id]').forEach(tr => {
      const open = () => VEYRS.navigate(`#/soar-editor?id=${enc(tr.dataset.id)}`);
      tr.onclick = open;
      tr.onkeydown = e => { if (e.key === 'Enter') open(); };
    });
    const nb = el.querySelector('#soar-new');
    if (nb) nb.onclick = async () => {
      const form = await VEYRS.modal({ title: t('New playbook'),
        body: `<div class="field"><label class="lbl" for="soar-nn">${esc(t('Name'))}</label><input id="soar-nn" name="name" maxlength="200" required></div>
               <div class="field"><label class="lbl" for="soar-nd">${esc(t('Description'))}</label><textarea id="soar-nd" name="description" maxlength="4000"></textarea></div>`,
        actions: [{ label: t('Create') }] });
      if (!form || !form.name) return;
      try {
        const pb = await VEYRS.post('/soar/playbooks', { name: form.name, description: form.description || null });
        VEYRS.ok(t('Playbook created.'));
        VEYRS.navigate(`#/soar-editor?id=${enc(pb.id)}`);
      } catch (e) { fail(e); }
    };
    const sb = el.querySelector('#soar-starters');
    if (sb) sb.onclick = async () => {
      try {
        const r = await VEYRS.post('/soar/starters', {});
        VEYRS.ok(r.created.length ? t('{n} starter playbooks added (switched off).', { n: r.created.length }) : t('Every starter playbook is already here.'));
        playbooksPage(el);
      } catch (e) { fail(e); }
    };
  }

  /* ── The editor ──────────────────────────────────────────────────────── */
  const NODE_W = 210, NODE_H = 62;
  const clipText = (s, n) => { const v = String(s); return v.length > n ? v.slice(0, n - 1) + '…' : v; };

  function outcomes(step, cat) {
    const kind = cat.steps.find(s => s.type === step.type);
    if (!kind) return ['next'];
    if (step.type === 'branch') {
      const names = ((step.params || {}).cases || []).map(c => c.branch).filter(Boolean);
      return [...new Set([...names, (step.params || {}).default || 'default'])];
    }
    return kind.branches.length ? kind.branches : ['next'];
  }
  function edgeList(step) {
    const out = [];
    if (step.next) out.push({ label: 'next', to: step.next });
    Object.entries(step.branches || {}).forEach(([k, v]) => { if (v) out.push({ label: k, to: v }); });
    if (step.on_error && !['stop', 'continue'].includes(step.on_error)) out.push({ label: 'on_error', to: step.on_error });
    return out;
  }
  function setEdge(step, label, to) {
    if (label === 'next') step.next = to || null;
    else if (label === 'on_error') step.on_error = to || 'stop';
    else { step.branches = step.branches || {}; if (to) step.branches[label] = to; else delete step.branches[label]; }
  }

  function renderGraph(def, cat, state, opts) {
    const o = opts || {};
    const steps = def.steps || [];
    steps.forEach((s, i) => { if (!s.position) s.position = { x: 40 + (i % 4) * 250, y: 40 + Math.floor(i / 4) * 120 }; });
    const W = Math.max(900, ...steps.map(s => s.position.x + NODE_W + 80));
    const H = Math.max(480, ...steps.map(s => s.position.y + NODE_H + 80));
    const byId = Object.fromEntries(steps.map(s => [s.id, s]));
    const classes = state.classes || {};
    const edges = steps.flatMap(s => edgeList(s).map(e => ({ from: s, ...e }))).filter(e => byId[e.to]);
    const path = (a, label, b) => {
      const ports = outcomes(a, cat);
      const idx = label === 'on_error' ? ports.length : Math.max(0, ports.indexOf(label));
      const x1 = a.position.x + NODE_W, y1 = a.position.y + 14 + idx * 14;
      if (b.position.x < x1 - 20 && b.position.y > a.position.y + NODE_H / 2) {
        // Target below and not to the right: enter it from the top, so the
        // curve never cuts across either node.
        const x2 = b.position.x + NODE_W / 2, y2 = b.position.y;
        return { d: `M${x1} ${y1} C${x1 + 50} ${y1} ${x2} ${y2 - 50} ${x2} ${y2}`, lx: x1 + 18, ly: (y1 + y2) / 2 };
      }
      const x2 = b.position.x, y2 = b.position.y + NODE_H / 2;
      const dx = Math.max(40, Math.abs(x2 - x1) / 2);
      return { d: `M${x1} ${y1} C${x1 + dx} ${y1} ${x2 - dx} ${y2} ${x2} ${y2}`, lx: (x1 + x2) / 2, ly: (y1 + y2) / 2 - 4 };
    };
    const edgeSvg = edges.map(e => {
      const p = path(e.from, e.label, byId[e.to]);
      const kind = e.label === 'on_error' ? 'soar-edge soar-edge-err' : 'soar-edge';
      return `<path class="${kind}" d="${p.d}" marker-end="url(#soar-arrow)"/>
        ${e.label !== 'next' ? `<text class="soar-edge-label" x="${p.lx.toFixed(0)}" y="${p.ly.toFixed(0)}">${esc(e.label)}</text>` : ''}`;
    }).join('');
    const nodeSvg = steps.map(s => {
      const ports = outcomes(s, cat);
      const status = (o.status || {})[s.id];
      const err = (state.errorSteps || new Set()).has(s.id);
      const cls = classes[s.id] || (cat.steps.find(k => k.type === s.type) || {}).class || 'unknown';
      const portSvg = o.readonly ? '' : [...ports.map((p, i) => `<circle class="soar-port" data-port="${esc(p)}" cx="${NODE_W}" cy="${14 + i * 14}" r="5"><title>${esc(p)}</title></circle>`),
        `<circle class="soar-port soar-port-err" data-port="on_error" cx="${NODE_W}" cy="${14 + ports.length * 14}" r="4"><title>on_error</title></circle>`].join('');
      return `<g class="soar-node soar-c-${esc(cls)}${state.selected === s.id ? ' soar-sel' : ''}${err ? ' soar-err' : ''}${status ? ' soar-st-' + esc(status) : ''}"
          data-node="${esc(s.id)}" transform="translate(${s.position.x} ${s.position.y})" tabindex="0" role="button"
          aria-label="${esc((s.name || s.id) + ' (' + s.type + ')')}">
        <rect class="soar-node-box" width="${NODE_W}" height="${NODE_H}" rx="5"/>
        <rect class="soar-node-band" width="5" height="${NODE_H}" rx="2"/>
        ${def.start === s.id || (!def.start && steps[0] === s) ? `<text class="soar-node-start" x="${NODE_W - 12}" y="${NODE_H - 8}" text-anchor="end">${esc(t('start'))}</text>` : ''}
        <text class="soar-node-title" x="14" y="24">${esc(clipText(s.name || s.id, 27))}<title>${esc(s.name || s.id)}</title></text>
        <text class="soar-node-type" x="14" y="44">${esc(s.type)}${status ? ' · ' + esc(t(RUN_LABEL[status] || status)) : ''}</text>
        ${portSvg}</g>`;
    }).join('');
    return `<svg class="soar-canvas" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="${esc(t('Playbook graph'))}">
      <defs><marker id="soar-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
        <path class="soar-arrowhead" d="M0 0 L10 5 L0 10 z"/></marker></defs>
      <g class="soar-edges">${edgeSvg}</g><g class="soar-nodes">${nodeSvg}</g>
      <line class="soar-drag-line" id="soar-dragline" x1="0" y1="0" x2="0" y2="0" hidden/></svg>`;
  }

  function fieldInput(f, value, idBase) {
    const id = `${idBase}-${f.name}`;
    const v = value === undefined ? (f.default === undefined ? '' : f.default) : value;
    const lbl = `<label class="lbl" for="${id}">${esc(t(f.label))}${f.required ? '<span class="req">*</span>' : ''}</label>`;
    const hint = f.help ? `<span class="hint">${esc(t(f.help))}</span>` : '';
    if (f.type === 'select') {
      return `<div class="field">${lbl}<select id="${id}" data-f="${esc(f.name)}"><option value=""></option>${(f.options || []).map(o =>
        `<option value="${esc(o)}"${o === v ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select>${hint}</div>`;
    }
    if (f.type === 'bool') {
      return `<div class="field"><label class="soar-check"><input type="checkbox" id="${id}" data-f="${esc(f.name)}" data-kind="bool"${v === true ? ' checked' : ''}> ${esc(t(f.label))}</label>${hint}</div>`;
    }
    const structured = typeof v === 'object' && v !== null;
    if (structured || ['cases', 'step', 'tags', 'multiselect'].includes(f.type) || f.type === 'template' && typeof v !== 'string') {
      return `<div class="field">${lbl}<textarea id="${id}" class="soar-json" data-f="${esc(f.name)}" data-kind="json" spellcheck="false">${v === '' ? '' : json(v)}</textarea>
        <span class="hint">${esc(t('JSON, or a "{{ expression }}" string.'))}</span>${hint}</div>`;
    }
    if (f.type === 'textarea' || f.type === 'expression') {
      return `<div class="field">${lbl}<textarea id="${id}" data-f="${esc(f.name)}" spellcheck="false">${esc(v)}</textarea>${hint}</div>`;
    }
    return `<div class="field">${lbl}<input id="${id}" data-f="${esc(f.name)}"${f.type === 'number' ? ' data-kind="number"' : ''} value="${esc(v)}">${hint}</div>`;
  }

  function readField(input) {
    const kind = input.dataset.kind;
    if (kind === 'bool') return input.checked;
    const raw = input.value;
    if (raw === '') return undefined;
    if (kind === 'number') return /^-?\d+$/.test(raw.trim()) ? Number(raw) : raw;
    if (kind === 'json') {
      const s = raw.trim();
      if (s.startsWith('{{')) return s;
      try { return JSON.parse(s); } catch { throw new Error(t('{field}: not valid JSON', { field: input.dataset.f })); }
    }
    return raw;
  }

  async function editorPage(el, parts, params) {
    const id = qp(params, 'id');
    if (!id) { VEYRS.navigate('#/soar'); return; }
    el.innerHTML = loading();
    let pb, cat;
    try { [pb, cat] = await Promise.all([VEYRS.get(`/soar/playbooks/${enc(id)}`), catalogue()]); }
    catch (e) { el.innerHTML = ''; fail(e); return; }
    const def = JSON.parse(JSON.stringify(pb.draft || {}));
    def.steps = def.steps || [];
    def.triggers = def.triggers || [{ event: 'manual' }];
    const state = { selected: null, classes: (pb.validation || {}).step_classes || {}, errorSteps: new Set(), report: pb.validation, dirty: false };
    const writable = can('soar:write');

    el.innerHTML = `
      <div class="page-head"><div><h1 data-no-i18n>${esc(pb.name)}</h1>
        <p><span class="mono small" data-no-i18n>${esc(pb.slug)}</span> · ${pb.current_version ? esc(t('published v{n}', { n: pb.current_version })) : esc(t('not published yet'))}
          · ${pb.enabled ? esc(t('switched on')) : esc(t('switched off'))}</p></div>
        <div class="page-actions">
          <a class="btn" href="#/soar-runs?playbook=${enc(pb.id)}">${esc(t('Run history'))}</a>
          ${writable ? `<button class="btn" id="soar-validate">${esc(t('Validate'))}</button>
          <button class="btn" id="soar-save">${esc(t('Save draft'))}</button>
          <button class="btn btn-primary" id="soar-publish">${esc(t('Publish'))}</button>` : ''}
        </div></div>
      <div class="tabs" id="soar-tabs">
        <button data-t="graph" class="active">${esc(t('Graph'))}</button>
        <button data-t="playbook">${esc(t('Triggers, inputs and settings'))}</button>
        <button data-t="versions">${esc(t('Versions'))}</button>
      </div>
      <div id="soar-tab"></div>`;

    const tabEl = el.querySelector('#soar-tab');
    const tabs = el.querySelector('#soar-tabs');
    tabs.onclick = e => {
      const k = e.target.dataset.t;
      if (!k) return;
      tabs.querySelectorAll('button').forEach(b => b.classList.toggle('active', b.dataset.t === k));
      ({ graph: graphTab, playbook: settingsTab, versions: versionsTab })[k]();
    };

    function reportHtml() {
      const r = state.report;
      if (!r) return '';
      const general = (r.errors || []).filter(x => !x.step);
      const warn = (r.warnings || []);
      return `${r.ok ? `<p class="small soar-ok">${esc(t('The draft validates.'))}</p>` : `<p class="form-error">${esc(t('{n} problem(s) must be fixed before publishing.', { n: (r.errors || []).length }))}</p>`}
        ${general.length ? `<ul class="soar-errs">${general.map(x => `<li data-no-i18n>${esc((x.field ? x.field + ': ' : '') + x.message)}</li>`).join('')}</ul>` : ''}
        ${warn.length ? `<ul class="soar-warns">${warn.map(x => `<li data-no-i18n>${esc((x.step ? x.step + ': ' : '') + x.message)}</li>`).join('')}</ul>` : ''}`;
    }
    function applyReport(r) {
      state.report = r;
      state.classes = r.step_classes || state.classes;
      state.errorSteps = new Set((r.errors || []).filter(x => x.step).map(x => x.step));
    }

    function graphTab() {
      tabEl.innerHTML = `<div class="soar-editor">
        <aside class="card soar-palette" aria-label="${esc(t('Step palette'))}">
          <h2>${esc(t('Steps'))}</h2>
          ${cat.classes.map(c => {
            const kinds = cat.steps.filter(s => s.class === c);
            return kinds.length ? `<div class="soar-pal-group"><div class="soar-pal-h">${classPill(c)}</div>
              ${kinds.map(k => `<button class="soar-pal-item" data-add="${esc(k.type)}"${writable ? '' : ' disabled'} title="${esc(t(k.summary))}">${esc(t(k.label))}</button>`).join('')}</div>` : '';
          }).join('')}
          <p class="small muted">${esc(t('Drag a node to move it. Drag from a dot on its right edge onto another node to connect that outcome.'))}</p>
        </aside>
        <div class="card soar-stage"><div class="soar-scroll" id="soar-scroll"></div><div id="soar-report">${reportHtml()}</div></div>
        <aside class="card soar-props" id="soar-props"></aside></div>`;
      tabEl.querySelectorAll('[data-add]').forEach(b => { b.onclick = () => addStep(b.dataset.add); });
      drawGraph();
      drawProps();
    }

    function drawGraph() {
      const holder = tabEl.querySelector('#soar-scroll');
      if (!holder) return;
      holder.innerHTML = renderGraph(def, cat, state);
      wireGraph(holder.querySelector('svg'));
    }

    function svgPoint(svg, evt) {
      const pt = svg.createSVGPoint();
      pt.x = evt.clientX; pt.y = evt.clientY;
      const m = svg.getScreenCTM();
      return m ? pt.matrixTransform(m.inverse()) : { x: evt.clientX, y: evt.clientY };
    }

    function wireGraph(svg) {
      let drag = null;
      const line = svg.querySelector('#soar-dragline');
      svg.querySelectorAll('[data-node]').forEach(g => {
        g.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(g.dataset.node); } };
        g.onclick = e => { if (!e.target.dataset.port) select(g.dataset.node); };
      });
      svg.onpointerdown = e => {
        if (!writable) return;
        const port = e.target.closest('[data-port]');
        const node = e.target.closest('[data-node]');
        if (!node) return;
        const step = def.steps.find(s => s.id === node.dataset.node);
        const p = svgPoint(svg, e);
        if (port) {
          drag = { kind: 'link', step, label: port.dataset.port, x: p.x, y: p.y };
          line.setAttribute('x1', p.x); line.setAttribute('y1', p.y); line.setAttribute('x2', p.x); line.setAttribute('y2', p.y);
          line.removeAttribute('hidden');
        } else {
          drag = { kind: 'move', step, node, dx: p.x - step.position.x, dy: p.y - step.position.y, moved: false };
        }
        svg.setPointerCapture(e.pointerId);
      };
      svg.onpointermove = e => {
        if (!drag) return;
        const p = svgPoint(svg, e);
        if (drag.kind === 'link') { line.setAttribute('x2', p.x); line.setAttribute('y2', p.y); return; }
        drag.moved = true;
        drag.step.position = { x: Math.max(0, Math.round(p.x - drag.dx)), y: Math.max(0, Math.round(p.y - drag.dy)) };
        drag.node.setAttribute('transform', `translate(${drag.step.position.x} ${drag.step.position.y})`);
      };
      svg.onpointerup = e => {
        if (!drag) return;
        const d = drag; drag = null;
        try { svg.releasePointerCapture(e.pointerId); } catch { /* already released */ }
        line.setAttribute('hidden', '');
        if (d.kind === 'move') { if (d.moved) { state.dirty = true; drawGraph(); } return; }
        const under = document.elementFromPoint(e.clientX, e.clientY);
        const target = under && under.closest ? under.closest('[data-node]') : null;
        if (!target || target.dataset.node === d.step.id) return;
        setEdge(d.step, d.label, target.dataset.node);
        state.dirty = true;
        drawGraph(); drawProps();
      };
    }

    function select(sid) { state.selected = sid; drawGraph(); drawProps(); }

    function addStep(type) {
      const kind = cat.steps.find(s => s.type === type);
      let n = def.steps.length + 1, sid = `${type.replace(/[^a-z_]/g, '').slice(0, 30)}_${n}`;
      while (def.steps.some(s => s.id === sid)) { n += 1; sid = `${type.slice(0, 30)}_${n}`; }
      const params = {};
      (kind.fields || []).forEach(f => { if (f.default !== undefined) params[f.name] = f.default; });
      const last = def.steps[def.steps.length - 1];
      def.steps.push({ id: sid, type, name: t(kind.label), params,
        position: last ? { x: last.position.x, y: last.position.y + 110 } : { x: 40, y: 40 } });
      if (!def.start) def.start = sid;
      state.dirty = true;
      select(sid);
    }

    function drawProps() {
      const box = tabEl.querySelector('#soar-props');
      if (!box) return;
      const step = def.steps.find(s => s.id === state.selected);
      if (!step) {
        box.innerHTML = `<h2>${esc(t('Properties'))}</h2><p class="small muted">${esc(t('Select a step to edit it, or add one from the palette.'))}</p>`;
        return;
      }
      const kind = cat.steps.find(s => s.type === step.type) || { fields: [], branches: [], class: 'unknown', label: step.type };
      const errs = ((state.report || {}).errors || []).filter(x => x.step === step.id);
      const others = def.steps.filter(s => s.id !== step.id);
      const stricter = cat.classes.filter(c => cat.classes.indexOf(c) > cat.classes.indexOf(kind.class));
      box.innerHTML = `<h2>${esc(t(kind.label))}</h2>
        <p class="small muted">${esc(t(kind.summary || ''))}</p>
        <p>${classPill(state.classes[step.id] || kind.class)}</p>
        ${errs.length ? `<ul class="soar-errs">${errs.map(x => `<li data-no-i18n>${esc((x.field ? x.field + ': ' : '') + x.message)}</li>`).join('')}</ul>` : ''}
        <div id="soar-pform">
          <div class="field"><label class="lbl" for="soar-p-id">${esc(t('Step id'))}</label><input id="soar-p-id" value="${esc(step.id)}" pattern="[a-z][a-z0-9_]*" maxlength="40"></div>
          <div class="field"><label class="lbl" for="soar-p-name">${esc(t('Name'))}</label><input id="soar-p-name" value="${esc(step.name || '')}" maxlength="200"></div>
          ${(kind.fields || []).map(f => fieldInput(f, (step.params || {})[f.name], 'soar-pf')).join('')}
          <div class="formsec"><div class="field"><label class="lbl" for="soar-p-err">${esc(t('On error'))}</label>
            <select id="soar-p-err"><option value="stop">${esc(t('Stop the run'))}</option><option value="continue"${step.on_error === 'continue' ? ' selected' : ''}>${esc(t('Continue with next'))}</option>
            ${others.map(o => `<option value="${esc(o.id)}"${step.on_error === o.id ? ' selected' : ''}>${esc(t('Go to {step}', { step: o.id }))}</option>`).join('')}</select></div>
          <div class="grid2"><div class="field"><label class="lbl" for="soar-p-ra">${esc(t('Attempts'))}</label><input id="soar-p-ra" type="number" min="1" max="5" value="${esc((step.retry || {}).max_attempts || 1)}"></div>
            <div class="field"><label class="lbl" for="soar-p-rb">${esc(t('Back-off (s)'))}</label><input id="soar-p-rb" type="number" min="1" max="3600" value="${esc((step.retry || {}).backoff_seconds || 30)}"></div></div>
          ${stricter.length ? `<div class="field"><label class="lbl" for="soar-p-cls">${esc(t('Declare a stricter class'))}</label>
            <select id="soar-p-cls"><option value="">${esc(t('As the step type'))}</option>${stricter.map(c => `<option value="${esc(c)}"${step.class === c ? ' selected' : ''}>${esc(t(CLASS_LABEL[c]))}</option>`).join('')}</select></div>` : ''}
          </div>
          <div class="formsec"><h3 class="sub-h">${esc(t('Outgoing edges'))}</h3>
            ${edgeList(step).length ? `<ul class="soar-edges-list">${edgeList(step).map(e => `<li><span class="mono">${esc(e.label)}</span> → <span class="mono">${esc(e.to)}</span>
              ${writable ? `<button class="link-btn" data-unlink="${esc(e.label)}">${esc(t('Remove'))}</button>` : ''}</li>`).join('')}</ul>` : `<p class="small muted">${esc(t('None: the run ends after this step.'))}</p>`}
          </div>
        </div>
        ${writable ? `<div class="form-actions"><button class="btn btn-primary btn-sm" id="soar-apply">${esc(t('Apply'))}</button>
          <button class="btn btn-sm" id="soar-start">${esc(t('Make it the start'))}</button>
          <button class="btn btn-danger btn-sm" id="soar-del">${esc(t('Delete step'))}</button></div>` : ''}`;
      box.querySelectorAll('[data-unlink]').forEach(b => { b.onclick = () => { setEdge(step, b.dataset.unlink, null); state.dirty = true; drawGraph(); drawProps(); }; });
      const apply = box.querySelector('#soar-apply');
      if (apply) apply.onclick = () => {
        try {
          const params = {};
          box.querySelectorAll('[data-f]').forEach(inp => { const v = readField(inp); if (v !== undefined) params[inp.dataset.f] = v; });
          const newId = box.querySelector('#soar-p-id').value.trim();
          if (newId !== step.id) {
            if (!/^[a-z][a-z0-9_]{0,39}$/.test(newId) || def.steps.some(s => s.id === newId)) throw new Error(t('That step id is not valid or already used.'));
            def.steps.forEach(s => {
              if (s.next === step.id) s.next = newId;
              if (s.on_error === step.id) s.on_error = newId;
              Object.keys(s.branches || {}).forEach(k => { if (s.branches[k] === step.id) s.branches[k] = newId; });
            });
            if (def.start === step.id) def.start = newId;
            step.id = newId; state.selected = newId;
          }
          step.name = box.querySelector('#soar-p-name').value;
          step.params = params;
          step.on_error = box.querySelector('#soar-p-err').value;
          const attempts = Number(box.querySelector('#soar-p-ra').value) || 1;
          step.retry = attempts > 1 ? { max_attempts: attempts, backoff_seconds: Number(box.querySelector('#soar-p-rb').value) || 30, factor: 2 } : undefined;
          const cls = box.querySelector('#soar-p-cls');
          if (cls) { if (cls.value) step.class = cls.value; else delete step.class; }
          state.dirty = true;
          drawGraph(); drawProps();
        } catch (e) { fail(e); }
      };
      const st = box.querySelector('#soar-start');
      if (st) st.onclick = () => { def.start = step.id; state.dirty = true; drawGraph(); };
      const del = box.querySelector('#soar-del');
      if (del) del.onclick = () => {
        def.steps = def.steps.filter(s => s.id !== step.id);
        def.steps.forEach(s => {
          if (s.next === step.id) s.next = null;
          if (s.on_error === step.id) s.on_error = 'stop';
          Object.keys(s.branches || {}).forEach(k => { if (s.branches[k] === step.id) delete s.branches[k]; });
        });
        if (def.start === step.id) def.start = def.steps.length ? def.steps[0].id : null;
        state.selected = null; state.dirty = true;
        drawGraph(); drawProps();
      };
    }

    function settingsTab() {
      const block = (key, label, help) => `<div class="field"><label class="lbl" for="soar-s-${key}">${esc(t(label))}</label>
        <textarea id="soar-s-${key}" class="soar-json soar-json-tall" data-s="${key}" spellcheck="false"${writable ? '' : ' readonly'}>${json(def[key] === undefined ? (key === 'outputs' || key === 'settings' ? {} : []) : def[key])}</textarea>
        <span class="hint">${esc(t(help))}</span></div>`;
      tabEl.innerHTML = `<div class="card">
        <p class="small muted">${esc(t('Events: {events}. Conditions and templates use the playbook expression language (no code).', { events: cat.events.join(', ') }))}</p>
        <div class="grid2">
          ${block('triggers', 'Triggers', 'e.g. [{"event": "alert.created", "when": "trigger.payload.severity == \'high\'"}, {"event": "schedule", "cron": "*/15 * * * *"}]')}
          ${block('inputs', 'Inputs', 'e.g. [{"name": "source_ip", "type": "string", "from": "trigger.payload.source_ip", "required": true}]')}
          ${block('outputs', 'Outputs', 'e.g. {"case": "{{ steps.case.case_id }}"}')}
          ${block('settings', 'Settings', 'compensate_on_failure, max_concurrent (1-50), timeout_minutes')}
        </div>
        <div class="formsec"><h3 class="sub-h">${esc(t('Try an expression'))}</h3>
          <div class="grid2"><div class="field"><label class="lbl" for="soar-x-e">${esc(t('Expression'))}</label><input id="soar-x-e" class="mono" value="trigger.payload.severity == 'high'"></div>
          <div class="field"><label class="lbl" for="soar-x-d">${esc(t('Sample data (JSON)'))}</label><input id="soar-x-d" class="mono" value='{"trigger": {"payload": {"severity": "high"}}}'></div></div>
          <button class="btn btn-sm" id="soar-x-go">${esc(t('Evaluate'))}</button> <span id="soar-x-out" class="mono small" data-no-i18n></span></div>
        ${writable ? `<div class="form-actions"><button class="btn btn-primary" id="soar-s-apply">${esc(t('Apply'))}</button></div>` : ''}</div>`;
      const ap = tabEl.querySelector('#soar-s-apply');
      if (ap) ap.onclick = () => {
        try {
          tabEl.querySelectorAll('[data-s]').forEach(ta => { def[ta.dataset.s] = JSON.parse(ta.value || 'null'); });
          state.dirty = true;
          VEYRS.ok(t('Applied to the draft. Save it to keep it.'));
        } catch { fail({ message: t('One of the blocks is not valid JSON.') }); }
      };
      tabEl.querySelector('#soar-x-go').onclick = async () => {
        const out = tabEl.querySelector('#soar-x-out');
        let data = {};
        try { data = JSON.parse(tabEl.querySelector('#soar-x-d').value || '{}'); } catch { out.textContent = t('Sample data is not JSON.'); return; }
        try {
          const r = await VEYRS.post('/soar/expression/test', { expression: tabEl.querySelector('#soar-x-e').value, data });
          out.textContent = r.ok ? '= ' + JSON.stringify(r.value) : r.error;
        } catch (e) { fail(e); }
      };
    }

    async function versionsTab() {
      tabEl.innerHTML = loading();
      const versions = (await VEYRS.get(`/soar/playbooks/${enc(pb.id)}/versions`)).items || [];
      tabEl.innerHTML = `<div class="card">${VEYRS.table([
        { label: t('Version'), cell: v => `v${esc(v.version)}${v.version === pb.current_version ? ` <span class="pill st-ok">${esc(t('Current'))}</span>` : ''}` },
        { label: t('Published'), cell: v => fmt(v.published_at) },
        { label: t('By'), data: true, cell: v => esc(v.published_by || '') },
        { label: t('Notes'), data: true, cell: v => esc(v.notes || '') },
        { label: t('Digest'), data: true, cell: v => `<span class="mono small">${esc(String(v.digest).slice(0, 16))}…</span>` },
        { label: '', cell: v => `<button class="btn btn-sm" data-diff="${esc(v.version)}">${esc(t('Diff with draft'))}</button>
          ${writable ? `<button class="btn btn-sm" data-revert="${esc(v.version)}">${esc(t('Copy into draft'))}</button>` : ''}` },
      ], versions, { emptyTitle: t('Nothing published yet'), emptyHint: t('Publish the draft to create version 1.') })}
        <div id="soar-diff" class="mt-3"></div></div>`;
      tabEl.querySelectorAll('[data-diff]').forEach(b => { b.onclick = async () => {
        const d = (await VEYRS.get(`/soar/playbooks/${enc(pb.id)}/diff?from=${enc(b.dataset.diff)}&to=draft`)).diff;
        const flags = ['start', 'triggers', 'inputs', 'outputs', 'settings'].filter(k => d[k + '_changed']);
        tabEl.querySelector('#soar-diff').innerHTML = `<h3 class="sub-h">${esc(t('v{n} → draft', { n: b.dataset.diff }))}</h3>
          <dl class="kv" data-no-i18n><dt>${esc(t('Added'))}</dt><dd>${esc(d.added.join(', ') || '—')}</dd>
          <dt>${esc(t('Removed'))}</dt><dd>${esc(d.removed.join(', ') || '—')}</dd>
          <dt>${esc(t('Changed'))}</dt><dd>${esc(Object.entries(d.changed).map(([k, v]) => k + ' (' + Object.keys(v).join(', ') + ')').join('; ') || '—')}</dd>
          <dt>${esc(t('Moved only'))}</dt><dd>${esc(d.moved.join(', ') || '—')}</dd>
          <dt>${esc(t('Playbook-level'))}</dt><dd>${esc(flags.join(', ') || '—')}</dd></dl>`;
      }; });
      tabEl.querySelectorAll('[data-revert]').forEach(b => { b.onclick = async () => {
        try {
          const r = await VEYRS.post(`/soar/playbooks/${enc(pb.id)}/revert`, { version: Number(b.dataset.revert) });
          Object.keys(def).forEach(k => delete def[k]);
          Object.assign(def, JSON.parse(JSON.stringify(r.draft)));
          VEYRS.ok(t('Version copied into the draft.'));
        } catch (e) { fail(e); }
      }; });
    }

    async function save() {
      const r = await VEYRS.put(`/soar/playbooks/${enc(pb.id)}/draft`, { definition: def });
      applyReport(r.validation);
      state.dirty = false;
      return r;
    }
    const sv = el.querySelector('#soar-save');
    if (sv) sv.onclick = async () => { try { await save(); VEYRS.ok(t('Draft saved.')); graphTab(); } catch (e) { fail(e); } };
    const va = el.querySelector('#soar-validate');
    if (va) va.onclick = async () => {
      try { applyReport(await VEYRS.post(`/soar/playbooks/${enc(pb.id)}/validate`, { definition: def })); graphTab(); }
      catch (e) { fail(e); }
    };
    const pu = el.querySelector('#soar-publish');
    if (pu) pu.onclick = async () => {
      const form = await VEYRS.modal({ title: t('Publish a new version'),
        body: `<p class="small">${esc(t('The draft is saved, validated, and frozen as an immutable version. Running playbooks keep the version they started with.'))}</p>
          <div class="field"><label class="lbl" for="soar-pn">${esc(t('Notes'))}</label><textarea id="soar-pn" name="notes" maxlength="2000"></textarea></div>`,
        actions: [{ label: t('Publish') }] });
      if (!form) return;
      try {
        await save();
        const r = await VEYRS.post(`/soar/playbooks/${enc(pb.id)}/publish`, { notes: form.notes || null });
        VEYRS.ok(t('Published v{n}.', { n: r.version.version }));
        editorPage(el, parts, params);
      } catch (e) {
        if (e.data && e.data.errors) { applyReport(e.data); graphTab(); }
        fail(e);
      }
    };
    graphTab();
  }

  /* ── Runs ─────────────────────────────────────────────────────────────── */
  async function runsPage(el, parts, params) {
    const runId = qp(params, 'run');
    if (runId) return runDetail(el, runId);
    el.innerHTML = loading();
    const pbId = qp(params, 'playbook'), st = qp(params, 'state');
    let data, pbs;
    try {
      [data, pbs] = await Promise.all([VEYRS.get('/soar/runs' + VEYRS.qs({ playbook_id: pbId, state: st, limit: 200 })),
        VEYRS.get('/soar/playbooks')]);
    } catch (e) { el.innerHTML = ''; fail(e); return; }
    const states = Object.keys(RUN_LABEL).filter(k => ['queued', 'running', 'waiting', 'waiting_approval', 'succeeded', 'failed', 'cancelled', 'killed'].includes(k));
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Playbook runs'))}</h1>
        <p>${esc(t('Every run with its version, trigger and outcome. Open one to see each step.'))}</p></div></div>
      <div class="filters"><label>${esc(t('Playbook'))} <select id="soar-f-pb"><option value="">${esc(t('All'))}</option>${(pbs.items || []).map(p =>
        `<option value="${esc(p.id)}"${p.id === pbId ? ' selected' : ''} data-no-i18n>${esc(p.name)}</option>`).join('')}</select></label>
        <label>${esc(t('State'))} <select id="soar-f-st"><option value="">${esc(t('All'))}</option>${states.map(s =>
        `<option value="${s}"${s === st ? ' selected' : ''}>${esc(t(RUN_LABEL[s]))} (${VEYRS.fmtNum((data.states || {})[s] || 0)})</option>`).join('')}</select></label></div>
      <div class="card" id="soar-runs" data-total="${Number(data.total) || 0}"></div>`;
    el.querySelector('#soar-runs').innerHTML = VEYRS.table([
      { label: t('Started'), cell: r => fmt(r.created_at) },
      { label: t('Playbook'), data: true, cell: r => esc(r.playbook || r.playbook_id) + ` <span class="muted small">v${esc(r.version)}</span>` },
      { label: t('Trigger'), data: true, cell: r => `<span class="mono small">${esc(r.trigger_event)}</span>` },
      { label: t('State'), cell: r => statePill(r.state) },
      { label: t('Steps'), num: true, cell: r => VEYRS.fmtNum(r.steps_executed) },
      { label: t('Initiated by'), data: true, cell: r => esc(r.initiated_by) },
      { label: t('Error'), data: true, cell: r => r.error ? `<span class="small soar-trunc">${esc(r.error)}</span>` : '' },
    ], data.items || [], { onRow: true, emptyTitle: t('No run yet'), emptyHint: t('Runs appear when a trigger fires or somebody starts one.') });
    el.querySelectorAll('#soar-runs tr[data-id]').forEach(tr => {
      const open = () => VEYRS.navigate(`#/soar-runs?run=${enc(tr.dataset.id)}`);
      tr.onclick = open; tr.onkeydown = e => { if (e.key === 'Enter') open(); };
    });
    const go = () => VEYRS.navigate('#/soar-runs' + VEYRS.qs({ playbook: el.querySelector('#soar-f-pb').value, state: el.querySelector('#soar-f-st').value }));
    el.querySelector('#soar-f-pb').onchange = go;
    el.querySelector('#soar-f-st').onchange = go;
  }

  async function runDetail(el, runId) {
    el.innerHTML = loading();
    let r, cat;
    try { [r, cat] = await Promise.all([VEYRS.get(`/soar/runs/${enc(runId)}`), catalogue()]); }
    catch (e) { el.innerHTML = ''; fail(e); return; }
    const status = {};
    (r.steps || []).forEach(s => { if (s.iteration === -1 || !status[s.step_id]) status[s.step_id] = s.status; });
    const def = JSON.parse(JSON.stringify(r.definition || { steps: [] }));
    const active = ['queued', 'running', 'waiting', 'waiting_approval'].includes(r.state);
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Playbook run'))} <span class="mono" data-no-i18n>${esc(r.id.slice(0, 8))}</span></h1>
        <p><span data-no-i18n>${esc(r.playbook || '')}</span> v${esc(r.version)} · ${statePill(r.state)} · ${esc(t('trigger {e}', { e: r.trigger_event }))} · ${esc(t('by {who}', { who: r.initiated_by }))}</p></div>
        <div class="page-actions"><a class="btn" href="#/soar-runs">${esc(t('All runs'))}</a>
          ${active && can('soar:write') ? `<button class="btn btn-danger" id="soar-cancel">${esc(t('Cancel run'))}</button>` : ''}
          ${!active && can('soar:admin') && (r.compensations || []).some(c => c.state === 'pending') ? `<button class="btn" id="soar-comp">${esc(t('Undo internal changes'))}</button>` : ''}</div></div>
      ${r.error ? `<div class="card soar-kill"><strong>${esc(t('Error'))}</strong> <span data-no-i18n>${esc(r.error)}</span></div>` : ''}
      <div class="card"><div class="soar-scroll">${renderGraph(def, cat, { classes: r.step_classes || {} }, { readonly: true, status })}</div></div>
      <div class="card mt-4"><h2>${esc(t('Steps'))}</h2>${VEYRS.table([
        { label: t('Step'), data: true, cell: s => `<span class="mono">${esc(s.step_id)}</span>${s.iteration >= 0 ? ` <span class="muted small">#${esc(s.iteration)}</span>` : ''}` },
        { label: t('Type'), data: true, cell: s => `<span class="mono small">${esc(s.type)}</span>` },
        { label: t('Class'), cell: s => classPill(s.class) },
        { label: t('Attempt'), num: true, cell: s => esc(s.attempt) },
        { label: t('Status'), cell: s => statePill(s.status) },
        { label: t('Started'), cell: s => fmt(s.started_at) },
        { label: t('Detail'), data: true, cell: s => `<details class="soar-io"><summary>${esc(s.error ? t('Error') : t('Input / output'))}</summary>
          ${s.error ? `<p class="form-error">${esc(s.error)}</p>` : ''}<pre class="soar-pre">${json({ input: s.input, output: s.output, next: s.next, resume_at: s.resume_at })}</pre></details>` },
      ], r.steps || [], { emptyTitle: t('No step ran yet') })}</div>
      <div class="grid2 mt-4">
        <div class="card"><h2>${esc(t('Inputs and outputs'))}</h2><pre class="soar-pre" data-no-i18n>${json({ inputs: r.inputs, outputs: r.outputs, approved_by: r.approved_by, path: r.path })}</pre></div>
        <div class="card"><h2>${esc(t('Trigger payload'))}</h2><pre class="soar-pre" data-no-i18n>${json(r.trigger_payload)}</pre></div></div>
      <div class="grid2 mt-4">
        <div class="card"><h2>${esc(t('Approvals'))}</h2>${VEYRS.table([
          { label: t('Step'), data: true, cell: a => `<span class="mono">${esc(a.step_id)}</span>` },
          { label: t('Role'), data: true, cell: a => esc(a.approver_role) },
          { label: t('State'), cell: a => statePill(a.state) },
          { label: t('Decided by'), data: true, cell: a => esc(a.decided_by || '—') },
        ], r.approvals || [], { emptyTitle: t('No approval in this run') })}</div>
        <div class="card"><h2>${esc(t('Compensations'))}</h2>${VEYRS.table([
          { label: t('Step'), data: true, cell: c => `<span class="mono">${esc(c.step_id)}</span>` },
          { label: t('Change'), data: true, cell: c => esc(`${c.kind} ${c.target_type}${c.field ? '.' + c.field : ''}`) },
          { label: t('State'), cell: c => statePill(c.state) },
        ], r.compensations || [], { emptyTitle: t('No internal change to undo') })}
        ${(r.evidence || []).length ? `<h3 class="sub-h mt-3">${esc(t('Evidence'))}</h3><ul class="small" data-no-i18n>${r.evidence.map(e => `<li>${esc(e.label)} · <span class="mono">${esc(e.digest.slice(0, 12))}</span>${e.case_id ? ' · ' + esc(e.case_id) : ''}</li>`).join('')}</ul>` : ''}</div></div>`;
    const cb = el.querySelector('#soar-cancel');
    if (cb) cb.onclick = async () => { try { await VEYRS.post(`/soar/runs/${enc(r.id)}/cancel`, {}); runDetail(el, runId); } catch (e) { fail(e); } };
    const comp = el.querySelector('#soar-comp');
    if (comp) comp.onclick = async () => {
      try { const x = await VEYRS.post(`/soar/runs/${enc(r.id)}/compensate`, {}); VEYRS.ok(t('{n} change(s) reverted.', { n: x.reverted })); runDetail(el, runId); }
      catch (e) { fail(e); }
    };
  }

  /* ── Approvals ────────────────────────────────────────────────────────── */
  async function approvalsPage(el) {
    el.innerHTML = loading();
    let data;
    try { data = await VEYRS.get('/soar/approvals?state=pending'); } catch (e) { el.innerHTML = ''; fail(e); return; }
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Playbook approvals'))}</h1>
      <p>${esc(t('Steps waiting for a person. Only holders of the named role decide; the person who started a run cannot approve it. A timeout follows the timeout edge, after an escalation if one is set.'))}</p></div></div>
      <div class="card" id="soar-appr"></div>`;
    el.querySelector('#soar-appr').innerHTML = VEYRS.table([
      { label: t('Due'), cell: a => fmt(a.due_at) + (a.escalated_at ? ` <span class="pill st-warn">${esc(t('Escalated'))}</span>` : '') },
      { label: t('Playbook'), data: true, cell: a => `${esc(a.playbook || '')}<div class="small"><a href="#/soar-runs?run=${enc(a.run_id)}">${esc(t('Open run'))}</a></div>` },
      { label: t('Question'), data: true, cell: a => `${esc(a.prompt)}<details class="soar-io"><summary>${esc(t('Details'))}</summary><pre class="soar-pre">${json(a.summary)}</pre></details>` },
      { label: t('Role'), data: true, cell: a => esc(a.approver_role) + (a.escalate_to_role ? ` → ${esc(a.escalate_to_role)}` : '') },
      { label: '', cell: a => a.can_decide ? `<button class="btn btn-sm btn-primary" data-ok="${esc(a.id)}">${esc(t('Approve'))}</button>
          <button class="btn btn-sm btn-danger" data-no="${esc(a.id)}">${esc(t('Reject'))}</button>` : `<span class="small muted">${esc(t('Not your role'))}</span>` },
    ], data.items || [], { emptyTitle: t('Nothing waiting for a decision'), emptyHint: t('Approval steps of running playbooks appear here.') });
    const decide = async (aid, decision) => {
      const form = await VEYRS.modal({ title: decision === 'approved' ? t('Approve') : t('Reject'),
        body: `<div class="field"><label class="lbl" for="soar-dc">${esc(t('Comment'))}</label><textarea id="soar-dc" name="comment" maxlength="2000"></textarea></div>`,
        actions: [{ label: decision === 'approved' ? t('Approve') : t('Reject'), cls: decision === 'approved' ? 'btn-primary' : 'btn-danger' }] });
      if (!form) return;
      try { await VEYRS.post(`/soar/approvals/${enc(aid)}/decide`, { decision, comment: form.comment || null }); VEYRS.ok(t('Decision recorded.')); approvalsPage(el); }
      catch (e) { fail(e); }
    };
    el.querySelectorAll('[data-ok]').forEach(b => { b.onclick = () => decide(b.dataset.ok, 'approved'); });
    el.querySelectorAll('[data-no]').forEach(b => { b.onclick = () => decide(b.dataset.no, 'rejected'); });
  }

  /* ── Configure: limits, kill switch, webhooks ────────────────────────── */
  async function configPage(el) {
    el.innerHTML = loading();
    let s, hooks;
    try { [s, hooks] = await Promise.all([VEYRS.get('/soar/settings'), VEYRS.get('/soar/webhooks')]); }
    catch (e) { el.innerHTML = ''; fail(e); return; }
    const admin = can('soar:admin');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('SOAR settings'))}</h1>
      <p>${esc(t('Limits, the kill switch, read-only integration operations and the signed webhooks that can start a playbook.'))}</p></div></div>
      <div class="card ${s.kill_switch ? 'soar-kill' : ''}"><h2>${esc(t('Kill switch'))}</h2>
        <p class="small">${s.kill_switch ? esc(t('ON since {at} by {who}: {why}', { at: fmt(s.killed_at), who: s.killed_by || '?', why: s.kill_reason || '' })) : esc(t('Off. Turning it on stops every active run at its next step and refuses new runs.'))}</p>
        ${admin ? `<button class="btn ${s.kill_switch ? '' : 'btn-danger'}" id="soar-kill">${esc(s.kill_switch ? t('Allow runs again') : t('Stop all playbooks'))}</button>` : ''}</div>
      <div class="card mt-4"><h2>${esc(t('Limits'))}</h2>
        <div class="form-grid">
          <div class="field"><label class="lbl" for="soar-c-mc">${esc(t('Concurrent runs'))}</label><input id="soar-c-mc" type="number" min="1" max="200" value="${esc(s.max_concurrent_runs)}"></div>
          <div class="field"><label class="lbl" for="soar-c-mh">${esc(t('Runs per hour'))}</label><input id="soar-c-mh" type="number" min="1" max="100000" value="${esc(s.max_runs_per_hour)}"></div>
          <div class="field"><label class="lbl" for="soar-c-rd">${esc(t('Keep finished runs (days)'))}</label><input id="soar-c-rd" type="number" min="7" max="3650" value="${esc(s.retention_days)}"></div>
        </div>
        <div class="field"><label class="soar-check"><input type="checkbox" id="soar-c-af"${s.approval_for_automated ? ' checked' : ''}> ${esc(t('Authorized-automated steps also need an approval in front of them'))}</label></div>
        <div class="field"><span class="lbl">${esc(t('Read-only integration operations playbooks may call'))}</span>
          <div class="checkgrid">${s.available_integration_ops.map(op => `<label><input type="checkbox" data-op="${esc(op)}"${s.allowed_integration_ops.includes(op) ? ' checked' : ''}> <span class="mono small">${esc(op)}</span></label>`).join('')}</div></div>
        <p class="small muted">${esc(t('{n} run(s) were not started because of the hourly limit.', { n: s.suppressed_total }))}</p>
        ${admin ? `<div class="form-actions"><button class="btn btn-primary" id="soar-c-save">${esc(t('Save'))}</button></div>` : ''}</div>
      <div class="card mt-4"><div class="row-between"><h2>${esc(t('Signed webhooks'))}</h2>${admin ? `<button class="btn btn-sm" id="soar-wh-new">${esc(t('New webhook'))}</button>` : ''}</div>
        <p class="small muted">${esc(t('POST JSON with X-VEYRS-Timestamp and X-VEYRS-Signature (hmac-sha256 over "<timestamp>." + body). A delivery is accepted once; replays and stale timestamps are refused. A playbook listens with the trigger {"event": "webhook", "webhook": "<slug>"}.'))}</p>
        <div id="soar-wh"></div></div>`;
    el.querySelector('#soar-wh').innerHTML = VEYRS.table([
      { label: t('Name'), cell: w => `<strong>${esc(w.name)}</strong> <span class="mono small">${esc(w.slug)}</span>` },
      { label: t('URL'), cell: w => `<span class="mono small">${esc(w.url)}</span>` },
      { label: t('Received'), num: true, cell: w => VEYRS.fmtNum(w.received_count) },
      { label: t('Last'), cell: w => fmt(w.last_received_at) },
      { label: '', cell: w => admin ? `<button class="btn btn-sm" data-rot="${esc(w.id)}">${esc(t('New secret'))}</button> <button class="btn btn-sm btn-danger" data-delw="${esc(w.id)}">${esc(t('Delete'))}</button>` : '' },
    ], hooks.items || [], { emptyTitle: t('No webhook'), emptyHint: t('Create one to let a mail gateway or a ticketing system start a playbook.') });
    const showSecret = w => VEYRS.modal({ title: t('Webhook secret'), dismiss: t('Close'),
      body: `<p class="small">${esc(t('Copy it now: it is not shown again.'))}</p><pre class="soar-pre" data-no-i18n>${esc(w.secret)}</pre><p class="mono small" data-no-i18n>${esc(w.url)}</p>` });
    const kb = el.querySelector('#soar-kill');
    if (kb) kb.onclick = async () => {
      let reason = null;
      if (!s.kill_switch) {
        const form = await VEYRS.modal({ title: t('Stop all playbooks?'),
          body: `<div class="field"><label class="lbl" for="soar-kr">${esc(t('Reason'))}</label><input id="soar-kr" name="reason" maxlength="1000"></div>`,
          actions: [{ label: t('Stop all playbooks'), cls: 'btn-danger' }] });
        if (!form) return;
        reason = form.reason || null;
      }
      try { const r = await VEYRS.post('/soar/kill-switch', { on: !s.kill_switch, reason }); VEYRS.ok(r.kill_switch ? t('{n} run(s) stopped.', { n: r.runs_killed }) : t('Runs are allowed again.')); configPage(el); }
      catch (e) { fail(e); }
    };
    const save = el.querySelector('#soar-c-save');
    if (save) save.onclick = async () => {
      try {
        await VEYRS.put('/soar/settings', {
          max_concurrent_runs: Number(el.querySelector('#soar-c-mc').value), max_runs_per_hour: Number(el.querySelector('#soar-c-mh').value),
          retention_days: Number(el.querySelector('#soar-c-rd').value), approval_for_automated: el.querySelector('#soar-c-af').checked,
          allowed_integration_ops: [...el.querySelectorAll('[data-op]:checked')].map(i => i.dataset.op) });
        VEYRS.ok(t('Saved.'));
      } catch (e) { fail(e); }
    };
    const nw = el.querySelector('#soar-wh-new');
    if (nw) nw.onclick = async () => {
      const form = await VEYRS.modal({ title: t('New webhook'),
        body: `<div class="field"><label class="lbl" for="soar-wn">${esc(t('Name'))}</label><input id="soar-wn" name="name" maxlength="200"></div>
          <div class="field"><label class="lbl" for="soar-ws">${esc(t('Slug'))}</label><input id="soar-ws" name="slug" maxlength="80" pattern="[a-z0-9][a-z0-9-]*"></div>`,
        actions: [{ label: t('Create') }] });
      if (!form) return;
      try { const w = await VEYRS.post('/soar/webhooks', { name: form.name, slug: form.slug }); await showSecret(w); configPage(el); }
      catch (e) { fail(e); }
    };
    el.querySelectorAll('[data-rot]').forEach(b => { b.onclick = async () => {
      try { const w = await VEYRS.post(`/soar/webhooks/${enc(b.dataset.rot)}/rotate`, {}); await showSecret(w); configPage(el); } catch (e) { fail(e); }
    }; });
    el.querySelectorAll('[data-delw]').forEach(b => { b.onclick = async () => {
      try { await VEYRS.del(`/soar/webhooks/${enc(b.dataset.delw)}`); configPage(el); } catch (e) { fail(e); }
    }; });
  }

  VEYRS.registerModule({
    key: 'soar',
    nav: [
      { group: 'secops', groupLabel: t('Security operations'), groupIco: 'search',
        path: 'soar', label: t('Playbooks'), ico: 'automation', perm: 'soar:read' },
      { group: 'secops', path: 'soar-runs', label: t('Playbook runs'), ico: 'jobs', perm: 'soar:read' },
      { group: 'secops', path: 'soar-approvals', label: t('Playbook approvals'), ico: 'policies' },
    ],
    configure: [{ path: 'soar-config', label: t('SOAR settings'), ico: 'automation', perm: 'soar:read',
      sec: 'Policies & automation', blurb: t('Playbook limits, kill switch and signed webhooks.') }],
    routes: {
      'soar': playbooksPage,
      'soar-editor': editorPage,
      'soar-runs': runsPage,
      'soar-approvals': approvalsPage,
      'soar-config': configPage,
    },
  });
})();
