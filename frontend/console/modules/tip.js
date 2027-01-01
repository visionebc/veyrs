/* VEYRS Console -- Threat intelligence platform module.
 *
 * Indicator explorer, indicator and object detail, the object graph, feeds
 * health and configuration, sightings, STIX import/export and settings.
 * Plain JS + SVG on the console contract (window.VEYRS): no framework, no
 * inline style or handler, every value escaped, every UI string through
 * VEYRS.t and listed in i18n/en/tip.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('tip module: the console core (window.VEYRS) is not loaded');
    return;
  }

  /* ── Helpers ───────────────────────────────────────────────────────── */
  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const fmtNum = n => (n === null || n === undefined || n === '') ? '—' : Number(n).toLocaleString();
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || VEYRS.t('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const loading = () => `<div class="loading">${esc(VEYRS.t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const qp = (params, k) => (params && typeof params.get === 'function') ? params.get(k) : (params ? params[k] : null);
  const splitList = s => String(s || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
  let seq = 0;
  const uid = p => p + (++seq);

  function collect(root) {
    const out = {};
    root.querySelectorAll('[name]').forEach(f => { out[f.name] = f.type === 'checkbox' ? f.checked : f.value; });
    return out;
  }
  function whenPresent(id, fn) {
    const el = document.getElementById(id);
    if (el) return fn(el);
    setTimeout(() => { const e2 = document.getElementById(id); if (e2) fn(e2); }, 0);
  }
  /* A modal form that reopens with what was typed when the API refuses it. */
  async function formModal({ title, submitLabel, initial, body, submit }) {
    let values = initial || {};
    for (;;) {
      const fid = uid('tipf');
      let live = values;
      const p = VEYRS.modal({ title, wide: true, dismiss: VEYRS.t('Cancel'),
        body: `<div id="${fid}">${body(values)}</div>`, actions: [{ label: submitLabel, cls: 'btn-primary' }] });
      whenPresent(fid, root => {
        const sync = () => { live = collect(root); };
        sync();
        root.addEventListener('input', sync);
        root.addEventListener('change', sync);
      });
      const r = await p;
      if (r === null || r === undefined) return null;
      const f = (r && typeof r === 'object' && Object.keys(r).length) ? r : live;
      try { return await submit(f); } catch (e) { fail(e); values = f; }
    }
  }
  async function confirmIt(title, text, label) {
    const r = await VEYRS.modal({ title, body: `<p>${esc(text)}</p>`, dismiss: VEYRS.t('Cancel'),
      actions: [{ label: label || VEYRS.t('Delete'), cls: 'btn-danger' }] });
    return r !== null && r !== undefined;
  }
  function download(name, text, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: type || 'application/json' }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }

  const TYPES = ['ip', 'cidr', 'domain', 'url', 'md5', 'sha1', 'sha256', 'sha512', 'email', 'filename', 'ja3', 'user-agent', 'cve'];
  const OBJECT_TYPES = ['threat-actor', 'campaign', 'malware', 'intrusion-set', 'attack-pattern', 'infrastructure',
    'report', 'tool', 'vulnerability', 'identity', 'course-of-action'];
  const REL_TYPES = ['uses', 'targets', 'indicates', 'attributed-to', 'related-to', 'variant-of', 'mitigates', 'exploits',
    'communicates-with', 'delivers', 'drops', 'downloads', 'beacons-to', 'compromises', 'hosts', 'owns', 'derived-from'];
  const TLPS = ['clear', 'green', 'amber', 'amber+strict', 'red'];
  const STATES = ['active', 'expired', 'revoked', 'low_confidence'];
  const stateLabel = s => ({ active: VEYRS.t('Active'), expired: VEYRS.t('Expired'), revoked: VEYRS.t('Revoked'),
    low_confidence: VEYRS.t('Low confidence'), pending: VEYRS.t('Not yet valid') }[s] || s);
  const STATE_PILL = { active: 'st-warn', expired: 'st-neutral', revoked: 'st-cancelled', low_confidence: 'st-neutral', pending: 'st-running' };
  const statePill = s => `<span class="pill ${STATE_PILL[s] || 'st-neutral'}">${esc(stateLabel(s))}</span>`;
  const TLP_CLASS = { clear: 'tip-tlp-clear', green: 'tip-tlp-green', amber: 'tip-tlp-amber', 'amber+strict': 'tip-tlp-strict', red: 'tip-tlp-red' };
  const tlpPill = t => `<span class="pill ${TLP_CLASS[t] || 'tip-tlp-clear'}">TLP:${esc(String(t || 'clear').toUpperCase())}</span>`;
  const HEALTH_PILL = { ok: 'st-ok', failing: 'st-failed', stale: 'st-warn', never_run: 'st-neutral', disabled: 'st-cancelled' };
  const healthLabel = h => ({ ok: VEYRS.t('Healthy'), failing: VEYRS.t('Failing'), stale: VEYRS.t('Stale'),
    never_run: VEYRS.t('Never run'), disabled: VEYRS.t('Disabled') }[h] || h);
  const opts = (list, cur, label) => list.map(v => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(label ? label(v) : v)}</option>`).join('');

  /* ── Overview + indicator explorer ─────────────────────────────────── */
  async function explorerPage(el, parts, params) {
    const f = { q: qp(params, 'q') || '', type: qp(params, 'type') || '', state: qp(params, 'state') || 'active',
      tlp: qp(params, 'tlp') || '' };
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Threat intelligence'))}</h1>
        <p>${esc(VEYRS.t('Indicators of compromise and the actors, campaigns and malware behind them. Only active indicators (inside their validity, not revoked, confident enough) are matched against events.'))}</p></div>
        <div class="page-actions">
          ${can('tip:write') ? `<button type="button" class="btn btn-primary" id="tip-add">${esc(VEYRS.t('Add indicator'))}</button>
          <button type="button" class="btn" id="tip-import">${esc(VEYRS.t('Import STIX bundle'))}</button>` : ''}
          <button type="button" class="btn" id="tip-export">${esc(VEYRS.t('Export STIX'))}</button>
          <button type="button" class="btn btn-ghost" id="tip-lookup">${esc(VEYRS.t('Look up values'))}</button>
        </div></div>
      <div id="tip-kpis">${loading()}</div>
      <form class="filters mt-3" id="tip-f" role="search">
        <input type="search" name="q" value="${esc(f.q)}" aria-label="${esc(VEYRS.t('Search indicators'))}" placeholder="${esc(VEYRS.t('Search indicators'))}">
        <label class="filter-inline">${esc(VEYRS.t('Type'))}<select name="type"><option value="">${esc(VEYRS.t('All types'))}</option>${opts(TYPES, f.type)}</select></label>
        <label class="filter-inline">${esc(VEYRS.t('State'))}<select name="state"><option value="">${esc(VEYRS.t('Any state'))}</option>${opts(STATES, f.state, stateLabel)}</select></label>
        <label class="filter-inline">TLP<select name="tlp"><option value="">${esc(VEYRS.t('Any'))}</option>${opts(TLPS, f.tlp)}</select></label>
        <button type="submit" class="btn">${esc(VEYRS.t('Apply'))}</button>
      </form>
      <div id="tip-list">${loading()}</div>`;
    VEYRS.api('/tip/stats').then(s => {
      const byType = Object.fromEntries(Object.entries(s.active_by_type || {}).map(([k, v]) => [k.length <= 6 ? k.toUpperCase() : k, v]));
      el.querySelector('#tip-kpis').innerHTML = `<div class="kpis">
        ${VEYRS.kpi({ label: esc(VEYRS.t('Active indicators')), value: fmtNum(s.indicators_active), hint: esc(VEYRS.t('{n} stored in total', { n: fmtNum(s.indicators_total) })) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Sightings, 7 days')), value: fmtNum(s.sightings_7d), hint: esc(VEYRS.t('{n} matching events', { n: fmtNum(s.sighted_events_7d) })) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Threat objects')), value: fmtNum(Object.values(s.objects_by_type || {}).reduce((a, b) => a + b, 0)) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Failing feeds')), value: fmtNum((s.feeds_by_status || {}).failed || 0), tone: (s.feeds_by_status || {}).failed ? 'warn' : '' })}
      </div>${Object.keys(byType).length ? `<section class="card mt-3"><h2>${esc(VEYRS.t('Active indicators by type'))}</h2>${VEYRS.bars(byType)}</section>` : ''}`;
    }).catch(() => { el.querySelector('#tip-kpis').innerHTML = ''; });
    const load = async () => {
      const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v));
      const d = await VEYRS.api('/tip/indicators?' + qs.toString() + '&limit=200');
      const list = el.querySelector('#tip-list');
      list.dataset.total = d.total;
      list.innerHTML = `<p class="muted small">${esc(VEYRS.t('{n} indicators match; minimum active confidence {c}.', { n: fmtNum(d.total), c: d.min_active_confidence }))}</p>`
        + VEYRS.table([
          { label: VEYRS.t('Value'), data: true, cell: r => `<span class="mono">${esc(r.value)}</span>` },
          { label: VEYRS.t('Type'), cell: r => esc(r.type) },
          { label: VEYRS.t('State'), cell: r => statePill(r.state) },
          { label: VEYRS.t('Confidence'), num: true, cell: r => `${esc(r.confidence)}<span class="muted small"> / ${esc(r.base_confidence)}</span>` },
          { label: 'TLP', cell: r => tlpPill(r.tlp) },
          { label: VEYRS.t('Source'), data: true, cell: r => esc(r.source || '—') + (r.source_count > 1 ? ` <span class="muted small">+${esc(r.source_count - 1)}</span>` : '') },
          { label: VEYRS.t('Sightings'), num: true, cell: r => fmtNum(r.sighting_count) },
          { label: VEYRS.t('Valid until'), cell: r => fmtDate(r.valid_until) },
        ], d.items || [], { onRow: true, emptyTitle: VEYRS.t('No indicators'), emptyHint: VEYRS.t('Add one, import a STIX bundle or configure a feed.') });
    };
    el.querySelector('#tip-list').addEventListener('click', e => {
      const tr = e.target.closest('tr[data-id]');
      if (tr && tr.dataset.id) VEYRS.navigate('#/tip-indicator/' + enc(tr.dataset.id));
    });
    el.querySelector('#tip-list').addEventListener('keydown', e => {
      const tr = e.target.closest('tr[data-id]');
      if (tr && e.key === 'Enter') VEYRS.navigate('#/tip-indicator/' + enc(tr.dataset.id));
    });
    el.querySelector('#tip-f').addEventListener('submit', e => {
      e.preventDefault();
      Object.assign(f, collect(e.target));
      load().catch(fail);
    });
    const add = el.querySelector('#tip-add');
    if (add) add.addEventListener('click', () => addIndicator().then(r => r && VEYRS.navigate('#/tip-indicator/' + enc(r.id))));
    const imp = el.querySelector('#tip-import');
    if (imp) imp.addEventListener('click', importBundle);
    el.querySelector('#tip-export').addEventListener('click', exportBundle);
    el.querySelector('#tip-lookup').addEventListener('click', lookupValues);
    await load();
  }

  function indicatorForm(v) {
    return `<div class="form-grid">
        <div class="field"><label class="lbl" for="ti-type">${esc(VEYRS.t('Type'))}</label>
          <select id="ti-type" name="type"><option value="auto">${esc(VEYRS.t('Detect'))}</option>${opts(TYPES, v.type)}</select></div>
        <div class="field"><label class="lbl" for="ti-conf">${esc(VEYRS.t('Confidence (0-100)'))}</label>
          <input id="ti-conf" name="confidence" type="number" min="0" max="100" value="${esc(v.confidence ?? 70)}"></div>
        <div class="field"><label class="lbl" for="ti-tlp">TLP</label><select id="ti-tlp" name="tlp">${opts(TLPS, v.tlp || 'green')}</select></div>
        <div class="field"><label class="lbl" for="ti-until">${esc(VEYRS.t('Valid until'))}</label>
          <input id="ti-until" name="valid_until" type="date" value="${esc(v.valid_until || '')}"></div>
      </div>
      <div class="field"><label class="lbl" for="ti-val">${esc(VEYRS.t('Value'))}<span class="req">*</span></label>
        <input id="ti-val" name="value" class="mono" value="${esc(v.value || '')}" placeholder="203.0.113.7, evil.example, hxxp://…"></div>
      <div class="field"><label class="lbl" for="ti-lab">${esc(VEYRS.t('Labels (comma separated)'))}</label><input id="ti-lab" name="labels" value="${esc(v.labels || '')}"></div>
      <div class="field"><label class="lbl" for="ti-tech">${esc(VEYRS.t('ATT&CK techniques (comma separated)'))}</label><input id="ti-tech" name="technique_ids" class="mono" value="${esc(v.technique_ids || '')}"></div>
      <div class="field"><label class="lbl" for="ti-desc">${esc(VEYRS.t('Description'))}</label><textarea id="ti-desc" name="description" rows="3">${esc(v.description || '')}</textarea></div>`;
  }
  function addIndicator() {
    return formModal({ title: VEYRS.t('Add indicator'), submitLabel: VEYRS.t('Add'), initial: {}, body: indicatorForm,
      submit: async f => {
        const body = { type: f.type || 'auto', value: f.value, confidence: Number(f.confidence || 50), tlp: f.tlp,
          labels: splitList(f.labels), technique_ids: splitList(f.technique_ids), description: f.description || null };
        if (f.valid_until) body.valid_until = f.valid_until + 'T23:59:59Z';
        const r = await call('POST', '/tip/indicators', body);
        VEYRS.toast(r.created ? VEYRS.t('Indicator added.') : VEYRS.t('Merged into the existing indicator.'), 'ok');
        return r;
      } });
  }
  function importBundle() {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.json,application/json';
    input.addEventListener('change', async () => {
      const file = input.files && input.files[0];
      if (!file) return;
      const text = await file.text();
      const run = dry => VEYRS.api('/tip/import/stix' + (dry ? '?dry_run=true' : ''), { method: 'POST', body: text });
      let preview;
      try { preview = await run(true); } catch (e) { return fail(e); }
      const c = preview.counts || {};
      const rows = Object.entries(c).filter(([, v]) => v).map(([k, v]) => `<dt>${esc(k.replace(/_/g, ' '))}</dt><dd>${fmtNum(v)}</dd>`).join('');
      const ok = await VEYRS.modal({ title: VEYRS.t('Import STIX bundle'), dismiss: VEYRS.t('Cancel'),
        body: `<p>${esc(VEYRS.t('Dry run of {name}: nothing has been written yet.', { name: file.name }))}</p><dl class="kv">${rows}</dl>
          ${(preview.errors || []).length ? `<details class="why"><summary>${esc(VEYRS.t('Skipped items'))}</summary><ul>${preview.errors.map(x => `<li class="small mono">${esc(x)}</li>`).join('')}</ul></details>` : ''}`,
        actions: [{ label: VEYRS.t('Import'), cls: 'btn-primary' }] });
      if (ok === null || ok === undefined) return;
      try {
        const r = await run(false);
        VEYRS.toast(VEYRS.t('{n} indicators created, {m} objects created.', { n: fmtNum(r.counts.indicators_created), m: fmtNum(r.counts.objects_created) }), 'ok');
        VEYRS.render();
      } catch (e) { fail(e); }
    });
    input.click();
  }
  async function exportBundle() {
    const f = await VEYRS.modal({ title: VEYRS.t('Export STIX 2.1 bundle'), dismiss: VEYRS.t('Cancel'), wide: true,
      body: `<p class="muted">${esc(VEYRS.t('Only objects at or below the chosen TLP are shared; sightings are exported without where they were seen.'))}</p>
        <div class="field"><span class="lbl">${esc(VEYRS.t('Object types'))}</span><div class="checkgrid">
          ${['indicator', ...OBJECT_TYPES].map(t => `<label><input type="checkbox" name="t_${esc(t)}"${t === 'indicator' ? ' checked' : ''}> ${esc(t)}</label>`).join('')}</div></div>
        <div class="form-grid">
          <div class="field"><label class="lbl" for="tx-tlp">${esc(VEYRS.t('Highest TLP to share'))}</label><select id="tx-tlp" name="max_tlp">${opts(TLPS, 'green')}</select></div>
          <div class="field"><span class="lbl">${esc(VEYRS.t('Options'))}</span>
            <label><input type="checkbox" name="active_only" checked> ${esc(VEYRS.t('Active indicators only'))}</label>
            <label><input type="checkbox" name="include_sightings"> ${esc(VEYRS.t('Include sighting counts'))}</label></div>
        </div>`,
      actions: [{ label: VEYRS.t('Export'), cls: 'btn-primary' }] });
    if (!f) return;
    const types = Object.keys(f).filter(k => k.startsWith('t_') && f[k]).map(k => k.slice(2));
    try {
      const bundle = await call('POST', '/tip/export/stix', { types, max_tlp: f.max_tlp || 'green',
        active_only: !!f.active_only, include_sightings: !!f.include_sightings });
      download(bundle.id + '.json', JSON.stringify(bundle, null, 2), 'application/stix+json');
      VEYRS.toast(VEYRS.t('{n} objects exported.', { n: fmtNum((bundle.objects || []).length) }), 'ok');
    } catch (e) { fail(e); }
  }
  async function lookupValues() {
    const f = await VEYRS.modal({ title: VEYRS.t('Look up values'), dismiss: VEYRS.t('Close'),
      body: `<div class="field"><label class="lbl" for="tl-v">${esc(VEYRS.t('One value per line'))}</label><textarea id="tl-v" name="values" rows="6" class="mono"></textarea></div>`,
      actions: [{ label: VEYRS.t('Look up'), cls: 'btn-primary' }] });
    if (!f || !f.values) return;
    try {
      const values = splitList(f.values);
      const r = await call('POST', '/tip/lookup', { values });
      const res = r.results || {};
      await VEYRS.modal({ title: VEYRS.t('Lookup results'), dismiss: VEYRS.t('Close'), wide: true,
        body: VEYRS.table([
          { label: VEYRS.t('Value'), data: true, cell: v => `<span class="mono">${esc(v)}</span>` },
          { label: VEYRS.t('Verdict'), cell: v => res[v] ? `<span class="pill st-warn">${esc(VEYRS.t('Known threat'))}</span>` : `<span class="pill st-neutral">${esc(VEYRS.t('No active indicator'))}</span>` },
          { label: VEYRS.t('Matches'), data: true, cell: v => (res[v] || []).map(h => `<a href="#/tip-indicator/${enc(h.id)}" class="mono">${esc(h.type)}:${esc(h.value)}</a> <span class="muted small">${esc(h.matched)} · ${esc(h.confidence)}</span>`).join('<br>') || '—' },
        ], values) });
    } catch (e) { fail(e); }
  }

  /* ── Indicator detail ──────────────────────────────────────────────── */
  async function indicatorPage(el, parts) {
    const id = parts && parts[0];
    if (!id) return VEYRS.navigate('#/tip');
    el.innerHTML = loading();
    let d;
    try { d = await VEYRS.api('/tip/indicators/' + enc(id)); } catch (e) { el.innerHTML = empty(VEYRS.t('Indicator not found'), e.detail || ''); return; }
    const write = can('tip:write');
    el.innerHTML = `
      <div class="page-head"><div><h1 class="mono" data-no-i18n>${esc(d.value)}</h1>
        <p>${statePill(d.state)} ${tlpPill(d.tlp)} <span class="muted">${esc(d.type)} · ${esc(VEYRS.t('confidence {c} (asserted {b})', { c: d.confidence, b: d.base_confidence }))}</span></p></div>
        <div class="page-actions">
          <a class="btn" href="#/tip-graph/${enc(d.stix_id)}">${esc(VEYRS.t('Graph'))}</a>
          ${write ? `<button type="button" class="btn" id="ti-edit">${esc(VEYRS.t('Edit'))}</button>
            <button type="button" class="btn" id="ti-sight">${esc(VEYRS.t('Record sighting'))}</button>
            ${d.revoked ? '' : `<button type="button" class="btn btn-danger" id="ti-revoke">${esc(VEYRS.t('Revoke'))}</button>`}` : ''}
          ${can('tip:delete') ? `<button type="button" class="btn btn-danger" id="ti-del">${esc(VEYRS.t('Delete'))}</button>` : ''}
        </div></div>
      <div class="grid cols-2">
        <section class="card"><h2>${esc(VEYRS.t('Indicator'))}</h2><dl class="kv">
          <dt>${esc(VEYRS.t('STIX id'))}</dt><dd class="mono small">${esc(d.stix_id)}</dd>
          <dt>${esc(VEYRS.t('Pattern'))}</dt><dd class="mono small pre-wrap">${esc(d.pattern)}</dd>
          <dt>${esc(VEYRS.t('As received'))}</dt><dd class="mono small">${esc(d.original_value)}</dd>
          <dt>${esc(VEYRS.t('Valid'))}</dt><dd>${fmtDate(d.valid_from)} → ${fmtDate(d.valid_until)}</dd>
          <dt>${esc(VEYRS.t('Labels'))}</dt><dd>${(d.labels || []).map(l => `<span class="chip">${esc(l)}</span>`).join(' ') || '—'}</dd>
          <dt>${esc(VEYRS.t('ATT&CK'))}</dt><dd class="mono">${esc((d.technique_ids || []).join(', ') || '—')}</dd>
          <dt>${esc(VEYRS.t('Kill chain'))}</dt><dd>${esc((d.kill_chain_phases || []).map(p => p.phase_name).join(', ') || '—')}</dd>
          <dt>${esc(VEYRS.t('Last seen in a feed'))}</dt><dd>${fmtDate(d.last_seen_at)}</dd>
          <dt>${esc(VEYRS.t('Sightings'))}</dt><dd>${fmtNum(d.sighting_count)} · ${fmtDate(d.last_sighted_at)}</dd>
        </dl>${d.description ? `<p class="pre-wrap">${esc(d.description)}</p>` : ''}</section>
        <section class="card"><h2>${esc(VEYRS.t('Sources'))}</h2>
          ${VEYRS.table([
            { label: VEYRS.t('Source'), data: true, cell: s => esc(s.name || '—') },
            { label: VEYRS.t('Reliability'), cell: s => esc((s.reliability || '—') + (s.credibility ? s.credibility : '')) },
            { label: VEYRS.t('Confidence'), num: true, cell: s => esc(s.confidence) },
            { label: VEYRS.t('Last seen'), cell: s => fmtDate(s.last_seen) },
          ], d.sources || [], { emptyTitle: VEYRS.t('Entered by hand') })}</section>
      </div>
      <section class="card mt-4"><h2>${esc(VEYRS.t('Relationships'))}</h2>${relTable(d.relationships || [], d.nodes || {}, d.stix_id)}</section>
      <section class="card mt-4"><h2>${esc(VEYRS.t('Sightings'))}</h2>${sightTable(d.sightings || [])}</section>`;
    const on = (sel, fn) => { const b = el.querySelector(sel); if (b) b.addEventListener('click', fn); };
    on('#ti-edit', async () => {
      const saved = await formModal({ title: VEYRS.t('Edit indicator'), submitLabel: VEYRS.t('Save'),
        initial: { confidence: d.base_confidence, tlp: d.tlp, labels: (d.labels || []).join(', '),
          technique_ids: (d.technique_ids || []).join(', '), valid_until: (d.valid_until || '').slice(0, 10), description: d.description || '' },
        body: v => `<div class="form-grid">
            <div class="field"><label class="lbl" for="te-c">${esc(VEYRS.t('Confidence (0-100)'))}</label><input id="te-c" name="confidence" type="number" min="0" max="100" value="${esc(v.confidence)}"></div>
            <div class="field"><label class="lbl" for="te-t">TLP</label><select id="te-t" name="tlp">${opts(TLPS, v.tlp)}</select></div>
            <div class="field"><label class="lbl" for="te-u">${esc(VEYRS.t('Valid until'))}</label><input id="te-u" name="valid_until" type="date" value="${esc(v.valid_until)}"></div></div>
          <div class="field"><label class="lbl" for="te-l">${esc(VEYRS.t('Labels (comma separated)'))}</label><input id="te-l" name="labels" value="${esc(v.labels)}"></div>
          <div class="field"><label class="lbl" for="te-x">${esc(VEYRS.t('ATT&CK techniques (comma separated)'))}</label><input id="te-x" name="technique_ids" class="mono" value="${esc(v.technique_ids)}"></div>
          <div class="field"><label class="lbl" for="te-d">${esc(VEYRS.t('Description'))}</label><textarea id="te-d" name="description" rows="3">${esc(v.description)}</textarea></div>`,
        submit: f => call('PATCH', '/tip/indicators/' + enc(id), { confidence: Number(f.confidence), tlp: f.tlp,
          labels: splitList(f.labels), technique_ids: splitList(f.technique_ids), description: f.description || null,
          ...(f.valid_until ? { valid_until: f.valid_until + 'T23:59:59Z' } : { clear_valid_until: true }) }) });
      if (saved) { VEYRS.toast(VEYRS.t('Indicator saved.'), 'ok'); VEYRS.render(); }
    });
    on('#ti-sight', async () => {
      const saved = await formModal({ title: VEYRS.t('Record sighting'), submitLabel: VEYRS.t('Record'), initial: { where_kind: 'host', count: 1 },
        body: v => `<div class="form-grid">
            <div class="field"><label class="lbl" for="ts-k">${esc(VEYRS.t('Seen on'))}</label><select id="ts-k" name="where_kind">${opts(['host', 'ip', 'source', 'other'], v.where_kind)}</select></div>
            <div class="field"><label class="lbl" for="ts-w">${esc(VEYRS.t('Where'))}<span class="req">*</span></label><input id="ts-w" name="where_value" value="${esc(v.where_value || '')}"></div>
            <div class="field"><label class="lbl" for="ts-n">${esc(VEYRS.t('Count'))}</label><input id="ts-n" name="count" type="number" min="1" value="${esc(v.count)}"></div></div>
          <div class="field"><label class="lbl" for="ts-note">${esc(VEYRS.t('Note'))}</label><textarea id="ts-note" name="note" rows="2">${esc(v.note || '')}</textarea></div>`,
        submit: f => call('POST', '/tip/sightings', { indicator_id: id, where_kind: f.where_kind, where_value: f.where_value,
          count: Number(f.count || 1), note: f.note || null }) });
      if (saved) { VEYRS.toast(VEYRS.t('Sighting recorded.'), 'ok'); VEYRS.render(); }
    });
    on('#ti-revoke', async () => {
      if (!await confirmIt(VEYRS.t('Revoke indicator'), VEYRS.t('A revoked indicator is never matched or returned by lookups again. Revoke {v}?', { v: d.value }), VEYRS.t('Revoke'))) return;
      try { await call('POST', `/tip/indicators/${enc(id)}/revoke`); VEYRS.render(); } catch (e) { fail(e); }
    });
    on('#ti-del', async () => {
      if (!await confirmIt(VEYRS.t('Delete indicator'), VEYRS.t('Delete {v} with its relationships and sightings?', { v: d.value }))) return;
      try { await call('DELETE', '/tip/indicators/' + enc(id)); VEYRS.navigate('#/tip'); } catch (e) { fail(e); }
    });
  }

  function nodeLink(ref, nodes) {
    const n = nodes[ref];
    if (!n) return `<span class="mono small muted">${esc(ref)}</span>`;
    const href = n.kind === 'indicator' ? '#/tip-indicator/' + enc(n.id) : '#/tip-object/' + enc(n.id);
    return `<a href="${href}">${esc(n.label)}</a> <span class="muted small">${esc(n.type)}</span>`;
  }
  function relTable(rels, nodes, self) {
    return VEYRS.table([
      { label: VEYRS.t('Source'), data: true, cell: r => r.source_ref === self ? `<span class="muted">${esc(VEYRS.t('this'))}</span>` : nodeLink(r.source_ref, nodes) },
      { label: VEYRS.t('Relationship'), cell: r => `<span class="mono">${esc(r.relationship_type)}</span>` },
      { label: VEYRS.t('Target'), data: true, cell: r => r.target_ref === self ? `<span class="muted">${esc(VEYRS.t('this'))}</span>` : nodeLink(r.target_ref, nodes) },
      { label: VEYRS.t('Confidence'), num: true, cell: r => esc(r.confidence) },
    ], rels, { emptyTitle: VEYRS.t('No relationships'), emptyHint: VEYRS.t('Relate it to a campaign, malware or actor from the object page.') });
  }
  function sightTable(rows, withIndicator) {
    const cols = [];
    if (withIndicator) cols.push({ label: VEYRS.t('Indicator'), data: true, cell: s => `<a href="#/tip-indicator/${enc(s.indicator_id)}" class="mono">${esc(s.indicator ? s.indicator.value : s.indicator_id)}</a>` });
    cols.push(
      { label: VEYRS.t('Where'), data: true, cell: s => `<span class="muted small">${esc(s.where_kind)}</span> <span class="mono">${esc(s.where_value)}</span>` },
      { label: VEYRS.t('Origin'), cell: s => s.origin === 'auto' ? `<span class="pill st-running">${esc(VEYRS.t('Events'))}</span>` : `<span class="pill st-neutral">${esc(VEYRS.t('Manual'))}</span>` },
      { label: VEYRS.t('Count'), num: true, cell: s => fmtNum(s.count) },
      { label: VEYRS.t('First seen'), cell: s => fmtDate(s.first_seen) },
      { label: VEYRS.t('Last seen'), cell: s => fmtDate(s.last_seen) },
      { label: VEYRS.t('Field'), cell: s => `<span class="mono small">${esc(s.field || '—')}</span>` },
      { label: VEYRS.t('Alert'), data: true, cell: s => esc(s.alert_id || '—') });
    return VEYRS.table(cols, rows, { emptyTitle: VEYRS.t('No sightings'), emptyHint: VEYRS.t('Sightings appear when ingested events match the indicator.') });
  }

  /* ── Objects ───────────────────────────────────────────────────────── */
  async function objectsPage(el, parts, params) {
    if (parts && parts[0]) return objectDetail(el, parts[0]);
    const f = { type: qp(params, 'type') || '', q: qp(params, 'q') || '' };
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Threat objects'))}</h1>
        <p>${esc(VEYRS.t('Threat actors, campaigns, malware, intrusion sets, ATT&CK techniques, infrastructure and reports (STIX 2.1).'))}</p></div>
        <div class="page-actions">${can('tip:write') ? `<button type="button" class="btn btn-primary" id="to-add">${esc(VEYRS.t('Add object'))}</button>` : ''}</div></div>
      <form class="filters" id="to-f" role="search">
        <label class="filter-inline">${esc(VEYRS.t('Type'))}<select name="type"><option value="">${esc(VEYRS.t('All types'))}</option>${opts(OBJECT_TYPES, f.type)}</select></label>
        <input type="search" name="q" value="${esc(f.q)}" aria-label="${esc(VEYRS.t('Search objects'))}" placeholder="${esc(VEYRS.t('Search objects'))}">
        <button type="submit" class="btn">${esc(VEYRS.t('Apply'))}</button></form>
      <div id="to-list">${loading()}</div>`;
    const load = async () => {
      const d = await VEYRS.api('/tip/objects?' + new URLSearchParams(Object.entries(f).filter(([, v]) => v)).toString());
      el.querySelector('#to-list').innerHTML = VEYRS.table([
        { label: VEYRS.t('Name'), data: true, cell: o => `<strong>${esc(o.name)}</strong>${o.aliases.length ? ` <span class="muted small">${esc(o.aliases.join(', '))}</span>` : ''}` },
        { label: VEYRS.t('Type'), cell: o => esc(o.type) },
        { label: 'TLP', cell: o => tlpPill(o.tlp) },
        { label: VEYRS.t('Confidence'), num: true, cell: o => esc(o.confidence) },
        { label: VEYRS.t('ATT&CK'), cell: o => `<span class="mono small">${esc((o.technique_ids || []).join(', ') || '—')}</span>` },
        { label: VEYRS.t('Last seen'), cell: o => fmtDate(o.last_seen) },
        { label: VEYRS.t('Source'), data: true, cell: o => esc(o.source || '—') },
      ], d.items || [], { onRow: true, emptyTitle: VEYRS.t('No threat objects'), emptyHint: VEYRS.t('Import a STIX bundle or add one.') });
    };
    const list = el.querySelector('#to-list');
    const open = tr => { if (tr && tr.dataset.id) VEYRS.navigate('#/tip-object/' + enc(tr.dataset.id)); };
    list.addEventListener('click', e => open(e.target.closest('tr[data-id]')));
    list.addEventListener('keydown', e => { if (e.key === 'Enter') open(e.target.closest('tr[data-id]')); });
    el.querySelector('#to-f').addEventListener('submit', e => { e.preventDefault(); Object.assign(f, collect(e.target)); load().catch(fail); });
    const add = el.querySelector('#to-add');
    if (add) add.addEventListener('click', async () => {
      const r = await formModal({ title: VEYRS.t('Add object'), submitLabel: VEYRS.t('Add'), initial: { type: f.type || 'campaign', tlp: 'green', confidence: 50 },
        body: v => `<div class="form-grid">
            <div class="field"><label class="lbl" for="tob-t">${esc(VEYRS.t('Type'))}</label><select id="tob-t" name="type">${opts(OBJECT_TYPES, v.type)}</select></div>
            <div class="field"><label class="lbl" for="tob-n">${esc(VEYRS.t('Name'))}<span class="req">*</span></label><input id="tob-n" name="name" value="${esc(v.name || '')}"></div>
            <div class="field"><label class="lbl" for="tob-c">${esc(VEYRS.t('Confidence (0-100)'))}</label><input id="tob-c" name="confidence" type="number" min="0" max="100" value="${esc(v.confidence)}"></div>
            <div class="field"><label class="lbl" for="tob-l">TLP</label><select id="tob-l" name="tlp">${opts(TLPS, v.tlp)}</select></div>
            <div class="field"><label class="lbl" for="tob-fs">${esc(VEYRS.t('First seen'))}</label><input id="tob-fs" name="first_seen" type="date" value="${esc(v.first_seen || '')}"></div>
            <div class="field"><label class="lbl" for="tob-ls">${esc(VEYRS.t('Last seen'))}</label><input id="tob-ls" name="last_seen" type="date" value="${esc(v.last_seen || '')}"></div></div>
          <div class="field"><label class="lbl" for="tob-a">${esc(VEYRS.t('Aliases (comma separated)'))}</label><input id="tob-a" name="aliases" value="${esc(v.aliases || '')}"></div>
          <div class="field"><label class="lbl" for="tob-x">${esc(VEYRS.t('ATT&CK techniques (comma separated)'))}</label><input id="tob-x" name="technique_ids" class="mono" value="${esc(v.technique_ids || '')}"></div>
          <div class="field"><label class="lbl" for="tob-d">${esc(VEYRS.t('Description'))}</label><textarea id="tob-d" name="description" rows="4">${esc(v.description || '')}</textarea></div>`,
        submit: x => call('POST', '/tip/objects', { type: x.type, name: x.name, confidence: Number(x.confidence || 50), tlp: x.tlp,
          aliases: splitList(x.aliases), technique_ids: splitList(x.technique_ids), description: x.description || null,
          first_seen: x.first_seen ? x.first_seen + 'T00:00:00Z' : null, last_seen: x.last_seen ? x.last_seen + 'T00:00:00Z' : null }) });
      if (r) VEYRS.navigate('#/tip-object/' + enc(r.id));
    });
    await load();
  }

  async function objectDetail(el, id) {
    el.innerHTML = loading();
    let o;
    try { o = await VEYRS.api('/tip/objects/' + enc(id)); } catch (e) { el.innerHTML = empty(VEYRS.t('Object not found'), e.detail || ''); return; }
    const refs = (o.properties || {}).object_refs || [];
    el.innerHTML = `
      <div class="page-head"><div><h1 data-no-i18n>${esc(o.name)}</h1>
        <p><span class="pill st-neutral">${esc(o.type)}</span> ${tlpPill(o.tlp)} <span class="muted">${esc(VEYRS.t('confidence {c}', { c: o.confidence }))}</span></p></div>
        <div class="page-actions"><a class="btn" href="#/tip-graph/${enc(o.stix_id)}">${esc(VEYRS.t('Graph'))}</a>
          ${can('tip:write') ? `<button type="button" class="btn" id="tob-rel">${esc(VEYRS.t('Add relationship'))}</button>` : ''}
          ${can('tip:delete') ? `<button type="button" class="btn btn-danger" id="tob-del">${esc(VEYRS.t('Delete'))}</button>` : ''}</div></div>
      <section class="card"><dl class="kv">
        <dt>${esc(VEYRS.t('STIX id'))}</dt><dd class="mono small">${esc(o.stix_id)}</dd>
        <dt>${esc(VEYRS.t('Aliases'))}</dt><dd>${esc((o.aliases || []).join(', ') || '—')}</dd>
        <dt>${esc(VEYRS.t('Labels'))}</dt><dd>${(o.labels || []).map(l => `<span class="chip">${esc(l)}</span>`).join(' ') || '—'}</dd>
        <dt>${esc(VEYRS.t('ATT&CK'))}</dt><dd class="mono">${esc((o.technique_ids || []).join(', ') || '—')}</dd>
        <dt>${esc(VEYRS.t('Seen'))}</dt><dd>${fmtDate(o.first_seen)} → ${fmtDate(o.last_seen)}</dd>
        <dt>${esc(VEYRS.t('References'))}</dt><dd>${(o.external_refs || []).map(r => esc([r.source_name, r.external_id].filter(Boolean).join(': '))).join('<br>') || '—'}</dd>
      </dl>${o.description ? `<p class="pre-wrap">${esc(o.description)}</p>` : ''}</section>
      ${refs.length ? `<section class="card mt-4"><h2>${esc(VEYRS.t('Objects in this report'))}</h2><ul>${refs.map(r => `<li>${nodeLink(r, o.nodes || {})}</li>`).join('')}</ul></section>` : ''}
      <section class="card mt-4"><h2>${esc(VEYRS.t('Relationships'))}</h2>${relTable(o.relationships || [], o.nodes || {}, o.stix_id)}</section>`;
    const rel = el.querySelector('#tob-rel');
    if (rel) rel.addEventListener('click', async () => {
      const r = await formModal({ title: VEYRS.t('Add relationship'), submitLabel: VEYRS.t('Add'), initial: { dir: 'out', relationship_type: 'uses' },
        body: v => `<p class="muted small">${esc(VEYRS.t('The other end is a STIX id (copy it from its page, e.g. malware--…).'))}</p>
          <div class="form-grid">
            <div class="field"><label class="lbl" for="tr-d">${esc(VEYRS.t('Direction'))}</label><select id="tr-d" name="dir">
              <option value="out"${v.dir === 'out' ? ' selected' : ''}>${esc(VEYRS.t('This object → other'))}</option>
              <option value="in"${v.dir === 'in' ? ' selected' : ''}>${esc(VEYRS.t('Other → this object'))}</option></select></div>
            <div class="field"><label class="lbl" for="tr-t">${esc(VEYRS.t('Relationship'))}</label><select id="tr-t" name="relationship_type">${opts(REL_TYPES, v.relationship_type)}</select></div></div>
          <div class="field"><label class="lbl" for="tr-o">${esc(VEYRS.t('Other STIX id'))}<span class="req">*</span></label><input id="tr-o" name="other" class="mono" value="${esc(v.other || '')}"></div>`,
        submit: x => call('POST', '/tip/relationships', x.dir === 'in'
          ? { source_ref: x.other.trim(), relationship_type: x.relationship_type, target_ref: o.stix_id }
          : { source_ref: o.stix_id, relationship_type: x.relationship_type, target_ref: x.other.trim() }) });
      if (r) VEYRS.render();
    });
    const del = el.querySelector('#tob-del');
    if (del) del.addEventListener('click', async () => {
      if (!await confirmIt(VEYRS.t('Delete object'), VEYRS.t('Delete {name} and its relationships?', { name: o.name }))) return;
      try { await call('DELETE', '/tip/objects/' + enc(id)); VEYRS.navigate('#/tip-objects'); } catch (e) { fail(e); }
    });
  }

  /* ── Object graph (radial layout, SVG) ─────────────────────────────── */
  async function graphPage(el, parts) {
    let ref = parts && parts.length ? parts.join('/') : '';
    try { ref = decodeURIComponent(ref); } catch { /* keep raw */ }
    if (!ref) {
      el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Object graph'))}</h1>
        <p>${esc(VEYRS.t('Open an indicator or an object and choose Graph.'))}</p></div></div>`;
      return;
    }
    el.innerHTML = loading();
    let g;
    try { g = await VEYRS.api('/tip/graph?depth=2&ref=' + enc(ref)); } catch (e) { return fail(e); }
    const nodes = new Map((g.nodes || []).map(n => [n.stix_id, n]));
    if (!nodes.has(ref)) { el.innerHTML = empty(VEYRS.t('Nothing to draw'), VEYRS.t('This id is not stored in this tenant.')); return; }
    const adj = new Map();
    (g.edges || []).forEach(e => {
      [[e.source_ref, e.target_ref], [e.target_ref, e.source_ref]].forEach(([a, b]) => { if (!adj.has(a)) adj.set(a, []); adj.get(a).push(b); });
    });
    const level = new Map([[ref, 0]]);
    const order = [ref];
    for (let i = 0; i < order.length; i++) {
      for (const n of adj.get(order[i]) || []) if (!level.has(n)) { level.set(n, level.get(order[i]) + 1); order.push(n); }
    }
    const W = 820, H = 520, cx = W / 2, cy = H / 2;
    const pos = new Map([[ref, [cx, cy]]]);
    const ring1 = order.filter(n => level.get(n) === 1);
    ring1.forEach((n, i) => { const a = 2 * Math.PI * i / Math.max(1, ring1.length) - Math.PI / 2; pos.set(n, [cx + 160 * Math.cos(a), cy + 160 * Math.sin(a)]); });
    /* The outer ring fans out around each node's parent, so a branch stays
       on its side of the drawing instead of crossing it. */
    const angle = new Map(ring1.map((n, i) => [n, 2 * Math.PI * i / Math.max(1, ring1.length) - Math.PI / 2]));
    const kids = new Map();
    order.filter(n => level.get(n) >= 2).forEach(n => {
      const parent = (adj.get(n) || []).find(p => level.get(p) === 1);
      if (!kids.has(parent)) kids.set(parent, []);
      kids.get(parent).push(n);
    });
    const slice = 2 * Math.PI / Math.max(1, ring1.length);
    kids.forEach((list, parent) => list.forEach((n, i) => {
      const base = angle.has(parent) ? angle.get(parent) : 0;
      const a = base + (list.length > 1 ? (i / (list.length - 1) - 0.5) * slice * 0.8 : 0.35);
      pos.set(n, [cx + 330 * Math.cos(a), cy + 225 * Math.sin(a)]);
    }));
    const edges = (g.edges || []).filter(e => pos.has(e.source_ref) && pos.has(e.target_ref)).map(e => {
      const [x1, y1] = pos.get(e.source_ref), [x2, y2] = pos.get(e.target_ref);
      return `<g><line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" class="tip-g-edge"/>
        <text x="${((x1 + x2) / 2).toFixed(1)}" y="${((y1 + y2) / 2 - 4).toFixed(1)}" text-anchor="middle" class="tip-g-rel">${esc(e.relationship_type)}</text></g>`;
    }).join('');
    const dots = order.filter(n => pos.has(n) && nodes.has(n)).map(id => {
      const n = nodes.get(id), [x, y] = pos.get(id);
      const href = n.kind === 'indicator' ? '#/tip-indicator/' + enc(n.id) : '#/tip-object/' + enc(n.id);
      const cls = id === ref ? 'tip-g-node tip-g-root' : n.kind === 'indicator' ? 'tip-g-node tip-g-ind' : 'tip-g-node tip-g-obj';
      const label = String(n.label || '').length > 28 ? String(n.label).slice(0, 27) + '…' : n.label;
      return `<a href="${href}" aria-label="${esc(n.type + ': ' + n.label)}"><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${id === ref ? 16 : 11}" class="${cls}"/>
        <text x="${x.toFixed(1)}" y="${(y + 26).toFixed(1)}" text-anchor="middle" class="tip-g-label">${esc(label)}</text>
        <text x="${x.toFixed(1)}" y="${(y + 38).toFixed(1)}" text-anchor="middle" class="tip-g-type">${esc(n.type)}</text></a>`;
    }).join('');
    const root = nodes.get(ref);
    el.innerHTML = `
      <div class="page-head"><div><h1 data-no-i18n>${esc(root.label)}</h1>
        <p>${esc(VEYRS.t('{n} objects and {m} relationships within two steps.', { n: nodes.size, m: (g.edges || []).length }))}${g.truncated ? ' ' + esc(VEYRS.t('The graph was cut at 150 objects.')) : ''}</p></div></div>
      <section class="card tip-graph"><svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(VEYRS.t('Object graph'))}">${edges}${dots}</svg>
        <p class="legend small"><span class="tip-key tip-key-ind"></span> ${esc(VEYRS.t('Indicator'))}
          <span class="tip-key tip-key-obj"></span> ${esc(VEYRS.t('Threat object'))}</p></section>
      <section class="card mt-4"><h2>${esc(VEYRS.t('Relationships'))}</h2>${relTable(g.edges || [], Object.fromEntries(nodes), '')}</section>`;
  }

  /* ── Sightings ─────────────────────────────────────────────────────── */
  async function sightingsPage(el, parts, params) {
    const f = { origin: qp(params, 'origin') || '', q: qp(params, 'q') || '' };
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Sightings'))}</h1>
        <p>${esc(VEYRS.t('Where active indicators were seen: automatically when ingested events match, or recorded by an analyst.'))}</p></div></div>
      <form class="filters" id="tsg-f" role="search">
        <label class="filter-inline">${esc(VEYRS.t('Origin'))}<select name="origin"><option value="">${esc(VEYRS.t('Any'))}</option>
          <option value="auto"${f.origin === 'auto' ? ' selected' : ''}>${esc(VEYRS.t('Events'))}</option>
          <option value="manual"${f.origin === 'manual' ? ' selected' : ''}>${esc(VEYRS.t('Manual'))}</option></select></label>
        <input type="search" name="q" value="${esc(f.q)}" aria-label="${esc(VEYRS.t('Search sightings'))}" placeholder="${esc(VEYRS.t('Search sightings'))}">
        <button type="submit" class="btn">${esc(VEYRS.t('Apply'))}</button></form><div id="tsg-l">${loading()}</div>`;
    const load = async () => {
      const d = await VEYRS.api('/tip/sightings?limit=300&' + new URLSearchParams(Object.entries(f).filter(([, v]) => v)).toString());
      el.querySelector('#tsg-l').innerHTML = sightTable(d.items || [], true);
    };
    el.querySelector('#tsg-f').addEventListener('submit', e => { e.preventDefault(); Object.assign(f, collect(e.target)); load().catch(fail); });
    await load();
  }

  /* ── Feeds ─────────────────────────────────────────────────────────── */
  const KIND_LABEL = { taxii: 'TAXII 2.1', misp: 'MISP', csv: 'CSV', plain: VEYRS.t('Plain list'), stix: VEYRS.t('STIX bundle URL') };
  function feedForm(v) {
    const auth = v.auth_kind || 'none';
    return `<div class="form-grid">
        <div class="field"><label class="lbl" for="tf-n">${esc(VEYRS.t('Name'))}<span class="req">*</span></label><input id="tf-n" name="name" value="${esc(v.name || '')}"></div>
        <div class="field"><label class="lbl" for="tf-k">${esc(VEYRS.t('Kind'))}</label><select id="tf-k" name="kind"${v.id ? ' disabled' : ''}>${Object.keys(KIND_LABEL).map(k => `<option value="${k}"${k === v.kind ? ' selected' : ''}>${esc(KIND_LABEL[k])}</option>`).join('')}</select></div>
        <div class="field"><label class="lbl" for="tf-i">${esc(VEYRS.t('Every (minutes)'))}</label><input id="tf-i" name="interval_minutes" type="number" min="5" value="${esc(v.interval_minutes || 60)}"></div>
        <div class="field"><label class="lbl" for="tf-r">${esc(VEYRS.t('Source reliability (A-F)'))}</label><select id="tf-r" name="reliability">${opts(['A', 'B', 'C', 'D', 'E', 'F'], v.reliability || 'C')}</select></div>
        <div class="field"><label class="lbl" for="tf-cr">${esc(VEYRS.t('Information credibility (1-6)'))}</label><select id="tf-cr" name="credibility">${opts(['1', '2', '3', '4', '5', '6'], String(v.credibility || 3))}</select></div>
        <div class="field"><label class="lbl" for="tf-c">${esc(VEYRS.t('Default confidence'))}</label><input id="tf-c" name="default_confidence" type="number" min="0" max="100" value="${esc(v.default_confidence ?? 50)}"></div>
        <div class="field"><label class="lbl" for="tf-t">${esc(VEYRS.t('Default TLP'))}</label><select id="tf-t" name="default_tlp">${opts(TLPS, v.default_tlp || 'green')}</select></div>
        <div class="field"><label class="lbl" for="tf-dt">${esc(VEYRS.t('Default type'))}</label><select id="tf-dt" name="default_type"><option value="auto">${esc(VEYRS.t('Detect'))}</option>${opts(TYPES, v.default_type)}</select></div>
        <div class="field"><label class="lbl" for="tf-v">${esc(VEYRS.t('Lifetime (days, 0 = per type)'))}</label><input id="tf-v" name="valid_days" type="number" min="0" value="${esc(v.valid_days || 0)}"></div>
        <div class="field"><label class="lbl" for="tf-m">${esc(VEYRS.t('Retries'))}</label><input id="tf-m" name="max_retries" type="number" min="0" max="10" value="${esc(v.max_retries ?? 3)}"></div>
      </div>
      <div class="field"><label class="lbl" for="tf-u">${esc(VEYRS.t('URL'))}<span class="req">*</span></label><input id="tf-u" name="url" class="mono" value="${esc(v.url || '')}" placeholder="https://"></div>
      <div class="form-grid">
        <div class="field"><label class="lbl" for="tf-a">${esc(VEYRS.t('Authentication'))}</label><select id="tf-a" name="auth_kind">${opts(['none', 'basic', 'token', 'misp_key', 'header'], auth)}</select></div>
        <div class="field"><label class="lbl" for="tf-cu">${esc(VEYRS.t('User or header name'))}</label><input id="tf-cu" name="cred_user" autocomplete="off" value=""></div>
        <div class="field"><label class="lbl" for="tf-cp">${esc(VEYRS.t('Password, token or key'))}</label><input id="tf-cp" name="cred_secret" type="password" autocomplete="new-password" value="" placeholder="${v.has_credentials ? esc(VEYRS.t('stored; leave empty to keep')) : ''}"></div>
        <div class="field"><span class="lbl">${esc(VEYRS.t('Options'))}</span>
          <label><input type="checkbox" name="enabled"${v.enabled === false ? '' : ' checked'}> ${esc(VEYRS.t('Enabled'))}</label>
          <label><input type="checkbox" name="verify_tls"${v.verify_tls === false ? '' : ' checked'}> ${esc(VEYRS.t('Verify TLS'))}</label></div>
      </div>
      <div class="field"><label class="lbl" for="tf-o">${esc(VEYRS.t('Kind options (JSON)'))}</label>
        <textarea id="tf-o" name="options" rows="4" class="mono">${esc(JSON.stringify(v.options || {}, null, 2))}</textarea>
        <span class="muted small">${esc(VEYRS.t('TAXII: collection_id, api_root. MISP: tags, last, mode. CSV: columns, delimiter, header_in_comment, type_map.'))}</span></div>`;
  }
  function feedPayload(f, existing) {
    let options = {};
    try { options = f.options ? JSON.parse(f.options) : {}; } catch { const e = new Error(VEYRS.t('Kind options are not valid JSON.')); e.detail = e.message; throw e; }
    const body = { name: f.name, url: f.url, interval_minutes: Number(f.interval_minutes || 60), auth_kind: f.auth_kind,
      verify_tls: !!f.verify_tls, enabled: !!f.enabled, options, default_type: f.default_type || 'auto',
      default_confidence: Number(f.default_confidence || 50), default_tlp: f.default_tlp, valid_days: Number(f.valid_days || 0),
      reliability: f.reliability, credibility: Number(f.credibility || 3), max_retries: Number(f.max_retries ?? 3) };
    if (!existing) body.kind = f.kind;
    if (f.cred_secret) {
      const k = f.auth_kind;
      body.credentials = k === 'basic' ? { username: f.cred_user, password: f.cred_secret }
        : k === 'token' ? { token: f.cred_secret } : k === 'misp_key' ? { api_key: f.cred_secret }
        : k === 'header' ? { name: f.cred_user, value: f.cred_secret } : {};
    } else if (f.auth_kind === 'none' && existing && existing.has_credentials) {
      body.credentials = {};
    }
    return body;
  }
  /* Free lists of dangerous domains and networks, checked to answer without an account in December 2026.
     A list that needs a key in its address (URLhaus, ThreatFox) is not here: the address of a feed is not a secret. */
  const daily = { kind: 'plain', interval_minutes: 1440, valid_days: 7, reliability: 'B' };
  const FREE_LISTS = [
    { ...daily, name: 'Hagezi Threat Intelligence Feeds (mini)', default_type: 'domain', default_confidence: 80,
      url: 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt',
      what: VEYRS.t('About 130,000 domains of malware, phishing and fraud. Licence GPL-3.0.') },
    { ...daily, name: 'Spamhaus DROP', default_type: 'cidr', default_confidence: 90, url: 'https://www.spamhaus.org/drop/drop.txt',
      what: VEYRS.t('Networks that belong to criminals. Free of charge; name Spamhaus when you pass it on.') },
  ];
  async function feedsPage(el) {
    const admin = can('tip:admin');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Intelligence feeds'))}</h1>
        <p>${esc(VEYRS.t('TAXII 2.1 collections, MISP servers, CSV and plain block lists, STIX bundle URLs. Each feed has a schedule, retries with back-off, and an Admiralty reliability that weighs its confidence.'))}</p></div>
        <div class="page-actions">${admin ? `<button type="button" class="btn btn-primary" id="tfd-add">${esc(VEYRS.t('Add feed'))}</button>` : ''}</div></div>
      <div id="tfd-l">${loading()}</div>
      ${admin ? `<section class="card mt-4"><h2>${esc(VEYRS.t('Free lists to start with'))}</h2>${FREE_LISTS.map((p, i) => `<div class="row gap-2 mt-2">
        <button type="button" class="btn btn-sm" data-free="${i}">${esc(VEYRS.t('Add'))}</button><span><strong data-no-i18n>${esc(p.name)}</strong> <span class="small">${esc(p.what)}</span></span></div>`).join('')}</section>` : ''}`;
    let items = [];
    const draw = () => {
      el.querySelector('#tfd-l').innerHTML = items.length ? `<div class="table-wrap"><table>
        <thead><tr><th>${esc(VEYRS.t('Feed'))}</th><th>${esc(VEYRS.t('Health'))}</th><th>${esc(VEYRS.t('Last sync'))}</th><th>${esc(VEYRS.t('Next run'))}</th>
          <th class="num">${esc(VEYRS.t('Items'))}</th><th>${esc(VEYRS.t('Last result'))}</th><th></th></tr></thead>
        <tbody>${items.map(f => `<tr><td data-no-i18n><strong>${esc(f.name)}</strong><br><span class="muted small">${esc(KIND_LABEL[f.kind] || f.kind)} · ${esc(f.reliability)}${esc(f.credibility)} · ${esc(VEYRS.t('every {n} min', { n: f.interval_minutes }))}</span></td>
          <td><span class="pill ${HEALTH_PILL[f.health] || 'st-neutral'}">${esc(healthLabel(f.health))}</span>${f.consecutive_failures ? ` <span class="muted small">${esc(VEYRS.t('{n} failures', { n: f.consecutive_failures }))}</span>` : ''}</td>
          <td>${fmtDate(f.last_sync_at)}</td><td>${fmtDate(f.next_run_at)}</td><td class="num">${fmtNum(f.total_items)}</td>
          <td class="small" data-no-i18n>${f.last_error ? `<span class="tip-err">${esc(f.last_error)}</span>` : esc(Object.entries(f.last_counts || {}).filter(([, v]) => v).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v}`).join(', ') || '—')}</td>
          <td class="nowrap"><button type="button" class="btn btn-sm" data-act="runs" data-id="${esc(f.id)}">${esc(VEYRS.t('View runs'))}</button>
            ${admin ? `<button type="button" class="btn btn-sm" data-act="sync" data-id="${esc(f.id)}">${esc(VEYRS.t('Sync now'))}</button>
            ${f.kind === 'taxii' ? `<button type="button" class="btn btn-sm" data-act="discover" data-id="${esc(f.id)}">${esc(VEYRS.t('Discover collections'))}</button>` : ''}
            <button type="button" class="btn btn-sm" data-act="edit" data-id="${esc(f.id)}">${esc(VEYRS.t('Edit'))}</button>
            <button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${esc(f.id)}">${esc(VEYRS.t('Delete'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
        : empty(VEYRS.t('No feeds'), VEYRS.t('Add a TAXII collection, a MISP server or a block list.'));
    };
    const load = async () => { items = ((await VEYRS.api('/tip/feeds')) || {}).items || []; draw(); };
    const edit = async (f, start) => {
      const r = await formModal({ title: f ? VEYRS.t('Edit feed') : VEYRS.t('Add feed'), submitLabel: f ? VEYRS.t('Save') : VEYRS.t('Add'),
        initial: f || start || { kind: 'taxii' }, body: feedForm,
        submit: x => f ? call('PATCH', '/tip/feeds/' + enc(f.id), feedPayload(x, f)) : call('POST', '/tip/feeds', feedPayload(x, null)) });
      if (r) { VEYRS.toast(VEYRS.t('Feed saved.'), 'ok'); load().catch(fail); }
    };
    el.querySelector('#tfd-l').addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const f = items.find(x => x.id === b.dataset.id);
      if (!f) return;
      const act = b.dataset.act;
      if (act === 'edit') return edit(f);
      if (act === 'del') {
        if (!await confirmIt(VEYRS.t('Delete feed'), VEYRS.t('Delete the feed {name}? Indicators it delivered stay.', { name: f.name }))) return;
        try { await call('DELETE', '/tip/feeds/' + enc(f.id)); load().catch(fail); } catch (ex) { fail(ex); }
        return;
      }
      if (act === 'sync') {
        b.disabled = true;
        try {
          const run = await call('POST', `/tip/feeds/${enc(f.id)}/sync`);
          VEYRS.toast(run.status === 'failed' ? (run.error || VEYRS.t('The sync failed.')) : VEYRS.t('Feed synchronised.'), run.status === 'failed' ? 'err' : 'ok');
          load().catch(fail);
        } catch (ex) { fail(ex); } finally { b.disabled = false; }
        return;
      }
      if (act === 'discover') {
        try {
          const d = await call('POST', `/tip/feeds/${enc(f.id)}/discover`);
          await VEYRS.modal({ title: VEYRS.t('TAXII collections'), dismiss: VEYRS.t('Close'), wide: true,
            body: `<p class="small">${esc(VEYRS.t('API root'))}: <span class="mono">${esc(d.api_root)}</span></p>` + VEYRS.table([
              { label: VEYRS.t('Collection'), data: true, cell: c => `<strong>${esc(c.title || '—')}</strong><br><span class="mono small">${esc(c.id)}</span>` },
              { label: VEYRS.t('Readable'), cell: c => c.can_read ? esc(VEYRS.t('Yes')) : esc(VEYRS.t('No')) },
            ], d.collections || [], { emptyTitle: VEYRS.t('No collections') }) + `<p class="muted small">${esc(VEYRS.t('Put the collection id in the feed options as collection_id.'))}</p>` });
        } catch (ex) { fail(ex); }
        return;
      }
      if (act === 'runs') {
        try {
          const d = await VEYRS.api(`/tip/feeds/${enc(f.id)}/runs?limit=30`);
          await VEYRS.modal({ title: VEYRS.t('Runs of {name}', { name: f.name }), dismiss: VEYRS.t('Close'), wide: true,
            body: VEYRS.table([
              { label: VEYRS.t('Started'), cell: r => fmtDate(r.started_at) },
              { label: VEYRS.t('Status'), cell: r => `<span class="pill ${r.status === 'ok' ? 'st-ok' : r.status === 'partial' ? 'st-warn' : 'st-failed'}">${esc(r.status)}</span>` },
              { label: VEYRS.t('Attempts'), num: true, cell: r => esc(r.attempts) },
              { label: VEYRS.t('Result'), data: true, cell: r => esc(r.error || Object.entries(r.counts || {}).filter(([k, v]) => v && k !== 'errors').map(([k, v]) => `${k.replace(/_/g, ' ')} ${v}`).join(', ') || '—') },
            ], d.items || [], { emptyTitle: VEYRS.t('Never run') }) });
        } catch (ex) { fail(ex); }
      }
    });
    const add = el.querySelector('#tfd-add');
    if (add) add.addEventListener('click', () => edit(null));
    el.querySelectorAll('[data-free]').forEach(b => b.addEventListener('click', () => edit(null, FREE_LISTS[b.dataset.free])));
    await load();
  }

  /* ── Settings (Configure) ──────────────────────────────────────────── */
  async function settingsPage(el) {
    let d;
    try { d = await VEYRS.api('/tip/settings'); } catch (e) { return fail(e); }
    const v = d.values || {};
    const admin = can('tip:admin');
    const num = (k, label, max) => `<div class="field"><label class="lbl" for="tst-${k}">${esc(label)}</label>
      <input id="tst-${k}" name="${k}" type="number" min="0"${max ? ` max="${max}"` : ''} step="any" value="${esc(v[k])}"${admin ? '' : ' disabled'}></div>`;
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Threat intelligence settings'))}</h1>
        <p>${esc(VEYRS.t('When an indicator counts as an active threat, how fast confidence decays, and when a sighting becomes an alert.'))}</p></div></div>
      <form id="tst-f" class="card">
        <div class="form-grid">
          ${num('min_active_confidence', VEYRS.t('Minimum active confidence'), 100)}
          ${num('alert_min_confidence', VEYRS.t('Alert from confidence'), 100)}
          ${num('rba_max_score', VEYRS.t('Risk score of a sighting at confidence 100'))}
          ${num('active_campaign_days', VEYRS.t('Campaign counts as active for (days)'))}
          ${num('priority_points', VEYRS.t('Finding priority points'))}
          ${num('sighting_retention_days', VEYRS.t('Keep sightings (days)'))}
        </div>
        <label><input type="checkbox" name="sighting_alerts"${v.sighting_alerts ? ' checked' : ''}${admin ? '' : ' disabled'}> ${esc(VEYRS.t('Raise alerts for confident sightings'))}</label>
        <label><input type="checkbox" name="match_parent_domains"${v.match_parent_domains ? ' checked' : ''}${admin ? '' : ' disabled'}> ${esc(VEYRS.t('A domain indicator also matches its sub-domains'))}</label>
        <h2 class="mt-4">${esc(VEYRS.t('Per indicator type'))}</h2>
        <div class="table-wrap"><table><thead><tr><th>${esc(VEYRS.t('Type'))}</th><th class="num">${esc(VEYRS.t('Confidence half-life (days, 0 = none)'))}</th><th class="num">${esc(VEYRS.t('Default lifetime (days, 0 = none)'))}</th></tr></thead>
          <tbody>${TYPES.map(t => `<tr><td class="mono">${esc(t)}</td>
            <td class="num"><input name="half_${esc(t)}" type="number" min="0" value="${esc((v.decay_half_life_days || {})[t] ?? 0)}" aria-label="${esc(VEYRS.t('Half-life of {t}', { t }))}"${admin ? '' : ' disabled'}></td>
            <td class="num"><input name="life_${esc(t)}" type="number" min="0" value="${esc((v.default_lifetime_days || {})[t] ?? 0)}" aria-label="${esc(VEYRS.t('Lifetime of {t}', { t }))}"${admin ? '' : ' disabled'}></td></tr>`).join('')}</tbody></table></div>
        ${admin ? `<div class="form-actions"><button type="submit" class="btn btn-primary">${esc(VEYRS.t('Save'))}</button></div>` : ''}
      </form>`;
    el.querySelector('#tst-f').addEventListener('submit', async e => {
      e.preventDefault();
      const f = collect(e.target);
      const body = { decay_half_life_days: {}, default_lifetime_days: {} };
      ['min_active_confidence', 'alert_min_confidence', 'rba_max_score', 'active_campaign_days', 'priority_points', 'sighting_retention_days']
        .forEach(k => { body[k] = Number(f[k]); });
      body.sighting_alerts = !!f.sighting_alerts;
      body.match_parent_domains = !!f.match_parent_domains;
      TYPES.forEach(t => { body.decay_half_life_days[t] = Number(f['half_' + t] || 0); body.default_lifetime_days[t] = Number(f['life_' + t] || 0); });
      try { await call('PUT', '/tip/settings', body); VEYRS.toast(VEYRS.t('Settings saved.'), 'ok'); } catch (ex) { fail(ex); }
    });
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */
  VEYRS.registerModule({
    key: 'tip',
    nav: [
      { group: 'secops', groupLabel: VEYRS.t('Security operations'), groupIco: 'search',
        path: 'tip', label: VEYRS.t('Threat intelligence'), ico: 'intel', perm: 'tip:read',
        children: [
          { path: 'tip', label: VEYRS.t('Indicators'), def: true },
          { path: 'tip-objects', label: VEYRS.t('Threat objects') },
          { path: 'tip-sightings', label: VEYRS.t('Sightings') },
          { path: 'tip-feeds', label: VEYRS.t('Feeds') },
        ] },
    ],
    configure: [{ path: 'tip-settings', label: VEYRS.t('Threat intelligence'), ico: 'intel', perm: 'tip:read',
      sec: 'Policies & automation', blurb: VEYRS.t('Active-threat threshold, confidence decay and indicator lifetimes.') }],
    routes: {
      'tip': explorerPage,
      'tip-indicator': indicatorPage,
      'tip-objects': objectsPage,
      'tip-object': (el, parts) => objectDetail(el, parts && parts[0]),
      'tip-graph': graphPage,
      'tip-sightings': sightingsPage,
      'tip-feeds': feedsPage,
      'tip-settings': settingsPage,
    },
  });
})();
