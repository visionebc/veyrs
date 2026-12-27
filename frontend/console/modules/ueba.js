/* VEYRS Console -- User and entity behaviour analytics module.
 *
 * Entity list by risk, the entity page (profile, anomaly timeline, baseline
 * chart per feature, anomalies with their explanation and review), the
 * anomaly list, known-good suppressions and the settings.
 * Plain JS + SVG on the console contract (window.VEYRS), every UI string
 * through VEYRS.t and listed in i18n/en/ueba.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('ueba module: the console core (window.VEYRS) is not loaded');
    return;
  }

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
  function collect(root) {
    const out = {};
    root.querySelectorAll('[name]').forEach(f => { out[f.name] = f.type === 'checkbox' ? f.checked : f.value; });
    return out;
  }

  const TYPE_LABEL = { user: VEYRS.t('User'), service_account: VEYRS.t('Service account'), host: VEYRS.t('Host'),
    application: VEYRS.t('Application'), network_device: VEYRS.t('Network device'), business_service: VEYRS.t('Business service') };
  const DETECTOR_LABEL = { unusual_auth_time: VEYRS.t('Unusual sign-in time'), new_geography: VEYRS.t('New geography'),
    unusual_resource: VEYRS.t('Unusual resource use'), abnormal_traffic: VEYRS.t('Abnormal traffic'),
    unexpected_admin: VEYRS.t('Unexpected admin activity'), communication_change: VEYRS.t('Communication pattern change'),
    sensitive_access: VEYRS.t('Access to a sensitive system') };
  const CLASS_LABEL = { statistical_anomaly: VEYRS.t('Statistical anomaly'), suspicious: VEYRS.t('Suspicious'),
    confirmed_malicious: VEYRS.t('Confirmed malicious') };
  const CLASS_PILL = { statistical_anomaly: 'st-neutral', suspicious: 'st-warn', confirmed_malicious: 'st-failed' };
  const classPill = c => `<span class="pill ${CLASS_PILL[c] || 'st-neutral'}">${esc(CLASS_LABEL[c] || c)}</span>`;
  const statePill = s => s === 'baselined' ? `<span class="pill st-ok">${esc(VEYRS.t('Baselined'))}</span>`
    : `<span class="pill st-neutral">${esc(VEYRS.t('Insufficient baseline'))}</span>`;
  const statusPill = s => ({ open: `<span class="pill st-running">${esc(VEYRS.t('Open'))}</span>`,
    dismissed: `<span class="pill st-cancelled">${esc(VEYRS.t('Dismissed'))}</span>`,
    suppressed: `<span class="pill st-neutral">${esc(VEYRS.t('Suppressed'))}</span>` }[s] || esc(s));
  const FEATURE_LABEL = { logins: VEYRS.t('Successful sign-ins'), admin_actions: VEYRS.t('Admin actions'), hosts: VEYRS.t('Hosts accessed'),
    proc_starts: VEYRS.t('Process starts'), new_services: VEYRS.t('New services'), bytes_out: VEYRS.t('Bytes out'),
    dsts: VEYRS.t('Destinations'), ports: VEYRS.t('Destination ports'), events: VEYRS.t('Events'), users: VEYRS.t('Distinct users'),
    srcs: VEYRS.t('Distinct sources') };
  /* A bar as SVG geometry (strict CSP: no style attribute anywhere). */
  const riskBar = v => {
    const n = Math.round(Math.min(100, Math.max(0, Number(v) || 0)));
    return `<svg class="ue-risk" viewBox="0 0 100 6" role="img" aria-label="${esc(VEYRS.t('Risk {n} of 100', { n }))}">
      <rect width="100" height="6" rx="2" class="ue-risk-track"/><rect width="${n}" height="6" rx="2" class="ue-risk-fill"/></svg> <span class="small">${esc(n)}</span>`;
  };

  /* ── Entity list ───────────────────────────────────────────────────── */
  async function entitiesPage(el, parts, params) {
    const f = { type: qp(params, 'type') || '', state: qp(params, 'state') || '', q: qp(params, 'q') || '', sort: qp(params, 'sort') || 'risk' };
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Behaviour analytics'))}</h1>
        <p>${esc(VEYRS.t('Every user, service account, host, application, network device and business service seen in the events, with its learned behaviour. An entity without three weeks of history is never called normal.'))}</p></div>
        <div class="page-actions"><a class="btn" href="#/ueba-anomalies">${esc(VEYRS.t('Anomalies'))}</a></div></div>
      <div id="ue-kpis"></div>
      <form class="filters mt-3" id="ue-f" role="search">
        <label class="filter-inline">${esc(VEYRS.t('Type'))}<select name="type"><option value="">${esc(VEYRS.t('All types'))}</option>
          ${Object.entries(TYPE_LABEL).map(([k, l]) => `<option value="${k}"${k === f.type ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label>
        <label class="filter-inline">${esc(VEYRS.t('Baseline'))}<select name="state"><option value="">${esc(VEYRS.t('Any'))}</option>
          <option value="baselined"${f.state === 'baselined' ? ' selected' : ''}>${esc(VEYRS.t('Baselined'))}</option>
          <option value="insufficient_baseline"${f.state === 'insufficient_baseline' ? ' selected' : ''}>${esc(VEYRS.t('Insufficient baseline'))}</option></select></label>
        <label class="filter-inline">${esc(VEYRS.t('Sort'))}<select name="sort">
          <option value="risk"${f.sort === 'risk' ? ' selected' : ''}>${esc(VEYRS.t('Risk'))}</option>
          <option value="last_seen"${f.sort === 'last_seen' ? ' selected' : ''}>${esc(VEYRS.t('Last seen'))}</option>
          <option value="name"${f.sort === 'name' ? ' selected' : ''}>${esc(VEYRS.t('Name'))}</option></select></label>
        <input type="search" name="q" value="${esc(f.q)}" aria-label="${esc(VEYRS.t('Search entities'))}" placeholder="${esc(VEYRS.t('Search entities'))}">
        <button type="submit" class="btn">${esc(VEYRS.t('Apply'))}</button></form>
      <div id="ue-l">${loading()}</div>`;
    VEYRS.api('/ueba/overview').then(o => {
      const c = o.anomalies_7d_by_classification || {};
      el.querySelector('#ue-kpis').innerHTML = `<div class="kpis">
        ${VEYRS.kpi({ label: esc(VEYRS.t('Entities')), value: fmtNum(Object.values(o.entities_by_type || {}).reduce((a, b) => a + b, 0)),
          hint: esc(VEYRS.t('{n} baselined', { n: fmtNum((o.entities_by_state || {}).baselined || 0) })) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Confirmed malicious, 7 days')), value: fmtNum(c.confirmed_malicious || 0) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Suspicious, 7 days')), value: fmtNum(c.suspicious || 0) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Statistical anomalies, 7 days')), value: fmtNum(c.statistical_anomaly || 0) })}</div>`;
    }).catch(() => {});
    const list = el.querySelector('#ue-l');
    const load = async () => {
      const d = await VEYRS.api('/ueba/entities?limit=300&' + new URLSearchParams(Object.entries(f).filter(([, v]) => v)).toString());
      list.dataset.total = d.total;
      list.innerHTML = VEYRS.table([
        { label: VEYRS.t('Entity'), data: true, cell: e => `<strong class="mono">${esc(e.display_name || e.name)}</strong>` },
        { label: VEYRS.t('Type'), cell: e => esc(TYPE_LABEL[e.entity_type] || e.entity_type) },
        { label: VEYRS.t('Risk'), cell: e => riskBar(e.risk_score) },
        { label: VEYRS.t('Anomalies, 7 days'), num: true, cell: e => fmtNum(e.anomaly_count_7d) },
        { label: VEYRS.t('Baseline'), cell: e => statePill(e.baseline_state) },
        { label: VEYRS.t('Peer group'), data: true, cell: e => esc((e.attributes || {}).peer_group || '—') },
        { label: VEYRS.t('Last seen'), cell: e => fmtDate(e.last_seen) },
      ], d.items || [], { onRow: true, emptyTitle: VEYRS.t('No entities yet'), emptyHint: VEYRS.t('Entities appear after the hourly job has folded some events.') });
    };
    const open = tr => { if (tr && tr.dataset.id) VEYRS.navigate('#/ueba-entity/' + enc(tr.dataset.id)); };
    list.addEventListener('click', e => open(e.target.closest('tr[data-id]')));
    list.addEventListener('keydown', e => { if (e.key === 'Enter') open(e.target.closest('tr[data-id]')); });
    el.querySelector('#ue-f').addEventListener('submit', e => { e.preventDefault(); Object.assign(f, collect(e.target)); load().catch(fail); });
    await load();
  }

  /* ── Charts ────────────────────────────────────────────────────────── */
  const CLASS_DOT = { statistical_anomaly: 'ue-dot ue-dot-stat', suspicious: 'ue-dot ue-dot-susp', confirmed_malicious: 'ue-dot ue-dot-conf' };
  function anomalyTimeline(anoms, days) {
    const W = 760, H = 150, L = 34, R = 30, T = 12, B = 26;
    const end = Date.now(), start = end - days * 86400000;
    const pts = anoms.map(a => ({ t: Date.parse(a.hour), s: Number(a.score) || 0, a })).filter(p => p.t >= start);
    if (!pts.length) return `<p class="muted small">${esc(VEYRS.t('No anomalies in the last {n} days.', { n: days }))}</p>`;
    const x = t => L + (t - start) / (end - start) * (W - L - R);
    const y = s => T + (1 - s / 100) * (H - T - B);
    const ticks = [];
    for (let d = 0; d <= days; d += Math.max(1, Math.round(days / 7))) {
      const t = start + d * 86400000;
      ticks.push(`<line x1="${x(t).toFixed(1)}" x2="${x(t).toFixed(1)}" y1="${T}" y2="${H - B}" class="ue-grid"/>
        <text x="${x(t).toFixed(1)}" y="${H - 8}" text-anchor="middle" class="ue-axis">${esc(VEYRS.fmtShortDate(new Date(t).toISOString()))}</text>`);
    }
    const dots = pts.map(p => `<circle cx="${x(p.t).toFixed(1)}" cy="${y(p.s).toFixed(1)}" r="5" class="${CLASS_DOT[p.a.classification] || 'ue-dot ue-dot-stat'}">
      <title>${esc((DETECTOR_LABEL[p.a.detector] || p.a.detector) + ' · ' + VEYRS.fmtDate(p.a.hour) + ' · ' + p.a.score)}</title></circle>`).join('');
    return `<svg viewBox="0 0 ${W} ${H}" class="ue-chart" role="img" aria-label="${esc(VEYRS.t('Anomaly timeline'))}">
      <text x="${L - 6}" y="${y(100) + 4}" text-anchor="end" class="ue-axis">100</text><text x="${L - 6}" y="${y(0) + 4}" text-anchor="end" class="ue-axis">0</text>
      ${ticks.join('')}${dots}</svg>`;
  }
  function baselineChart(series) {
    const pts = series.points || [];
    const vals = pts.flatMap(p => [p.value, p.upper, p.median]).filter(v => v !== null && v !== undefined);
    if (!vals.length) return `<p class="muted small">${esc(VEYRS.t('No data for this feature yet.'))}</p>`;
    const W = 760, H = 220, L = 52, R = 30, T = 12, B = 26;
    const max = Math.max(1, ...vals);
    const x = i => L + i / Math.max(1, pts.length - 1) * (W - L - R);
    const y = v => T + (1 - v / max) * (H - T - B);
    const path = key => {
      let d = '', pen = false;
      pts.forEach((p, i) => {
        const v = p[key];
        if (v === null || v === undefined) { pen = false; return; }
        d += `${pen ? 'L' : 'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)} `;
        pen = true;
      });
      return d.trim();
    };
    const days = [];
    pts.forEach((p, i) => { if (p.hour.slice(11, 13) === '00') days.push(`<line x1="${x(i).toFixed(1)}" x2="${x(i).toFixed(1)}" y1="${T}" y2="${H - B}" class="ue-grid"/>
      <text x="${x(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" class="ue-axis">${esc(VEYRS.fmtShortDate(p.hour))}</text>`); });
    const fmtV = v => v >= 1e6 ? (v / 1e6).toFixed(1) + ' M' : String(Math.round(v * 10) / 10);
    return `<svg viewBox="0 0 ${W} ${H}" class="ue-chart" role="img" aria-label="${esc(VEYRS.t('Observed values against the baseline'))}">
      <text x="${L - 6}" y="${T + 8}" text-anchor="end" class="ue-axis">${esc(fmtV(max))}</text><text x="${L - 6}" y="${H - B}" text-anchor="end" class="ue-axis">0</text>
      ${days.join('')}<path d="${path('upper')}" class="ue-upper"/><path d="${path('median')}" class="ue-median"/><path d="${path('value')}" class="ue-value"/></svg>
      <p class="legend small"><span class="ue-key ue-key-value"></span> ${esc(VEYRS.t('Observed'))}
        <span class="ue-key ue-key-median"></span> ${esc(VEYRS.t('Baseline median (same hour of week)'))}
        <span class="ue-key ue-key-upper"></span> ${esc(VEYRS.t('Anomaly threshold (z = {z})', { z: series.z_threshold }))}</p>`;
  }

  /* ── Entity page ───────────────────────────────────────────────────── */
  async function entityPage(el, parts) {
    const id = parts && parts[0];
    if (!id) return VEYRS.navigate('#/ueba');
    el.innerHTML = loading();
    let e;
    try { e = await VEYRS.api('/ueba/entities/' + enc(id)); } catch (ex) { el.innerHTML = empty(VEYRS.t('Entity not found'), ex.detail || ''); return; }
    const write = can('ueba:write');
    const prof = e.profile || {};
    /* The headline feature first: sign-ins for accounts, traffic for hosts. */
    const FIRST = ['logins', 'bytes_out', 'events', 'proc_starts'];
    const features = (e.features || []).slice().sort((a, b) => ((FIRST.indexOf(a) + 1) || 99) - ((FIRST.indexOf(b) + 1) || 99));
    const top = obj => Object.entries(obj || {}).slice(0, 10).map(([k, v]) => `<span class="chip">${esc(k)} <span class="muted">${esc(v)}</span></span>`).join(' ') || '—';
    el.innerHTML = `<div class="page-head"><div><h1 class="mono" data-no-i18n>${esc(e.display_name || e.name)}</h1>
        <p><span class="pill st-neutral">${esc(TYPE_LABEL[e.entity_type] || e.entity_type)}</span> ${statePill(e.baseline_state)}
          <span class="muted small">${esc(VEYRS.t('{h} hours of history', { h: fmtNum(e.history_hours) }))}</span></p></div>
        <div class="page-actions"><a class="btn" href="#/entity-risk/${enc(e.rba_entity.type)}/${enc(e.rba_entity.value)}">${esc(VEYRS.t('Entity risk'))}</a>
          ${write ? `<button type="button" class="btn" id="ue-edit">${esc(VEYRS.t('Peer group and sensitivity'))}</button>` : ''}</div></div>
      <section class="card"><h2>${esc(VEYRS.t('Profile'))}</h2><dl class="kv">
          <dt>${esc(VEYRS.t('Risk'))}</dt><dd>${riskBar(e.risk_score)}</dd>
          <dt>${esc(VEYRS.t('Seen'))}</dt><dd>${fmtDate(e.first_seen)} → ${fmtDate(e.last_seen)}</dd>
          <dt>${esc(VEYRS.t('Peer group'))}</dt><dd data-no-i18n>${esc((e.attributes || {}).peer_group || '—')}</dd>
          <dt>${esc(VEYRS.t('Countries'))}</dt><dd>${e.geography_available ? top(prof.countries) : esc(VEYRS.t('Not available: the events carry no country (no GeoIP); the new-geography detector is silent.'))}</dd>
          <dt>${esc(VEYRS.t('Usual hosts'))}</dt><dd data-no-i18n>${top(prof.hosts)}</dd>
          <dt>${esc(VEYRS.t('Usual sources'))}</dt><dd data-no-i18n>${top(prof.src_ips)}</dd>
          <dt>${esc(VEYRS.t('Usual destinations'))}</dt><dd data-no-i18n>${top(prof.dsts)}</dd></dl></section>
      <section class="card mt-4"><h2>${esc(VEYRS.t('Anomaly timeline'))}</h2>${anomalyTimeline(e.anomalies || [], 14)}
        <p class="legend small"><span class="ue-key ue-dot-stat"></span> ${esc(CLASS_LABEL.statistical_anomaly)}
          <span class="ue-key ue-dot-susp"></span> ${esc(CLASS_LABEL.suspicious)}
          <span class="ue-key ue-dot-conf"></span> ${esc(CLASS_LABEL.confirmed_malicious)}</p></section>
      <section class="card mt-4"><h2>${esc(VEYRS.t('Baseline'))}</h2>
        <div class="filters"><label class="filter-inline">${esc(VEYRS.t('Feature'))}<select id="ue-feat">${features.map(f => `<option value="${esc(f)}">${esc(FEATURE_LABEL[f] || f)}</option>`).join('')}</select></label>
          <label class="filter-inline">${esc(VEYRS.t('Days'))}<select id="ue-days"><option value="7">${esc(VEYRS.t('7 days'))}</option><option value="14" selected>${esc(VEYRS.t('14 days'))}</option><option value="28">${esc(VEYRS.t('28 days'))}</option></select></label></div>
        <div id="ue-chart">${loading()}</div></section>
      <section class="card mt-4"><h2>${esc(VEYRS.t('Anomalies'))}</h2><div id="ue-an"></div></section>`;
    const chart = async () => {
      const f = el.querySelector('#ue-feat').value;
      if (!f) { el.querySelector('#ue-chart').innerHTML = ''; return; }
      try {
        const s = await VEYRS.api(`/ueba/entities/${enc(id)}/series?feature=${enc(f)}&days=${enc(el.querySelector('#ue-days').value)}`);
        el.querySelector('#ue-chart').innerHTML = baselineChart(s);
      } catch (ex) { el.querySelector('#ue-chart').innerHTML = ''; fail(ex); }
    };
    el.querySelector('#ue-feat').addEventListener('change', chart);
    el.querySelector('#ue-days').addEventListener('change', chart);
    chart();
    anomalyList(el.querySelector('#ue-an'), e.anomalies || [], false);
    const ed = el.querySelector('#ue-edit');
    if (ed) ed.addEventListener('click', async () => {
      const r = await VEYRS.modal({ title: VEYRS.t('Peer group and sensitivity'), dismiss: VEYRS.t('Cancel'),
        body: `<div class="field"><label class="lbl" for="ue-pg">${esc(VEYRS.t('Peer group (department or team)'))}</label><input id="ue-pg" name="peer_group" value="${esc((e.attributes || {}).peer_group || '')}"></div>
          <div class="field"><label class="lbl" for="ue-dn">${esc(VEYRS.t('Display name'))}</label><input id="ue-dn" name="display_name" value="${esc(e.display_name || '')}"></div>
          <label><input type="checkbox" name="sensitive"${(e.attributes || {}).sensitive ? ' checked' : ''}> ${esc(VEYRS.t('Sensitive entity'))}</label>`,
        actions: [{ label: VEYRS.t('Save'), cls: 'btn-primary' }] });
      if (!r) return;
      try { await call('PATCH', '/ueba/entities/' + enc(id), { peer_group: r.peer_group || null, display_name: r.display_name || null, sensitive: !!r.sensitive }); VEYRS.render(); } catch (ex) { fail(ex); }
    });
  }

  function anomalyList(box, items, withEntity) {
    const write = can('ueba:write');
    box.innerHTML = items.length ? `<ul class="ue-anoms">${items.map(a => `<li class="ue-anom">
        <div class="row-between"><span>${classPill(a.classification)} <strong>${esc(DETECTOR_LABEL[a.detector] || a.detector)}</strong>
          ${withEntity && a.entity ? `<a href="#/ueba-entity/${enc(a.entity_id)}" class="mono" data-no-i18n>${esc(a.entity.name)}</a>` : ''}
          <span class="muted small">${fmtDate(a.hour)} · ${esc(VEYRS.t('z {z} · score {s}', { z: Number(a.z_score).toFixed(1), s: a.score }))}</span></span>
          <span class="nowrap">${statusPill(a.status)}
            ${write && a.status === 'open' ? `<button type="button" class="btn btn-sm" data-act="dismiss" data-id="${esc(a.id)}">${esc(VEYRS.t('Dismiss'))}</button>
              <button type="button" class="btn btn-sm" data-act="suppress" data-id="${esc(a.id)}">${esc(VEYRS.t('Known good'))}</button>` : ''}
            ${write && a.status === 'dismissed' ? `<button type="button" class="btn btn-sm" data-act="reopen" data-id="${esc(a.id)}">${esc(VEYRS.t('Reopen'))}</button>` : ''}</span></div>
        <p class="small" data-no-i18n>${esc(a.explanation)}</p>
        ${a.rba_observation_id ? `<span class="muted small">${esc(VEYRS.t('Recorded as a risk observation'))}</span>` : ''}</li>`).join('')}</ul>`
      : empty(VEYRS.t('No anomalies'), VEYRS.t('Nothing unusual against the learned baseline.'));
    box.addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const a = items.find(x => x.id === b.dataset.id);
      if (!a) return;
      try {
        if (b.dataset.act === 'dismiss') await call('PATCH', '/ueba/anomalies/' + enc(a.id), { status: 'dismissed' });
        else if (b.dataset.act === 'reopen') await call('PATCH', '/ueba/anomalies/' + enc(a.id), { status: 'open' });
        else if (b.dataset.act === 'suppress') {
          const values = (a.details || {}).values || [];
          const r = await VEYRS.modal({ title: VEYRS.t('Mark as known good'), dismiss: VEYRS.t('Cancel'),
            body: `<p>${esc(VEYRS.t('Future anomalies of this kind for this entity are stored as suppressed and add no risk.'))}</p>
              ${values.length ? `<label><input type="checkbox" name="only_value" checked> ${esc(VEYRS.t('Only for {v}', { v: values.join(', ') }))}</label>` : ''}
              <div class="field"><label class="lbl" for="ue-sr">${esc(VEYRS.t('Reason'))}<span class="req">*</span></label><input id="ue-sr" name="reason"></div>
              <div class="field"><label class="lbl" for="ue-sx">${esc(VEYRS.t('Expires'))}</label><input id="ue-sx" name="expires" type="date"></div>`,
            actions: [{ label: VEYRS.t('Suppress'), cls: 'btn-primary' }] });
          if (!r) return;
          const ent = a.entity || {};
          await call('POST', '/ueba/suppressions', { entity_pattern: ent.name || null, entity_type: ent.type || null, detector: a.detector,
            value: r.only_value && values.length === 1 ? values[0] : null, reason: r.reason || '',
            expires_at: r.expires ? r.expires + 'T23:59:59Z' : null });
          await call('PATCH', '/ueba/anomalies/' + enc(a.id), { status: 'dismissed', note: r.reason || null });
        }
        VEYRS.render();
      } catch (ex) { fail(ex); }
    });
  }

  /* ── Anomalies ─────────────────────────────────────────────────────── */
  async function anomaliesPage(el, parts, params) {
    const f = { detector: qp(params, 'detector') || '', classification: qp(params, 'classification') || '', status: qp(params, 'status') || 'open', days: qp(params, 'days') || '7' };
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Behaviour anomalies'))}</h1>
        <p>${esc(VEYRS.t('Each anomaly says what was observed, what the baseline was and how far off it is (robust z-score). Confirmed malicious needs a matching threat indicator or detection.'))}</p></div></div>
      <form class="filters" id="ua-f">
        <label class="filter-inline">${esc(VEYRS.t('Detector'))}<select name="detector"><option value="">${esc(VEYRS.t('Any'))}</option>
          ${Object.entries(DETECTOR_LABEL).map(([k, l]) => `<option value="${k}"${k === f.detector ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label>
        <label class="filter-inline">${esc(VEYRS.t('Classification'))}<select name="classification"><option value="">${esc(VEYRS.t('Any'))}</option>
          ${Object.entries(CLASS_LABEL).map(([k, l]) => `<option value="${k}"${k === f.classification ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label>
        <label class="filter-inline">${esc(VEYRS.t('Status'))}<select name="status"><option value="">${esc(VEYRS.t('Any'))}</option>
          ${['open', 'dismissed', 'suppressed'].map(s => `<option value="${s}"${s === f.status ? ' selected' : ''}>${esc(VEYRS.titleCase(s))}</option>`).join('')}</select></label>
        <label class="filter-inline">${esc(VEYRS.t('Days'))}<input name="days" type="number" min="1" max="365" value="${esc(f.days)}"></label>
        <button type="submit" class="btn">${esc(VEYRS.t('Apply'))}</button></form><div id="ua-l">${loading()}</div>`;
    const load = async () => {
      const d = await VEYRS.api('/ueba/anomalies?' + new URLSearchParams(Object.entries(f).filter(([, v]) => v)).toString());
      const box = document.createElement('div');
      el.querySelector('#ua-l').replaceChildren(box);
      anomalyList(box, d.items || [], true);
    };
    el.querySelector('#ua-f').addEventListener('submit', e => { e.preventDefault(); Object.assign(f, collect(e.target)); load().catch(fail); });
    await load();
  }

  /* ── Suppressions ──────────────────────────────────────────────────── */
  async function suppressionsPage(el) {
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Known-good behaviour'))}</h1>
        <p>${esc(VEYRS.t('Suppressions keep an expected behaviour from adding risk: an anomaly that matches is stored as suppressed.'))}</p></div>
        <div class="page-actions">${can('ueba:write') ? `<button type="button" class="btn btn-primary" id="us-add">${esc(VEYRS.t('Add suppression'))}</button>` : ''}</div></div>
      <div id="us-l">${loading()}</div>`;
    let items = [];
    const list = el.querySelector('#us-l');
    const load = async () => {
      items = ((await VEYRS.api('/ueba/suppressions')) || {}).items || [];
      list.innerHTML = VEYRS.table([
        { label: VEYRS.t('Entity'), data: true, cell: s => `${esc(s.entity_type ? (TYPE_LABEL[s.entity_type] || s.entity_type) : VEYRS.t('Any type'))} <span class="mono">${esc(s.entity_pattern || '*')}</span>` },
        { label: VEYRS.t('Detector'), cell: s => esc(s.detector ? (DETECTOR_LABEL[s.detector] || s.detector) : VEYRS.t('Any')) },
        { label: VEYRS.t('Value'), data: true, cell: s => `<span class="mono">${esc(s.value || '—')}</span>` },
        { label: VEYRS.t('Reason'), data: true, cell: s => esc(s.reason) },
        { label: VEYRS.t('Expires'), cell: s => fmtDate(s.expires_at) },
        { label: VEYRS.t('Hits'), num: true, cell: s => fmtNum(s.hits) },
        { label: '', cell: s => can('ueba:write') ? `<button type="button" class="btn btn-sm btn-danger" data-del="${esc(s.id)}">${esc(VEYRS.t('Remove'))}</button>` : '' },
      ], items, { emptyTitle: VEYRS.t('No suppressions') });
    };
    list.addEventListener('click', async e => {
      const b = e.target.closest('button[data-del]');
      if (!b) return;
      try { await call('DELETE', '/ueba/suppressions/' + enc(b.dataset.del)); await load(); } catch (ex) { fail(ex); }
    });
    const add = el.querySelector('#us-add');
    if (add) add.addEventListener('click', async () => {
      const r = await VEYRS.modal({ title: VEYRS.t('Add suppression'), dismiss: VEYRS.t('Cancel'), wide: true,
        body: `<div class="form-grid">
            <div class="field"><label class="lbl" for="us-t">${esc(VEYRS.t('Entity type'))}</label><select id="us-t" name="entity_type"><option value="">${esc(VEYRS.t('Any type'))}</option>
              ${Object.entries(TYPE_LABEL).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join('')}</select></div>
            <div class="field"><label class="lbl" for="us-p">${esc(VEYRS.t('Entity name or pattern'))}</label><input id="us-p" name="entity_pattern" class="mono" placeholder="svc_*"></div>
            <div class="field"><label class="lbl" for="us-d">${esc(VEYRS.t('Detector'))}</label><select id="us-d" name="detector"><option value="">${esc(VEYRS.t('Any'))}</option>
              ${Object.entries(DETECTOR_LABEL).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join('')}</select></div>
            <div class="field"><label class="lbl" for="us-v">${esc(VEYRS.t('Value (country, host)'))}</label><input id="us-v" name="value" class="mono"></div>
            <div class="field"><label class="lbl" for="us-x">${esc(VEYRS.t('Expires'))}</label><input id="us-x" name="expires" type="date"></div></div>
          <div class="field"><label class="lbl" for="us-r">${esc(VEYRS.t('Reason'))}<span class="req">*</span></label><input id="us-r" name="reason"></div>`,
        actions: [{ label: VEYRS.t('Add'), cls: 'btn-primary' }] });
      if (!r) return;
      try {
        await call('POST', '/ueba/suppressions', { entity_type: r.entity_type || null, entity_pattern: r.entity_pattern || null,
          detector: r.detector || null, value: r.value || null, reason: r.reason || '', expires_at: r.expires ? r.expires + 'T23:59:59Z' : null });
        await load();
      } catch (ex) { fail(ex); }
    });
    await load();
  }

  /* ── Settings (Configure) ──────────────────────────────────────────── */
  async function settingsPage(el) {
    let d;
    try { d = await VEYRS.api('/ueba/settings'); } catch (e) { return fail(e); }
    const v = d.values || {};
    const admin = can('ueba:admin');
    const num = (k, label) => `<div class="field"><label class="lbl" for="ust-${k}">${esc(label)}</label>
      <input id="ust-${k}" name="${k}" type="number" min="0" step="any" value="${esc(v[k])}"${admin ? '' : ' disabled'}></div>`;
    const lr = d.last_run || {};
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Behaviour analytics settings'))}</h1>
        <p>${esc(VEYRS.t('How much history a baseline needs, how far off is anomalous, and which detectors run.'))}</p></div>
        <div class="page-actions">${admin ? `<button type="button" class="btn" id="ust-run">${esc(VEYRS.t('Run now'))}</button>
          <button type="button" class="btn" id="ust-night">${esc(VEYRS.t('Rebuild baselines now'))}</button>` : ''}</div></div>
      <section class="card"><h2>${esc(VEYRS.t('Last run'))}</h2>
        <p class="small">${lr.at ? esc(VEYRS.t('{when}: {e} entities, {a} anomalies, hours {from} to {to}.', { when: VEYRS.fmtDate(lr.at), e: lr.entities, a: lr.anomalies, from: VEYRS.fmtDate(lr.from), to: VEYRS.fmtDate(lr.to) })) : esc(VEYRS.t('Not run yet.'))}
          ${(lr.truncated || []).length ? `<br><span class="ue-err">${esc(VEYRS.t('Some feature queries hit the row limit: {n}', { n: lr.truncated.length }))}</span>` : ''}</p></section>
      <form id="ust-f" class="card mt-4"><div class="form-grid">
          ${num('min_history_days', VEYRS.t('Minimum history (days)'))}
          ${num('min_samples', VEYRS.t('Minimum samples per hour of week'))}
          ${num('baseline_weeks', VEYRS.t('Baseline window (weeks)'))}
          ${num('z_threshold', VEYRS.t('Anomaly from robust z'))}
          ${num('suspicious_z', VEYRS.t('Suspicious from robust z'))}
          ${num('detect_window_hours', VEYRS.t('Detect in the last (hours)'))}
          ${num('backfill_days', VEYRS.t('First run looks back (days)'))}
        </div>
        <div class="field"><label class="lbl" for="ust-a">${esc(VEYRS.t('Raise alerts for'))}</label><select id="ust-a" name="alert_on"${admin ? '' : ' disabled'}>
          <option value="none"${v.alert_on === 'none' ? ' selected' : ''}>${esc(VEYRS.t('Nothing (risk observations only)'))}</option>
          <option value="confirmed"${v.alert_on === 'confirmed' ? ' selected' : ''}>${esc(VEYRS.t('Confirmed malicious'))}</option>
          <option value="suspicious"${v.alert_on === 'suspicious' ? ' selected' : ''}>${esc(VEYRS.t('Suspicious and above'))}</option></select></div>
        <div class="field"><span class="lbl">${esc(VEYRS.t('Detectors'))}</span><div class="checkgrid">
          ${Object.entries(DETECTOR_LABEL).map(([k, l]) => `<label><input type="checkbox" name="det_${k}"${(v.detectors || {})[k] !== false ? ' checked' : ''}${admin ? '' : ' disabled'}> ${esc(l)}</label>`).join('')}</div></div>
        <div class="field"><label class="lbl" for="ust-sa">${esc(VEYRS.t('Service account name patterns (comma separated)'))}</label>
          <input id="ust-sa" name="service_account_patterns" class="mono" value="${esc((v.service_account_patterns || []).join(', '))}"${admin ? '' : ' disabled'}></div>
        <div class="field"><label class="lbl" for="ust-st">${esc(VEYRS.t('Asset tags that mark a sensitive system (comma separated)'))}</label>
          <input id="ust-st" name="sensitive_tags" value="${esc((v.sensitive_tags || []).join(', '))}"${admin ? '' : ' disabled'}></div>
        ${admin ? `<div class="form-actions"><button type="submit" class="btn btn-primary">${esc(VEYRS.t('Save'))}</button></div>` : ''}</form>`;
    const f = el.querySelector('#ust-f');
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const x = collect(f);
      const body = { detectors: {}, alert_on: x.alert_on,
        service_account_patterns: String(x.service_account_patterns || '').split(',').map(s => s.trim()).filter(Boolean),
        sensitive_tags: String(x.sensitive_tags || '').split(',').map(s => s.trim()).filter(Boolean) };
      ['min_history_days', 'min_samples', 'baseline_weeks', 'z_threshold', 'suspicious_z', 'detect_window_hours', 'backfill_days']
        .forEach(k => { body[k] = Number(x[k]); });
      Object.keys(DETECTOR_LABEL).forEach(k => { body.detectors[k] = !!x['det_' + k]; });
      try { await call('PUT', '/ueba/settings', body); VEYRS.toast(VEYRS.t('Settings saved.'), 'ok'); } catch (ex) { fail(ex); }
    });
    const run = (btn, nightly) => { const b = el.querySelector(btn); if (b) b.addEventListener('click', async () => {
      b.disabled = true;
      try { const r = await call('POST', '/ueba/run' + (nightly ? '?nightly=true' : '')); VEYRS.toast(VEYRS.t('Done: {n} entities.', { n: fmtNum(r.entities) }), 'ok'); VEYRS.render(); }
      catch (ex) { fail(ex); } finally { b.disabled = false; }
    }); };
    run('#ust-run', false);
    run('#ust-night', true);
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */
  VEYRS.registerModule({
    key: 'ueba',
    nav: [
      { group: 'secops', groupLabel: VEYRS.t('Security operations'), groupIco: 'search',
        path: 'ueba', label: VEYRS.t('Behaviour analytics'), ico: 'users', perm: 'ueba:read',
        children: [
          { path: 'ueba', label: VEYRS.t('Entities'), def: true },
          { path: 'ueba-anomalies', label: VEYRS.t('Anomalies') },
          { path: 'ueba-suppressions', label: VEYRS.t('Known-good behaviour') },
        ] },
    ],
    configure: [{ path: 'ueba-settings', label: VEYRS.t('Behaviour analytics'), ico: 'users', perm: 'ueba:read',
      sec: 'Policies & automation', blurb: VEYRS.t('Baseline history, anomaly thresholds and detectors.') }],
    routes: {
      'ueba': entitiesPage,
      'ueba-entity': entityPage,
      'ueba-anomalies': anomaliesPage,
      'ueba-suppressions': suppressionsPage,
      'ueba-settings': settingsPage,
    },
  });
})();
