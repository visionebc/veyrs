/* VEYRS Console -- Business services module.
 *
 * Service list and service map (SVG, layered by dependency), a service page
 * with health, the correlation verdict and its evidence (security impact vs
 * infrastructure failure), KPIs, history, availability, components,
 * dependencies, security exposure, incidents and business impact; and the
 * metrics-source settings (the bearer token is write-only).
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') return;

  const esc = VEYRS.esc;
  const t = (s, v) => VEYRS.t(s, v);
  const enc = encodeURIComponent;
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || t('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const list = v => (Array.isArray(v) ? v : []);
  const splitList = s => String(s || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
  const SVGNS = 'http://www.w3.org/2000/svg';
  /* Enumerations shown to people, as literal t() calls so the catalog has them. */
  const ENUM = {
    critical: t('Critical'), high: t('High'), medium: t('Medium'), low: t('Low'),
    restricted: t('Restricted'), confidential: t('Confidential'), internal: t('Internal'), public: t('Public'),
    full: t('Full'), discover: t('Discover'), services: t('Services'), cloud: t('Cloud'),
    top: t('Top ports'), web: t('Web ports'), minimal: t('Minimal'),
    pending: t('Pending'), verified: t('Verified'), attested: t('Attested'), lapsed: t('Lapsed'), revoked: t('Revoked'),
    domain: t('Domain'), cidr: t('Network'), asn: t('Autonomous system'),
    infrastructure: t('Infrastructure'), availability: t('Availability'), security: t('Security'),
    internet: t('Internet'), dmz: t('DMZ'), restricted_zone: t('Restricted'), management: t('Management'), ot: t('Operational technology'),
    zone: t('Zone'), asset: t('Asset'), identity: t('Identity'), unknown: t('Unknown'),
  };
  const lbl = v => ENUM[v] || VEYRS.titleCase(v || '');
  let seq = 0;
  const uid = p => p + (++seq);

  const STATE_PILL = { ok: 'st-ok', warning: 'st-warn', critical: 'st-failed', unknown: 'st-neutral' };
  const STATE_LABEL = { ok: t('Healthy'), warning: t('Degraded'), critical: t('Critical'), unknown: t('Unknown') };
  const CLASS_LABEL = { healthy: t('Healthy'), infrastructure_failure: t('Infrastructure failure'), security_impact: t('Security impact'),
    under_attack: t('Under attack, no impact yet'), dependency_impact: t('Impacted by a dependency'), unknown: t('Not assessed') };
  const CLASS_PILL = { healthy: 'st-ok', infrastructure_failure: 'st-warn', security_impact: 'st-failed', under_attack: 'st-warn',
    dependency_impact: 'st-warn', unknown: 'st-neutral' };
  const statePill = s => `<span class="pill ${STATE_PILL[s] || 'st-neutral'}">${esc((STATE_LABEL[s] || STATE_LABEL.unknown))}</span>`;
  const classPill = c => `<span class="pill ${CLASS_PILL[c] || 'st-neutral'}">${esc((CLASS_LABEL[c] || CLASS_LABEL.unknown))}</span>`;
  const score = v => (v === null || v === undefined ? '—' : esc(Number(v).toFixed(0)));
  const pct = v => (v === null || v === undefined ? '—' : esc(Number(v).toFixed(2)) + '%');

  function collect(root) {
    const out = {};
    root.querySelectorAll('[name]').forEach(f => { out[f.name] = f.type === 'checkbox' ? f.checked : f.value; });
    return out;
  }
  async function formModal({ title, submitLabel, body, submit }) {
    const fid = uid('bsf');
    let live = {};
    const p = VEYRS.modal({ title, wide: true, dismiss: t('Cancel'), body: `<div id="${fid}">${body}</div>`,
      actions: [{ label: submitLabel, cls: 'btn-primary' }] });
    setTimeout(() => {
      const root = document.getElementById(fid);
      if (!root) return;
      const sync = () => { live = collect(root); };
      sync();
      root.addEventListener('input', sync);
      root.addEventListener('change', sync);
    }, 0);
    const r = await p;
    if (r === null || r === undefined) return null;
    try { return await submit(live); } catch (e) { fail(e); return null; }
  }
  const field = (label, input, hint) => `<label class="field"><span class="lbl">${esc(label)}</span>${input}${hint ? `<span class="hint">${esc(hint)}</span>` : ''}</label>`;
  const opts = (values, current, label) => values.map(v => `<option value="${v}"${v === current ? ' selected' : ''}>${esc(label ? label(v) : lbl(v))}</option>`).join('');

  function serviceForm(s) {
    const v = s || { criticality: 'medium', data_sensitivity: 'internal', currency: 'CHF' };
    return `<div class="form-grid">
      ${field(t('Name'), `<input name="name" value="${esc(v.name || '')}" required maxlength="200">`)}
      ${field(t('Criticality'), `<select name="criticality">${opts(['critical', 'high', 'medium', 'low'], v.criticality)}</select>`)}
      ${field(t('Data sensitivity'), `<select name="data_sensitivity">${opts(['restricted', 'confidential', 'internal', 'public'], v.data_sensitivity)}</select>`)}
      ${field(t('Owner'), `<input name="owner_label" value="${esc(v.owner_label || '')}" maxlength="200">`)}
      ${field(t('Revenue per hour'), `<input name="revenue_per_hour" type="number" min="0" value="${esc(v.revenue_per_hour ?? '')}">`)}
      ${field(t('Currency'), `<input name="currency" value="${esc(v.currency || 'CHF')}" maxlength="3">`)}
      ${field(t('Availability target (%)'), `<input name="availability_target" type="number" min="0" max="100" step="0.01" value="${esc(v.availability_target ?? '')}">`)}
      ${field(t('SLA tier'), `<input name="sla_tier" value="${esc(v.sla_tier || '')}" maxlength="40">`)}</div>
      ${field(t('Description'), `<textarea name="description" rows="2">${esc(v.description || '')}</textarea>`)}`;
  }
  const servicePayload = f => ({
    name: (f.name || '').trim(), criticality: f.criticality, data_sensitivity: f.data_sensitivity,
    owner_label: f.owner_label || null, revenue_per_hour: f.revenue_per_hour === '' ? null : Number(f.revenue_per_hour),
    currency: (f.currency || 'CHF').toUpperCase(), availability_target: f.availability_target === '' ? null : Number(f.availability_target),
    sla_tier: f.sla_tier || null, description: f.description || null,
  });

  /* ── Service map (layered by dependency depth) ────────────────────────── */

  function drawMap(host, data) {
    const nodes = list(data.nodes), edges = list(data.edges);
    if (!nodes.length) { host.innerHTML = ''; return; }
    const deps = new Map(nodes.map(n => [n.id, []]));
    edges.forEach(e => { if (deps.has(e.src)) deps.get(e.src).push(e.dst); });
    const level = new Map();
    const depth = (id, seen) => {
      if (level.has(id)) return level.get(id);
      if (seen.has(id)) return 0;
      seen.add(id);
      const d = Math.max(-1, ...deps.get(id).filter(x => deps.has(x)).map(x => depth(x, seen))) + 1;
      level.set(id, d);
      return d;
    };
    nodes.forEach(n => depth(n.id, new Set()));
    const cols = [];
    nodes.forEach(n => { const d = level.get(n.id); (cols[d] = cols[d] || []).push(n); });
    const W = 230, H = 70, pos = new Map();
    const tallest = Math.max(1, ...cols.filter(Boolean).map(c => c.length));
    cols.forEach((col, ci) => (col || []).forEach((n, i) => pos.set(n.id, { x: 100 + ci * W, y: 46 + (tallest - col.length) * H / 2 + i * H })));
    const width = 200 + (cols.length - 1) * W, height = 92 + (tallest - 1) * H;
    const svg = document.createElementNS(SVGNS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${Math.max(width, 480)} ${Math.max(height, 140)}`);
    svg.setAttribute('class', 'bs-map');
    svg.setAttribute('role', 'group');
    svg.setAttribute('aria-label', t('Service map: {n} services', { n: nodes.length }));
    const mk = (tag, attrs, cls) => { const el = document.createElementNS(SVGNS, tag); Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, String(v))); if (cls) el.setAttribute('class', cls); return el; };
    edges.forEach(e => {
      const a = pos.get(e.src), b = pos.get(e.dst);
      if (!a || !b) return;
      // A depends on B: B is drawn to the left (deeper), the arrow points at what is needed.
      svg.appendChild(mk('path', { d: `M${a.x - 70},${a.y} C${(a.x + b.x) / 2},${a.y} ${(a.x + b.x) / 2},${b.y} ${b.x + 70},${b.y}` },
        `bs-dep${e.kind === 'soft' ? ' bs-soft' : ''}`));
    });
    nodes.forEach(n => {
      const p = pos.get(n.id);
      const g = mk('g', { transform: `translate(${p.x},${p.y})`, tabindex: 0, role: 'link', 'data-id': n.id,
        'aria-label': `${n.name}: ${(STATE_LABEL[n.state] || STATE_LABEL.unknown)}` }, `bs-node bs-${STATE_PILL[n.state] ? n.state : 'unknown'}`);
      g.appendChild(mk('rect', { x: -70, y: -22, width: 140, height: 44, rx: 5 }, 'bs-box'));
      const name = mk('text', { y: -3, 'text-anchor': 'middle' }, 'bs-name');
      name.textContent = n.name.length > 22 ? n.name.slice(0, 21) + '…' : n.name;
      const sub = mk('text', { y: 13, 'text-anchor': 'middle' }, 'bs-sub');
      sub.textContent = `${(STATE_LABEL[n.state] || STATE_LABEL.unknown)}${n.score === null || n.score === undefined ? '' : ' · ' + Math.round(n.score)}`;
      g.appendChild(name);
      g.appendChild(sub);
      svg.appendChild(g);
    });
    host.innerHTML = '';
    host.appendChild(svg);
    const go = ev => { const g = ev.target.closest('[data-id]'); if (g) VEYRS.navigate(`#/bizservices-detail/${g.dataset.id}`); };
    svg.addEventListener('click', go);
    svg.addEventListener('keydown', ev => { if (ev.key === 'Enter') go(ev); });
  }

  async function listPage(el) {
    const write = can('bizservice:write');
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('Business services'))}</h1>
        <p>${esc(t('Health of what the business runs on, from its KPIs, with the security context needed to tell an attack from a failure.'))}</p></div>
        <div class="page-actions">${write ? `<button type="button" class="btn btn-primary" id="bs-add">${esc(t('Add service'))}</button>` : ''}
          <a class="btn" href="#/bizservices-config">${esc(t('Metrics source'))}</a></div></div>
      <section class="card"><h2>${esc(t('Service map'))}</h2><div id="bs-map" class="bs-map-wrap">${loading()}</div></section>
      <section class="card mt-4"><h2>${esc(t('Services'))}</h2><div id="bs-list">${loading()}</div></section>`;
    async function load() {
      const [d, m] = await Promise.all([VEYRS.api('/business-services'), VEYRS.api('/business-services/map')]);
      const items = list(d.items);
      drawMap(el.querySelector('#bs-map'), m);
      if (!list(m.nodes).length) el.querySelector('#bs-map').innerHTML = empty(t('No business service yet'), t('Add the services the organization sells or depends on.'));
      el.querySelector('#bs-list').innerHTML = items.length ? `<div class="table-wrap"><table>
        <thead><tr><th scope="col">${esc(t('Service'))}</th><th scope="col">${esc(t('Criticality'))}</th><th scope="col">${esc(t('Health'))}</th>
          <th scope="col" class="num">${esc(t('Score'))}</th><th scope="col">${esc(t('Assessment'))}</th><th scope="col">${esc(t('Last evaluated'))}</th></tr></thead>
        <tbody>${items.map(s => `<tr><td><a href="#/bizservices-detail/${esc(s.id)}" data-no-i18n>${esc(s.name)}</a>${s.owner_label ? `<div class="small muted">${esc(s.owner_label)}</div>` : ''}</td>
          <td>${VEYRS.critPill(s.criticality)}</td><td>${statePill(s.health ? s.health.state : 'unknown')}</td>
          <td class="num">${score(s.health && s.health.score)}</td><td>${classPill(s.health ? s.health.classification : 'unknown')}</td>
          <td>${fmtDate(s.health && s.health.ts)}</td></tr>`).join('')}</tbody></table></div>` : '';
    }
    const add = el.querySelector('#bs-add');
    if (add) add.addEventListener('click', async () => {
      const r = await formModal({ title: t('Add service'), submitLabel: t('Add service'), body: serviceForm(null),
        submit: f => call('POST', '/business-services', servicePayload(f)) });
      if (r) VEYRS.navigate(`#/bizservices-detail/${r.id}`);
    });
    try { await load(); } catch (e) { fail(e); }
  }

  /* ── Service page ─────────────────────────────────────────────────────── */

  function historyChart(items) {
    const pts = list(items).filter(h => h.score !== null && h.score !== undefined);
    if (pts.length < 2) return `<p class="small muted">${esc(t('Not enough history for a chart yet.'))}</p>`;
    const W = 600, H = 120, t0 = new Date(pts[0].ts).getTime(), t1 = new Date(pts[pts.length - 1].ts).getTime() || t0 + 1;
    const x = ts => 30 + (W - 40) * ((new Date(ts).getTime() - t0) / Math.max(1, t1 - t0));
    const y = v => 10 + (H - 30) * (1 - v / 100);
    const d = pts.map((p, i) => `${i ? 'L' : 'M'}${x(p.ts).toFixed(1)},${y(p.score).toFixed(1)}`).join(' ');
    const dots = pts.map(p => `<circle class="bs-dot bs-${STATE_PILL[p.state] ? p.state : 'unknown'}" cx="${x(p.ts).toFixed(1)}" cy="${y(p.score).toFixed(1)}" r="3"><title>${esc(fmtDate(p.ts))}: ${esc(Math.round(p.score))} · ${esc((CLASS_LABEL[p.classification] || ''))}</title></circle>`).join('');
    return `<svg class="bs-chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(t('Health score over time'))}">
      <line class="bs-axis" x1="30" y1="${y(0)}" x2="${W - 10}" y2="${y(0)}"></line><line class="bs-grid" x1="30" y1="${y(50)}" x2="${W - 10}" y2="${y(50)}"></line>
      <text class="bs-tick" x="2" y="${y(100) + 4}">100</text><text class="bs-tick" x="8" y="${y(50) + 4}">50</text>
      <path class="bs-line" d="${d}"></path>${dots}</svg>`;
  }

  function evidenceList(items, names) {
    if (!list(items).length) return `<p class="small muted">${esc(t('No evidence: every KPI is within range and no attack signal is present.'))}</p>`;
    return `<ul class="bs-evidence">${items.map(e => {
      if (e.type === 'kpi') return `<li><span class="pill ${STATE_PILL[e.state] || 'st-neutral'}">${esc(t('KPI'))}</span> <strong>${esc(e.name)}</strong> = ${esc(e.value ?? '—')}
        <span class="small muted">(${esc(e.category)}; ${esc(t('warning {w}, critical {c}, bad when {d}', { w: e.warning, c: e.critical, d: e.direction === 'below' ? t('below') : t('above') }))})</span></li>`;
      if (e.type === 'rba') return `<li><span class="pill st-failed">${esc(t('Entity risk'))}</span> <span class="mono">${esc(e.entity_type)}:${esc(e.entity)}</span> ${esc(t('score {s} over threshold {th}', { s: e.score, th: e.threshold }))}</li>`;
      if (e.type === 'incident') return `<li><span class="pill st-failed">${esc(t('Incident'))}</span> ${esc(e.title || e.id)} <span class="small muted">${esc(e.severity || '')} ${esc(e.status || '')}</span></li>`;
      if (e.type === 'dependency') return `<li><span class="pill ${STATE_PILL[e.state] || 'st-neutral'}">${esc(t('Dependency'))}</span> <a href="#/bizservices-detail/${esc(e.service_id)}">${esc((names || {})[e.service_id] || e.service_id)}</a> (${esc(e.kind)})</li>`;
      return `<li class="small">${esc(JSON.stringify(e))}</li>`;
    }).join('')}</ul>`;
  }

  function kpiForm(k) {
    const v = k || { source: 'prometheus', category: 'infrastructure', direction: 'above', weight: 1, window_minutes: 15, interval_seconds: 300, enabled: true };
    return `<div class="form-grid">
      ${field(t('Name'), `<input name="name" value="${esc(v.name || '')}" required maxlength="120">`)}
      ${k ? '' : field(t('Source'), `<select name="source"><option value="prometheus">${esc(t('Prometheus / VictoriaMetrics'))}</option><option value="vql">${esc(t('Security events (VQL)'))}</option></select>`)}
      ${field(t('Category'), `<select name="category">${opts(['infrastructure', 'availability', 'security'], v.category)}</select>`)}
      ${field(t('Bad when the value is'), `<select name="direction"><option value="above"${v.direction === 'above' ? ' selected' : ''}>${esc(t('above the thresholds'))}</option><option value="below"${v.direction === 'below' ? ' selected' : ''}>${esc(t('below the thresholds'))}</option></select>`)}
      ${field(t('Warning'), `<input name="warning" type="number" step="any" value="${esc(v.warning ?? '')}" required>`)}
      ${field(t('Critical'), `<input name="critical" type="number" step="any" value="${esc(v.critical ?? '')}" required>`)}
      ${field(t('Weight'), `<input name="weight" type="number" min="0" max="100" step="0.1" value="${esc(v.weight)}">`)}
      ${field(t('Unit'), `<input name="unit" value="${esc(v.unit || '')}" maxlength="20">`)}
      ${field(t('Window (minutes, VQL)'), `<input name="window_minutes" type="number" min="1" max="1440" value="${esc(v.window_minutes)}">`)}
      ${field(t('Every (seconds)'), `<input name="interval_seconds" type="number" min="60" max="86400" value="${esc(v.interval_seconds)}">`)}</div>
      ${field(t('Query'), `<textarea name="query" class="mono" rows="3" required placeholder='sum(rate(http_requests_total{status=~"5.."}[5m]))'>${esc(v.query || '')}</textarea>`,
        t('Prometheus: an instant query returning one number. VQL: a query whose first result row starts with a number, e.g. "sql injection" | stats count() as n.'))}
      <label class="opt"><input type="checkbox" name="enabled"${v.enabled ? ' checked' : ''}> ${esc(t('Enabled'))}</label>`;
  }
  const kpiPayload = (f, create) => {
    const out = { name: (f.name || '').trim(), category: f.category, direction: f.direction, warning: Number(f.warning),
      critical: Number(f.critical), weight: Number(f.weight || 1), unit: f.unit || null, window_minutes: Number(f.window_minutes || 15),
      interval_seconds: Number(f.interval_seconds || 300), query: f.query, enabled: !!f.enabled };
    if (create) out.source = f.source || 'prometheus';
    return out;
  };

  async function detailPage(el, parts) {
    const id = parts && parts[0];
    if (!id) return VEYRS.navigate('#/bizservices');
    el.innerHTML = loading();
    let s, hist;
    try {
      [s, hist] = await Promise.all([VEYRS.api(`/business-services/${enc(id)}`), VEYRS.api(`/business-services/${enc(id)}/health?days=30`)]);
    } catch (e) { el.innerHTML = ''; return fail(e); }
    const write = can('bizservice:write'), del = can('bizservice:delete');
    const h = s.health || {};
    const x = s.exposure || {}, bi = s.business_impact || {}, av = s.availability || {};
    el.innerHTML = `<div id="bs-detail">
      <div class="crumbs"><a href="#/bizservices">${esc(t('Business services'))}</a></div>
      <div class="page-head"><div><h1 data-no-i18n>${esc(s.name)}</h1>
        <p>${VEYRS.critPill(s.criticality)} · ${esc(t('data {d}', { d: s.data_sensitivity }))}${s.owner_label ? ' · ' + esc(s.owner_label) : ''}</p></div>
        <div class="page-actions">${write ? `<button type="button" class="btn btn-primary" data-act="evaluate">${esc(t('Evaluate now'))}</button>
          <button type="button" class="btn" data-act="edit">${esc(t('Edit'))}</button>` : ''}${del ? `<button type="button" class="btn btn-danger" data-act="delete">${esc(t('Delete'))}</button>` : ''}</div></div>
      <div class="kpis">
        ${VEYRS.kpi({ label: esc(t('Health')), value: statePill(h.state || 'unknown'), hint: h.ts ? esc(t('evaluated {when}', { when: fmtDate(h.ts) })) : esc(t('never evaluated')) })}
        ${VEYRS.kpi({ label: esc(t('Health score')), value: score(h.score) })}
        ${VEYRS.kpi({ label: esc(t('Availability 24 h')), value: pct(av['24h']), hint: esc(t('7 days {a} · 30 days {b}', { a: av['7d'] ?? '—', b: av['30d'] ?? '—' })) })}
        ${VEYRS.kpi({ label: esc(t('Critical and high findings')), value: VEYRS.fmtNum((bi.security_exposure || {}).critical_high_findings || 0), hint: esc(t('{n} known exploited', { n: x.kev || 0 })) })}
        ${VEYRS.kpi({ label: esc(t('Revenue at risk per hour')), value: bi.revenue_at_risk_per_hour ? esc(VEYRS.fmtNum(bi.revenue_at_risk_per_hour) + ' ' + (bi.currency || '')) : '—' })}
      </div>
      <section class="card mt-4 bs-verdict"><div class="row-between"><h2>${esc(t('Assessment'))}</h2>${classPill(h.classification || 'unknown')}</div>
        <p>${esc(h.reasoning || t('Not evaluated yet.'))}</p>${evidenceList(h.evidence, Object.fromEntries(list(s.depends_on).map(d => [d.id, d.name])))}</section>
      <section class="card mt-4"><h2>${esc(t('Health score over time'))}</h2>${historyChart(hist.items)}</section>
      <section class="card mt-4"><div class="row-between"><h2>${esc(t('KPIs'))}</h2>${write ? `<button type="button" class="btn btn-sm btn-primary" data-act="kpi-add">${esc(t('Add KPI'))}</button>` : ''}</div>
        ${list(s.kpis).length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('KPI'))}</th><th scope="col">${esc(t('Source'))}</th><th scope="col">${esc(t('Category'))}</th>
          <th scope="col" class="num">${esc(t('Value'))}</th><th scope="col">${esc(t('State'))}</th><th scope="col">${esc(t('Thresholds'))}</th><th scope="col"><span class="sr-only">${esc(t('Actions'))}</span></th></tr></thead>
          <tbody>${s.kpis.map(k => `<tr><td><strong>${esc(k.name)}</strong><div class="small muted mono">${esc(k.query.slice(0, 90))}</div>${k.last_error ? `<div class="small bs-err">${esc(k.last_error)}</div>` : ''}</td>
            <td>${esc(k.source)}</td><td>${esc(lbl(k.category))}</td><td class="num">${esc(k.last_value ?? '—')} ${esc(k.unit || '')}</td><td>${statePill(k.last_state)}</td>
            <td class="small">${esc(t('warning {w}, critical {c}, bad when {d}', { w: k.warning, c: k.critical, d: k.direction === 'below' ? t('below') : t('above') }))}</td>
            <td class="nowrap">${write ? `<button type="button" class="btn btn-sm" data-kpi-test="${esc(k.id)}">${esc(t('Test'))}</button> <button type="button" class="btn btn-sm" data-kpi-edit="${esc(k.id)}">${esc(t('Edit'))}</button>` : ''}
              ${del ? `<button type="button" class="btn btn-sm btn-danger" data-kpi-del="${esc(k.id)}">${esc(t('Delete'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
          : empty(t('No KPI yet'), t('Add a 5xx rate, a p95 latency, an availability probe or a WAF attack rate.'))}</section>
      <div class="bs-cards mt-4">
        <section class="card"><div class="row-between"><h2>${esc(t('Components'))}</h2>${write ? `<button type="button" class="btn btn-sm" data-act="comp-add">${esc(t('Add asset'))}</button>` : ''}</div>
          ${list(s.components).length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Asset'))}</th><th scope="col">${esc(t('Role'))}</th><th scope="col"><span class="sr-only">${esc(t('Actions'))}</span></th></tr></thead>
            <tbody>${s.components.map(c => `<tr><td><a href="#/assets/${esc(c.asset_id)}" data-no-i18n>${esc(c.name)}</a><div class="small muted mono">${esc(c.fqdn || c.hostname || '')}</div></td>
              <td>${c.role === 'critical' ? `<span class="pill st-warn">${esc(t('Critical component'))}</span>` : `<span class="pill st-neutral">${esc(t('Supporting'))}</span>`}${c.linked !== 'component' ? `<div class="small muted">${esc(t('from the asset record'))}</div>` : ''}</td>
              <td>${write && c.linked === 'component' ? `<button type="button" class="btn btn-sm btn-danger" data-comp-del="${esc(c.asset_id)}">${esc(t('Remove'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
            : `<p class="small muted">${esc(t('No component yet.'))}</p>`}</section>
        <section class="card"><div class="row-between"><h2>${esc(t('Dependencies'))}</h2>${write ? `<button type="button" class="btn btn-sm" data-act="dep-add">${esc(t('Add dependency'))}</button>` : ''}</div>
          <p class="small muted">${esc(t('Depends on'))}</p>
          ${list(s.depends_on).length ? `<ul class="bs-list">${s.depends_on.map(d => `<li><a href="#/bizservices-detail/${esc(d.id)}" data-no-i18n>${esc(d.name || d.id)}</a> <span class="small muted">${esc(t(d.kind === 'hard' ? 'hard' : 'soft'))}</span>
            ${write ? `<button type="button" class="link-btn" data-dep-del="${esc(d.id)}">${esc(t('Remove'))}</button>` : ''}</li>`).join('')}</ul>` : `<p class="small muted">${esc(t('Nothing.'))}</p>`}
          <p class="small muted">${esc(t('Used by'))}</p>
          ${list(s.dependents).length ? `<ul class="bs-list">${s.dependents.map(d => `<li><a href="#/bizservices-detail/${esc(d.id)}" data-no-i18n>${esc(d.name || d.id)}</a></li>`).join('')}</ul>` : `<p class="small muted">${esc(t('Nothing.'))}</p>`}</section>
        <section class="card"><h2>${esc(t('Security exposure'))}</h2>
          <dl class="bs-dl"><dt>${esc(t('Open findings'))}</dt><dd>${esc(Object.entries(x.findings || {}).map(([k, v]) => `${k}: ${v}`).join(', ') || t('none'))}</dd>
          <dt>${esc(t('Internet-exposed components (EASM)'))}</dt><dd>${esc(list(x.internet_exposed).map(e => list(e.hosts).join(', ')).join('; ') || t('none'))}</dd>
          <dt>${esc(t('Potential attack paths through components'))}</dt><dd>${x.attack_paths ? esc(t('{n} path(s), highest score {s}', { n: x.attack_paths.paths, s: x.attack_paths.max_score })) : esc(t('module off'))}</dd></dl></section>
        <section class="card"><h2>${esc(t('Incidents and entity risk'))}</h2>${evidenceList(list(s.incidents).concat(list(s.entity_risk)))}</section>
      </div></div>`;
    const reload = () => detailPage(el, parts);
    // Delegated on this render's own root: `el` is the console view and outlives the page.
    el.querySelector('#bs-detail').addEventListener('click', async e => {
      const b = e.target.closest('button');
      if (!b) return;
      try {
        const act = b.dataset.act;
        if (act === 'evaluate') { await call('POST', `/business-services/${enc(s.id)}/evaluate`); VEYRS.toast(t('Health recorded.'), 'ok'); return reload(); }
        if (act === 'edit') {
          const r = await formModal({ title: t('Edit service'), submitLabel: t('Save'), body: serviceForm(s), submit: f => call('PATCH', `/business-services/${enc(s.id)}`, servicePayload(f)) });
          if (r) reload();
        } else if (act === 'delete') {
          const ok = await VEYRS.modal({ title: t('Delete {name}?', { name: s.name }), body: `<p>${esc(t('Its assets keep existing and are unlinked; KPIs and health history are removed.'))}</p>`, dismiss: t('Cancel'), actions: [{ label: t('Delete'), cls: 'btn-danger' }] });
          if (ok === null || ok === undefined) return;
          await call('DELETE', `/business-services/${enc(s.id)}`);
          VEYRS.navigate('#/bizservices');
        } else if (act === 'kpi-add' || b.dataset.kpiEdit) {
          const k = list(s.kpis).find(x => x.id === b.dataset.kpiEdit) || null;
          const r = await formModal({ title: k ? t('Edit KPI') : t('Add KPI'), submitLabel: t('Save'), body: kpiForm(k),
            submit: f => (k ? call('PATCH', `/business-services/kpis/${enc(k.id)}`, kpiPayload(f, false)) : call('POST', `/business-services/${enc(s.id)}/kpis`, kpiPayload(f, true))) });
          if (r) reload();
        } else if (b.dataset.kpiTest) {
          const r = await call('POST', `/business-services/kpis/${enc(b.dataset.kpiTest)}/test`);
          VEYRS.toast(r.error ? t('Query failed: {e}', { e: r.error }) : t('Value {v} ({s})', { v: r.value, s: (STATE_LABEL[r.state] || r.state) }), r.error ? 'err' : 'ok');
        } else if (b.dataset.kpiDel) {
          await call('DELETE', `/business-services/kpis/${enc(b.dataset.kpiDel)}`);
          reload();
        } else if (act === 'comp-add') {
          const r = await formModal({ title: t('Add asset'), submitLabel: t('Add'),
            body: `${field(t('Asset id'), `<input name="asset_id" class="mono" required placeholder="00000000-0000-0000-0000-000000000000">`)}
              ${field(t('Role'), `<select name="role"><option value="critical">${esc(t('Critical component'))}</option><option value="supporting">${esc(t('Supporting'))}</option></select>`)}`,
            submit: f => call('POST', `/business-services/${enc(s.id)}/components`, { asset_id: (f.asset_id || '').trim(), role: f.role }) });
          if (r) reload();
        } else if (b.dataset.compDel) {
          await call('DELETE', `/business-services/${enc(s.id)}/components/${enc(b.dataset.compDel)}`);
          reload();
        } else if (act === 'dep-add') {
          const all = list((await VEYRS.api('/business-services')).items).filter(x => x.id !== s.id);
          if (!all.length) { VEYRS.toast(t('No other service to depend on.'), 'err'); return; }
          const r = await formModal({ title: t('Add dependency'), submitLabel: t('Add'),
            body: `${field(t('Depends on'), `<select name="depends_on_id">${all.map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join('')}</select>`)}
              ${field(t('Kind'), `<select name="kind"><option value="hard">${esc(t('hard: down when it is down'))}</option><option value="soft">${esc(t('soft: degraded when it is down'))}</option></select>`)}`,
            submit: f => call('POST', `/business-services/${enc(s.id)}/dependencies`, { depends_on_id: f.depends_on_id, kind: f.kind }) });
          if (r) reload();
        } else if (b.dataset.depDel) {
          await call('DELETE', `/business-services/${enc(s.id)}/dependencies/${enc(b.dataset.depDel)}`);
          reload();
        }
      } catch (err) { fail(err); }
    });
  }

  /* ── Settings ─────────────────────────────────────────────────────────── */

  async function configPage(el) {
    const admin = can('bizservice:admin');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Business service metrics'))}</h1>
      <p>${esc(t('The Prometheus or VictoriaMetrics endpoint KPI queries run against, through the trust store and the outbound guard. The bearer token is stored encrypted and never shown again.'))}</p></div></div>
      <section class="card" id="bs-settings">${loading()}</section>`;
    const host = el.querySelector('#bs-settings');
    async function load() {
      const st = await VEYRS.api('/business-services/settings');
      host.innerHTML = `<form id="bs-st"><div class="form-grid">
          ${field(t('Metrics URL'), `<input name="metrics_url" class="mono" value="${esc(st.metrics_url || '')}" placeholder="https://metrics.example.com">`)}
          ${field(t('Bearer token'), `<input name="metrics_token" type="password" autocomplete="new-password" placeholder="${esc(st.metrics_token_set ? t('set: leave empty to keep') : t('not set'))}">`)}
          ${field(t('Timeout (seconds)'), `<input name="metrics_timeout" type="number" min="1" max="60" value="${esc(st.metrics_timeout)}">`)}
          ${field(t('Degraded below score'), `<input name="warning_below" type="number" min="0" max="100" value="${esc(st.warning_below)}">`)}
          ${field(t('Critical below score'), `<input name="critical_below" type="number" min="0" max="100" value="${esc(st.critical_below)}">`)}
          ${field(t('Keep history (days)'), `<input name="retention_days" type="number" min="7" max="3650" value="${esc(st.retention_days)}">`)}
        </div>
        <div class="checkgroup"><label class="opt"><input type="checkbox" name="metrics_verify_tls"${st.metrics_verify_tls ? ' checked' : ''}> ${esc(t('Verify TLS (trust store)'))}</label>
          ${st.metrics_token_set ? `<label class="opt"><input type="checkbox" name="clear_metrics_token"> ${esc(t('Remove the stored token'))}</label>` : ''}</div>
        ${admin ? `<div class="form-actions"><button type="submit" class="btn btn-primary">${esc(t('Save'))}</button></div>` : ''}</form>`;
      const form = host.querySelector('#bs-st');
      if (!admin) form.querySelectorAll('input').forEach(i => { i.disabled = true; });
      form.addEventListener('submit', ev => {
        ev.preventDefault();
        const f = collect(form);
        const body = { metrics_url: (f.metrics_url || '').trim() || null, metrics_verify_tls: !!f.metrics_verify_tls,
          metrics_timeout: Number(f.metrics_timeout), warning_below: Number(f.warning_below), critical_below: Number(f.critical_below),
          retention_days: Number(f.retention_days), clear_metrics_token: !!f.clear_metrics_token };
        if (f.metrics_token) body.metrics_token = f.metrics_token;
        call('PUT', '/business-services/settings', body).then(() => { VEYRS.toast(t('Settings saved.'), 'ok'); load().catch(fail); }).catch(fail);
      });
    }
    try { await load(); } catch (e) { fail(e); }
  }

  VEYRS.registerModule({
    key: 'bizservices',
    nav: [{ group: 'exposure', groupLabel: t('Exposure management'), groupIco: 'exposure', path: 'bizservices',
      label: t('Business services'), ico: 'services', perm: 'bizservice:read' }],
    configure: [{ path: 'bizservices-config', label: t('Business service metrics'), ico: 'services', perm: 'bizservice:read',
      sec: 'Exposure management', blurb: t('Prometheus / VictoriaMetrics source and health thresholds.') }],
    icons: { services: '<rect x="3" y="4" width="7" height="6" rx="1"/><rect x="14" y="4" width="7" height="6" rx="1"/><rect x="8.5" y="14" width="7" height="6" rx="1"/><path d="M6.5 10v2h11v-2M12 12v2"/>' },
    routes: { 'bizservices': listPage, 'bizservices-detail': detailPage, 'bizservices-config': configPage },
  });
})();
