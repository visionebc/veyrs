/* VEYRS Console -- XDR module (cross-domain detection and correlation).
 *
 * Overview of signals by domain, detections and attack chains; a chain's
 * ordered timeline with the related vulnerabilities; a unified timeline per
 * entity across identity, endpoint, network and cloud; vendor connectors and
 * their health; correlation settings. Credentials are write-only.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('xdr module: the console core (window.VEYRS) is not loaded');
    return;
  }
  const tr = (s, v) => VEYRS.t(s, v);
  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const fmtNum = n => (n === null || n === undefined ? '—' : Number(n).toLocaleString());
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || tr('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const qp = (params, k) => (params && typeof params.get === 'function' ? params.get(k) : null);
  const DOMAINS = ['identity', 'endpoint', 'network', 'cloud', 'other'];
  const domainLabel = d => ({ identity: tr('Identity'), endpoint: tr('Endpoint'), network: tr('Network'), cloud: tr('Cloud'), other: tr('Other') }[d] || d);
  const domainPill = d => `<span class="pill xdr-d xdr-${esc(DOMAINS.includes(d) ? d : 'other')}">${esc(domainLabel(d))}</span>`;
  const sevBand = n => (n >= 90 ? 'critical' : n >= 70 ? 'high' : n >= 40 ? 'medium' : n >= 10 ? 'low' : 'informational');
  const sevCell = n => `${VEYRS.sevPill(sevBand(Number(n) || 0))} <span class="small muted">${esc(fmtNum(n))}</span>`;
  const HEALTH = { ok: 'st-ok', error: 'st-failed', rate_limited: 'st-warn', not_configured: 'st-neutral', never: 'st-neutral' };
  const healthLabel = s => ({ ok: tr('OK'), error: tr('Error'), rate_limited: tr('Rate limited'), not_configured: tr('Not configured'), never: tr('Never pulled') }[s] || s);
  const healthPill = s => `<span class="pill ${HEALTH[s] || 'st-neutral'}">${esc(healthLabel(s))}</span>`;
  const entityLink = e => { const [t, ...v] = String(e).split(':'); const val = v.join(':'); return `<a class="chip" href="#/xdr-timeline/${enc(t)}/${enc(val)}">${esc(t)}: ${esc(val)}</a>`; };
  const ruleLabel = r => ({
    suspicious_process: tr('Suspicious process'), lateral_movement: tr('Lateral movement'), privilege_escalation: tr('Privilege escalation'),
    suspicious_authentication: tr('Suspicious authentication'), abnormal_connection: tr('Abnormal connection'),
    endpoint_compromise: tr('Endpoint compromise'), cloud_anomaly: tr('Cloud anomaly'),
  }[r] || r);
  const head = (title, blurb, actions) => `<div class="page-head"><div><h1>${esc(title)}</h1><p>${esc(blurb)}</p></div>${actions ? `<div class="page-actions">${actions}</div>` : ''}</div>`;
  const chainPath = domains => `<div class="xdr-path">${(domains || []).map((d, i) => `${i ? '<span class="chain-arrow" aria-hidden="true">→</span>' : ''}${domainPill(d)}`).join('')}</div>`;

  /* ══ Overview ═════════════════════════════════════════════════════════ */
  async function overviewPage(el, _parts, params) {
    const hours = [24, 72, 168].includes(Number(qp(params, 'hours'))) ? Number(qp(params, 'hours')) : 24;
    const o = await VEYRS.api(`/xdr/overview?hours=${hours}`);
    const detTotal = Object.values(o.detections_by_rule || {}).reduce((a, b) => a + b, 0);
    el.innerHTML = head(tr('XDR'), tr('Signals from every security domain joined by entity: who did what on which host, across identity, endpoint, network and cloud.'),
      `<div class="seg seg-sm m-0" role="group" aria-label="${esc(tr('Time range'))}">${[[24, tr('24 hours')], [72, tr('3 days')], [168, tr('7 days')]].map(([h, l]) =>
        `<button type="button" data-h="${h}" class="${h === hours ? 'active' : ''}" aria-pressed="${h === hours}">${esc(l)}</button>`).join('')}</div>
       ${can('xdr:write') ? `<button type="button" class="btn" id="xdr-run">${esc(tr('Correlate now'))}</button>` : ''}`)
      + `<div class="kpis">
          ${VEYRS.kpi({ label: esc(tr('Signals')), value: fmtNum(o.signals), hint: esc(tr('notable events kept for correlation')) })}
          ${VEYRS.kpi({ label: esc(tr('Detections')), value: fmtNum(detTotal), tone: detTotal ? 'warn' : '' })}
          ${VEYRS.kpi({ label: esc(tr('Attack chains')), value: fmtNum((o.chains || []).length), tone: (o.chains || []).length ? 'crit' : '' })}
          ${VEYRS.kpi({ label: esc(tr('Connectors')), value: fmtNum((o.connectors || []).length), hint: esc(tr('{n} healthy', { n: (o.connectors || []).filter(c => c.status === 'ok').length })) })}</div>
        <div class="dash">
          <section class="card span-6"><h2>${esc(tr('Signals by domain'))}</h2>${VEYRS.bars(Object.fromEntries(DOMAINS.filter(d => (o.signals_by_domain || {})[d]).map(d => [domainLabel(d), o.signals_by_domain[d]])))}</section>
          <section class="card span-6"><h2><a href="#/xdr-detections">${esc(tr('Detections by rule'))}</a></h2>${VEYRS.rankedBars(Object.entries(o.detections_by_rule || {}).map(([k, v]) => ({ k, v })), {
            label: r => `<a href="#/xdr-detections?rule=${enc(r.k)}">${esc(ruleLabel(r.k))}</a>`, value: r => r.v, empty: tr('No detection in this window.') })}</section>
          <section class="card span-12 flush"><h2>${esc(tr('Attack chains'))}</h2>${chainsTable(o.chains || [])}</section>
          <section class="card span-12 flush"><h2>${esc(tr('Connector health'))}</h2>${VEYRS.table([
            { label: tr('Connector'), data: true, cell: r => esc(r.name) }, { label: tr('Vendor'), cell: r => esc(r.kind) },
            { label: tr('Status'), cell: r => healthPill(r.status) }, { label: tr('Last pull'), cell: r => fmtDate(r.last_pull_at) },
            { label: tr('Last success'), cell: r => fmtDate(r.last_success_at) }, { label: tr('Pulled'), num: true, cell: r => fmtNum(r.pulled_total) },
            { label: tr('Error'), cell: r => r.last_error ? `<span class="small xdr-err">${esc(r.last_error)}</span>` : '' },
          ], o.connectors || [], { emptyTitle: tr('No connector configured'), emptyHint: tr('Vendor alerts can also arrive through the event intake.') })}</section></div>`;
    el.querySelectorAll('[data-h]').forEach(b => b.addEventListener('click', () => { location.hash = '#/xdr?hours=' + b.dataset.h; }));
    const run = el.querySelector('#xdr-run');
    if (run) run.addEventListener('click', async () => {
      run.disabled = true;
      try { const r = await call('POST', '/xdr/correlate'); VEYRS.toast(tr('{d} detections, {c} chains from {s} signals.', { d: r.detections, c: r.chains, s: r.signals }), 'ok'); overviewPage(el, _parts, params).catch(fail); }
      catch (e) { fail(e); run.disabled = false; }
    });
  }
  const chainsTable = rows => VEYRS.table([
    { label: tr('Entity'), data: true, cell: r => `<a href="#/xdr-chain/${enc(r.id)}">${esc(r.entity_type)}: ${esc(r.entity_value)}</a>` },
    { label: tr('Domains'), cell: r => chainPath(r.domains) },
    { label: tr('Steps'), num: true, cell: r => fmtNum(r.steps) },
    { label: tr('Score'), cell: r => sevCell(r.score) },
    { label: tr('Vulnerable hosts'), num: true, cell: r => fmtNum(r.vulnerable_hosts) },
    { label: tr('Last seen'), cell: r => fmtDate(r.last_seen) },
    { label: tr('Status'), cell: r => `<span class="pill ${r.status === 'open' ? 'st-warn' : 'st-neutral'}">${esc(r.status)}</span>` },
  ], rows, { emptyTitle: tr('No cross-domain chain'), emptyHint: tr('A chain needs signals from at least two domains that share a user, host or address.') });

  /* ══ Chain ════════════════════════════════════════════════════════════ */
  async function chainPage(el, parts) {
    const c = await VEYRS.api(`/xdr/chains/${enc(parts[0])}`);
    el.innerHTML = head(tr('Attack chain: {e}', { e: `${c.entity_type} ${c.entity_value}` }),
      tr('{n} steps from {a} to {b}', { n: c.steps, a: fmtDate(c.first_seen), b: fmtDate(c.last_seen) }),
      `<a class="btn" href="#/xdr">${esc(tr('XDR overview'))}</a>
       ${can('xdr:write') ? `<button type="button" class="btn" id="xdr-st" data-to="${c.status === 'open' ? 'closed' : 'open'}">${esc(c.status === 'open' ? tr('Close chain') : tr('Reopen chain'))}</button>` : ''}`)
      + `<div class="dash">
          <section class="card span-8"><h2>${esc(tr('Path'))}</h2>${chainPath(c.domains)}
            <p class="mt-3">${esc(tr('Score'))}: ${sevCell(c.score)} ${c.alert_id ? `<span class="chip chip-tag">${esc(tr('Alert {id}', { id: c.alert_id }))}</span>` : ''}</p>
            <p class="small">${esc(tr('ATT&CK techniques'))}: <span class="mono">${esc((c.technique_ids || []).join(', ') || '—')}</span></p></section>
          <section class="card span-4"><h2>${esc(tr('Entities'))}</h2><div class="xdr-chips">${(c.entities || []).map(entityLink).join(' ')}</div></section>
          <section class="card span-12">${swimlanes(c.timeline || [])}</section>
          <section class="card span-12 flush"><h2>${esc(tr('Timeline'))}</h2>${VEYRS.table([
            { label: tr('When'), cell: r => fmtDate(r.ts) }, { label: tr('Security domain'), cell: r => domainPill(r.domain) },
            { label: tr('Signal'), cell: r => `<span class="mono small">${esc(r.kind)}</span>` }, { label: tr('Severity'), cell: r => sevCell(r.severity) },
            { label: tr('Summary'), data: true, cell: r => esc(r.summary) },
            { label: tr('Entities'), cell: r => (r.entities || []).map(entityLink).join(' ') },
            { label: tr('Event'), cell: r => r.event_id ? `<a href="#/events?q=${enc('id=' + r.event_id)}" class="mono small">${esc(r.event_id.slice(0, 8))}</a>` : '' },
          ], c.timeline || [])}</section>
          <section class="card span-12 flush"><h2>${esc(tr('Related vulnerabilities on the hosts involved'))}</h2>${VEYRS.table([
            { label: tr('Asset'), cell: r => `<a href="#/assets/${enc(r.asset_id)}">${esc(r.asset)}</a>` },
            { label: tr('Finding'), data: true, cell: r => `<a href="#/findings/${enc(r.finding_id)}">${esc(r.title)}</a>` },
            { label: tr('Severity'), cell: r => r.severity ? VEYRS.sevPill(r.severity) : '—' },
            { label: 'KEV', cell: r => r.kev ? `<span class="pill pill-kev">KEV</span>` : '' },
            { label: tr('Risk'), num: true, cell: r => esc(r.risk_score === null || r.risk_score === undefined ? '—' : Number(r.risk_score).toFixed(1)) },
          ], c.vulnerabilities || [], { emptyTitle: tr('No open critical, high or KEV finding on these hosts') })}</section></div>`;
    const b = el.querySelector('#xdr-st');
    if (b) b.addEventListener('click', async () => {
      try { await call('POST', `/xdr/chains/${enc(c.id)}/status`, { status: b.dataset.to }); chainPage(el, parts).catch(fail); } catch (e) { fail(e); }
    });
  }

  /* One lane per domain, one dot per step, time left to right. */
  function swimlanes(items) {
    const pts = items.filter(i => i.ts);
    if (!pts.length) return `<p class="small muted">${esc(tr('No step to draw.'))}</p>`;
    const lanes = DOMAINS.filter(d => pts.some(p => p.domain === d));
    const t = pts.map(p => new Date(p.ts).getTime());
    const t0 = Math.min(...t), t1 = Math.max(...t), span = Math.max(1, t1 - t0);
    const W = 1100, L = 90, R = 16, LH = 30, H = lanes.length * LH + 26;
    const x = ms => L + (ms - t0) / span * (W - L - R);
    const rows = lanes.map((d, i) => `<text x="${L - 10}" y="${i * LH + 19}" text-anchor="end" class="axis-t">${esc(domainLabel(d))}</text>
      <line x1="${L}" x2="${W - R}" y1="${i * LH + 15}" y2="${i * LH + 15}" class="grid-l"/>`).join('');
    const dots = pts.map((p, k) => `<circle cx="${x(t[k]).toFixed(1)}" cy="${lanes.indexOf(p.domain) * LH + 15}" r="${p.severity >= 70 ? 6 : 4}" class="xdr-dot xdr-${esc(DOMAINS.includes(p.domain) ? p.domain : 'other')}"
      data-tip="${esc(fmtDate(p.ts))}&#10;${esc(p.summary || p.kind)}"/>`).join('');
    return `<svg class="xdr-lanes" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(tr('{n} steps across {d} domains', { n: pts.length, d: lanes.length }))}">${rows}${dots}
      <text x="${L}" y="${H - 6}" class="axis-t">${esc(fmtDate(new Date(t0).toISOString()))}</text>
      <text x="${W - R}" y="${H - 6}" text-anchor="end" class="axis-t">${esc(fmtDate(new Date(t1).toISOString()))}</text></svg>`;
  }

  /* ══ Entity timeline ══════════════════════════════════════════════════ */
  async function timelinePage(el, parts, params) {
    if (parts.length < 2) {
      el.innerHTML = head(tr('Entity timeline'), tr('Every domain\'s view of one user, host or address.'))
        + `<section class="card"><form class="filters" id="xdr-tf" role="search">
            <div class="field"><label class="lbl" for="xdr-tt">${esc(tr('Entity type'))}</label><select id="xdr-tt" name="type">
              <option value="user">${esc(tr('User'))}</option><option value="host">${esc(tr('Host'))}</option><option value="ip">${esc(tr('IP address'))}</option></select></div>
            <div class="field"><label class="lbl" for="xdr-tv">${esc(tr('Value'))}</label><input id="xdr-tv" name="value"></div>
            <div class="form-actions"><button class="btn btn-primary" type="submit">${esc(tr('Show timeline'))}</button></div></form></section>`;
      el.querySelector('#xdr-tf').addEventListener('submit', e => {
        e.preventDefault();
        const t = el.querySelector('#xdr-tt').value, v = el.querySelector('#xdr-tv').value.trim();
        if (v) location.hash = `#/xdr-timeline/${enc(t)}/${enc(v)}`;
      });
      return;
    }
    let type, value;
    try { type = decodeURIComponent(parts[0]); value = decodeURIComponent(parts.slice(1).join('/')); } catch { type = parts[0]; value = parts.slice(1).join('/'); }
    const hours = Number(qp(params, 'hours')) || 24;
    const d = await VEYRS.api(`/xdr/timeline/${enc(type)}/${enc(value)}?hours=${hours}`);
    el.innerHTML = head(tr('Timeline: {t} {v}', { t: type, v: value }), tr('Signals and raw events across domains in the last {h} hours.', { h: hours }),
      `<div class="seg seg-sm m-0" role="group" aria-label="${esc(tr('Time range'))}">${[24, 72, 168, 336].map(h =>
        `<button type="button" data-h="${h}" class="${h === hours ? 'active' : ''}" aria-pressed="${h === hours}">${esc(tr('{n} h', { n: h }))}</button>`).join('')}</div>`)
      + `<div class="dash">
          <section class="card span-12">${chainPath(d.domains)}${swimlanes(d.items || [])}
            ${d.event_query_error ? `<p class="small xdr-err">${esc(d.event_query_error.message || '')}</p>` : ''}</section>
          <section class="card span-6 flush"><h2>${esc(tr('Chains'))}</h2>${chainsTable(d.chains || [])}</section>
          <section class="card span-6 flush"><h2>${esc(tr('Detections'))}</h2>${VEYRS.table([
            { label: tr('Rule'), cell: r => esc(ruleLabel(r.rule)) }, { label: tr('Severity'), cell: r => sevCell(r.severity) },
            { label: tr('Last seen'), cell: r => fmtDate(r.last_seen) }], d.detections || [], { emptyTitle: tr('No detection') })}</section>
          <section class="card span-12 flush"><h2>${esc(tr('Timeline'))}</h2>${VEYRS.table([
            { label: tr('When'), cell: r => fmtDate(r.ts) }, { label: tr('Security domain'), cell: r => domainPill(r.domain) },
            { label: tr('Kind'), cell: r => `<span class="mono small">${esc(r.kind)}</span>` },
            { label: tr('From'), cell: r => esc(r.source === 'signal' ? tr('Signal') : tr('Event')) },
            { label: tr('Severity'), cell: r => sevCell(r.severity) },
            { label: tr('Summary'), data: true, cell: r => esc(r.summary) },
            { label: tr('Dataset'), cell: r => `<span class="mono small">${esc(r.dataset || '')}</span>` },
          ], d.items || [], { emptyTitle: tr('Nothing in this window') })}</section></div>`;
    el.querySelectorAll('[data-h]').forEach(b => b.addEventListener('click', () => { location.hash = `#/xdr-timeline/${enc(type)}/${enc(value)}?hours=${b.dataset.h}`; }));
  }

  /* ══ Detections ═══════════════════════════════════════════════════════ */
  async function detectionsPage(el, _parts, params) {
    const rule = qp(params, 'rule') || '';
    const d = await VEYRS.api('/xdr/detections' + VEYRS.qs({ rule, hours: 168 }));
    el.innerHTML = head(tr('XDR detections'), tr('Single- and multi-event detections of the last 7 days. Each also raises an alert when the Detection module is on.'))
      + `<div class="tabs"><button type="button" data-r="" class="${rule ? '' : 'active'}">${esc(tr('All'))}</button>${Object.keys(d.rules || {}).map(k =>
        `<button type="button" data-r="${esc(k)}" class="${k === rule ? 'active' : ''}">${esc(ruleLabel(k))}</button>`).join('')}</div>
      <section class="card flush" id="xdr-dl">${VEYRS.table([
        { label: tr('Detection'), data: true, cell: r => esc(r.title) }, { label: tr('Severity'), cell: r => sevCell(r.severity) },
        { label: tr('Entity'), cell: r => entityLink(`${r.entity_type}:${r.entity_value}`) },
        { label: tr('Domains'), cell: r => (r.domains || []).map(domainPill).join(' ') },
        { label: tr('Techniques'), cell: r => `<span class="mono small">${esc((r.technique_ids || []).join(', '))}</span>` },
        { label: tr('Hits'), num: true, cell: r => fmtNum(r.hits) }, { label: tr('Last seen'), cell: r => fmtDate(r.last_seen) },
        { label: tr('Evidence'), cell: r => `<button type="button" class="btn btn-sm" data-ev="${esc(r.id)}">${esc(tr('Show'))}</button>` },
      ], d.items || [], { emptyTitle: tr('No detection') })}</section>`;
    el.querySelector('.tabs').addEventListener('click', e => { const b = e.target.closest('button[data-r]'); if (b) location.hash = '#/xdr-detections' + VEYRS.qs({ rule: b.dataset.r }); });
    el.querySelector('#xdr-dl').addEventListener('click', async e => {
      const b = e.target.closest('button[data-ev]');
      if (!b) return;
      try {
        const det = await VEYRS.api(`/xdr/detections/${enc(b.dataset.ev)}`);
        VEYRS.modal({ title: det.title, wide: true, dismiss: tr('Close'), actions: [], body: VEYRS.table([
          { label: tr('When'), cell: r => fmtDate(r.ts) }, { label: tr('Security domain'), cell: r => domainPill(r.domain) },
          { label: tr('Signal'), cell: r => `<span class="mono small">${esc(r.kind)}</span>` },
          { label: tr('Summary'), data: true, cell: r => esc(r.summary) }], (det.evidence || {}).signals || []) });
      } catch (ex) { fail(ex); }
    });
  }

  /* ══ Configure: connectors and correlation ════════════════════════════ */
  async function configPage(el) {
    const [c, s] = await Promise.all([VEYRS.api('/xdr/connectors'), VEYRS.api('/xdr/settings')]);
    const admin = can('xdr:admin');
    el.innerHTML = head(tr('XDR connectors'), tr('Pull alerts from Microsoft Defender XDR, CrowdStrike Falcon and the Wazuh indexer into the event store. Without credentials a connector stays "not configured".'),
      admin ? `<button type="button" class="btn btn-primary" id="xdr-add">${esc(tr('Add connector'))}</button>` : '')
      + `<section class="card flush" id="xdr-conns">${VEYRS.table([
          { label: tr('Connector'), data: true, cell: r => `<strong>${esc(r.name)}</strong>${r.enabled ? '' : ` <span class="pill st-neutral">${esc(tr('Disabled'))}</span>`}` },
          { label: tr('Vendor'), cell: r => esc(r.kind) },
          { label: tr('Credentials'), cell: r => r.has_credentials ? `<span class="pill st-ok">${esc(tr('Stored'))}</span>` : `<span class="pill st-neutral">${esc(tr('Missing'))}</span>` },
          { label: tr('Status'), cell: r => healthPill(r.health.status) + (r.health.rate_limited_until ? `<div class="small muted">${esc(tr('until {t}', { t: fmtDate(r.health.rate_limited_until) }))}</div>` : '')
            + (r.health.last_error ? `<span class="small xdr-err">${esc(r.health.last_error)}</span>` : '') },
          { label: tr('Last pull'), cell: r => fmtDate(r.health.last_pull_at) },
          { label: tr('Pulled'), num: true, cell: r => fmtNum(r.health.pulled_total) },
          { label: tr('Rate limit left'), num: true, cell: r => fmtNum(r.health.rate_limit_remaining) },
          { label: tr('Actions'), cell: r => `<span class="nowrap">${can('xdr:write') ? `<button type="button" class="btn btn-sm" data-pull="${esc(r.id)}">${esc(tr('Pull now'))}</button>` : ''}
              ${admin ? `<button type="button" class="btn btn-sm" data-edit="${esc(r.id)}">${esc(tr('Edit'))}</button>` : ''}
              ${can('xdr:delete') ? `<button type="button" class="btn btn-sm btn-danger" data-del="${esc(r.id)}">${esc(tr('Delete'))}</button>` : ''}</span>` },
        ], c.items || [], { emptyTitle: tr('No connector yet') })}</section>
      <section class="card mt-4"><h2>${esc(tr('Correlation'))}</h2>
        <form id="xdr-set" class="form-grid">${Object.entries(s.settings || {}).map(([k, v]) => `<div class="field"><label class="lbl" for="xs-${esc(k)}">${esc(settingLabel(k))}</label>
          <input id="xs-${esc(k)}" name="${esc(k)}" type="number" min="${esc((s.limits[k] || [])[0])}" max="${esc((s.limits[k] || [])[1])}" value="${esc(v)}"${admin ? '' : ' disabled'}></div>`).join('')}
          ${admin ? `<div class="form-actions"><button type="submit" class="btn btn-primary">${esc(tr('Save'))}</button></div>` : ''}</form></section>`;
    const reload = () => configPage(el).catch(fail);
    const conns = c.items || [];
    const form = async (conn) => {
      const kind0 = conn ? conn.kind : 'defender';
      const fid = 'xdrf' + Date.now();
      for (let values = conn ? { ...conn.config, name: conn.name, kind: conn.kind, poll: conn.poll_interval_minutes, enabled: conn.enabled } : { kind: kind0, poll: 5, enabled: true };;) {
        const k = c.kinds[values.kind] || c.kinds.defender;
        const keys = [...k.required, ...Object.keys(k.optional).filter(x => typeof k.optional[x] !== 'boolean')];
        const r = await VEYRS.modal({ title: conn ? tr('Edit connector') : tr('Add connector'), wide: true, dismiss: tr('Cancel'),
          actions: [{ label: tr('Save'), cls: 'btn-primary' }],
          body: `<div id="${fid}" class="form-grid">
            <div class="field"><label class="lbl" for="${fid}-k">${esc(tr('Vendor'))}</label><select id="${fid}-k" name="kind"${conn ? ' disabled' : ''}>${Object.keys(c.kinds).map(x => `<option value="${esc(x)}"${x === values.kind ? ' selected' : ''}>${esc(x)}</option>`).join('')}</select></div>
            <div class="field"><label class="lbl" for="${fid}-n">${esc(tr('Name'))}</label><input id="${fid}-n" name="name" value="${esc(values.name || '')}"></div>
            ${keys.map(x => `<div class="field"><label class="lbl" for="${fid}-${esc(x)}">${esc(x)}${k.required.includes(x) ? ' *' : ''}</label><input id="${fid}-${esc(x)}" name="cfg_${esc(x)}" value="${esc(values[x] ?? values['cfg_' + x] ?? (k.optional[x] ?? ''))}"></div>`).join('')}
            <div class="field"><label class="lbl" for="${fid}-s">${esc(k.secret_field)}</label><input id="${fid}-s" name="secret" type="password" autocomplete="new-password" value=""><span class="hint">${esc(conn && conn.has_credentials ? tr('Stored. Leave empty to keep it.') : tr('Stored encrypted; never shown again.'))}</span></div>
            <div class="field"><label class="lbl" for="${fid}-p">${esc(tr('Poll every (minutes)'))}</label><input id="${fid}-p" name="poll" type="number" min="1" max="1440" value="${esc(values.poll)}"></div>
            <label class="check"><input type="checkbox" name="enabled"${values.enabled ? ' checked' : ''}> ${esc(tr('Enabled'))}</label></div>` });
        if (r === null || r === undefined) return;
        if (!conn && r.kind && r.kind !== values.kind) { values = { ...r, kind: r.kind }; continue; }   // vendor changed: redraw its fields
        values = { ...values, ...r };
        const config = {};
        Object.keys(r).filter(x => x.startsWith('cfg_')).forEach(x => { if (r[x] !== '') config[x.slice(4)] = r[x]; });
        try {
          const body = { name: r.name, config, poll_interval_minutes: Number(r.poll || 5), enabled: !!r.enabled };
          if (r.secret) body.secret = r.secret;
          if (conn) await call('PATCH', `/xdr/connectors/${enc(conn.id)}`, body);
          else await call('POST', '/xdr/connectors', { ...body, kind: values.kind });
          VEYRS.toast(tr('Connector saved.'), 'ok');
          return reload();
        } catch (ex) { fail(ex); }
      }
    };
    const add = el.querySelector('#xdr-add');
    if (add) add.addEventListener('click', () => form(null));
    el.querySelector('#xdr-conns').addEventListener('click', async e => {
      const b = e.target.closest('button[data-pull],button[data-edit],button[data-del]');
      if (!b) return;
      const conn = conns.find(x => x.id === (b.dataset.pull || b.dataset.edit || b.dataset.del));
      if (!conn) return;
      if (b.dataset.edit) return form(conn);
      try {
        if (b.dataset.pull) {
          const r = await call('POST', `/xdr/connectors/${enc(conn.id)}/pull`);
          VEYRS.toast(r.result.status === 'ok' ? tr('{n} alerts pulled.', { n: r.result.pulled }) : (r.result.error || healthLabel(r.result.status)), r.result.status === 'ok' ? 'ok' : 'err');
        } else {
          const ok = await VEYRS.modal({ title: tr('Delete connector'), body: `<p>${esc(tr('Delete {name}? Events already pulled stay in the event store.', { name: conn.name }))}</p>`,
            dismiss: tr('Cancel'), actions: [{ label: tr('Delete'), cls: 'btn-danger' }] });
          if (ok === null || ok === undefined) return;
          await call('DELETE', `/xdr/connectors/${enc(conn.id)}`);
        }
        reload();
      } catch (ex) { fail(ex); }
    });
    el.querySelector('#xdr-set').addEventListener('submit', async e => {
      e.preventDefault();
      const body = {};
      e.target.querySelectorAll('input[name]').forEach(i => { body[i.name] = Number(i.value); });
      try { await call('PUT', '/xdr/settings', body); VEYRS.toast(tr('Settings saved.'), 'ok'); } catch (ex) { fail(ex); }
    });
  }
  const settingLabel = k => ({
    window_hours: tr('Correlation window (hours)'), min_domains: tr('Domains a chain needs'),
    lateral_hosts: tr('Hosts for lateral movement'), lateral_minutes: tr('Lateral movement window (minutes)'),
    auth_failures: tr('Failures before a success is suspicious'), auth_minutes: tr('Authentication window (minutes)'),
  }[k] || k);

  /* ══ Host activity panel (finding and asset pages) ═════════════════════
     Context beside the vulnerability: what the connected EDR or SIEM saw on
     the asset's host this week, grouped by alert. Signals only: the raw
     events belong to the entity timeline the panel links to. */
  async function hostPanel(el, ctx) {
    const asset = (ctx && (ctx.asset || (ctx.finding && ctx.finding.asset))) || {};
    const host = asset.hostname;
    if (!host || !can('xdr:read')) { el.remove(); return; }
    const d = await VEYRS.api(`/xdr/timeline/host/${enc(host)}?hours=168&events=false`);
    const groups = new Map();
    for (const s of (d.items || [])) {
      if (s.source !== 'signal') continue;
      const g = groups.get(s.summary) || { summary: s.summary, hits: 0, severity: 0, last: s.ts };
      g.hits += 1;
      g.severity = Math.max(g.severity, Number(s.severity) || 0);
      if (s.ts > g.last) g.last = s.ts;
      groups.set(s.summary, g);
    }
    const rows = [...groups.values()].sort((a, b) => b.severity - a.severity || b.hits - a.hits).slice(0, 10);
    const dets = (d.detections || []).length, chains = (d.chains || []).length;
    const link = `#/xdr-timeline/host/${enc(host)}?hours=168`;
    el.innerHTML = `<div class="row-between"><h2>${esc(tr('Host activity'))}</h2><a class="small" href="${link}">${esc(tr('Show timeline'))}</a></div>
      <p class="small muted">${esc(tr('What the connected EDR or SIEM reported on {host} in the last 7 days.', { host }))}
        ${dets || chains ? `<a href="${link}">${esc(tr('{d} detections and {c} chains involve this host.', { d: dets, c: chains }))}</a>` : ''}</p>
      ${VEYRS.table([
        { label: tr('Summary'), data: true, cell: r => esc(r.summary) },
        { label: tr('Severity'), cell: r => sevCell(r.severity) },
        { label: tr('Hits'), num: true, cell: r => fmtNum(r.hits) },
        { label: tr('Last seen'), cell: r => fmtDate(r.last) },
      ], rows, { emptyTitle: tr('Nothing in this window') })}`;
  }

  VEYRS.registerModule({
    key: 'xdr',
    nav: [
      { group: 'secops', groupLabel: tr('Security operations'), groupIco: 'search', path: 'xdr', label: tr('XDR'), ico: 'network', perm: 'xdr:read' },
      { group: 'secops', path: 'xdr-detections', label: tr('XDR detections'), ico: 'bell', perm: 'xdr:read' },
      { group: 'secops', path: 'xdr-timeline', label: tr('Entity timeline'), ico: 'changes', perm: 'xdr:read' },
    ],
    configure: [{ path: 'xdr-config', label: tr('XDR connectors'), ico: 'network', perm: 'xdr:read', sec: 'Data intake',
      blurb: 'Vendor alert pull connectors and correlation settings.' }],
    routes: { 'xdr': overviewPage, 'xdr-chain': chainPage, 'xdr-timeline': timelinePage,
      'xdr-detections': detectionsPage, 'xdr-config': configPage },
    panels: { 'finding-detail': hostPanel, 'asset-detail': hostPanel },
  });
})();
