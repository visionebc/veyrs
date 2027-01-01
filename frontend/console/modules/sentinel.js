/* VEYRS Console -- Sentinel module.
 *
 * #/sentinel            console: posture, active incidents, proposals, history
 * #/sentinel/<id>       incident drill-down: score, evidence vs baseline, WAF,
 *                       HTTP, host / VM / hypervisor metrics, CVE context,
 *                       the 13 controls, execution, verification, rollback, audit
 * #/sentinel-config     Settings -> Sentinel: mode, kill switch, thresholds,
 *                       budgets, protected networks, policies, devices and
 *                       their capability check, metrics endpoint, SATOM peer,
 *                       FortiGate list, responder credentials status (never values)
 *
 * Plain JS + SVG on the console contract (window.VEYRS); no inline style or
 * handler; every value escaped; every UI string through VEYRS.t.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') return;

  const esc = VEYRS.esc;
  const t = (s, v) => VEYRS.t(s, v);
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const num = n => (n === null || n === undefined || n === '' || !isFinite(Number(n))) ? '—' : esc(Number(n).toLocaleString());
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const enc = encodeURIComponent;
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const fail = e => VEYRS.toast((e && (e.detail && (e.detail.message || e.detail) || e.message)) || t('Request failed.'), 'err');
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const yesNo = b => (b === null || b === undefined ? esc(t('Unknown')) : b ? esc(t('Yes')) : esc(t('No')));

  const BAND_SEV = { semi_auto: 'critical', recommend: 'high', investigate: 'medium', observe: 'low' };
  const BAND_LABEL = () => ({ semi_auto: t('Pre-authorised band'), recommend: t('Recommend'), investigate: t('Investigate'), observe: t('Observe') });
  const STATUS_LABEL = () => ({ open: t('Open'), verifying: t('Verifying'), mitigated: t('Mitigated'), closed: t('Closed'), false_positive: t('False positive') });
  const LAYERS = () => ({ waf: t('WAF'), http: t('HTTP'), box: t('Host / appliance'), vm: t('Virtual machine'), host: t('Hypervisor'),
    backend: t('Backend'), traffic: t('Traffic'), edge: t('Border (FortiGate)'), vuln: t('CVE context'), correlation: t('Correlation'),
    context: t('Context'), caveat: t('Caveat') });
  const ACTION_LABEL = () => ({ block_ip: t('Block source IP'), raise_protection: t('Raise protection profile'),
    block_country: t('Block source country'), tune_signature: t('Propose a signature exception') });

  function bandPill(score, band) {
    return `${VEYRS.sevPill(BAND_SEV[band] || 'informational')} <span class="mono small">${esc(score)}</span>`;
  }
  function verdictPill(status) {
    const cls = status === 'pass' ? 'sn-ok' : status === 'fail' ? 'sn-bad' : 'sn-unknown';
    const label = status === 'pass' ? t('Pass') : status === 'fail' ? t('Fail') : t('Unknown');
    return `<span class="pill ${cls}">${esc(label)}</span>`;
  }
  function impactCell(v) {
    if (v === null || v === undefined) return `<span class="pill sn-unknown">${esc(t('Unknown'))}</span>`;
    return v ? `<span class="pill sn-bad">${esc(t('Impact'))}</span>` : `<span class="pill sn-ok">${esc(t('No deviation'))}</span>`;
  }

  /* A tiny SVG series: points [[epoch, value]] with the baseline median as a
     dashed line. Gaps stay gaps; the y range is the data's, never stretched. */
  function seriesChart(points, median, label) {
    if (!points || points.length < 2) return `<span class="muted small">${esc(t('No samples'))}</span>`;
    const W = 260, H = 54, P = 4;
    const xs = points.map(p => Number(p[0])), ys = points.map(p => Number(p[1]));
    if (median !== null && median !== undefined) ys.push(Number(median));
    const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys) || 1;
    const sx = x => P + (W - 2 * P) * ((x - x0) / ((x1 - x0) || 1));
    const sy = y => H - P - (H - 2 * P) * ((y - y0) / ((y1 - y0) || 1));
    const d = points.map((p, i) => `${i ? 'L' : 'M'}${sx(Number(p[0])).toFixed(1)},${sy(Number(p[1])).toFixed(1)}`).join(' ');
    const base = (median !== null && median !== undefined)
      ? `<line class="sn-base" x1="${P}" x2="${W - P}" y1="${sy(Number(median)).toFixed(1)}" y2="${sy(Number(median)).toFixed(1)}"/>` : '';
    return `<svg class="sn-chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label)}">${base}<path class="sn-line" d="${d}"/></svg>`;
  }

  /* ── Console ────────────────────────────────────────────────────────── */

  async function consolePage(el, parts) {
    if (parts && parts[0]) return incidentPage(el, parts[0]);
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('Sentinel'))}</h1>
        <p>${esc(t('WAF attacks correlated with HTTP outcomes, host, VM, hypervisor and backend metrics and CVE context into scored incidents. Every response is gated by 13 controls and executed by a separate responder.'))}</p></div>
        <div class="page-actions">${can('sentinel:admin') ? `<button type="button" class="btn" id="sn-sweep">${esc(t('Run sweep now'))}</button>` : ''}</div></div>
      <div id="sn-status">${loading()}</div>
      <div class="tabs" id="sn-tabs">
        <button type="button" data-v="open" class="active">${esc(t('Active incidents'))}</button>
        <button type="button" data-v="all">${esc(t('All incidents'))}</button>
        <button type="button" data-v="actions">${esc(t('Proposals and executions'))}</button>
      </div>
      <div class="filters mt-2"><input id="sn-q" type="search" placeholder="${esc(t('Filter by reference, source, equipment or family'))}" aria-label="${esc(t('Filter'))}"></div>
      <div id="sn-list">${loading()}</div>`;
    let view = 'open';
    const list = el.querySelector('#sn-list');
    const draw = async () => {
      list.innerHTML = loading();
      try {
        if (view === 'actions') {
          const r = await VEYRS.api('/sentinel/actions?limit=200');
          list.innerHTML = actionsTable(r.items || [], true);
          wireActionButtons(list, draw);
        } else {
          const q = el.querySelector('#sn-q').value.trim();
          const r = await VEYRS.api(`/sentinel/incidents?limit=200${view === 'open' ? '&status=open' : ''}${q ? '&q=' + enc(q) : ''}`);
          list.innerHTML = incidentsTable(r.items || []);
        }
      } catch (e) { list.innerHTML = ''; fail(e); }
    };
    el.querySelector('#sn-tabs').addEventListener('click', ev => {
      const b = ev.target.closest('button[data-v]');
      if (!b) return;
      view = b.dataset.v;
      el.querySelectorAll('#sn-tabs button').forEach(x => x.classList.toggle('active', x === b));
      draw();
    });
    let timer = null;
    el.querySelector('#sn-q').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(draw, 300); });
    const sweep = el.querySelector('#sn-sweep');
    if (sweep) sweep.addEventListener('click', async () => {
      sweep.disabled = true;
      try { const r = await call('POST', '/sentinel/sweep'); VEYRS.toast(t('Sweep finished: {n} incident(s) scored', { n: r.scored || 0 }), 'ok'); draw(); drawStatus(); }
      catch (e) { fail(e); } finally { sweep.disabled = false; }
    });
    const drawStatus = async () => {
      try { el.querySelector('#sn-status').innerHTML = statusBlock(await VEYRS.api('/sentinel/status')); }
      catch (e) { el.querySelector('#sn-status').innerHTML = ''; fail(e); }
    };
    drawStatus();
    draw();
  }

  function statusBlock(s) {
    const r = (s.responder || [])[0];
    const responder = r
      ? `${r.ok ? t('ran') : t('failed')} ${esc(fmtDate(r.last_tick_at))} · ${esc(t('as {user}', { user: r.run_as || '?' }))} · ${r.credentials_ok ? esc(t('credentials loaded')) : esc(t('credentials refused'))}`
      : esc(t('never ran on any node'));
    const peer = s.peer ? `${esc(s.peer.name)}: ${esc(s.peer.state)}${s.peer.responder_active === true ? ' · ' + esc(t('its responder is ACTIVE')) : ''}` : esc(t('none'));
    return `<div class="kpis">
      ${VEYRS.kpi({ label: esc(t('Mode')), value: esc(t(s.mode.label)), hint: s.armed ? esc(t('Response armed')) : esc(t('Proposals only (kill switch off)')) })}
      ${VEYRS.kpi({ label: esc(t('Active incidents')), value: num(s.open_incidents),
        hint: esc(t('{a} pre-authorised, {b} recommend, {c} investigate', { a: s.by_band.semi_auto || 0, b: s.by_band.recommend || 0, c: s.by_band.investigate || 0 })) })}
      ${VEYRS.kpi({ label: esc(t('Queued / applied actions')), value: `${num(s.queued)} / ${num(s.applied)}` })}
      ${VEYRS.kpi({ label: esc(t('Baseline usable')), value: `${num(s.baseline.pct_usable)}%`, hint: esc(t('{u} of {n} buckets', { u: s.baseline.usable, n: s.baseline.total })) })}
      ${VEYRS.kpi({ label: esc(t('False-positive rate (7 days)')), value: s.stats.false_positive_rate === null ? '—' : `${esc(s.stats.false_positive_rate)}%` })}
    </div>
    <div class="card mt-3 small">
      <div><strong>${esc(t('Last sweep'))}:</strong> ${esc(fmtDate(s.last_sweep_at))} ${s.last_sweep && s.last_sweep.ingest ? `· ${esc(t('{n} WAF event(s) read', { n: s.last_sweep.ingest.read || 0 }))}` : ''}</div>
      <div><strong>${esc(t('Responder'))}:</strong> ${responder}</div>
      <div><strong>${esc(t('SATOM peer'))}:</strong> ${peer}</div>
      <div><strong>${esc(t('Metrics endpoint'))}:</strong> ${s.metrics_configured ? esc(t('configured')) : esc(t('not configured: host, VM, hypervisor and backend layers are unknown'))}</div>
    </div>`;
  }

  function incidentsTable(items) {
    if (!items.length) return empty(t('No incidents'), t('Sentinel opens an incident when a WAF attack reaches the severity floor.'));
    const SL = STATUS_LABEL();
    return `<div class="table-wrap"><table>
      <thead><tr><th scope="col">${esc(t('Incident'))}</th><th scope="col">${esc(t('Score'))}</th><th scope="col">${esc(t('Status'))}</th>
        <th scope="col">${esc(t('Source'))}</th><th scope="col">${esc(t('Equipment'))}</th><th scope="col">${esc(t('Family'))}</th>
        <th scope="col" class="num">${esc(t('Events'))}</th><th scope="col">${esc(t('WAF verdict'))}</th><th scope="col">${esc(t('Last seen'))}</th></tr></thead>
      <tbody>${items.map(i => `<tr>
        <td><a href="#/sentinel/${esc(i.id)}" class="mono">${esc(i.ref)}</a></td>
        <td>${bandPill(i.score, i.band)}</td>
        <td>${esc(SL[i.status] || i.status)}</td>
        <td data-no-i18n><span class="mono">${esc(i.src_ip)}</span>${i.src_trusted ? ` <span class="pill">${esc(t('trusted'))}</span>` : ''}
          <div class="small muted">${esc(i.src_country || '')}</div></td>
        <td data-no-i18n>${esc(i.equipment)}${(i.equipment_aliases || []).length ? ` <span class="small muted">${esc(i.equipment_aliases.join(', '))}</span>` : ''}<div class="small muted">${esc(i.policy || '')}</div></td>
        <td data-no-i18n class="mono">${esc(i.attack_family)}</td>
        <td class="num">${num(i.event_count)}</td>
        <td>${i.passed_count ? `<span class="pill sn-bad">${esc(t('{n} through', { n: i.passed_count }))}</span>` : ''}
          ${i.blocked_count ? `<span class="pill sn-ok">${esc(t('{n} blocked', { n: i.blocked_count }))}</span>` : ''}</td>
        <td>${esc(fmtDate(i.last_seen))}</td></tr>`).join('')}</tbody></table></div>`;
  }

  function actionsTable(items, withIncident) {
    if (!items.length) return empty(t('No proposals yet'), t('Proposals appear when an incident reaches a band whose action a policy allows.'));
    const AL = ACTION_LABEL();
    const write = can('sentinel:write');
    return `<div class="table-wrap"><table>
      <thead><tr><th scope="col">${esc(t('Action'))}</th><th scope="col">${esc(t('Target'))}</th><th scope="col">${esc(t('Status'))}</th>
        <th scope="col">${esc(t('Controls'))}</th><th scope="col">${esc(t('Effect'))}</th><th scope="col">${esc(t('Expires'))}</th>
        ${withIncident ? `<th scope="col">${esc(t('Incident'))}</th>` : ''}<th scope="col"><span class="sr-only">${esc(t('Decision'))}</span></th></tr></thead>
      <tbody>${items.map(a => `<tr>
        <td>${esc(AL[a.action_type] || a.action_type)}<div class="small muted">${esc(t('by {who}', { who: a.proposed_by }))}</div></td>
        <td data-no-i18n class="mono">${esc(a.target)}</td>
        <td>${VEYRS.statePill(a.status)}${a.escalated ? ` <span class="pill sn-bad">${esc(t('escalated'))}</span>` : ''}
          <div class="small muted">${esc(a.detail || '')}</div></td>
        <td>${a.denied_controls.length ? `<span class="pill sn-bad">${esc(t('{n} denied', { n: a.denied_controls.length }))}</span>
          <div class="small muted mono">${esc(a.denied_controls.join(', '))}</div>` : `<span class="pill sn-ok">${esc(t('13 of 13 passed'))}</span>`}</td>
        <td>${a.effect ? esc(t(a.effect)) : '—'}</td>
        <td>${esc(fmtDate(a.expires_at))}</td>
        ${withIncident ? `<td>${a.incident_id ? `<a href="#/sentinel/${esc(a.incident_id)}">${esc(t('View incident'))}</a>` : '—'}</td>` : ''}
        <td class="nowrap">${write && a.status === 'proposed' ? `<button type="button" class="btn btn-sm btn-primary" data-approve="${esc(a.id)}">${esc(t('Approve'))}</button>
          <button type="button" class="btn btn-sm" data-reject="${esc(a.id)}">${esc(t('Reject'))}</button>` : ''}
          ${write && a.status === 'applied' ? `<button type="button" class="btn btn-sm btn-danger" data-rollback="${esc(a.id)}">${esc(t('Roll back'))}</button>` : ''}</td>
      </tr>`).join('')}</tbody></table></div>`;
  }

  function wireActionButtons(root, after) {
    root.addEventListener('click', async ev => {
      const b = ev.target.closest('button[data-approve],button[data-reject],button[data-rollback]');
      if (!b) return;
      b.disabled = true;
      try {
        if (b.dataset.approve) {
          const r = await call('POST', `/sentinel/actions/${enc(b.dataset.approve)}/approve`, {});
          VEYRS.toast(r.allowed ? t('Approved and queued: the responder re-checks every control first.') : t('Refused by the controls: {why}', { why: r.reason }), r.allowed ? 'ok' : 'err');
        } else if (b.dataset.reject) {
          await call('POST', `/sentinel/actions/${enc(b.dataset.reject)}/reject`, {});
          VEYRS.toast(t('Rejected'), 'ok');
        } else {
          const res = await VEYRS.modal({ title: t('Roll back this action'), dismiss: t('Cancel'),
            body: `<div class="field"><label class="lbl" for="sn-rb">${esc(t('Reason (recorded)'))}</label><input id="sn-rb" name="reason" required></div>`,
            actions: [{ label: t('Roll back'), cls: 'btn-danger' }] });
          if (res === null || res === undefined) return;
          const reason = (document.getElementById('sn-rb') || {}).value || (res && res.reason) || '';
          await call('POST', `/sentinel/actions/${enc(b.dataset.rollback)}/rollback`, { reason });
          VEYRS.toast(t('Rollback requested: the responder applies it on its next tick.'), 'ok');
        }
        after();
      } catch (e) { fail(e); } finally { b.disabled = false; }
    });
  }

  /* ── Incident drill-down ────────────────────────────────────────────── */

  async function incidentPage(el, id) {
    el.innerHTML = loading();
    let inc;
    try { inc = await VEYRS.api(`/sentinel/incidents/${enc(id)}`); } catch (e) { el.innerHTML = ''; fail(e); return; }
    const L = LAYERS(), SL = STATUS_LABEL(), BL = BAND_LABEL();
    const write = can('sentinel:write');
    const ctx = inc.context || {};
    const http = ctx.http || {};
    const readings = ctx.readings || [];
    const ai = inc.ai || {};
    const dis = inc.ai_disagreement || {};
    const ev = inc.evidence || [];
    el.innerHTML = `
      <div class="crumbs"><a href="#/sentinel">${esc(t('Sentinel'))}</a></div>
      <div class="page-head"><div><h1 data-no-i18n>${esc(inc.ref)}</h1>
        <p data-no-i18n>${esc(inc.attack_family)} · ${esc(inc.src_ip)} → ${esc(inc.equipment)}${inc.policy ? ' · ' + esc(inc.policy) : ''}</p>
        ${ctx.reported_by ? `<p class="small muted">${esc(t('Reported by {s}', { s: [ctx.reported_by, ctx.satom_incident].filter(Boolean).join(' ') }))}</p>` : ''}</div>
        <div class="page-actions">${write ? `
          <button type="button" class="btn" id="sn-rescore">${esc(t('Re-score'))}</button>
          <button type="button" class="btn" id="sn-explain">${esc(t('Explain (AI)'))}</button>
          <button type="button" class="btn" id="sn-propose">${esc(t('Propose action'))}</button>
          <button type="button" class="btn" id="sn-close">${esc(t('Decide'))}</button>` : ''}</div></div>
      <div class="kpis">
        ${VEYRS.kpi({ label: esc(t('Score')), value: `${esc(inc.score)}/100`, hint: esc(BL[inc.band] || inc.band) })}
        ${VEYRS.kpi({ label: esc(t('Status')), value: esc(SL[inc.status] || inc.status), hint: esc(t('Severity {s}', { s: inc.severity })) })}
        ${VEYRS.kpi({ label: esc(t('Events')), value: num(inc.event_count), hint: esc(t('{b} blocked, {p} not blocked', { b: inc.blocked_count, p: inc.passed_count })) })}
        ${VEYRS.kpi({ label: esc(t('First / last seen')), value: `<span style="font-size:15px">${esc(fmtDate(inc.first_seen))}</span>`, hint: esc(fmtDate(inc.last_seen)) })}
        ${VEYRS.kpi({ label: esc(t('Recommendation')), value: esc(inc.recommendation || '—'), hint: esc(t('deterministic policy engine')) })}
      </div>
      <div class="grid2 mt-3">
        <section class="card" aria-labelledby="sn-h-score"><h2 id="sn-h-score">${esc(t('Score breakdown'))}</h2>
          ${(inc.score_factors || []).length ? `<div class="table-wrap"><table><tbody>${inc.score_factors.map(f => `<tr>
            <td class="mono">${esc(f.factor)}</td><td class="num ${f.points < 0 ? 'sn-neg' : ''}">${f.points > 0 ? '+' : ''}${esc(f.points)}</td>
            <td class="small" data-no-i18n>${esc(f.detail || '')}</td></tr>`).join('')}</tbody></table></div>` : empty(t('No factor applied'))}
          ${(inc.notes || []).map(n => `<p class="small muted" data-no-i18n>${esc(n)}</p>`).join('')}
        </section>
        <section class="card" aria-labelledby="sn-h-impact"><h2 id="sn-h-impact">${esc(t('Affected infrastructure'))}</h2>
          <div class="table-wrap"><table><tbody>
            ${['box', 'vm', 'host', 'backend', 'traffic'].map(k => `<tr><td>${esc(L[k])}</td><td>${impactCell((inc.impact || {})[k])}</td></tr>`).join('')}
          </tbody></table></div>
          <h3 class="sub-h">${esc(t('Related assets'))}</h3>
          ${(inc.related_assets || []).length ? `<ul class="sn-list">${inc.related_assets.map(a => `<li><a href="#/assets/${esc(a.id)}" data-no-i18n>${esc(a.name)}</a> <span class="muted small">${esc(a.role === 'equipment' ? t('equipment') : t('target'))}</span></li>`).join('')}</ul>`
            : `<p class="small muted">${esc(t('No inventoried asset matched the equipment or the targets.'))}</p>`}
        </section>
      </div>
      <section class="card mt-3" aria-labelledby="sn-h-http"><h2 id="sn-h-http">${esc(t('WAF and HTTP outcomes'))}</h2>
        <p class="small">${esc(t('{n} attack event(s) in the window, {b} blocked by the appliance, {p} not blocked.', { n: ctx.event_count || 0, b: ctx.blocked_count || 0, p: ctx.passed_count || 0 }))}</p>
        ${http.classes ? `<div class="sn-chips">${Object.entries(http.classes).filter(([, v]) => v).map(([k, v]) => `<span class="chip">${esc(k)}: ${esc(v)}</span>`).join(' ')}</div>` : ''}
        ${http.evasion_suspected ? `<p class="sn-warn">${esc(t('{n} request(s) carrying an attack signature were answered 2xx and not blocked.', { n: http.success_on_attack }))}</p>` : ''}
        ${ctx.edge ? `<p class="small muted" data-no-i18n>${esc(t('Border'))}: ${esc(ctx.edge.checked ? (ctx.edge.corroborated ? t('a FortiGate logged this source ({n} entries)', { n: ctx.edge.hits }) : t('no FortiGate logged this source')) : t('not evaluated'))}</p>` : ''}
        <p class="small"><a href="#/events?q=${enc(`source.ip=${inc.src_ip} observer.name="${inc.equipment}"`)}">${esc(t('Open these events in Event search'))}</a></p>
      </section>
      <section class="card mt-3" aria-labelledby="sn-h-metrics"><h2 id="sn-h-metrics">${esc(t('Host, VM, hypervisor and backend metrics against their baseline'))}</h2>
        ${readings.length ? `<div class="table-wrap"><table>
          <thead><tr><th scope="col">${esc(t('Layer'))}</th><th scope="col">${esc(t('Series'))}</th><th scope="col" class="num">${esc(t('Peak'))}</th>
            <th scope="col" class="num">${esc(t('Baseline median'))}</th><th scope="col" class="num">${esc(t('Robust z'))}</th><th scope="col">${esc(t('Lag after T0'))}</th><th scope="col">${esc(t('Window'))}</th></tr></thead>
          <tbody>${readings.map(r => `<tr><td>${esc(L[r.layer] || r.layer)}</td><td data-no-i18n>${esc(r.label)}<div class="small muted">${esc(r.usable ? '' : t('baseline {state}', { state: r.state || 'missing' }))}</div></td>
            <td class="num">${num(r.peak)} ${esc(r.unit || '')}</td><td class="num">${num(r.median)}</td>
            <td class="num ${r.anomalous ? 'sn-neg' : ''}">${esc(r.deviation)}</td><td>${r.lag_s === null || r.lag_s === undefined ? '—' : esc(`+${r.lag_s}s`)}</td>
            <td>${seriesChart(r.points, r.median, r.label)}</td></tr>`).join('')}</tbody></table></div>`
          : empty(t('No metric reading'), t('Map metric queries to the assets in Settings -> Sentinel. Until then these layers are unknown, never zero.'))}
        ${(inc.layers_unknown || []).length ? `<p class="small muted">${esc(t('Not measured (unknown): {l}', { l: inc.layers_unknown.map(x => L[x] || x).join(', ') }))}</p>` : ''}
      </section>
      <section class="card mt-3" aria-labelledby="sn-h-cve"><h2 id="sn-h-cve">${esc(t('CVE context'))}</h2>
        ${(inc.cves || []).length ? `<div class="table-wrap"><table><tbody>${inc.cves.map(c => `<tr><td class="mono">${esc(c.cve)}</td>
          <td>${c.kev ? `<span class="pill pill-kev">KEV</span>` : ''} ${c.exploit_available ? esc(t('exploit available')) : ''}</td>
          <td class="num">${c.cvss === null || c.cvss === undefined ? '—' : esc(c.cvss)}</td>
          <td>${c.on_asset ? `<span class="pill sn-bad">${esc(t('open finding on a target'))}</span>` : esc(t('not open on the targets'))}</td></tr>`).join('')}</tbody></table></div>`
          : `<p class="small muted">${esc(t('The WAF attached no CVE to these events.'))}</p>`}
        ${((ctx.asset_findings || []).length) ? `<h3 class="sub-h">${esc(t('Open findings on the targets'))}</h3><ul class="sn-list">${ctx.asset_findings.slice(0, 10).map(f => `<li data-no-i18n><a href="#/findings/${esc(f.finding_id)}">${esc(f.title)}</a> ${f.kev ? '<span class="pill pill-kev">KEV</span>' : ''} <span class="muted small">${esc(f.cve || '')}</span></li>`).join('')}</ul>` : ''}
      </section>
      <section class="card mt-3" aria-labelledby="sn-h-ev"><h2 id="sn-h-ev">${esc(t('Evidence'))}</h2>
        <div class="table-wrap"><table>
          <thead><tr><th scope="col">${esc(t('Layer'))}</th><th scope="col">${esc(t('Claimed'))}</th><th scope="col" class="num">${esc(t('Observed'))}</th>
            <th scope="col" class="num">${esc(t('Baseline'))}</th><th scope="col">${esc(t('Source'))}</th><th scope="col">${esc(t('Confidence'))}</th><th scope="col">${esc(t('When'))}</th></tr></thead>
          <tbody>${ev.map(e => `<tr><td>${esc(L[e.layer] || e.layer)}</td><td class="small" data-no-i18n>${esc(e.claim)}</td>
            <td class="num">${num(e.observed)}${e.unit ? ' ' + esc(e.unit) : ''}</td><td class="num">${num(e.baseline)}</td>
            <td class="mono small">${esc(e.source)}</td><td><span class="pill ${e.confidence === 'unknown' ? 'sn-unknown' : ''}">${esc(e.confidence)}</span></td>
            <td class="small">${esc(fmtDate(e.ts))}</td></tr>`).join('')}</tbody></table></div>
      </section>
      <section class="card mt-3" aria-labelledby="sn-h-ai"><h2 id="sn-h-ai">${esc(t('AI explanation (opinion, not evidence)'))}</h2>
        ${ai.ok ? `<p data-no-i18n>${esc(ai.summary || '')}</p><p class="small muted">${esc(t('Assessment: {a} · model {m} · prompt {h}', { a: ai.assessment || '—', m: ai.model || '?', h: ai.prompt_hash || '' }))}</p>
          ${dis.differs ? `<p class="sn-warn">${esc(t('The model suggests {m}; the policy engine stands on {p}.', { m: dis.model, p: dis.policy || '—' }))}</p>` : ''}`
          : `<p class="small muted">${esc(ai.error ? t('No explanation: {e}', { e: ai.error }) : t('No explanation requested.'))}</p>`}
      </section>
      <section class="card mt-3" aria-labelledby="sn-h-act"><h2 id="sn-h-act">${esc(t('Proposals, execution, verification and rollback'))}</h2>
        <div id="sn-acts">${actionsTable(inc.actions || [], false)}</div>
        ${(inc.actions || []).map(a => controlsBlock(a)).join('')}
      </section>
      <div class="grid2 mt-3">
        <section class="card" aria-labelledby="sn-h-tl"><h2 id="sn-h-tl">${esc(t('Timeline'))}</h2>
          <ul class="sn-timeline">${(inc.timeline || []).map(x => `<li><span class="small muted">${esc(fmtDate(x.ts))}</span> <span class="pill">${esc(x.kind)}</span> <span data-no-i18n>${esc(x.text)}</span></li>`).join('')}</ul>
        </section>
        <section class="card" aria-labelledby="sn-h-audit"><h2 id="sn-h-audit">${esc(t('Audit trail'))}</h2>
          <ul class="sn-timeline">${(inc.audit || []).map(x => `<li><span class="small muted">${esc(fmtDate(x.at))}</span> <span class="mono small">${esc(x.action)}</span> <span class="small" data-no-i18n>${esc(x.actor)}</span></li>`).join('')}</ul>
        </section>
      </div>
      <section class="card mt-3" aria-labelledby="sn-h-sev"><h2 id="sn-h-sev">${esc(t('Severity evolution and similar incidents'))}</h2>
        <p class="small">${(inc.severity_history || []).map(h => `${esc(fmtDate(h.at))}: ${esc(h.severity)} / ${esc(h.score)}`).join(' → ') || '—'}</p>
        ${(inc.similar || []).length ? `<ul class="sn-list">${inc.similar.map(s => `<li><a href="#/sentinel/${esc(s.id)}" class="mono">${esc(s.ref)}</a> <span class="muted small">${esc(t('similarity {s}, {st}', { s: s.similarity, st: s.status }))}</span></li>`).join('')}</ul>` : ''}
      </section>`;
    const reload = () => incidentPage(el, id);
    wireActionButtons(el.querySelector('#sn-acts'), reload);
    const on = (sel, fn) => { const b = el.querySelector(sel); if (b) b.addEventListener('click', () => fn().catch(fail)); };
    on('#sn-rescore', async () => { await call('POST', `/sentinel/incidents/${enc(id)}/rescore`); reload(); });
    on('#sn-explain', async () => { const r = await call('POST', `/sentinel/incidents/${enc(id)}/explain`); VEYRS.toast(r.ok ? t('Explanation received') : t('No explanation: {e}', { e: r.error }), r.ok ? 'ok' : 'err'); reload(); });
    on('#sn-propose', async () => {
      const AL = ACTION_LABEL();
      const r = await VEYRS.modal({ title: t('Propose an action'), dismiss: t('Cancel'),
        body: `<div class="field"><label class="lbl" for="sn-pa">${esc(t('Action (closed catalog)'))}</label><select id="sn-pa" name="action_type">
          ${Object.entries(AL).map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join('')}</select></div>
          <div class="field"><label class="lbl" for="sn-pn">${esc(t('Note'))}</label><input id="sn-pn" name="note"></div>
          <p class="small muted">${esc(t('The proposal is recorded with all 13 control verdicts, whether or not they pass.'))}</p>`,
        actions: [{ label: t('Propose'), cls: 'btn-primary' }] });
      if (r === null || r === undefined) return;
      const a = await call('POST', `/sentinel/incidents/${enc(id)}/propose`, {
        action_type: document.getElementById('sn-pa') ? document.getElementById('sn-pa').value : 'block_ip',
        note: document.getElementById('sn-pn') ? document.getElementById('sn-pn').value : '' });
      VEYRS.toast(a.denied_controls.length ? t('Recorded; denied by: {c}', { c: a.denied_controls.join(', ') }) : t('Recorded; all controls passed'), a.denied_controls.length ? 'err' : 'ok');
      reload();
    });
    on('#sn-close', async () => {
      const r = await VEYRS.modal({ title: t('Decide on this incident'), dismiss: t('Cancel'),
        body: `<div class="field"><label class="lbl" for="sn-st">${esc(t('Status'))}</label><select id="sn-st">
            ${Object.entries(SL).map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join('')}</select></div>
          <div class="field"><label class="lbl" for="sn-fp">${esc(t('False-positive reason (required for a false positive)'))}</label><select id="sn-fp"><option value=""></option>
            ${(inc.fp_reasons || []).map(f => `<option value="${esc(f.key)}">${esc(t(f.label))}</option>`).join('')}</select></div>
          <div class="field"><label class="lbl" for="sn-nt">${esc(t('Note'))}</label><input id="sn-nt"></div>`,
        actions: [{ label: t('Save'), cls: 'btn-primary' }] });
      if (r === null || r === undefined) return;
      await call('POST', `/sentinel/incidents/${enc(id)}/status`, { status: document.getElementById('sn-st').value,
        fp_reason: document.getElementById('sn-fp').value, note: document.getElementById('sn-nt').value });
      reload();
    });
  }

  function controlsBlock(a) {
    const rows = (a.exec_checks && a.exec_checks.length ? a.exec_checks : a.checks) || [];
    const res = a.results || [];
    return `<details class="sn-controls mt-2"><summary>${esc(t('{action} on {target}: the 13 controls ({phase}) and verification', { action: a.action_type, target: a.target, phase: a.exec_checks && a.exec_checks.length ? t('at execution') : t('at proposal') }))}</summary>
      <ol class="sn-ctl">${rows.map(c => `<li>${verdictPill(c.status)} <strong>${esc(t(c.label))}</strong> <span class="small muted" data-no-i18n>${esc(c.detail)}</span></li>`).join('')}</ol>
      ${res.length ? `<div class="table-wrap"><table><tbody>${res.map(r => `<tr><td class="small">${esc(fmtDate(r.at))}</td><td class="mono small">${esc(r.phase)}</td>
        <td>${esc(r.verdict)}</td><td class="small" data-no-i18n>${esc(r.observed || '')}</td></tr>`).join('')}</tbody></table></div>` : ''}
    </details>`;
  }

  /* ── Settings -> Sentinel ─────────────────────────────────────────── */

  const TABS = () => [['posture', t('Mode and safety')], ['policies', t('Action policies')], ['devices', t('Devices')],
    ['metrics', t('Metrics endpoint')], ['peer', t('SATOM peer')], ['feed', t('FortiGate list')], ['settings', t('All settings')]];

  async function configPage(el, parts, params) {
    const tab = (params && (typeof params.get === 'function' ? params.get('tab') : params.tab)) || 'posture';
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Sentinel'))}</h1>
        <p>${esc(t('Detection is safe to switch on; execution is a separate, deliberate act. No setting here can disable a control, the TTL or the appliance-side expiry.'))}</p></div></div>
      <div class="tabs">${TABS().map(([k, l]) => `<button type="button" data-tab="${esc(k)}" class="${k === tab ? 'active' : ''}">${esc(l)}</button>`).join('')}</div>
      <div id="sn-cfg">${loading()}</div>`;
    el.querySelector('.tabs').addEventListener('click', ev => {
      const b = ev.target.closest('button[data-tab]');
      if (b) VEYRS.navigate(`#/sentinel-config?tab=${enc(b.dataset.tab)}`);
    });
    const box = el.querySelector('#sn-cfg');
    const admin = can('sentinel:admin');
    const rerender = () => configPage(el, parts, { tab });
    try {
      if (tab === 'posture') await postureTab(box, admin, rerender);
      else if (tab === 'policies') await policiesTab(box, admin, rerender);
      else if (tab === 'devices') await devicesTab(box, admin, rerender);
      else if (tab === 'metrics') await metricsTab(box, admin, rerender);
      else if (tab === 'peer') await peerTab(box, admin, rerender);
      else if (tab === 'feed') await feedTab(box, admin, rerender);
      else await settingsTab(box, admin, rerender);
    } catch (e) { box.innerHTML = ''; fail(e); }
  }

  async function postureTab(box, admin, rerender) {
    const [cat, st] = await Promise.all([VEYRS.api('/sentinel/catalog'), VEYRS.api('/sentinel/settings')]);
    const v = st.values;
    box.innerHTML = `
      <section class="card"><h2>${esc(t('Kill switch'))}</h2>
        <p>${v.response_enabled ? esc(t('Response armed: approved or autonomous actions may execute after the 13 controls pass again in the responder.')) : esc(t('Disarmed: Sentinel proposes and executes nothing. Expiry and rollback keep running.'))}</p>
        ${admin ? `<button type="button" class="btn ${v.response_enabled ? 'btn-danger' : 'btn-primary'}" id="sn-kill">${esc(v.response_enabled ? t('Disarm (kill switch)') : t('Arm the response engine'))}</button>` : ''}
      </section>
      <section class="card mt-3"><h2>${esc(t('Operating mode'))}</h2>
        <p class="small muted">${esc(t('A mode is a preset over the real settings; it is derived from them, never stored. Edit one value and the mode reads Custom.'))}</p>
        <div class="sn-modes">${cat.modes.map(m => `<div class="card sn-mode ${m.active ? 'sn-mode-on' : ''}">
          <h3>${esc(t(m.label))} ${m.active ? `<span class="pill sn-ok">${esc(t('active'))}</span>` : ''}</h3>
          <p class="small">${esc(t(m.summary))}</p><p class="small sn-warn">${esc(t(m.risk))}</p>
          ${m.differs.length && !m.active ? `<p class="small muted">${esc(t('Differs in: {k}', { k: m.differs.join(', ') }))}</p>` : ''}
          ${admin && !m.active ? `<button type="button" class="btn btn-sm" data-mode="${esc(m.key)}" data-ack="${m.requires_ack ? '1' : ''}">${esc(t('Apply'))}</button>` : ''}
        </div>`).join('')}</div>
        <p class="small">${esc(t('Current: {m}', { m: cat.mode }))}${st.risk_ack && st.risk_ack.by ? ' · ' + esc(t('Ultra high acknowledged by {who} at {when}', { who: st.risk_ack.by, when: fmtDate(st.risk_ack.at) })) : ''}</p>
      </section>
      <section class="card mt-3"><h2>${esc(t('The 13 controls'))}</h2>
        <ol class="sn-ctl">${cat.controls.map(c => `<li><strong>${esc(t(c.label))}</strong> <span class="mono small">${esc(c.key)}</span><div class="small muted">${esc(t(c.why))}</div></li>`).join('')}</ol>
      </section>
      <section class="card mt-3"><h2>${esc(t('Scoring weights'))}</h2>
        <div class="table-wrap"><table><tbody>${cat.weights.map(w => `<tr><td class="mono">${esc(w.factor)}</td><td class="num ${w.points < 0 ? 'sn-neg' : ''}">${w.points > 0 ? '+' : ''}${esc(w.points)}</td><td class="small">${esc(t(w.label))}</td></tr>`).join('')}</tbody></table></div>
      </section>`;
    const kill = box.querySelector('#sn-kill');
    if (kill) kill.addEventListener('click', async () => {
      try { await call('PUT', '/sentinel/settings', { values: { response_enabled: !v.response_enabled } }); VEYRS.toast(t('Saved'), 'ok'); rerender(); } catch (e) { fail(e); }
    });
    box.querySelectorAll('button[data-mode]').forEach(b => b.addEventListener('click', async () => {
      let acknowledge = null;
      if (b.dataset.ack) {
        const r = await VEYRS.modal({ title: t('Ultra high: explicit risk acknowledgement'), dismiss: t('Cancel'),
          body: `<p>${esc(t('Type the sentence below exactly. Autonomous blocking acts without an approval.'))}</p><p class="mono small">${esc(cat.ack_text)}</p>
            <div class="field"><label class="lbl" for="sn-ack">${esc(t('Acknowledgement'))}</label><input id="sn-ack"></div>`,
          actions: [{ label: t('Apply Ultra high'), cls: 'btn-danger' }] });
        if (r === null || r === undefined) return;
        acknowledge = document.getElementById('sn-ack') ? document.getElementById('sn-ack').value : '';
      }
      try { await call('POST', '/sentinel/mode', { mode: b.dataset.mode, acknowledge }); VEYRS.toast(t('Mode applied'), 'ok'); rerender(); } catch (e) { fail(e); }
    }));
  }

  async function policiesTab(box, admin, rerender) {
    const cat = await VEYRS.api('/sentinel/catalog');
    const AL = ACTION_LABEL();
    const spec = Object.fromEntries(cat.actions.map(a => [a.key, a]));
    box.innerHTML = `<p class="small muted">${esc(t('Level: 0 observe, 1 recommend (a person applies it), 2 one approval, 3 autonomous. The catalog ceiling always wins.'))}</p>
      <div class="table-wrap"><table>
      <thead><tr><th scope="col">${esc(t('Action'))}</th><th scope="col">${esc(t('Enabled'))}</th><th scope="col">${esc(t('Level'))}</th><th scope="col">${esc(t('Score floor'))}</th>
        <th scope="col">${esc(t('TTL (min)'))}</th><th scope="col">${esc(t('Max TTL (min)'))}</th><th scope="col">${esc(t('Per hour'))}</th><th scope="col">${esc(t('Blast radius'))}</th><th scope="col"><span class="sr-only">${esc(t('Save'))}</span></th></tr></thead>
      <tbody>${cat.policies.map(p => `<tr data-a="${esc(p.action_type)}">
        <td>${esc(AL[p.action_type] || p.action_type)}<div class="small muted">${esc(spec[p.action_type] ? t(spec[p.action_type].summary) : '')}</div></td>
        <td><input type="checkbox" name="enabled" ${p.enabled ? 'checked' : ''} ${admin ? '' : 'disabled'} aria-label="${esc(t('Enabled'))}"></td>
        <td><input type="number" name="level" min="0" max="${esc(p.max_level)}" value="${esc(p.level)}" ${admin ? '' : 'disabled'} aria-label="${esc(t('Level'))}"></td>
        <td><input type="number" name="min_confidence" min="0" max="100" value="${esc(p.min_confidence)}" ${admin ? '' : 'disabled'} aria-label="${esc(t('Score floor'))}"></td>
        <td><input type="number" name="ttl_minutes" min="0" value="${esc(p.ttl_minutes)}" ${admin ? '' : 'disabled'} aria-label="${esc(t('TTL (min)'))}"></td>
        <td><input type="number" name="max_ttl_minutes" min="1" value="${esc(p.max_ttl_minutes)}" ${admin ? '' : 'disabled'} aria-label="${esc(t('Max TTL (min)'))}"></td>
        <td><input type="number" name="max_per_hour" min="0" value="${esc(p.max_per_hour)}" ${admin ? '' : 'disabled'} aria-label="${esc(t('Per hour'))}"></td>
        <td class="small">${esc(spec[p.action_type] ? t(spec[p.action_type].blast) : '')}</td>
        <td>${admin ? `<button type="button" class="btn btn-sm" data-save="${esc(p.action_type)}">${esc(t('Save'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`;
    box.querySelectorAll('button[data-save]').forEach(b => b.addEventListener('click', async () => {
      const row = b.closest('tr');
      const g = n => row.querySelector(`[name="${n}"]`);
      try {
        await call('PUT', `/sentinel/policies/${enc(b.dataset.save)}`, { enabled: g('enabled').checked, level: Number(g('level').value),
          min_confidence: Number(g('min_confidence').value), ttl_minutes: Number(g('ttl_minutes').value),
          max_ttl_minutes: Number(g('max_ttl_minutes').value), max_per_hour: Number(g('max_per_hour').value) });
        VEYRS.toast(t('Saved'), 'ok'); rerender();
      } catch (e) { fail(e); }
    }));
  }

  async function devicesTab(box, admin, rerender) {
    const r = await VEYRS.api('/sentinel/devices');
    const resp = (r.responder || [])[0];
    box.innerHTML = `
      <section class="card"><h2>${esc(t('Responder credentials'))}</h2>
        <p class="small">${esc(t('Device write credentials live only in the responder\'s root-owned file, loaded by its own unit; the API cannot read them and never shows them. Status below, without values.'))}</p>
        ${resp ? `<p>${resp.credentials_ok ? `<span class="pill sn-ok">${esc(t('loaded'))}</span>` : `<span class="pill sn-bad">${esc(t('refused'))}</span>`}
          ${esc(t('{n} device reference(s) present · last tick {when} as {user}', { n: resp.credential_refs_count, when: fmtDate(resp.last_tick_at), user: resp.run_as || '?' }))}</p>
          ${(resp.credential_problems || []).map(p => `<p class="small sn-warn" data-no-i18n>${esc(p)}</p>`).join('')}`
          : `<p class="small sn-warn">${esc(t('The responder has never run: nothing can execute and nothing expires on the VEYRS side.'))}</p>`}
      </section>
      <div class="row-between mt-3"><h2 class="m-0">${esc(t('WAF devices'))}</h2>${admin ? `<button type="button" class="btn btn-primary" id="sn-dev-add">${esc(t('Add device'))}</button>` : ''}</div>
      ${(r.items || []).length ? `<div class="table-wrap"><table>
        <thead><tr><th scope="col">${esc(t('Device'))}</th><th scope="col">${esc(t('Events name'))}</th><th scope="col">${esc(t('Policies'))}</th>
          <th scope="col">${esc(t('Credential'))}</th><th scope="col">${esc(t('Capability check'))}</th><th scope="col"><span class="sr-only">${esc(t('Actions'))}</span></th></tr></thead>
        <tbody>${r.items.map(d => `<tr>
          <td data-no-i18n><strong>${esc(d.name)}</strong> <span class="muted small">${esc(d.product)}</span><div class="small muted mono">${esc(d.base_url || '')}</div></td>
          <td data-no-i18n class="mono">${esc(d.observer_name)}</td><td data-no-i18n class="small">${esc((d.policies || []).join(', '))}</td>
          <td>${d.credential_ref ? `<span class="mono small">${esc(d.credential_ref)}</span> ${d.credential_present === true ? `<span class="pill sn-ok">${esc(t('present'))}</span>` : d.credential_present === false ? `<span class="pill sn-bad">${esc(t('missing'))}</span>` : ''}` : '—'}</td>
          <td>${capCell(d)}</td>
          <td class="nowrap">${admin ? `<button type="button" class="btn btn-sm" data-check="${esc(d.id)}">${esc(t('Check now'))}</button>
            <button type="button" class="btn btn-sm btn-danger" data-del="${esc(d.id)}">${esc(t('Remove'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
        : empty(t('No device'), t('Add the FortiWeb appliances Sentinel may verify and act on.'))}`;
    const add = box.querySelector('#sn-dev-add');
    if (add) add.addEventListener('click', async () => {
      const res = await VEYRS.modal({ title: t('Add device'), wide: true, dismiss: t('Cancel'),
        body: `<div class="form-grid">
          <div class="field"><label class="lbl" for="sd-name">${esc(t('Name'))}</label><input id="sd-name"></div>
          <div class="field"><label class="lbl" for="sd-obs">${esc(t('Name in its events (observer.name)'))}</label><input id="sd-obs"></div>
          <div class="field"><label class="lbl" for="sd-url">${esc(t('Management URL'))}</label><input id="sd-url" placeholder="https://198.51.100.5"></div>
          <div class="field"><label class="lbl" for="sd-ref">${esc(t('Credential reference (key in the responder file)'))}</label><input id="sd-ref"></div>
          <div class="field"><label class="lbl" for="sd-pol">${esc(t('Server policies to verify (comma separated)'))}</label><input id="sd-pol"></div>
          <div class="field"><label class="lbl" for="sd-prod">${esc(t('Product'))}</label><select id="sd-prod"><option value="fortiweb">FortiWeb</option><option value="fortiadc">FortiADC</option></select></div>
        </div>`, actions: [{ label: t('Add'), cls: 'btn-primary' }] });
      if (res === null || res === undefined) return;
      const g = id => (document.getElementById(id) || {}).value || '';
      try {
        await call('POST', '/sentinel/devices', { name: g('sd-name'), observer_name: g('sd-obs') || g('sd-name'), base_url: g('sd-url') || null,
          credential_ref: g('sd-ref') || null, product: g('sd-prod') || 'fortiweb', policies: g('sd-pol').split(',').map(x => x.trim()).filter(Boolean) });
        rerender();
      } catch (e) { fail(e); }
    });
    box.querySelectorAll('button[data-check]').forEach(b => b.addEventListener('click', async () => {
      try { await call('POST', `/sentinel/devices/${enc(b.dataset.check)}/check`); VEYRS.toast(t('Check requested: the responder verifies the device (read-only) on its next tick.'), 'ok'); rerender(); } catch (e) { fail(e); }
    }));
    box.querySelectorAll('button[data-del]').forEach(b => b.addEventListener('click', async () => {
      try { await call('DELETE', `/sentinel/devices/${enc(b.dataset.del)}`); rerender(); } catch (e) { fail(e); }
    }));
  }

  function capCell(d) {
    if (!d.capability_checked_at) return `<span class="pill sn-unknown">${esc(t('never verified'))}</span>${d.capability_requested_at ? `<div class="small muted">${esc(t('requested'))}</div>` : ''}`;
    const c = d.capability || {};
    const pols = Object.entries(c.policies || {});
    return `<div class="small">${c.list && c.list.ok ? `<span class="pill sn-ok">${esc(t('list ok'))}</span>` : `<span class="pill sn-bad">${esc(t('list'))}</span>`}
      ${pols.map(([p, m]) => `<div data-no-i18n>${esc(p)}: ${Object.entries(m).map(([k, x]) => `${esc(k)} ${x.ok ? '✓' : '✗'}`).join(' · ')}</div>`).join('')}
      <div class="muted">${esc(fmtDate(d.capability_checked_at))}</div>${c.list && !c.list.ok ? `<div class="sn-warn" data-no-i18n>${esc(c.list.reason)}</div>` : ''}</div>`;
  }

  async function metricsTab(box, admin, rerender) {
    const [st, mq] = await Promise.all([VEYRS.api('/sentinel/settings'), VEYRS.api('/sentinel/metric-queries')]);
    box.innerHTML = `
      <section class="card"><h2>${esc(t('Endpoint'))}</h2>
        <div class="form-grid">
          <div class="field"><label class="lbl" for="sm-url">${esc(t('VictoriaMetrics / Prometheus base URL'))}</label><input id="sm-url" value="${esc(st.values.metrics_url)}" ${admin ? '' : 'disabled'}></div>
          <div class="field"><label class="lbl" for="sm-tok">${esc(t('Bearer token (stored sealed, never shown)'))}</label><input id="sm-tok" type="password" autocomplete="new-password" placeholder="${esc(st.metrics_token_set ? t('set') : t('not set'))}" ${admin ? '' : 'disabled'}></div>
          <div class="form-actions">${admin ? `<button type="button" class="btn btn-primary" id="sm-save">${esc(t('Save'))}</button>` : ''}
            <button type="button" class="btn" id="sm-test">${esc(t('Test'))}</button></div>
        </div><div id="sm-out" class="small" aria-live="polite"></div>
      </section>
      <section class="card mt-3"><div class="row-between"><h2 class="m-0">${esc(t('Metric queries per asset'))}</h2>${admin ? `<button type="button" class="btn" id="sm-add">${esc(t('Add query'))}</button>` : ''}</div>
        <p class="small muted">${esc(t('Kinds: proxmox and esxi are the hypervisor layer; host, vm and backend the target; traffic the request rate. A layer without a query is unknown.'))}</p>
        ${(mq.items || []).length ? `<div class="table-wrap"><table><tbody>${mq.items.map(m => `<tr><td><a href="#/assets/${esc(m.asset_id)}">${esc(t('asset'))}</a></td><td class="mono">${esc(m.kind)}</td><td data-no-i18n>${esc(m.label)}</td>
          <td class="mono small" data-no-i18n>${esc(m.query)}</td><td>${admin ? `<button type="button" class="btn btn-sm btn-danger" data-mqdel="${esc(m.id)}">${esc(t('Remove'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
          : empty(t('No metric query'), '')}
      </section>`;
    const save = box.querySelector('#sm-save');
    if (save) save.addEventListener('click', async () => {
      try {
        await call('PUT', '/sentinel/settings', { values: { metrics_url: box.querySelector('#sm-url').value.trim() },
          metrics_token: box.querySelector('#sm-tok').value || null });
        VEYRS.toast(t('Saved'), 'ok'); rerender();
      } catch (e) { fail(e); }
    });
    box.querySelector('#sm-test').addEventListener('click', async () => {
      try { const h = await VEYRS.api('/sentinel/metrics/health'); box.querySelector('#sm-out').textContent = `${h.up ? t('Up') : t('Down')}: ${h.detail}`; } catch (e) { fail(e); }
    });
    const add = box.querySelector('#sm-add');
    if (add) add.addEventListener('click', async () => {
      const r = await VEYRS.modal({ title: t('Add metric query'), wide: true, dismiss: t('Cancel'),
        body: `<div class="form-grid">
          <div class="field"><label class="lbl" for="mq-a">${esc(t('Asset id'))}</label><input id="mq-a"></div>
          <div class="field"><label class="lbl" for="mq-k">${esc(t('Kind'))}</label><select id="mq-k">${['proxmox', 'esxi', 'host', 'vm', 'backend', 'traffic'].map(k => `<option>${esc(k)}</option>`).join('')}</select></div>
          <div class="field"><label class="lbl" for="mq-l">${esc(t('Label'))}</label><input id="mq-l"></div>
          <div class="field"><label class="lbl" for="mq-u">${esc(t('Unit'))}</label><input id="mq-u"></div>
          <div class="field"><label class="lbl" for="mq-q">${esc(t('Query (PromQL / MetricsQL)'))}</label><input id="mq-q" class="mono"></div></div>`,
        actions: [{ label: t('Add'), cls: 'btn-primary' }] });
      if (r === null || r === undefined) return;
      const g = id => (document.getElementById(id) || {}).value || '';
      try { await call('POST', '/sentinel/metric-queries', { asset_id: g('mq-a'), kind: g('mq-k'), label: g('mq-l'), unit: g('mq-u'), query: g('mq-q') }); rerender(); } catch (e) { fail(e); }
    });
    box.querySelectorAll('button[data-mqdel]').forEach(b => b.addEventListener('click', async () => {
      try { await call('DELETE', `/sentinel/metric-queries/${enc(b.dataset.mqdel)}`); rerender(); } catch (e) { fail(e); }
    }));
  }

  async function peerTab(box, admin, rerender) {
    const r = await VEYRS.api('/sentinel/peer');
    const p = r.peer;
    box.innerHTML = `
      <section class="card"><h2>${esc(t('SATOM peer'))}</h2>
        <p class="small">${esc(t('When VEYRS and SATOM share appliances, VEYRS is the active responder and asks SATOM to delegate response (alert only), verified by reading it back. VEYRS will not arm, and control 13 denies every execution, while SATOM reports an active responder. Returning response to SATOM is a manual, audited act.'))}</p>
        ${p ? `<p>${esc(t('State: {s}', { s: p.state }))} · ${esc(t('responder active: {a}', { a: p.responder_active === null ? t('unknown') : p.responder_active ? t('yes') : t('no') }))} · ${esc(t('last read {when}', { when: fmtDate(p.last_checked_at) }))}</p>
          <p class="small muted" data-no-i18n>${esc(p.last_detail || '')}</p>
          ${p.state === 'reverted' ? `<p class="sn-warn">${esc(t('Reverted to SATOM by {who}: {why}', { who: p.reverted_by_label || '?', why: p.revert_reason || '' }))}</p>` : ''}` : `<p class="small muted">${esc(t('No peer configured.'))}</p>`}
        ${admin ? `<div class="form-grid">
          <div class="field"><label class="lbl" for="sp-url">${esc(t('SATOM base URL'))}</label><input id="sp-url" value="${esc(p ? p.url : '')}"></div>
          <div class="field"><label class="lbl" for="sp-tok">${esc(t('API token (stored sealed, never shown)'))}</label><input id="sp-tok" type="password" autocomplete="new-password" placeholder="${esc(p && p.token_set ? t('set') : t('not set'))}"></div>
          <div class="form-actions"><button type="button" class="btn btn-primary" id="sp-save">${esc(t('Save'))}</button>
            ${p ? `<button type="button" class="btn" id="sp-sync">${esc(t('Read now'))}</button>
            ${p.state === 'reverted' ? `<button type="button" class="btn" id="sp-redel">${esc(t('Clear the revert'))}</button>` : `<button type="button" class="btn btn-danger" id="sp-revert">${esc(t('Return response to SATOM'))}</button>`}` : ''}</div>
        </div>` : ''}
      </section>
      <section class="card mt-3"><h2>${esc(t('Coordination record'))}</h2>
        <ul class="sn-timeline">${(r.history || []).map(h => `<li><span class="small muted">${esc(fmtDate(h.ts))}</span> <span class="mono small">${esc(h.kind)}</span> ${esc(h.peer_state)} <span class="small" data-no-i18n>${esc(h.detail || '')} · ${esc(h.actor_label)}</span></li>`).join('')}</ul>
      </section>`;
    const on = (sel, fn) => { const b = box.querySelector(sel); if (b) b.addEventListener('click', () => fn().then(rerender).catch(fail)); };
    on('#sp-save', () => call('PUT', '/sentinel/peer', { url: box.querySelector('#sp-url').value.trim(), token: box.querySelector('#sp-tok').value || null }));
    on('#sp-sync', () => call('POST', '/sentinel/peer/sync'));
    on('#sp-redel', () => call('POST', '/sentinel/peer/redelegate'));
    on('#sp-revert', async () => {
      const res = await VEYRS.modal({ title: t('Return response to SATOM'), dismiss: t('Cancel'),
        body: `<p>${esc(t('VEYRS is disarmed now. SATOM is NOT re-armed automatically: a person does that in SATOM.'))}</p>
          <div class="field"><label class="lbl" for="sp-why">${esc(t('Reason (recorded)'))}</label><input id="sp-why"></div>`,
        actions: [{ label: t('Return response'), cls: 'btn-danger' }] });
      if (res === null || res === undefined) throw new Error(t('Cancelled'));
      return call('POST', '/sentinel/peer/revert', { reason: (document.getElementById('sp-why') || {}).value || '' });
    });
  }

  async function feedTab(box, admin, rerender) {
    const f = await VEYRS.api('/sentinel/feed');
    box.innerHTML = `<section class="card"><h2>${esc(t('FortiGate external block list'))}</h2>
      <p class="small">${esc(t('A read-only list a FortiGate external connector fetches. VEYRS never writes to a FortiGate; the deny policy that references the list is yours. Entries are the addresses currently blocked on a FortiWeb, within their TTL, rendered at every fetch.'))}</p>
      <p>${f.enabled ? `<span class="pill sn-ok">${esc(t('published'))}</span>` : `<span class="pill">${esc(t('not published'))}</span>`} ${f.token_set ? esc(t('token set, rotated {when}', { when: fmtDate(f.rotated_at) })) : esc(t('no token: the URL answers 404'))}</p>
      <p class="mono small" data-no-i18n>${esc(f.path)}</p>
      ${admin ? `<button type="button" class="btn" id="sf-rot">${esc(t('Rotate token'))}</button>` : ''}
      <div id="sf-out" class="mt-2"></div>
      <h3 class="sub-h">${esc(t('Preview'))}</h3><pre class="sn-pre" data-no-i18n>${esc(f.preview)}</pre></section>`;
    const rot = box.querySelector('#sf-rot');
    if (rot) rot.addEventListener('click', async () => {
      try {
        const r = await call('POST', '/sentinel/feed/rotate');
        box.querySelector('#sf-out').innerHTML = `<p class="sn-warn">${esc(t('Copy this URL now; it is shown once. The previous URL stopped working.'))}</p><p class="mono small" data-no-i18n>${esc(r.path)}</p>`;
      } catch (e) { fail(e); }
    });
  }

  async function settingsTab(box, admin) {
    const st = await VEYRS.api('/sentinel/settings');
    box.innerHTML = `${(st.protect_errors || []).length ? `<p class="sn-warn">${esc(t('Never-block list lines that do not parse (every block is denied until fixed): {l}', { l: st.protect_errors.join(', ') }))}</p>` : ''}
      <form id="sn-set">${st.groups.map(g => `<section class="card mt-3"><h2>${esc(t(g.label))}</h2><div class="form-grid">${g.settings.map(s => field(s, admin)).join('')}</div></section>`).join('')}
      ${admin ? `<div class="form-actions mt-3"><button type="submit" class="btn btn-primary">${esc(t('Save'))}</button></div>` : ''}</form>`;
    const form = box.querySelector('#sn-set');
    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      const values = {};
      st.groups.forEach(g => g.settings.forEach(s => {
        const f = form.querySelector(`[name="${s.key}"]`);
        if (!f) return;
        values[s.key] = s.kind === 'bool' ? f.checked : (s.kind === 'int' || s.kind === 'float') ? Number(f.value) : f.value;
      }));
      try { await call('PUT', '/sentinel/settings', { values }); VEYRS.toast(t('Saved'), 'ok'); } catch (e) { fail(e); }
    });
  }

  function field(s, admin) {
    const id = `sns-${s.key}`;
    const dis = admin ? '' : 'disabled';
    let input;
    if (s.kind === 'bool') input = `<input type="checkbox" id="${id}" name="${esc(s.key)}" ${s.value ? 'checked' : ''} ${dis}>`;
    else if (s.kind === 'choice') input = `<select id="${id}" name="${esc(s.key)}" ${dis}>${s.choices.map(c => `<option ${c === s.value ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select>`;
    else if (s.kind === 'text') input = `<textarea id="${id}" name="${esc(s.key)}" rows="4" class="mono" ${dis}>${esc(s.value)}</textarea>`;
    else input = `<input id="${id}" name="${esc(s.key)}" value="${esc(s.value)}" ${s.kind === 'int' || s.kind === 'float' ? `type="number" step="any" min="${esc(s.min ?? '')}" max="${esc(s.max ?? '')}"` : ''} ${dis}>`;
    return `<div class="field"><label class="lbl" for="${id}">${esc(t(s.label))}</label>${input}<div class="small muted">${esc(t(s.help || ''))}</div></div>`;
  }

  VEYRS.registerModule({
    key: 'sentinel',
    nav: [
      { group: 'secops', groupLabel: t('Security operations'), groupIco: 'search',
        path: 'sentinel', label: t('Sentinel'), ico: 'sentinel', perm: 'sentinel:read' },
    ],
    configure: [
      { path: 'sentinel-config', label: t('Sentinel'), ico: 'sentinel', perm: 'sentinel:read',
        sec: 'Policies & automation', blurb: t('Mode, kill switch, policies, devices, metrics endpoint, SATOM peer, FortiGate list.') },
    ],
    icons: { sentinel: '<path d="M12 3l7 3v5c0 4.4-3 8.3-7 9.5C8 19.3 5 15.4 5 11V6l7-3z"/><path d="M9 12l2 2 4-4"/>' },
    routes: { 'sentinel': consolePage, 'sentinel-config': configPage },
  });
})();
