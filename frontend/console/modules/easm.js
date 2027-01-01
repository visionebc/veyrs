/* VEYRS Console -- External attack surface (EASM) module.
 *
 * Overview, discovered hosts/services/certificates/changes, host detail with
 * promote/link, and the configuration of authorized scopes (DNS verification,
 * attestation, schedules, rate limits, exclusions) and settings.
 * Plain JS on the console contract (window.VEYRS): no framework, no inline
 * style or handler, every value escaped, every UI string through VEYRS.t and
 * listed in i18n/en/easm.json.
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
  const qp = (params, k) => (params && typeof params.get === 'function' ? params.get(k) : (params || {})[k]) || null;
  const list = v => (Array.isArray(v) ? v : []);
  const splitList = s => String(s || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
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

  const CLASS_LABEL = { known: t('Known asset'), unknown: t('Not in the register'), forgotten: t('Retired but answering') };
  const CLASS_PILL = { known: 'st-ok', unknown: 'st-warn', forgotten: 'st-failed' };
  const STATUS_PILL = { verified: 'st-ok', attested: 'st-ok', pending: 'st-warn', lapsed: 'st-failed', revoked: 'st-neutral' };
  const classPill = c => `<span class="pill ${CLASS_PILL[c] || 'st-neutral'}">${esc(CLASS_LABEL[c] || c || '—')}</span>`;
  const statusPill = s => `<span class="pill ${STATUS_PILL[s] || 'st-neutral'}">${esc(lbl(s || 'unknown'))}</span>`;
  const sev = s => VEYRS.sevPill(s === 'info' ? 'informational' : s);

  function collect(root) {
    const out = {};
    root.querySelectorAll('[name]').forEach(f => { out[f.name] = f.type === 'checkbox' ? f.checked : f.value; });
    return out;
  }
  async function formModal({ title, submitLabel, body, submit }) {
    const fid = uid('easmf');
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
  const checkbox = (name, label, on) => `<label class="opt"><input type="checkbox" name="${esc(name)}"${on ? ' checked' : ''}> ${esc(label)}</label>`;

  /* ── Overview + inventory ────────────────────────────────────────────── */

  const TABS = [['hosts', t('Hosts')], ['services', t('Services')], ['certificates', t('Certificates')], ['changes', t('Changes')]];

  async function mainPage(el, parts, params) {
    const tab = qp(params, 'tab') || 'hosts';
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('External attack surface'))}</h1>
        <p>${esc(t('What the internet sees of the organization, discovered from the scan agent inside the authorized scopes only.'))}</p></div>
        <div class="page-actions">${can('easm:admin') ? `<a class="btn" href="#/easm-scopes">${esc(t('Scopes and settings'))}</a>` : ''}</div></div>
      <div id="easm-kpis">${loading()}</div>
      <div class="tabs" role="tablist">${TABS.map(([k, l]) => `<button type="button" role="tab" data-tab="${k}" class="${k === tab ? 'active' : ''}" aria-selected="${k === tab}">${esc(l)}</button>`).join('')}</div>
      <div id="easm-body">${loading()}</div>`;
    el.querySelector('.tabs').addEventListener('click', e => {
      const b = e.target.closest('button[data-tab]');
      if (b) VEYRS.navigate(`#/easm?tab=${b.dataset.tab}`);
    });
    VEYRS.api('/easm/overview').then(o => {
      const h = o.hosts || {};
      el.querySelector('#easm-kpis').innerHTML = `<div class="kpis">
        ${VEYRS.kpi({ label: esc(t('Known hosts')), value: VEYRS.fmtNum(h.known || 0) })}
        ${VEYRS.kpi({ label: esc(t('Not in the register')), value: VEYRS.fmtNum(h.unknown || 0), tone: h.unknown ? 'warn' : '' })}
        ${VEYRS.kpi({ label: esc(t('Retired but answering')), value: VEYRS.fmtNum(h.forgotten || 0), tone: h.forgotten ? 'crit' : '' })}
        ${VEYRS.kpi({ label: esc(t('Open services')), value: VEYRS.fmtNum(o.open_services || 0),
          hint: esc(t('{n} exposed databases or remote access', { n: o.exposed_services || 0 })) })}
        ${VEYRS.kpi({ label: esc(t('Admin interfaces')), value: VEYRS.fmtNum(o.admin_interfaces || 0), tone: o.admin_interfaces ? 'warn' : '' })}
        ${VEYRS.kpi({ label: esc(t('Certificates expiring in 30 days')), value: VEYRS.fmtNum(o.certificates_expiring_30d || 0) })}
        ${VEYRS.kpi({ label: esc(t('Changes in 7 days')), value: VEYRS.fmtNum(o.changes_7d || 0),
          hint: esc(t('{n} open EASM findings', { n: o.open_findings || 0 })) })}
      </div>`;
    }).catch(e => { el.querySelector('#easm-kpis').innerHTML = ''; fail(e); });
    const body = el.querySelector('#easm-body');
    try {
      if (tab === 'services') await servicesTab(body);
      else if (tab === 'certificates') await certsTab(body);
      else if (tab === 'changes') await changesTab(body);
      else await hostsTab(body, params);
    } catch (e) { body.innerHTML = ''; fail(e); }
  }

  async function hostsTab(box, params) {
    const c0 = qp(params, 'classification') || '', q0 = qp(params, 'q') || '';
    box.innerHTML = `<form class="filters" id="easm-hf" role="search">
        <label class="filter-inline">${esc(t('Classification'))}
          <select name="classification"><option value="">${esc(t('All'))}</option>${Object.keys(CLASS_LABEL).map(k => `<option value="${k}"${k === c0 ? ' selected' : ''}>${esc(CLASS_LABEL[k])}</option>`).join('')}</select></label>
        <label class="filter-inline">${esc(t('Kind'))}
          <select name="kind"><option value="">${esc(t('All'))}</option><option value="domain">${esc(t('Name'))}</option><option value="ip">${esc(t('Address'))}</option><option value="bucket">${esc(t('Cloud storage'))}</option></select></label>
        <input type="search" name="q" value="${esc(q0)}" placeholder="${esc(t('Search names and addresses'))}" aria-label="${esc(t('Search names and addresses'))}">
        <button type="submit" class="btn">${esc(t('Apply'))}</button></form>
      <div id="easm-hl">${loading()}</div>`;
    const form = box.querySelector('#easm-hf'), out = box.querySelector('#easm-hl');
    async function load() {
      const f = collect(form), qs = new URLSearchParams({ limit: '500' });
      ['classification', 'kind'].forEach(k => { if (f[k]) qs.set(k, f[k]); });
      if (String(f.q || '').trim()) qs.set('q', f.q.trim());
      const d = await VEYRS.api('/easm/hosts?' + qs.toString());
      const items = list(d.items);
      out.dataset.total = d.total;
      if (!items.length) { out.innerHTML = empty(t('Nothing discovered yet'), t('Authorize a scope and run discovery from an agent.')); return; }
      out.innerHTML = `<p class="small muted">${esc(t('{n} hosts', { n: d.total }))}</p><div class="table-wrap"><table>
        <thead><tr><th scope="col">${esc(t('Host'))}</th><th scope="col">${esc(t('Classification'))}</th><th scope="col">${esc(t('Addresses'))}</th>
          <th scope="col">${esc(t('Open ports'))}</th><th scope="col">${esc(t('Technologies'))}</th><th scope="col">${esc(t('Status'))}</th><th scope="col">${esc(t('Last seen'))}</th></tr></thead>
        <tbody>${items.map(h => `<tr class="easm-row" tabindex="0" data-id="${esc(h.id)}">
          <td><a href="#/easm-host/${esc(h.id)}" class="mono">${esc(h.name)}</a>${h.admin_interfaces.length ? `<div class="small easm-admin">${esc(t('Admin interface: {names}', { names: h.admin_interfaces.join(', ') }))}</div>` : ''}</td>
          <td>${classPill(h.classification)}${h.match_reason ? `<div class="small muted">${esc(h.match_reason)}</div>` : ''}</td>
          <td class="mono small">${esc(list(h.ips).join(', ') || '—')}</td>
          <td class="mono small">${esc(list(h.open_ports).join(', ') || '—')}</td>
          <td class="small">${esc(list(h.technologies).slice(0, 5).join(', ') || '—')}</td>
          <td>${h.status === 'gone' ? `<span class="pill st-neutral">${esc(t('Gone'))}</span>` : `<span class="pill st-ok">${esc(t('Active'))}</span>`}</td>
          <td>${fmtDate(h.last_seen_at)}</td></tr>`).join('')}</tbody></table></div>`;
    }
    form.addEventListener('submit', e => { e.preventDefault(); load().catch(fail); });
    out.addEventListener('keydown', e => {
      const row = e.target.closest('tr[data-id]');
      if (row && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); VEYRS.navigate(`#/easm-host/${row.dataset.id}`); }
    });
    out.addEventListener('click', e => {
      const row = e.target.closest('tr[data-id]');
      if (row && !e.target.closest('a')) VEYRS.navigate(`#/easm-host/${row.dataset.id}`);
    });
    await load();
  }

  function serviceRows(items) {
    return `<div class="table-wrap"><table>
      <thead><tr><th scope="col">${esc(t('Service'))}</th><th scope="col">${esc(t('Names'))}</th><th scope="col">${esc(t('Product'))}</th>
        <th scope="col">${esc(t('TLS'))}</th><th scope="col">${esc(t('Web'))}</th><th scope="col">${esc(t('Exposure'))}</th><th scope="col">${esc(t('Last seen'))}</th></tr></thead>
      <tbody>${items.map(s => `<tr>
        <td class="mono">${esc(s.ip)}:${esc(s.port)}<div class="small muted">${esc(s.service || '—')}${s.status === 'closed' ? ' · ' + esc(t('closed')) : ''}</div></td>
        <td class="mono small">${esc(list(s.names).join(', ') || '—')}</td>
        <td>${esc([s.product, s.version].filter(Boolean).join(' ') || '—')}${s.banner ? `<div class="small muted mono">${esc(String(s.banner).slice(0, 80))}</div>` : ''}</td>
        <td class="small">${s.tls && s.tls.version ? esc(`${s.tls.version}${s.tls.alpn ? ' · ' + s.tls.alpn : ''}`) + (s.tls.trusted === false ? `<div class="easm-warn">${esc(t('Untrusted chain'))}</div>` : '') : '—'}</td>
        <td class="small">${s.http && s.http.status ? esc(`${s.http.status} ${s.http.title || ''}`) : '—'}${list(s.admin_interfaces).map(a => `<div class="easm-admin">${esc(t('Admin interface: {names}', { names: a.product }))}</div>`).join('')}</td>
        <td>${s.exposure && s.exposure.kind ? `<span class="pill st-failed">${esc(s.exposure.kind)}${s.exposure.auth === 'none' ? ' · ' + esc(t('no authentication')) : ''}</span>` : '—'}</td>
        <td>${fmtDate(s.last_seen_at)}</td></tr>`).join('')}</tbody></table></div>`;
  }

  async function servicesTab(box) {
    const d = await VEYRS.api('/easm/services');
    box.innerHTML = list(d.items).length ? serviceRows(d.items) : empty(t('No open service'), t('Port discovery has not found anything answering yet.'));
  }

  function certRows(items) {
    return `<div class="table-wrap"><table>
      <thead><tr><th scope="col">${esc(t('Subject'))}</th><th scope="col">${esc(t('Issuer'))}</th><th scope="col" class="num">${esc(t('Days left'))}</th>
        <th scope="col">${esc(t('Key'))}</th><th scope="col">${esc(t('Signature'))}</th><th scope="col">${esc(t('Seen on'))}</th></tr></thead>
      <tbody>${items.map(c => `<tr>
        <td class="mono small">${esc(c.subject_cn || '—')}<div class="muted">${esc(list(c.san).slice(0, 4).join(', '))}</div></td>
        <td class="small">${esc([c.issuer_cn, c.issuer_org].filter(Boolean).join(' · ') || '—')}${c.self_signed ? `<div class="easm-warn">${esc(t('Self-signed'))}</div>` : ''}</td>
        <td class="num${c.days_left !== null && c.days_left <= 14 ? ' easm-bad' : ''}">${c.days_left === null ? '—' : esc(c.days_left)}</td>
        <td class="small">${esc([c.key_type, c.key_bits].filter(Boolean).join(' ') || '—')}</td>
        <td class="small${c.weak ? ' easm-bad' : ''}">${esc(c.signature_algorithm || '—')}</td>
        <td class="mono small">${esc(list(c.seen_on).slice(0, 4).join(', '))}</td></tr>`).join('')}</tbody></table></div>`;
  }

  async function certsTab(box) {
    const d = await VEYRS.api('/easm/certificates');
    box.innerHTML = list(d.items).length ? certRows(d.items) : empty(t('No certificate observed'), t('TLS services discovered by the agent appear here.'));
  }

  function changeRows(items, ack) {
    return `<div class="table-wrap"><table>
      <thead><tr><th scope="col">${esc(t('When'))}</th><th scope="col">${esc(t('Severity'))}</th><th scope="col">${esc(t('Change'))}</th>
        <th scope="col">${esc(t('Target'))}</th><th scope="col">${esc(t('Alert'))}</th>${ack ? `<th scope="col"><span class="sr-only">${esc(t('Actions'))}</span></th>` : ''}</tr></thead>
      <tbody>${items.map(c => `<tr>
        <td class="nowrap">${fmtDate(c.ts)}</td><td>${sev(c.severity)}</td>
        <td>${esc(c.summary)}<div class="small muted mono">${esc(c.kind)}</div></td>
        <td class="mono small">${esc(c.target)}</td>
        <td class="small mono">${esc(c.alert_id || '—')}</td>
        ${ack ? `<td>${c.acknowledged ? `<span class="pill st-neutral">${esc(t('Acknowledged'))}</span>` : `<button type="button" class="btn btn-sm" data-ack="${esc(c.id)}">${esc(t('Acknowledge'))}</button>`}</td>` : ''}</tr>`).join('')}</tbody></table></div>`;
  }

  async function changesTab(box) {
    const ack = can('easm:write');
    async function load() {
      const d = await VEYRS.api('/easm/changes?days=30');
      box.innerHTML = list(d.items).length ? changeRows(d.items, ack) : empty(t('No change in 30 days'), t('New subdomains, ports, services, certificates and admin interfaces are reported here.'));
    }
    box.addEventListener('click', e => {
      const b = e.target.closest('button[data-ack]');
      if (b) call('POST', `/easm/changes/${enc(b.dataset.ack)}/acknowledge`).then(load).catch(fail);
    });
    await load();
  }

  /* ── Host detail ─────────────────────────────────────────────────────── */

  async function hostPage(el, parts) {
    const id = parts && parts[0];
    if (!id) return VEYRS.navigate('#/easm');
    el.innerHTML = loading();
    let h;
    try { h = await VEYRS.api(`/easm/hosts/${enc(id)}`); } catch (e) { el.innerHTML = ''; return fail(e); }
    const write = can('easm:write');
    el.innerHTML = `
      <div class="crumbs"><a href="#/easm">${esc(t('External attack surface'))}</a></div>
      <div class="page-head"><div><h1 class="mono" data-no-i18n>${esc(h.name)}</h1>
        <p>${classPill(h.classification)} ${h.asset ? `<a href="#/assets/${esc(h.asset.id)}">${esc(t('Asset: {name}', { name: h.asset.name }))}</a>` : ''}</p></div>
        <div class="page-actions">${write && !h.asset_id ? `<button type="button" class="btn btn-primary" id="easm-promote">${esc(t('Promote to asset'))}</button>` : ''}
          ${write ? `<button type="button" class="btn" id="easm-link">${esc(h.asset_id ? t('Change asset link') : t('Link to an asset'))}</button>` : ''}</div></div>
      <div class="easm-cards">
        <section class="card"><h2>${esc(t('Discovery'))}</h2>
          <dl class="easm-dl"><dt>${esc(t('Addresses'))}</dt><dd class="mono">${esc(list(h.ips).join(', ') || '—')}</dd>
          ${list(h.private_ips).length ? `<dt>${esc(t('Non-public addresses (not probed)'))}</dt><dd class="mono">${esc(h.private_ips.join(', '))}</dd>` : ''}
          <dt>${esc(t('Sources'))}</dt><dd>${esc(list(h.sources).join(', '))}</dd>
          <dt>${esc(t('First seen'))}</dt><dd>${fmtDate(h.first_seen_at)}</dd><dt>${esc(t('Last seen'))}</dt><dd>${fmtDate(h.last_seen_at)}</dd>
          <dt>${esc(t('Reachable from the internet'))}</dt><dd>${esc(h.internet_reachable ? t('Yes') : t('No'))}</dd></dl></section>
        <section class="card"><h2>${esc(t('Exposure'))}</h2>
          <dl class="easm-dl"><dt>${esc(t('Open ports'))}</dt><dd class="mono">${esc(list(h.open_ports).join(', ') || '—')}</dd>
          <dt>${esc(t('Technologies'))}</dt><dd>${esc(list(h.technologies).join(', ') || '—')}</dd>
          <dt>${esc(t('Admin interfaces'))}</dt><dd>${esc(list(h.admin_interfaces).join(', ') || '—')}</dd>
          <dt>${esc(t('Exposed services'))}</dt><dd>${esc(list(h.exposures).join(', ') || '—')}</dd></dl></section>
      </div>
      <section class="card mt-4"><h2>${esc(t('Services'))}</h2>${list(h.services).length ? serviceRows(h.services) : empty(t('No open service'), '')}</section>
      <section class="card mt-4"><h2>${esc(t('Certificates'))}</h2>${list(h.certificates).length ? certRows(h.certificates) : empty(t('No certificate observed'), '')}</section>
      <section class="card mt-4"><h2>${esc(t('Exposure history'))}</h2>${list(h.history).length ? `<div class="table-wrap"><table>
        <thead><tr><th scope="col">${esc(t('When'))}</th><th scope="col">${esc(t('Addresses'))}</th><th scope="col">${esc(t('Ports'))}</th><th scope="col">${esc(t('Technologies'))}</th></tr></thead>
        <tbody>${h.history.map(o => `<tr><td>${fmtDate(o.ts)}</td><td class="mono small">${esc(list(o.ips).join(', '))}</td><td class="mono small">${esc(list(o.ports).join(', ') || '—')}</td><td class="small">${esc(list(o.technologies).join(', ') || '—')}</td></tr>`).join('')}</tbody></table></div>` : empty(t('No observation yet'), '')}</section>
      <section class="card mt-4"><h2>${esc(t('Changes'))}</h2>${list(h.changes).length ? changeRows(h.changes, false) : empty(t('No change recorded'), '')}</section>`;
    const promote = el.querySelector('#easm-promote');
    if (promote) promote.addEventListener('click', async () => {
      const r = await formModal({
        title: t('Promote to asset'), submitLabel: t('Create asset'),
        body: `${field(t('Asset name'), `<input name="name" value="${esc(h.name)}" maxlength="255">`)}
          ${field(t('Criticality'), `<select name="criticality">${['medium', 'high', 'critical', 'low'].map(c => `<option value="${c}">${esc(lbl(c))}</option>`).join('')}</select>`)}
          <p class="small muted">${esc(t('The asset is created as internet-exposed with source easm; it can be edited in the asset register afterwards.'))}</p>`,
        submit: f => call('POST', `/easm/hosts/${enc(h.id)}/promote`, { name: f.name || null, criticality: f.criticality || 'medium' }),
      });
      if (r) { VEYRS.toast(t('Asset created.'), 'ok'); hostPage(el, parts); }
    });
    const link = el.querySelector('#easm-link');
    if (link) link.addEventListener('click', async () => {
      const r = await formModal({
        title: t('Link to an asset'), submitLabel: t('Save'),
        body: field(t('Asset id'), `<input name="asset_id" class="mono" value="${esc(h.asset_id || '')}" placeholder="00000000-0000-0000-0000-000000000000">`,
          t('Leave empty to unlink; VEYRS then correlates by name, address and certificate again.')),
        submit: f => call('POST', `/easm/hosts/${enc(h.id)}/link`, { asset_id: (f.asset_id || '').trim() || null }),
      });
      if (r) { VEYRS.toast(t('Link saved.'), 'ok'); hostPage(el, parts); }
    });
  }

  /* ── Scopes and settings (Configure) ─────────────────────────────────── */

  function scopeForm(s) {
    const v = s || { kind: 'domain', schedule_seconds: 86400, profile: 'full', qps: 5, concurrency: 8, max_hosts: 256,
      ports_profile: 'top', http_paths: 'admin', ct: true, brute: true, cloud: true, allow_resolved_addresses: true };
    return `<div class="form-grid">
        ${s ? '' : field(t('Kind'), `<select name="kind"><option value="domain">${esc(t('Root domain'))}</option><option value="cidr">${esc(t('Network (CIDR)'))}</option><option value="asn">${esc(t('Autonomous system'))}</option></select>`)}
        ${s ? '' : field(t('Value'), `<input name="value" required placeholder="example.com · 198.51.100.0/24 · AS64500">`)}
        ${field(t('Profile'), `<select name="profile">${['full', 'discover', 'services', 'cloud'].map(p => `<option value="${p}"${p === v.profile ? ' selected' : ''}>${esc(lbl(p))}</option>`).join('')}</select>`)}
        ${field(t('Schedule (hours, 0 = on demand)'), `<input name="schedule_hours" type="number" min="0" step="1" value="${esc(Math.round((v.schedule_seconds || 0) / 3600))}">`)}
        ${field(t('Requests per second per target'), `<input name="qps" type="number" min="0.2" max="50" step="0.1" value="${esc(v.qps)}">`)}
        ${field(t('Concurrency'), `<input name="concurrency" type="number" min="1" max="32" value="${esc(v.concurrency)}">`)}
        ${field(t('Maximum hosts per run'), `<input name="max_hosts" type="number" min="1" max="2000" value="${esc(v.max_hosts)}">`)}
        ${field(t('Ports'), `<select name="ports_profile">${['top', 'web', 'minimal'].map(p => `<option value="${p}"${p === v.ports_profile ? ' selected' : ''}>${esc(lbl(p))}</option>`).join('')}</select>`)}
        ${field(t('Web paths'), `<select name="http_paths"><option value="admin"${v.http_paths === 'admin' ? ' selected' : ''}>${esc(t('Home page and admin login paths'))}</option><option value="light"${v.http_paths === 'light' ? ' selected' : ''}>${esc(t('Home page only'))}</option></select>`)}
      </div>
      ${s ? '' : field(t('Announced prefixes (ASN only)'), `<textarea name="cidrs" rows="2" placeholder="198.51.100.0/24"></textarea>`)}
      ${field(t('Exclusions'), `<textarea name="exclusions" rows="2" placeholder="legacy.example.com, *.partner.example.com, 198.51.100.7/32">${esc(list(v.exclusions).join('\n'))}</textarea>`, t('Names, name globs or networks that are never probed, even inside the scope.'))}
      ${field(t('Cloud storage name patterns'), `<input name="cloud_patterns" value="${esc(list(v.cloud_patterns).join(', '))}" placeholder="acme-*, acme*">`, t('Empty = derived from the domain (label, label-*, label*). Only HEAD requests are sent.'))}
      <div class="checkgroup">${checkbox('ct', t('Certificate Transparency'), v.ct)}${checkbox('brute', t('Built-in subdomain wordlist'), v.brute)}
        ${checkbox('cloud', t('Cloud storage hints'), v.cloud)}${checkbox('allow_resolved_addresses', t('Probe public addresses the scope names resolve to'), v.allow_resolved_addresses)}</div>`;
  }
  function scopePayload(f, create) {
    const out = {
      profile: f.profile, schedule_seconds: Math.max(0, Math.round(Number(f.schedule_hours || 0))) * 3600,
      qps: Number(f.qps), concurrency: Number(f.concurrency), max_hosts: Number(f.max_hosts),
      ports_profile: f.ports_profile, http_paths: f.http_paths, ct: !!f.ct, brute: !!f.brute, cloud: !!f.cloud,
      allow_resolved_addresses: !!f.allow_resolved_addresses,
      exclusions: splitList(f.exclusions), cloud_patterns: splitList(f.cloud_patterns),
    };
    if (out.schedule_seconds && out.schedule_seconds < 3600) out.schedule_seconds = 3600;
    if (create) Object.assign(out, { kind: f.kind || 'domain', value: (f.value || '').trim(), cidrs: splitList(f.cidrs) });
    return out;
  }

  async function scopesPage(el) {
    const admin = can('easm:admin'), write = can('easm:write');
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('EASM scopes'))}</h1>
        <p>${esc(t('Nothing outside an authorized scope is ever probed. A domain is authorized by a DNS TXT record the agent observes; any scope can be attested by an administrator with a justification and an expiry.'))}</p></div>
        <div class="page-actions">${admin ? `<button type="button" class="btn btn-primary" id="easm-add">${esc(t('Add scope'))}</button>` : ''}</div></div>
      <div id="easm-scopes">${loading()}</div>
      <section class="card mt-4"><h2>${esc(t('Recent runs'))}</h2><div id="easm-runs">${loading()}</div></section>
      <section class="card mt-4"><h2>${esc(t('Settings'))}</h2><div id="easm-settings">${loading()}</div></section>`;
    const box = el.querySelector('#easm-scopes');
    let scopes = [];
    async function load() {
      const [d, runs, st] = await Promise.all([VEYRS.api('/easm/scopes'), VEYRS.api('/easm/runs?limit=20'), VEYRS.api('/easm/settings')]);
      scopes = list(d.items);
      box.innerHTML = scopes.length ? scopes.map(scopeCard).join('') : empty(t('No scope yet'), t('Add the domains and networks the organization owns.'));
      el.querySelector('#easm-runs').innerHTML = list(runs.items).length ? `<div class="table-wrap"><table>
        <thead><tr><th scope="col">${esc(t('Queued'))}</th><th scope="col">${esc(t('Scope'))}</th><th scope="col">${esc(t('Profile'))}</th><th scope="col">${esc(t('State'))}</th>
          <th scope="col" class="num">${esc(t('Changes'))}</th><th scope="col" class="num">${esc(t('Dropped out of scope'))}</th><th scope="col">${esc(t('Error'))}</th></tr></thead>
        <tbody>${runs.items.map(r => `<tr><td>${fmtDate(r.created_at)}</td><td class="mono small">${esc((scopes.find(s => s.id === r.scope_id) || {}).value || r.scope_id)}</td>
          <td>${esc(r.profile)}</td><td>${VEYRS.statePill(r.state)}</td><td class="num">${esc(r.changes)}</td><td class="num">${esc(r.dropped_out_of_scope)}</td>
          <td class="small">${esc(r.error || '')}</td></tr>`).join('')}</tbody></table></div>` : empty(t('No run yet'), '');
      drawSettings(st);
    }
    function scopeCard(s) {
      const covering = list(s.agents).filter(a => a.covers);
      return `<section class="card mt-3 easm-scope" data-id="${esc(s.id)}">
        <div class="row-between"><div><h2 class="mono" data-no-i18n>${esc(s.value)}</h2>
          <p class="small muted">${esc(lbl(s.kind))} · ${statusPill(s.status)} ${s.authorized ? `<span class="pill st-ok">${esc(t('Authorized'))}</span>` : `<span class="pill st-neutral">${esc(t('Not authorized: nothing is probed'))}</span>`}</p></div>
          <div class="page-actions">
            ${write && s.authorized ? `<button type="button" class="btn btn-sm btn-primary" data-act="run">${esc(t('Run now'))}</button>` : ''}
            ${admin && s.kind === 'domain' && s.status !== 'revoked' ? `<button type="button" class="btn btn-sm" data-act="verify">${esc(t('Check DNS record'))}</button>` : ''}
            ${admin && s.status !== 'revoked' ? `<button type="button" class="btn btn-sm" data-act="attest">${esc(t('Attest ownership'))}</button>` : ''}
            ${admin ? `<button type="button" class="btn btn-sm" data-act="edit">${esc(t('Edit'))}</button>` : ''}
            ${admin && s.status !== 'revoked' ? `<button type="button" class="btn btn-sm" data-act="revoke">${esc(t('Revoke'))}</button>` : ''}
            ${can('easm:delete') ? `<button type="button" class="btn btn-sm btn-danger" data-act="delete">${esc(t('Delete'))}</button>` : ''}</div></div>
        <dl class="easm-dl">
          ${s.verification_record ? `<dt>${esc(t('DNS TXT record to publish at {name}', { name: s.value }))}</dt><dd><code>${esc(s.verification_record)}</code></dd>` : ''}
          ${s.verification_detail ? `<dt>${esc(t('Last verification'))}</dt><dd>${esc(s.verification_detail)} · ${fmtDate(s.last_verification_at)}</dd>` : ''}
          ${s.status === 'attested' ? `<dt>${esc(t('Attested by'))}</dt><dd>${esc(s.attested_by || '—')} · ${esc(t('expires {when}', { when: fmtDate(s.expires_at) }))}<div class="small muted">${esc(s.attestation_justification || '')}</div></dd>` : ''}
          ${list(s.cidrs).length ? `<dt>${esc(t('Prefixes'))}</dt><dd class="mono">${esc(s.cidrs.join(', '))}</dd>` : ''}
          <dt>${esc(t('Schedule'))}</dt><dd>${s.schedule_seconds ? esc(t('every {h} h', { h: Math.round(s.schedule_seconds / 3600) })) : esc(t('on demand'))} · ${esc(t('next {when}', { when: fmtDate(s.next_run_at) }))}</dd>
          <dt>${esc(t('Rate'))}</dt><dd>${esc(t('{qps} requests/s per target, {c} in parallel, at most {h} hosts', { qps: s.qps, c: s.concurrency, h: s.max_hosts }))}</dd>
          ${list(s.exclusions).length ? `<dt>${esc(t('Exclusions'))}</dt><dd class="mono small">${esc(s.exclusions.join(', '))}</dd>` : ''}
          <dt>${esc(t('Agents covering the whole scope'))}</dt><dd>${covering.length ? esc(covering.map(a => a.slug).join(', ')) : `<span class="easm-warn">${esc(t('None: enable the easm tool on an agent whose allowlist covers this scope.'))}</span>`}
            ${list(s.agents).filter(a => !a.covers).map(a => `<div class="small muted">${esc(a.slug)}: ${esc(a.reason || '')}</div>`).join('')}</dd>
        </dl></section>`;
    }
    function drawSettings(st) {
      const host = el.querySelector('#easm-settings');
      host.innerHTML = `<form id="easm-st"><div class="form-grid">
          ${field(t('Keep history (days)'), `<input name="retention_days" type="number" min="7" max="3650" value="${esc(st.retention_days)}">`)}
          ${field(t('Certificate expiry alerts (days)'), `<input name="expiry_thresholds" value="${esc(list(st.expiry_thresholds).join(', '))}">`)}
          ${field(t('Longest attestation (days)'), `<input name="max_attestation_days" type="number" min="1" max="730" value="${esc(st.max_attestation_days)}">`)}
          ${field(t('Raise alerts from severity'), `<select name="alert_min_severity">${['low', 'medium', 'high', 'critical'].map(x => `<option value="${x}"${x === st.alert_min_severity ? ' selected' : ''}>${esc(lbl(x))}</option>`).join('')}</select>`)}
          ${field(t('Reachability window (days)'), `<input name="reachable_window_days" type="number" min="1" max="365" value="${esc(st.reachable_window_days)}">`)}
        </div>${admin ? `<div class="form-actions"><button type="submit" class="btn btn-primary">${esc(t('Save settings'))}</button></div>` : ''}</form>`;
      const form = host.querySelector('#easm-st');
      if (!admin) form.querySelectorAll('input,select').forEach(i => { i.disabled = true; });
      form.addEventListener('submit', e => {
        e.preventDefault();
        const f = collect(form);
        call('PUT', '/easm/settings', {
          retention_days: Number(f.retention_days), max_attestation_days: Number(f.max_attestation_days),
          expiry_thresholds: splitList(f.expiry_thresholds).map(Number).filter(n => n > 0),
          alert_min_severity: f.alert_min_severity, reachable_window_days: Number(f.reachable_window_days),
        }).then(() => VEYRS.toast(t('Settings saved.'), 'ok')).catch(fail);
      });
    }
    async function act(s, action) {
      if (action === 'run') {
        await call('POST', `/easm/scopes/${enc(s.id)}/run`, {});
        VEYRS.toast(t('Discovery queued on an agent.'), 'ok');
      } else if (action === 'verify') {
        const r = await call('POST', `/easm/scopes/${enc(s.id)}/verify`);
        VEYRS.toast(t('DNS lookup queued; the scope is verified when the agent sees {rec}.', { rec: r.record }), 'ok');
      } else if (action === 'attest') {
        const soon = new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10);
        const r = await formModal({
          title: t('Attest ownership of {v}', { v: s.value }), submitLabel: t('Attest'),
          body: `<p class="small">${esc(t('You state that the organization owns or is authorized to test this scope. The statement, your name and the expiry are recorded in the audit trail.'))}</p>
            ${field(t('Justification'), `<textarea name="justification" rows="3" minlength="20" required placeholder="${esc(t('Who owns it, and on what authority (contract, registrar account, IP allocation)'))}"></textarea>`)}
            ${field(t('Expires'), `<input name="expires" type="date" value="${soon}" required>`)}`,
          submit: f => call('POST', `/easm/scopes/${enc(s.id)}/attest`, { justification: (f.justification || '').trim(), expires_at: `${f.expires}T00:00:00Z` }),
        });
        if (!r) return;
        VEYRS.toast(t('Ownership attested.'), 'ok');
      } else if (action === 'edit') {
        const r = await formModal({ title: t('Edit scope {v}', { v: s.value }), submitLabel: t('Save'), body: scopeForm(s),
          submit: f => call('PATCH', `/easm/scopes/${enc(s.id)}`, scopePayload(f, false)) });
        if (!r) return;
      } else if (action === 'revoke' || action === 'delete') {
        const ok = await VEYRS.modal({ title: action === 'revoke' ? t('Revoke {v}?', { v: s.value }) : t('Delete {v}?', { v: s.value }),
          body: `<p>${esc(action === 'revoke' ? t('Nothing in this scope is probed again until it is added and authorized anew.') : t('The scope is removed; what was discovered stays in the inventory.'))}</p>`,
          dismiss: t('Cancel'), actions: [{ label: action === 'revoke' ? t('Revoke') : t('Delete'), cls: 'btn-danger' }] });
        if (ok === null || ok === undefined) return;
        await call(action === 'revoke' ? 'POST' : 'DELETE', action === 'revoke' ? `/easm/scopes/${enc(s.id)}/revoke` : `/easm/scopes/${enc(s.id)}`);
      }
      await load();
    }
    box.addEventListener('click', e => {
      const b = e.target.closest('button[data-act]');
      const card = e.target.closest('[data-id]');
      if (!b || !card) return;
      const s = scopes.find(x => x.id === card.dataset.id);
      if (s) act(s, b.dataset.act).catch(fail);
    });
    const add = el.querySelector('#easm-add');
    if (add) add.addEventListener('click', async () => {
      const r = await formModal({ title: t('Add scope'), submitLabel: t('Add scope'), body: scopeForm(null),
        submit: f => call('POST', '/easm/scopes', scopePayload(f, true)) });
      if (r) { VEYRS.toast(t('Scope added. Verify or attest it before anything is probed.'), 'ok'); load().catch(fail); }
    });
    try { await load(); } catch (e) { box.innerHTML = ''; fail(e); }
  }

  VEYRS.registerModule({
    key: 'easm',
    nav: [{ group: 'exposure', groupLabel: t('Exposure management'), groupIco: 'exposure', path: 'easm',
      label: t('External attack surface'), ico: 'exposure', perm: 'easm:read' }],
    configure: [{ path: 'easm-scopes', label: t('EASM scopes'), ico: 'exposure', perm: 'easm:read',
      sec: 'Exposure management', blurb: t('Authorized domains and networks, verification, schedules and rate limits.') }],
    sections: { 'Exposure management': ['exposure', t('External attack surface, attack paths and business services.')] },
    icons: { exposure: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>' },
    routes: { 'easm': mainPage, 'easm-host': hostPage, 'easm-scopes': scopesPage },
  });
})();
