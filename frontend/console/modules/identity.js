/* VEYRS Console -- Identity exposure module.
 *
 * Overview, principals (with nested membership and the explained exposure
 * score), privileged inventory, detections and the directories to read
 * (Configure). Plain JS on the console contract (window.VEYRS): no inline
 * style or handler, every value escaped, every UI string through VEYRS.t and
 * listed in i18n/en/identity.json. The directory credential is write-only:
 * the form can set or clear it, never read it.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('identity module: the console core (window.VEYRS) is not loaded');
    return;
  }

  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || VEYRS.t('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const loading = () => `<div class="loading">${esc(VEYRS.t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const qp = (params, k) => {
    if (!params) return null;
    if (typeof params.get === 'function') return params.get(k);
    return params[k] === undefined ? null : params[k];
  };
  const num = n => (n === null || n === undefined ? '—' : Number(n).toLocaleString());

  const KIND_LABELS = {
    user: 'User', group: 'Group', computer: 'Computer', service_principal: 'Service principal',
    application: 'Application', role: 'Directory role', foreign: 'Foreign principal',
  };
  const kindLabel = k => VEYRS.t(KIND_LABELS[k] || 'Other');
  const DIR_LABELS = { ad: 'Active Directory', ldap: 'LDAP', entra: 'Entra ID' };
  const dirLabel = k => VEYRS.t(DIR_LABELS[k] || 'Directory');
  const STATUS_LABELS = { open: 'Open', resolved: 'Resolved', accepted: 'Accepted', auto_resolved: 'No longer seen' };
  const statusPill = s => {
    const cls = s === 'open' ? 'st-warn' : s === 'accepted' ? 'st-neutral' : 'st-ok';
    return `<span class="pill ${cls}">${esc(VEYRS.t(STATUS_LABELS[s] || 'Unknown'))}</span>`;
  };
  const collectPill = s => {
    const cls = s === 'ok' ? 'st-ok' : s === 'never' ? 'st-neutral' : s === 'partial' ? 'st-warn' : 'st-cancelled';
    const label = { ok: 'Collected', partial: 'Partial', failed: 'Failed', never: 'Never collected' }[s] || 'Unknown';
    return `<span class="pill ${cls}">${esc(VEYRS.t(label))}</span>`;
  };
  function scoreCell(n) {
    const v = Number(n) || 0;
    const band = v >= 70 ? 'critical' : v >= 50 ? 'high' : v >= 25 ? 'medium' : v > 0 ? 'low' : 'informational';
    return `${VEYRS.sevPill(band)} <span class="muted small">${esc(v.toFixed(0))}</span>`;
  }
  const privPill = p => (p.tier0 ? `<span class="pill st-warn">${esc(VEYRS.t('Tier 0'))}</span>`
    : p.privileged ? `<span class="pill st-neutral">${esc(VEYRS.t('Privileged'))}</span>` : '');
  const principalLink = (id, name) => `<a href="#/identity-principals/${enc(id)}">${esc(name)}</a>`;

  function head(title, lede, actions) {
    return `<div class="page-head"><div><h1>${esc(title)}</h1>${lede ? `<p>${esc(lede)}</p>` : ''}</div>
      ${actions ? `<div class="page-actions">${actions}</div>` : ''}</div>`;
  }
  const stat = (label, value, crit) => `<div class="card stat${crit ? ' crit' : ''}"><span class="label">${esc(label)}</span><span class="value">${esc(value)}</span></div>`;

  function principalTable(items, opts = {}) {
    if (!items.length) return empty(VEYRS.t('No principals'), opts.hint || VEYRS.t('Collect a directory to see its principals.'));
    return `<div class="table-wrap"><table><thead><tr>
      <th scope="col">${esc(VEYRS.t('Name'))}</th><th scope="col">${esc(VEYRS.t('Kind'))}</th>
      <th scope="col">${esc(VEYRS.t('Privilege'))}</th><th scope="col">${esc(VEYRS.t('Exposure'))}</th>
      <th scope="col">${esc(VEYRS.t('Last sign-in'))}</th><th scope="col">${esc(VEYRS.t('Status'))}</th></tr></thead>
      <tbody data-no-i18n>${items.map(p => `<tr>
        <td>${principalLink(p.id, p.name)}${p.upn && p.upn !== p.name ? `<div class="small muted">${esc(p.upn)}</div>` : ''}
          ${opts.reasons && p.privileged_reasons.length ? `<div class="small muted">${esc(p.privileged_reasons.slice(0, 2).join('; '))}</div>` : ''}</td>
        <td>${esc(kindLabel(p.kind))}${p.is_service_account ? ` <span class="pill st-neutral">${esc(VEYRS.t('Service'))}</span>` : ''}</td>
        <td>${privPill(p)}</td><td>${scoreCell(p.exposure_score)}</td><td>${fmtDate(p.last_logon_at)}</td>
        <td>${p.enabled ? `<span class="pill st-ok">${esc(VEYRS.t('Enabled'))}</span>` : `<span class="pill st-cancelled">${esc(VEYRS.t('Disabled'))}</span>`}</td>
      </tr>`).join('')}</tbody></table></div>`;
  }

  function detectionTable(items, write) {
    if (!items.length) return empty(VEYRS.t('No detections'), VEYRS.t('Nothing matches these filters.'));
    return `<div class="table-wrap"><table><thead><tr>
      <th scope="col">${esc(VEYRS.t('Severity'))}</th><th scope="col">${esc(VEYRS.t('Detection'))}</th>
      <th scope="col">${esc(VEYRS.t('Principal'))}</th><th scope="col">${esc(VEYRS.t('Last seen'))}</th>
      <th scope="col">${esc(VEYRS.t('Status'))}</th>${write ? `<th scope="col"><span class="sr-only">${esc(VEYRS.t('Actions'))}</span></th>` : ''}</tr></thead>
      <tbody>${items.map(d => `<tr>
        <td>${VEYRS.sevPill(d.severity)}</td>
        <td data-no-i18n><strong>${esc(d.title)}</strong>${d.detail ? `<div class="small muted measure">${esc(d.detail)}</div>` : ''}
          ${d.note ? `<div class="small muted">${esc(d.note)}</div>` : ''}</td>
        <td data-no-i18n>${d.principal_id ? principalLink(d.principal_id, d.principal_name || d.principal_id) : '—'}</td>
        <td>${fmtDate(d.last_seen_at)}</td><td>${statusPill(d.status)}</td>
        ${write ? `<td class="nowrap">${d.status === 'open'
          ? `<button type="button" class="btn btn-sm" data-act="resolved" data-id="${esc(d.id)}">${esc(VEYRS.t('Resolve'))}</button>
             <button type="button" class="btn btn-sm" data-act="accepted" data-id="${esc(d.id)}">${esc(VEYRS.t('Accept'))}</button>`
          : `<button type="button" class="btn btn-sm" data-act="open" data-id="${esc(d.id)}">${esc(VEYRS.t('Reopen'))}</button>`}</td>` : ''}
      </tr>`).join('')}</tbody></table></div>`;
  }

  async function changeStatus(id, status, after) {
    let note = null;
    if (status === 'accepted') {
      const r = await VEYRS.modal({
        title: VEYRS.t('Accept the risk'), dismiss: VEYRS.t('Cancel'),
        body: `<div class="field"><label class="lbl" for="idn-note">${esc(VEYRS.t('Why is this acceptable?'))}</label>
          <textarea id="idn-note" name="note" rows="3" required></textarea>
          <span class="hint">${esc(VEYRS.t('The reason is kept with the detection and in the audit trail.'))}</span></div>`,
        actions: [{ label: VEYRS.t('Accept'), cls: 'btn-primary' }],
      });
      if (r === null || r === undefined) return;
      const field = document.getElementById('idn-note');
      note = (r && r.note) || (field && field.value) || '';
      if (!note.trim()) { VEYRS.toast(VEYRS.t('Enter a reason to accept the risk.'), 'err'); return; }
    }
    try {
      await call('PATCH', `/identity/detections/${enc(id)}`, note === null ? { status } : { status, note });
      VEYRS.toast(VEYRS.t('Detection updated.'), 'ok');
      after();
    } catch (e) { fail(e); }
  }

  /* ══ Overview ═══════════════════════════════════════════════════════ */
  async function overviewPage(el) {
    el.innerHTML = loading();
    const s = await VEYRS.api('/identity/summary');
    const open = s.open_detections || {};
    const totalOpen = Object.values(open).reduce((a, b) => a + b, 0);
    const people = s.principals || {};
    const kinds = Object.entries(s.open_detections_by_kind || {}).sort((a, b) => b[1] - a[1]).slice(0, 10);
    el.innerHTML = `${head(VEYRS.t('Identity exposure'), VEYRS.t('Privileged accounts, service accounts and directory weaknesses, read from your directories with a read-only account.'))}
      ${(s.directories || []).length ? '' : `<section class="card mb-2">${empty(VEYRS.t('No directory configured'), VEYRS.t('Add an Active Directory, LDAP or Entra ID directory under Settings.'))}</section>`}
      <div class="grid cols-4">
        ${stat(VEYRS.t('Users'), num(people.user || 0))}
        ${stat(VEYRS.t('Privileged principals'), num(s.privileged), s.privileged > 0)}
        ${stat(VEYRS.t('Tier-0 principals'), num(s.tier0), s.tier0 > 0)}
        ${stat(VEYRS.t('Service accounts'), num(s.service_accounts))}
      </div>
      <div class="grid2 mt-4">
        <section class="card" aria-labelledby="ido-d"><h2 id="ido-d">${esc(VEYRS.t('Open detections'))}</h2>
          ${totalOpen ? `<div class="table-wrap"><table><tbody>${['critical', 'high', 'medium', 'low', 'informational'].filter(k => open[k]).map(k =>
            `<tr><td>${VEYRS.sevPill(k)}</td><td>${num(open[k])}</td></tr>`).join('')}</tbody></table></div>
            <h3>${esc(VEYRS.t('By kind'))}</h3><div class="table-wrap"><table><tbody data-no-i18n>${kinds.map(([k, n]) =>
              `<tr><td><a href="#/identity-detections?kind=${enc(k)}" class="mono">${esc(k)}</a></td><td>${num(n)}</td></tr>`).join('')}</tbody></table></div>`
            : empty(VEYRS.t('No open detections'), '')}
        </section>
        <section class="card" aria-labelledby="ido-t"><h2 id="ido-t">${esc(VEYRS.t('Highest exposure'))}</h2>
          ${principalTable(s.top_exposure || [], { reasons: true })}</section>
      </div>
      <section class="card mt-4" aria-labelledby="ido-s"><h2 id="ido-s">${esc(VEYRS.t('Directories'))}</h2>
        ${(s.directories || []).length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(VEYRS.t('Name'))}</th>
          <th scope="col">${esc(VEYRS.t('Kind'))}</th><th scope="col">${esc(VEYRS.t('Collection'))}</th><th scope="col">${esc(VEYRS.t('Collected'))}</th></tr></thead>
          <tbody>${s.directories.map(d => `<tr><td data-no-i18n>${esc(d.name)}</td><td>${esc(dirLabel(d.kind))}</td>
            <td>${collectPill(d.last_status)}</td><td>${fmtDate(d.last_collected_at)}</td></tr>`).join('')}</tbody></table></div>`
          : empty(VEYRS.t('No directory configured'), '')}</section>`;
  }

  /* ══ Principals ═════════════════════════════════════════════════════ */
  async function principalsPage(el, parts, params) {
    if (parts && parts.length) return principalDetail(el, decodeURIComponent(parts[0]));
    const state = { q: qp(params, 'q') || '', kind: qp(params, 'kind') || '', privileged: qp(params, 'privileged') || '',
      service_account: qp(params, 'service_account') || '', offset: 0 };
    el.innerHTML = `${head(VEYRS.t('Principals'), VEYRS.t('Users, groups, computers and service principals of every collected directory.'))}
      <section class="card"><form class="row" id="idp-f">
        <label class="filter-inline">${esc(VEYRS.t('Search'))} <input type="search" name="q" value="${esc(state.q)}" placeholder="${esc(VEYRS.t('Name or UPN'))}"></label>
        <label class="filter-inline">${esc(VEYRS.t('Kind'))} <select name="kind"><option value="">${esc(VEYRS.t('Any'))}</option>
          ${Object.keys(KIND_LABELS).map(k => `<option value="${k}"${k === state.kind ? ' selected' : ''}>${esc(kindLabel(k))}</option>`).join('')}</select></label>
        <label class="filter-inline">${esc(VEYRS.t('Privilege'))} <select name="privileged"><option value="">${esc(VEYRS.t('Any'))}</option>
          <option value="true"${state.privileged === 'true' ? ' selected' : ''}>${esc(VEYRS.t('Privileged'))}</option>
          <option value="false"${state.privileged === 'false' ? ' selected' : ''}>${esc(VEYRS.t('Not privileged'))}</option></select></label>
        <label class="filter-inline">${esc(VEYRS.t('Service accounts'))} <select name="service_account"><option value="">${esc(VEYRS.t('Any'))}</option>
          <option value="true"${state.service_account === 'true' ? ' selected' : ''}>${esc(VEYRS.t('Only service accounts'))}</option></select></label>
        <button type="submit" class="btn btn-sm btn-primary">${esc(VEYRS.t('Apply'))}</button></form>
        <div id="idp-out" class="mt-3">${loading()}</div></section>`;
    const out = el.querySelector('#idp-out');
    const load = async () => {
      const q = new URLSearchParams({ limit: '100', offset: String(state.offset) });
      for (const k of ['q', 'kind', 'privileged', 'service_account']) if (state[k]) q.set(k, state[k]);
      const d = await VEYRS.api(`/identity/principals?${q}`);
      const more = state.offset + d.items.length < d.total;
      out.innerHTML = `<p class="small muted">${esc(VEYRS.t('{n} principals', { n: d.total }))}</p>${principalTable(d.items, { reasons: true })}
        <div class="row mt-3">${state.offset ? `<button type="button" class="btn btn-sm" data-page="-1">${esc(VEYRS.t('Previous'))}</button>` : ''}
        ${more ? `<button type="button" class="btn btn-sm" data-page="1">${esc(VEYRS.t('Next'))}</button>` : ''}</div>`;
    };
    el.querySelector('#idp-f').addEventListener('submit', e => {
      e.preventDefault();
      const f = new FormData(e.target);
      for (const k of ['q', 'kind', 'privileged', 'service_account']) state[k] = String(f.get(k) || '');
      state.offset = 0;
      load().catch(fail);
    });
    out.addEventListener('click', e => {
      const b = e.target.closest('button[data-page]');
      if (!b) return;
      state.offset = Math.max(0, state.offset + Number(b.dataset.page) * 100);
      load().catch(fail);
    });
    await load();
  }

  async function principalDetail(el, id) {
    el.innerHTML = loading();
    const p = await VEYRS.api(`/identity/principals/${enc(id)}`);
    const write = can('identity:write');
    const flags = (p.flags || []).map(f => `<span class="chip">${esc(f)}</span>`).join(' ');
    const groupRows = list => list.map(g => `<tr><td>${principalLink(g.id, g.name || g.id)}</td>
      <td>${g.depth ? esc(String(g.depth)) : (g.kind === 'eligible' ? esc(VEYRS.t('Eligible (PIM)')) : esc(VEYRS.t('Direct')))}</td>
      <td class="small muted">${esc((g.path || []).join(' › '))}</td></tr>`).join('');
    el.innerHTML = `
      <div class="page-head"><div><h1 data-no-i18n>${esc(p.display_name || p.name)}</h1>
        <p>${esc(kindLabel(p.kind))} · ${privPill(p)} <a href="#/identity-principals">${esc(VEYRS.t('All principals'))}</a></p></div></div>
      <div class="grid cols-4">
        <div class="card stat${p.exposure_score >= 50 ? ' crit' : ''}"><span class="label">${esc(VEYRS.t('Exposure score'))}</span><span class="value">${esc(Number(p.exposure_score).toFixed(0))}</span></div>
        ${stat(VEYRS.t('Last sign-in'), p.last_logon_at ? VEYRS.fmtDate(p.last_logon_at) : '—')}
        ${stat(VEYRS.t('Password last set'), p.pwd_last_set_at ? VEYRS.fmtDate(p.pwd_last_set_at) : '—')}
        ${stat(VEYRS.t('Open detections'), String((p.detections || []).filter(d => d.status === 'open').length))}
      </div>
      <div class="grid2 mt-4">
        <section class="card" aria-labelledby="idd-e"><h2 id="idd-e">${esc(VEYRS.t('Why this score'))}</h2>
          ${(p.exposure_explanation || []).length ? `<div class="table-wrap"><table><tbody>${p.exposure_explanation.map(x =>
            `<tr><td>${esc(x.reason)}</td><td class="nowrap">${esc((x.points > 0 ? '+' : '') + x.points)}</td></tr>`).join('')}</tbody></table></div>`
            : empty(VEYRS.t('Nothing contributes'), VEYRS.t('No privilege and no weakness was found.'))}
          ${(p.privileged_reasons || []).length ? `<h3>${esc(VEYRS.t('Privileged because'))}</h3><ul data-no-i18n>${p.privileged_reasons.map(r => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}
        </section>
        <section class="card" aria-labelledby="idd-a"><h2 id="idd-a">${esc(VEYRS.t('Attributes'))}</h2>
          <dl class="kv" data-no-i18n>
            ${p.upn ? `<dt>UPN</dt><dd>${esc(p.upn)}</dd>` : ''}${p.sam ? `<dt>sAMAccountName</dt><dd>${esc(p.sam)}</dd>` : ''}
            ${p.dn ? `<dt>DN</dt><dd class="mono">${esc(p.dn)}</dd>` : ''}${p.sid ? `<dt>SID</dt><dd class="mono">${esc(p.sid)}</dd>` : ''}
            ${(p.spns || []).length ? `<dt>SPN</dt><dd class="mono">${p.spns.map(esc).join('<br>')}</dd>` : ''}
            ${Object.entries(p.attributes || {}).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(String(v))}</dd>`).join('')}
            ${(p.credentials || []).map(c => `<dt>${esc(c.type)}</dt><dd>${esc(c.display_name || c.key_id || '')} · ${fmtDate(c.end)}</dd>`).join('')}
          </dl>${flags ? `<p>${flags}</p>` : ''}
          ${(p.asset_ids || []).length ? `<p>${esc(VEYRS.t('Administers {n} assets', { n: p.asset_ids.length }))}: ${p.asset_ids.map(a => `<a href="#/assets/${enc(a)}" class="mono">${esc(a.slice(0, 8))}</a>`).join(' ')}</p>` : ''}
        </section>
      </div>
      <section class="card mt-4" aria-labelledby="idd-d"><h2 id="idd-d">${esc(VEYRS.t('Detections'))}</h2><div id="idd-dets">${detectionTable(p.detections || [], write)}</div></section>
      <div class="grid2 mt-4">
        <section class="card" aria-labelledby="idd-g"><h2 id="idd-g">${esc(VEYRS.t('Member of (all levels)'))}</h2>
          ${(p.transitive_groups || []).length || (p.groups || []).length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(VEYRS.t('Group'))}</th>
            <th scope="col">${esc(VEYRS.t('Depth'))}</th><th scope="col">${esc(VEYRS.t('Path'))}</th></tr></thead>
            <tbody data-no-i18n>${groupRows(p.transitive_groups.length ? p.transitive_groups : p.groups)}</tbody></table></div>`
            : empty(VEYRS.t('No group memberships'), '')}</section>
        <section class="card" aria-labelledby="idd-m"><h2 id="idd-m">${esc(VEYRS.t('Members'))}</h2>
          ${(p.members || []).length ? `<div class="table-wrap"><table><tbody data-no-i18n>${groupRows(p.members)}</tbody></table></div>`
            : empty(VEYRS.t('No members'), '')}</section>
      </div>`;
    el.querySelector('#idd-dets').addEventListener('click', e => {
      const b = e.target.closest('button[data-act]');
      if (b) changeStatus(b.dataset.id, b.dataset.act, () => principalDetail(el, id).catch(fail));
    });
  }

  /* ══ Privileged inventory ═══════════════════════════════════════════ */
  async function privilegedPage(el) {
    el.innerHTML = loading();
    const d = await VEYRS.api('/identity/privileged');
    el.innerHTML = `${head(VEYRS.t('Privileged accounts'), VEYRS.t('Everyone who is, directly or through nested groups and PIM eligibility, a member of a privileged group or role.'))}
      <section class="card">${principalTable(d.items || [], { reasons: true, hint: VEYRS.t('No privileged principal was found.') })}</section>`;
  }

  /* ══ Detections ═════════════════════════════════════════════════════ */
  async function detectionsPage(el, parts, params) {
    const write = can('identity:write');
    const state = { status: qp(params, 'status') || 'open', severity: qp(params, 'severity') || '', kind: qp(params, 'kind') || '' };
    el.innerHTML = `${head(VEYRS.t('Identity detections'), VEYRS.t('Weaknesses found in the directories. Resolved ones reopen when a later collection sees them again.'))}
      <section class="card"><form class="row" id="idt-f">
        <label class="filter-inline">${esc(VEYRS.t('Status'))} <select name="status">${['open', 'accepted', 'resolved', 'auto_resolved', 'all'].map(s =>
          `<option value="${s}"${s === state.status ? ' selected' : ''}>${esc(s === 'all' ? VEYRS.t('All') : VEYRS.t(STATUS_LABELS[s]))}</option>`).join('')}</select></label>
        <label class="filter-inline">${esc(VEYRS.t('Severity'))} <select name="severity"><option value="">${esc(VEYRS.t('Any'))}</option>${['critical', 'high', 'medium', 'low'].map(s =>
          `<option value="${s}"${s === state.severity ? ' selected' : ''}>${esc(VEYRS.titleCase ? VEYRS.titleCase(s) : s)}</option>`).join('')}</select></label>
        <label class="filter-inline">${esc(VEYRS.t('Kind'))} <input type="text" name="kind" value="${esc(state.kind)}" placeholder="kerberoastable"></label>
        <button type="submit" class="btn btn-sm btn-primary">${esc(VEYRS.t('Apply'))}</button></form>
        <div id="idt-out" class="mt-3">${loading()}</div></section>`;
    const out = el.querySelector('#idt-out');
    const load = async () => {
      const q = new URLSearchParams({ limit: '500', status: state.status });
      if (state.severity) q.set('severity', state.severity);
      if (state.kind) q.set('kind', state.kind);
      const d = await VEYRS.api(`/identity/detections?${q}`);
      out.innerHTML = `<p class="small muted">${esc(VEYRS.t('{n} detections', { n: d.total }))}</p>${detectionTable(d.items, write)}`;
    };
    el.querySelector('#idt-f').addEventListener('submit', e => {
      e.preventDefault();
      const f = new FormData(e.target);
      state.status = String(f.get('status') || 'open'); state.severity = String(f.get('severity') || ''); state.kind = String(f.get('kind') || '').trim();
      load().catch(fail);
    });
    out.addEventListener('click', e => {
      const b = e.target.closest('button[data-act]');
      if (b) changeStatus(b.dataset.id, b.dataset.act, () => load().catch(fail));
    });
    await load();
  }

  /* ══ Configure: directories ══════════════════════════════════════════ */
  const CONN_FIELDS = {
    ad: [['host', 'Host'], ['port', 'Port'], ['base_dn', 'Base DN'], ['bind_dn', 'Bind DN (read-only account)']],
    ldap: [['host', 'Host'], ['port', 'Port'], ['base_dn', 'Base DN'], ['bind_dn', 'Bind DN (read-only account)']],
    entra: [['tenant_id', 'Tenant ID'], ['client_id', 'Application (client) ID']],
  };
  function dirForm(d) {
    const kind = (d && d.kind) || 'ad';
    const c = (d && d.config) || {};
    const field = (k, label, type = 'text') => `<div class="field"><label class="lbl" for="idc-${k}">${esc(VEYRS.t(label))}</label>
      <input id="idc-${k}" name="${k}" type="${type}" value="${esc(c[k] === undefined ? '' : c[k])}"></div>`;
    return `<section class="formsec"><h3>${esc(VEYRS.t('Directory'))}</h3><div class="grid2">
        <div class="field"><label class="lbl" for="idc-name">${esc(VEYRS.t('Name'))}</label><input id="idc-name" name="name" value="${esc((d && d.name) || '')}" required></div>
        <div class="field"><label class="lbl" for="idc-kind">${esc(VEYRS.t('Kind'))}</label><select id="idc-kind" name="kind"${d ? ' disabled' : ''}>
          ${Object.keys(DIR_LABELS).map(k => `<option value="${k}"${k === kind ? ' selected' : ''}>${esc(dirLabel(k))}</option>`).join('')}</select></div>
      </div></section>
      <section class="formsec"><h3>${esc(VEYRS.t('Connection'))}</h3><p class="lede">${esc(VEYRS.t('Use an account that can only read the directory. VEYRS never writes to it and never reads password attributes.'))}</p>
        <div class="grid2">${CONN_FIELDS[kind].map(([k, l]) => field(k, l, k === 'port' ? 'number' : 'text')).join('')}
        <div class="field"><label class="lbl" for="idc-secret">${esc(kind === 'entra' ? VEYRS.t('Client secret') : VEYRS.t('Bind password'))}</label>
          <input id="idc-secret" name="secret" type="password" autocomplete="new-password" value="">
          <span class="hint">${esc(d && d.secret_set ? VEYRS.t('A credential is stored. Leave empty to keep it.') : VEYRS.t('Stored encrypted; never shown again.'))}</span></div>
        ${kind !== 'entra' ? `<div class="field"><label class="lbl" for="idc-tls">${esc(VEYRS.t('Transport security'))}</label><select id="idc-tls" name="tls">
          <option value="ssl"${c.use_ssl ? ' selected' : ''}>LDAPS</option><option value="starttls"${c.start_tls ? ' selected' : ''}>StartTLS</option>
          <option value="none"${!c.use_ssl && !c.start_tls ? ' selected' : ''}>${esc(VEYRS.t('None (not recommended)'))}</option></select></div>` : ''}
        </div></section>
      <section class="formsec"><h3>${esc(VEYRS.t('Analysis'))}</h3><div class="grid2">
        ${field('inactive_days', 'Inactive after (days)', 'number')}${field('min_password_length', 'Minimum password length', 'number')}
        ${kind !== 'entra' ? field('admin_group_pattern', 'Admin group pattern (regular expression with (?P<host>…))') : field('global_admin_limit', 'Global Administrators allowed', 'number')}
        <div class="field"><label class="lbl" for="idc-int">${esc(VEYRS.t('Collect every (hours, 0 = manual)'))}</label>
          <input id="idc-int" name="collect_interval_hours" type="number" min="0" value="${esc((d && d.collect_interval_hours !== undefined) ? d.collect_interval_hours : 24)}"></div>
      </div></section>`;
  }
  function dirPayload(form, existing) {
    const f = new FormData(form);
    const kind = existing ? existing.kind : String(f.get('kind') || 'ad');
    const config = { ...((existing && existing.config) || {}) };
    for (const [k] of CONN_FIELDS[kind]) { const v = String(f.get(k) || '').trim(); if (v) config[k] = k === 'port' ? Number(v) : v; else delete config[k]; }
    for (const k of ['inactive_days', 'min_password_length', 'global_admin_limit']) {
      if (f.has(k)) { const v = String(f.get(k) || '').trim(); if (v) config[k] = Number(v); else delete config[k]; }
    }
    if (f.has('admin_group_pattern')) { const v = String(f.get('admin_group_pattern') || '').trim(); if (v) config.admin_group_pattern = v; else delete config.admin_group_pattern; }
    if (kind !== 'entra') { const tls = String(f.get('tls') || 'ssl'); config.use_ssl = tls === 'ssl'; config.start_tls = tls === 'starttls'; }
    const body = { name: String(f.get('name') || '').trim(), config, collect_interval_hours: Number(f.get('collect_interval_hours') || 0) };
    const secret = String(f.get('secret') || '');
    if (secret) body.secret = secret;
    if (!existing) body.kind = kind;
    return body;
  }
  async function editDirectory(existing, after) {
    let kind = existing ? existing.kind : 'ad';
    for (;;) {
      const p = VEYRS.modal({
        title: existing ? VEYRS.t('Edit directory') : VEYRS.t('Add directory'), wide: true, dismiss: VEYRS.t('Cancel'),
        body: `<form id="idc-form" novalidate>${dirForm(existing || { kind })}</form>`,
        actions: [{ label: existing ? VEYRS.t('Save') : VEYRS.t('Add'), cls: 'btn-primary' }],
      });
      let body = null, switched = false;
      const wire = () => {
        const form = document.getElementById('idc-form');
        if (!form) return;
        const sync = () => { body = dirPayload(form, existing); };
        form.addEventListener('input', sync); form.addEventListener('change', sync); sync();
        const k = form.querySelector('#idc-kind');
        if (k && !existing) k.addEventListener('change', () => { kind = k.value; switched = true; const x = document.querySelector('[data-x="cancel"]'); if (x) x.click(); });
      };
      setTimeout(wire, 0);
      const r = await p;
      if (switched) continue;
      if (r === null || r === undefined || !body) return;
      try {
        if (existing) await call('PATCH', `/identity/directories/${enc(existing.id)}`, body);
        else await call('POST', '/identity/directories', body);
        VEYRS.toast(VEYRS.t('Directory saved.'), 'ok');
        after();
        return;
      } catch (e) { fail(e); }
    }
  }

  async function configPage(el) {
    const admin = can('identity:admin'), write = can('identity:write');
    el.innerHTML = `${head(VEYRS.t('Identity directories'), VEYRS.t('Active Directory, LDAP and Entra ID directories read by the identity-exposure module.'),
      admin ? `<button type="button" class="btn btn-primary" id="idc-add">${esc(VEYRS.t('Add directory'))}</button>` : '')}
      <section class="card" id="idc-list">${loading()}</section>`;
    const box = el.querySelector('#idc-list');
    let items = [];
    const load = async () => {
      items = (await VEYRS.api('/identity/directories')).items || [];
      box.innerHTML = items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(VEYRS.t('Name'))}</th>
        <th scope="col">${esc(VEYRS.t('Kind'))}</th><th scope="col">${esc(VEYRS.t('Collection'))}</th><th scope="col">${esc(VEYRS.t('Collected'))}</th>
        <th scope="col">${esc(VEYRS.t('Credential'))}</th><th scope="col"><span class="sr-only">${esc(VEYRS.t('Actions'))}</span></th></tr></thead>
        <tbody>${items.map(d => `<tr><td data-no-i18n><strong>${esc(d.name)}</strong><div class="small muted mono">${esc(d.config.host || d.config.tenant_id || '')}</div>
          ${d.last_error ? `<div class="small muted">${esc(d.last_error)}</div>` : ''}</td>
          <td>${esc(dirLabel(d.kind))}</td><td>${collectPill(d.last_status)}${d.enabled ? '' : ` <span class="pill st-cancelled">${esc(VEYRS.t('Disabled'))}</span>`}</td>
          <td>${fmtDate(d.last_collected_at)}</td><td>${d.secret_set ? esc(VEYRS.t('Stored')) : esc(VEYRS.t('None'))}</td>
          <td class="nowrap">${write ? `<button type="button" class="btn btn-sm btn-primary" data-act="collect" data-id="${esc(d.id)}">${esc(VEYRS.t('Collect now'))}</button>` : ''}
            ${admin ? `<button type="button" class="btn btn-sm" data-act="test" data-id="${esc(d.id)}">${esc(VEYRS.t('Test'))}</button>
            <button type="button" class="btn btn-sm" data-act="edit" data-id="${esc(d.id)}" aria-label="${esc(VEYRS.t('Edit {name}', { name: d.name }))}">${esc(VEYRS.t('Edit'))}</button>
            <button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${esc(d.id)}" aria-label="${esc(VEYRS.t('Delete {name}', { name: d.name }))}">${esc(VEYRS.t('Delete'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
        : empty(VEYRS.t('No directory configured'), VEYRS.t('Add a directory to start collecting.'));
    };
    const add = el.querySelector('#idc-add');
    if (add) add.addEventListener('click', () => editDirectory(null, () => load().catch(fail)));
    box.addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const d = items.find(x => String(x.id) === b.dataset.id);
      if (!d) return;
      try {
        if (b.dataset.act === 'edit') return editDirectory(d, () => load().catch(fail));
        if (b.dataset.act === 'test') {
          const r = await call('POST', `/identity/directories/${enc(d.id)}/test`);
          VEYRS.toast(r.ok ? VEYRS.t('Connection works.') : (r.error || VEYRS.t('Connection failed.')), r.ok ? 'ok' : 'err');
          return;
        }
        if (b.dataset.act === 'collect') {
          b.disabled = true;
          const r = await call('POST', `/identity/directories/${enc(d.id)}/collect`);
          VEYRS.toast(r.status === 'failed' ? (r.error || VEYRS.t('Collection failed.')) : VEYRS.t('Collection finished.'), r.status === 'failed' ? 'err' : 'ok');
          return load();
        }
        if (b.dataset.act === 'del') {
          const r = await VEYRS.modal({ title: VEYRS.t('Delete directory'), dismiss: VEYRS.t('Cancel'),
            body: `<p>${esc(VEYRS.t('Delete {name} and everything collected from it?', { name: d.name }))}</p>`,
            actions: [{ label: VEYRS.t('Delete'), cls: 'btn-danger' }] });
          if (r === null || r === undefined) return;
          await call('DELETE', `/identity/directories/${enc(d.id)}`);
          VEYRS.toast(VEYRS.t('Directory deleted.'), 'ok');
          return load();
        }
      } catch (ex) { fail(ex); b.disabled = false; }
    });
    await load();
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */
  VEYRS.registerModule({
    key: 'identity',
    nav: [
      { group: 'exposure', groupLabel: VEYRS.t('Exposure management'), groupIco: 'risks',
        path: 'identity', label: VEYRS.t('Identity exposure'), ico: 'users', perm: 'identity:read',
        children: [
          { path: 'identity', label: VEYRS.t('Overview'), def: true },
          { path: 'identity-principals', label: VEYRS.t('Principals') },
          { path: 'identity-privileged', label: VEYRS.t('Privileged accounts') },
          { path: 'identity-detections', label: VEYRS.t('Detections') },
        ] },
    ],
    configure: [{ path: 'identity-config', label: VEYRS.t('Identity directories'), ico: 'directory', perm: 'identity:read',
      sec: 'Data intake', blurb: VEYRS.t('Active Directory, LDAP and Entra ID directories to read.') }],
    routes: {
      'identity': overviewPage,
      'identity-principals': principalsPage,
      'identity-privileged': privilegedPage,
      'identity-detections': detectionsPage,
      'identity-config': configPage,
    },
  });
})();
