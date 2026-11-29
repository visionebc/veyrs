/* VEYRS Console -- Cloud security module.
 *
 * Posture overview (Prowler, kube-bench, Trivy k8s, Checkov imports plus the
 * native analyzers), Kubernetes RBAC / workload and Docker analyses, the
 * clusters VEYRS may read with a read-only token, and cloud asset discovery.
 * Plain JS on the console contract (window.VEYRS): every value escaped, every
 * string through VEYRS.t (catalog i18n/en/cloud.json), no inline style or
 * handler. Nothing on these pages writes to a cloud or a cluster.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('cloud module: the console core (window.VEYRS) is not loaded');
    return;
  }

  const esc = VEYRS.esc;
  const t = (s, v) => VEYRS.t(s, v);
  const enc = encodeURIComponent;
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const num = n => (n === null || n === undefined ? '—' : Number(n).toLocaleString());
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || t('Request failed.'), 'err');
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const qp = (params, k) => (params && typeof params.get === 'function' ? params.get(k) : (params || {})[k]) || null;
  const SEVS = ['critical', 'high', 'medium', 'low', 'informational'];
  const TABS = [['overview', 'Overview'], ['analyses', 'Analyses'], ['clusters', 'Clusters'], ['discovery', 'Discovery']];

  function counts(obj) {
    const rows = Object.entries(obj || {}).sort((a, b) => b[1] - a[1]);
    if (!rows.length) return `<p class="small muted">${esc(t('None.'))}</p>`;
    return `<div class="table-wrap"><table><tbody>${rows.map(([k, v]) =>
      `<tr><td data-no-i18n class="mono">${esc(k)}</td><td class="num">${num(v)}</td></tr>`).join('')}</tbody></table></div>`;
  }
  function sevRow(obj) {
    return SEVS.filter(s => (obj || {})[s]).map(s => `${VEYRS.sevPill(s)} <span class="small">${num(obj[s])}</span>`).join(' ')
      || `<span class="muted small">${esc(t('None'))}</span>`;
  }
  function statusPill(s) {
    const cls = s === 'ok' || s === 'complete' ? 'st-ok' : s === 'failed' ? 'st-failed' : 'st-neutral';
    return `<span class="pill ${cls}">${esc(t(s === 'ok' ? 'OK' : s === 'failed' ? 'Failed' : s === 'complete' ? 'Complete' : s === 'never' ? 'Never' : String(s)))}</span>`;
  }
  async function upload(path, fields, files) {
    const fd = new FormData();
    Object.entries(fields || {}).forEach(([k, v]) => { if (v !== undefined && v !== null && v !== '') fd.append(k, v); });
    Object.entries(files || {}).forEach(([k, f]) => { if (f) fd.append(k, f); });
    return VEYRS.api(path, { method: 'POST', body: fd });
  }
  async function assetOptions() {
    try {
      const d = await VEYRS.api('/assets?page_size=200&sort=name');
      return (d && (d.items || d)) || [];
    } catch { return []; }
  }
  function assetSelect(assets, name, selected) {
    return `<select name="${name}"><option value="">${esc(t('No asset (analysis only, no findings)'))}</option>${assets.map(a =>
      `<option value="${esc(a.id)}"${String(a.id) === String(selected || '') ? ' selected' : ''}>${esc(a.name)}</option>`).join('')}</select>`;
  }

  /* ══ Page frame with tabs ══════════════════════════════════════════ */
  async function page(el, parts, params) {
    const tab = TABS.some(([k]) => k === qp(params, 'tab')) ? qp(params, 'tab') : 'overview';
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Cloud security'))}</h1>
        <p class="lede">${esc(t('Read-only posture of clouds, Kubernetes clusters and Docker hosts. VEYRS never changes anything in them.'))}</p></div></div>
      <div class="tabs">${TABS.map(([k, label]) => `<button type="button" data-t="${k}" class="${k === tab ? 'active' : ''}">${esc(t(label))}</button>`).join('')}</div>
      <div id="cl-body" class="mt-3">${loading()}</div>`;
    el.querySelector('.tabs').addEventListener('click', e => {
      const b = e.target.closest('button[data-t]');
      if (b) location.hash = '#/cloud?tab=' + b.dataset.t;
    });
    const body = el.querySelector('#cl-body');
    try {
      if (tab === 'analyses') await analysesTab(body);
      else if (tab === 'clusters') await clustersTab(body);
      else if (tab === 'discovery') await discoveryTab(body);
      else await overviewTab(body);
    } catch (e) { fail(e); body.innerHTML = empty(t('Could not load this page.'), ''); }
  }

  /* ── Overview + posture import ───────────────────────────────────── */
  async function overviewTab(body) {
    const d = await VEYRS.api('/cloud/overview');
    const write = can('cloud:write');
    const scanners = Object.entries(d.by_scanner || {});
    body.innerHTML = `<div class="grid cols-4">
        <div class="card stat"><span class="label">${esc(t('Open posture findings'))}</span><span class="value">${num(d.open)}</span></div>
        <div class="card stat${(d.by_severity || {}).critical ? ' crit' : ''}"><span class="label">${esc(t('Critical'))}</span><span class="value">${num((d.by_severity || {}).critical || 0)}</span></div>
        <div class="card stat"><span class="label">${esc(t('Clusters'))}</span><span class="value">${num(d.clusters)}</span></div>
        <div class="card stat"><span class="label">${esc(t('Analyses'))}</span><span class="value">${num(d.analyses)}</span></div>
      </div>
      <section class="card mt-4" aria-labelledby="cl-sc-h"><h2 id="cl-sc-h">${esc(t('Open findings by source'))}</h2>
        ${scanners.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Source'))}</th><th scope="col">${esc(t('Severity'))}</th></tr></thead>
          <tbody>${scanners.map(([s, sev]) => `<tr><td class="mono" data-no-i18n>${esc(s)}</td><td>${sevRow(sev)}</td></tr>`).join('')}</tbody></table></div>`
          : empty(t('No posture findings yet'), t('Import a report or analyse a cluster to start.'))}
      </section>
      <div class="grid2 mt-4">
        <section class="card" aria-labelledby="cl-acc-h"><h2 id="cl-acc-h">${esc(t('Cloud accounts'))}</h2>${counts(d.by_account)}</section>
        <section class="card" aria-labelledby="cl-reg-h"><h2 id="cl-reg-h">${esc(t('Regions'))}</h2>${counts(d.by_region)}</section>
        <section class="card" aria-labelledby="cl-svc-h"><h2 id="cl-svc-h">${esc(t('Services'))}</h2>${counts(d.by_service)}</section>
        <section class="card" aria-labelledby="cl-as-h"><h2 id="cl-as-h">${esc(t('Most affected assets'))}</h2>
          ${(d.top_assets || []).length ? `<div class="table-wrap"><table><tbody>${d.top_assets.map(a =>
            `<tr><td data-no-i18n><a href="#/asset/${enc(a.id)}">${esc(a.name)}</a></td><td class="num">${num(a.open)}</td></tr>`).join('')}</tbody></table></div>`
            : `<p class="small muted">${esc(t('None.'))}</p>`}</section>
      </div>
      ${write ? `<section class="card mt-4" aria-labelledby="cl-imp-h"><h2 id="cl-imp-h">${esc(t('Import a posture report'))}</h2>
        <p class="small muted measure">${esc(t('Prowler (OCSF or native JSON), kube-bench, Trivy k8s or Checkov. Findings go through the same ingestion as every scanner; a report with no host of its own needs the asset it is about.'))}</p>
        <form id="cl-imp" class="grid2" novalidate>
          <div class="field"><label for="cl-imp-file">${esc(t('Report file'))}</label><input id="cl-imp-file" type="file" name="file" accept=".json,.jsonl" required></div>
          <div class="field"><label for="cl-imp-src">${esc(t('Format'))}</label><select id="cl-imp-src" name="source">
            <option value="">${esc(t('Detect automatically'))}</option><option value="prowler">Prowler</option><option value="kube_bench">kube-bench</option>
            <option value="trivy_k8s">Trivy k8s</option><option value="checkov">Checkov</option></select></div>
          <div class="field"><label for="cl-imp-asset">${esc(t('Asset name (for kube-bench and Checkov)'))}</label><input id="cl-imp-asset" type="text" name="target_asset" maxlength="300"></div>
          <div class="field"><button type="submit" class="btn btn-primary">${esc(t('Import'))}</button></div>
        </form><div id="cl-imp-out"></div></section>` : ''}
      <section class="card mt-4" aria-labelledby="cl-runs-h"><h2 id="cl-runs-h">${esc(t('Recent posture imports'))}</h2>${runsTable(d.recent_runs || [])}</section>`;
    const form = body.querySelector('#cl-imp');
    if (form) form.addEventListener('submit', async e => {
      e.preventDefault();
      const file = form.querySelector('[name=file]').files[0];
      if (!file) return VEYRS.toast(t('Choose a report file.'), 'err');
      try {
        const r = await upload('/cloud/posture/imports', { source: form.source.value, target_asset: form.target_asset.value.trim() }, { file });
        VEYRS.toast(t('Imported: {created} new findings, {rejected} rejected.', { created: r.findings_created, rejected: r.records_rejected }), r.status === 'complete' ? 'ok' : 'err');
        overviewTab(body).catch(fail);
      } catch (ex) { fail(ex); }
    });
  }
  function runsTable(runs) {
    if (!runs.length) return empty(t('No posture imports yet'), '');
    return `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('When'))}</th><th scope="col">${esc(t('Source'))}</th>
      <th scope="col">${esc(t('File'))}</th><th scope="col">${esc(t('Status'))}</th><th scope="col" class="num">${esc(t('Evaluated'))}</th>
      <th scope="col" class="num">${esc(t('New findings'))}</th><th scope="col" class="num">${esc(t('Rejected'))}</th></tr></thead>
      <tbody>${runs.map(r => `<tr><td>${fmtDate(r.created_at)}</td><td class="mono" data-no-i18n>${esc(r.source)}</td>
        <td data-no-i18n>${esc(r.filename || '—')}</td><td>${statusPill(r.status)}${r.error ? `<div class="small muted" data-no-i18n>${esc(r.error)}</div>` : ''}</td>
        <td class="num">${num((r.summary || {}).evaluated)}</td><td class="num">${num(r.findings_created)}</td><td class="num">${num(r.records_rejected)}</td></tr>`).join('')}</tbody></table></div>`;
  }

  /* ── Analyses ─────────────────────────────────────────────────────── */
  async function analysesTab(body) {
    const [list, assets] = await Promise.all([VEYRS.api('/cloud/analyses'), can('cloud:write') ? assetOptions() : []]);
    const items = (list && list.items) || [];
    const write = can('cloud:write');
    body.innerHTML = `${write ? `<div class="grid2">
        <section class="card" aria-labelledby="cl-rb-h"><h2 id="cl-rb-h">${esc(t('Kubernetes RBAC and workloads'))}</h2>
          <p class="small muted">${esc(t('Upload the output of: kubectl get roles,clusterroles,rolebindings,clusterrolebindings,pods -A -o json'))}</p>
          <form id="cl-rb" novalidate>
            <div class="field"><label for="cl-rb-file">${esc(t('Dump file'))}</label><input id="cl-rb-file" type="file" name="file" accept=".json" required></div>
            <div class="field"><label for="cl-rb-asset">${esc(t('Cluster asset'))}</label>${assetSelect(assets, 'asset_id')}</div>
            <label class="inline"><input type="checkbox" name="include_system_namespaces"> ${esc(t('Include kube-system workloads'))}</label>
            <div class="mt-2"><button type="submit" class="btn btn-primary">${esc(t('Analyse'))}</button></div></form></section>
        <section class="card" aria-labelledby="cl-dk-h"><h2 id="cl-dk-h">${esc(t('Docker host'))}</h2>
          <p class="small muted">${esc(t('Upload docker inspect output, the daemon.json, or both.'))}</p>
          <form id="cl-dk" novalidate>
            <div class="field"><label for="cl-dk-i">${esc(t('docker inspect output'))}</label><input id="cl-dk-i" type="file" name="inspect" accept=".json"></div>
            <div class="field"><label for="cl-dk-d">${esc(t('daemon.json'))}</label><input id="cl-dk-d" type="file" name="daemon" accept=".json"></div>
            <div class="field"><label for="cl-dk-asset">${esc(t('Host asset'))}</label>${assetSelect(assets, 'asset_id')}</div>
            <div class="mt-2"><button type="submit" class="btn btn-primary">${esc(t('Analyse'))}</button></div></form></section>
      </div>` : ''}
      <section class="card mt-4" aria-labelledby="cl-an-h"><h2 id="cl-an-h">${esc(t('Analyses'))}</h2>
        ${items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('When'))}</th><th scope="col">${esc(t('Kind'))}</th>
          <th scope="col">${esc(t('Label'))}</th><th scope="col">${esc(t('Detections'))}</th><th scope="col" class="num">${esc(t('New findings'))}</th></tr></thead>
          <tbody>${items.map(a => `<tr class="clickable" tabindex="0" data-id="${esc(a.id)}"><td>${fmtDate(a.created_at)}</td>
            <td>${esc(a.kind === 'docker_config' ? t('Docker') : t('Kubernetes'))} <span class="small muted">${esc(a.origin === 'live' ? t('live') : t('upload'))}</span></td>
            <td data-no-i18n>${esc(a.label)}</td><td>${sevRow((a.summary || {}).severity)}</td><td class="num">${a.asset_id ? num(a.findings_created) : '—'}</td></tr>`).join('')}</tbody></table></div>`
          : empty(t('No analyses yet'), t('Upload a cluster dump or a Docker inspect file.'))}
      </section>`;
    const open = e => {
      const row = e.target.closest('tr[data-id]');
      if (row && (e.type === 'click' || e.key === 'Enter')) location.hash = '#/cloud-analysis/' + enc(row.dataset.id);
    };
    body.addEventListener('click', open);
    body.addEventListener('keydown', open);
    const wire = (id, path, build) => {
      const f = body.querySelector(id);
      if (!f) return;
      f.addEventListener('submit', async e => {
        e.preventDefault();
        try {
          const { fields, files } = build(f);
          const r = await upload(path, fields, files);
          VEYRS.toast(t('Analysis stored: {n} detections.', { n: (r.summary || {}).detections || 0 }), 'ok');
          location.hash = '#/cloud-analysis/' + enc(r.id);
        } catch (ex) { fail(ex); }
      });
    };
    wire('#cl-rb', '/cloud/rbac/analyze', f => ({
      fields: { asset_id: f.asset_id.value, include_system_namespaces: f.include_system_namespaces.checked },
      files: { file: f.file.files[0] } }));
    wire('#cl-dk', '/cloud/docker/analyze', f => ({
      fields: { asset_id: f.asset_id.value }, files: { inspect: f.inspect.files[0], daemon: f.daemon.files[0] } }));
  }

  async function analysisPage(el, parts) {
    const id = parts && parts[0];
    if (!id) { location.hash = '#/cloud?tab=analyses'; return; }
    el.innerHTML = loading();
    let a;
    try { a = await VEYRS.api('/cloud/analyses/' + enc(id)); } catch (e) { fail(e); el.innerHTML = empty(t('Analysis not found'), ''); return; }
    const dets = a.detections || [];
    const rules = Object.keys((a.summary || {}).rules || {}).sort();
    el.innerHTML = `<div class="page-head"><div><h1 data-no-i18n>${esc(a.label)}</h1>
        <p class="lede">${esc(a.kind === 'docker_config' ? t('Docker configuration analysis') : t('Kubernetes RBAC and workload analysis'))} · ${fmtDate(a.created_at)}</p></div>
        <div class="page-actions"><a class="btn" href="#/cloud?tab=analyses">${esc(t('All analyses'))}</a></div></div>
      <div class="grid cols-4">
        ${SEVS.slice(0, 4).map(s => `<div class="card stat${s === 'critical' && (a.summary.severity || {}).critical ? ' crit' : ''}"><span class="label">${VEYRS.sevPill(s)}</span><span class="value">${num(((a.summary || {}).severity || {})[s] || 0)}</span></div>`).join('')}
      </div>
      <p class="small muted mt-3">${a.asset_id ? esc(t('Filed as findings on the linked asset: {n} new, {u} updated.', { n: a.findings_created, u: a.findings_updated }))
        : esc(t('No asset was linked, so these detections are shown here only and no finding was created.'))}</p>
      <section class="card mt-3" aria-labelledby="cl-det-h"><h2 id="cl-det-h">${esc(t('Detections'))}</h2>
        <div class="row mb-2"><label for="cl-rule">${esc(t('Rule'))}</label><select id="cl-rule"><option value="">${esc(t('All rules'))}</option>${rules.map(r => `<option value="${esc(r)}">${esc(r)}</option>`).join('')}</select></div>
        <div id="cl-det"></div></section>
      <section class="card mt-4" aria-labelledby="cl-obj-h"><h2 id="cl-obj-h">${esc(t('Objects read'))}</h2>${counts((a.summary || {}).objects)}</section>`;
    const draw = rule => {
      const rows = rule ? dets.filter(d => d.rule === rule) : dets;
      el.querySelector('#cl-det').innerHTML = rows.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Severity'))}</th>
        <th scope="col">${esc(t('Detection'))}</th><th scope="col">${esc(t('Object'))}</th><th scope="col">${esc(t('Subjects'))}</th><th scope="col">${esc(t('Recommendation'))}</th></tr></thead>
        <tbody>${rows.map(d => `<tr><td>${VEYRS.sevPill(d.severity)}</td>
          <td data-no-i18n><strong>${esc(d.title)}</strong><div class="small muted">${esc(d.detail || '')}</div><div class="small mono">${esc(d.rule)}</div></td>
          <td class="mono" data-no-i18n>${esc(d.object || '—')}${d.role ? `<div class="small muted">${esc(d.role)}</div>` : ''}</td>
          <td data-no-i18n>${(d.subjects || []).map(s => `<div class="small">${esc(s)}</div>`).join('') || '—'}</td>
          <td class="small" data-no-i18n>${esc(d.recommendation || '')}</td></tr>`).join('')}</tbody></table></div>`
        : empty(t('No detections'), t('Nothing risky was found in what was read.'));
    };
    el.querySelector('#cl-rule').addEventListener('change', e => draw(e.target.value));
    draw('');
  }

  /* ── Clusters ─────────────────────────────────────────────────────── */
  function clusterForm(c, assets) {
    c = c || { verify_tls: true, enabled: true, collect_interval_hours: 0 };
    return `<div class="grid2">
      <div class="field"><label for="clc-name">${esc(t('Name'))}</label><input id="clc-name" name="name" maxlength="160" value="${esc(c.name || '')}"></div>
      <div class="field"><label for="clc-url">${esc(t('API server URL'))}</label><input id="clc-url" name="server_url" placeholder="https://203.0.113.10:6443" value="${esc(c.server_url || '')}"></div>
      <div class="field"><label for="clc-tok">${esc(c.has_token ? t('Replace read-only token (leave empty to keep)') : t('Read-only bearer token'))}</label><input id="clc-tok" name="token" type="password" autocomplete="off"></div>
      <div class="field"><label for="clc-int">${esc(t('Collect every (hours, 0 = on demand)'))}</label><input id="clc-int" name="collect_interval_hours" type="number" min="0" max="720" value="${esc(c.collect_interval_hours)}"></div>
      <div class="field"><label for="clc-asset">${esc(t('Cluster asset'))}</label>${assetSelect(assets, 'asset_id', c.asset_id)}</div>
      <div class="field"><label for="clc-ca">${esc(t('Cluster CA certificate (PEM, optional)'))}</label><textarea id="clc-ca" name="ca_pem" rows="3"></textarea></div>
      </div>
      <label class="inline"><input type="checkbox" name="verify_tls"${c.verify_tls ? ' checked' : ''}> ${esc(t('Verify the server certificate'))}</label>
      <label class="inline"><input type="checkbox" name="include_system_namespaces"${c.include_system_namespaces ? ' checked' : ''}> ${esc(t('Include kube-system workloads'))}</label>
      <label class="inline"><input type="checkbox" name="enabled"${c.enabled ? ' checked' : ''}> ${esc(t('Enabled'))}</label>
      <p class="field-help">${esc(t('Bind the token to a read-only ClusterRole (get, list on RBAC objects, pods and service accounts). VEYRS only ever sends GET requests.'))}</p>`;
  }
  function clusterPayload(f, existing) {
    const out = { name: (f.name || '').trim(), server_url: (f.server_url || '').trim(), verify_tls: !!f.verify_tls,
      include_system_namespaces: !!f.include_system_namespaces, enabled: !!f.enabled,
      collect_interval_hours: Number(f.collect_interval_hours || 0) };
    if (f.token) out.token = f.token;
    if (f.ca_pem && f.ca_pem.trim()) out.ca_pem = f.ca_pem.trim();
    if (f.asset_id) out.asset_id = f.asset_id; else if (existing && existing.asset_id) out.clear_asset = true;
    return out;
  }
  async function clustersTab(body) {
    const [list, assets] = await Promise.all([VEYRS.api('/cloud/clusters'), can('cloud:admin') ? assetOptions() : []]);
    const items = (list && list.items) || [];
    const admin = can('cloud:admin'), write = can('cloud:write');
    body.innerHTML = `${admin ? `<div class="row mb-2"><button type="button" class="btn btn-primary" id="clc-add">${esc(t('Add cluster'))}</button></div>` : ''}
      ${items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Name'))}</th><th scope="col">${esc(t('API server'))}</th>
        <th scope="col">${esc(t('Token'))}</th><th scope="col">${esc(t('Schedule'))}</th><th scope="col">${esc(t('Last collection'))}</th>
        <th scope="col"><span class="sr-only">${esc(t('Actions'))}</span></th></tr></thead>
        <tbody>${items.map(c => `<tr><td data-no-i18n><strong>${esc(c.name)}</strong>${c.enabled ? '' : ` <span class="pill st-neutral">${esc(t('Disabled'))}</span>`}</td>
          <td class="mono" data-no-i18n>${esc(c.server_url)}</td><td>${esc(c.has_token ? t('Stored') : t('None'))}</td>
          <td>${c.collect_interval_hours ? esc(t('Every {n} h', { n: c.collect_interval_hours })) : esc(t('On demand'))}</td>
          <td>${statusPill(c.last_status)} <span class="small muted">${fmtDate(c.last_collected_at)}</span>${c.last_error ? `<div class="small muted" data-no-i18n>${esc(c.last_error)}</div>` : ''}
            ${c.last_analysis_id ? `<div class="small"><a href="#/cloud-analysis/${enc(c.last_analysis_id)}">${esc(t('Latest analysis'))}</a></div>` : ''}</td>
          <td class="nowrap">${write ? `<button type="button" class="btn btn-sm" data-act="collect" data-id="${esc(c.id)}">${esc(t('Collect now'))}</button>` : ''}
            ${admin ? `<button type="button" class="btn btn-sm" data-act="edit" data-id="${esc(c.id)}" aria-label="${esc(t('Edit {name}', { name: c.name }))}">${esc(t('Edit'))}</button>
            <button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${esc(c.id)}" aria-label="${esc(t('Delete {name}', { name: c.name }))}">${esc(t('Delete'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
        : empty(t('No clusters'), t('Add a cluster with a read-only token, or upload a dump on the Analyses tab.'))}`;
    const edit = async c => {
      const r = await VEYRS.modal({ title: c ? t('Edit cluster') : t('Add cluster'), wide: true, dismiss: t('Cancel'),
        body: clusterForm(c, assets), actions: [{ label: c ? t('Save') : t('Add'), cls: 'btn-primary' }] });
      if (!r) return;
      try {
        const payload = clusterPayload(r, c);
        if (c) await VEYRS.api('/cloud/clusters/' + enc(c.id), { method: 'PATCH', body: JSON.stringify(payload) });
        else await VEYRS.api('/cloud/clusters', { method: 'POST', body: JSON.stringify(payload) });
        VEYRS.toast(t('Cluster saved.'), 'ok');
        clustersTab(body).catch(fail);
      } catch (ex) { fail(ex); }
    };
    const add = body.querySelector('#clc-add');
    if (add) add.addEventListener('click', () => edit(null));
    body.addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const c = items.find(x => String(x.id) === b.dataset.id);
      if (!c) return;
      if (b.dataset.act === 'edit') return edit(c);
      if (b.dataset.act === 'collect') {
        b.disabled = true;
        try {
          const r = await VEYRS.api('/cloud/clusters/' + enc(c.id) + '/collect', { method: 'POST' });
          VEYRS.toast(r.analysis ? t('Collected: {n} detections.', { n: (r.analysis.summary || {}).detections || 0 }) : t('Collection failed: {error}', { error: r.cluster.last_error || '' }), r.analysis ? 'ok' : 'err');
        } catch (ex) { fail(ex); }
        return clustersTab(body).catch(fail);
      }
      const ok = await VEYRS.modal({ title: t('Delete cluster'), body: `<p>${esc(t('Delete the cluster {name} and its stored token? Analyses and findings stay.', { name: c.name }))}</p>`,
        dismiss: t('Cancel'), actions: [{ label: t('Delete'), cls: 'btn-danger' }] });
      if (!ok) return;
      try { await VEYRS.api('/cloud/clusters/' + enc(c.id), { method: 'DELETE' }); VEYRS.toast(t('Cluster deleted.'), 'ok'); clustersTab(body).catch(fail); } catch (ex) { fail(ex); }
    });
  }

  /* ── Discovery ────────────────────────────────────────────────────── */
  async function discoveryTab(body) {
    const write = can('cloud:write');
    body.innerHTML = `<section class="card" aria-labelledby="cl-ds-h"><h2 id="cl-ds-h">${esc(t('Cloud asset discovery'))}</h2>
      <p class="small muted measure">${esc(t('Registers the resources a Prowler report names as cloud resource assets, with provider, account and region. Ownership is never inferred: owner, team and business service stay empty for you to set.'))}</p>
      <form id="cl-ds" novalidate><div class="field"><label for="cl-ds-file">${esc(t('Prowler report'))}</label><input id="cl-ds-file" type="file" name="file" accept=".json,.jsonl" required></div>
      <div class="row"><button type="submit" class="btn">${esc(t('Preview'))}</button></div></form>
      <div id="cl-ds-out" class="mt-3"></div></section>`;
    const form = body.querySelector('#cl-ds'), out = body.querySelector('#cl-ds-out');
    let file = null;
    const show = (r) => {
      const label = { create: t('New'), update: t('Update'), unchanged: t('Unchanged'), deleted: t('Deleted (skipped)') };
      out.innerHTML = `<p class="small">${esc(t('{create} new, {update} to update, {unchanged} unchanged, {deleted} deleted by an operator (left alone).', r.counts))}</p>
        ${!r.apply && write && (r.counts.create || r.counts.update) ? `<div class="row mb-2"><button type="button" class="btn btn-primary" id="cl-ds-apply">${esc(t('Register these assets'))}</button></div>` : ''}
        <div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Action'))}</th><th scope="col">${esc(t('Resource'))}</th>
          <th scope="col">${esc(t('Provider'))}</th><th scope="col">${esc(t('Account'))}</th><th scope="col">${esc(t('Region'))}</th>
          <th scope="col">${esc(t('Type'))}</th><th scope="col" class="num">${esc(t('Failed checks'))}</th></tr></thead>
        <tbody>${r.resources.map(x => `<tr><td><span class="pill ${x.action === 'create' ? 'st-ok' : x.action === 'deleted' ? 'st-neutral' : 'st-warn'}">${esc(label[x.action] || x.action)}</span></td>
          <td data-no-i18n>${x.asset_id ? `<a href="#/asset/${enc(x.asset_id)}">${esc(x.name)}</a>` : esc(x.name)}<div class="small muted mono">${esc(x.uid)}</div></td>
          <td data-no-i18n>${esc(x.provider)}</td><td class="mono" data-no-i18n>${esc(x.account || '—')}</td><td data-no-i18n>${esc(x.region || '—')}</td>
          <td class="small" data-no-i18n>${esc(x.resource_type || '—')}</td><td class="num">${num(x.failed)}</td></tr>`).join('')}</tbody></table></div>`;
      const apply = out.querySelector('#cl-ds-apply');
      if (apply) apply.addEventListener('click', async () => {
        try { const res = await upload('/cloud/discovery/apply', {}, { file }); VEYRS.toast(t('Assets registered.'), 'ok'); show(res); } catch (ex) { fail(ex); }
      });
    };
    form.addEventListener('submit', async e => {
      e.preventDefault();
      file = form.querySelector('[name=file]').files[0];
      if (!file) return VEYRS.toast(t('Choose a report file.'), 'err');
      out.innerHTML = loading();
      try { show(await upload('/cloud/discovery/preview', {}, { file })); } catch (ex) { fail(ex); out.innerHTML = ''; }
    });
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */
  VEYRS.registerModule({
    key: 'cloud',
    nav: [
      { group: 'exposure', groupLabel: t('Exposure'), groupIco: 'network', path: 'cloud', label: t('Cloud security'),
        ico: 'network', perm: 'cloud:read', children: [
          { path: 'cloud', label: t('Overview'), q: { tab: 'overview' }, def: true },
          { path: 'cloud', label: t('Analyses'), q: { tab: 'analyses' } },
          { path: 'cloud', label: t('Clusters'), q: { tab: 'clusters' } },
          { path: 'cloud', label: t('Discovery'), q: { tab: 'discovery' } },
        ] },
    ],
    routes: { 'cloud': page, 'cloud-analysis': analysisPage },
  });
})();
