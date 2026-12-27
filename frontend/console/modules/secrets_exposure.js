/* VEYRS Console -- Secrets exposure module.
 *
 * Leaked credentials from Gitleaks / TruffleHog / Trivy reports and the
 * native scanner (uploads, repositories), always masked: type, preview (first
 * 4 + last 2 characters), keyed fingerprint and places. Plain JS on the
 * console contract (window.VEYRS): no framework, no inline style or handler,
 * every value escaped, every UI string through VEYRS.t and listed in
 * i18n/en/secrets_exposure.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('secrets_exposure module: the console core (window.VEYRS) is not loaded');
    return;
  }

  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || VEYRS.t('Request failed.'), 'err');
  const loading = () => `<div class="loading">${esc(VEYRS.t('Loading…'))}</div>`;
  const BASE = '/secrets-exposure';
  const STATUSES = ['open', 'rotated', 'revoked', 'false_positive', 'accepted'];
  let seq = 0;
  const uid = p => p + (++seq);

  function statusLabel(s) {
    return ({ open: VEYRS.t('Open'), rotated: VEYRS.t('Rotated'), revoked: VEYRS.t('Revoked'),
      false_positive: VEYRS.t('False positive'), accepted: VEYRS.t('Accepted') })[s] || s;
  }
  function statusPill(s) {
    const cls = s === 'open' ? 'st-warn' : (s === 'rotated' || s === 'revoked') ? 'st-ok'
      : s === 'accepted' ? 'st-accepted' : 'st-neutral';
    return `<span class="pill ${cls}">${esc(statusLabel(s))}</span>`;
  }
  function jobPill(s) {
    const cls = ({ done: 'st-succeeded', failed: 'st-failed', running: 'st-running', queued: 'st-queued' })[s] || 'st-neutral';
    const label = ({ done: VEYRS.t('Done'), failed: VEYRS.t('Failed'), running: VEYRS.t('Running'), queued: VEYRS.t('Queued') })[s] || s;
    return `<span class="pill ${cls}">${esc(label)}</span>`;
  }
  const place = s => [s.repository, s.path ? (s.path + (s.line ? ':' + s.line : '')) : null].filter(Boolean).join(' · ') || '—';

  async function assetOptions(selected) {
    let items = [];
    try { const d = await VEYRS.api('/assets'); items = (d && d.items) || []; } catch { items = []; }
    return `<option value="">${esc(VEYRS.t('No asset (no findings, sightings only)'))}</option>` +
      items.map(a => `<option value="${esc(a.id)}"${String(a.id) === String(selected || '') ? ' selected' : ''}>${esc(a.name)}</option>`).join('');
  }

  function whenPresent(id, fn) {
    const el = document.getElementById(id);
    if (el) return fn(el);
    setTimeout(() => { const e2 = document.getElementById(id); if (e2) fn(e2); }, 0);
  }

  /* A modal holding a form; resolves with a FormData (files included) or null. */
  async function formModal(title, submitLabel, bodyHtml) {
    const fid = uid('sxf');
    let form = null;
    const p = VEYRS.modal({ title, wide: true, dismiss: VEYRS.t('Cancel'),
      body: `<form id="${fid}" novalidate>${bodyHtml}</form>`,
      actions: [{ label: submitLabel, cls: 'btn-primary' }] });
    whenPresent(fid, el => { form = el; });
    const r = await p;
    if (r === null || r === undefined || !form) return null;
    return new FormData(form);
  }

  async function download(fmt) {
    try {
      const body = await VEYRS.api(`${BASE}/export?format=${fmt}`);
      const text = typeof body === 'string' ? body : JSON.stringify(body);
      const blob = new Blob([text], { type: fmt === 'json' ? 'application/json' : 'text/csv' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `exposed-secrets.${fmt}`;
      document.body.appendChild(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
    } catch (e) { fail(e); }
  }

  /* ══ Overview + list ═══════════════════════════════════════════════ */

  async function overviewPage(el, parts, params) {
    const write = can('secretexposure:write');
    const q0 = (params && typeof params.get === 'function' ? params.get('q') : null) || '';
    const st0 = (params && typeof params.get === 'function' ? params.get('status') : null) || 'open';
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Secrets exposure'))}</h1>
        <p>${esc(VEYRS.t('Leaked credentials found in code, archives and scanner reports. VEYRS keeps only the type, a keyed fingerprint, the first 4 and last 2 characters and where each secret was seen.'))}</p></div>
        <div class="page-actions">
          ${write ? `<button type="button" class="btn btn-primary" id="sx-upload">${esc(VEYRS.t('Scan a file or archive'))}</button>
          <button type="button" class="btn" id="sx-import">${esc(VEYRS.t('Import a report'))}</button>
          <button type="button" class="btn" id="sx-sync">${esc(VEYRS.t('Sync from findings'))}</button>` : ''}
          <button type="button" class="btn" id="sx-csv">${esc(VEYRS.t('Export CSV'))}</button>
          <button type="button" class="btn" id="sx-json">${esc(VEYRS.t('Export JSON'))}</button>
        </div></div>
      <div id="sx-kpis">${loading()}</div>
      <form class="filters mt-4" id="sx-f" role="search">
        <label class="sr-only" for="sx-q">${esc(VEYRS.t('Search'))}</label>
        <input id="sx-q" name="q" type="search" value="${esc(q0)}" placeholder="${esc(VEYRS.t('Type, repository or path'))}">
        <label class="sr-only" for="sx-st">${esc(VEYRS.t('Status'))}</label>
        <select id="sx-st" name="status"><option value="">${esc(VEYRS.t('Any status'))}</option>
          ${STATUSES.map(s => `<option value="${s}"${s === st0 ? ' selected' : ''}>${esc(statusLabel(s))}</option>`).join('')}</select>
        <button type="submit" class="btn btn-sm">${esc(VEYRS.t('Filter'))}</button>
      </form>
      <section class="card" id="sx-list" aria-label="${esc(VEYRS.t('Exposed secrets'))}">${loading()}</section>`;

    const loadList = async () => {
      const q = el.querySelector('#sx-q').value.trim(), st = el.querySelector('#sx-st').value;
      const d = await VEYRS.api(`${BASE}/secrets?limit=200${q ? '&q=' + enc(q) : ''}${st ? '&status=' + enc(st) : ''}`);
      const box = el.querySelector('#sx-list');
      box.dataset.total = (d && d.total) || 0;
      box.innerHTML = VEYRS.table([
        { label: VEYRS.t('Type'), data: true, cell: r => `<strong>${esc(r.type)}</strong>${r.redacted_by_tool ? ` <span class="muted small">${esc(VEYRS.t('(redacted by the tool)'))}</span>` : ''}` },
        { label: VEYRS.t('Preview'), data: true, cell: r => `<span class="mono">${esc(r.preview)}</span>` },
        { label: VEYRS.t('Severity'), cell: r => VEYRS.sevPill(r.severity) },
        { label: VEYRS.t('Status'), cell: r => statusPill(r.status) },
        { label: VEYRS.t('Sources'), data: true, cell: r => esc((r.sources || []).join(', ')) },
        { label: VEYRS.t('Sightings'), num: true, cell: r => esc(r.sighting_count) },
        { label: VEYRS.t('Last seen'), cell: r => esc(fmtDate(r.last_seen_at)) },
      ], (d && d.items) || [], { onRow: true, emptyTitle: VEYRS.t('No exposed secrets'),
        emptyHint: VEYRS.t('Scan a file, import a Gitleaks, TruffleHog or Trivy report, or add a repository.') });
      box.querySelectorAll('tr[data-id]').forEach(tr => {
        const go = () => VEYRS.navigate(`secrets_exposure-secret/${tr.dataset.id}`);
        tr.addEventListener('click', go);
        tr.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
      });
    };
    const loadKpis = async () => {
      const s = await VEYRS.api(`${BASE}/summary`);
      const open = (s.by_status || {}).open || 0;
      const sev = s.open_by_severity || {};
      el.querySelector('#sx-kpis').innerHTML = `<div class="kpis">
        ${VEYRS.kpi({ label: esc(VEYRS.t('Open secrets')), value: VEYRS.fmtNum(open), tone: open ? 'crit' : '' })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Critical or high')), value: VEYRS.fmtNum((sev.critical || 0) + (sev.high || 0)) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('All secrets')), value: VEYRS.fmtNum(s.total || 0) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Sources')), value: VEYRS.fmtNum(Object.keys(s.sightings_by_source || {}).length) })}
      </div>
      <div class="grid cols-2 mt-4">
        <section class="card"><h2>${esc(VEYRS.t('Open by type'))}</h2><div data-no-i18n>${VEYRS.bars(s.open_by_type || {})}</div></section>
        <section class="card"><h2>${esc(VEYRS.t('Sightings by source'))}</h2><div data-no-i18n>${VEYRS.bars(s.sightings_by_source || {})}</div></section>
      </div>`;
    };
    const reload = () => { loadKpis().catch(fail); loadList().catch(fail); };
    el.querySelector('#sx-f').addEventListener('submit', e => { e.preventDefault(); loadList().catch(fail); });
    el.querySelector('#sx-csv').addEventListener('click', () => download('csv'));
    el.querySelector('#sx-json').addEventListener('click', () => download('json'));
    if (write) {
      el.querySelector('#sx-upload').addEventListener('click', async () => {
        const opts = await assetOptions();
        const fd = await formModal(VEYRS.t('Scan a file or archive'), VEYRS.t('Scan'), `
          <p class="small muted">${esc(VEYRS.t('Text files and zip, tar or tar.gz archives (one nested archive level). The file is scanned in memory and not kept.'))}</p>
          <div class="grid2">
            <label class="field"><span class="lbl">${esc(VEYRS.t('File'))}</span><input type="file" name="file" required></label>
            <label class="field"><span class="lbl">${esc(VEYRS.t('Asset'))}</span><select name="asset_id">${opts}</select>
              <span class="hint">${esc(VEYRS.t('With an asset, every secret also becomes a finding on it.'))}</span></label>
            <label class="field"><span class="lbl">${esc(VEYRS.t('Repository label'))}</span><input name="repository" maxlength="400"></label>
          </div>`);
        if (!fd) return;
        if (!fd.get('asset_id')) fd.delete('asset_id');
        try {
          const r = await VEYRS.api(`${BASE}/scan`, { method: 'POST', body: fd });
          VEYRS.toast(VEYRS.t('{hits} secrets found, {new} new.', { hits: r.hits, new: r.secrets_new }), 'ok');
          reload();
        } catch (e) { fail(e); }
      });
      el.querySelector('#sx-import').addEventListener('click', async () => {
        const fd = await formModal(VEYRS.t('Import a report'), VEYRS.t('Import'), `
          <div class="grid2">
            <label class="field"><span class="lbl">${esc(VEYRS.t('Report'))}</span><input type="file" name="file" required></label>
            <label class="field"><span class="lbl">${esc(VEYRS.t('Format'))}</span><select name="source">
              <option value="">${esc(VEYRS.t('Detect'))}</option><option value="gitleaks">Gitleaks</option>
              <option value="trufflehog">TruffleHog</option><option value="trivy">Trivy</option></select></label>
            <label class="field"><span class="lbl">${esc(VEYRS.t('Target asset name'))}</span><input name="target_asset" maxlength="255">
              <span class="hint">${esc(VEYRS.t('Required for reports that name no host (Gitleaks, TruffleHog).'))}</span></label>
            <label class="field"><span class="lbl">${esc(VEYRS.t('Repository'))}</span><input name="repository" maxlength="400"></label>
          </div>`);
        if (!fd) return;
        ['source', 'target_asset', 'repository'].forEach(k => { if (!fd.get(k)) fd.delete(k); });
        try {
          const r = await VEYRS.api(`${BASE}/import`, { method: 'POST', body: fd });
          if (r.status !== 'complete') VEYRS.toast(r.error || VEYRS.t('The report was not imported.'), 'err');
          else VEYRS.toast(VEYRS.t('{hits} secrets found, {new} new.', { hits: r.hits, new: r.secrets_new }), 'ok');
          reload();
        } catch (e) { fail(e); }
      });
      el.querySelector('#sx-sync').addEventListener('click', async () => {
        try {
          const r = await VEYRS.api(`${BASE}/sync`, { method: 'POST', body: JSON.stringify({ full: true }) });
          VEYRS.toast(VEYRS.t('{n} secret findings folded.', { n: r.findings_folded }), 'ok');
          reload();
        } catch (e) { fail(e); }
      });
    }
    reload();
  }

  /* ══ One secret ════════════════════════════════════════════════════ */

  async function secretPage(el, parts) {
    const id = parts && parts[0];
    if (!id) return VEYRS.navigate('secrets_exposure');
    el.innerHTML = loading();
    let s;
    try { s = await VEYRS.api(`${BASE}/secrets/${enc(id)}`); } catch (e) { el.innerHTML = ''; return fail(e); }
    const write = can('secretexposure:write');
    const g = s.guidance || {};
    el.innerHTML = `
      <div class="page-head"><div><h1 data-no-i18n>${esc(s.type)} <span class="mono">${esc(s.preview)}</span></h1>
        <p>${VEYRS.sevPill(s.severity)} ${statusPill(s.status)} <a href="#/secrets_exposure">${esc(VEYRS.t('All secrets'))}</a></p></div>
        <div class="page-actions"><button type="button" class="btn" id="sx-explain">${esc(VEYRS.t('What an explanation may see'))}</button></div></div>
      <div class="grid cols-2">
        <section class="card"><h2>${esc(VEYRS.t('Details'))}</h2><dl class="kv" data-no-i18n>
          <dt>${esc(VEYRS.t('Fingerprint'))}</dt><dd class="mono">${esc(s.fingerprint)}</dd>
          <dt>${esc(VEYRS.t('Length'))}</dt><dd>${esc(s.length ?? '—')}</dd>
          <dt>${esc(VEYRS.t('Sources'))}</dt><dd>${esc((s.sources || []).join(', '))}</dd>
          <dt>${esc(VEYRS.t('First seen'))}</dt><dd>${esc(fmtDate(s.first_seen_at))}</dd>
          <dt>${esc(VEYRS.t('Last seen'))}</dt><dd>${esc(fmtDate(s.last_seen_at))}</dd>
          <dt>${esc(VEYRS.t('Status reason'))}</dt><dd>${esc(s.status_reason || '—')}</dd>
        </dl>
        ${write ? `<form class="row mt-4" id="sx-st-f">
          <label class="sr-only" for="sx-st-v">${esc(VEYRS.t('Status'))}</label>
          <select id="sx-st-v" name="status">${STATUSES.map(x => `<option value="${x}"${x === s.status ? ' selected' : ''}>${esc(statusLabel(x))}</option>`).join('')}</select>
          <label class="sr-only" for="sx-st-r">${esc(VEYRS.t('Reason'))}</label>
          <input id="sx-st-r" name="reason" maxlength="2000" placeholder="${esc(VEYRS.t('Reason (required for false positive or accepted)'))}">
          <button type="submit" class="btn btn-sm btn-primary">${esc(VEYRS.t('Change status'))}</button></form>` : ''}</section>
        <section class="card"><h2>${esc(VEYRS.t('Remediation'))}</h2>
          <p class="small muted">${esc(VEYRS.t('A committed credential is disclosed: removing it from the code does not undo that. Revoke first, rotate, then purge history.'))}</p>
          <dl class="kv"><dt>${esc(VEYRS.t('Revoke'))}</dt><dd>${esc(g.revoke || '')}</dd>
            <dt>${esc(VEYRS.t('Rotate'))}</dt><dd>${esc(g.rotate || '')}</dd>
            <dt>${esc(VEYRS.t('Purge history'))}</dt><dd>${esc(g.purge_history || '')}</dd></dl></section>
      </div>
      <section class="card mt-4"><h2>${esc(VEYRS.t('Sightings'))}</h2>
        ${VEYRS.table([
          { label: VEYRS.t('Source'), data: true, cell: r => esc(r.source) },
          { label: VEYRS.t('Where'), data: true, cell: r => `<span class="mono">${esc(place(r))}</span>${r.archive_member ? `<div class="small muted">${esc(VEYRS.t('in {archive}', { archive: r.archive_member }))}</div>` : ''}` },
          { label: VEYRS.t('Commit'), data: true, cell: r => `<span class="mono">${esc(r.commit ? String(r.commit).slice(0, 12) : '—')}</span>` },
          { label: VEYRS.t('Finding'), cell: r => (r.finding_id ? `<a href="#/findings/${esc(r.finding_id)}">${esc(VEYRS.t('View finding'))}</a>` : '—') },
          { label: VEYRS.t('Seen'), num: true, cell: r => esc(r.seen_count) },
          { label: VEYRS.t('Last seen'), cell: r => esc(fmtDate(r.last_seen_at)) },
        ], s.sightings || [], { emptyTitle: VEYRS.t('No sightings') })}</section>`;
    el.querySelector('#sx-explain').addEventListener('click', async () => {
      try {
        const ctx = await VEYRS.api(`${BASE}/secrets/${enc(id)}/explain`);
        VEYRS.modal({ title: VEYRS.t('What an explanation may see'), wide: true, dismiss: VEYRS.t('Close'),
          body: `<p class="small muted">${esc(VEYRS.t('This masked context is all an AI explanation of this secret is given.'))}</p>
            <pre class="mono" data-no-i18n>${esc(JSON.stringify(ctx, null, 2))}</pre>` });
      } catch (e) { fail(e); }
    });
    const f = el.querySelector('#sx-st-f');
    if (f) f.addEventListener('submit', async e => {
      e.preventDefault();
      try {
        await VEYRS.api(`${BASE}/secrets/${enc(id)}`, { method: 'PATCH', body: JSON.stringify({
          status: f.querySelector('#sx-st-v').value, reason: f.querySelector('#sx-st-r').value || null }) });
        VEYRS.toast(VEYRS.t('Status changed.'), 'ok');
        secretPage(el, parts);
      } catch (ex) { fail(ex); }
    });
  }

  /* ══ Repositories ══════════════════════════════════════════════════ */

  async function reposPage(el) {
    const admin = can('secretexposure:admin'), write = can('secretexposure:write');
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Secret scanning repositories'))}</h1>
        <p>${esc(VEYRS.t('Repositories the native scanner reads, read-only: an archive download over https or a shallow git clone. Scans run in the background job.'))}</p></div>
        <div class="page-actions">${admin ? `<button type="button" class="btn btn-primary" id="sx-radd">${esc(VEYRS.t('Add repository'))}</button>` : ''}</div></div>
      <section class="card" id="sx-repos">${loading()}</section>`;
    let items = [];
    const load = async () => {
      items = ((await VEYRS.api(`${BASE}/repositories`)) || {}).items || [];
      el.querySelector('#sx-repos').innerHTML = VEYRS.table([
        { label: VEYRS.t('Name'), data: true, cell: r => `<strong>${esc(r.name)}</strong><div class="small muted mono">${esc(r.url)}</div>` },
        { label: VEYRS.t('Mode'), cell: r => esc(r.mode === 'git' ? VEYRS.t('Git clone') : VEYRS.t('Archive')) },
        { label: VEYRS.t('Token'), cell: r => esc(r.has_token ? VEYRS.t('Stored') : VEYRS.t('None')) },
        { label: VEYRS.t('Last scan'), cell: r => `${esc(fmtDate(r.last_scan_at))} ${r.last_status !== 'never' ? jobPill(r.last_status === 'ok' ? 'done' : 'failed') : ''}${r.last_error ? `<div class="small muted">${esc(r.last_error)}</div>` : ''}` },
        { label: VEYRS.t('Actions'), cell: r => `<span class="nowrap">
            ${write ? `<button type="button" class="btn btn-sm" data-act="scan" data-id="${esc(r.id)}">${esc(VEYRS.t('Scan now'))}</button>` : ''}
            ${admin ? `<button type="button" class="btn btn-sm" data-act="edit" data-id="${esc(r.id)}">${esc(VEYRS.t('Edit'))}</button>
            <button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${esc(r.id)}">${esc(VEYRS.t('Delete'))}</button>` : ''}</span>` },
      ], items, { emptyTitle: VEYRS.t('No repositories'), emptyHint: VEYRS.t('Add a repository to scan it on demand.') });
    };
    const form = async r => {
      const opts = await assetOptions(r && r.asset_id);
      return formModal(r ? VEYRS.t('Edit repository') : VEYRS.t('Add repository'), r ? VEYRS.t('Save') : VEYRS.t('Add'), `
        <div class="grid2">
          <label class="field"><span class="lbl">${esc(VEYRS.t('Name'))}</span><input name="name" required maxlength="200" value="${esc(r ? r.name : '')}"></label>
          <label class="field"><span class="lbl">${esc(VEYRS.t('URL (https)'))}</span><input name="url" required value="${esc(r ? r.url : '')}"></label>
          <label class="field"><span class="lbl">${esc(VEYRS.t('Mode'))}</span><select name="mode">
            <option value="archive"${r && r.mode === 'git' ? '' : ' selected'}>${esc(VEYRS.t('Archive'))}</option>
            <option value="git"${r && r.mode === 'git' ? ' selected' : ''}>${esc(VEYRS.t('Git clone'))}</option></select></label>
          <label class="field"><span class="lbl">${esc(VEYRS.t('Branch'))}</span><input name="branch" maxlength="200" value="${esc(r && r.branch ? r.branch : '')}"></label>
          <label class="field"><span class="lbl">${esc(VEYRS.t('Read-only access token'))}</span><input name="token" type="password" autocomplete="off">
            <span class="hint">${esc(r && r.has_token ? VEYRS.t('A token is stored. Leave empty to keep it.') : VEYRS.t('Optional. Stored encrypted and never shown again.'))}</span></label>
          <label class="field"><span class="lbl">${esc(VEYRS.t('Asset'))}</span><select name="asset_id">${opts}</select></label>
        </div>`);
    };
    const payload = fd => {
      const out = { name: fd.get('name'), url: fd.get('url'), mode: fd.get('mode'), branch: fd.get('branch') || null };
      if (fd.get('token')) out.token = fd.get('token');
      if (fd.get('asset_id')) out.asset_id = fd.get('asset_id');
      return out;
    };
    const addBtn = el.querySelector('#sx-radd');
    if (addBtn) addBtn.addEventListener('click', async () => {
      const fd = await form(null);
      if (!fd) return;
      try { await VEYRS.api(`${BASE}/repositories`, { method: 'POST', body: JSON.stringify(payload(fd)) }); VEYRS.toast(VEYRS.t('Repository added.'), 'ok'); load().catch(fail); } catch (e) { fail(e); }
    });
    el.querySelector('#sx-repos').addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const r = items.find(x => String(x.id) === b.dataset.id);
      if (!r) return;
      try {
        if (b.dataset.act === 'scan') {
          await VEYRS.api(`${BASE}/repositories/${enc(r.id)}/scan`, { method: 'POST', body: '{}' });
          VEYRS.toast(VEYRS.t('Scan queued.'), 'ok');
        } else if (b.dataset.act === 'edit') {
          const fd = await form(r);
          if (!fd) return;
          const body = payload(fd);
          if (!fd.get('asset_id') && r.asset_id) body.clear_asset = true;
          await VEYRS.api(`${BASE}/repositories/${enc(r.id)}`, { method: 'PATCH', body: JSON.stringify(body) });
          VEYRS.toast(VEYRS.t('Repository saved.'), 'ok');
        } else {
          const ok = await VEYRS.modal({ title: VEYRS.t('Delete repository'), dismiss: VEYRS.t('Cancel'),
            body: `<p>${esc(VEYRS.t('Delete the repository {name}? Secrets already found stay.', { name: r.name }))}</p>`,
            actions: [{ label: VEYRS.t('Delete'), cls: 'btn-danger' }] });
          if (ok === null || ok === undefined) return;
          await VEYRS.api(`${BASE}/repositories/${enc(r.id)}`, { method: 'DELETE' });
          VEYRS.toast(VEYRS.t('Repository deleted.'), 'ok');
        }
        load().catch(fail);
      } catch (ex) { fail(ex); }
    });
    await load();
  }

  /* ══ Scans ═════════════════════════════════════════════════════════ */

  async function scansPage(el) {
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Secret scans'))}</h1>
        <p>${esc(VEYRS.t('Every upload, report import and repository scan, with what was read and what was skipped. Content is never stored.'))}</p></div></div>
      <section class="card" id="sx-scans">${loading()}</section>`;
    const d = await VEYRS.api(`${BASE}/scans?limit=200`);
    el.querySelector('#sx-scans').innerHTML = VEYRS.table([
      { label: VEYRS.t('Started'), cell: r => esc(fmtDate(r.started_at || r.created_at)) },
      { label: VEYRS.t('Kind'), cell: r => esc(({ upload: VEYRS.t('Uploaded file'), repo: VEYRS.t('Repository') })[r.kind] || r.kind) },
      { label: VEYRS.t('Label'), data: true, cell: r => esc(r.label || '—') },
      { label: VEYRS.t('Status'), cell: r => `${jobPill(r.status)}${r.error ? `<div class="small muted">${esc(r.error)}</div>` : ''}` },
      { label: VEYRS.t('Files'), num: true, cell: r => esc(r.files_scanned) },
      { label: VEYRS.t('Secrets found'), num: true, cell: r => esc(r.hits) },
      { label: VEYRS.t('New'), num: true, cell: r => esc(r.secrets_new) },
      { label: VEYRS.t('Skipped'), data: true, cell: r => esc(Object.entries(r.skipped || {}).map(([k, v]) => `${k}: ${v}`).join('; ') || '—') },
    ], (d && d.items) || [], { emptyTitle: VEYRS.t('No scans yet') });
  }

  VEYRS.registerModule({
    key: 'secrets_exposure',
    nav: [
      { group: 'appsec', groupLabel: VEYRS.t('Application security'), groupIco: 'shield',
        path: 'secrets_exposure', label: VEYRS.t('Secrets exposure'), ico: 'shield', perm: 'secretexposure:read' },
      { group: 'appsec', path: 'secrets_exposure-scans', label: VEYRS.t('Secret scans'), ico: 'jobs', perm: 'secretexposure:read' },
    ],
    configure: [
      { path: 'secrets_exposure-repos', label: VEYRS.t('Secret scanning repositories'), ico: 'sources',
        perm: 'secretexposure:read', sec: 'Data intake',
        blurb: VEYRS.t('Repositories the secrets scanner downloads or clones read-only.') },
    ],
    routes: {
      'secrets_exposure': overviewPage,
      'secrets_exposure-secret': secretPage,
      'secrets_exposure-scans': scansPage,
      'secrets_exposure-repos': reposPage,
    },
  });
})();
