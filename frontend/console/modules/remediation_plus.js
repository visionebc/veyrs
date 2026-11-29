/* VEYRS Console -- Remediation intelligence module.
 *
 * Per-vulnerability fix intelligence (every field with its source and basis),
 * the tenant's curated guidance, and remediation procedures/scripts: generate
 * from a template, polish the wording with a local AI (never a command), submit,
 * approve (a second person), download. VEYRS never runs them. Plain JS on the
 * console contract; strings through VEYRS.t (i18n/en/remediation_plus.json).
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
  const qp = (params, k) => (params && typeof params.get === 'function' ? params.get(k) : (params || {})[k]) || null;
  const fmt = s => (s ? VEYRS.fmtDate(s) : '—');
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const STATUS_PILL = { draft: 'st-neutral', in_review: 'st-warn', approved: 'st-ok', rejected: 'st-failed' };
  const STATUS_LABEL = { draft: 'Draft', in_review: 'In review', approved: 'Approved', rejected: 'Rejected' };
  const pill = s => `<span class="pill ${STATUS_PILL[s] || 'st-neutral'}">${esc(t(STATUS_LABEL[s] || s))}</span>`;
  const FIELDS = [
    ['affected_versions', 'Affected versions'], ['fixed_versions', 'Fixed versions'],
    ['recommended_patch', 'Recommended patch'], ['vendor_advisories', 'Vendor advisories'],
    ['temporary_mitigation', 'Temporary mitigation'], ['workaround', 'Workaround'],
    ['dependencies', 'Dependencies'], ['estimated_effort', 'Estimated effort'],
    ['potential_downtime', 'Potential downtime'], ['restart_required', 'Restart'],
    ['rollback', 'Rollback considerations'], ['verification', 'Verification'],
    ['kev_entry', 'CISA KEV'], ['external_advisories', 'Other advisories (OSV, GHSA)'],
    ['runbooks', 'Runbooks'], ['other_references', 'Other references'],
  ];

  function value(v) {
    if (v === null || v === undefined || (Array.isArray(v) && !v.length)) return `<span class="muted">—</span>`;
    if (typeof v === 'string') return `<span class="pre-wrap">${esc(v)}</span>`;
    if (Array.isArray(v) && v.every(x => x && typeof x === 'object' && x.url)) {
      return `<ul class="rem-links">${v.map(x => `<li><a href="${esc(x.url)}" rel="noopener noreferrer" target="_blank">${esc(x.url)}</a>${(x.tags || []).length ? ` <span class="small muted">${esc(x.tags.join(', '))}</span>` : ''}</li>`).join('')}</ul>`;
    }
    if (Array.isArray(v) && v.every(x => typeof x === 'string')) return `<ul class="rem-links">${v.map(x => `<li>${esc(x)}</li>`).join('')}</ul>`;
    const flat = x => x === null || ['string', 'number', 'boolean'].includes(typeof x)
      || (Array.isArray(x) && x.every(y => y === null || typeof y !== 'object'));
    if (!Array.isArray(v) && typeof v === 'object' && Object.values(v).every(flat)) {
      return `<dl class="kv rem-kv">${Object.entries(v).map(([k, x]) => `<dt>${esc(VEYRS.titleCase(k))}</dt><dd>${
        x === null || (Array.isArray(x) && !x.length) ? '—' : esc(Array.isArray(x) ? x.join(', ') : String(x))}</dd>`).join('')}</dl>`;
    }
    return `<pre class="rem-pre">${esc(JSON.stringify(v, null, 2))}</pre>`;
  }

  function intelCard(intel) {
    return `<div class="card"><div class="row-between"><h2 data-no-i18n>${esc(intel.cve_id)} ${intel.kev ? `<span class="pill pill-kev">KEV</span>` : ''}</h2>
        <span class="small muted">${esc(t('CVSS {s} · EPSS {e}', { s: intel.cvss ?? '—', e: intel.epss ?? '—' }))}</span></div>
      <p class="small" data-no-i18n>${esc(intel.title || '')}</p>
      ${intel.product ? `<p class="small">${esc(t('Product'))}: <strong data-no-i18n>${esc(intel.product.vendor || '')} ${esc(intel.product.name)}</strong>
        ${intel.installed_version ? ` · ${esc(t('installed {v}', { v: intel.installed_version }))}` : ''}${intel.platform ? ` · ${esc(t('platform {p}', { p: intel.platform }))}` : ''}</p>` : ''}
      <table class="rem-intel"><tbody>${FIELDS.map(([k, label]) => {
        const f = intel[k] || {};
        return `<tr><th scope="row">${esc(t(label))}</th><td data-no-i18n>${value(f.value)}</td>
          <td class="rem-src"><span class="mono small" data-no-i18n>${esc(f.source || '—')}</span>${f.basis ? `<div class="small muted" data-no-i18n>${esc(f.basis)}</div>` : ''}</td></tr>`;
      }).join('')}</tbody></table></div>`;
  }

  /* ── Intelligence ────────────────────────────────────────────────────── */
  async function intelligencePage(el, parts, params) {
    const cve = qp(params, 'cve'), finding = qp(params, 'finding');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Remediation intelligence'))}</h1>
        <p>${esc(t('What fixes a vulnerability, how long it takes, what it interrupts, how to roll it back and how to prove it is fixed. Every answer names its source.'))}</p></div></div>
      <div class="filters"><label>${esc(t('CVE or finding id'))} <input id="rem-q" class="mono" value="${esc(cve || finding || '')}" placeholder="CVE-2026-12345"></label>
        <button class="btn btn-primary" id="rem-go">${esc(t('Look up'))}</button></div>
      <div id="rem-body"></div>`;
    el.querySelector('#rem-go').onclick = () => {
      const q = el.querySelector('#rem-q').value.trim();
      VEYRS.navigate('#/remediation_plus' + VEYRS.qs(/^CVE-/i.test(q) ? { cve: q.toUpperCase() } : { finding: q }));
    };
    el.querySelector('#rem-q').onkeydown = e => { if (e.key === 'Enter') el.querySelector('#rem-go').click(); };
    const body = el.querySelector('#rem-body');
    if (!cve && !finding) {
      body.innerHTML = `<div class="empty"><strong>${esc(t('Look up a CVE or a finding'))}</strong>${esc(t('Open a finding from the queue, or type a CVE identifier.'))}</div>`;
      return;
    }
    body.innerHTML = loading();
    try {
      if (cve) {
        const intel = await VEYRS.get(`/remediation/cves/${enc(cve)}`);
        body.innerHTML = intelCard(intel) + generateCard({ cve_id: intel.cve_id, platform: intel.platform });
        wireGenerate(body);
        return;
      }
      const data = await VEYRS.get(`/remediation/findings/${enc(finding)}`);
      const plan = data.intelligence && data.intelligence.fix_plan;
      body.innerHTML = `${data.intelligence ? intelCard(data.intelligence) : `<div class="empty"><strong>${esc(t('No intelligence'))}</strong>${esc(data.reason || '')}</div>`}
        ${plan && plan.available ? `<div class="card mt-4"><h2>${esc(t('Fix plan'))}</h2><p class="small" data-no-i18n>${esc(plan.coverage.statement)}</p>
          ${plan.best_single_target ? `<p>${esc(t('Best single target'))}: <strong class="mono" data-no-i18n>${esc(plan.best_single_target.version)}</strong> (${esc(plan.best_single_target.step)})</p>` : `<p class="small muted" data-no-i18n>${esc(plan.best_single_target_reason || '')}</p>`}</div>` : ''}
        ${generateCard({ finding_id: data.finding_id, platform: data.intelligence && data.intelligence.platform })}
        <div class="card mt-4"><h2>${esc(t('Scripts for this finding'))}</h2>${scriptsTable(data.scripts || [])}</div>`;
      wireGenerate(body);
      wireScriptRows(body);
    } catch (e) { body.innerHTML = ''; fail(e); }
  }

  function generateCard(ctx) {
    if (!can('remediation:write')) return '';
    return `<div class="card mt-4" id="rem-gen" data-ctx="${esc(JSON.stringify(ctx))}"><h2>${esc(t('Generate a draft procedure and script'))}</h2>
      <p class="small muted">${esc(t('Template-based and deterministic. The result is a draft: a second person approves it before it downloads as approved. VEYRS never runs it.'))}</p>
      <div class="form-grid"><div class="field"><label class="lbl" for="rem-pf">${esc(t('Platform'))}</label><select id="rem-pf"></select></div></div>
      <div class="form-grid" id="rem-params"></div>
      <div class="form-actions"><button class="btn btn-primary" id="rem-generate">${esc(t('Generate draft'))}</button></div></div>`;
  }

  async function wireGenerate(root) {
    const card = root.querySelector('#rem-gen');
    if (!card) return;
    const ctx = JSON.parse(card.dataset.ctx || '{}');
    let platforms;
    try { platforms = (await VEYRS.get('/remediation/platforms')).items; } catch (e) { fail(e); return; }
    const sel = card.querySelector('#rem-pf');
    sel.innerHTML = platforms.map(p => `<option value="${esc(p.key)}"${p.key === ctx.platform ? ' selected' : ''}>${esc(t(p.label))}</option>`).join('');
    const drawParams = () => {
      const p = platforms.find(x => x.key === sel.value);
      card.querySelector('#rem-params').innerHTML = (p.params || []).map(f => `<div class="field">
        <label class="lbl" for="rem-p-${esc(f.name)}">${esc(t(f.label))}${f.required ? '<span class="req">*</span>' : ''}</label>
        <input id="rem-p-${esc(f.name)}" class="mono" data-param="${esc(f.name)}">${f.help ? `<span class="hint">${esc(t(f.help))}</span>` : ''}</div>`).join('')
        + `<p class="small muted">${esc(t('Restart: {r}. Downtime: {d}.', { r: p.restart, d: p.downtime }))}</p>`;
    };
    sel.onchange = drawParams;
    drawParams();
    card.querySelector('#rem-generate').onclick = async () => {
      const paramsOut = {};
      card.querySelectorAll('[data-param]').forEach(i => { if (i.value.trim()) paramsOut[i.dataset.param] = i.value.trim(); });
      try {
        const s = await VEYRS.post('/remediation/scripts', { ...ctx, platform: sel.value, params: paramsOut });
        VEYRS.ok(t('Draft generated.'));
        VEYRS.navigate(`#/remediation_plus-scripts?id=${enc(s.id)}`);
      } catch (e) { fail(e); }
    };
  }

  /* ── Scripts ─────────────────────────────────────────────────────────── */
  function scriptsTable(items) {
    return VEYRS.table([
      { label: t('Title'), cell: s => `<strong>${esc(s.title)}</strong>` },
      { label: t('Platform'), data: true, cell: s => `<span class="mono small">${esc(s.platform)}</span>` },
      { label: t('Status'), cell: s => pill(s.status) + (s.ai_decision === 'accepted' ? ` <span class="pill pill-ai">${esc(t('AI wording'))}</span>` : '') },
      { label: t('Author'), data: true, cell: s => esc(s.author) },
      { label: t('Approver'), data: true, cell: s => esc(s.approver || '—') },
      { label: t('Updated'), cell: s => fmt(s.updated_at) },
    ], items, { onRow: true, emptyTitle: t('No script yet'), emptyHint: t('Generate one from a finding or a CVE.') });
  }
  function wireScriptRows(root) {
    root.querySelectorAll('tr[data-id]').forEach(tr => {
      const open = () => VEYRS.navigate(`#/remediation_plus-scripts?id=${enc(tr.dataset.id)}`);
      tr.onclick = open; tr.onkeydown = e => { if (e.key === 'Enter') open(); };
    });
  }

  async function scriptsPage(el, parts, params) {
    const id = qp(params, 'id');
    if (id) return scriptDetail(el, id);
    const st = qp(params, 'status');
    el.innerHTML = loading();
    let data;
    try { data = await VEYRS.get('/remediation/scripts' + VEYRS.qs({ status: st })); } catch (e) { el.innerHTML = ''; fail(e); return; }
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Remediation scripts'))}</h1>
        <p>${esc(t('Drafts until a second person approves the exact text. An edit after approval makes it a draft again.'))}</p></div></div>
      <div class="filters"><label>${esc(t('Status'))} <select id="rem-st"><option value="">${esc(t('All'))}</option>${Object.keys(STATUS_LABEL).map(k =>
        `<option value="${k}"${k === st ? ' selected' : ''}>${esc(t(STATUS_LABEL[k]))}</option>`).join('')}</select></label></div>
      <div class="card" id="rem-list">${scriptsTable(data.items || [])}</div>`;
    wireScriptRows(el);
    el.querySelector('#rem-st').onchange = e => VEYRS.navigate('#/remediation_plus-scripts' + VEYRS.qs({ status: e.target.value }));
  }

  async function download(s, approved) {
    try {
      const text = await VEYRS.api(`/remediation/scripts/${enc(s.id)}/download?approved=${approved ? 'true' : 'false'}`);
      const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = `veyrs-${approved ? 'approved' : 'DRAFT'}-${s.platform}-${s.id.slice(0, 8)}.txt`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (e) { fail(e); }
  }

  async function scriptDetail(el, id) {
    el.innerHTML = loading();
    let s;
    try { s = await VEYRS.get(`/remediation/scripts/${enc(id)}`); } catch (e) { el.innerHTML = ''; fail(e); return; }
    const w = can('remediation:write');
    const procedure = s.procedure_polished || s.procedure || [];
    el.innerHTML = `<div class="page-head"><div><h1 data-no-i18n>${esc(s.title)}</h1>
        <p>${pill(s.status)} · <span class="mono small" data-no-i18n>${esc(s.platform)} · ${esc(s.language)} · sha256 ${esc(s.digest.slice(0, 12))}</span>
          · ${esc(t('author {a}', { a: s.author }))}${s.approver ? ' · ' + esc(t('approved by {a}', { a: s.approver })) : ''}</p></div>
        <div class="page-actions">
          <button class="btn" id="rem-dl-draft">${esc(t('Download draft'))}</button>
          ${s.approved ? `<button class="btn btn-primary" id="rem-dl">${esc(t('Download approved'))}</button>` : ''}
          ${w && ['draft', 'rejected'].includes(s.status) ? `<button class="btn" id="rem-submit">${esc(t('Submit for review'))}</button>` : ''}
          ${w && s.status === 'in_review' ? `<button class="btn btn-primary" id="rem-approve">${esc(t('Approve'))}</button><button class="btn btn-danger" id="rem-reject">${esc(t('Reject'))}</button>` : ''}
          ${w ? `<button class="btn" id="rem-edit">${esc(t('Edit'))}</button><button class="btn btn-ai" id="rem-polish">${esc(t('Polish wording (local AI)'))}</button>` : ''}
        </div></div>
      ${s.review_note ? `<div class="card"><strong>${esc(t('Review note'))}</strong> <span data-no-i18n>${esc(s.review_note)}</span></div>` : ''}
      <div class="grid2">
        <div class="card"><h2>${esc(t('Procedure'))}${s.procedure_polished ? ` <span class="pill pill-ai">${esc(t('AI wording'))}</span>` : ''}</h2>
          <ol class="rem-steps" data-no-i18n>${procedure.map(x => `<li>${esc(x)}</li>`).join('')}</ol>
          ${s.ai_note ? `<p class="small muted" data-no-i18n>${esc(t('AI'))}: ${esc(s.ai_decision || '')} · ${esc(s.ai_note)}</p>` : ''}
          <h3 class="sub-h">${esc(t('Verification'))}</h3><ul class="rem-links" data-no-i18n>${(s.verification || []).map(x => `<li>${esc(x)}</li>`).join('')}</ul>
          <h3 class="sub-h">${esc(t('Rollback'))}</h3><ul class="rem-links" data-no-i18n>${(s.rollback || []).map(x => `<li>${esc(x)}</li>`).join('')}</ul>
          ${(s.notes || []).length ? `<h3 class="sub-h">${esc(t('Notes'))}</h3><ul class="rem-links" data-no-i18n>${s.notes.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}</div>
        <div class="card"><h2>${esc(t('Script'))}</h2><pre class="rem-pre rem-script">${esc(s.body)}</pre>
          <h3 class="sub-h">${esc(t('Sources'))}</h3><pre class="rem-pre" data-no-i18n>${esc(JSON.stringify(s.sources, null, 2))}</pre></div></div>
      <div class="card mt-4"><h2>${esc(t('History'))}</h2>${VEYRS.table([
        { label: t('When'), cell: e => fmt(e.at) },
        { label: t('Event'), data: true, cell: e => `<span class="mono small">${esc(e.event)}</span>` },
        { label: t('Who'), cell: e => esc(e.actor) },
        { label: t('Note'), data: true, cell: e => esc(e.note || '') },
      ], s.events || [], { emptyTitle: t('No history') })}</div>`;
    const act = async (path, body, msg) => {
      try { await VEYRS.post(`/remediation/scripts/${enc(id)}/${path}`, body || {}); if (msg) VEYRS.ok(msg); scriptDetail(el, id); } catch (e) { fail(e); }
    };
    const on = (sel, fn) => { const b = el.querySelector(sel); if (b) b.onclick = fn; };
    on('#rem-dl', () => download(s, true));
    on('#rem-dl-draft', () => download(s, false));
    on('#rem-submit', () => act('submit', {}, t('Submitted for review.')));
    on('#rem-approve', async () => {
      const f = await VEYRS.modal({ title: t('Approve this script'), body: `<p class="small">${esc(t('You approve this exact text (sha256 {d}). You must not be its author or last editor.', { d: s.digest.slice(0, 12) }))}</p>
        <div class="field"><label class="lbl" for="rem-an">${esc(t('Note'))}</label><textarea id="rem-an" name="note"></textarea></div>`, actions: [{ label: t('Approve') }] });
      if (f) act('approve', { note: f.note || null }, t('Approved.'));
    });
    on('#rem-reject', async () => {
      const f = await VEYRS.modal({ title: t('Reject this script'), body: `<div class="field"><label class="lbl" for="rem-rn">${esc(t('Why'))}</label><textarea id="rem-rn" name="note" required></textarea></div>`,
        actions: [{ label: t('Reject'), cls: 'btn-danger' }] });
      if (f) act('reject', { note: f.note }, t('Rejected.'));
    });
    on('#rem-polish', async () => {
      try {
        const r = await VEYRS.post(`/remediation/scripts/${enc(id)}/polish`, {});
        VEYRS.toast(r.decision === 'accepted' ? t('Wording polished; no command was changed.') : t('Not polished: {why}', { why: r.note }), r.decision === 'accepted' ? 'ok' : 'err');
        scriptDetail(el, id);
      } catch (e) { fail(e); }
    });
    on('#rem-edit', async () => {
      const f = await VEYRS.modal({ title: t('Edit the script'), wide: true,
        body: `<p class="small">${esc(t('An approved script becomes a draft again when it is edited.'))}</p>
          <div class="field"><label class="lbl" for="rem-eb">${esc(t('Script'))}</label><textarea id="rem-eb" name="body" class="rem-edit">${esc(s.body)}</textarea></div>
          <div class="field"><label class="lbl" for="rem-ep">${esc(t('Procedure (one step per line)'))}</label><textarea id="rem-ep" name="procedure">${esc((s.procedure || []).join('\n'))}</textarea></div>`,
        actions: [{ label: t('Save') }] });
      if (!f) return;
      try {
        await VEYRS.patch(`/remediation/scripts/${enc(id)}`, { body: f.body, procedure: f.procedure.split('\n').map(x => x.trim()).filter(Boolean) });
        scriptDetail(el, id);
      } catch (e) { fail(e); }
    });
  }

  /* ── Curated guidance ────────────────────────────────────────────────── */
  const GUIDE_FIELDS = [['recommended_patch', 'Recommended patch'], ['mitigation', 'Temporary mitigation'],
    ['workaround', 'Workaround'], ['rollback', 'Rollback considerations'], ['verification', 'Verification procedure'],
    ['notes', 'Notes']];

  async function guidancePage(el) {
    el.innerHTML = loading();
    let data;
    try { data = await VEYRS.get('/remediation/guidance'); } catch (e) { el.innerHTML = ''; fail(e); return; }
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Remediation guidance'))}</h1>
        <p>${esc(t('Your organization\'s own answer for a CVE (optionally one product). It overrides the derived answer field by field and is shown with its author.'))}</p></div>
        <div class="page-actions">${can('remediation:write') ? `<button class="btn btn-primary" id="rem-g-new">${esc(t('Add guidance'))}</button>` : ''}</div></div>
      <div class="card" id="rem-g"></div>`;
    el.querySelector('#rem-g').innerHTML = VEYRS.table([
      { label: t('CVE'), data: true, cell: g => `<a class="mono" href="#/remediation_plus?cve=${enc(g.cve_id)}">${esc(g.cve_id)}</a>` },
      { label: t('Product'), cell: g => esc(g.product_key || t('All products')) },
      { label: t('Mitigation'), data: true, cell: g => esc((g.mitigation || '').slice(0, 120)) },
      { label: t('Effort'), cell: g => esc(g.effort || '—') },
      { label: t('By'), data: true, cell: g => esc(g.updated_by_label || '') },
      { label: '', cell: g => can('remediation:write') ? `<button class="btn btn-sm" data-edit="${esc(g.id)}">${esc(t('Edit'))}</button>` : '' },
    ], data.items || [], { emptyTitle: t('No curated guidance'), emptyHint: t('The derived answer from NVD, KEV and the fix plan is used.') });
    const form = async (g) => {
      const f = await VEYRS.modal({ title: g ? t('Edit guidance') : t('Add guidance'), wide: true,
        body: `${g ? '' : `<div class="grid2"><div class="field"><label class="lbl" for="rem-gc">CVE<span class="req">*</span></label><input id="rem-gc" name="cve_id" class="mono"></div>
          <div class="field"><label class="lbl" for="rem-gp">${esc(t('Product key (empty = every product)'))}</label><input id="rem-gp" name="product_key" class="mono"></div></div>`}
          ${GUIDE_FIELDS.map(([k, l]) => `<div class="field"><label class="lbl" for="rem-g-${k}">${esc(t(l))}</label><textarea id="rem-g-${k}" name="${k}">${esc((g || {})[k] || '')}</textarea></div>`).join('')}
          <div class="grid2"><div class="field"><label class="lbl" for="rem-ge">${esc(t('Effort'))}</label><select id="rem-ge" name="effort"><option value=""></option>${['low', 'medium', 'high'].map(x => `<option${(g || {}).effort === x ? ' selected' : ''}>${x}</option>`).join('')}</select></div>
          <div class="field"><label class="lbl" for="rem-gd">${esc(t('Downtime'))}</label><select id="rem-gd" name="downtime"><option value=""></option>${['none', 'brief', 'maintenance_window', 'extended'].map(x => `<option${(g || {}).downtime === x ? ' selected' : ''}>${x}</option>`).join('')}</select></div></div>`,
        actions: [{ label: t('Save') }] });
      if (!f) return;
      const body = {};
      Object.entries(f).forEach(([k, v]) => { body[k] = v === '' ? null : v; });
      try {
        if (g) { delete body.cve_id; delete body.product_key; await VEYRS.patch(`/remediation/guidance/${enc(g.id)}`, body); }
        else { body.product_key = body.product_key || ''; await VEYRS.post('/remediation/guidance', body); }
        guidancePage(el);
      } catch (e) { fail(e); }
    };
    const nb = el.querySelector('#rem-g-new');
    if (nb) nb.onclick = () => form(null);
    el.querySelectorAll('[data-edit]').forEach(b => { b.onclick = () => form((data.items || []).find(g => g.id === b.dataset.edit)); });
  }

  VEYRS.registerModule({
    key: 'remediation_plus',
    nav: [
      { group: 'work', path: 'remediation_plus', label: t('Remediation intelligence'), ico: 'knowledge', perm: 'remediation:read' },
      { group: 'work', path: 'remediation_plus-scripts', label: t('Remediation scripts'), ico: 'documents', perm: 'remediation:read' },
    ],
    configure: [{ path: 'remediation_plus-guidance', label: t('Remediation guidance'), ico: 'knowledge', perm: 'remediation:read',
      sec: 'Policies & automation', blurb: t('Your own fix guidance per CVE, overriding the derived answer.') }],
    routes: {
      'remediation_plus': intelligencePage,
      'remediation_plus-scripts': scriptsPage,
      'remediation_plus-guidance': guidancePage,
    },
  });
})();
