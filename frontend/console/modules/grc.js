/* VEYRS Console -- GRC module (Governance, Risk & Compliance).
 *
 * Framework library and posture, controls with the VEYRS cross-framework
 * mapping, automatic and manual evidence, policies with approval, assessments
 * with history and snapshots, statement of applicability and audit packages,
 * treatment plans and exceptions. Plain JS on the console contract
 * (window.VEYRS): no inline style or handler, every value escaped, every UI
 * string through VEYRS.t and listed in i18n/en/grc.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('grc module: the console core (window.VEYRS) is not loaded');
    return;
  }
  const tr = (s, v) => VEYRS.t(s, v);
  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const fmtNum = n => (n === null || n === undefined ? '—' : Number(n).toLocaleString());
  const fmtPct = r => (r === null || r === undefined ? '—' : (Number(r) * 100).toFixed(1) + '%');
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || tr('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const loading = () => `<div class="loading">${esc(tr('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const qp = (params, k) => (params && typeof params.get === 'function' ? params.get(k) : null);
  const splitList = s => String(s || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
  let seq = 0;
  const uid = p => p + (++seq);

  const STATUS_PILL = {
    implemented: 'st-ok', partial: 'st-warn', not_implemented: 'st-failed', planned: 'st-failed',
    not_applicable: 'st-neutral', not_assessed: 'st-neutral', unassessed: 'st-neutral', stale: 'st-warn',
  };
  const statusLabel = s => ({
    implemented: tr('Implemented'), partial: tr('Partial'), not_implemented: tr('Not implemented'),
    planned: tr('Not implemented (planned)'), not_applicable: tr('Not applicable'),
    not_assessed: tr('Not assessed'), unassessed: tr('Not assessed'), stale: tr('Stale'),
  }[s] || String(s || '—'));
  const statusPill = s => `<span class="pill ${STATUS_PILL[s] || 'st-neutral'}">${esc(statusLabel(s))}</span>`;
  const OUTCOME_PILL = { supporting: 'st-ok', contradicting: 'st-failed', insufficient_coverage: 'st-warn', informational: 'st-neutral' };
  const outcomeLabel = o => ({
    supporting: tr('Supporting'), contradicting: tr('Contradicting'), insufficient_coverage: tr('Insufficient coverage'),
    informational: tr('Informational'), unavailable: tr('Unavailable'),
  }[o] || String(o || '—'));
  const outcomePill = o => `<span class="pill ${OUTCOME_PILL[o] || 'st-neutral'}">${esc(outcomeLabel(o))}</span>`;
  const genericPill = (s, map) => `<span class="pill ${(map || {})[s] || 'st-neutral'}">${esc(s || '—')}</span>`;
  const POLICY_PILL = { approved: 'st-ok', in_review: 'st-warn', draft: 'st-neutral', retired: 'st-neutral' };
  const EXC_PILL = { active: 'st-ok', requested: 'st-warn', rejected: 'st-failed', expired: 'st-neutral', revoked: 'st-neutral' };
  const PLAN_PILL = { done: 'st-ok', in_progress: 'st-warn', planned: 'st-neutral', cancelled: 'st-neutral' };

  function whenPresent(id, fn) {
    const el = document.getElementById(id);
    if (el) return fn(el);
    setTimeout(() => { const e2 = document.getElementById(id); if (e2) fn(e2); }, 0);
  }
  function collect(root) {
    const out = {};
    root.querySelectorAll('[name]').forEach(f => { out[f.name] = f.type === 'checkbox' ? f.checked : f.value; });
    return out;
  }
  /* A form in a modal that survives a refusal: the toast says why and the
     dialog reopens with what was typed. */
  async function formModal({ title, submitLabel, initial, body, submit }) {
    let values = initial || {};
    for (;;) {
      const fid = uid('grcf');
      let live = values;
      const p = VEYRS.modal({ title, wide: true, dismiss: tr('Cancel'),
        body: `<div id="${fid}">${body(values)}</div>`, actions: [{ label: submitLabel, cls: 'btn-primary' }] });
      whenPresent(fid, root => {
        const sync = () => { live = collect(root); };
        sync(); root.addEventListener('input', sync); root.addEventListener('change', sync);
      });
      const r = await p;
      if (r === null || r === undefined) return null;
      const f = (r && typeof r === 'object' && Object.keys(r).length) ? r : live;
      try { return await submit(f); } catch (e) { fail(e); values = f; }
    }
  }
  async function confirm(title, text, label) {
    const r = await VEYRS.modal({ title, body: `<p>${esc(text)}</p>`, dismiss: tr('Cancel'),
      actions: [{ label: label || tr('Confirm'), cls: 'btn-primary' }] });
    return r !== null && r !== undefined;
  }
  const field = (name, label, value, opts) => {
    const o = opts || {};
    const id = uid('grci');
    const input = o.area
      ? `<textarea id="${id}" name="${esc(name)}" rows="${o.rows || 6}"${o.mono ? ' class="mono"' : ''}>${esc(value || '')}</textarea>`
      : o.select
        ? `<select id="${id}" name="${esc(name)}">${o.select.map(([v, l]) => `<option value="${esc(v)}"${String(v) === String(value ?? '') ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>`
        : `<input id="${id}" name="${esc(name)}" type="${o.type || 'text'}" value="${esc(value ?? '')}"${o.placeholder ? ` placeholder="${esc(o.placeholder)}"` : ''}>`;
    return `<div class="field"><label class="lbl" for="${id}">${esc(label)}</label>${input}${o.hint ? `<span class="hint">${esc(o.hint)}</span>` : ''}</div>`;
  };
  async function dl(path, name) {
    try { await VEYRS.download(path, name); VEYRS.toast(tr('Download started.'), 'ok'); } catch (e) { fail(e); }
  }
  const disclaimer = fw => (fw && (fw.disclaimer || fw.licence_note))
    ? `<p class="small muted grc-disclaimer">${esc(fw.disclaimer || fw.licence_note)}</p>` : '';
  const head = (title, blurb, actions) => `<div class="page-head"><div><h1>${esc(title)}</h1><p>${esc(blurb)}</p></div>
    ${actions ? `<div class="page-actions">${actions}</div>` : ''}</div>`;
  const tabs = (items, active, base) => `<div class="tabs">${items.map(([k, l]) =>
    `<button type="button" data-t="${esc(k)}" class="${k === active ? 'active' : ''}" aria-pressed="${k === active}">${esc(l)}</button>`).join('')}</div>`;
  function wireTabs(el, base) {
    const t = el.querySelector('.tabs');
    if (t) t.addEventListener('click', e => { const b = e.target.closest('button[data-t]'); if (b) location.hash = base + b.dataset.t; });
  }
  const metaChips = m => {
    const out = [];
    if (!m) return '';
    if (m.ig) out.push(tr('IG{n}', { n: m.ig }));
    (m.baselines || []).forEach(b => out.push(tr('Baseline {name}', { name: b })));
    (m.levels || []).forEach(l => out.push(l));
    if (m.attributes) out.push(`${m.attributes.control_type} · ${m.attributes.cybersecurity_concept}`);
    if (m.enhancement) out.push(tr('Enhancement'));
    if (m.applies) out.push(m.applies);              // who the row binds (Swiss catalogues)
    return out.map(x => `<span class="chip chip-tag">${esc(x)}</span>`).join(' ');
  };

  /* ══ Overview: posture, library, collectors ══════════════════════════ */
  async function homePage(el, _parts, params) {
    const tab = ['posture', 'library', 'collectors'].includes(qp(params, 'tab')) ? qp(params, 'tab') : 'posture';
    el.innerHTML = head(tr('Governance & compliance'),
      tr('Framework posture from your own assessed claims, the evidence behind them, and the catalogues VEYRS ships. VEYRS never states conformance.'))
      + tabs([['posture', tr('Posture')], ['library', tr('Framework library')], ['collectors', tr('Automatic evidence')]], tab)
      + `<div id="grc-body">${loading()}</div>`;
    wireTabs(el, '#/grc?tab=');
    const body = el.querySelector('#grc-body');
    if (tab === 'library') return libraryTab(body);
    if (tab === 'collectors') return collectorsTab(body);
    const p = await VEYRS.api('/grc/posture');
    const rows = p.frameworks || [];
    const off = p.modules_off || [];
    const needs = r => Object.entries(r.needs_modules || {}).map(([k, n]) =>
      `<span class="chip chip-tag">${esc((off.find(m => m.module === k) || {}).name || k)} · ${fmtNum(n)}</span>`).join(' ');
    body.innerHTML = `<section class="card"><p class="small muted">${esc(tr('Claimed implemented is the share of applicable controls your assessments marked implemented. It is not a conformance grade.'))}</p>
      <p class="small muted">${esc(tr('Measured by VEYRS counts the controls an automatic collector can evidence with the modules switched on now; the rest need manual evidence.'))}</p>
      ${off.length ? `<div class="scope-banner" role="note"><strong>${esc(tr('Modules switched off'))}</strong><span>${esc(tr('Not measured while off: {list}. Their earlier automatic evidence no longer counts.', { list: off.map(m => `${m.name} (${m.collectors.join(', ')})`).join('; ') }))}</span></div>` : ''}
      ${VEYRS.table([
        { label: tr('Framework'), data: true, cell: r => `<a href="#/grc-framework/${enc(r.framework_id)}">${esc(r.name)} ${esc(r.version)}</a>${r.is_partial ? ` <span class="chip chip-tag" title="${esc(r.disclaimer || '')}">${esc(tr('Identifiers only'))}</span>` : ''}` },
        { label: tr('Controls'), num: true, cell: r => fmtNum(r.controls) },
        { label: tr('Assessed'), num: true, cell: r => fmtNum(r.assessed) },
        { label: tr('Claimed implemented'), cell: r => r.implemented_ratio === null ? '—' : `${VEYRS.meter(r.implemented_ratio)} <span class="small">${esc(fmtPct(r.implemented_ratio))}</span>` },
        { label: tr('Measured by VEYRS'), num: true, cell: r => fmtNum(r.measurable_controls) },
        { label: tr('With fresh evidence'), num: true, cell: r => fmtNum(r.controls_with_fresh_evidence) },
        { label: tr('Needs a module'), cell: r => needs(r) || '—' },
        { label: tr('Not applicable'), num: true, cell: r => fmtNum((r.counts || {}).not_applicable) },
      ], rows, { emptyTitle: tr('No frameworks installed'), emptyHint: tr('The framework library is installed by the GRC module job.') })}</section>`;
  }

  async function libraryTab(body) {
    const lib = await VEYRS.api('/grc/library');
    body.innerHTML = `<section class="card">
      <div class="row-between"><p class="small muted">${esc(tr('Library {v}; installed {i}.', { v: lib.library_version, i: lib.installed_version || '—' }))}</p></div>
      ${VEYRS.table([
        { label: tr('Catalogue'), data: true, cell: r => r.installed ? `<a href="#/grc-framework/${enc(r.framework_id)}">${esc(r.name)}</a>` : esc(r.name) },
        { label: tr('Version'), cell: r => esc(r.version) },
        { label: tr('Publisher'), cell: r => esc(r.publisher) },
        { label: tr('Controls'), num: true, cell: r => fmtNum(r.leaf_controls) },
        { label: tr('Text'), cell: r => r.is_partial ? esc(tr('Identifiers and VEYRS descriptions')) : esc(tr('Full public text')) },
        { label: tr('Licence'), cell: r => `<span class="small muted grc-licence">${esc(r.licence_note)}</span>` },
        { label: tr('Installed'), cell: r => r.installed ? `<span class="pill st-ok">${esc(tr('Yes'))}</span>` : `<span class="pill st-neutral">${esc(tr('No'))}</span>` },
      ], lib.catalogues || [])}
      <p class="small muted mt-3">${esc(lib.attack.note)} <span class="mono">${esc((lib.attack.techniques || []).join(', '))}</span></p></section>`;
  }

  async function collectorsTab(body) {
    const c = await VEYRS.api('/grc/collectors');
    body.innerHTML = `<section class="card">
      <div class="row-between"><p class="small muted">${esc(tr('Each collector measures data VEYRS holds. Absence of findings never counts as support: positive coverage (at least {pct}) comes first.', { pct: fmtPct(c.coverage_target) }))}</p>
        ${can('grc:write') ? `<button type="button" class="btn btn-primary" id="grc-run">${esc(tr('Record evidence now'))}</button>` : ''}</div>
      ${VEYRS.table([
        { label: tr('Collector'), cell: r => `<span class="mono">${esc(r.collector)}</span>` },
        { label: tr('Result'), cell: r => (r.modules_off || []).length ? `<span class="pill st-neutral">${esc(tr('Module off'))}</span>`
          : r.status === 'unavailable' ? outcomePill('unavailable') : outcomePill(r.outcome) },
        { label: tr('Summary'), data: true, cell: r => esc(r.summary) },
        { label: tr('Coverage'), cell: r => r.coverage && r.coverage.total !== undefined ? esc(tr('{m} of {t}', { m: fmtNum(r.coverage.measured), t: fmtNum(r.coverage.total) })) : '—' },
        { label: tr('Mapped controls'), num: true, cell: r => fmtNum(r.controls) },
        { label: tr('How it is measured'), cell: r => `<span class="small muted">${esc(r.query)}</span>`
          + ((r.requires || []).length ? `<div class="small muted">${esc(tr('Needs module: {m}', { m: r.requires.join(', ') }))}</div>` : '') },
      ], c.collectors || [])}</section>`;
    const b = body.querySelector('#grc-run');
    if (b) b.addEventListener('click', async () => {
      b.disabled = true;
      try { const r = await call('POST', '/grc/collectors/run', { collectors: [] }); VEYRS.toast(tr('{n} evidence items recorded.', { n: r.evidence_written }), 'ok'); collectorsTab(body); }
      catch (e) { fail(e); b.disabled = false; }
    });
  }

  /* ══ Framework controls ═══════════════════════════════════════════════ */
  async function frameworkPage(el, parts, params) {
    const id = parts[0];
    if (!id) { location.hash = '#/grc'; return; }
    const f = { q: qp(params, 'q') || '', theme: qp(params, 'theme') || '', leaf: qp(params, 'leaf') || 'true',
      ig: qp(params, 'ig') || '', baseline: qp(params, 'baseline') || '', level: qp(params, 'level') || '' };
    let offset = 0;
    el.innerHTML = loading();
    const first = await VEYRS.api(`/grc/frameworks/${enc(id)}/controls` + VEYRS.qs({ ...f, limit: 100 }));
    const fw = first.framework;
    const isCis = fw.slug === 'cis-controls', is53 = fw.slug === 'nist-800-53', isAsvs = fw.slug === 'owasp-asvs';
    el.innerHTML = head(`${fw.name} ${fw.version}`, tr('Controls of this framework with your implementation status. Click a control for its mapping, evidence and history.'),
      `<a class="btn" href="#/grc">${esc(tr('All frameworks'))}</a>`)
      + `<section class="card">${disclaimer(fw)}
        <form class="filters" id="grc-ff" role="search">
          ${field('q', tr('Search'), f.q, { placeholder: tr('Identifier or text') })}
          ${field('theme', tr('Theme'), f.theme, { select: [['', tr('All')], ...(first.themes || []).map(t => [t, t])] })}
          ${field('leaf', tr('Rows'), f.leaf, { select: [['true', tr('Controls only')], ['', tr('Controls and headings')]] })}
          ${isCis ? field('ig', tr('Implementation group'), f.ig, { select: [['', tr('All')], ['1', 'IG1'], ['2', 'IG2'], ['3', 'IG3']] }) : ''}
          ${is53 ? field('baseline', tr('Baseline'), f.baseline, { select: [['', tr('All')], ['low', 'LOW'], ['moderate', 'MODERATE'], ['high', 'HIGH']] }) : ''}
          ${isAsvs ? field('level', tr('Level'), f.level, { select: [['', tr('All')], ['L1', 'L1'], ['L2', 'L2'], ['L3', 'L3']] }) : ''}
          <div class="form-actions"><button class="btn btn-primary" type="submit">${esc(tr('Filter'))}</button></div>
        </form>
        <p class="small muted" id="grc-count"></p><div id="grc-ctl"></div>
        <p><button type="button" class="btn" id="grc-more" hidden>${esc(tr('Show more'))}</button></p></section>`;
    el.querySelector('#grc-ff').addEventListener('submit', e => {
      e.preventDefault();
      location.hash = `#/grc-framework/${enc(id)}` + VEYRS.qs(collect(e.target));
    });
    const box = el.querySelector('#grc-ctl'), more = el.querySelector('#grc-more');
    let rows = [];
    const draw = page => {
      rows = rows.concat(page.items || []);
      el.querySelector('#grc-count').textContent = tr('{shown} of {total} rows', { shown: rows.length, total: page.total });
      box.innerHTML = VEYRS.table([
        { label: tr('Identifier'), cell: r => `<span class="mono">${esc(r.ref)}</span>` },
        { label: tr('Title'), data: true, cell: r => r.leaf ? esc(r.title) : `<strong>${esc(r.title)}</strong>` },
        { label: tr('Theme'), data: true, cell: r => esc(r.theme || '') },
        { label: tr('Status'), cell: r => r.leaf ? statusPill(r.status) : '' },
        { label: tr('Attributes'), cell: r => metaChips(r.meta) },
        { label: tr('Mapped'), num: true, cell: r => fmtNum(r.mapped) },
      ], rows, { onRow: true, emptyTitle: tr('No controls match') });
      more.hidden = rows.length >= page.total;
    };
    draw(first);
    box.addEventListener('click', e => { const tr = e.target.closest('tr[data-id]'); if (tr && tr.dataset.id) location.hash = `#/grc-control/${enc(tr.dataset.id)}`; });
    box.addEventListener('keydown', e => { if (e.key === 'Enter') { const tr = e.target.closest('tr[data-id]'); if (tr) location.hash = `#/grc-control/${enc(tr.dataset.id)}`; } });
    more.addEventListener('click', async () => {
      offset += 100;
      try { draw(await VEYRS.api(`/grc/frameworks/${enc(id)}/controls` + VEYRS.qs({ ...f, limit: 100, offset }))); } catch (e) { fail(e); }
    });
  }

  /* ══ Control detail ═══════════════════════════════════════════════════ */
  async function controlPage(el, parts) {
    const id = parts[0];
    const d = await VEYRS.api(`/grc/controls/${enc(id)}`);
    const c = d.control, fw = d.framework;
    const evRows = d.evidence || [];
    el.innerHTML = head(`${c.ref} — ${fw.name} ${fw.version}`, c.title,
      `<a class="btn" href="#/grc-framework/${enc(fw.id)}">${esc(tr('Back to framework'))}</a>
       ${can('evidence:write') ? `<button type="button" class="btn" id="grc-ev-add">${esc(tr('Add evidence'))}</button>` : ''}
       ${can('grc:write') ? `<button type="button" class="btn" id="grc-exc-add">${esc(tr('Request exception'))}</button>
         <button type="button" class="btn" id="grc-link">${esc(tr('Link a finding'))}</button>` : ''}`)
      + `<div class="dash">
        <section class="card span-8"><h2>${esc(tr('Control'))}</h2>
          <p>${statusPill(d.implementation.status)} ${metaChips(c.meta)}</p>
          ${c.normative_text ? `<div class="pre-wrap grc-text">${esc(c.normative_text)}</div>` : `<p class="small muted">${esc(fw.licence_note || '')}</p>`}
          ${c.veyrs_guidance ? `<p class="small"><strong>${esc(tr('VEYRS guidance'))}:</strong> ${esc(c.veyrs_guidance)}</p>` : ''}
          ${d.implementation.statement ? `<p class="small muted">${esc(d.implementation.statement)}</p>` : ''}
          ${d.implementation.justification ? `<p class="small"><strong>${esc(tr('Justification'))}:</strong> ${esc(d.implementation.justification)}</p>` : ''}
        </section>
        <section class="card span-4"><h2>${esc(tr('Evidence summary'))}</h2>
          <ul class="grc-list">
            <li>${esc(tr('Fresh evidence items'))}: <strong>${fmtNum(d.evidence_status.fresh)}</strong></li>
            <li>${esc(tr('Manual'))}: <strong>${fmtNum(d.evidence_status.manual_fresh)}</strong></li>
            ${Object.entries(d.evidence_status.automatic || {}).map(([k, v]) => `<li>${outcomePill(k)} <strong>${fmtNum(v)}</strong></li>`).join('')}
            <li>${esc(tr('Expired'))}: <strong>${fmtNum(d.evidence_status.stale)}</strong></li>
            ${d.evidence_status.module_off ? `<li>${esc(tr('Module off'))}: <strong>${fmtNum(d.evidence_status.module_off)}</strong></li>` : ''}</ul>
          <p class="small muted">${esc(d.evidence_status.note)}</p></section>
        <section class="card span-12"><h2>${esc(d.mapping.label)}</h2>
          ${(d.mapping.concepts || []).map(k => `<p><strong>${esc(k.title)}</strong> <span class="small muted">— ${esc(k.basis)}</span>
            ${k.attack.length ? `<br><span class="small">${esc(tr('ATT&CK techniques'))}: <span class="mono">${esc(k.attack.join(', '))}</span></span>` : ''}</p>`).join('') || `<p class="small muted">${esc(tr('No curated mapping for this control.'))}</p>`}
          <div class="grc-chips">${(d.mapping.equivalents || []).map(e => e.control_id
            ? `<a class="chip" href="#/grc-control/${enc(e.control_id)}" title="${esc(e.title || '')}">${esc(e.framework)} ${esc(e.ref)}</a>`
            : `<span class="chip">${esc(e.framework)} ${esc(e.ref)}</span>`).join(' ')}</div></section>
        <section class="card span-12 flush"><h2>${esc(tr('Evidence'))}</h2>
          ${VEYRS.table([
            { label: tr('Collected'), cell: r => fmtDate(r.collected_at) },
            { label: tr('Source'), cell: r => `<span class="mono small">${esc(r.source || r.kind)}</span>` },
            { label: tr('Assessment'), cell: r => r.is_automated ? outcomePill(r.assessment) : `<span class="pill st-neutral">${esc(tr('Manual'))}</span>` },
            { label: tr('Summary'), data: true, cell: r => esc(r.summary || r.title) },
            { label: tr('Coverage'), cell: r => r.coverage && r.coverage.total !== undefined && r.coverage.total !== null ? esc(tr('{m} of {t}', { m: fmtNum(r.coverage.measured), t: fmtNum(r.coverage.total) })) : '—' },
            { label: tr('Valid until'), cell: r => (r.module_off || []).length ? `<span class="pill st-neutral" title="${esc(r.module_off.join(', '))}">${esc(tr('Module off'))}</span>`
              : r.fresh ? esc(r.valid_until || tr('No expiry')) : `<span class="pill st-warn">${esc(tr('Expired'))}</span>` },
            { label: tr('Mapped from'), cell: r => (r.inherited_from ? `<span class="mono small">${esc(r.inherited_from)}</span>` : '')
              + ((r.also_on || []).length ? `<div class="small muted">${esc(tr('also on {n} mapped controls', { n: r.also_on.length }))}</div>` : '') },
          ], evRows, { emptyTitle: tr('No evidence yet'), emptyHint: tr('Automatic evidence is recorded by the collectors; add documents or attestations by hand.') })}</section>
        <section class="card span-6"><h2>${esc(tr('Policies'))}</h2>${(d.policies || []).length
          ? `<ul class="grc-list">${d.policies.map(p => `<li><a href="#/grc-policies/${enc(p.id)}">${esc(p.code)} ${esc(p.title)}</a> ${genericPill(p.status, POLICY_PILL)}</li>`).join('')}</ul>`
          : `<p class="small muted">${esc(tr('No policy references this control.'))}</p>`}</section>
        <section class="card span-6"><h2>${esc(tr('Exceptions'))}</h2>${(d.exceptions || []).length
          ? `<ul class="grc-list">${d.exceptions.map(x => `<li>${esc(x.title)} ${genericPill(x.status, EXC_PILL)} <span class="small muted">${esc(x.expires_on || '')}</span></li>`).join('')}</ul>`
          : `<p class="small muted">${esc(tr('No exception for this control.'))}</p>`}</section>
        <section class="card span-6 flush"><h2>${esc(tr('Linked findings'))}</h2>
          ${VEYRS.table([
            { label: tr('Title'), cell: r => `<a href="#/findings/${enc(r.id)}">${esc(r.title)}</a>` },
            { label: tr('Severity'), cell: r => r.severity ? VEYRS.sevPill(r.severity) : '—' },
            { label: tr('State'), cell: r => esc(r.state) },
            { label: tr('Controls'), cell: r => `<a href="#/grc-finding/${enc(r.id)}">${esc(tr('All controls'))}</a>` },
          ], d.findings || [], { emptyTitle: tr('No finding linked') })}</section>
        <section class="card span-6"><h2>${esc(tr('Treatment plans'))}</h2>${(d.treatment_plans || []).length
          ? `<ul class="grc-list">${d.treatment_plans.map(p => `<li>${esc(p.title)} ${genericPill(p.status, PLAN_PILL)} <span class="small muted">${esc(p.strategy)}</span></li>`).join('')}</ul>`
          : `<p class="small muted">${esc(tr('No treatment plan uses this control.'))}</p>`}</section>
      </div>`;
    const reload = () => controlPage(el, parts).catch(fail);
    const add = el.querySelector('#grc-ev-add');
    if (add) add.addEventListener('click', async () => {
      const ok = await formModal({ title: tr('Add evidence'), submitLabel: tr('Add'),
        initial: { kind: 'document' },
        body: v => `<div class="form-grid">
          ${field('kind', tr('Kind'), v.kind, { select: [['document', tr('Document')], ['screenshot', tr('Screenshot')], ['configuration', tr('Configuration')], ['ticket', tr('Ticket')], ['attestation', tr('Attestation')], ['metric', tr('Metric')]] })}
          ${field('title', tr('Title'), v.title)}
          ${field('external_url', tr('External link'), v.external_url, { placeholder: 'https://' })}
          ${field('valid_until', tr('Valid until'), v.valid_until, { type: 'date' })}
          ${field('summary', tr('Summary'), v.summary, { area: true, rows: 4 })}</div>`,
        submit: f => call('POST', `/compliance/controls/${enc(id)}/evidence`, {
          kind: f.kind, title: f.title, summary: f.summary || null, external_url: f.external_url || null,
          valid_until: f.valid_until || null }) });
      if (ok) { VEYRS.toast(tr('Evidence added.'), 'ok'); reload(); }
    });
    const exc = el.querySelector('#grc-exc-add');
    if (exc) exc.addEventListener('click', async () => {
      const acc = await VEYRS.api('/engagements/risk-acceptances/list?limit=200').catch(() => ({ items: [] }));
      const ok = await formModal({ title: tr('Request exception'), submitLabel: tr('Request exception'), initial: {},
        body: v => `<div class="form-stack">
          ${field('title', tr('Title'), v.title)}
          ${field('justification', tr('Justification'), v.justification, { area: true, rows: 4 })}
          ${field('compensating_controls', tr('Compensating controls'), v.compensating_controls, { area: true, rows: 3 })}
          ${field('risk_acceptance_id', tr('Risk acceptance'), v.risk_acceptance_id, { select: [['', tr('Choose later')], ...((acc.items || []).map(a => [a.id, `${a.name} (${a.state})`]))], hint: tr('Approval needs an active risk acceptance.') })}
          ${field('expires_on', tr('Expires on'), v.expires_on, { type: 'date' })}</div>`,
        submit: f => call('POST', '/grc/exceptions', { control_id: id, title: f.title, justification: f.justification,
          compensating_controls: f.compensating_controls || null, risk_acceptance_id: f.risk_acceptance_id || null,
          expires_on: f.expires_on || null }) });
      if (ok) { VEYRS.toast(tr('Exception requested.'), 'ok'); reload(); }
    });
    const link = el.querySelector('#grc-link');
    if (link) link.addEventListener('click', async () => {
      const ok = await formModal({ title: tr('Link a finding'), submitLabel: tr('Link'), initial: {},
        body: v => `${field('finding_id', tr('Finding id'), v.finding_id, { hint: tr('The id from the finding page address.') })}${field('rationale', tr('Why'), v.rationale, { area: true, rows: 3 })}`,
        submit: f => call('POST', `/grc/findings/${enc(f.finding_id.trim())}/controls`, { control_ids: [id], rationale: f.rationale || null }) });
      if (ok) { VEYRS.toast(tr('Finding linked.'), 'ok'); reload(); }
    });
  }

  /* ══ Finding -> controls ══════════════════════════════════════════════ */
  async function findingPage(el, parts) {
    const fid = parts[0];
    const d = await VEYRS.api(`/grc/findings/${enc(fid)}/controls`);
    el.innerHTML = head(tr('Controls of a finding'), tr('One finding can evidence a gap in several controls across frameworks.'),
      `<a class="btn" href="#/findings/${enc(fid)}">${esc(tr('Open the finding'))}</a>`)
      + `<div class="grc-page"><section class="card flush"><h2>${esc(tr('Linked controls'))}</h2>${VEYRS.table([
          { label: tr('Framework'), cell: r => esc(r.framework) },
          { label: tr('Control'), cell: r => `<a href="#/grc-control/${enc(r.control_id)}" class="mono">${esc(r.ref)}</a>` },
          { label: tr('Title'), data: true, cell: r => esc(r.title) },
          { label: tr('Why'), data: true, cell: r => esc(r.rationale || '') },
          { label: tr('Actions'), cell: r => can('grc:write') ? `<button type="button" class="btn btn-sm" data-unlink="${esc(r.control_id)}">${esc(tr('Unlink'))}</button>` : '' },
        ], d.controls || [], { emptyTitle: tr('No control linked') })}</section>
      <section class="card mt-4 flush"><h2>${esc(tr('Suggested by the VEYRS mapping'))}</h2>${VEYRS.table([
          { label: tr('Framework'), cell: r => esc(r.framework) },
          { label: tr('Control'), cell: r => `<span class="mono">${esc(r.ref)}</span>` },
          { label: tr('Title'), data: true, cell: r => esc(r.title) },
          { label: tr('Actions'), cell: r => can('grc:write') ? `<button type="button" class="btn btn-sm" data-link="${esc(r.control_id)}">${esc(tr('Link'))}</button>` : '' },
        ], d.suggestions || [], { emptyTitle: tr('No suggestion') })}</section></div>`;
    el.querySelector('.grc-page').addEventListener('click', async e => {
      const b = e.target.closest('button[data-link],button[data-unlink]');
      if (!b) return;
      try {
        if (b.dataset.link) await call('POST', `/grc/findings/${enc(fid)}/controls`, { control_ids: [b.dataset.link], rationale: tr('Linked from the VEYRS mapping suggestion') });
        else await call('DELETE', `/grc/findings/${enc(fid)}/controls/${enc(b.dataset.unlink)}`);
        findingPage(el, parts).catch(fail);
      } catch (ex) { fail(ex); }
    });
  }

  /* ══ Policies ═════════════════════════════════════════════════════════ */
  async function policiesPage(el, parts) {
    if (parts[0]) return policyDetail(el, parts[0]);
    const d = await VEYRS.api('/grc/policies');
    el.innerHTML = head(tr('Policies'), tr('Versioned policy documents with an owner, a review cycle and four-eyes approval.'),
      can('grc:write') ? `<button type="button" class="btn btn-primary" id="grc-pol-add">${esc(tr('New policy'))}</button>` : '')
      + `<section class="card flush">${VEYRS.table([
          { label: tr('Code'), cell: r => `<span class="mono">${esc(r.code)}</span>` },
          { label: tr('Title'), data: true, cell: r => esc(r.title) },
          { label: tr('Status'), cell: r => genericPill(r.status, POLICY_PILL) },
          { label: tr('In force'), cell: r => r.current_version ? esc(tr('v{n}', { n: r.current_version })) : '—' },
          { label: tr('Owner'), cell: r => esc(r.owner_label || '—') },
          { label: tr('Next review'), cell: r => r.review_overdue ? `<span class="pill st-warn">${esc(tr('Overdue'))}</span> ${esc(r.next_review_on)}` : esc(r.next_review_on || '—') },
          { label: tr('Controls'), num: true, cell: r => fmtNum((r.control_refs || []).length) },
        ], d.items || [], { onRow: true, emptyTitle: tr('No policies yet') })}</section>`;
    el.querySelector('.table-wrap') && el.querySelector('.table-wrap').addEventListener('click', e => {
      const tr = e.target.closest('tr[data-id]'); if (tr && tr.dataset.id) location.hash = `#/grc-policies/${enc(tr.dataset.id)}`;
    });
    const add = el.querySelector('#grc-pol-add');
    if (add) add.addEventListener('click', async () => {
      const p = await formModal({ title: tr('New policy'), submitLabel: tr('Create'), initial: { review_period_days: '365' },
        body: v => `<div class="form-grid">${field('title', tr('Title'), v.title)}${field('category', tr('Category'), v.category)}
          ${field('owner_label', tr('Owner'), v.owner_label)}${field('review_period_days', tr('Review every (days)'), v.review_period_days, { type: 'number' })}</div>
          ${field('control_refs', tr('Controls'), v.control_refs, { placeholder: 'iso-27001:A.5.1, nist-csf:GV.PO-01', hint: tr('Framework slug and control identifier, comma separated.') })}
          ${field('body', tr('Text (Markdown)'), v.body, { area: true, rows: 12 })}`,
        submit: f => call('POST', '/grc/policies', { title: f.title, category: f.category || null, owner_label: f.owner_label || null,
          review_period_days: Number(f.review_period_days || 365), control_refs: splitList(f.control_refs), body: f.body }) });
      if (p) location.hash = `#/grc-policies/${enc(p.id)}`;
    });
  }

  async function policyDetail(el, id) {
    const p = await VEYRS.api(`/grc/policies/${enc(id)}`);
    const draft = (p.versions || []).find(v => v.status === 'draft');
    el.innerHTML = head(`${p.code} ${p.title}`, tr('Status {s}; review every {d} days; next review {n}.', { s: p.status, d: p.review_period_days, n: p.next_review_on || '—' }),
      `<a class="btn" href="#/grc-policies">${esc(tr('All policies'))}</a>
       ${can('grc:write') && p.status !== 'retired' ? `<button type="button" class="btn" id="grc-pv">${esc(tr('New version'))}</button>` : ''}
       ${can('grc:write') && p.status === 'draft' ? `<button type="button" class="btn" id="grc-ps">${esc(tr('Submit for review'))}</button>` : ''}
       ${can('grc:admin') && draft && p.status === 'in_review' ? `<button type="button" class="btn btn-primary" id="grc-pa">${esc(tr('Approve version {n}', { n: draft.version }))}</button>` : ''}
       ${can('grc:admin') && p.status !== 'retired' ? `<button type="button" class="btn btn-danger" id="grc-pr">${esc(tr('Retire'))}</button>` : ''}`)
      + `<section class="card"><p>${genericPill(p.status, POLICY_PILL)} ${p.review_overdue ? `<span class="pill st-warn">${esc(tr('Review overdue'))}</span>` : ''}</p>
        <p class="small">${esc(tr('Controls'))}: ${(p.control_refs || []).map(r => `<span class="chip chip-tag mono">${esc(r)}</span>`).join(' ') || '—'}</p></section>
      ${(p.versions || []).map(v => `<section class="card mt-3"><div class="row-between"><h2>${esc(tr('Version {n}', { n: v.version }))} ${genericPill(v.status, { approved: 'st-ok', draft: 'st-warn', superseded: 'st-neutral' })}</h2>
          <span class="small muted">${esc(tr('by {who}, {when}', { who: v.created_by_label || '—', when: fmtDate(v.created_at) }))}${v.approved_by_label ? ' · ' + esc(tr('approved by {who}, {when}', { who: v.approved_by_label, when: fmtDate(v.approved_at) })) : ''}</span></div>
        ${v.change_note ? `<p class="small muted">${esc(v.change_note)}</p>` : ''}
        <div class="pre-wrap grc-text">${esc(v.body)}</div><p class="small muted mono">sha256 ${esc(v.content_hash)}</p></section>`).join('')}`;
    const reload = () => policyDetail(el, id).catch(fail);
    const on = (sel, fn) => { const b = el.querySelector(sel); if (b) b.addEventListener('click', fn); };
    on('#grc-pv', async () => {
      const ok = await formModal({ title: tr('New version'), submitLabel: tr('Save draft'), initial: { body: (p.versions[0] || {}).body || '' },
        body: v => `${field('change_note', tr('What changed'), v.change_note)}${field('body', tr('Text (Markdown)'), v.body, { area: true, rows: 14 })}`,
        submit: f => call('POST', `/grc/policies/${enc(id)}/versions`, { body: f.body, change_note: f.change_note || null }) });
      if (ok) reload();
    });
    on('#grc-ps', async () => { try { await call('POST', `/grc/policies/${enc(id)}/submit`); reload(); } catch (e) { fail(e); } });
    on('#grc-pa', async () => {
      if (!await confirm(tr('Approve version'), tr('Approve version {n}? It becomes the text in force.', { n: draft.version }), tr('Approve'))) return;
      try { await call('POST', `/grc/policies/${enc(id)}/versions/${draft.version}/approve`); VEYRS.toast(tr('Version approved.'), 'ok'); reload(); } catch (e) { fail(e); }
    });
    on('#grc-pr', async () => {
      if (!await confirm(tr('Retire policy'), tr('Retire {code}? It stays on record but no longer counts as current.', { code: p.code }), tr('Retire'))) return;
      try { await call('POST', `/grc/policies/${enc(id)}/retire`); reload(); } catch (e) { fail(e); }
    });
  }

  /* ══ Assessments ══════════════════════════════════════════════════════ */
  async function assessmentsPage(el, parts) {
    if (parts[0]) return assessmentDetail(el, parts[0]);
    const [d, lib] = await Promise.all([VEYRS.api('/grc/assessments'), VEYRS.api('/grc/library').catch(() => ({ catalogues: [] }))]);
    el.innerHTML = head(tr('Assessments'), tr('Scoped assessments with a status per control, the assessor, the justification, history and frozen snapshots.'),
      can('grc:write') ? `<button type="button" class="btn btn-primary" id="grc-as-add">${esc(tr('New assessment'))}</button>` : '')
      + `<section class="card flush">${VEYRS.table([
          { label: tr('Name'), cell: r => esc(r.name) },
          { label: tr('Framework'), data: true, cell: r => esc(r.framework_name || '') },
          { label: tr('Status'), cell: r => genericPill(r.status, { complete: 'st-ok', in_progress: 'st-warn' }) },
          { label: tr('Assessed'), cell: r => esc(tr('{a} of {t}', { a: r.controls - (r.counts.unassessed || 0), t: r.controls })) },
          { label: tr('Assessor'), cell: r => esc(r.assessor || '—') },
          { label: tr('Started'), cell: r => esc(r.started_on || '—') },
        ], d.items || [], { onRow: true, emptyTitle: tr('No assessments yet') })}</section>`;
    const tw = el.querySelector('.table-wrap');
    if (tw) tw.addEventListener('click', e => { const tr = e.target.closest('tr[data-id]'); if (tr && tr.dataset.id) location.hash = `#/grc-assessments/${enc(tr.dataset.id)}`; });
    const add = el.querySelector('#grc-as-add');
    if (add) add.addEventListener('click', async () => {
      const fws = (lib.catalogues || []).filter(c => c.installed).map(c => [c.framework_id, `${c.name} ${c.version}`]);
      const a = await formModal({ title: tr('New assessment'), submitLabel: tr('Create'), initial: { framework_id: (fws[0] || [''])[0] },
        body: v => `<div class="form-grid">${field('framework_id', tr('Framework'), v.framework_id, { select: fws })}
          ${field('name', tr('Name'), v.name)}${field('assessor', tr('Assessor'), v.assessor)}
          ${field('started_on', tr('Start date'), v.started_on, { type: 'date' })}</div>
          ${field('description', tr('Scope'), v.description, { area: true, rows: 3 })}
          <div class="form-grid">${field('asset_tags', tr('Asset tags in scope'), v.asset_tags, { placeholder: 'pci, production' })}
          ${field('environments', tr('Environments'), v.environments, { placeholder: 'production' })}</div>`,
        submit: f => call('POST', '/grc/assessments', { framework_id: f.framework_id, name: f.name, assessor: f.assessor || null,
          started_on: f.started_on || null, scope: { description: f.description || null, asset_tags: splitList(f.asset_tags), environments: splitList(f.environments) } }) });
      if (a) location.hash = `#/grc-assessments/${enc(a.id)}`;
    });
  }

  async function assessmentDetail(el, id) {
    const a = await VEYRS.api(`/grc/assessments/${enc(id)}`);
    const open = a.status !== 'complete' && a.status !== 'archived';
    const c = a.counts || {};
    el.innerHTML = head(a.name, `${a.framework_name || ''} · ${tr('assessor {who}', { who: a.assessor || '—' })}`,
      `<a class="btn" href="#/grc-assessments">${esc(tr('All assessments'))}</a>
       <button type="button" class="btn" data-soa="csv">SoA CSV</button><button type="button" class="btn" data-soa="xlsx">SoA XLSX</button>
       <button type="button" class="btn" data-soa="pdf">SoA PDF</button>
       ${can('grc:write') ? `<button type="button" class="btn" id="grc-pkg">${esc(tr('Build audit package'))}</button>` : ''}
       ${can('grc:write') ? `<button type="button" class="btn" id="grc-snap">${esc(tr('Take snapshot'))}</button>` : ''}
       ${can('grc:write') && open ? `<button type="button" class="btn btn-primary" id="grc-done">${esc(tr('Complete assessment'))}</button>` : ''}`)
      + `<div class="kpis">
          ${VEYRS.kpi({ label: esc(tr('Implemented')), value: fmtNum(c.implemented) })}
          ${VEYRS.kpi({ label: esc(tr('Partial')), value: fmtNum(c.partial) })}
          ${VEYRS.kpi({ label: esc(tr('Not implemented')), value: fmtNum(c.not_implemented), tone: c.not_implemented ? 'crit' : '' })}
          ${VEYRS.kpi({ label: esc(tr('Not applicable')), value: fmtNum(c.not_applicable) })}
          ${VEYRS.kpi({ label: esc(tr('Not assessed')), value: fmtNum(c.unassessed), tone: c.unassessed ? 'warn' : '' })}</div>
        <div class="dash">
          <section class="card span-8"><div class="row-between"><h2>${esc(tr('Scope'))}</h2>${can('grc:write') && open ? `<button type="button" class="btn btn-sm" id="grc-scope">${esc(tr('Edit scope'))}</button>` : ''}</div>
            ${Object.keys(a.scope || {}).length ? `<dl class="grc-kv">${Object.entries(a.scope).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(Array.isArray(v) ? v.join(', ') : v)}</dd>`).join('')}</dl>` : `<p class="small muted">${esc(tr('No scope recorded.'))}</p>`}</section>
          <section class="card span-4"><h2>${esc(tr('Snapshots'))}</h2>${(a.snapshots || []).length
            ? `<ul class="grc-list">${a.snapshots.map(s => `<li>${esc(s.label)} <span class="small muted">${fmtDate(s.taken_at)}</span><br><span class="mono small">${esc(String(s.content_hash).slice(0, 16))}…</span></li>`).join('')}</ul>`
            : `<p class="small muted">${esc(tr('No snapshot yet.'))}</p>`}</section>
          <section class="card span-12"><form class="filters" id="grc-rf" role="search">
              ${field('q', tr('Search'), '', { placeholder: tr('Identifier or text') })}
              ${field('status', tr('Result'), '', { select: [['', tr('All')], ['unassessed', tr('Not assessed')], ['implemented', tr('Implemented')], ['partial', tr('Partial')], ['not_implemented', tr('Not implemented')], ['not_applicable', tr('Not applicable')]] })}
              <div class="form-actions"><button class="btn btn-primary" type="submit">${esc(tr('Filter'))}</button></div></form>
            <div id="grc-res">${loading()}</div></section></div>`;
    const reload = () => assessmentDetail(el, id).catch(fail);
    const res = el.querySelector('#grc-res');
    let filt = {};
    const drawResults = async () => {
      const v = await VEYRS.api(`/grc/assessments/${enc(id)}/results` + VEYRS.qs({ ...filt, limit: 500 }));
      res.innerHTML = VEYRS.table([
        { label: tr('Control'), cell: r => `<a class="mono" href="#/grc-control/${enc(r.control_id)}">${esc(r.ref)}</a>` },
        { label: tr('Title'), data: true, cell: r => esc(r.title) },
        { label: tr('Result'), cell: r => statusPill(r.result ? r.result.status : 'unassessed') },
        { label: tr('Justification'), data: true, cell: r => r.result && r.result.justification ? esc(r.result.justification) : '' },
        { label: tr('Assessor'), cell: r => r.result ? `${esc(r.result.assessor_label)}<div class="small muted">${fmtDate(r.result.assessed_at)}</div>` : '' },
        { label: tr('Actions'), cell: r => `<span class="nowrap">${can('grc:write') && open ? `<button type="button" class="btn btn-sm" data-set="${esc(r.control_id)}">${esc(tr('Assess'))}</button>` : ''}
            ${r.result ? `<button type="button" class="btn btn-sm" data-hist="${esc(r.control_id)}">${esc(tr('History'))}</button>` : ''}</span>` },
      ], v.items || [], { emptyTitle: tr('No controls match') }) + (v.total > (v.items || []).length ? `<p class="small muted">${esc(tr('Showing {n} of {t}. Filter to narrow.', { n: v.items.length, t: v.total }))}</p>` : '');
    };
    await drawResults();
    el.querySelector('#grc-rf').addEventListener('submit', e => { e.preventDefault(); filt = collect(e.target); drawResults().catch(fail); });
    res.addEventListener('click', async e => {
      const s = e.target.closest('button[data-set]'), h = e.target.closest('button[data-hist]');
      if (s) {
        const ctl = await VEYRS.api(`/grc/controls/${enc(s.dataset.set)}`).catch(() => null);
        const evs = ctl ? (ctl.evidence || []).filter(x => x.fresh && !x.inherited_from && !(x.module_off || []).length).slice(0, 20) : [];
        const ok = await formModal({ title: tr('Assess {ref}', { ref: ctl ? ctl.control.ref : '' }), submitLabel: tr('Record'), initial: { status: 'implemented' },
          body: v => `${field('status', tr('Result'), v.status, { select: [['implemented', tr('Implemented')], ['partial', tr('Partial')], ['not_implemented', tr('Not implemented')], ['not_applicable', tr('Not applicable')]] })}
            ${field('justification', tr('Justification'), v.justification, { area: true, rows: 4, hint: tr('Required for not applicable; implemented or partial need a justification or evidence.') })}
            ${evs.length ? `<fieldset class="checkgroup"><legend class="lbl">${esc(tr('Evidence relied on'))}</legend>${evs.map(x => `<label class="check"><input type="checkbox" name="ev_${esc(x.id)}"${v['ev_' + x.id] ? ' checked' : ''}> ${esc(x.summary || x.title)} <span class="small muted">${fmtDate(x.collected_at)}</span></label>`).join('')}</fieldset>` : ''}`,
          submit: f => call('PUT', `/grc/assessments/${enc(id)}/results/${enc(s.dataset.set)}`, {
            status: f.status, justification: f.justification || null,
            evidence_ids: Object.keys(f).filter(k => k.startsWith('ev_') && f[k]).map(k => k.slice(3)) }) });
        if (ok) { VEYRS.toast(tr('Result recorded.'), 'ok'); drawResults().catch(fail); }
      } else if (h) {
        const hist = await VEYRS.api(`/grc/assessments/${enc(id)}/results/${enc(h.dataset.hist)}/history`).catch(fail);
        if (!hist) return;
        VEYRS.modal({ title: tr('History'), wide: true, dismiss: tr('Close'), actions: [], body: VEYRS.table([
          { label: tr('When'), cell: r => fmtDate(r.assessed_at) }, { label: tr('Result'), cell: r => statusPill(r.status) },
          { label: tr('Assessor'), cell: r => esc(r.assessor_label) }, { label: tr('Justification'), data: true, cell: r => esc(r.justification || '') },
          { label: tr('Evidence'), num: true, cell: r => fmtNum((r.evidence_ids || []).length) }], hist.items || []) });
      }
    });
    el.querySelectorAll('button[data-soa]').forEach(b => b.addEventListener('click', () =>
      dl(`/grc/frameworks/${enc(a.framework_id)}/soa` + VEYRS.qs({ assessment_id: id, format: b.dataset.soa }), `soa.${b.dataset.soa}`)));
    const on = (sel, fn) => { const b = el.querySelector(sel); if (b) b.addEventListener('click', fn); };
    on('#grc-pkg', async () => {
      try {
        const p = await call('POST', '/grc/audit-packages', { framework_id: a.framework_id, assessment_id: id });
        VEYRS.toast(tr('Audit package built ({n} files).', { n: p.file_count }), 'ok');
        await dl(`/grc/audit-packages/${enc(p.id)}/download`, 'audit-package.zip');
      } catch (e) { fail(e); }
    });
    on('#grc-snap', async () => {
      const ok = await formModal({ title: tr('Take snapshot'), submitLabel: tr('Take snapshot'), initial: { label: tr('Checkpoint') },
        body: v => field('label', tr('Label'), v.label), submit: f => call('POST', `/grc/assessments/${enc(id)}/snapshots`, { label: f.label }) });
      if (ok) reload();
    });
    on('#grc-done', async () => {
      const ok = await formModal({ title: tr('Complete assessment'), submitLabel: tr('Mark complete'), initial: {},
        body: v => `<p class="small">${esc(tr('Completing freezes the results and records a final snapshot; gaps become tracked items.'))}</p>${field('summary', tr('Summary'), v.summary, { area: true, rows: 4 })}`,
        submit: f => call('POST', `/grc/assessments/${enc(id)}/complete`, { summary: f.summary || null }) });
      if (ok) { VEYRS.toast(tr('Assessment completed.'), 'ok'); reload(); }
    });
    on('#grc-scope', async () => {
      const s = a.scope || {};
      const ok = await formModal({ title: tr('Edit scope'), submitLabel: tr('Save'),
        initial: { description: s.description || '', asset_tags: (s.asset_tags || []).join(', '), environments: (s.environments || []).join(', '), business_units: (s.business_units || []).join(', '), exclusions: s.exclusions || '' },
        body: v => `${field('description', tr('Scope'), v.description, { area: true, rows: 3 })}
          <div class="form-grid">${field('asset_tags', tr('Asset tags in scope'), v.asset_tags)}${field('environments', tr('Environments'), v.environments)}
          ${field('business_units', tr('Business units'), v.business_units)}</div>${field('exclusions', tr('Exclusions'), v.exclusions, { area: true, rows: 2 })}`,
        submit: f => call('PUT', `/grc/assessments/${enc(id)}/scope`, { scope: { description: f.description || null, asset_tags: splitList(f.asset_tags),
          environments: splitList(f.environments), business_units: splitList(f.business_units), exclusions: f.exclusions || null } }) });
      if (ok) reload();
    });
  }

  /* ══ Treatment plans ══════════════════════════════════════════════════ */
  async function treatmentPage(el) {
    const [d, risks] = await Promise.all([VEYRS.api('/grc/treatment-plans'),
      VEYRS.api('/risks?limit=200').catch(() => ({ items: [] }))]);
    const riskById = Object.fromEntries((risks.items || []).map(r => [r.id, r]));
    el.innerHTML = head(tr('Risk treatment'), tr('How each register risk is treated, with which controls, by whom and by when.'),
      can('grc:write') ? `<button type="button" class="btn btn-primary" id="grc-tp-add">${esc(tr('New plan'))}</button>` : '')
      + `<section class="card flush">${VEYRS.table([
          { label: tr('Risk'), data: true, cell: r => { const k = riskById[r.risk_id]; return k ? `<a href="#/risks/${enc(k.id)}">${esc(k.code)} ${esc(k.title)}</a>` : '<span class="mono small">' + esc(r.risk_id.slice(0, 8)) + '</span>'; } },
          { label: tr('Plan'), data: true, cell: r => esc(r.title) },
          { label: tr('Strategy'), cell: r => esc(r.strategy) },
          { label: tr('Status'), cell: r => genericPill(r.status, PLAN_PILL) + (r.overdue ? ` <span class="pill st-warn">${esc(tr('Overdue'))}</span>` : '') },
          { label: tr('Progress'), cell: r => r.progress === null ? '—' : `${VEYRS.meter(r.progress)} <span class="small">${esc(fmtPct(r.progress))}</span>` },
          { label: tr('Due'), cell: r => esc(r.due_on || '—') },
          { label: tr('Owner'), cell: r => esc(r.owner_label || '—') },
          { label: tr('Actions'), cell: r => can('grc:write') ? `<button type="button" class="btn btn-sm" data-edit="${esc(r.id)}">${esc(tr('Edit'))}</button>` : '' },
        ], d.items || [], { emptyTitle: tr('No treatment plan yet') })}</section>`;
    const reload = () => treatmentPage(el).catch(fail);
    const form = v => `<div class="form-grid">
        ${v._new ? field('risk_id', tr('Risk'), v.risk_id, { select: (risks.items || []).map(r => [r.id, `${r.code} ${r.title}`]) }) : ''}
        ${field('title', tr('Plan'), v.title)}
        ${field('strategy', tr('Strategy'), v.strategy, { select: [['mitigate', tr('Mitigate')], ['transfer', tr('Transfer')], ['avoid', tr('Avoid')], ['accept', tr('Accept')]] })}
        ${v._new ? '' : field('status', tr('Status'), v.status, { select: [['planned', tr('Planned')], ['in_progress', tr('In progress')], ['done', tr('Done')], ['cancelled', tr('Cancelled')]] })}
        ${field('owner_label', tr('Owner'), v.owner_label)}${field('due_on', tr('Due'), v.due_on, { type: 'date' })}</div>
      ${field('actions', tr('Actions (one per line, prefix [x] when done)'), v.actions, { area: true, rows: 5 })}
      ${field('notes', tr('Notes'), v.notes, { area: true, rows: 3 })}`;
    const parseActions = s => String(s || '').split('\n').map(l => l.trim()).filter(Boolean)
      .map(l => ({ title: l.replace(/^\[(x| )\]\s*/i, ''), done: /^\[x\]/i.test(l) }));
    const add = el.querySelector('#grc-tp-add');
    if (add) add.addEventListener('click', async () => {
      const ok = await formModal({ title: tr('New plan'), submitLabel: tr('Create'), initial: { _new: true, strategy: 'mitigate', risk_id: ((risks.items || [])[0] || {}).id },
        body: v => form({ ...v, _new: true }),
        submit: f => call('POST', '/grc/treatment-plans', { risk_id: f.risk_id, title: f.title, strategy: f.strategy, owner_label: f.owner_label || null,
          due_on: f.due_on || null, actions: parseActions(f.actions), notes: f.notes || null }) });
      if (ok) reload();
    });
    el.querySelector('section.card').addEventListener('click', async e => {
      const b = e.target.closest('button[data-edit]');
      if (!b) return;
      const p = (d.items || []).find(x => x.id === b.dataset.edit);
      const ok = await formModal({ title: tr('Edit plan'), submitLabel: tr('Save'),
        initial: { ...p, actions: (p.actions || []).map(a => (a.done ? '[x] ' : '[ ] ') + a.title).join('\n') },
        body: v => form(v),
        submit: f => call('PATCH', `/grc/treatment-plans/${enc(p.id)}`, { title: f.title, strategy: f.strategy, status: f.status,
          owner_label: f.owner_label || null, due_on: f.due_on || null, actions: parseActions(f.actions), notes: f.notes || null }) });
      if (ok) reload();
    });
  }

  /* ══ Exceptions ═══════════════════════════════════════════════════════ */
  async function exceptionsPage(el) {
    const d = await VEYRS.api('/grc/exceptions?limit=500');
    el.innerHTML = head(tr('Exceptions'), tr('Controls knowingly not met. An exception is active only on top of an active risk acceptance, and expires with it.'))
      + `<section class="card flush">${VEYRS.table([
          { label: tr('Control'), cell: r => `<a class="mono" href="#/grc-control/${enc(r.control_id)}">${esc(r.control || '')}</a>` },
          { label: tr('Title'), data: true, cell: r => esc(r.title) },
          { label: tr('Status'), cell: r => genericPill(r.status, EXC_PILL) },
          { label: tr('Expires'), cell: r => esc(r.expires_on || '—') },
          { label: tr('Requested by'), cell: r => esc(r.requested_by_label || '—') },
          { label: tr('Decided by'), cell: r => esc(r.decided_by_label || '—') },
          { label: tr('Actions'), cell: r => can('grc:admin') ? `<span class="nowrap">${r.status === 'requested'
            ? `<button type="button" class="btn btn-sm" data-dec="approve" data-id="${esc(r.id)}">${esc(tr('Approve'))}</button> <button type="button" class="btn btn-sm" data-dec="reject" data-id="${esc(r.id)}">${esc(tr('Reject'))}</button>`
            : r.status === 'active' ? `<button type="button" class="btn btn-sm btn-danger" data-dec="revoke" data-id="${esc(r.id)}">${esc(tr('Revoke'))}</button>` : ''}</span>` : '' },
        ], d.items || [], { emptyTitle: tr('No exception requested'), emptyHint: tr('Request one from a control page.') })}${d.total > (d.items || []).length
          ? `<p class="small muted">${esc(tr('{shown} of {total} rows', { shown: (d.items || []).length, total: d.total }))}</p>` : ''}</section>`;
    el.querySelector('section.card').addEventListener('click', async e => {
      const b = e.target.closest('button[data-dec]');
      if (!b) return;
      let body = { decision: b.dataset.dec };
      if (b.dataset.dec === 'approve') {
        const acc = await VEYRS.api('/engagements/risk-acceptances/list?limit=200').catch(() => ({ items: [] }));
        const active = (acc.items || []).filter(a => a.state === 'active');
        const f = await formModal({ title: tr('Approve exception'), submitLabel: tr('Approve'), initial: {},
          body: v => `${field('risk_acceptance_id', tr('Risk acceptance'), v.risk_acceptance_id, { select: [['', tr('Keep the linked one')], ...active.map(a => [a.id, `${a.name} (${a.expires_on || tr('no expiry')})`])] })}${field('note', tr('Note'), v.note, { area: true, rows: 3 })}`,
          submit: async x => x });
        if (!f) return;
        body = { ...body, risk_acceptance_id: f.risk_acceptance_id || null, note: f.note || null };
      } else if (!await confirm(tr('Decide exception'), tr('Record the decision "{d}"?', { d: b.dataset.dec }))) return;
      try { await call('POST', `/grc/exceptions/${enc(b.dataset.id)}/decision`, body); exceptionsPage(el).catch(fail); } catch (ex) { fail(ex); }
    });
  }

  /* ══ Audit packages ═══════════════════════════════════════════════════ */
  async function packagesPage(el) {
    const d = await VEYRS.api('/grc/audit-packages');
    el.innerHTML = head(tr('Audit packages'), tr('Control → evidence → findings bundles prepared for an auditor. Each is stored and its sha256 is in the audit log.'))
      + `<section class="card flush">${VEYRS.table([
          { label: tr('Created'), cell: r => fmtDate(r.created_at) },
          { label: tr('Prepared by'), cell: r => esc(r.created_by_label || '—') },
          { label: tr('Files'), num: true, cell: r => fmtNum(r.file_count) },
          { label: tr('Size'), num: true, cell: r => esc(tr('{n} KB', { n: Math.ceil(r.size_bytes / 1024) })) },
          { label: 'sha256', cell: r => `<span class="mono small">${esc(r.sha256.slice(0, 16))}…</span>` },
          { label: tr('Actions'), cell: r => `<button type="button" class="btn btn-sm" data-dl="${esc(r.id)}">${esc(tr('Download'))}</button>` },
        ], d.items || [], { emptyTitle: tr('No package yet'), emptyHint: tr('Build one from an assessment.') })}</section>`;
    el.querySelector('section.card').addEventListener('click', e => { const b = e.target.closest('button[data-dl]'); if (b) dl(`/grc/audit-packages/${enc(b.dataset.dl)}/download`, 'audit-package.zip'); });
  }

  VEYRS.registerModule({
    key: 'grc',
    nav: [
      { group: 'grc', groupLabel: tr('Governance'), groupIco: 'compliance', before: 'reporting',
        path: 'grc', label: tr('GRC posture'), ico: 'compliance', perm: 'grc:read', children: [
          { path: 'grc', label: tr('Posture'), q: { tab: 'posture' }, def: true },
          { path: 'grc', label: tr('Framework library'), q: { tab: 'library' } },
          { path: 'grc', label: tr('Automatic evidence'), q: { tab: 'collectors' } },
        ] },
      { group: 'grc', path: 'grc-assessments', label: tr('Assessments'), ico: 'compliance', perm: 'grc:read' },
      { group: 'grc', path: 'grc-policies', label: tr('Policies'), ico: 'documents', perm: 'grc:read' },
      { group: 'grc', path: 'grc-treatment', label: tr('Risk treatment'), ico: 'risks', perm: 'grc:read' },
      { group: 'grc', path: 'grc-exceptions', label: tr('Exceptions'), ico: 'risks', perm: 'grc:read' },
      { group: 'grc', path: 'grc-packages', label: tr('Audit packages'), ico: 'audit', perm: 'grc:read' },
    ],
    routes: {
      'grc': homePage, 'grc-framework': frameworkPage, 'grc-control': controlPage, 'grc-finding': findingPage,
      'grc-policies': policiesPage, 'grc-assessments': assessmentsPage, 'grc-treatment': treatmentPage,
      'grc-exceptions': exceptionsPage, 'grc-packages': packagesPage,
    },
  });
})();
