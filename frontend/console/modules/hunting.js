/* VEYRS Console -- Threat hunting module.
 *
 * Hunts list, the hunt workspace (VQL editor running on the events search
 * API, linked queries, evidence snapshots, notes, timeline, conclusion),
 * quick pivots, hunting templates by ATT&CK tactic, saved queries and the
 * ATT&CK coverage / detection-gap matrix.
 * Plain JS + SVG on the console contract (window.VEYRS), every UI string
 * through VEYRS.t and listed in i18n/en/hunting.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('hunting module: the console core (window.VEYRS) is not loaded');
    return;
  }

  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const fmtNum = n => (n === null || n === undefined || n === '') ? '—' : Number(n).toLocaleString();
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const moduleOn = k => (typeof VEYRS.moduleOn === 'function' ? VEYRS.moduleOn(k) : false);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || VEYRS.t('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const loading = () => `<div class="loading">${esc(VEYRS.t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const qp = (params, k) => (params && typeof params.get === 'function') ? params.get(k) : (params ? params[k] : null);
  const splitList = s => String(s || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
  const trunc = (s, n) => { const v = String(s); return v.length > n ? v.slice(0, n - 1) + '…' : v; };
  let seq = 0;
  const uid = p => p + (++seq);

  function collect(root) {
    const out = {};
    root.querySelectorAll('[name]').forEach(f => { out[f.name] = f.type === 'checkbox' ? f.checked : f.value; });
    return out;
  }
  function whenPresent(id, fn) {
    const el = document.getElementById(id);
    if (el) return fn(el);
    setTimeout(() => { const e2 = document.getElementById(id); if (e2) fn(e2); }, 0);
  }
  async function formModal({ title, submitLabel, initial, body, submit }) {
    let values = initial || {};
    for (;;) {
      const fid = uid('huf');
      let live = values;
      const p = VEYRS.modal({ title, wide: true, dismiss: VEYRS.t('Cancel'),
        body: `<div id="${fid}">${body(values)}</div>`, actions: [{ label: submitLabel, cls: 'btn-primary' }] });
      whenPresent(fid, root => {
        const sync = () => { live = collect(root); };
        sync();
        root.addEventListener('input', sync);
        root.addEventListener('change', sync);
      });
      const r = await p;
      if (r === null || r === undefined) return null;
      const f = (r && typeof r === 'object' && Object.keys(r).length) ? r : live;
      try { return await submit(f); } catch (e) { fail(e); values = f; }
    }
  }
  async function confirmIt(title, text, label) {
    const r = await VEYRS.modal({ title, body: `<p>${esc(text)}</p>`, dismiss: VEYRS.t('Cancel'),
      actions: [{ label: label || VEYRS.t('Delete'), cls: 'btn-danger' }] });
    return r !== null && r !== undefined;
  }
  function download(name, text, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: type || 'text/plain' }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }
  const cell = v => {
    if (v === null || v === undefined) return '<span class="muted">—</span>';
    if (typeof v === 'object') return `<span class="mono small">${esc(trunc(JSON.stringify(v), 160))}</span>`;
    return esc(trunc(v, 200));
  };
  function resultTable(r) {
    const cols = r.columns || [];
    const rows = r.rows || [];
    if (!rows.length) return empty(VEYRS.t('No results'), VEYRS.t('Nothing matched in this time range.'));
    return `<div class="table-wrap"><table><thead><tr>${cols.map(c => `<th class="mono">${esc(c)}</th>`).join('')}</tr></thead>
      <tbody>${rows.slice(0, 500).map(row => `<tr>${row.map(v => `<td data-no-i18n>${cell(v)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  }

  const STATUS_PILL = { draft: 'st-neutral', active: 'st-running', concluded: 'st-ok' };
  const statusLabel = s => ({ draft: VEYRS.t('Draft'), active: VEYRS.t('Active'), concluded: VEYRS.t('Concluded') }[s] || s);
  const statusPill = s => `<span class="pill ${STATUS_PILL[s] || 'st-neutral'}">${esc(statusLabel(s))}</span>`;
  const outcomeLabel = o => ({ true_positive: VEYRS.t('True positive'), no_finding: VEYRS.t('No finding'),
    inconclusive: VEYRS.t('Inconclusive') }[o] || '—');
  const RANGES = [['-1h', VEYRS.t('Last hour')], ['-24h', VEYRS.t('Last 24 hours')], ['-7d', VEYRS.t('Last 7 days')],
    ['-30d', VEYRS.t('Last 30 days')], ['-90d', VEYRS.t('Last 90 days')]];
  const rangeSelect = (name, cur) => `<select name="${name}" aria-label="${esc(VEYRS.t('Time range'))}">${RANGES.map(([v, l]) => `<option value="${v}"${v === cur ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>`;

  /* ── Hunts list ────────────────────────────────────────────────────── */
  async function huntsPage(el, parts, params) {
    const f = { status: qp(params, 'status') || '', q: qp(params, 'q') || '', technique: qp(params, 'technique') || '' };
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Threat hunts'))}</h1>
        <p>${esc(VEYRS.t('Hypothesis-driven searches for what detections miss. A hunt keeps its queries, evidence and notes together and ends with a conclusion.'))}</p></div>
        <div class="page-actions">${can('hunt:write') ? `<button type="button" class="btn btn-primary" id="hu-new">${esc(VEYRS.t('New hunt'))}</button>` : ''}
          <a class="btn" href="#/hunting-pivot">${esc(VEYRS.t('Quick pivot'))}</a></div></div>
      <form class="filters" id="hu-f" role="search">
        <label class="filter-inline">${esc(VEYRS.t('Status'))}<select name="status"><option value="">${esc(VEYRS.t('Any'))}</option>
          ${['draft', 'active', 'concluded'].map(s => `<option value="${s}"${s === f.status ? ' selected' : ''}>${esc(statusLabel(s))}</option>`).join('')}</select></label>
        <input type="search" name="q" value="${esc(f.q)}" aria-label="${esc(VEYRS.t('Search hunts'))}" placeholder="${esc(VEYRS.t('Search hunts'))}">
        <input type="search" name="technique" class="mono" value="${esc(f.technique)}" aria-label="${esc(VEYRS.t('ATT&CK technique'))}" placeholder="T1110">
        <button type="submit" class="btn">${esc(VEYRS.t('Apply'))}</button></form>
      <div id="hu-l">${loading()}</div>`;
    const load = async () => {
      const d = await VEYRS.api('/hunting/hunts?' + new URLSearchParams(Object.entries(f).filter(([, v]) => v)).toString());
      el.querySelector('#hu-l').innerHTML = VEYRS.table([
        { label: VEYRS.t('Hunt'), data: true, cell: h => `<strong>${esc(h.title)}</strong><br><span class="muted small">${esc(trunc(h.hypothesis, 120))}</span>` },
        { label: VEYRS.t('Status'), cell: h => statusPill(h.status) },
        { label: VEYRS.t('Outcome'), cell: h => esc(outcomeLabel(h.outcome)) },
        { label: VEYRS.t('ATT&CK'), cell: h => `<span class="mono small">${esc((h.technique_ids || []).join(', ') || '—')}</span>` },
        { label: VEYRS.t('Owner'), data: true, cell: h => esc(h.owner_label || '—') },
        { label: VEYRS.t('Updated'), cell: h => fmtDate(h.updated_at) },
      ], d.items || [], { onRow: true, emptyTitle: VEYRS.t('No hunts yet'), emptyHint: VEYRS.t('Start one from a template or from a hypothesis of your own.') });
    };
    const list = el.querySelector('#hu-l');
    const open = tr => { if (tr && tr.dataset.id) VEYRS.navigate('#/hunting-hunt/' + enc(tr.dataset.id)); };
    list.addEventListener('click', e => open(e.target.closest('tr[data-id]')));
    list.addEventListener('keydown', e => { if (e.key === 'Enter') open(e.target.closest('tr[data-id]')); });
    el.querySelector('#hu-f').addEventListener('submit', e => { e.preventDefault(); Object.assign(f, collect(e.target)); load().catch(fail); });
    const nb = el.querySelector('#hu-new');
    if (nb) nb.addEventListener('click', () => newHunt({}));
    await load();
  }

  async function newHunt(initial) {
    let templates = [];
    try { templates = ((await VEYRS.api('/hunting/templates')) || {}).items || []; } catch { /* list stays empty */ }
    const h = await formModal({ title: VEYRS.t('New hunt'), submitLabel: VEYRS.t('Create'), initial,
      body: v => `<div class="field"><label class="lbl" for="hn-t">${esc(VEYRS.t('Title'))}<span class="req">*</span></label><input id="hn-t" name="title" value="${esc(v.title || '')}"></div>
        <div class="field"><label class="lbl" for="hn-h">${esc(VEYRS.t('Hypothesis'))}<span class="req">*</span></label>
          <textarea id="hn-h" name="hypothesis" rows="3">${esc(v.hypothesis || '')}</textarea></div>
        <div class="form-grid">
          <div class="field"><label class="lbl" for="hn-tp">${esc(VEYRS.t('Start from a template'))}</label><select id="hn-tp" name="template_id">
            <option value="">${esc(VEYRS.t('None'))}</option>${templates.map(t => `<option value="${esc(t.id)}"${t.id === v.template_id ? ' selected' : ''}${t.available ? '' : ' disabled'}>${esc(t.tactic + ' · ' + t.name)}</option>`).join('')}</select></div>
          <div class="field"><label class="lbl" for="hn-p">${esc(VEYRS.t('Priority'))}</label><select id="hn-p" name="priority">
            ${['low', 'medium', 'high', 'critical'].map(p => `<option value="${p}"${p === (v.priority || 'medium') ? ' selected' : ''}>${esc(VEYRS.titleCase(p))}</option>`).join('')}</select></div></div>
        <div class="field"><label class="lbl" for="hn-x">${esc(VEYRS.t('ATT&CK techniques (comma separated)'))}</label><input id="hn-x" name="technique_ids" class="mono" value="${esc(v.technique_ids || '')}" placeholder="T1110, T1078"></div>
        <div class="field"><label class="lbl" for="hn-d">${esc(VEYRS.t('Data sources (comma separated)'))}</label><input id="hn-d" name="data_sources" value="${esc(v.data_sources || '')}"></div>`,
      submit: f => {
        const tpl = templates.find(t => t.id === f.template_id);
        return call('POST', '/hunting/hunts', { title: f.title, hypothesis: f.hypothesis || (tpl ? tpl.hypothesis : ''),
          template_id: f.template_id || null, priority: f.priority, technique_ids: splitList(f.technique_ids),
          data_sources: splitList(f.data_sources) });
      } });
    if (h) VEYRS.navigate('#/hunting-hunt/' + enc(h.id));
  }

  /* ── Hunt workspace ────────────────────────────────────────────────── */
  async function huntPage(el, parts, params) {
    const id = parts && parts[0];
    if (!id) return VEYRS.navigate('#/hunting');
    el.innerHTML = loading();
    let h;
    try { h = await VEYRS.api('/hunting/hunts/' + enc(id)); } catch (e) { el.innerHTML = empty(VEYRS.t('Hunt not found'), e.detail || ''); return; }
    const tab = qp(params, 'tab') || 'queries';
    const write = can('hunt:write');
    const tabs = [['queries', VEYRS.t('Queries')], ['evidence', VEYRS.t('Evidence')], ['notes', VEYRS.t('Notes and findings')], ['timeline', VEYRS.t('Timeline')]];
    el.innerHTML = `
      <div class="page-head"><div><h1 data-no-i18n>${esc(h.title)}</h1>
        <p>${statusPill(h.status)} ${h.outcome ? `<span class="pill st-neutral">${esc(outcomeLabel(h.outcome))}</span>` : ''}
          <span class="mono small">${esc((h.technique_ids || []).join(', '))}</span>
          ${h.case_id ? `<span class="muted small">${esc(VEYRS.t('Case {id}', { id: h.case_id }))}</span>` : ''}</p></div>
        <div class="page-actions">${write ? `${h.status !== 'active' ? `<button type="button" class="btn" id="hw-act">${esc(h.status === 'concluded' ? VEYRS.t('Reopen') : VEYRS.t('Start hunting'))}</button>` : ''}
          ${h.status !== 'concluded' ? `<button type="button" class="btn btn-primary" id="hw-con">${esc(VEYRS.t('Conclude'))}</button>` : ''}` : ''}
          ${can('hunt:delete') ? `<button type="button" class="btn btn-danger" id="hw-del">${esc(VEYRS.t('Delete'))}</button>` : ''}</div></div>
      <section class="card"><h2>${esc(VEYRS.t('Hypothesis'))}</h2><p class="pre-wrap" data-no-i18n>${esc(h.hypothesis)}</p>
        <dl class="kv"><dt>${esc(VEYRS.t('Tactics'))}</dt><dd>${esc((h.tactics || []).join(', ') || '—')}</dd>
          <dt>${esc(VEYRS.t('Data sources'))}</dt><dd>${esc((h.data_sources || []).join(', ') || '—')}</dd>
          <dt>${esc(VEYRS.t('Owner'))}</dt><dd data-no-i18n>${esc(h.owner_label || '—')}</dd>
          ${h.conclusion ? `<dt>${esc(VEYRS.t('Conclusion'))}</dt><dd class="pre-wrap" data-no-i18n>${esc(h.conclusion)}</dd>` : ''}</dl></section>
      <div class="tabs mt-4">${tabs.map(([k, l]) => `<button type="button" data-t="${k}" class="${k === tab ? 'active' : ''}">${esc(l)}</button>`).join('')}</div>
      <div id="hw-body"></div>`;
    el.querySelector('.tabs').addEventListener('click', e => {
      const b = e.target.closest('button[data-t]');
      if (b) VEYRS.navigate(`#/hunting-hunt/${enc(id)}?tab=${b.dataset.t}`);
    });
    const on = (sel, fn) => { const b = el.querySelector(sel); if (b) b.addEventListener('click', fn); };
    on('#hw-act', async () => { try { await call('PATCH', '/hunting/hunts/' + enc(id), { status: 'active' }); VEYRS.render(); } catch (e) { fail(e); } });
    on('#hw-del', async () => {
      if (!await confirmIt(VEYRS.t('Delete hunt'), VEYRS.t('Delete {t} with its queries, evidence and notes?', { t: h.title }))) return;
      try { await call('DELETE', '/hunting/hunts/' + enc(id)); VEYRS.navigate('#/hunting'); } catch (e) { fail(e); }
    });
    on('#hw-con', async () => {
      const r = await formModal({ title: VEYRS.t('Conclude hunt'), submitLabel: VEYRS.t('Conclude'), initial: { outcome: 'no_finding', severity: 'medium' },
        body: v => `<div class="form-grid">
            <div class="field"><label class="lbl" for="hc-o">${esc(VEYRS.t('Outcome'))}</label><select id="hc-o" name="outcome">
              ${['true_positive', 'no_finding', 'inconclusive'].map(o => `<option value="${o}"${o === v.outcome ? ' selected' : ''}>${esc(outcomeLabel(o))}</option>`).join('')}</select></div>
            <div class="field"><label class="lbl" for="hc-s">${esc(VEYRS.t('Case severity'))}</label><select id="hc-s" name="severity">
              ${['low', 'medium', 'high', 'critical'].map(s => `<option value="${s}"${s === v.severity ? ' selected' : ''}>${esc(VEYRS.titleCase(s))}</option>`).join('')}</select></div></div>
          <div class="field"><label class="lbl" for="hc-t">${esc(VEYRS.t('Summary'))}<span class="req">*</span></label><textarea id="hc-t" name="summary" rows="4">${esc(v.summary || '')}</textarea></div>
          <label><input type="checkbox" name="open_case"${v.open_case ? ' checked' : ''}> ${esc(VEYRS.t('Open a case (true positive only; needs the cases module)'))}</label>`,
        submit: f => call('POST', `/hunting/hunts/${enc(id)}/conclude`, { outcome: f.outcome, summary: f.summary,
          open_case: !!f.open_case, severity: f.severity }) });
      if (!r) return;
      if (r.case && r.case.requested && !r.case.opened) VEYRS.toast(r.case.reason || VEYRS.t('No case was opened.'), 'err');
      else VEYRS.toast(VEYRS.t('Hunt concluded.'), 'ok');
      VEYRS.render();
    });
    const body = el.querySelector('#hw-body');
    if (tab === 'evidence') return evidenceTab(body, h);
    if (tab === 'notes') return notesTab(body, h);
    if (tab === 'timeline') {
      body.innerHTML = `<ol class="hu-timeline">${(h.timeline || []).map(t => `<li><span class="muted small">${fmtDate(t.ts)}</span>
        <span class="pill st-neutral">${esc(t.kind)}</span> <span data-no-i18n>${esc(t.summary)}</span>
        <span class="muted small" data-no-i18n>${esc(t.actor_label || '')}</span></li>`).join('')}</ol>`;
      return;
    }
    return queriesTab(body, h, params);
  }

  function queriesTab(body, h, params) {
    const write = can('hunt:write');
    const q0 = qp(params, 'q') || ((h.queries || [])[0] || {}).query || '';
    body.innerHTML = `
      <section class="card"><h2>${esc(VEYRS.t('Query editor'))}</h2>
        <div class="field"><label class="lbl" for="hq-q">VQL</label><textarea id="hq-q" class="mono hu-editor" rows="5" spellcheck="false">${esc(q0)}</textarea></div>
        <div class="filters">${rangeSelect('range', '-7d')}
          <button type="button" class="btn btn-primary" id="hq-run">${esc(VEYRS.t('Run'))}</button>
          ${write ? `<button type="button" class="btn" id="hq-pin">${esc(VEYRS.t('Pin result as evidence'))}</button>
          <button type="button" class="btn" id="hq-link">${esc(VEYRS.t('Link to hunt'))}</button>
          <button type="button" class="btn" id="hq-save">${esc(VEYRS.t('Save query'))}</button>` : ''}
          <button type="button" class="btn btn-ghost" data-exp="csv">CSV</button>
          <button type="button" class="btn btn-ghost" data-exp="json">JSON</button>
          <button type="button" class="btn btn-ghost" data-exp="vql">VQL</button>
          ${moduleOn('detection') ? `<a class="btn btn-ghost" id="hq-rule" href="#/detection">${esc(VEYRS.t('Draft a detection rule'))}</a>` : ''}</div>
        <div id="hq-err"></div><div id="hq-out" class="mt-3"></div></section>
      <section class="card mt-4"><h2>${esc(VEYRS.t('Linked queries'))}</h2><div id="hq-linked"></div></section>`;
    const qEl = body.querySelector('#hq-q');
    const range = () => body.querySelector('select[name="range"]').value;
    const ruleLink = body.querySelector('#hq-rule');
    const syncRule = () => { if (ruleLink) ruleLink.href = '#/detection?from_vql=' + enc(qEl.value.trim()); };
    qEl.addEventListener('input', syncRule);
    syncRule();
    let last = null;
    const run = async () => {
      const query = qEl.value.trim();
      body.querySelector('#hq-err').innerHTML = '';
      if (!query) return;
      body.querySelector('#hq-out').innerHTML = loading();
      try {
        last = await call('POST', '/events/search', { query, earliest: range() });
        const st = last.stats || {};
        body.querySelector('#hq-out').innerHTML = `<p class="muted small">${esc(VEYRS.t('{n} rows in {ms} ms', { n: fmtNum((last.rows || []).length), ms: fmtNum(st.elapsed_ms) }))}${st.truncated ? ' · ' + esc(VEYRS.t('truncated')) : ''}</p>` + resultTable(last);
      } catch (e) {
        body.querySelector('#hq-out').innerHTML = '';
        body.querySelector('#hq-err').innerHTML = `<div class="form-error" role="alert"><strong>${esc(VEYRS.t('Query error'))}</strong> ${esc((e.data && e.data.message) || e.detail || '')}</div>`;
      }
    };
    body.querySelector('#hq-run').addEventListener('click', run);
    qEl.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
    const on = (sel, fn) => { const b = body.querySelector(sel); if (b) b.addEventListener('click', fn); };
    on('#hq-pin', async () => {
      const query = qEl.value.trim();
      if (!query) return;
      const r = await formModal({ title: VEYRS.t('Pin result as evidence'), submitLabel: VEYRS.t('Pin'), initial: { title: VEYRS.t('Query result') },
        body: v => `<div class="field"><label class="lbl" for="he-t">${esc(VEYRS.t('Title'))}</label><input id="he-t" name="title" value="${esc(v.title)}"></div>
          <div class="field"><label class="lbl" for="he-n">${esc(VEYRS.t('Note'))}</label><textarea id="he-n" name="note" rows="2">${esc(v.note || '')}</textarea></div>
          <p class="muted small">${esc(VEYRS.t('The query runs again and up to 500 rows are frozen with a SHA-256 checksum.'))}</p>`,
        submit: f => call('POST', `/hunting/hunts/${enc(h.id)}/evidence`, { title: f.title, note: f.note || null, query, earliest: range() }) });
      if (r) VEYRS.toast(VEYRS.t('Evidence pinned: {n} rows.', { n: r.row_count }), 'ok');
    });
    on('#hq-link', async () => {
      const query = qEl.value.trim();
      if (!query) return;
      const r = await formModal({ title: VEYRS.t('Link to hunt'), submitLabel: VEYRS.t('Link'), initial: { title: '' },
        body: v => `<div class="field"><label class="lbl" for="hl-t">${esc(VEYRS.t('Title'))}</label><input id="hl-t" name="title" value="${esc(v.title)}"></div>`,
        submit: f => call('POST', `/hunting/hunts/${enc(h.id)}/queries`, { title: f.title || VEYRS.t('Query'), query, earliest: range() }) });
      if (r) VEYRS.render();
    });
    on('#hq-save', async () => {
      const query = qEl.value.trim();
      if (!query) return;
      const r = await formModal({ title: VEYRS.t('Save query'), submitLabel: VEYRS.t('Save'), initial: { visibility: 'private' },
        body: v => `<div class="field"><label class="lbl" for="hs-n">${esc(VEYRS.t('Name'))}<span class="req">*</span></label><input id="hs-n" name="name" value="${esc(v.name || '')}"></div>
          <div class="field"><label class="lbl" for="hs-v">${esc(VEYRS.t('Visibility'))}</label><select id="hs-v" name="visibility">
            <option value="private"${v.visibility === 'private' ? ' selected' : ''}>${esc(VEYRS.t('Private (only me)'))}</option>
            <option value="shared"${v.visibility === 'shared' ? ' selected' : ''}>${esc(VEYRS.t('Shared with the organization'))}</option></select></div>`,
        submit: f => call('POST', '/hunting/saved-queries', { name: f.name, visibility: f.visibility, query, technique_ids: h.technique_ids || [] }) });
      if (r) VEYRS.toast(VEYRS.t('Query saved.'), 'ok');
    });
    body.querySelectorAll('button[data-exp]').forEach(b => b.addEventListener('click', async () => {
      const query = qEl.value.trim();
      if (!query) return;
      try {
        const fmt = b.dataset.exp;
        const out = await VEYRS.api('/hunting/export', { method: 'POST', body: JSON.stringify({ query, format: fmt, earliest: range() }) });
        download('hunt-query.' + fmt, typeof out === 'string' ? out : JSON.stringify(out, null, 2),
          fmt === 'csv' ? 'text/csv' : fmt === 'json' ? 'application/json' : 'text/plain');
      } catch (e) { fail(e); }
    }));
    const linked = body.querySelector('#hq-linked');
    linked.innerHTML = (h.queries || []).length ? `<ul class="hu-queries">${h.queries.map(q => `<li>
        <div class="row-between"><strong data-no-i18n>${esc(q.title)}</strong>
          <span class="nowrap"><button type="button" class="btn btn-sm" data-load="${esc(q.id)}">${esc(VEYRS.t('Open in editor'))}</button>
          ${write ? `<button type="button" class="btn btn-sm btn-danger" data-unlink="${esc(q.id)}">${esc(VEYRS.t('Unlink'))}</button>` : ''}</span></div>
        <pre class="mono small pre-wrap">${esc(q.query)}</pre>
        <span class="muted small">${q.last_run_at ? esc(VEYRS.t('Last run {when}: {n} rows', { when: fmtDate(q.last_run_at), n: fmtNum(q.last_row_count) })) : esc(VEYRS.t('Not run yet'))}</span></li>`).join('')}</ul>`
      : empty(VEYRS.t('No linked queries'), VEYRS.t('Write a query above and link it to keep it with the hunt.'));
    linked.addEventListener('click', async e => {
      const lb = e.target.closest('button[data-load]');
      if (lb) { const q = h.queries.find(x => x.id === lb.dataset.load); if (q) { qEl.value = q.query; syncRule(); qEl.focus(); } return; }
      const ub = e.target.closest('button[data-unlink]');
      if (ub) { try { await call('DELETE', `/hunting/hunts/${enc(h.id)}/queries/${enc(ub.dataset.unlink)}`); VEYRS.render(); } catch (ex) { fail(ex); } }
    });
  }

  function evidenceTab(body, h) {
    const items = h.evidence || [];
    body.innerHTML = items.length ? VEYRS.table([
      { label: VEYRS.t('Evidence'), data: true, cell: e => `<strong>${esc(e.title)}</strong>${e.note ? `<br><span class="muted small">${esc(e.note)}</span>` : ''}` },
      { label: VEYRS.t('Kind'), cell: e => esc(e.kind === 'events' ? VEYRS.t('Pinned events') : VEYRS.t('Query result')) },
      { label: VEYRS.t('Rows'), num: true, cell: e => fmtNum(e.row_count) + (e.truncated ? ' +' : '') },
      { label: VEYRS.t('Pinned'), cell: e => fmtDate(e.created_at) },
      { label: VEYRS.t('By'), data: true, cell: e => esc(e.pinned_by_label || '—') },
      { label: 'SHA-256', cell: e => `<span class="mono small">${esc(String(e.sha256).slice(0, 16))}…</span>` },
    ], items, { onRow: true }) : empty(VEYRS.t('No evidence yet'), VEYRS.t('Run a query and pin its result.'));
    const open = async tr => {
      if (!tr || !tr.dataset.id) return;
      try {
        const e = await VEYRS.api(`/hunting/hunts/${enc(h.id)}/evidence/${enc(tr.dataset.id)}`);
        await VEYRS.modal({ title: e.title, wide: true, dismiss: VEYRS.t('Close'),
          body: `<p>${e.intact ? `<span class="pill st-ok">${esc(VEYRS.t('Checksum verified'))}</span>` : `<span class="pill st-failed">${esc(VEYRS.t('Checksum mismatch: the snapshot was altered'))}</span>`}
            <span class="mono small">${esc(e.sha256)}</span></p>
            ${e.query ? `<pre class="mono small pre-wrap">${esc(e.query)}</pre><p class="muted small">${esc(e.earliest || '')} → ${esc(e.latest || '')}</p>` : ''}
            ${resultTable({ columns: e.columns, rows: e.rows })}` });
      } catch (ex) { fail(ex); }
    };
    body.addEventListener('click', e => open(e.target.closest('tr[data-id]')));
    body.addEventListener('keydown', e => { if (e.key === 'Enter') open(e.target.closest('tr[data-id]')); });
  }

  function notesTab(body, h) {
    const write = can('hunt:write');
    body.innerHTML = `${write ? `<form id="hn-f" class="card"><div class="field"><label class="lbl" for="hn-b">${esc(VEYRS.t('Add a note'))}</label>
        <textarea id="hn-b" name="body" rows="3"></textarea></div>
        <div class="filters"><select name="kind" aria-label="${esc(VEYRS.t('Kind'))}"><option value="note">${esc(VEYRS.t('Note'))}</option><option value="finding">${esc(VEYRS.t('Finding'))}</option></select>
          <button type="submit" class="btn btn-primary">${esc(VEYRS.t('Add'))}</button></div></form>` : ''}
      <ul class="hu-notes mt-3">${(h.notes || []).slice().reverse().map(n => `<li class="card">
        <p>${n.kind === 'finding' ? `<span class="pill st-warn">${esc(VEYRS.t('Finding'))}</span>` : `<span class="pill st-neutral">${esc(VEYRS.t('Note'))}</span>`}
          <span class="muted small">${fmtDate(n.created_at)} · <span data-no-i18n>${esc(n.created_by_label || '')}</span></span></p>
        <p class="pre-wrap" data-no-i18n>${esc(n.body)}</p></li>`).join('') || `<li>${empty(VEYRS.t('No notes yet'))}</li>`}</ul>`;
    const f = body.querySelector('#hn-f');
    if (f) f.addEventListener('submit', async e => {
      e.preventDefault();
      const v = collect(f);
      if (!v.body.trim()) return;
      try { await call('POST', `/hunting/hunts/${enc(h.id)}/notes`, { body: v.body, kind: v.kind }); VEYRS.render(); } catch (ex) { fail(ex); }
    });
  }

  /* ── Quick pivots ──────────────────────────────────────────────────── */
  async function pivotPage(el, parts, params) {
    const kinds = [['ioc', VEYRS.t('Any indicator (detect)')], ['ip', VEYRS.t('IP address')], ['domain', VEYRS.t('Domain')],
      ['url', 'URL'], ['hash', VEYRS.t('File hash')], ['user', VEYRS.t('User')], ['email', VEYRS.t('E-mail')], ['asset', VEYRS.t('Asset or host')]];
    const v0 = qp(params, 'value') || '', k0 = qp(params, 'kind') || 'ioc';
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Quick pivot'))}</h1>
        <p>${esc(VEYRS.t('Search one value across every event field where it can appear, with a per-dataset summary and what threat intelligence knows about it.'))}</p></div></div>
      <form class="filters" id="hp-f" role="search">
        <select name="kind" aria-label="${esc(VEYRS.t('Kind'))}">${kinds.map(([k, l]) => `<option value="${k}"${k === k0 ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>
        <input type="search" name="value" class="mono" value="${esc(v0)}" aria-label="${esc(VEYRS.t('Value'))}" placeholder="203.0.113.7">
        ${rangeSelect('earliest', '-7d')}
        <button type="submit" class="btn btn-primary">${esc(VEYRS.t('Pivot'))}</button></form>
      <div id="hp-out"></div>`;
    const out = el.querySelector('#hp-out');
    const run = async f => {
      if (!f.value) return;
      out.innerHTML = loading();
      try {
        const r = await call('POST', '/hunting/pivot', { kind: f.kind, value: f.value, earliest: f.earliest });
        const intel = r.intel === null ? `<p class="muted small">${esc(VEYRS.t('Threat intelligence is off: no indicator check.'))}</p>`
          : (r.intel || []).length ? `<p>${r.intel.map(i => `<span class="pill st-warn">${esc(VEYRS.t('Known threat'))}</span> <span class="mono">${esc(i.type)}:${esc(i.value)}</span> <span class="muted small">${esc(VEYRS.t('confidence {c}', { c: i.confidence }))}</span>`).join('<br>')}</p>`
          : `<p><span class="pill st-neutral">${esc(VEYRS.t('No active indicator'))}</span></p>`;
        out.innerHTML = `<section class="card"><h2>${esc(VEYRS.t('Summary'))}</h2>${intel}
            <pre class="mono small pre-wrap">${esc(r.query)}</pre>${resultTable(r.summary)}</section>
          <section class="card mt-4"><h2>${esc(VEYRS.t('Events'))}</h2>${resultTable(r.events)}</section>`;
      } catch (e) { out.innerHTML = ''; fail(e); }
    };
    el.querySelector('#hp-f').addEventListener('submit', e => { e.preventDefault(); run(collect(e.target)); });
    if (v0) run({ kind: k0, value: v0, earliest: '-7d' });
  }

  /* ── Templates ─────────────────────────────────────────────────────── */
  async function templatesPage(el) {
    el.innerHTML = loading();
    let d;
    try { d = await VEYRS.api('/hunting/templates'); } catch (e) { return fail(e); }
    const byTactic = {};
    (d.items || []).forEach(t => { (byTactic[t.tactic] = byTactic[t.tactic] || []).push(t); });
    el.innerHTML = `<div id="hut-wrap"><div class="page-head"><div><h1>${esc(VEYRS.t('Hunting templates'))}</h1>
        <p>${esc(VEYRS.t('Starting points by ATT&CK tactic: a hypothesis and a query that surfaces candidates. Thresholds are loose on purpose; tune them in the hunt.'))}</p></div></div>
      ${(d.tactics || []).filter(t => byTactic[t.short]).map(t => `<section class="card mt-3"><h2>${esc(t.name)} <span class="muted small mono">${esc(t.id)}</span></h2>
        <ul class="hu-templates">${byTactic[t.short].map(x => `<li>
          <div class="row-between"><strong>${esc(x.name)}</strong>
            <span class="nowrap">${x.available ? '' : `<span class="pill st-neutral">${esc(VEYRS.t('Needs {m}', { m: (x.requires || []).join(', ') }))}</span>`}
              ${x.builtin ? '' : `<span class="pill st-running">${esc(VEYRS.t('Custom'))}</span>`}
              ${can('hunt:write') && x.available ? `<button type="button" class="btn btn-sm btn-primary" data-start="${esc(x.id)}">${esc(VEYRS.t('Start hunt'))}</button>` : ''}</span></div>
          <p class="small">${esc(x.hypothesis)}</p>
          <pre class="mono small pre-wrap">${esc(x.query)}</pre>
          <span class="muted small mono">${esc((x.technique_ids || []).join(', '))}</span></li>`).join('')}</ul></section>`).join('')}</div>`;
    el.querySelector('#hut-wrap').addEventListener('click', e => {
      const b = e.target.closest('button[data-start]');
      if (!b) return;
      const t = (d.items || []).find(x => x.id === b.dataset.start);
      if (t) newHunt({ title: t.name, hypothesis: t.hypothesis, template_id: t.id });
    });
  }

  /* ── Saved queries ─────────────────────────────────────────────────── */
  async function savedPage(el) {
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('Saved queries'))}</h1>
        <p>${esc(VEYRS.t('Your private queries and the ones shared with the organization.'))}</p></div></div><div id="hsq-l">${loading()}</div>`;
    let items = [];
    const list = el.querySelector('#hsq-l');
    const load = async () => {
      items = ((await VEYRS.api('/hunting/saved-queries')) || {}).items || [];
      list.innerHTML = VEYRS.table([
        { label: VEYRS.t('Name'), data: true, cell: s => `<strong>${esc(s.name)}</strong><pre class="mono small pre-wrap">${esc(trunc(s.query, 300))}</pre>` },
        { label: VEYRS.t('Visibility'), cell: s => s.visibility === 'shared' ? `<span class="pill st-running">${esc(VEYRS.t('Shared'))}</span>` : `<span class="pill st-neutral">${esc(VEYRS.t('Private'))}</span>` },
        { label: VEYRS.t('Owner'), data: true, cell: s => esc(s.owner_label) },
        { label: VEYRS.t('Updated'), cell: s => fmtDate(s.updated_at) },
        { label: '', cell: s => `<span class="nowrap"><button type="button" class="btn btn-sm" data-act="share" data-id="${esc(s.id)}">${esc(s.visibility === 'shared' ? VEYRS.t('Make private') : VEYRS.t('Share'))}</button>
          <button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${esc(s.id)}">${esc(VEYRS.t('Delete'))}</button></span>` },
      ], items, { emptyTitle: VEYRS.t('No saved queries'), emptyHint: VEYRS.t('Save one from a hunt workspace.') });
    };
    list.addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const s = items.find(x => x.id === b.dataset.id);
      if (!s) return;
      try {
        if (b.dataset.act === 'share') await call('PATCH', '/hunting/saved-queries/' + enc(s.id), { visibility: s.visibility === 'shared' ? 'private' : 'shared' });
        else if (await confirmIt(VEYRS.t('Delete saved query'), VEYRS.t('Delete {name}?', { name: s.name }))) await call('DELETE', '/hunting/saved-queries/' + enc(s.id));
        await load();
      } catch (ex) { fail(ex); }
    });
    await load();
  }

  /* ── ATT&CK coverage ───────────────────────────────────────────────── */
  const COV_CLASS = { detected: 'hu-cov-detected', hunted: 'hu-cov-hunted', in_progress: 'hu-cov-progress', gap: 'hu-cov-gap' };
  const covLabel = s => ({ detected: VEYRS.t('Detection deployed'), hunted: VEYRS.t('Hunted'), in_progress: VEYRS.t('Hunt in progress'),
    gap: VEYRS.t('Gap') }[s] || s);
  async function coveragePage(el) {
    el.innerHTML = loading();
    let d;
    try { d = await VEYRS.api('/hunting/coverage'); } catch (e) { return fail(e); }
    const s = d.summary || {};
    el.innerHTML = `<div class="page-head"><div><h1>${esc(VEYRS.t('ATT&CK coverage'))}</h1>
        <p>${esc(d.detection_module ? VEYRS.t('Hunts, templates and deployed detection rules per technique. A gap is a technique nothing covers yet.') : VEYRS.t('Hunts and templates per technique. The detection module is off, so deployed rules are not counted.'))}</p></div></div>
      <div class="kpis">${VEYRS.kpi({ label: esc(VEYRS.t('Techniques shown')), value: fmtNum(s.techniques) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Detection deployed')), value: fmtNum(s.detected) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Hunted')), value: fmtNum(s.hunted) })}
        ${VEYRS.kpi({ label: esc(VEYRS.t('Gaps')), value: fmtNum(s.gaps) })}</div>
      <p class="legend small mt-3">${Object.keys(COV_CLASS).map(k => `<span class="hu-cov-key ${COV_CLASS[k]}"></span> ${esc(covLabel(k))}`).join(' ')}</p>
      <div class="hu-matrix">${(d.tactics || []).map(t => `<div class="hu-col"><h3>${esc(t.name)}<span class="muted small"> · ${esc(VEYRS.t('{n} gaps', { n: t.gaps }))}</span></h3>
        ${t.techniques.map(x => `<a class="hu-cell ${COV_CLASS[x.state] || 'hu-cov-gap'}" href="#/hunting?technique=${enc(x.id)}" title="${esc(covLabel(x.state) + ' · ' + VEYRS.t('{h} hunts, {r} rules, {t} templates', { h: x.hunts, r: x.rules, t: x.templates }))}">
          <span class="mono small">${esc(x.id)}</span><span class="hu-cell-name">${esc(x.name || '')}</span></a>`).join('')}</div>`).join('')}</div>
      ${(d.unmapped_techniques || []).length ? `<section class="card mt-4"><h2>${esc(VEYRS.t('Techniques outside this catalogue'))}</h2>
        <p class="mono small">${esc(d.unmapped_techniques.map(u => u.id).join(', '))}</p></section>` : ''}`;
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */
  VEYRS.registerModule({
    key: 'hunting',
    nav: [
      { group: 'secops', groupLabel: VEYRS.t('Security operations'), groupIco: 'search',
        path: 'hunting', label: VEYRS.t('Threat hunting'), ico: 'search', perm: 'hunt:read',
        children: [
          { path: 'hunting', label: VEYRS.t('Hunts'), def: true },
          { path: 'hunting-pivot', label: VEYRS.t('Quick pivot') },
          { path: 'hunting-templates', label: VEYRS.t('Templates') },
          { path: 'hunting-saved', label: VEYRS.t('Saved queries') },
          { path: 'hunting-coverage', label: VEYRS.t('ATT&CK coverage') },
        ] },
    ],
    routes: {
      'hunting': huntsPage,
      'hunting-hunt': huntPage,
      'hunting-pivot': pivotPage,
      'hunting-templates': templatesPage,
      'hunting-saved': savedPage,
      'hunting-coverage': coveragePage,
    },
  });
})();
