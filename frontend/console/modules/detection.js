/* VEYRS Console -- Detection module.
 *
 * Alert queue and alert detail (triage), detection rules (list, editor,
 * Sigma import, test runner, lifecycle, versions and diff, performance,
 * hits), the ATT&CK coverage matrix, suppressions and exceptions, and the
 * detection settings. Plain JS on the console contract (window.VEYRS): no
 * framework, no inline style or handler, every value escaped, every UI
 * string through VEYRS.t and listed in i18n/en/detection.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('detection module: the console core (window.VEYRS) is not loaded');
    return;
  }
  const t = VEYRS.t;
  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const canEngineer = () => can('detection:write');
  const canTriage = () => can('detection:write') || can('case:write');
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const fmtNum = n => (n === null || n === undefined || n === '' || !isFinite(Number(n))) ? '—' : Number(n).toLocaleString();
  const trunc = (s, n) => { const v = String(s == null ? '' : s); return v.length > n ? v.slice(0, n - 1) + '…' : v; };
  const fail = e => VEYRS.toast((e && ((e.detail && (e.detail.message || e.detail)) || e.message)) || t('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const qp = (params, k) => (params && typeof params.get === 'function') ? params.get(k) : (params ? params[k] : null);
  const splitList = s => String(s || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
  const casesOn = () => (typeof VEYRS.moduleOn === 'function' ? VEYRS.moduleOn('cases') : false);
  let seq = 0;
  const uid = p => p + (++seq);
  const errText = e => {
    const d = e && e.detail;
    if (d && typeof d === 'object') return d.message || JSON.stringify(d);
    return (d || (e && e.message) || t('Request failed.'));
  };

  const ALERT_STATUS = { new: 'st-warn', acknowledged: 'st-neutral', investigating: 'st-running',
    escalated: 'st-running', resolved: 'st-remediated', closed: 'st-remediated' };
  const RULE_STATUS = { draft: 'st-neutral', testing: 'st-running', review: 'st-warn', approved: 'st-warn',
    deployed: 'st-ok', monitoring: 'st-ok', tuning: 'st-running', retired: 'st-neutral' };
  const pill = (map, s) => `<span class="pill ${map[s] || 'st-neutral'}">${esc(VEYRS.titleCase(s || '—'))}</span>`;
  const ACTION_LABEL = {
    submit_test: t('Start testing'), submit_review: t('Submit for review'), approve: t('Approve'), reject: t('Reject'),
    deploy: t('Deploy'), monitor: t('Mark as monitoring'), tune: t('Start tuning'), cancel_tuning: t('Stop tuning'),
    retire: t('Retire'), revive: t('Revive as draft'),
  };
  const TYPE_LABEL = { vql: t('VQL threshold'), sigma: t('Sigma'), statistical: t('Statistical baseline'),
    sequence: t('Sequence'), correlation: t('Correlation') };
  const entityChips = list => (list || []).slice(0, 8).map(e =>
    `<span class="chip"><span class="muted">${esc(e.type)}</span> ${esc(trunc(e.value, 60))}</span>`).join(' ') || '—';
  const techChips = list => (list || []).map(x =>
    `<span class="chip chip-tag mono">${esc(typeof x === 'string' ? x : x.id)}</span>`).join(' ');

  function whenPresent(id, fn) {
    const el = document.getElementById(id);
    if (el) return fn(el);
    setTimeout(() => { const e2 = document.getElementById(id); if (e2) fn(e2); }, 0);
  }

  async function confirmDo(title, text, label, cls) {
    const r = await VEYRS.modal({ title, body: `<p>${esc(text)}</p>`, dismiss: t('Cancel'),
      actions: [{ label, cls: cls || 'btn-primary' }] });
    return r !== null && r !== undefined;
  }

  async function ask(title, fields, submitLabel) {
    const fid = uid('detf');
    const r = await VEYRS.modal({ title, wide: true, dismiss: t('Cancel'), body: `<div id="${fid}" class="form-stack">${fields}</div>`,
      actions: [{ label: submitLabel || t('Save'), cls: 'btn-primary' }] });
    return r === null || r === undefined ? null : r;
  }

  /* ══ Alerts queue ═══════════════════════════════════════════════════ */

  async function alertsPage(el, parts, params) {
    const f = { status: qp(params, 'status') || 'open', severity: qp(params, 'severity') || '', q: qp(params, 'q') || '',
      assignee: qp(params, 'assignee') || '', offset: Number(qp(params, 'offset') || 0) };
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('Alerts'))}</h1>
        <p>${esc(t('Detections, risk notables and alerts from the other security modules, deduplicated: a storm is one alert with a count.'))}</p></div>
        <div class="page-actions"><a class="btn" href="#/detection-rules">${esc(t('Detection rules'))}</a>
          <a class="btn" href="#/detection-coverage">${esc(t('ATT&CK coverage'))}</a></div></div>
      <div class="kpis" id="det-kpis">${loading()}</div>
      <div class="filters det-filters">
        <label>${esc(t('Status'))} <select id="det-f-status">
          ${['open', 'new', 'acknowledged', 'investigating', 'escalated', 'resolved', 'closed', ''].map(s =>
            `<option value="${esc(s)}"${s === f.status ? ' selected' : ''}>${esc(s ? VEYRS.titleCase(s) : t('Any'))}</option>`).join('')}</select></label>
        <label>${esc(t('Severity'))} <select id="det-f-sev">
          ${['', 'critical', 'high', 'medium', 'low', 'informational'].map(s =>
            `<option value="${esc(s)}"${s === f.severity ? ' selected' : ''}>${esc(s ? VEYRS.titleCase(s) : t('Any'))}</option>`).join('')}</select></label>
        <label>${esc(t('Assignee'))} <select id="det-f-who">
          ${[['', t('Anyone')], ['me', t('Me')], ['none', t('Unassigned')]].map(([v, l]) =>
            `<option value="${v}"${v === f.assignee ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label>
        <input id="det-f-q" type="search" placeholder="${esc(t('Search titles'))}" value="${esc(f.q)}">
        <button type="button" class="btn btn-sm" id="det-f-go">${esc(t('Apply'))}</button>
      </div>
      <div class="bulk-bar" id="bulk-bar" hidden><span id="bulk-count"></span>
        ${canTriage() ? `<button type="button" class="btn btn-sm" data-bulk="acknowledged">${esc(t('Acknowledge'))}</button>
        <button type="button" class="btn btn-sm" data-bulk="closed">${esc(t('Close…'))}</button>` : ''}</div>
      <div id="det-list">${loading()}</div>`;
    const go = extra => {
      const q = Object.assign({}, f, extra || {});
      VEYRS.navigate('#/detection' + VEYRS.qs({ status: q.status, severity: q.severity, q: q.q, assignee: q.assignee,
        offset: q.offset || '' }));
    };
    el.querySelector('#det-f-go').addEventListener('click', () => go({
      status: el.querySelector('#det-f-status').value, severity: el.querySelector('#det-f-sev').value,
      assignee: el.querySelector('#det-f-who').value, q: el.querySelector('#det-f-q').value.trim(), offset: 0 }));
    el.querySelector('#det-f-q').addEventListener('keydown', e => { if (e.key === 'Enter') el.querySelector('#det-f-go').click(); });

    VEYRS.api('/detection/alerts/summary').then(s => {
      const sev = s.open_by_severity || {};
      el.querySelector('#det-kpis').innerHTML = [
        VEYRS.kpi({ label: esc(t('Open')), value: fmtNum(s.open), tone: s.open ? 'warn' : '' }),
        VEYRS.kpi({ label: esc(t('Critical open')), value: fmtNum(sev.critical || 0), tone: sev.critical ? 'crit' : '' }),
        VEYRS.kpi({ label: esc(t('High open')), value: fmtNum(sev.high || 0), tone: sev.high ? 'warn' : '' }),
        VEYRS.kpi({ label: esc(t('Unassigned')), value: fmtNum(s.unassigned_open) }),
        VEYRS.kpi({ label: esc(t('New in 24 h')), value: fmtNum(s.new_24h) }),
      ].join('');
    }).catch(() => { el.querySelector('#det-kpis').innerHTML = ''; });

    let data;
    try {
      data = await VEYRS.api('/detection/alerts' + VEYRS.qs({ status: f.status, severity: f.severity, q: f.q,
        assignee: f.assignee, limit: 50, offset: f.offset }));
    } catch (e) { el.querySelector('#det-list').innerHTML = empty(t('Alerts could not be loaded'), errText(e)); return; }
    const box = el.querySelector('#det-list');
    box.innerHTML = VEYRS.table([
      { label: t('Alert'), cell: a => `<strong>#${esc(a.number)} ${esc(trunc(a.title, 110))}</strong>
          <div class="small muted">${esc(VEYRS.titleCase(a.source_kind))}${a.technique_ids && a.technique_ids.length ? ' · ' + esc(a.technique_ids.join(', ')) : ''}</div>`, data: true },
      { label: t('Severity'), cell: a => VEYRS.sevPill(a.severity) },
      { label: t('Status'), cell: a => pill(ALERT_STATUS, a.status) + (a.case_id ? ` <span class="pill st-running">${esc(t('In a case'))}</span>` : '') },
      { label: t('Entities'), cell: a => entityChips(a.entities), data: true },
      { label: t('Count'), num: true, cell: a => fmtNum(a.occurrence_count) },
      { label: t('Last seen'), cell: a => fmtDate(a.last_seen_at) },
      { label: t('Assignee'), cell: a => esc(a.assignee_label || '—'), data: true },
    ], data.items || [], { onRow: true, selectable: canTriage(), emptyTitle: t('No alerts'),
      emptyHint: t('Nothing matches these filters.') });
    box.insertAdjacentHTML('beforeend', pager(data.total, f.offset, 50));
    box.addEventListener('click', e => {
      const p = e.target.closest('button[data-offset]');
      if (p) return go({ offset: Number(p.dataset.offset) });
      const tr = e.target.closest('tr.clickable');
      if (tr && tr.dataset.id && !e.target.closest('.pick')) VEYRS.navigate('#/detection-alert/' + enc(tr.dataset.id));
    });
    const bar = el.querySelector('#bulk-bar');
    const picked = () => [...el.querySelectorAll('[data-pick]:checked')].map(i => i.dataset.pick);
    const sync = () => { const n = picked().length; bar.hidden = n === 0; bar.querySelector('#bulk-count').textContent = t('{n} selected', { n }); };
    el.querySelectorAll('[data-pick]').forEach(i => { i.addEventListener('change', sync); i.addEventListener('click', e => e.stopPropagation()); });
    const all = el.querySelector('[data-pick-all]');
    if (all) all.addEventListener('change', () => { el.querySelectorAll('[data-pick]').forEach(i => { i.checked = all.checked; }); sync(); });
    bar.querySelectorAll('[data-bulk]').forEach(b => b.addEventListener('click', async () => {
      const ids = picked();
      if (!ids.length) return;
      let resolution = null;
      if (b.dataset.bulk === 'closed') {
        const r = await ask(t('Close {n} alerts', { n: ids.length }), resolutionField('benign_positive'), t('Close'));
        if (!r) return;
        resolution = r.resolution;
      }
      try {
        const out = await call('POST', '/detection/alerts/bulk', { ids, status: b.dataset.bulk, resolution, note: '' });
        VEYRS.toast(t('{n} alerts changed.', { n: out.changed.length }), 'ok');
        if (out.refused.length) VEYRS.toast(t('{n} could not change: {why}', { n: out.refused.length, why: out.refused[0].reason }), 'err');
        go();
      } catch (ex) { fail(ex); }
    }));
  }

  function pager(total, offset, limit) {
    if (!total || total <= limit) return '';
    const prev = Math.max(0, offset - limit), next = offset + limit;
    return `<div class="pager"><span class="muted small">${esc(t('{from}–{to} of {total}', { from: offset + 1, to: Math.min(total, offset + limit), total }))}</span>
      <button type="button" class="btn btn-sm" data-offset="${prev}"${offset ? '' : ' disabled'}>${esc(t('Previous'))}</button>
      <button type="button" class="btn btn-sm" data-offset="${next}"${next < total ? '' : ' disabled'}>${esc(t('Next'))}</button></div>`;
  }

  function resolutionField(selected) {
    const opts = ['true_positive', 'benign_positive', 'false_positive', 'duplicate', 'not_applicable'];
    return `<div class="field"><label class="lbl" for="det-res">${esc(t('Resolution'))}</label>
      <select id="det-res" name="resolution">${opts.map(o => `<option value="${o}"${o === selected ? ' selected' : ''}>${esc(VEYRS.titleCase(o))}</option>`).join('')}</select></div>
      <div class="field"><label class="lbl" for="det-note">${esc(t('Note'))}</label><textarea id="det-note" name="note" rows="3"></textarea></div>`;
  }

  /* ══ Alert detail ═══════════════════════════════════════════════════ */

  function kvList(obj) {
    const entries = Object.entries(obj || {}).filter(([, v]) => v !== null && v !== undefined && v !== '');
    if (!entries.length) return '<p class="muted small">—</p>';
    return `<dl class="det-kv">${entries.map(([k, v]) => `<dt class="mono">${esc(k)}</dt><dd data-no-i18n>${esc(typeof v === 'object' ? JSON.stringify(v) : String(v))}</dd>`).join('')}</dl>`;
  }

  function assetBlock(assets) {
    if (!assets || !assets.length) return '';
    return `<section class="card mt-3"><h2>${esc(t('Vulnerabilities on the involved assets'))}</h2>
      ${assets.map(a => `<div class="det-asset"><strong data-no-i18n>${esc(a.asset_name || a.asset_id)}</strong>
        ${a.kev_findings ? `<span class="pill pill-kev">${esc(t('{n} KEV', { n: a.kev_findings }))}</span>` : ''}
        <span class="muted small">${esc(t('{n} open findings', { n: a.open_findings }))}${a.max_severity ? ' · ' + esc(t('worst {sev}', { sev: a.max_severity })) : ''}</span>
        <ul class="det-list">${(a.top || []).map(f => `<li data-no-i18n>${VEYRS.sevPill(f.severity)} ${f.kev ? '<span class="pill pill-kev">KEV</span> ' : ''}<a href="#/findings/${enc(f.id)}">${esc(trunc(f.title, 100))}</a></li>`).join('')}</ul></div>`).join('')}
    </section>`;
  }

  async function alertPage(el, parts) {
    const id = parts[0];
    el.innerHTML = loading();
    let a;
    try { a = await VEYRS.api('/detection/alerts/' + enc(id)); } catch (e) { el.innerHTML = empty(t('Alert not found'), errText(e)); return; }
    const ev = a.evidence || {};
    const triage = canTriage();
    const open = ['new', 'acknowledged', 'investigating', 'escalated'].includes(a.status);
    el.innerHTML = `
      <nav class="crumbs"><a href="#/detection">${esc(t('Alerts'))}</a> <span aria-hidden="true">›</span> <span data-no-i18n>#${esc(a.number)}</span></nav>
      <div class="page-head"><div><h1 data-no-i18n>#${esc(a.number)} ${esc(a.title)}</h1>
        <p>${VEYRS.sevPill(a.severity)} ${pill(ALERT_STATUS, a.status)}${a.resolution ? ' ' + pill({}, a.resolution) : ''}
          <span class="muted small">${esc(t('{n} occurrences', { n: a.occurrence_count }))} · ${esc(t('first seen'))} ${fmtDate(a.first_seen_at)} · ${esc(t('last seen'))} ${fmtDate(a.last_seen_at)}</span></p></div>
        <div class="page-actions">${triage ? `
          ${open ? `<button type="button" class="btn" data-act="me">${esc(t('Assign to me'))}</button>` : ''}
          ${a.status === 'new' ? `<button type="button" class="btn" data-act="acknowledged">${esc(t('Acknowledge'))}</button>` : ''}
          ${open && a.status !== 'investigating' ? `<button type="button" class="btn" data-act="investigating">${esc(t('Investigate'))}</button>` : ''}
          ${open ? `<button type="button" class="btn btn-primary" data-act="resolved">${esc(t('Resolve…'))}</button>` : ''}
          ${!open ? `<button type="button" class="btn" data-act="investigating">${esc(t('Reopen'))}</button>` : ''}
          ${a.status === 'resolved' ? `<button type="button" class="btn" data-act="closed">${esc(t('Close'))}</button>` : ''}` : ''}
          ${casesOn() ? (a.case_id ? `<a class="btn" href="#/cases-case/${enc(a.case_id)}">${esc(t('Open the case'))}</a>`
            : (can('case:write') ? `<button type="button" class="btn" data-act="case">${esc(t('Open a case'))}</button>` : '')) : ''}
        </div></div>
      <div class="grid2">
        <section class="card"><h2>${esc(t('Summary'))}</h2>
          ${a.description ? `<p class="measure" data-no-i18n>${esc(a.description)}</p>` : ''}
          <dl class="det-kv">
            <dt>${esc(t('Source'))}</dt><dd>${esc(VEYRS.titleCase(a.source_kind))}${a.rule ? ` · <a href="#/detection-rule/${enc(a.rule.id)}" data-no-i18n>${esc(a.rule.name)}</a>` : ''}</dd>
            <dt>${esc(t('Assignee'))}</dt><dd data-no-i18n>${esc(a.assignee_label || '—')}</dd>
            <dt>${esc(t('Events'))}</dt><dd>${fmtNum(a.event_count)}</dd>
            <dt>${esc(t('Entities'))}</dt><dd>${entityChips(a.entities)}</dd>
            <dt>${esc(t('ATT&CK'))}</dt><dd>${(a.techniques || []).map(x => `<span class="chip chip-tag" data-no-i18n><span class="mono">${esc(x.id)}</span> ${esc(x.name)}</span>`).join(' ') || '—'}</dd>
          </dl>
          ${a.rule && a.rule.false_positive_notes ? `<p class="small muted"><strong>${esc(t('Known false positives'))}:</strong> <span data-no-i18n>${esc(a.rule.false_positive_notes)}</span></p>` : ''}
        </section>
        <section class="card"><h2>${esc(t('Evidence'))}</h2>
          ${ev.group ? `<h3 class="sub-h">${esc(t('Matched group'))}</h3>${kvList(ev.group)}` : ''}
          ${ev.value !== undefined ? `<p class="small">${esc(t('Measured value'))}: <strong>${esc(ev.value)}</strong></p>` : ''}
          ${ev.context && ev.context.z !== undefined ? `<p class="small">${esc(t('Baseline median {m}, robust z {z}', { m: ev.context.median, z: ev.context.z }))}</p>` : ''}
          ${ev.contributions ? `<h3 class="sub-h">${esc(t('Risk contributions'))}</h3><ul class="det-list">${ev.contributions.map(c =>
            `<li data-no-i18n><span class="mono">${esc(c.source_id)}</span> +${esc(c.contribution)} <span class="muted small">${esc(c.reason || '')}</span></li>`).join('')}</ul>` : ''}
          ${ev.reason ? `<p class="small" data-no-i18n>${esc(ev.reason)}</p>` : ''}
          <div id="det-ev-events">${loading()}</div>
        </section>
      </div>
      ${assetBlock(a.assets)}
      <section class="card mt-3"><h2>${esc(t('History'))}</h2>
        <ul class="det-timeline">${(a.history || []).map(h => `<li><span class="muted small">${fmtDate(h.created_at)}</span>
          <strong>${esc(VEYRS.titleCase(h.kind))}</strong>${h.to_status ? ' → ' + esc(VEYRS.titleCase(h.to_status)) : ''}
          <span class="muted small" data-no-i18n>${esc(h.actor_label || '')}</span>${h.note ? `<div class="pre-wrap" data-no-i18n>${esc(h.note)}</div>` : ''}</li>`).join('')}</ul>
        ${triage ? `<div class="field mt-2"><label class="lbl" for="det-comment">${esc(t('Comment'))}</label>
          <textarea id="det-comment" rows="3"></textarea></div>
          <div class="form-actions"><button type="button" class="btn btn-sm" id="det-comment-go">${esc(t('Add comment'))}</button></div>` : ''}
      </section>`;
    VEYRS.api('/detection/alerts/' + enc(id) + '/events').then(r => {
      const box = el.querySelector('#det-ev-events');
      const items = r.items || [];
      box.innerHTML = items.length ? `<h3 class="sub-h">${esc(t('Events ({n} of {m})', { n: items.length, m: r.referenced }))}</h3>
        <div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Time'))}</th><th scope="col">${esc(t('Dataset'))}</th>
        <th scope="col">${esc(t('Host'))}</th><th scope="col">${esc(t('User'))}</th><th scope="col">${esc(t('Source'))}</th><th scope="col">${esc(t('Message'))}</th></tr></thead>
        <tbody>${items.map(x => `<tr><td>${fmtDate(x.ts)}</td><td class="mono" data-no-i18n>${esc(x.dataset)}</td><td data-no-i18n>${esc(x.host_name || '—')}</td>
          <td data-no-i18n>${esc(x.user_name || '—')}</td><td class="mono" data-no-i18n>${esc(x.src_ip || '—')}</td><td data-no-i18n>${esc(trunc(x.message || x.event_action || '', 140))}</td></tr>`).join('')}</tbody></table></div>`
        : `<p class="muted small">${esc(t('No stored events are referenced by this alert.'))}</p>`;
    }).catch(() => { el.querySelector('#det-ev-events').innerHTML = ''; });

    const patch = async body => {
      try { await call('PATCH', '/detection/alerts/' + enc(id), body); VEYRS.toast(t('Alert updated.'), 'ok'); alertPage(el, parts); } catch (e) { fail(e); }
    };
    el.querySelectorAll('[data-act]').forEach(b => b.addEventListener('click', async () => {
      const act = b.dataset.act;
      if (act === 'me') return patch({ assign_to_me: true });
      if (act === 'case') {
        try {
          const c = await call('POST', '/cases', { title: a.title, severity: a.severity, alert_ids: [a.id], entities: a.entities });
          VEYRS.navigate('#/cases-case/' + enc(c.id));
        } catch (e) { fail(e); }
        return;
      }
      if (act === 'resolved' || act === 'closed') {
        const r = await ask(act === 'resolved' ? t('Resolve the alert') : t('Close the alert'), resolutionField(a.resolution || 'true_positive'),
          act === 'resolved' ? t('Resolve') : t('Close'));
        if (!r) return;
        return patch({ status: act, resolution: r.resolution, note: r.note || null });
      }
      return patch({ status: act });
    }));
    const cgo = el.querySelector('#det-comment-go');
    if (cgo) cgo.addEventListener('click', async () => {
      const note = el.querySelector('#det-comment').value.trim();
      if (!note) return;
      try { await call('POST', '/detection/alerts/' + enc(id) + '/comments', { note }); alertPage(el, parts); } catch (e) { fail(e); }
    });
  }

  /* ══ Rules list ═════════════════════════════════════════════════════ */

  async function rulesPage(el, parts, params) {
    const f = { status: qp(params, 'status') || '', rule_type: qp(params, 'type') || '', q: qp(params, 'q') || '' };
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('Detection rules'))}</h1>
        <p>${esc(t('Rules run on a schedule over the event store. Every change is a new version; a version goes live only after a test, a review by a second person and a deployment.'))}</p></div>
        <div class="page-actions">
          ${canEngineer() ? `<a class="btn btn-primary" href="#/detection-rule/new">${esc(t('New rule'))}</a>
          <a class="btn" href="#/detection-sigma">${esc(t('Import Sigma'))}</a>` : ''}
          ${can('detection:admin') ? `<button type="button" class="btn" id="det-starter">${esc(t('Install starter rules'))}</button>` : ''}
          <a class="btn" href="#/detection-performance">${esc(t('Performance'))}</a>
          <a class="btn" href="#/detection-tuning">${esc(t('Suppressions and exceptions'))}</a></div></div>
      <div class="filters det-filters">
        <label>${esc(t('Status'))} <select id="det-r-status"><option value="">${esc(t('Any'))}</option>
          ${['draft', 'testing', 'review', 'approved', 'deployed', 'monitoring', 'tuning', 'retired'].map(s =>
            `<option value="${s}"${s === f.status ? ' selected' : ''}>${esc(VEYRS.titleCase(s))}</option>`).join('')}</select></label>
        <label>${esc(t('Type'))} <select id="det-r-type"><option value="">${esc(t('Any'))}</option>
          ${Object.entries(TYPE_LABEL).map(([k, v]) => `<option value="${k}"${k === f.rule_type ? ' selected' : ''}>${esc(v)}</option>`).join('')}</select></label>
        <input id="det-r-q" type="search" placeholder="${esc(t('Search rules'))}" value="${esc(f.q)}">
        <button type="button" class="btn btn-sm" id="det-r-go">${esc(t('Apply'))}</button>
      </div>
      <div id="det-rules">${loading()}</div>`;
    el.querySelector('#det-r-go').addEventListener('click', () => VEYRS.navigate('#/detection-rules' + VEYRS.qs({
      status: el.querySelector('#det-r-status').value, type: el.querySelector('#det-r-type').value, q: el.querySelector('#det-r-q').value.trim() })));
    const st = el.querySelector('#det-starter');
    if (st) st.addEventListener('click', async () => {
      try { const r = await call('POST', '/detection/rules/starter', { force: false }); VEYRS.toast(t('{n} starter rules installed (deployed, switched off).', { n: r.installed }), 'ok'); rulesPage(el, parts, params); } catch (e) { fail(e); }
    });
    let data;
    try { data = await VEYRS.api('/detection/rules' + VEYRS.qs({ status: f.status, rule_type: f.rule_type, q: f.q })); }
    catch (e) { el.querySelector('#det-rules').innerHTML = empty(t('Rules could not be loaded'), errText(e)); return; }
    const box = el.querySelector('#det-rules');
    box.innerHTML = VEYRS.table([
      { label: t('Rule'), cell: r => `<strong>${esc(r.name)}</strong><div class="small muted mono">${esc(r.key)}</div>`, data: true },
      { label: t('Type'), cell: r => esc(TYPE_LABEL[r.rule_type] || r.rule_type) },
      { label: t('Status'), cell: r => pill(RULE_STATUS, r.status) + (r.auto_disabled_at ? ` <span class="pill st-failed">${esc(t('Auto-disabled'))}</span>` : '') },
      { label: t('Running'), cell: r => r.enabled ? `<span class="pill st-ok">${esc(t('On'))}</span>` : `<span class="pill st-neutral">${esc(t('Off'))}</span>` },
      { label: t('Severity'), cell: r => VEYRS.sevPill(r.severity) + (r.rba_only ? ` <span class="pill st-neutral">${esc(t('Risk only'))}</span>` : '') },
      { label: t('ATT&CK'), cell: r => techChips(r.technique_ids) || '—', data: true },
      { label: t('Versions'), cell: r => esc(t('v{c} · live v{d}', { c: r.current_version, d: r.deployed_version || '—' })) },
      { label: t('Hits'), num: true, cell: r => fmtNum(r.hits_total) },
      { label: t('Last run'), cell: r => fmtDate(r.last_run_at) },
    ], data.items || [], { onRow: true, emptyTitle: t('No rules'), emptyHint: t('Create a rule, import Sigma or install the starter rules.') });
    box.addEventListener('click', e => {
      const tr = e.target.closest('tr.clickable');
      if (tr && tr.dataset.id) VEYRS.navigate('#/detection-rule/' + enc(tr.dataset.id));
    });
  }

  /* ══ Rule editor ════════════════════════════════════════════════════ */

  const DEF_TEMPLATES = {
    statistical: { query: 'http.response.status_code>=500', entity_field: 'destination.ip', metric: 'count',
      bucket_seconds: 3600, baseline_buckets: 168, k: 4, min_value: 50, min_history_buckets: 24 },
    sequence: { by: ['user.name'], window_seconds: 1800, steps: [
      { name: 'failed logons', query: 'event.dataset=windows.security winlog.event_id=4625', min_count: 5 },
      { name: 'successful logon', query: 'event.dataset=windows.security winlog.event_id=4624', min_count: 1 }] },
    correlation: { min_distinct_rules: 3, window_seconds: 86400, entity_types: ['user', 'host', 'ip'], rule_keys: [] },
  };

  function ruleForm(r, type) {
    const d = r.definition || {};
    const th = d.threshold || {};
    const ctx = (d.context_conditions || [])[0] || {};
    const ctxVal = ctx.type === 'asset_kev_finding' ? 'kev' : ctx.type === 'asset_open_finding' ? 'open-' + (ctx.min_severity || 'high') : '';
    const ents = (r.entity_mapping || []).map(m => `${m.type} ${m.field}`).join('\n');
    const logic = type === 'vql' ? `
        <div class="field"><label class="lbl" for="det-q">${esc(t('VQL query'))}</label>
          <textarea id="det-q" name="query" class="mono" rows="4" spellcheck="false" placeholder="event.dataset=windows.security winlog.event_id=4625">${esc(d.query || '')}</textarea>
          <span class="small muted">${esc(t('A search and optional pipes (where, eval...). The rule sets the time window itself.'))}</span></div>
        <div class="form-grid">
          <div class="field"><label class="lbl" for="det-gb">${esc(t('Group by'))}</label><input id="det-gb" name="group_by" class="mono" value="${esc((d.group_by || []).join(', '))}" placeholder="user.name"></div>
          <div class="field"><label class="lbl" for="det-tf">${esc(t('Threshold'))}</label><select id="det-tf" name="th_func">
            ${['', 'count', 'dc', 'sum', 'avg', 'min', 'max'].map(x => `<option value="${x}"${x === (th.func || '') ? ' selected' : ''}>${esc(x ? x : t('None: every match'))}</option>`).join('')}</select></div>
          <div class="field"><label class="lbl" for="det-tfield">${esc(t('Of field'))}</label><input id="det-tfield" name="th_field" class="mono" value="${esc(th.field || '')}"></div>
          <div class="field"><label class="lbl" for="det-top">${esc(t('Operator'))}</label><select id="det-top" name="th_op">
            ${['>=', '>', '<=', '<', '=', '!='].map(x => `<option${x === (th.op || '>=') ? ' selected' : ''}>${esc(x)}</option>`).join('')}</select></div>
          <div class="field"><label class="lbl" for="det-tv">${esc(t('Value'))}</label><input id="det-tv" name="th_value" type="number" step="any" value="${esc(th.value ?? '')}"></div>
          <div class="field"><label class="lbl" for="det-ctx">${esc(t('Only when the asset has'))}</label><select id="det-ctx" name="context">
            ${[['', t('No condition')], ['kev', t('an open KEV finding')], ['open-high', t('an open high or critical finding')], ['open-critical', t('an open critical finding')]].map(([v, l]) =>
              `<option value="${v}"${v === ctxVal ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></div>
        </div>`
      : type === 'sigma' ? `
        <div class="field"><label class="lbl" for="det-yaml">${esc(t('Sigma rule (YAML)'))}</label>
          <textarea id="det-yaml" name="yaml" class="mono" rows="16" spellcheck="false">${esc(d.yaml || '')}</textarea></div>
        ${d.compiled ? `<p class="small muted">${esc(t('Compiled to'))}:</p><pre class="det-code mono" data-no-i18n>${esc(d.compiled.vql)}</pre>` : ''}`
      : `<div class="field"><label class="lbl" for="det-def">${esc(t('Definition (JSON)'))}</label>
          <textarea id="det-def" name="definition" class="mono" rows="14" spellcheck="false">${esc(JSON.stringify(Object.keys(d).length ? stripDef(d) : DEF_TEMPLATES[type], null, 2))}</textarea></div>`;
    return `
      <div class="form-grid">
        <div class="field span-4"><label class="lbl" for="det-name">${esc(t('Name'))}</label><input id="det-name" name="name" value="${esc(r.name || '')}"${type === 'sigma' ? ` placeholder="${esc(t('Taken from the Sigma title when empty'))}"` : ''}></div>
        <div class="field"><label class="lbl" for="det-sev">${esc(t('Severity'))}</label><select id="det-sev" name="severity">
          ${['informational', 'low', 'medium', 'high', 'critical'].map(s => `<option value="${s}"${s === (r.severity || 'medium') ? ' selected' : ''}>${esc(VEYRS.titleCase(s))}</option>`).join('')}</select></div>
        <div class="field"><label class="lbl" for="det-risk">${esc(t('Risk score'))}</label><input id="det-risk" name="risk_score" type="number" min="1" max="1000" value="${esc(r.risk_score ?? '')}"></div>
        <div class="field"><label class="det-check"><input type="checkbox" name="rba_only"${r.rba_only ? ' checked' : ''}> ${esc(t('Risk only (no alert)'))}</label></div>
      </div>
      <div class="field"><label class="lbl" for="det-desc">${esc(t('Description'))}</label><textarea id="det-desc" name="description" rows="2">${esc(r.description || '')}</textarea></div>
      <h3 class="sub-h">${esc(t('Logic'))}</h3>${logic}
      <div class="form-grid">
        <div class="field"><label class="lbl" for="det-int">${esc(t('Run every (s)'))}</label><input id="det-int" name="interval_seconds" type="number" min="60" value="${esc(r.interval_seconds ?? 300)}"></div>
        <div class="field"><label class="lbl" for="det-lb">${esc(t('Window (s)'))}</label><input id="det-lb" name="lookback_seconds" type="number" min="60" value="${esc(r.lookback_seconds ?? 300)}"></div>
        <div class="field"><label class="lbl" for="det-lag">${esc(t('Ingestion lag (s)'))}</label><input id="det-lag" name="lag_seconds" type="number" min="0" value="${esc(r.lag_seconds ?? 60)}"></div>
        <div class="field"><label class="lbl" for="det-dd">${esc(t('Dedupe window (s)'))}</label><input id="det-dd" name="dedupe_window_seconds" type="number" min="0" value="${esc(r.dedupe_window_seconds ?? 3600)}"></div>
      </div>
      <div class="form-grid">
        <div class="field"><label class="lbl" for="det-ent">${esc(t('Entities (one per line: type field)'))}</label>
          <textarea id="det-ent" name="entities" class="mono" rows="3" placeholder="user user.name">${esc(ents)}</textarea></div>
        <div class="field"><label class="lbl" for="det-title">${esc(t('Alert title template'))}</label>
          <input id="det-title" name="title_template" value="${esc(r.title_template || '')}" placeholder="Brute force against {user.name}"></div>
      </div>
      <h3 class="sub-h">${esc(t('Documentation'))}</h3>
      <div class="form-grid">
        <div class="field"><label class="lbl" for="det-tech">${esc(t('ATT&CK techniques'))}</label><input id="det-tech" name="technique_ids" class="mono" value="${esc((r.technique_ids || []).join(', '))}" placeholder="T1110.001"></div>
        <div class="field"><label class="lbl" for="det-tac">${esc(t('Tactics'))}</label><input id="det-tac" name="tactics" value="${esc((r.tactics || []).join(', '))}" placeholder="credential-access"></div>
        <div class="field"><label class="lbl" for="det-deps">${esc(t('Data dependencies'))}</label><input id="det-deps" name="data_dependencies" value="${esc((r.data_dependencies || []).join(', '))}"></div>
      </div>
      <div class="field"><label class="lbl" for="det-logic">${esc(t('How the logic works'))}</label><textarea id="det-logic" name="logic_notes" rows="2">${esc(r.logic_notes || '')}</textarea></div>
      <div class="field"><label class="lbl" for="det-fp">${esc(t('False positives'))}</label><textarea id="det-fp" name="false_positive_notes" rows="2">${esc(r.false_positive_notes || '')}</textarea></div>
      <div class="field"><label class="lbl" for="det-note2">${esc(t('Change note'))}</label><input id="det-note2" name="change_note"></div>`;
  }

  function stripDef(d) {
    const out = Object.assign({}, d);
    delete out.result_kind;
    return out;
  }

  function collect(root) {
    const out = {};
    root.querySelectorAll('[name]').forEach(f => { out[f.name] = f.type === 'checkbox' ? f.checked : f.value; });
    return out;
  }

  function rulePayload(f, type) {
    const num = v => (v === '' || v === undefined || v === null) ? undefined : Number(v);
    const p = { name: (f.name || '').trim() || undefined, description: f.description || '', severity: f.severity,
      risk_score: num(f.risk_score), rba_only: !!f.rba_only, interval_seconds: num(f.interval_seconds),
      lookback_seconds: num(f.lookback_seconds), lag_seconds: num(f.lag_seconds),
      dedupe_window_seconds: num(f.dedupe_window_seconds), title_template: (f.title_template || '').trim() || null,
      technique_ids: splitList(f.technique_ids).map(x => x.toUpperCase()), tactics: splitList(f.tactics),
      data_dependencies: splitList(f.data_dependencies), logic_notes: f.logic_notes || '',
      false_positive_notes: f.false_positive_notes || '', change_note: f.change_note || '' };
    p.entity_mapping = String(f.entities || '').split('\n').map(l => l.trim()).filter(Boolean).map(l => {
      const [etype, field] = l.split(/\s+/);
      return { type: etype, field: field || '' };
    });
    if (type === 'vql') {
      const d = { query: f.query || '', group_by: splitList(f.group_by) };
      if (f.th_func) d.threshold = { func: f.th_func, field: (f.th_field || '').trim() || null, op: f.th_op || '>=', value: Number(f.th_value || 1) };
      if (f.context === 'kev') d.context_conditions = [{ type: 'asset_kev_finding' }];
      else if (f.context && f.context.startsWith('open-')) d.context_conditions = [{ type: 'asset_open_finding', min_severity: f.context.slice(5) }];
      p.definition = d;
    } else if (type === 'sigma') {
      p.definition = { yaml: f.yaml || '' };
    } else {
      try { p.definition = JSON.parse(f.definition || '{}'); } catch (e) { throw new Error(t('The definition is not valid JSON: {why}', { why: e.message })); }
    }
    Object.keys(p).forEach(k => { if (p[k] === undefined) delete p[k]; });
    return p;
  }

  async function newRulePage(el, params) {
    const type = qp(params, 'type') || 'vql';
    el.innerHTML = `
      <nav class="crumbs"><a href="#/detection-rules">${esc(t('Detection rules'))}</a> <span aria-hidden="true">›</span> ${esc(t('New rule'))}</nav>
      <div class="page-head"><div><h1>${esc(t('New rule'))}</h1><p>${esc(t('A new rule starts as a draft, version 1. Test it, submit it for review, and a second person approves it before it can be deployed.'))}</p></div></div>
      <div class="tabs">${Object.entries(TYPE_LABEL).map(([k, v]) => `<button type="button" data-type="${k}" class="${k === type ? 'active' : ''}">${esc(v)}</button>`).join('')}</div>
      <section class="card"><form id="det-new" class="form-stack">${ruleForm({}, type)}
        <div class="form-actions"><button type="submit" class="btn btn-primary">${esc(t('Create draft'))}</button></div></form></section>`;
    el.querySelector('.tabs').addEventListener('click', e => {
      const b = e.target.closest('button[data-type]');
      if (b) VEYRS.navigate('#/detection-rule/new?type=' + enc(b.dataset.type));
    });
    el.querySelector('#det-new').addEventListener('submit', async e => {
      e.preventDefault();
      let payload;
      try { payload = rulePayload(collect(e.target), type); } catch (ex) { return VEYRS.toast(ex.message, 'err'); }
      payload.rule_type = type;
      try { const r = await call('POST', '/detection/rules', payload); VEYRS.toast(t('Draft created.'), 'ok'); VEYRS.navigate('#/detection-rule/' + enc(r.id)); }
      catch (ex) { VEYRS.toast(errText(ex), 'err'); }
    });
  }

  /* ══ Rule detail ════════════════════════════════════════════════════ */

  async function rulePage(el, parts, params) {
    if (parts[0] === 'new') return newRulePage(el, params);
    const id = parts[0];
    const tab = qp(params, 'tab') || 'overview';
    el.innerHTML = loading();
    let r;
    try { r = await VEYRS.api('/detection/rules/' + enc(id)); } catch (e) { el.innerHTML = empty(t('Rule not found'), errText(e)); return; }
    const tabs = [['overview', t('Overview')], ['logic', t('Logic')], ['test', t('Testing')], ['versions', t('Versions')],
      ['performance', t('Performance')], ['hits', t('Hits')]];
    el.innerHTML = `
      <nav class="crumbs"><a href="#/detection-rules">${esc(t('Detection rules'))}</a> <span aria-hidden="true">›</span> <span data-no-i18n>${esc(r.name)}</span></nav>
      <div class="page-head"><div><h1 data-no-i18n>${esc(r.name)}</h1>
        <p>${pill(RULE_STATUS, r.status)} ${r.enabled ? `<span class="pill st-ok">${esc(t('Running'))}</span>` : `<span class="pill st-neutral">${esc(t('Not running'))}</span>`}
          ${VEYRS.sevPill(r.severity)} <span class="muted small mono" data-no-i18n>${esc(r.key)}</span>
          <span class="muted small">${esc(TYPE_LABEL[r.rule_type] || r.rule_type)} · ${esc(t('working copy v{c}, live v{d}', { c: r.current_version, d: r.deployed_version || '—' }))}</span></p>
        ${r.auto_disabled_at ? `<p class="form-error" data-no-i18n>${esc(t('Switched off automatically'))}: ${esc(r.auto_disabled_reason || '')}</p>` : ''}</div>
        <div class="page-actions">${canEngineer() ? (r.actions || []).map(a => `<button type="button" class="btn${a === 'approve' || a === 'deploy' ? ' btn-primary' : ''}${a === 'retire' ? ' btn-danger' : ''}" data-tr="${a}">${esc(ACTION_LABEL[a] || a)}</button>`).join('')
          + (r.deployed_version && r.status !== 'retired' ? `<button type="button" class="btn" data-en="${r.enabled ? 'disable' : 'enable'}">${esc(r.enabled ? t('Switch off') : t('Switch on'))}</button>` : '') : ''}</div></div>
      <div class="tabs">${tabs.map(([k, l]) => `<button type="button" data-tab="${k}" class="${k === tab ? 'active' : ''}">${esc(l)}</button>`).join('')}</div>
      <div id="det-tab">${loading()}</div>`;
    el.querySelector('.tabs').addEventListener('click', e => {
      const b = e.target.closest('button[data-tab]');
      if (b) VEYRS.navigate('#/detection-rule/' + enc(id) + '?tab=' + enc(b.dataset.tab));
    });
    const reload = () => rulePage(el, parts, params);
    el.querySelectorAll('[data-tr]').forEach(b => b.addEventListener('click', async () => {
      const action = b.dataset.tr;
      let note = '';
      if (['reject', 'retire', 'approve', 'deploy'].includes(action)) {
        const res = await ask(ACTION_LABEL[action] || action, `<div class="field"><label class="lbl" for="det-trn">${esc(t('Note'))}</label>
          <textarea id="det-trn" name="note" rows="3"></textarea></div>
          ${action === 'approve' ? `<p class="small muted">${esc(t('You are approving version {v}. You cannot approve a version you wrote.', { v: r.current_version }))}</p>` : ''}`,
          ACTION_LABEL[action] || action);
        if (!res) return;
        note = res.note || '';
      }
      try { await call('POST', '/detection/rules/' + enc(id) + '/transition', { action, note }); VEYRS.toast(t('Done.'), 'ok'); reload(); }
      catch (e) { fail(e); }
    }));
    el.querySelectorAll('[data-en]').forEach(b => b.addEventListener('click', async () => {
      try { await call('POST', '/detection/rules/' + enc(id) + '/' + b.dataset.en); reload(); } catch (e) { fail(e); }
    }));
    const body = el.querySelector('#det-tab');
    const fn = { overview: ruleOverview, logic: ruleLogic, test: ruleTest, versions: ruleVersions,
      performance: rulePerf, hits: ruleHits }[tab] || ruleOverview;
    try { await fn(body, r, reload); } catch (e) { body.innerHTML = empty(t('Could not load this tab'), errText(e)); }
  }

  async function ruleOverview(body, r) {
    const hist = await VEYRS.api('/detection/rules/' + enc(r.id) + '/history').catch(() => ({ items: [] }));
    body.innerHTML = `<div class="grid2">
      <section class="card"><h2>${esc(t('What it detects'))}</h2>
        <p class="measure" data-no-i18n>${esc(r.description || '—')}</p>
        <dl class="det-kv">
          <dt>${esc(t('ATT&CK'))}</dt><dd>${techChips(r.technique_ids) || '—'}</dd>
          <dt>${esc(t('Tactics'))}</dt><dd data-no-i18n>${esc((r.tactics || []).join(', ') || '—')}</dd>
          <dt>${esc(t('Data it needs'))}</dt><dd data-no-i18n>${esc((r.data_dependencies || []).join(', ') || '—')}</dd>
          <dt>${esc(t('Risk score'))}</dt><dd>${esc(r.risk_score)}${r.rba_only ? ' · ' + esc(t('risk only, never alerts')) : ''}</dd>
          <dt>${esc(t('Entities'))}</dt><dd data-no-i18n>${esc((r.entity_mapping || []).map(m => m.type + ' ← ' + m.field).join(', ') || '—')}</dd>
          <dt>${esc(t('Schedule'))}</dt><dd>${esc(t('every {i} s over {w} s, {l} s behind ingestion', { i: r.interval_seconds, w: r.lookback_seconds, l: r.lag_seconds }))}</dd>
        </dl>
        ${r.logic_notes ? `<h3 class="sub-h">${esc(t('How the logic works'))}</h3><p class="pre-wrap" data-no-i18n>${esc(r.logic_notes)}</p>` : ''}
        ${r.false_positive_notes ? `<h3 class="sub-h">${esc(t('False positives'))}</h3><p class="pre-wrap" data-no-i18n>${esc(r.false_positive_notes)}</p>` : ''}
      </section>
      <section class="card"><h2>${esc(t('Lifecycle'))}</h2>
        <dl class="det-kv">
          <dt>${esc(t('Author'))}</dt><dd data-no-i18n>${esc(r.author_label || '—')}</dd>
          <dt>${esc(t('Approved by'))}</dt><dd data-no-i18n>${esc(r.approved_by_label || '—')} ${r.approved_at ? fmtDate(r.approved_at) : ''}</dd>
          <dt>${esc(t('Deployed'))}</dt><dd>${fmtDate(r.deployed_at)}</dd>
          <dt>${esc(t('Last tested version'))}</dt><dd>${esc(r.tested_version || '—')}</dd>
          <dt>${esc(t('Watermark'))}</dt><dd>${fmtDate(r.watermark)}</dd>
          <dt>${esc(t('Next run'))}</dt><dd>${fmtDate(r.next_run_at)}</dd>
          <dt>${esc(t('Last run'))}</dt><dd>${fmtDate(r.last_run_at)} ${r.last_status ? pill({ ok: 'st-ok', error: 'st-failed', timeout: 'st-failed' }, r.last_status) : ''}</dd>
        </dl>
        ${r.last_error ? `<p class="form-error small" data-no-i18n>${esc(r.last_error)}</p>` : ''}
        <h3 class="sub-h">${esc(t('History'))}</h3>
        <ul class="det-timeline">${(hist.items || []).slice(0, 30).map(h => `<li><span class="muted small">${fmtDate(h.created_at)}</span>
          <strong>${esc(ACTION_LABEL[h.action] || VEYRS.titleCase(h.action))}</strong>${h.to_status ? ' → ' + esc(VEYRS.titleCase(h.to_status)) : ''}
          ${h.version ? `<span class="muted small">v${esc(h.version)}</span>` : ''} <span class="muted small" data-no-i18n>${esc(h.actor_label || '')}</span>
          ${h.note ? `<div class="small pre-wrap" data-no-i18n>${esc(h.note)}</div>` : ''}</li>`).join('')}</ul>
      </section></div>`;
  }

  async function ruleLogic(body, r, reload) {
    const editable = canEngineer() && ['draft', 'testing', 'tuning', 'review', 'approved'].includes(r.status);
    body.innerHTML = `<section class="card">
      ${editable ? '' : `<p class="small muted">${esc(r.status === 'deployed' || r.status === 'monitoring'
        ? t('This rule is live: start tuning to edit it. The deployed version keeps running until a new one is approved and deployed.')
        : t('This rule cannot be edited in its current state.'))}</p>`}
      ${['review', 'approved'].includes(r.status) && editable ? `<p class="small muted">${esc(t('Saving sends the rule back to draft: what was reviewed would no longer be what gets deployed.'))}</p>` : ''}
      <form id="det-edit" class="form-stack">${ruleForm(r, r.rule_type)}
        ${editable ? `<div class="form-actions"><button type="submit" class="btn btn-primary">${esc(t('Save as a new version'))}</button></div>` : ''}</form></section>`;
    if (!editable) body.querySelectorAll('input,select,textarea').forEach(i => { i.disabled = true; });
    body.querySelector('#det-edit').addEventListener('submit', async e => {
      e.preventDefault();
      let payload;
      try { payload = rulePayload(collect(e.target), r.rule_type); } catch (ex) { return VEYRS.toast(ex.message, 'err'); }
      try { const out = await call('PATCH', '/detection/rules/' + enc(r.id), payload);
        VEYRS.toast(out.current_version !== r.current_version ? t('Saved as version {v}.', { v: out.current_version }) : t('Nothing changed.'), 'ok'); reload(); }
      catch (ex) { VEYRS.toast(errText(ex), 'err'); }
    });
  }

  function hitsTable(hits) {
    if (!hits || !hits.length) return empty(t('No hits'), t('The rule matched nothing in this test.'));
    return `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Group'))}</th><th scope="col">${esc(t('Entities'))}</th>
      <th scope="col" class="num">${esc(t('Value'))}</th><th scope="col" class="num">${esc(t('Events'))}</th><th scope="col">${esc(t('First'))}</th>
      <th scope="col">${esc(t('Last'))}</th><th scope="col">${esc(t('Context'))}</th></tr></thead><tbody>${hits.map(h => `<tr>
      <td data-no-i18n>${kvList(h.group_values)}</td><td>${entityChips(h.entities)}</td><td class="num">${esc(h.value)}</td>
      <td class="num">${fmtNum(h.event_count)}</td><td>${fmtDate(h.first_ts)}</td><td>${fmtDate(h.last_ts)}</td>
      <td class="small" data-no-i18n>${(h.context && h.context.sample_events ? h.context.sample_events : []).map(s =>
        `<div class="mono">${esc(s.dataset)} ${esc(trunc(s.message || '', 80))}</div>`).join('')}
        ${h.context && h.context.assets ? h.context.assets.map(a => `<div>${esc(a.asset_name)}: ${esc(t('{n} KEV', { n: a.kev_findings }))}</div>`).join('') : ''}
        ${h.context && h.context.z !== undefined ? `<div>z=${esc(h.context.z)} ${esc(t('median'))} ${esc(h.context.median)}</div>` : ''}</td></tr>`).join('')}</tbody></table></div>`;
  }

  function testResult(rec) {
    const res = rec.result || {};
    return `<div class="mt-3">
      <p>${rec.ok ? `<span class="pill st-ok">${esc(t('Passed'))}</span>` : `<span class="pill st-failed">${esc(t('Error'))}</span>`}
        <span class="small">${esc(t('{h} hits · {r} rows read · {ms} ms', { h: rec.hit_count, r: fmtNum(rec.rows_scanned), ms: rec.runtime_ms }))}
        ${rec.sample_count ? ' · ' + esc(t('{n} sample events', { n: rec.sample_count })) : ''}${res.parse_errors ? ' · ' + esc(t('{n} did not parse', { n: res.parse_errors })) : ''}</span></p>
      ${rec.error ? `<p class="form-error" data-no-i18n>${esc(rec.error)}</p>` : ''}
      ${(res.warnings || []).map(w => `<p class="small explainer-warn" data-no-i18n>${esc(w)}</p>`).join('')}
      ${rec.ok ? hitsTable(res.hits) : ''}
      ${(res.queries || []).length ? `<details class="mt-2"><summary class="small">${esc(t('Queries run'))}</summary>
        ${res.queries.map(q => `<pre class="det-code mono" data-no-i18n>${esc(q.vql)}\n# ${esc(q.earliest)} → ${esc(q.latest)}</pre>`).join('')}</details>` : ''}
    </div>`;
  }

  async function ruleTest(body, r, reload) {
    const tests = await VEYRS.api('/detection/rules/' + enc(r.id) + '/tests').catch(() => ({ items: [] }));
    body.innerHTML = `<section class="card"><h2>${esc(t('Test version {v}', { v: r.current_version }))}</h2>
      <p class="small muted">${esc(t('A dry run: hit counts and sample events, nothing is stored and nothing alerts. A test without error is needed before review.'))}</p>
      <div class="seg" role="radiogroup">
        <label><input type="radio" name="det-mode" value="historical" checked> ${esc(t('Historical range'))}</label>
        <label><input type="radio" name="det-mode" value="samples"> ${esc(t('Pasted sample events'))}</label></div>
      <div id="det-m-hist" class="form-grid mt-2">
        <div class="field"><label class="lbl" for="det-e">${esc(t('From'))}</label><input id="det-e" value="-24h" class="mono"></div>
        <div class="field"><label class="lbl" for="det-l">${esc(t('To'))}</label><input id="det-l" value="now" class="mono"></div></div>
      <div id="det-m-samp" class="mt-2" hidden>
        <div class="field"><label class="lbl" for="det-s">${esc(t('Events (a JSON array, or one per line)'))}</label>
          <textarea id="det-s" class="mono" rows="8" spellcheck="false"></textarea></div>
        <div class="field"><label class="lbl" for="det-k">${esc(t('Parse as'))}</label><select id="det-k">
          ${['auto', 'windows', 'suricata', 'fortinet', 'zeek', 'cef', 'syslog', 'wazuh', 'json'].map(k => `<option>${esc(k)}</option>`).join('')}</select></div></div>
      <div class="form-actions"><button type="button" class="btn btn-primary" id="det-run"${canEngineer() ? '' : ' disabled'}>${esc(t('Run the test'))}</button></div>
      <div id="det-out" aria-live="polite"></div></section>
      <section class="card mt-3"><h2>${esc(t('Earlier tests'))}</h2>
      ${(tests.items || []).length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('When'))}</th><th scope="col">${esc(t('Version'))}</th>
        <th scope="col">${esc(t('Mode'))}</th><th scope="col">${esc(t('Result'))}</th><th scope="col" class="num">${esc(t('Hits'))}</th><th scope="col" class="num">${esc(t('ms'))}</th><th scope="col">${esc(t('By'))}</th></tr></thead>
        <tbody>${tests.items.map(x => `<tr><td>${fmtDate(x.created_at)}</td><td>v${esc(x.version)}</td><td>${esc(VEYRS.titleCase(x.mode))}</td>
          <td>${x.ok ? `<span class="pill st-ok">${esc(t('Passed'))}</span>` : `<span class="pill st-failed" title="${esc(x.error || '')}">${esc(t('Error'))}</span>`}</td>
          <td class="num">${fmtNum(x.hit_count)}</td><td class="num">${esc(x.runtime_ms)}</td><td data-no-i18n>${esc(x.created_by_label || '')}</td></tr>`).join('')}</tbody></table></div>`
        : `<p class="muted small">${esc(t('Not tested yet.'))}</p>`}</section>`;
    const modeBoxes = () => {
      const m = body.querySelector('input[name="det-mode"]:checked').value;
      body.querySelector('#det-m-hist').hidden = m !== 'historical';
      body.querySelector('#det-m-samp').hidden = m !== 'samples';
    };
    body.querySelectorAll('input[name="det-mode"]').forEach(i => i.addEventListener('change', modeBoxes));
    body.querySelector('#det-run').addEventListener('click', async () => {
      const mode = body.querySelector('input[name="det-mode"]:checked').value;
      const payload = { mode };
      if (mode === 'historical') {
        payload.earliest = body.querySelector('#det-e').value.trim();
        payload.latest = body.querySelector('#det-l').value.trim();
      } else {
        const raw = body.querySelector('#det-s').value.trim();
        let samples;
        try { const v = JSON.parse(raw); samples = Array.isArray(v) ? v : [v]; }
        catch { samples = raw.split('\n').map(l => l.trim()).filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return l; } }); }
        payload.samples = samples;
        payload.kind = body.querySelector('#det-k').value;
      }
      const out = body.querySelector('#det-out');
      out.innerHTML = loading();
      try { const rec = await call('POST', '/detection/rules/' + enc(r.id) + '/test', payload); out.innerHTML = testResult(rec); }
      catch (e) { out.innerHTML = `<p class="form-error" data-no-i18n>${esc(errText(e))}</p>`; }
    });
  }

  async function ruleVersions(body, r) {
    const v = await VEYRS.api('/detection/rules/' + enc(r.id) + '/versions');
    const items = v.items || [];
    const opts = sel => items.map(x => `<option value="${x.version}"${x.version === sel ? ' selected' : ''}>v${esc(x.version)}</option>`).join('');
    body.innerHTML = `<div class="grid2"><section class="card"><h2>${esc(t('Versions'))}</h2>
      <p class="small muted">${esc(t('Versions are immutable: the logic that produced an alert can always be read back exactly.'))}</p>
      <div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Version'))}</th><th scope="col">${esc(t('Note'))}</th>
        <th scope="col">${esc(t('By'))}</th><th scope="col">${esc(t('When'))}</th><th scope="col">${esc(t('State'))}</th></tr></thead>
        <tbody>${items.map(x => `<tr><td>v${esc(x.version)}</td><td data-no-i18n>${esc(x.change_note)}</td><td data-no-i18n>${esc(x.created_by_label || '')}</td>
          <td>${fmtDate(x.created_at)}</td><td>${x.deployed ? `<span class="pill st-ok">${esc(t('Live'))}</span>` : ''}${x.current ? ` <span class="pill st-neutral">${esc(t('Working copy'))}</span>` : ''}</td></tr>`).join('')}</tbody></table></div></section>
      <section class="card"><h2>${esc(t('Compare'))}</h2>
        <div class="row gap-2"><label>${esc(t('From'))} <select id="det-va">${opts(items.length > 1 ? items[1].version : (items[0] || {}).version)}</select></label>
          <label>${esc(t('To'))} <select id="det-vb">${opts((items[0] || {}).version)}</select></label>
          <button type="button" class="btn btn-sm" id="det-vgo">${esc(t('Show the difference'))}</button></div>
        <div id="det-diff" class="mt-2"></div></section></div>`;
    body.querySelector('#det-vgo').addEventListener('click', async () => {
      const a = body.querySelector('#det-va').value, b = body.querySelector('#det-vb').value;
      const box = body.querySelector('#det-diff');
      try {
        const d = await VEYRS.api('/detection/rules/' + enc(r.id) + '/diff' + VEYRS.qs({ a, b }));
        box.innerHTML = `<p class="small">${esc(t('Changed'))}: <span class="mono" data-no-i18n>${esc(d.changed_fields.join(', ') || t('nothing'))}</span></p>
          <pre class="det-code det-diff mono" data-no-i18n>${d.diff.map(line => {
            const cls = line.startsWith('+') && !line.startsWith('+++') ? 'det-add' : line.startsWith('-') && !line.startsWith('---') ? 'det-del' : '';
            return cls ? `<span class="${cls}">${esc(line)}</span>` : esc(line);
          }).join('\n')}</pre>`;
      } catch (e) { fail(e); }
    });
  }

  async function rulePerf(body, r) {
    const runs = await VEYRS.api('/detection/rules/' + enc(r.id) + '/runs?limit=100');
    const items = runs.items || [];
    const ms = items.map(x => x.runtime_ms).reverse();
    body.innerHTML = `<div class="kpis">
      ${VEYRS.kpi({ label: esc(t('Runs')), value: fmtNum(r.runs_total) })}
      ${VEYRS.kpi({ label: esc(t('Average runtime')), value: esc(t('{n} ms', { n: r.avg_runtime_ms })) })}
      ${VEYRS.kpi({ label: esc(t('Errors')), value: fmtNum(r.errors_total), tone: r.errors_total ? 'warn' : '' })}
      ${VEYRS.kpi({ label: esc(t('Consecutive timeouts')), value: fmtNum(r.consecutive_timeouts), tone: r.consecutive_timeouts ? 'crit' : '' })}
      ${VEYRS.kpi({ label: esc(t('Hits')), value: fmtNum(r.hits_total) })}</div>
      ${ms.length > 1 && typeof VEYRS.sparkline === 'function' ? `<section class="card"><h2>${esc(t('Runtime, last runs'))}</h2>${VEYRS.sparkline(ms)}</section>` : ''}
      <section class="card mt-3">${items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Started'))}</th><th scope="col">${esc(t('Status'))}</th>
        <th scope="col">${esc(t('Window'))}</th><th scope="col" class="num">${esc(t('ms'))}</th><th scope="col" class="num">${esc(t('Rows read'))}</th>
        <th scope="col" class="num">${esc(t('Hits'))}</th><th scope="col" class="num">${esc(t('Alerts'))}</th><th scope="col" class="num">${esc(t('Silenced'))}</th><th scope="col">${esc(t('Note'))}</th></tr></thead>
        <tbody>${items.map(x => `<tr><td>${fmtDate(x.started_at)}</td><td>${pill({ ok: 'st-ok', skipped: 'st-neutral', error: 'st-failed', timeout: 'st-failed' }, x.status)}${x.truncated ? ` <span class="pill st-warn">${esc(t('Truncated'))}</span>` : ''}</td>
          <td class="small">${fmtDate(x.window_start)} → ${fmtDate(x.window_end)}</td><td class="num">${esc(x.runtime_ms)}</td><td class="num">${fmtNum(x.rows_scanned)}</td>
          <td class="num">${fmtNum(x.hits)}</td><td class="num">${fmtNum(x.alerts)}</td><td class="num">${fmtNum(x.suppressed)}</td><td class="small" data-no-i18n>${esc(trunc(x.error || '', 120))}</td></tr>`).join('')}</tbody></table></div>`
        : empty(t('No runs yet'), t('A deployed and switched-on rule runs at its interval.'))}</section>`;
  }

  async function ruleHits(body, r) {
    const h = await VEYRS.api('/detection/rules/' + enc(r.id) + '/hits');
    const items = h.items || [];
    body.innerHTML = items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('When'))}</th><th scope="col">${esc(t('Entities'))}</th>
      <th scope="col" class="num">${esc(t('Value'))}</th><th scope="col" class="num">${esc(t('Events'))}</th><th scope="col">${esc(t('Outcome'))}</th></tr></thead>
      <tbody>${items.map(x => `<tr><td>${fmtDate(x.created_at)}</td><td>${entityChips(x.entities)}</td><td class="num">${esc(x.value)}</td><td class="num">${fmtNum(x.event_count)}</td>
        <td>${x.suppressed_by ? `<span class="pill st-neutral" data-no-i18n>${esc(x.suppressed_by.split(':')[0])}</span>`
          : x.alert_id ? `<a href="#/detection-alert/${enc(x.alert_id)}">${esc(t('Alert'))}</a>` : `<span class="muted small">${esc(t('risk only'))}</span>`}
          ${x.updates ? ` <span class="muted small">${esc(t('updated {n}×', { n: x.updates }))}</span>` : ''}</td></tr>`).join('')}</tbody></table></div>`
      : empty(t('No hits yet'), '');
    if (canEngineer()) {
      body.insertAdjacentHTML('beforeend', `<div class="form-actions mt-2"><a class="btn btn-sm" href="#/detection-tuning?rule=${enc(r.id)}">${esc(t('Add an exception for this rule'))}</a></div>`);
    }
  }

  /* ══ Sigma import ═══════════════════════════════════════════════════ */

  async function sigmaPage(el) {
    el.innerHTML = `
      <nav class="crumbs"><a href="#/detection-rules">${esc(t('Detection rules'))}</a> <span aria-hidden="true">›</span> ${esc(t('Import Sigma'))}</nav>
      <div class="page-head"><div><h1>${esc(t('Import Sigma rules'))}</h1>
        <p>${esc(t('Paste one or more Sigma rules (separated by ---). VEYRS compiles them with its own compiler to VQL over the normalized events; anything it cannot translate faithfully is refused with the reason.'))}</p></div></div>
      <section class="card"><div class="field"><label class="lbl" for="det-sy">${esc(t('Sigma YAML'))}</label>
        <textarea id="det-sy" class="mono" rows="18" spellcheck="false"></textarea></div>
        <div class="form-actions"><button type="button" class="btn" id="det-sc">${esc(t('Compile (preview)'))}</button>
          ${canEngineer() ? `<button type="button" class="btn btn-primary" id="det-si">${esc(t('Import as drafts'))}</button>` : ''}</div>
        <div id="det-sout" aria-live="polite"></div></section>
      <section class="card mt-3"><h2>${esc(t('Supported logsources and fields'))}</h2><div id="det-ls">${loading()}</div></section>`;
    const out = el.querySelector('#det-sout');
    const text = () => el.querySelector('#det-sy').value;
    el.querySelector('#det-sc').addEventListener('click', async () => {
      try {
        const r = await call('POST', '/detection/sigma/compile', { yaml: text() });
        out.innerHTML = r.rules.map(x => `<div class="mt-3"><h3 class="sub-h" data-no-i18n>${esc(x.title)} ${VEYRS.sevPill(x.severity)}</h3>
          <p class="small">${techChips(x.technique_ids)} <span class="muted" data-no-i18n>${esc((x.tactics || []).join(', '))}</span></p>
          <pre class="det-code mono" data-no-i18n>${esc(x.compiled.vql)}</pre>
          ${x.compiled.threshold ? `<p class="small" data-no-i18n>${esc(t('Threshold'))}: ${esc(JSON.stringify(x.compiled.threshold))} ${esc(t('by'))} ${esc((x.compiled.group_by || []).join(', '))}</p>` : ''}
          ${(x.compiled.warnings || []).map(w => `<p class="small explainer-warn" data-no-i18n>${esc(w)}</p>`).join('')}
          <p class="small muted">${esc(t('Field mapping'))}: <span class="mono" data-no-i18n>${esc(Object.entries(x.compiled.mapping || {}).map(([k, v]) => k + ' → ' + v.join(' | ')).join('; '))}</span></p></div>`).join('');
      } catch (e) { out.innerHTML = `<p class="form-error" data-no-i18n>${esc(errText(e))}</p>`; }
    });
    const imp = el.querySelector('#det-si');
    if (imp) imp.addEventListener('click', async () => {
      try {
        const r = await call('POST', '/detection/sigma/import', { yaml: text() });
        VEYRS.toast(t('{n} drafts created.', { n: r.items.length }), 'ok');
        VEYRS.navigate(r.items.length === 1 ? '#/detection-rule/' + enc(r.items[0].id) : '#/detection-rules?status=draft');
      } catch (e) { out.innerHTML = `<p class="form-error" data-no-i18n>${esc(errText(e))}</p>`; }
    });
    VEYRS.api('/detection/sigma/logsources').then(ls => {
      el.querySelector('#det-ls').innerHTML = `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Logsource'))}</th><th scope="col">${esc(t('Selects'))}</th><th scope="col">${esc(t('Mapped fields'))}</th></tr></thead>
        <tbody>${ls.items.map(x => `<tr><td class="mono" data-no-i18n>${esc(['product', 'category', 'service'].filter(k => x[k]).map(k => k + ':' + x[k]).join(' '))}</td>
          <td class="mono small" data-no-i18n>${esc(x.search)}</td><td class="small" data-no-i18n>${esc(x.fields.join(', '))}${x.raw_fallback ? ' ' + esc(t('(+ any raw {ns} field)', { ns: x.raw_fallback })) : ''}</td></tr>`).join('')}</tbody></table></div>
        <p class="small muted">${esc(t('Modifiers'))}: <span class="mono" data-no-i18n>${esc(ls.modifiers.join(', '))}</span></p>
        <p class="small muted">${esc(t('Refused'))}: <span data-no-i18n>${esc(Object.entries(ls.unsupported).map(([k, v]) => k + ' (' + v + ')').join('; '))}</span>, ${esc(t('correlation meta-rules, rule collections'))}</p>`;
    }).catch(() => {});
  }

  /* ══ ATT&CK coverage ════════════════════════════════════════════════ */

  async function coveragePage(el, parts, params) {
    const all = qp(params, 'all') === '1';
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('ATT&CK coverage'))}</h1>
        <p>${esc(t('Which MITRE ATT&CK techniques the live rules cover. A sub-technique rule also counts for its parent technique.'))}</p></div>
        <div class="page-actions"><label class="det-check"><input type="checkbox" id="det-cov-all"${all ? ' checked' : ''}> ${esc(t('Include rules that are switched off'))}</label></div></div>
      <div id="det-cov">${loading()}</div>`;
    el.querySelector('#det-cov-all').addEventListener('change', e => VEYRS.navigate('#/detection-coverage' + (e.target.checked ? '?all=1' : '')));
    let c;
    try { c = await VEYRS.api('/detection/attack/coverage' + (all ? '?include_disabled=true' : '')); }
    catch (e) { el.querySelector('#det-cov').innerHTML = empty(t('Coverage could not be loaded'), errText(e)); return; }
    const level = n => (n >= 3 ? 'det-cov-3' : n === 2 ? 'det-cov-2' : n === 1 ? 'det-cov-1' : 'det-cov-0');
    const box = el.querySelector('#det-cov');
    box.innerHTML = `<div class="kpis">${VEYRS.kpi({ label: esc(t('Techniques covered')), value: esc(t('{c} of {n}', { c: c.summary.covered, n: c.summary.techniques })),
        hint: esc(t('{p}%', { p: c.summary.percent })) })}</div>
      <div class="det-legend small"><span class="det-cell det-cov-0">0</span> <span class="det-cell det-cov-1">1</span>
        <span class="det-cell det-cov-2">2</span> <span class="det-cell det-cov-3">3+</span> ${esc(t('rules'))}</div>
      <div class="det-matrix" role="table" aria-label="${esc(t('ATT&CK coverage matrix'))}">${c.tactics.map(tac => `
        <div class="det-col" role="rowgroup"><div class="det-col-head" role="columnheader" data-no-i18n><strong>${esc(tac.name)}</strong>
          <span class="small muted">${esc(t('{c}/{n}', { c: tac.covered, n: tac.total }))}</span></div>
          ${tac.techniques.map(tq => `<button type="button" class="det-cell ${level(tq.rules)}" data-tech="${esc(tq.id)}" data-tac="${esc(tac.shortname)}"
            title="${esc(tq.id + ' ' + tq.name + ' — ' + t('{n} rules', { n: tq.rules }))}" data-no-i18n><span class="mono">${esc(tq.id)}</span> ${esc(trunc(tq.name, 34))}</button>`).join('')}
        </div>`).join('')}</div>
      <div id="det-cov-detail" class="mt-3" aria-live="polite"></div>
      <p class="small muted mt-3" data-no-i18n>${esc(c.attribution)} ${c.version ? '(v' + esc(c.version) + ')' : ''}</p>`;
    box.addEventListener('click', e => {
      const b = e.target.closest('button[data-tech]');
      if (!b) return;
      const tac = c.tactics.find(x => x.shortname === b.dataset.tac);
      const tq = tac && tac.techniques.find(x => x.id === b.dataset.tech);
      if (!tq) return;
      box.querySelector('#det-cov-detail').innerHTML = `<section class="card"><h2 data-no-i18n>${esc(tq.id)} ${esc(tq.name)}</h2>
        ${tq.rule_list.length ? `<ul class="det-list">${tq.rule_list.map(rr => `<li><a href="#/detection-rule/${enc(rr.id)}" data-no-i18n>${esc(rr.name)}</a>
          <span class="mono small" data-no-i18n>${esc(rr.via)}</span>${rr.live ? '' : ` <span class="pill st-neutral">${esc(t('Off'))}</span>`}</li>`).join('')}</ul>`
          : `<p class="muted">${esc(t('No rule covers this technique.'))}</p>`}
        ${tq.subtechniques.length ? `<p class="small">${esc(t('Sub-techniques'))}: ${tq.subtechniques.map(s => `<span class="det-cell ${level(s.rules)}" data-no-i18n>${esc(s.id)} ${esc(s.name)}</span>`).join(' ')}</p>` : ''}</section>`;
    });
  }

  /* ══ Performance overview ═══════════════════════════════════════════ */

  async function performancePage(el) {
    el.innerHTML = `<nav class="crumbs"><a href="#/detection-rules">${esc(t('Detection rules'))}</a> <span aria-hidden="true">›</span> ${esc(t('Performance'))}</nav>
      <div class="page-head"><div><h1>${esc(t('Rule performance'))}</h1>
        <p>${esc(t('Runtime, rows read, hits and errors of the live rules over the last 24 hours. A rule that keeps timing out is switched off automatically and raises an alert.'))}</p></div></div>
      <div id="det-perf">${loading()}</div>`;
    let p;
    try { p = await VEYRS.api('/detection/performance'); } catch (e) { el.querySelector('#det-perf').innerHTML = empty(t('Could not load'), errText(e)); return; }
    const tot = p.totals || {};
    el.querySelector('#det-perf').innerHTML = `<div class="kpis">
      ${VEYRS.kpi({ label: esc(t('Live rules')), value: fmtNum(tot.rules_live) })}
      ${VEYRS.kpi({ label: esc(t('Auto-disabled')), value: fmtNum(tot.auto_disabled), tone: tot.auto_disabled ? 'crit' : '' })}
      ${VEYRS.kpi({ label: esc(t('Runs')), value: fmtNum(tot.runs) })}
      ${VEYRS.kpi({ label: esc(t('Errors')), value: fmtNum(tot.errors), tone: tot.errors ? 'warn' : '' })}
      ${VEYRS.kpi({ label: esc(t('Hits')), value: fmtNum(tot.hits) })}</div>
      ${VEYRS.table([
        { label: t('Rule'), cell: x => `<strong>${esc(x.name)}</strong>${x.auto_disabled_at ? ` <span class="pill st-failed">${esc(t('Auto-disabled'))}</span>` : ''}`, data: true },
        { label: t('Runs'), num: true, cell: x => fmtNum(x.window_runs) },
        { label: t('Average ms'), num: true, cell: x => esc(x.window_avg_ms) },
        { label: t('Max ms'), num: true, cell: x => esc(x.window_max_ms) },
        { label: t('Rows read'), num: true, cell: x => fmtNum(x.window_rows) },
        { label: t('Hits'), num: true, cell: x => fmtNum(x.window_hits) },
        { label: t('Alerts'), num: true, cell: x => fmtNum(x.window_alerts) },
        { label: t('Errors'), num: true, cell: x => fmtNum(x.window_errors) },
        { label: t('Timeouts in a row'), num: true, cell: x => fmtNum(x.consecutive_timeouts) },
      ], p.items || [], { onRow: true, emptyTitle: t('No live rules'), emptyHint: t('Switch on a deployed rule to see it here.') })}`;
    el.querySelector('#det-perf').addEventListener('click', e => {
      const tr = e.target.closest('tr.clickable');
      if (tr && tr.dataset.id) VEYRS.navigate('#/detection-rule/' + enc(tr.dataset.id) + '?tab=performance');
    });
  }

  /* ══ Suppressions and exceptions ════════════════════════════════════ */

  const condText = cs => (cs || []).map(c => `${c.field} ${c.op} ${Array.isArray(c.value) ? c.value.join('|') : c.value}`).join(' AND ');
  function parseConds(text) {
    return String(text || '').split('\n').map(l => l.trim()).filter(Boolean).map(l => {
      const m = l.match(/^(\S+)\s+(equals|not_equals|contains|prefix|suffix|cidr|in)\s+(.+)$/);
      if (!m) throw new Error(t('Write each condition as: field op value (for example host.name equals scanner01)'));
      return { field: m[1], op: m[2], value: m[2] === 'in' ? m[3].split('|').map(x => x.trim()) : m[3].trim() };
    });
  }
  const toIso = v => (v ? new Date(v).toISOString() : null);

  async function tuningPage(el, parts, params) {
    const ruleFilter = qp(params, 'rule') || '';
    const tab = qp(params, 'tab') || (ruleFilter ? 'exceptions' : 'suppressions');
    el.innerHTML = `<nav class="crumbs"><a href="#/detection-rules">${esc(t('Detection rules'))}</a> <span aria-hidden="true">›</span> ${esc(t('Suppressions and exceptions'))}</nav>
      <div class="page-head"><div><h1>${esc(t('Suppressions and exceptions'))}</h1>
        <p>${esc(t('A suppression silences alerts for a while (risk still adds up). An exception says a match is not a detection at all (no alert, no risk); it always has a reason and an expiry.'))}</p></div>
        <div class="page-actions">${canEngineer() ? `<button type="button" class="btn btn-primary" id="det-add">${esc(tab === 'exceptions' ? t('Add exception') : t('Add suppression'))}</button>` : ''}</div></div>
      <div class="tabs"><button type="button" data-tab="suppressions" class="${tab === 'suppressions' ? 'active' : ''}">${esc(t('Suppressions'))}</button>
        <button type="button" data-tab="exceptions" class="${tab === 'exceptions' ? 'active' : ''}">${esc(t('Exceptions'))}</button></div>
      <div id="det-tune">${loading()}</div>`;
    el.querySelector('.tabs').addEventListener('click', e => {
      const b = e.target.closest('button[data-tab]');
      if (b) VEYRS.navigate('#/detection-tuning' + VEYRS.qs({ tab: b.dataset.tab, rule: ruleFilter }));
    });
    const rules = (await VEYRS.api('/detection/rules?limit=1000').catch(() => ({ items: [] }))).items || [];
    const ruleName = id => (rules.find(r => r.id === id) || {}).name || t('All rules');
    const ruleSelect = sel => `<select name="rule_id" id="det-tr"><option value="">${esc(t('All rules'))}</option>${rules.map(r =>
      `<option value="${esc(r.id)}"${r.id === sel ? ' selected' : ''}>${esc(r.name)}</option>`).join('')}</select>`;
    const box = el.querySelector('#det-tune');
    const reload = () => tuningPage(el, parts, params);
    if (tab === 'suppressions') {
      const s = await VEYRS.api('/detection/suppressions');
      box.innerHTML = (s.items || []).length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Name'))}</th><th scope="col">${esc(t('Rule'))}</th>
        <th scope="col">${esc(t('Conditions'))}</th><th scope="col">${esc(t('Window'))}</th><th scope="col">${esc(t('State'))}</th><th scope="col" class="num">${esc(t('Silenced'))}</th>
        ${canEngineer() ? `<th scope="col"><span class="sr-only">${esc(t('Actions'))}</span></th>` : ''}</tr></thead><tbody>${s.items.map(x => `<tr>
        <td><strong data-no-i18n>${esc(x.name)}</strong><div class="small muted" data-no-i18n>${esc(x.reason)}</div></td><td data-no-i18n>${esc(ruleName(x.rule_id))}</td>
        <td class="mono small" data-no-i18n>${esc(condText(x.conditions))}</td><td class="small">${fmtDate(x.starts_at)} → ${fmtDate(x.ends_at)}</td>
        <td>${x.active ? `<span class="pill st-warn">${esc(t('Active'))}</span>` : `<span class="pill st-neutral">${esc(t('Inactive'))}</span>`}</td>
        <td class="num">${fmtNum(x.hit_count)}</td>
        ${canEngineer() ? `<td class="nowrap"><button type="button" class="btn btn-sm" data-toggle="${esc(x.id)}" data-on="${x.enabled ? '1' : ''}">${esc(x.enabled ? t('Disable') : t('Enable'))}</button>
          <button type="button" class="btn btn-sm btn-danger" data-del="${esc(x.id)}">${esc(t('Delete'))}</button></td>` : ''}</tr>`).join('')}</tbody></table></div>`
        : empty(t('No suppressions'), '');
      box.addEventListener('click', async e => {
        const tg = e.target.closest('button[data-toggle]'), dl = e.target.closest('button[data-del]');
        try {
          if (tg) { await call('PATCH', '/detection/suppressions/' + enc(tg.dataset.toggle), { enabled: !tg.dataset.on }); reload(); }
          if (dl && await confirmDo(t('Delete suppression'), t('Alerts it silences will be raised again.'), t('Delete'), 'btn-danger')) {
            await call('DELETE', '/detection/suppressions/' + enc(dl.dataset.del)); reload();
          }
        } catch (ex) { fail(ex); }
      });
    } else {
      const x = await VEYRS.api('/detection/exceptions?include_expired=true' + (ruleFilter ? '&rule_id=' + enc(ruleFilter) : ''));
      box.innerHTML = (x.items || []).length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Rule'))}</th><th scope="col">${esc(t('Conditions'))}</th>
        <th scope="col">${esc(t('Reason'))}</th><th scope="col">${esc(t('Expires'))}</th><th scope="col" class="num">${esc(t('Matched'))}</th>
        ${canEngineer() ? `<th scope="col"><span class="sr-only">${esc(t('Actions'))}</span></th>` : ''}</tr></thead><tbody>${x.items.map(i => `<tr>
        <td data-no-i18n>${esc(ruleName(i.rule_id))}</td><td class="mono small" data-no-i18n>${esc(condText(i.conditions))}</td><td data-no-i18n>${esc(i.reason)}</td>
        <td>${fmtDate(i.expires_at)} ${i.expired ? `<span class="pill st-neutral">${esc(t('Expired'))}</span>` : ''}</td><td class="num">${fmtNum(i.hit_count)}</td>
        ${canEngineer() ? `<td class="nowrap"><button type="button" class="btn btn-sm" data-renew="${esc(i.id)}">${esc(t('Renew 30 days'))}</button>
          <button type="button" class="btn btn-sm btn-danger" data-del="${esc(i.id)}">${esc(t('Delete'))}</button></td>` : ''}</tr>`).join('')}</tbody></table></div>`
        : empty(t('No exceptions'), '');
      box.addEventListener('click', async e => {
        const rn = e.target.closest('button[data-renew]'), dl = e.target.closest('button[data-del]');
        try {
          if (rn) { await call('PATCH', '/detection/exceptions/' + enc(rn.dataset.renew), { expires_at: new Date(Date.now() + 30 * 86400000).toISOString() }); reload(); }
          if (dl && await confirmDo(t('Delete exception'), t('Matching hits will alert and add risk again.'), t('Delete'), 'btn-danger')) {
            await call('DELETE', '/detection/exceptions/' + enc(dl.dataset.del)); reload();
          }
        } catch (ex) { fail(ex); }
      });
    }
    const add = el.querySelector('#det-add');
    if (add) add.addEventListener('click', async () => {
      const isExc = tab === 'exceptions';
      const plus30 = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 16);
      const r = await ask(isExc ? t('Add exception') : t('Add suppression'), `
        ${isExc ? '' : `<div class="field"><label class="lbl" for="det-sn">${esc(t('Name'))}</label><input id="det-sn" name="name"></div>`}
        <div class="field"><label class="lbl" for="det-tr">${esc(t('Rule'))}</label>${ruleSelect(ruleFilter)}</div>
        <div class="field"><label class="lbl" for="det-sc2">${esc(t('Conditions (one per line, all must hold)'))}</label>
          <textarea id="det-sc2" name="conditions" class="mono" rows="3" placeholder="host.name equals scanner01&#10;entity.ip cidr 198.51.100.0/24"></textarea></div>
        <div class="field"><label class="lbl" for="det-sr">${esc(t('Reason'))}</label><textarea id="det-sr" name="reason" rows="2"></textarea></div>
        ${isExc ? `<div class="field"><label class="lbl" for="det-sx">${esc(t('Expires'))}</label><input id="det-sx" name="expires_at" type="datetime-local" value="${plus30}"></div>`
          : `<div class="form-grid"><div class="field"><label class="lbl" for="det-ss">${esc(t('From'))}</label><input id="det-ss" name="starts_at" type="datetime-local"></div>
             <div class="field"><label class="lbl" for="det-se">${esc(t('Until'))}</label><input id="det-se" name="ends_at" type="datetime-local"></div></div>`}`,
        t('Add'));
      if (!r) return;
      try {
        const conditions = parseConds(r.conditions);
        const body = { rule_id: r.rule_id || null, conditions, reason: r.reason || '' };
        if (isExc) { body.expires_at = toIso(r.expires_at); await call('POST', '/detection/exceptions', body); }
        else { body.name = r.name || t('Suppression'); body.starts_at = toIso(r.starts_at); body.ends_at = toIso(r.ends_at); await call('POST', '/detection/suppressions', body); }
        VEYRS.toast(t('Saved.'), 'ok'); reload();
      } catch (ex) { VEYRS.toast(errText(ex), 'err'); }
    });
  }

  /* ══ Settings (Configure) ═══════════════════════════════════════════ */

  const SETTINGS = [
    ['dedupe_window_seconds', t('Dedupe window (seconds)'), 'number'], ['max_scan_rows', t('Rows a regex rule may read per run'), 'number'],
    ['max_hits_per_run', t('Groups one run may report'), 'number'], ['auto_disable_timeouts', t('Timeouts in a row before a rule is switched off'), 'number'],
    ['auto_disable_errors', t('Errors in a row before a rule is switched off'), 'number'], ['late_window_seconds', t('How late an event may arrive (seconds)'), 'number'],
    ['max_catchup_seconds', t('Catch-up per run after a pause (seconds)'), 'number'], ['rba_notables', t('Raise a risk notable when an entity crosses its risk threshold'), 'bool'],
    ['notable_severity', t('Severity of a risk notable'), 'sev'], ['run_retention_days', t('Keep run records (days)'), 'number'],
    ['hit_retention_days', t('Keep rule hits (days)'), 'number'], ['test_retention_days', t('Keep test results (days)'), 'number'],
    ['starter_rules', t('Install the starter rules for this organization'), 'bool'],
  ];

  async function configPage(el) {
    el.innerHTML = loading();
    let s;
    try { s = await VEYRS.api('/detection/settings'); } catch (e) { el.innerHTML = empty(t('Could not load'), errText(e)); return; }
    const admin = can('detection:admin');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Detection settings'))}</h1>
      <p>${esc(t('How rules run, deduplicate and alert for this organization.'))}</p></div></div>
      <section class="card"><form id="det-cfg" class="form-stack">${SETTINGS.map(([k, label, kind]) => kind === 'bool'
        ? `<div class="field"><label class="det-check"><input type="checkbox" name="${k}"${s[k] ? ' checked' : ''}${admin ? '' : ' disabled'}> ${esc(label)}</label></div>`
        : kind === 'sev' ? `<div class="field"><label class="lbl" for="dc-${k}">${esc(label)}</label><select id="dc-${k}" name="${k}"${admin ? '' : ' disabled'}>
            ${['medium', 'high', 'critical'].map(v => `<option value="${v}"${v === s[k] ? ' selected' : ''}>${esc(VEYRS.titleCase(v))}</option>`).join('')}</select></div>`
        : `<div class="field"><label class="lbl" for="dc-${k}">${esc(label)}</label><input id="dc-${k}" name="${k}" type="number" value="${esc(s[k])}"${admin ? '' : ' disabled'}></div>`).join('')}
      ${admin ? `<div class="form-actions"><button type="submit" class="btn btn-primary">${esc(t('Save'))}</button></div>` : ''}</form></section>`;
    const form = el.querySelector('#det-cfg');
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const f = collect(form), body = {};
      SETTINGS.forEach(([k, , kind]) => { body[k] = kind === 'bool' ? !!f[k] : kind === 'sev' ? f[k] : Number(f[k]); });
      try { await call('PUT', '/detection/settings', body); VEYRS.toast(t('Settings saved.'), 'ok'); } catch (ex) { VEYRS.toast(errText(ex), 'err'); }
    });
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */

  VEYRS.registerModule({
    key: 'detection',
    icons: {
      radar: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12 18 6"/>',
      matrix: '<path d="M4 4h4v4H4zM10 4h4v4h-4zM16 4h4v4h-4zM4 10h4v4H4zM10 10h4v4h-4zM4 16h4v4H4z"/>',
    },
    nav: [
      { group: 'secops', groupLabel: t('Security operations'), groupIco: 'search',
        path: 'detection', label: t('Alerts'), ico: 'bell', perm: 'detection:read' },
      { group: 'secops', path: 'detection-rules', label: t('Detection rules'), ico: 'radar', perm: 'detection:read' },
      { group: 'secops', path: 'detection-coverage', label: t('ATT&CK coverage'), ico: 'matrix', perm: 'detection:read' },
    ],
    configure: [{ path: 'detection-config', label: t('Detection'), ico: 'radar', perm: 'detection:read',
      sec: 'Policies & automation', blurb: t('Deduplication, scan limits, auto-disable, risk notables and retention of the detection engine.') }],
    routes: {
      'detection': alertsPage,
      'detection-alert': alertPage,
      'detection-rules': rulesPage,
      'detection-rule': rulePage,
      'detection-sigma': sigmaPage,
      'detection-coverage': coveragePage,
      'detection-performance': performancePage,
      'detection-tuning': tuningPage,
      'detection-config': configPage,
    },
  });
})();
