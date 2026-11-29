/* VEYRS Console -- Cases module.
 *
 * The case queue and the case page (overview, tasks, observables, evidence,
 * timeline, related records, post-incident review), and the case settings
 * (automatic grouping, SLA, review policy). Plain JS on the console
 * contract (window.VEYRS): every value escaped, every UI string through
 * VEYRS.t and listed in i18n/en/cases.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('cases module: the console core (window.VEYRS) is not loaded');
    return;
  }
  const t = VEYRS.t;
  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const canWrite = () => can('case:write');
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const fmtNum = n => (n === null || n === undefined || !isFinite(Number(n))) ? '—' : Number(n).toLocaleString();
  const trunc = (s, n) => { const v = String(s == null ? '' : s); return v.length > n ? v.slice(0, n - 1) + '…' : v; };
  const errText = e => {
    const d = e && e.detail;
    if (d && typeof d === 'object') return d.message || JSON.stringify(d);
    return d || (e && e.message) || t('Request failed.');
  };
  const fail = e => VEYRS.toast(errText(e), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const qp = (params, k) => (params && typeof params.get === 'function') ? params.get(k) : (params ? params[k] : null);
  const splitList = s => String(s || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
  const STATUS = { new: 'st-warn', in_progress: 'st-running', on_hold: 'st-neutral', resolved: 'st-remediated', closed: 'st-remediated' };
  const statusPill = s => `<span class="pill ${STATUS[s] || 'st-neutral'}">${esc(VEYRS.titleCase(s))}</span>`;
  const tlpPill = v => `<span class="pill cs-tlp cs-${esc(String(v || '').toLowerCase().replace(/[^a-z]+/g, '-'))}">${esc(v)}</span>`;
  const dur = s => (s === null || s === undefined) ? '—' : s < 3600 ? t('{n} min', { n: Math.round(s / 60) }) : s < 86400 * 2 ? t('{n} h', { n: (s / 3600).toFixed(1) }) : t('{n} d', { n: (s / 86400).toFixed(1) });
  const SEVS = ['informational', 'low', 'medium', 'high', 'critical'];
  const TLP = ['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'];
  const PAP = ['PAP:CLEAR', 'PAP:GREEN', 'PAP:AMBER', 'PAP:RED'];
  const OBS = ['ip', 'domain', 'url', 'fqdn', 'hash_md5', 'hash_sha1', 'hash_sha256', 'email', 'user', 'host', 'file', 'registry', 'process', 'user_agent', 'other'];
  const LINKS = ['alert', 'finding', 'asset', 'ticket', 'sentinel_incident', 'indicator', 'hunt', 'playbook_run', 'attack_path', 'service', 'case'];
  const RES = ['true_positive', 'benign_positive', 'false_positive', 'duplicate', 'other'];
  const opt = (list, sel, label) => list.map(v => `<option value="${esc(v)}"${v === sel ? ' selected' : ''}>${esc(label ? label(v) : v)}</option>`).join('');

  async function ask(title, fields, submitLabel) {
    const r = await VEYRS.modal({ title, wide: true, dismiss: t('Cancel'), body: `<div class="form-stack">${fields}</div>`,
      actions: [{ label: submitLabel || t('Save'), cls: 'btn-primary' }] });
    return r === null || r === undefined ? null : r;
  }

  function slaCell(c) {
    if (!['new', 'in_progress', 'on_hold'].includes(c.status)) return '<span class="muted small">—</span>';
    if (c.sla_resolve_breached || c.sla_overdue) return `<span class="pill st-failed">${esc(t('Overdue'))}</span>`;
    if (c.sla_ack_breached) return `<span class="pill st-warn">${esc(t('Not acknowledged in time'))}</span>`;
    return `<span class="small">${esc(t('due'))} ${fmtDate(c.resolve_due_at)}</span>`;
  }

  /* ══ Case list ══════════════════════════════════════════════════════ */

  async function listPage(el, parts, params) {
    const f = { status: qp(params, 'status') || 'open', severity: qp(params, 'severity') || '', assignee: qp(params, 'assignee') || '',
      q: qp(params, 'q') || '', overdue: qp(params, 'overdue') === '1', offset: Number(qp(params, 'offset') || 0) };
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('Cases'))}</h1>
        <p>${esc(t('Investigations: alerts grouped by the entity they concern, with tasks, notes, observables, evidence and a deadline.'))}</p></div>
        <div class="page-actions">${canWrite() ? `<button type="button" class="btn btn-primary" id="cs-new">${esc(t('New case'))}</button>` : ''}</div></div>
      <div class="kpis" id="cs-kpis">${loading()}</div>
      <div class="filters cs-filters">
        <label>${esc(t('Status'))} <select id="cs-f-status">${opt(['open', 'new', 'in_progress', 'on_hold', 'resolved', 'closed', ''], f.status, v => v ? VEYRS.titleCase(v) : t('Any'))}</select></label>
        <label>${esc(t('Severity'))} <select id="cs-f-sev">${opt(['', ...SEVS.slice().reverse()], f.severity, v => v ? VEYRS.titleCase(v) : t('Any'))}</select></label>
        <label>${esc(t('Assignee'))} <select id="cs-f-who">${opt(['', 'me', 'none'], f.assignee, v => ({ '': t('Anyone'), me: t('Me'), none: t('Unassigned') }[v]))}</select></label>
        <label class="cs-check"><input type="checkbox" id="cs-f-over"${f.overdue ? ' checked' : ''}> ${esc(t('Overdue only'))}</label>
        <input id="cs-f-q" type="search" placeholder="${esc(t('Search titles or #number'))}" value="${esc(f.q)}">
        <button type="button" class="btn btn-sm" id="cs-f-go">${esc(t('Apply'))}</button></div>
      <div id="cs-list">${loading()}</div>`;
    const go = extra => {
      const q = Object.assign({}, f, extra || {});
      VEYRS.navigate('#/cases' + VEYRS.qs({ status: q.status, severity: q.severity, assignee: q.assignee, q: q.q,
        overdue: q.overdue ? '1' : '', offset: q.offset || '' }));
    };
    el.querySelector('#cs-f-go').addEventListener('click', () => go({ status: el.querySelector('#cs-f-status').value,
      severity: el.querySelector('#cs-f-sev').value, assignee: el.querySelector('#cs-f-who').value,
      overdue: el.querySelector('#cs-f-over').checked, q: el.querySelector('#cs-f-q').value.trim(), offset: 0 }));
    el.querySelector('#cs-f-q').addEventListener('keydown', e => { if (e.key === 'Enter') el.querySelector('#cs-f-go').click(); });
    const nb = el.querySelector('#cs-new');
    if (nb) nb.addEventListener('click', newCase);
    VEYRS.api('/cases/summary').then(s => {
      const sev = s.open_by_severity || {};
      el.querySelector('#cs-kpis').innerHTML = [
        VEYRS.kpi({ label: esc(t('Open')), value: fmtNum(s.open) }),
        VEYRS.kpi({ label: esc(t('Critical or high')), value: fmtNum((sev.critical || 0) + (sev.high || 0)), tone: (sev.critical || sev.high) ? 'warn' : '' }),
        VEYRS.kpi({ label: esc(t('Overdue')), value: fmtNum(s.overdue), tone: s.overdue ? 'crit' : '' }),
        VEYRS.kpi({ label: esc(t('Mean time to acknowledge')), value: esc(dur(s.mtta_seconds)), hint: esc(t('last 30 days')) }),
        VEYRS.kpi({ label: esc(t('Mean time to resolve')), value: esc(dur(s.mttr_seconds)), hint: esc(t('last 30 days')) }),
      ].join('');
    }).catch(() => { el.querySelector('#cs-kpis').innerHTML = ''; });
    let data;
    try {
      data = await VEYRS.api('/cases' + VEYRS.qs({ status: f.status, severity: f.severity, assignee: f.assignee, q: f.q,
        overdue: f.overdue ? 'true' : '', limit: 50, offset: f.offset }));
    } catch (e) { el.querySelector('#cs-list').innerHTML = empty(t('Cases could not be loaded'), errText(e)); return; }
    const box = el.querySelector('#cs-list');
    box.innerHTML = VEYRS.table([
      { label: t('Case'), cell: c => `<strong>#${esc(c.number)} ${esc(trunc(c.title, 100))}</strong>${c.auto_grouped ? `<div class="small muted">${esc(t('grouped automatically'))}</div>` : ''}`, data: true },
      { label: t('Severity'), cell: c => VEYRS.sevPill(c.severity) + ` <span class="pill st-neutral">${esc(c.priority)}</span>` },
      { label: t('Status'), cell: c => statusPill(c.status) + (c.escalation_level ? ` <span class="pill st-warn">${esc(t('Escalated {n}', { n: c.escalation_level }))}</span>` : '') },
      { label: t('Assignee'), cell: c => esc(c.assignee_label || '—'), data: true },
      { label: t('SLA'), cell: slaCell },
      { label: t('Last activity'), cell: c => fmtDate(c.last_activity_at) },
    ], data.items || [], { onRow: true, emptyTitle: t('No cases'), emptyHint: t('Nothing matches these filters.') });
    if (data.total > 50) {
      box.insertAdjacentHTML('beforeend', `<div class="pager"><span class="muted small">${esc(t('{from}–{to} of {total}', { from: f.offset + 1, to: Math.min(data.total, f.offset + 50), total: data.total }))}</span>
        <button type="button" class="btn btn-sm" data-offset="${Math.max(0, f.offset - 50)}"${f.offset ? '' : ' disabled'}>${esc(t('Previous'))}</button>
        <button type="button" class="btn btn-sm" data-offset="${f.offset + 50}"${f.offset + 50 < data.total ? '' : ' disabled'}>${esc(t('Next'))}</button></div>`);
    }
    box.addEventListener('click', e => {
      const p = e.target.closest('button[data-offset]');
      if (p) return go({ offset: Number(p.dataset.offset) });
      const tr = e.target.closest('tr.clickable');
      if (tr && tr.dataset.id) VEYRS.navigate('#/cases-case/' + enc(tr.dataset.id));
    });
  }

  async function newCase() {
    const r = await ask(t('New case'), `
      <div class="field"><label class="lbl" for="cs-n-title">${esc(t('Title'))}</label><input id="cs-n-title" name="title"></div>
      <div class="form-grid">
        <div class="field"><label class="lbl" for="cs-n-sev">${esc(t('Severity'))}</label><select id="cs-n-sev" name="severity">${opt(SEVS, 'medium', VEYRS.titleCase)}</select></div>
        <div class="field"><label class="lbl" for="cs-n-tlp">${esc(t('TLP'))}</label><select id="cs-n-tlp" name="tlp">${opt(TLP, 'TLP:AMBER')}</select></div>
        <div class="field"><label class="lbl" for="cs-n-pap">${esc(t('PAP'))}</label><select id="cs-n-pap" name="pap">${opt(PAP, 'PAP:AMBER')}</select></div></div>
      <div class="field"><label class="lbl" for="cs-n-desc">${esc(t('Description'))}</label><textarea id="cs-n-desc" name="description" rows="4"></textarea></div>
      <div class="field"><label class="lbl" for="cs-n-tags">${esc(t('Tags'))}</label><input id="cs-n-tags" name="tags" placeholder="phishing, ransomware"></div>`, t('Open the case'));
    if (!r) return;
    try {
      const c = await call('POST', '/cases', { title: r.title, severity: r.severity, tlp: r.tlp, pap: r.pap,
        description: r.description || '', tags: splitList(r.tags) });
      VEYRS.navigate('#/cases-case/' + enc(c.id));
    } catch (e) { fail(e); }
  }

  /* ══ Case page ══════════════════════════════════════════════════════ */

  const TABS = [['overview', t('Overview')], ['tasks', t('Tasks')], ['observables', t('Observables')], ['evidence', t('Evidence')],
    ['timeline', t('Timeline')], ['related', t('Related')], ['review', t('Review')]];

  async function casePage(el, parts, params) {
    const id = parts[0];
    const tab = qp(params, 'tab') || 'overview';
    el.innerHTML = loading();
    let c;
    try { c = await VEYRS.api('/cases/' + enc(id)); } catch (e) { el.innerHTML = empty(t('Case not found'), errText(e)); return; }
    const w = canWrite() && !c.merged_into_id;
    const open = ['new', 'in_progress', 'on_hold'].includes(c.status);
    const counts = c.counts || {};
    const tabCount = k => ({ tasks: counts.open_tasks, observables: counts.observables, evidence: counts.evidence }[k]);
    el.innerHTML = `
      <nav class="crumbs"><a href="#/cases">${esc(t('Cases'))}</a> <span aria-hidden="true">›</span> <span data-no-i18n>#${esc(c.number)}</span></nav>
      <div class="page-head"><div><h1 data-no-i18n>#${esc(c.number)} ${esc(c.title)}</h1>
        <p>${VEYRS.sevPill(c.severity)} <span class="pill st-neutral">${esc(c.priority)}</span> ${statusPill(c.status)} ${tlpPill(c.tlp)} ${tlpPill(c.pap)}
          ${(c.tags || []).map(x => `<span class="chip" data-no-i18n>${esc(x)}</span>`).join(' ')}</p>
        ${c.merged_into_id ? `<p class="small">${esc(t('Merged into another case.'))} <a href="#/cases-case/${enc(c.merged_into_id)}">${esc(t('Open it'))}</a></p>` : ''}</div>
        <div class="page-actions">${w ? `
          <button type="button" class="btn" data-act="me">${esc(t('Assign to me'))}</button>
          ${c.status === 'new' || c.status === 'on_hold' ? `<button type="button" class="btn" data-st="in_progress">${esc(t('Start'))}</button>` : ''}
          ${c.status === 'in_progress' ? `<button type="button" class="btn" data-st="on_hold">${esc(t('Put on hold'))}</button>` : ''}
          ${open ? `<button type="button" class="btn" data-act="escalate">${esc(t('Escalate'))}</button>
            <button type="button" class="btn btn-primary" data-st="resolved">${esc(t('Resolve…'))}</button>` : ''}
          ${c.status === 'resolved' ? `<button type="button" class="btn btn-primary" data-st="closed">${esc(t('Close…'))}</button>` : ''}
          ${!open ? `<button type="button" class="btn" data-st="in_progress">${esc(t('Reopen'))}</button>` : ''}
          ${open ? `<button type="button" class="btn" data-act="merge">${esc(t('Merge cases into this one'))}</button>` : ''}
          ${can('ticket:write') ? `<button type="button" class="btn" data-act="ticket">${esc(t('Open an incident ticket'))}</button>` : ''}` : ''}</div></div>
      <div class="tabs">${TABS.map(([k, l]) => `<button type="button" data-tab="${k}" class="${k === tab ? 'active' : ''}">${esc(l)}${tabCount(k) ? ` <span class="badge">${esc(tabCount(k))}</span>` : ''}</button>`).join('')}</div>
      <div id="cs-tab">${loading()}</div>`;
    el.querySelector('.tabs').addEventListener('click', e => {
      const b = e.target.closest('button[data-tab]');
      if (b) VEYRS.navigate('#/cases-case/' + enc(id) + '?tab=' + enc(b.dataset.tab));
    });
    const reload = () => casePage(el, parts, params);
    el.querySelectorAll('[data-st]').forEach(b => b.addEventListener('click', async () => {
      const status = b.dataset.st;
      let body = { status };
      if (status === 'resolved' || status === 'closed') {
        const r = await ask(status === 'resolved' ? t('Resolve the case') : t('Close the case'), `
          <div class="field"><label class="lbl" for="cs-res">${esc(t('Resolution'))}</label><select id="cs-res" name="resolution">${opt(RES, c.resolution || 'true_positive', VEYRS.titleCase)}</select></div>
          <div class="field"><label class="lbl" for="cs-rn">${esc(t('Note'))}</label><textarea id="cs-rn" name="note" rows="3"></textarea></div>
          ${status === 'closed' && c.review_required && !c.review_completed ? `<p class="small explainer-warn">${esc(t('This case can only be closed once its post-incident review is completed.'))}</p>` : ''}`,
          status === 'resolved' ? t('Resolve') : t('Close'));
        if (!r) return;
        body = { status, resolution: r.resolution, note: r.note || '' };
      }
      try { await call('POST', '/cases/' + enc(id) + '/status', body); reload(); } catch (e) { fail(e); }
    }));
    el.querySelectorAll('[data-act]').forEach(b => b.addEventListener('click', async () => {
      const act = b.dataset.act;
      try {
        if (act === 'me') { await call('POST', '/cases/' + enc(id) + '/assign', { to_me: true }); return reload(); }
        if (act === 'escalate') {
          const r = await ask(t('Escalate'), `<div class="field"><label class="lbl" for="cs-er">${esc(t('Why'))}</label><textarea id="cs-er" name="reason" rows="3"></textarea></div>`, t('Escalate'));
          if (!r) return;
          await call('POST', '/cases/' + enc(id) + '/escalate', { reason: r.reason || '' });
          return reload();
        }
        if (act === 'merge') {
          const r = await ask(t('Merge cases into this one'), `<div class="field"><label class="lbl" for="cs-mn">${esc(t('Case numbers (comma separated)'))}</label>
            <input id="cs-mn" name="numbers" placeholder="12, 15"></div><p class="small muted">${esc(t('Their alerts, observables, tasks and evidence move here; they are closed as duplicates.'))}</p>`, t('Merge'));
          if (!r) return;
          const ids = [];
          for (const n of splitList(r.numbers)) {
            const found = await VEYRS.api('/cases?include_merged=false&status=&q=' + enc('#' + n.replace('#', '')));
            const hit = (found.items || []).find(x => String(x.number) === n.replace('#', ''));
            if (!hit) throw new Error(t('No case #{n}', { n }));
            ids.push(hit.id);
          }
          await call('POST', '/cases/' + enc(id) + '/merge', { case_ids: ids });
          VEYRS.toast(t('{n} cases merged.', { n: ids.length }), 'ok');
          return reload();
        }
        if (act === 'ticket') {
          const tk = await call('POST', '/cases/' + enc(id) + '/ticket', {});
          VEYRS.toast(t('Ticket {ref} opened.', { ref: tk.reference }), 'ok');
          return reload();
        }
      } catch (e) { VEYRS.toast(e.detail ? errText(e) : e.message, 'err'); }
    }));
    const body = el.querySelector('#cs-tab');
    const fn = { overview, tasks, observables, evidence, timeline, related, review }[tab] || overview;
    try { await fn(body, c, reload, w); } catch (e) { body.innerHTML = empty(t('Could not load this tab'), errText(e)); }
  }

  async function overview(body, c, reload, w) {
    const v = c.vulnerabilities || { assets: [], summary: [] };
    body.innerHTML = `<div class="grid2">
      <section class="card"><h2>${esc(t('Case'))}</h2>
        ${c.description ? `<p class="pre-wrap measure" data-no-i18n>${esc(c.description)}</p>` : `<p class="muted">${esc(t('No description.'))}</p>`}
        <dl class="cs-kv">
          <dt>${esc(t('Owner'))}</dt><dd data-no-i18n>${esc(c.owner_label || '—')}</dd>
          <dt>${esc(t('Assignee'))}</dt><dd data-no-i18n>${esc(c.assignee_label || '—')}</dd>
          <dt>${esc(t('Source'))}</dt><dd>${esc(VEYRS.titleCase(c.source_kind))}${c.auto_grouped ? ' · ' + esc(t('grouped automatically')) : ''}</dd>
          <dt>${esc(t('Entities'))}</dt><dd>${(c.entities || []).map(e => `<span class="chip" data-no-i18n><span class="muted">${esc(e.type)}</span> ${esc(e.value)}</span>`).join(' ') || '—'}</dd>
          <dt>${esc(t('Acknowledge by'))}</dt><dd>${fmtDate(c.ack_due_at)} ${c.sla_ack_breached ? `<span class="pill st-warn">${esc(t('Missed'))}</span>` : ''} ${c.acknowledged_at ? `<span class="small muted">${esc(t('done'))} ${fmtDate(c.acknowledged_at)}</span>` : ''}</dd>
          <dt>${esc(t('Resolve by'))}</dt><dd>${fmtDate(c.resolve_due_at)} ${c.sla_resolve_breached ? `<span class="pill st-failed">${esc(t('Missed'))}</span>` : ''}</dd>
          <dt>${esc(t('Escalation level'))}</dt><dd>${esc(c.escalation_level)}</dd>
          ${c.resolution ? `<dt>${esc(t('Resolution'))}</dt><dd>${esc(VEYRS.titleCase(c.resolution))} <span class="small" data-no-i18n>${esc(c.resolution_note || '')}</span></dd>` : ''}
        </dl>
        ${w ? `<div class="form-actions"><button type="button" class="btn btn-sm" id="cs-edit">${esc(t('Edit'))}</button></div>` : ''}
      </section>
      <section class="card"><h2>${esc(t('Vulnerabilities on the involved assets'))}</h2>
        ${v.summary.length ? `<p class="cs-vuln-note">${v.summary.map(s => esc(s)).join('<br>')}</p>` : ''}
        ${(v.assets || []).length ? v.assets.map(a => `<div class="cs-asset"><strong data-no-i18n>${esc(a.asset_name)}</strong>
          ${a.kev_findings ? `<span class="pill pill-kev">${esc(t('{n} KEV', { n: a.kev_findings }))}</span>` : ''}
          <span class="small muted">${esc(t('{n} open findings', { n: a.open_findings }))}</span>
          <ul class="cs-list">${(a.top || []).map(f => `<li data-no-i18n>${VEYRS.sevPill(f.severity)} <a href="#/findings/${enc(f.id)}">${esc(trunc(f.title, 90))}</a></li>`).join('')}</ul></div>`).join('')
          : `<p class="muted small">${esc(t('No open findings on the assets this case involves.'))}</p>`}
      </section></div>`;
    const eb = body.querySelector('#cs-edit');
    if (eb) eb.addEventListener('click', async () => {
      const r = await ask(t('Edit case'), `
        <div class="field"><label class="lbl" for="cs-e-t">${esc(t('Title'))}</label><input id="cs-e-t" name="title" value="${esc(c.title)}"></div>
        <div class="form-grid">
          <div class="field"><label class="lbl" for="cs-e-s">${esc(t('Severity'))}</label><select id="cs-e-s" name="severity">${opt(SEVS, c.severity, VEYRS.titleCase)}</select></div>
          <div class="field"><label class="lbl" for="cs-e-p">${esc(t('Priority'))}</label><select id="cs-e-p" name="priority">${opt(['P1', 'P2', 'P3', 'P4'], c.priority)}</select></div>
          <div class="field"><label class="lbl" for="cs-e-tlp">${esc(t('TLP'))}</label><select id="cs-e-tlp" name="tlp">${opt(TLP, c.tlp)}</select></div>
          <div class="field"><label class="lbl" for="cs-e-pap">${esc(t('PAP'))}</label><select id="cs-e-pap" name="pap">${opt(PAP, c.pap)}</select></div></div>
        <div class="field"><label class="lbl" for="cs-e-d">${esc(t('Description'))}</label><textarea id="cs-e-d" name="description" rows="5">${esc(c.description || '')}</textarea></div>
        <div class="field"><label class="lbl" for="cs-e-g">${esc(t('Tags'))}</label><input id="cs-e-g" name="tags" value="${esc((c.tags || []).join(', '))}"></div>`);
      if (!r) return;
      try { await call('PATCH', '/cases/' + enc(c.id), { title: r.title, severity: r.severity, priority: r.priority, tlp: r.tlp, pap: r.pap,
        description: r.description || '', tags: splitList(r.tags) }); reload(); } catch (e) { fail(e); }
    });
  }

  async function tasks(body, c, reload, w) {
    const d = await VEYRS.api('/cases/' + enc(c.id) + '/tasks');
    const items = d.items || [];
    body.innerHTML = `<section class="card">${w ? `<div class="row mb-2"><button type="button" class="btn btn-sm btn-primary" id="cs-tadd">${esc(t('Add task'))}</button></div>` : ''}
      ${items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Task'))}</th><th scope="col">${esc(t('Status'))}</th>
        <th scope="col">${esc(t('Assignee'))}</th><th scope="col">${esc(t('Due'))}</th></tr></thead><tbody>${items.map(x => `<tr>
        <td><strong data-no-i18n>${esc(x.title)}</strong>${x.description ? `<div class="small muted" data-no-i18n>${esc(trunc(x.description, 160))}</div>` : ''}</td>
        <td>${w ? `<select data-task="${esc(x.id)}" aria-label="${esc(t('Task status'))}">${opt(['todo', 'in_progress', 'done', 'cancelled'], x.status, VEYRS.titleCase)}</select>` : statusPill(x.status)}</td>
        <td data-no-i18n>${esc(x.assignee_label || '—')}</td><td>${fmtDate(x.due_at)} ${x.overdue ? `<span class="pill st-failed">${esc(t('Overdue'))}</span>` : ''}</td></tr>`).join('')}</tbody></table></div>`
        : empty(t('No tasks'), t('Break the investigation into tasks: contain, collect, eradicate, recover.'))}</section>`;
    body.querySelectorAll('select[data-task]').forEach(s => s.addEventListener('change', async () => {
      try { await call('PATCH', '/cases/' + enc(c.id) + '/tasks/' + enc(s.dataset.task), { status: s.value }); VEYRS.toast(t('Task updated.'), 'ok'); } catch (e) { fail(e); }
    }));
    const add = body.querySelector('#cs-tadd');
    if (add) add.addEventListener('click', async () => {
      const r = await ask(t('Add task'), `<div class="field"><label class="lbl" for="cs-tt">${esc(t('Title'))}</label><input id="cs-tt" name="title"></div>
        <div class="field"><label class="lbl" for="cs-td">${esc(t('Description'))}</label><textarea id="cs-td" name="description" rows="3"></textarea></div>
        <div class="field"><label class="lbl" for="cs-tdue">${esc(t('Due'))}</label><input id="cs-tdue" name="due_at" type="datetime-local"></div>`, t('Add'));
      if (!r) return;
      try { await call('POST', '/cases/' + enc(c.id) + '/tasks', { title: r.title, description: r.description || '',
        due_at: r.due_at ? new Date(r.due_at).toISOString() : null }); reload(); } catch (e) { fail(e); }
    });
  }

  async function observables(body, c, reload, w) {
    const d = await VEYRS.api('/cases/' + enc(c.id) + '/observables');
    const items = d.items || [];
    body.innerHTML = `<section class="card">${w ? `<div class="row gap-2 mb-2"><button type="button" class="btn btn-sm btn-primary" id="cs-oadd">${esc(t('Add observable'))}</button>
      <button type="button" class="btn btn-sm" id="cs-olook">${esc(t('Look up in threat intelligence'))}</button></div>` : ''}
      ${items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Type'))}</th><th scope="col">${esc(t('Value'))}</th>
        <th scope="col">${esc(t('IOC'))}</th><th scope="col">${esc(t('Sighted'))}</th><th scope="col">${esc(t('TLP'))}</th><th scope="col">${esc(t('Threat intelligence'))}</th>
        ${w ? `<th scope="col"><span class="sr-only">${esc(t('Actions'))}</span></th>` : ''}</tr></thead><tbody>${items.map(o => `<tr>
        <td class="mono">${esc(o.type)}</td><td class="mono" data-no-i18n>${esc(trunc(o.value, 120))}${o.description ? `<div class="small muted">${esc(o.description)}</div>` : ''}</td>
        <td>${o.ioc ? `<span class="pill st-failed">${esc(t('IOC'))}</span>` : '—'}</td><td>${o.sighted ? esc(t('Yes')) : esc(t('No'))}</td><td>${tlpPill(o.tlp)}</td>
        <td class="small">${o.tip_matches === null ? `<span class="muted">${esc(t('not looked up'))}</span>` : o.tip_matches.length
          ? `<span class="pill st-failed">${esc(t('{n} indicators', { n: o.tip_matches.length }))}</span>` : esc(t('no match'))}</td>
        ${w ? `<td class="nowrap"><button type="button" class="btn btn-sm" data-ioc="${esc(o.id)}" data-v="${o.ioc ? '' : '1'}">${esc(o.ioc ? t('Not an IOC') : t('Mark as IOC'))}</button></td>` : ''}</tr>`).join('')}</tbody></table></div>`
        : empty(t('No observables'), t('Addresses, domains, hashes, accounts and files seen in this case.'))}</section>`;
    body.addEventListener('click', async e => {
      const b = e.target.closest('button[data-ioc]');
      if (!b) return;
      try { await call('PATCH', '/cases/' + enc(c.id) + '/observables/' + enc(b.dataset.ioc), { ioc: !!b.dataset.v }); reload(); } catch (ex) { fail(ex); }
    });
    const look = body.querySelector('#cs-olook');
    if (look) look.addEventListener('click', async () => {
      try {
        const r = await call('POST', '/cases/' + enc(c.id) + '/observables/lookup');
        VEYRS.toast(r.available ? t('{m} of {n} observables match an indicator.', { m: r.matched, n: r.checked }) : t('The threat-intelligence module is not available.'), r.available ? 'ok' : 'err');
        reload();
      } catch (ex) { fail(ex); }
    });
    const add = body.querySelector('#cs-oadd');
    if (add) add.addEventListener('click', async () => {
      const r = await ask(t('Add observable'), `<div class="form-grid">
        <div class="field"><label class="lbl" for="cs-ot">${esc(t('Type'))}</label><select id="cs-ot" name="type">${opt(OBS, 'ip')}</select></div>
        <div class="field span-4"><label class="lbl" for="cs-ov">${esc(t('Value'))}</label><input id="cs-ov" name="value" class="mono"></div></div>
        <div class="field"><label class="lbl" for="cs-od">${esc(t('Description'))}</label><input id="cs-od" name="description"></div>
        <div class="form-grid"><label class="cs-check"><input type="checkbox" name="ioc"> ${esc(t('Indicator of compromise'))}</label>
          <label class="cs-check"><input type="checkbox" name="sighted"> ${esc(t('Sighted in our environment'))}</label>
          <div class="field"><label class="lbl" for="cs-otlp">${esc(t('TLP'))}</label><select id="cs-otlp" name="tlp">${opt(TLP, c.tlp)}</select></div></div>`, t('Add'));
      if (!r) return;
      try { await call('POST', '/cases/' + enc(c.id) + '/observables', { type: r.type, value: r.value, description: r.description || '',
        ioc: !!r.ioc, sighted: !!r.sighted, tlp: r.tlp }); reload(); } catch (e) { fail(e); }
    });
  }

  async function evidence(body, c, reload, w) {
    const d = await VEYRS.api('/cases/' + enc(c.id) + '/evidence');
    const items = d.items || [];
    body.innerHTML = `<section class="card">
      <p class="small muted">${esc(t('Files are kept with their SHA-256. Evidence is never deleted, only withdrawn with a reason; every download is recorded in the audit log.'))}</p>
      ${w ? `<form id="cs-up" class="row gap-2 mb-2"><input type="file" name="file" id="cs-file" aria-label="${esc(t('Evidence file'))}">
        <input name="description" id="cs-fd" placeholder="${esc(t('What this file is'))}">
        <button type="submit" class="btn btn-sm btn-primary">${esc(t('Upload'))}</button></form>` : ''}
      ${items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('File'))}</th><th scope="col" class="num">${esc(t('Size'))}</th>
        <th scope="col">${esc(t('SHA-256'))}</th><th scope="col">${esc(t('Uploaded'))}</th><th scope="col">${esc(t('State'))}</th><th scope="col"><span class="sr-only">${esc(t('Actions'))}</span></th></tr></thead>
        <tbody>${items.map(x => `<tr><td><strong data-no-i18n>${esc(x.filename)}</strong>${x.description ? `<div class="small muted" data-no-i18n>${esc(x.description)}</div>` : ''}</td>
          <td class="num">${fmtNum(x.size_bytes)}</td><td class="mono small cs-hash" data-no-i18n>${esc(x.sha256)}</td>
          <td class="small">${fmtDate(x.created_at)} <span data-no-i18n>${esc(x.uploaded_by_label)}</span></td>
          <td>${x.withdrawn_at ? `<span class="pill st-neutral" title="${esc(x.withdrawn_reason || '')}">${esc(t('Withdrawn'))}</span>` : `<span class="pill st-ok">${esc(t('Current'))}</span>`}</td>
          <td class="nowrap"><button type="button" class="btn btn-sm" data-dl="${esc(x.id)}">${esc(t('Download'))}</button>
            ${!x.withdrawn_at && can('case:delete') ? `<button type="button" class="btn btn-sm btn-danger" data-wd="${esc(x.id)}">${esc(t('Withdraw'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
        : empty(t('No evidence'), t('Upload log exports, screenshots, memory captures or reports.'))}</section>`;
    const up = body.querySelector('#cs-up');
    if (up) up.addEventListener('submit', async e => {
      e.preventDefault();
      const file = body.querySelector('#cs-file').files[0];
      if (!file) return VEYRS.toast(t('Choose a file first.'), 'err');
      const fd = new FormData();
      fd.append('file', file);
      fd.append('description', body.querySelector('#cs-fd').value || '');
      try { await VEYRS.api('/cases/' + enc(c.id) + '/evidence', { method: 'POST', body: fd }); VEYRS.toast(t('Evidence uploaded.'), 'ok'); reload(); } catch (ex) { fail(ex); }
    });
    body.addEventListener('click', async e => {
      const dl = e.target.closest('button[data-dl]'), wd = e.target.closest('button[data-wd]');
      try {
        if (dl) {
          const r = await VEYRS.api('/cases/' + enc(c.id) + '/evidence/' + enc(dl.dataset.dl) + '/download?format=base64');
          const bin = atob(r.content_base64);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
          const a = document.createElement('a');
          a.href = url;
          a.download = r.filename;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 5000);
        }
        if (wd) {
          const r = await ask(t('Withdraw evidence'), `<div class="field"><label class="lbl" for="cs-wr">${esc(t('Reason'))}</label><textarea id="cs-wr" name="reason" rows="3"></textarea></div>`, t('Withdraw'));
          if (!r) return;
          await call('POST', '/cases/' + enc(c.id) + '/evidence/' + enc(wd.dataset.wd) + '/withdraw', { reason: r.reason || '' });
          reload();
        }
      } catch (ex) { fail(ex); }
    });
  }

  const SOURCE_LABEL = { case: t('Case'), note: t('Note'), task: t('Task'), alert: t('Alert'), event: t('Event') };

  async function timeline(body, c, reload, w) {
    const [d, notes] = await Promise.all([VEYRS.api('/cases/' + enc(c.id) + '/timeline'), VEYRS.api('/cases/' + enc(c.id) + '/notes')]);
    const latest = (notes.items || []).filter(n => !n.superseded_by);
    body.innerHTML = `<div class="grid2"><section class="card"><h2>${esc(t('Timeline'))}</h2>
      <p class="small muted">${esc(t('Alerts, the events behind them, notes, tasks and every change to the case, in the order they happened.'))}</p>
      <ol class="cs-timeline">${(d.items || []).map(i => `<li class="cs-tl cs-tl-${esc(i.source)}">
        <span class="small muted">${fmtDate(i.ts)}</span> <span class="pill st-neutral">${esc(SOURCE_LABEL[i.source] || i.source)}</span>
        <strong data-no-i18n>${esc(trunc(i.title || '', 200))}</strong> ${i.severity ? VEYRS.sevPill(i.severity) : ''}
        ${i.source === 'event' ? `<div class="small mono" data-no-i18n>${esc([i.dataset, i.host, i.user, i.src_ip].filter(Boolean).join(' · '))}</div>` : ''}
        ${i.body ? `<div class="pre-wrap small${i.superseded ? ' muted' : ''}" data-no-i18n>${esc(i.body)}</div>` : ''}
        ${i.actor ? `<span class="small muted" data-no-i18n>${esc(i.actor)}</span>` : ''}</li>`).join('')}</ol></section>
      <section class="card"><h2>${esc(t('Notes'))}</h2>
        ${w ? `<div class="field"><label class="lbl" for="cs-nb">${esc(t('New note (Markdown)'))}</label><textarea id="cs-nb" rows="5"></textarea></div>
          <div class="form-actions"><button type="button" class="btn btn-sm btn-primary" id="cs-nadd">${esc(t('Add note'))}</button></div>` : ''}
        ${latest.map(n => `<article class="cs-note"><div class="small muted"><span data-no-i18n>${esc(n.author_label)}</span> · ${fmtDate(n.created_at)}${n.supersedes_id ? ' · ' + esc(t('edited')) : ''}</div>
          <div class="pre-wrap" data-no-i18n>${esc(n.body)}</div>
          ${w ? `<button type="button" class="link-btn small" data-edit="${esc(n.id)}">${esc(t('Edit (keeps the earlier text)'))}</button>` : ''}</article>`).join('') || `<p class="muted small">${esc(t('No notes yet.'))}</p>`}
      </section></div>`;
    const add = body.querySelector('#cs-nadd');
    if (add) add.addEventListener('click', async () => {
      const text = body.querySelector('#cs-nb').value.trim();
      if (!text) return;
      try { await call('POST', '/cases/' + enc(c.id) + '/notes', { body: text }); reload(); } catch (e) { fail(e); }
    });
    body.querySelectorAll('[data-edit]').forEach(b => b.addEventListener('click', async () => {
      const n = latest.find(x => x.id === b.dataset.edit);
      const r = await ask(t('Edit note'), `<div class="field"><label class="lbl" for="cs-ne">${esc(t('Note'))}</label><textarea id="cs-ne" name="body" rows="8">${esc(n.body)}</textarea></div>
        <p class="small muted">${esc(t('The earlier text stays in the history.'))}</p>`);
      if (!r) return;
      try { await call('POST', '/cases/' + enc(c.id) + '/notes', { body: r.body, supersedes_id: n.id }); reload(); } catch (e) { fail(e); }
    }));
  }

  const LINK_HREF = { alert: id => '#/detection-alert/' + enc(id), finding: id => '#/findings/' + enc(id), asset: id => '#/assets/' + enc(id),
    ticket: id => '#/tickets/' + enc(id), case: id => '#/cases-case/' + enc(id) };

  async function related(body, c, reload, w) {
    const r = await VEYRS.api('/cases/' + enc(c.id) + '/related');
    const groups = LINKS.filter(k => (r[k] || []).length);
    body.innerHTML = `<section class="card">${w ? `<div class="row mb-2"><button type="button" class="btn btn-sm btn-primary" id="cs-ladd">${esc(t('Link a record'))}</button></div>` : ''}
      ${groups.length ? groups.map(k => `<h3 class="sub-h">${esc(VEYRS.titleCase(k))}</h3><ul class="cs-list">${r[k].map(x => `<li>
        ${LINK_HREF[k] ? `<a href="${LINK_HREF[k](x.ref_id)}" data-no-i18n>${esc(x.label || x.ref_id)}</a>` : `<span class="mono" data-no-i18n>${esc(x.label || x.ref_id)}</span>`}
        ${x.severity ? VEYRS.sevPill(x.severity) : ''} ${x.status ? `<span class="pill st-neutral">${esc(VEYRS.titleCase(x.status))}</span>` : ''}
        ${x.kev ? '<span class="pill pill-kev">KEV</span>' : ''} ${x.note ? `<span class="small muted" data-no-i18n>${esc(x.note)}</span>` : ''}
        ${w && can('case:delete') ? `<button type="button" class="link-btn small" data-unlink="${esc(x.id)}">${esc(t('Unlink'))}</button>` : ''}</li>`).join('')}</ul>`).join('')
        : empty(t('Nothing linked'), t('Link alerts, findings, assets, tickets, Sentinel incidents, indicators, hunts or playbook runs.'))}
      ${(r.merged_cases || []).length ? `<h3 class="sub-h">${esc(t('Merged into this case'))}</h3><ul class="cs-list">${r.merged_cases.map(m => `<li><a href="#/cases-case/${enc(m.id)}" data-no-i18n>#${esc(m.number)} ${esc(m.title)}</a></li>`).join('')}</ul>` : ''}
    </section>`;
    body.querySelectorAll('[data-unlink]').forEach(b => b.addEventListener('click', async () => {
      try { await call('DELETE', '/cases/' + enc(c.id) + '/links/' + enc(b.dataset.unlink)); reload(); } catch (e) { fail(e); }
    }));
    const add = body.querySelector('#cs-ladd');
    if (add) add.addEventListener('click', async () => {
      const x = await ask(t('Link a record'), `<div class="form-grid">
        <div class="field"><label class="lbl" for="cs-lk">${esc(t('Kind'))}</label><select id="cs-lk" name="kind">${opt(LINKS, 'alert', VEYRS.titleCase)}</select></div>
        <div class="field span-4"><label class="lbl" for="cs-lr">${esc(t('Id or reference'))}</label><input id="cs-lr" name="ref_id" class="mono"></div></div>
        <div class="field"><label class="lbl" for="cs-ln">${esc(t('Note'))}</label><input id="cs-ln" name="note"></div>`, t('Link'));
      if (!x) return;
      try { await call('POST', '/cases/' + enc(c.id) + '/links', { kind: x.kind, ref_id: (x.ref_id || '').trim(), note: x.note || '' }); reload(); } catch (e) { fail(e); }
    });
  }

  async function review(body, c, reload, w) {
    const r = await VEYRS.api('/cases/' + enc(c.id) + '/review');
    const v = r.exists ? r : { summary: '', root_cause: '', lessons_learned: '', went_well: '', went_wrong: '', actions: [] };
    const area = (name, label, rows) => `<div class="field"><label class="lbl" for="cs-r-${name}">${esc(label)}</label>
      <textarea id="cs-r-${name}" name="${name}" rows="${rows || 3}"${w ? '' : ' disabled'}>${esc(v[name] || '')}</textarea></div>`;
    body.innerHTML = `<section class="card"><h2>${esc(t('Post-incident review'))}</h2>
      <p class="small muted">${esc(c.review_required ? t('Required before this case can be closed.') : t('Optional for this severity; recommended for anything that taught you something.'))}
        ${r.completed_at ? ' ' + esc(t('Completed {when} by {who}.', { when: VEYRS.fmtDate(r.completed_at), who: r.completed_by_label || '' })) : ''}</p>
      <form id="cs-rev" class="form-stack">${area('summary', t('What happened'), 4)}${area('root_cause', t('Root cause'))}${area('lessons_learned', t('Lessons learned'))}
        <div class="grid2">${area('went_well', t('What went well'))}${area('went_wrong', t('What went wrong'))}</div>
        <div class="field"><label class="lbl" for="cs-r-act">${esc(t('Follow-up actions (one per line: title | owner | due date)'))}</label>
          <textarea id="cs-r-act" name="actions" rows="4" class="mono"${w ? '' : ' disabled'}>${esc((v.actions || []).map(a => [a.title, a.owner || '', a.due || ''].join(' | ')).join('\n'))}</textarea></div>
        ${w ? `<div class="form-actions"><button type="submit" class="btn" data-complete="">${esc(t('Save draft'))}</button>
          <button type="submit" class="btn btn-primary" data-complete="1">${esc(t('Complete the review'))}</button></div>` : ''}</form></section>`;
    const form = body.querySelector('#cs-rev');
    let complete = false;
    form.querySelectorAll('button[data-complete]').forEach(b => b.addEventListener('click', () => { complete = !!b.dataset.complete; }));
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const val = n => form.querySelector('[name="' + n + '"]').value;
      const actions = val('actions').split('\n').map(l => l.trim()).filter(Boolean).map(l => {
        const [title, owner, due] = l.split('|').map(x => (x || '').trim());
        return { title, owner, due: due || null };
      });
      try {
        await call('PUT', '/cases/' + enc(c.id) + '/review', { summary: val('summary'), root_cause: val('root_cause'),
          lessons_learned: val('lessons_learned'), went_well: val('went_well'), went_wrong: val('went_wrong'), actions, complete });
        VEYRS.toast(complete ? t('Review completed.') : t('Review saved.'), 'ok'); reload();
      } catch (ex) { fail(ex); }
    });
  }

  /* ══ Settings (Configure) ═══════════════════════════════════════════ */

  async function configPage(el) {
    el.innerHTML = loading();
    let s;
    try { s = await VEYRS.api('/cases/settings'); } catch (e) { el.innerHTML = empty(t('Could not load'), errText(e)); return; }
    const admin = can('case:admin');
    const dis = admin ? '' : ' disabled';
    const g = s.grouping || {};
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Case settings'))}</h1>
      <p>${esc(t('Automatic grouping of alerts into cases, response deadlines per severity and the review policy.'))}</p></div></div>
      <form id="cs-cfg" class="form-stack">
      <section class="card"><h2>${esc(t('Automatic grouping'))}</h2>
        <label class="cs-check"><input type="checkbox" name="g_enabled"${g.enabled ? ' checked' : ''}${dis}> ${esc(t('Put new alerts into an open case about the same entity, or open one'))}</label>
        <div class="form-grid">
          <div class="field"><label class="lbl" for="cs-gw">${esc(t('Within (seconds of the case’s last activity)'))}</label><input id="cs-gw" name="g_window" type="number" value="${esc(g.window_seconds)}"${dis}></div>
          <div class="field"><label class="lbl" for="cs-gs">${esc(t('From severity'))}</label><select id="cs-gs" name="g_sev"${dis}>${opt(SEVS, g.min_severity, VEYRS.titleCase)}</select></div>
          <div class="field"><label class="lbl" for="cs-gt">${esc(t('Entity types that group'))}</label><input id="cs-gt" name="g_types" value="${esc((g.entity_types || []).join(', '))}"${dis}></div></div></section>
      <section class="card mt-3"><h2>${esc(t('Deadlines (minutes)'))}</h2>
        <div class="table-wrap"><table><thead><tr><th scope="col">${esc(t('Severity'))}</th><th scope="col">${esc(t('Acknowledge within'))}</th><th scope="col">${esc(t('Resolve within'))}</th></tr></thead>
        <tbody>${SEVS.slice().reverse().map(sev => `<tr><td>${VEYRS.sevPill(sev)}</td>
          <td><input type="number" name="ack_${sev}" value="${esc(((s.sla || {})[sev] || {}).ack_minutes)}" aria-label="${esc(t('Acknowledge within'))}"${dis}></td>
          <td><input type="number" name="res_${sev}" value="${esc(((s.sla || {})[sev] || {}).resolve_minutes)}" aria-label="${esc(t('Resolve within'))}"${dis}></td></tr>`).join('')}</tbody></table></div></section>
      <section class="card mt-3"><h2>${esc(t('Review policy and notifications'))}</h2>
        <div class="checkgrid">${SEVS.map(sev => `<label class="cs-check"><input type="checkbox" name="rev_${sev}"${(s.require_review_for || []).includes(sev) ? ' checked' : ''}${dis}> ${esc(t('Review required for {sev}', { sev }))}</label>`).join('')}</div>
        <label class="cs-check"><input type="checkbox" name="notify_assignee"${s.notify_assignee ? ' checked' : ''}${dis}> ${esc(t('Notify the assignee'))}</label>
        <label class="cs-check"><input type="checkbox" name="notify_team_on_escalation"${s.notify_team_on_escalation ? ' checked' : ''}${dis}> ${esc(t('Notify the team when a case is escalated'))}</label></section>
      ${admin ? `<div class="form-actions mt-3"><button type="submit" class="btn btn-primary">${esc(t('Save'))}</button></div>` : ''}</form>`;
    const form = el.querySelector('#cs-cfg');
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const f = {};
      form.querySelectorAll('[name]').forEach(i => { f[i.name] = i.type === 'checkbox' ? i.checked : i.value; });
      const sla = {};
      SEVS.forEach(sev => { sla[sev] = { ack_minutes: Number(f['ack_' + sev]), resolve_minutes: Number(f['res_' + sev]) }; });
      try {
        await call('PUT', '/cases/settings', {
          grouping: { enabled: f.g_enabled, window_seconds: Number(f.g_window), min_severity: f.g_sev, entity_types: splitList(f.g_types) },
          sla, require_review_for: SEVS.filter(sev => f['rev_' + sev]),
          notify_assignee: f.notify_assignee, notify_team_on_escalation: f.notify_team_on_escalation });
        VEYRS.toast(t('Settings saved.'), 'ok');
      } catch (ex) { fail(ex); }
    });
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */

  VEYRS.registerModule({
    key: 'cases',
    icons: { briefcase: '<path d="M4 8h16v11H4z"/><path d="M9 8V5h6v3M4 13h16"/>' },
    nav: [
      { group: 'secops', groupLabel: t('Security operations'), groupIco: 'search',
        path: 'cases', label: t('Cases'), ico: 'briefcase', perm: 'case:read' },
    ],
    configure: [{ path: 'cases-config', label: t('Cases'), ico: 'briefcase', perm: 'case:read',
      sec: 'Policies & automation', blurb: t('Alert grouping, response deadlines and the post-incident review policy.') }],
    routes: { 'cases': listPage, 'cases-case': casePage, 'cases-config': configPage },
  });
})();
