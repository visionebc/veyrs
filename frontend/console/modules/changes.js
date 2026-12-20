/* VEYRS Console -- Change management module.
 *
 * Change requests (CAB approval, scheduling inside an approved window, risk and
 * impact, implementation and backout, verification), a calendar of windows and
 * scheduled changes, and the Configure page (change windows -- the shared
 * maintenance windows -- and approval policies). Plain JS on the console
 * contract; strings through VEYRS.t (i18n/en/changes.json). Route names are
 * `changes-…`: the core already owns `changes` (recent finding changes).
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
  const list = s => String(s || '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
  const STATE_PILL = { draft: 'st-neutral', submitted: 'st-warn', approved: 'st-ok', rejected: 'st-failed',
    scheduled: 'st-running', implementing: 'st-running', implemented: 'st-ok', verifying: 'st-warn',
    verified: 'st-verified', failed: 'st-failed', closed: 'st-closed', cancelled: 'st-cancelled' };
  const STATE_LABEL = { draft: 'Draft', submitted: 'Waiting for CAB', approved: 'Approved', rejected: 'Rejected',
    scheduled: 'Scheduled', implementing: 'Implementing', implemented: 'Implemented', verifying: 'Verifying',
    verified: 'Verified', failed: 'Failed', closed: 'Closed', cancelled: 'Cancelled' };
  const TYPE_LABEL = { standard: 'Standard', normal: 'Normal', emergency: 'Emergency' };
  const statePill = s => `<span class="pill ${STATE_PILL[s] || 'st-neutral'}">${esc(t(STATE_LABEL[s] || s))}</span>`;
  const riskPill = r => r ? VEYRS.sevPill(r) : '<span class="muted">—</span>';
  const localInput = iso => { if (!iso) return ''; const d = new Date(iso); const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; };

  /* ── Requests ────────────────────────────────────────────────────────── */
  async function requestsPage(el, parts, params) {
    const id = qp(params, 'change');
    if (id) return detail(el, id);
    const st = qp(params, 'state'), ty = qp(params, 'type');
    el.innerHTML = loading();
    let data;
    try { data = await VEYRS.get('/changes/requests' + VEYRS.qs({ state: st, change_type: ty })); } catch (e) { el.innerHTML = ''; fail(e); return; }
    const states = data.states || {};
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Change requests'))}</h1>
        <p>${esc(t('Every change to the estate: CAB approval, a slot inside an approved change window, a backout plan, and a verification that moves the findings to verified.'))}</p></div>
        <div class="page-actions"><a class="btn" href="#/changes-calendar">${esc(t('Calendar'))}</a>
          ${can('change:write') ? `<button class="btn btn-primary" id="chg-new">${esc(t('New change'))}</button>` : ''}</div></div>
      <div class="kpis">
        ${VEYRS.kpi({ label: esc(t('Waiting for CAB')), value: VEYRS.fmtNum(states.submitted || 0), tone: states.submitted ? 'warn' : '' })}
        ${VEYRS.kpi({ label: esc(t('Scheduled')), value: VEYRS.fmtNum((states.approved || 0) + (states.scheduled || 0)) })}
        ${VEYRS.kpi({ label: esc(t('In verification')), value: VEYRS.fmtNum((states.implemented || 0) + (states.verifying || 0)) })}
        ${VEYRS.kpi({ label: esc(t('Failed')), value: VEYRS.fmtNum(states.failed || 0), tone: states.failed ? 'crit' : '' })}
      </div>
      <div class="filters mt-4"><label>${esc(t('State'))} <select id="chg-st"><option value="">${esc(t('All'))}</option>${(data.all_states || []).map(s =>
          `<option value="${s}"${s === st ? ' selected' : ''}>${esc(t(STATE_LABEL[s] || s))}</option>`).join('')}</select></label>
        <label>${esc(t('Type'))} <select id="chg-ty"><option value="">${esc(t('All'))}</option>${(data.types || []).map(s =>
          `<option value="${s}"${s === ty ? ' selected' : ''}>${esc(t(TYPE_LABEL[s] || s))}</option>`).join('')}</select></label></div>
      <div class="card" id="chg-list"></div>`;
    el.querySelector('#chg-list').innerHTML = VEYRS.table([
      { label: t('Reference'), data: true, cell: c => `<span class="mono">${esc(c.reference)}</span>` },
      { label: t('Title'), cell: c => esc(c.title) },
      { label: t('Type'), cell: c => esc(t(TYPE_LABEL[c.change_type] || c.change_type)) },
      { label: t('Risk'), cell: c => riskPill(c.risk_level) },
      { label: t('State'), cell: c => statePill(c.state) },
      { label: t('Window'), cell: c => c.scheduled_start ? `${fmt(c.scheduled_start)}${c.outside_window ? ` <span class="pill st-warn">${esc(t('outside window'))}</span>` : ''}` : '—' },
      { label: t('Assets'), num: true, cell: c => VEYRS.fmtNum(c.asset_count) },
    ], data.items || [], { onRow: true, emptyTitle: t('No change request'), emptyHint: t('Draft one from a finding, a ticket or an approved remediation script.') });
    el.querySelectorAll('#chg-list tr[data-id]').forEach(tr => {
      const open = () => VEYRS.navigate(`#/changes-requests?change=${enc(tr.dataset.id)}`);
      tr.onclick = open; tr.onkeydown = e => { if (e.key === 'Enter') open(); };
    });
    const go = () => VEYRS.navigate('#/changes-requests' + VEYRS.qs({ state: el.querySelector('#chg-st').value, type: el.querySelector('#chg-ty').value }));
    el.querySelector('#chg-st').onchange = go;
    el.querySelector('#chg-ty').onchange = go;
    const nb = el.querySelector('#chg-new');
    if (nb) nb.onclick = () => editForm(null).then(c => { if (c) VEYRS.navigate(`#/changes-requests?change=${enc(c.id)}`); });
  }

  async function editForm(c) {
    const v = c || { change_type: 'normal', verification_plan: { method: 'rescan' } };
    const f = await VEYRS.modal({ title: c ? t('Edit {ref}', { ref: c.reference }) : t('New change'), wide: true,
      body: `<div class="grid2"><div class="field"><label class="lbl" for="chg-t">${esc(t('Title'))}<span class="req">*</span></label><input id="chg-t" name="title" maxlength="300" value="${esc(v.title || '')}"></div>
        <div class="field"><label class="lbl" for="chg-ty2">${esc(t('Type'))}</label><select id="chg-ty2" name="change_type">${Object.keys(TYPE_LABEL).map(k =>
          `<option value="${k}"${k === v.change_type ? ' selected' : ''}>${esc(t(TYPE_LABEL[k]))}</option>`).join('')}</select></div></div>
        <div class="field"><label class="lbl" for="chg-d">${esc(t('Description'))}</label><textarea id="chg-d" name="description">${esc(v.description || '')}</textarea></div>
        <div class="grid2"><div class="field"><label class="lbl" for="chg-ip">${esc(t('Implementation plan'))}<span class="req">*</span></label><textarea id="chg-ip" name="implementation_plan">${esc(v.implementation_plan || '')}</textarea></div>
        <div class="field"><label class="lbl" for="chg-bp">${esc(t('Backout plan'))}</label><textarea id="chg-bp" name="backout_plan">${esc(v.backout_plan || '')}</textarea></div></div>
        <div class="grid2"><div class="field"><label class="lbl" for="chg-vm">${esc(t('Verification'))}</label><select id="chg-vm" name="vmethod">${['rescan', 'version_check', 'manual'].map(m =>
          `<option value="${m}"${(v.verification_plan || {}).method === m ? ' selected' : ''}>${esc(t({ rescan: 'Rescan per asset', version_check: 'Version check', manual: 'Manual' }[m]))}</option>`).join('')}</select></div>
        <div class="field"><label class="lbl" for="chg-ej">${esc(t('Emergency justification'))}</label><input id="chg-ej" name="emergency_justification" value="${esc(v.emergency_justification || '')}"></div></div>
        <div class="formsec"><p class="lede">${esc(t('Scope (ids, comma-separated). Findings bring their asset; scripts bring their finding and asset.'))}</p>
        <div class="grid2"><div class="field"><label class="lbl" for="chg-fi">${esc(t('Findings'))}</label><input id="chg-fi" name="finding_ids" class="mono" value="${esc((v.finding_ids || []).join(', '))}"></div>
        <div class="field"><label class="lbl" for="chg-as">${esc(t('Assets'))}</label><input id="chg-as" name="asset_ids" class="mono" value="${esc((v.asset_ids || []).join(', '))}"></div>
        <div class="field"><label class="lbl" for="chg-sc">${esc(t('Remediation scripts'))}</label><input id="chg-sc" name="script_ids" class="mono" value="${esc((v.script_ids || []).join(', '))}"></div>
        <div class="field"><label class="lbl" for="chg-tk">${esc(t('Related tickets'))}</label><input id="chg-tk" name="ticket_ids" class="mono" value="${esc((v.ticket_ids || []).join(', '))}"></div></div></div>`,
      actions: [{ label: t('Save') }] });
    if (!f) return null;
    const body = { title: f.title, change_type: f.change_type, description: f.description || null,
      implementation_plan: f.implementation_plan || null, backout_plan: f.backout_plan || null,
      verification_plan: { method: f.vmethod }, emergency_justification: f.emergency_justification || null,
      finding_ids: list(f.finding_ids), asset_ids: list(f.asset_ids), script_ids: list(f.script_ids), ticket_ids: list(f.ticket_ids) };
    try {
      const out = c ? await VEYRS.patch(`/changes/requests/${enc(c.id)}`, body) : await VEYRS.post('/changes/requests', body);
      VEYRS.ok(t('Saved.'));
      return out;
    } catch (e) { fail(e); return null; }
  }

  async function detail(el, id) {
    el.innerHTML = loading();
    let c;
    try { c = await VEYRS.get(`/changes/requests/${enc(id)}`); } catch (e) { el.innerHTML = ''; fail(e); return; }
    const w = can('change:write');
    const btn = (key, label, cls) => `<button class="btn ${cls || ''}" data-act="${key}">${esc(t(label))}</button>`;
    const actions = [];
    if (w && ['draft', 'rejected'].includes(c.state)) actions.push(btn('edit', 'Edit'), btn('submit', 'Submit to CAB', 'btn-primary'));
    if (c.state === 'submitted') actions.push(btn('approve', 'Approve', 'btn-primary'), btn('reject', 'Reject', 'btn-danger'));
    if (w && ['approved', 'scheduled'].includes(c.state)) actions.push(btn('schedule', c.state === 'scheduled' ? 'Reschedule' : 'Schedule change', 'btn-primary'));
    if (w && c.state === 'scheduled') actions.push(btn('start', 'Start implementation'));
    if (w && c.state === 'implementing') actions.push(btn('complete', 'Mark implemented', 'btn-primary'), btn('backout', 'Backed out', 'btn-danger'));
    if (w && c.state === 'implemented') actions.push(btn('verify-request', 'Request verification', 'btn-primary'), btn('backout', 'Backed out', 'btn-danger'));
    if (w && c.state === 'verifying') actions.push(btn('pass', 'Verification passed', 'btn-primary'), btn('fail', 'Verification failed', 'btn-danger'));
    if (w && ['verified', 'failed', 'implemented'].includes(c.state)) actions.push(btn('close', 'Close'));
    if (can('change:delete') && !['closed', 'cancelled', 'implementing', 'implemented', 'verifying', 'verified', 'failed'].includes(c.state)) actions.push(btn('cancel', 'Cancel', 'btn-danger'));
    const vr = c.verification_result || {};
    el.innerHTML = `<div class="page-head"><div><h1><span class="mono" data-no-i18n>${esc(c.reference)}</span> <span data-no-i18n>${esc(c.title)}</span></h1>
        <p>${statePill(c.state)} · ${esc(t(TYPE_LABEL[c.change_type]))} · ${esc(t('risk'))} ${riskPill(c.risk_level)} ${esc(c.risk_score ?? '')}
          · ${esc(t('requested by {who}', { who: c.requested_by }))}${c.ticket ? ` · ${esc(t('ticket'))} <a class="mono" href="#/tickets/${enc(c.ticket.id)}">${esc(c.ticket.reference)}</a> (${esc(c.ticket.state)})` : ''}</p></div>
        <div class="page-actions"><a class="btn" href="#/changes-requests">${esc(t('All changes'))}</a>${actions.join('')}</div></div>
      ${c.post_review_required ? `<div class="card chg-note">${esc(t('Post-implementation review required before closing (emergency or backed-out change).'))}</div>` : ''}
      <div class="grid2">
        <div class="card"><h2>${esc(t('Plan'))}</h2><dl class="kv" data-no-i18n>
          <dt>${esc(t('Description'))}</dt><dd class="pre-wrap">${esc(c.description || '—')}</dd>
          <dt>${esc(t('Implementation'))}</dt><dd class="pre-wrap">${esc(c.implementation_plan || '—')}</dd>
          <dt>${esc(t('Backout'))}</dt><dd class="pre-wrap">${esc(c.backout_plan || '—')}</dd>
          <dt>${esc(t('Verification'))}</dt><dd>${esc((c.verification_plan || {}).method || '—')}</dd>
          ${c.emergency_justification ? `<dt>${esc(t('Emergency justification'))}</dt><dd>${esc(c.emergency_justification)}</dd>` : ''}
          <dt>${esc(t('Slot'))}</dt><dd>${c.scheduled_start ? `${fmt(c.scheduled_start)} → ${fmt(c.scheduled_end)}${c.outside_window ? ' (' + esc(t('outside window')) + ')' : ''}` : '—'}</dd></dl></div>
        <div class="card"><h2>${esc(t('Risk and impact'))}</h2>
          <ul class="chg-factors">${(c.risk_factors || []).map(f => `<li><span class="chg-pts">+${esc(f.points)}</span> <span data-no-i18n>${esc(f.detail)}</span></li>`).join('') || `<li class="muted">${esc(t('No risk factor'))}</li>`}</ul>
          <dl class="kv" data-no-i18n><dt>${esc(t('Assets'))}</dt><dd>${esc((c.impact || {}).assets ?? 0)} (${esc(t('{n} production', { n: (c.impact || {}).production_assets ?? 0 }))}, ${esc(t('{n} internet-facing', { n: (c.impact || {}).internet_facing ?? 0 }))})</dd>
          <dt>${esc(t('Business services'))}</dt><dd>${esc(((c.impact || {}).services || []).map(s => s.name + ' (' + s.criticality + ')').join(', ') || '—')}</dd>
          <dt>${esc(t('Findings'))}</dt><dd>${esc((c.impact || {}).findings ?? 0)} · KEV ${esc((c.impact || {}).kev_findings ?? 0)}</dd></dl></div></div>
      <div class="grid2 mt-4">
        <div class="card"><h2>${esc(t('CAB approvals'))}</h2><p class="small muted">${esc(t('{n} approval(s) required; one rejection rejects; the requester cannot approve.', { n: c.required_approvals }))}</p>
          ${VEYRS.table([
            { label: t('Approver'), data: true, cell: a => `${esc(a.kind)}: <span class="mono">${esc(a.value)}</span>` },
            { label: t('Decision'), cell: a => `<span class="pill ${a.decision === 'approved' ? 'st-ok' : a.decision === 'rejected' ? 'st-failed' : a.decision === 'pending' ? 'st-warn' : 'st-neutral'}">${esc(t(VEYRS.titleCase(a.decision)))}</span>` },
            { label: t('By'), data: true, cell: a => esc(a.by || '—') },
            { label: t('Comment'), data: true, cell: a => esc(a.comment || '') },
          ], (c.approvals || []).filter(a => a.decision !== 'superseded'), { emptyTitle: t('Not submitted yet') })}</div>
        <div class="card"><h2>${esc(t('Verification'))}</h2>
          ${vr.status ? `<p>${esc(t('Result'))}: <strong>${esc(vr.status)}</strong>${vr.by ? ' · ' + esc(vr.by) : ''}</p>` : `<p class="small muted">${esc(t('Not requested yet.'))}</p>`}
          ${(c.verification_jobs || []).length ? `<ul class="small" data-no-i18n>${c.verification_jobs.map(j => `<li><span class="mono">${esc(j.target || j.asset_id)}</span> · ${j.job_id ? esc(t('scan job {id}', { id: j.job_id.slice(0, 8) })) : esc(j.reason || '')}</li>`).join('')}</ul>` : ''}
          ${vr.findings ? `<p class="small">${esc(t('{n} finding(s) verified.', { n: (vr.findings.verified || []).length }))}</p>` : ''}</div></div>
      <div class="card mt-4"><h2>${esc(t('History'))}</h2>${VEYRS.table([
        { label: t('When'), cell: e => fmt(e.at) },
        { label: t('Event'), data: true, cell: e => `<span class="mono small">${esc(e.event)}</span>${e.to ? ' → ' + esc(e.to) : ''}` },
        { label: t('Who'), cell: e => esc(e.actor) },
      ], c.events || [], { emptyTitle: t('No history') })}</div>`;

    const post = async (path, body, msg) => {
      try { await VEYRS.post(`/changes/requests/${enc(id)}/${path}`, body || {}); if (msg) VEYRS.ok(msg); detail(el, id); } catch (e) { fail(e); }
    };
    const handlers = {
      edit: async () => { if (await editForm(c)) detail(el, id); },
      submit: () => post('submit', {}, t('Submitted to the CAB.')),
      approve: () => decide('approved'),
      reject: () => decide('rejected'),
      schedule: () => schedule(),
      start: () => post('start'),
      complete: () => post('complete'),
      backout: async () => { const f = await note(t('What was backed out, and why?')); if (f) post('backout', { note: f.note }); },
      'verify-request': () => post('verify-request', {}, t('Verification requested.')),
      pass: () => verdict(true),
      fail: () => verdict(false),
      close: async () => { const f = c.post_review_required ? await note(t('Post-implementation review')) : {}; if (f) post('close', f.note ? { note: f.note } : {}); },
      cancel: async () => {
        if (!(await VEYRS.modal({ title: t('Cancel {ref}?', { ref: c.reference }), body: '', actions: [{ label: t('Cancel the change'), cls: 'btn-danger' }], dismiss: t('Keep it') }))) return;
        post('cancel');
      },
    };
    async function note(title) {
      return VEYRS.modal({ title, body: `<div class="field"><label class="lbl" for="chg-n">${esc(t('Note'))}</label><textarea id="chg-n" name="note"></textarea></div>`, actions: [{ label: t('Save') }] });
    }
    async function decide(decision) {
      const f = await VEYRS.modal({ title: decision === 'approved' ? t('Approve {ref}', { ref: c.reference }) : t('Reject {ref}', { ref: c.reference }),
        body: `<div class="field"><label class="lbl" for="chg-dc">${esc(t('Comment'))}</label><textarea id="chg-dc" name="comment"></textarea></div>`,
        actions: [{ label: decision === 'approved' ? t('Approve') : t('Reject'), cls: decision === 'approved' ? 'btn-primary' : 'btn-danger' }] });
      if (f) post('decide', { decision, comment: f.comment || null }, t('Decision recorded.'));
    }
    async function verdict(passed) {
      const f = await VEYRS.modal({ title: passed ? t('Verification passed') : t('Verification failed'),
        body: `<p class="small">${esc(passed ? t('The linked findings move to verified. The implementer cannot record a pass.') : t('The change is marked failed.'))}</p>
          <div class="field"><label class="lbl" for="chg-ev">${esc(t('Evidence'))}</label><textarea id="chg-ev" name="evidence"></textarea></div>`,
        actions: [{ label: t('Record'), cls: passed ? 'btn-primary' : 'btn-danger' }] });
      if (f) post('verification', { passed, evidence: { note: f.evidence || '' } });
    }
    async function schedule() {
      let hint = '';
      try {
        const q = (c.asset_ids || []).map(a => 'asset_id=' + enc(a)).join('&');
        const nw = (await VEYRS.get('/changes/next-window' + (q ? '?' + q : ''))).window;
        hint = nw ? t('Next window covering these assets: {name}, {start} → {end}', { name: nw.name, start: fmt(nw.starts_at), end: fmt(nw.ends_at) })
          : t('No change window covers these assets yet.');
        var start0 = nw ? localInput(nw.starts_at) : '', end0 = nw ? localInput(nw.ends_at) : '';
      } catch { /* the form still works without the suggestion */ }
      const f = await VEYRS.modal({ title: t('Schedule {ref}', { ref: c.reference }),
        body: `<p class="small" data-no-i18n>${esc(hint)}</p>
          <div class="grid2"><div class="field"><label class="lbl" for="chg-ss">${esc(t('Start time'))}</label><input id="chg-ss" type="datetime-local" name="start" value="${esc(typeof start0 === 'string' ? start0 : '')}"></div>
          <div class="field"><label class="lbl" for="chg-se">${esc(t('End time'))}</label><input id="chg-se" type="datetime-local" name="end" value="${esc(typeof end0 === 'string' ? end0 : '')}"></div></div>
          ${c.change_type === 'emergency' ? `<div class="field"><label class="lbl" for="chg-sr">${esc(t('Why outside a window (emergency only)'))}</label><input id="chg-sr" name="reason"></div>` : ''}`,
        actions: [{ label: t('Schedule change') }] });
      if (!f || !f.start || !f.end) return;
      post('schedule', { start: new Date(f.start).toISOString(), end: new Date(f.end).toISOString(), outside_window_reason: f.reason || null }, t('Scheduled.'));
    }
    el.querySelectorAll('[data-act]').forEach(b => { b.onclick = () => handlers[b.dataset.act](); });
  }

  /* ── Calendar ────────────────────────────────────────────────────────── */
  async function calendarPage(el, parts, params) {
    const from = qp(params, 'from') ? new Date(qp(params, 'from')) : new Date();
    const start = new Date(from); start.setHours(0, 0, 0, 0); start.setDate(start.getDate() - ((start.getDay() + 6) % 7));
    const end = new Date(start); end.setDate(end.getDate() + 35);
    el.innerHTML = loading();
    let data;
    try { data = await VEYRS.get('/changes/calendar' + VEYRS.qs({ start: start.toISOString(), end: end.toISOString() })); }
    catch (e) { el.innerHTML = ''; fail(e); return; }
    const days = [...Array(35).keys()].map(i => { const d = new Date(start); d.setDate(d.getDate() + i); return d; });
    const sameDay = (iso, d) => { const x = new Date(iso); return x.getFullYear() === d.getFullYear() && x.getMonth() === d.getMonth() && x.getDate() === d.getDate(); };
    const shift = n => { const d = new Date(start); d.setDate(d.getDate() + n); return d.toISOString().slice(0, 10); };
    const today = new Date();
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Change calendar'))}</h1>
        <p>${esc(t('Approved change windows and the changes scheduled in them, five weeks at a time.'))}</p></div>
        <div class="page-actions"><a class="btn" href="#/changes-calendar?from=${shift(-35)}">${esc(t('Earlier'))}</a>
          <a class="btn" href="#/changes-calendar">${esc(t('Today'))}</a><a class="btn" href="#/changes-calendar?from=${shift(35)}">${esc(t('Later'))}</a></div></div>
      <div class="card"><div class="chg-cal" role="grid" aria-label="${esc(t('Change calendar'))}">
        ${['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'].map(d => `<div class="chg-cal-h" role="columnheader">${esc(t(d))}</div>`).join('')}
        ${days.map(d => {
          const wins = (data.windows || []).filter(w => sameDay(w.starts_at, d));
          const chs = (data.changes || []).filter(c => sameDay(c.scheduled_start, d));
          return `<div class="chg-cal-d${sameDay(today.toISOString(), d) ? ' chg-today' : ''}" role="gridcell">
            <div class="chg-cal-n">${esc(d.getDate())}</div>
            ${wins.map(w => `<div class="chg-cal-w" title="${esc(w.name)}" data-no-i18n>${esc(new Date(w.starts_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }))} ${esc(w.name)}</div>`).join('')}
            ${chs.map(c => `<a class="chg-cal-c chg-s-${esc(c.state)}" href="#/changes-requests?change=${enc(c.id)}" data-no-i18n>${esc(c.reference)} ${esc(c.title)}</a>`).join('')}</div>`;
        }).join('')}</div>
        <p class="small muted mt-3"><span class="chg-cal-w chg-legend">${esc(t('window'))}</span> <span class="chg-cal-c chg-legend">${esc(t('change'))}</span></p></div>`;
  }

  /* ── Configure: windows and policies ─────────────────────────────────── */
  const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  async function configPage(el, parts, params) {
    el.innerHTML = loading();
    let wins, pols;
    try { [wins, pols] = await Promise.all([VEYRS.get('/changes/windows'), VEYRS.get('/changes/policies')]); }
    catch (e) { el.innerHTML = ''; fail(e); return; }
    const admin = can('change:admin');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Change management settings'))}</h1>
        <p>${esc(t('Change windows are the platform\'s maintenance windows: the same rows flag security events as planned noise when the events module is on.'))}</p></div></div>
      <div class="card"><div class="row-between"><h2>${esc(t('Change windows'))}</h2>${admin ? `<button class="btn btn-sm btn-primary" id="chg-w-new">${esc(t('Add window'))}</button>` : ''}</div>
        <div id="chg-w"></div></div>
      <div class="card mt-4"><h2>${esc(t('Approval policies'))}</h2><div id="chg-p"></div></div>`;
    el.querySelector('#chg-w').innerHTML = VEYRS.table([
      { label: t('Name'), cell: w => `<strong>${esc(w.name)}</strong>${w.active_now ? ` <span class="pill st-ok">${esc(t('open now'))}</span>` : ''}` },
      { label: t('When'), data: true, cell: w => w.kind === 'weekly' ? esc(`${(w.weekdays || []).map(d => DAYS[d]).join(', ')} ${w.start_time} · ${w.duration_minutes} min · ${w.timezone}`) : esc(`${fmt(w.starts_at)} → ${fmt(w.ends_at)}`) },
      { label: t('Scope'), data: true, cell: w => esc([`${(w.asset_ids || []).length} assets`, `${(w.hostnames || []).length} hosts`, `${(w.cidrs || []).length} ranges`].join(' · ') + ((w.asset_ids || []).length + (w.hostnames || []).length + (w.cidrs || []).length ? '' : ' (whole estate)')) },
      { label: t('Next start'), cell: w => fmt(w.next_start) },
      { label: '', cell: w => admin ? `<button class="btn btn-sm btn-danger" data-delw="${esc(w.id)}">${esc(t('Delete'))}</button>` : '' },
    ], wins.items || [], { emptyTitle: t('No change window'), emptyHint: t('Without one, only emergency changes can be scheduled.') });
    el.querySelector('#chg-p').innerHTML = VEYRS.table([
      { label: t('Type'), cell: p => esc(t(TYPE_LABEL[p.change_type])) },
      { label: t('Approvers'), data: true, cell: p => esc((p.approvers || []).map(a => `${a.kind}:${a.value}`).join(', ') || '—') },
      { label: t('Needed'), num: true, cell: p => esc(p.min_approvals) },
      { label: t('Pre-approved'), cell: p => p.auto_approve ? esc(t('Yes')) : esc(t('No')) },
      { label: t('Window required'), cell: p => p.require_window ? esc(t('Yes')) : esc(t('No')) },
      { label: t('Approved scripts required'), cell: p => p.require_approved_scripts ? esc(t('Yes')) : esc(t('No')) },
      { label: '', cell: p => admin ? `<button class="btn btn-sm" data-pol="${esc(p.change_type)}">${esc(t('Edit'))}</button>` : '' },
    ], pols.items || []);
    el.querySelectorAll('[data-delw]').forEach(b => { b.onclick = async () => { try { await VEYRS.del(`/changes/windows/${enc(b.dataset.delw)}`); configPage(el); } catch (e) { fail(e); } }; });
    const nw = el.querySelector('#chg-w-new');
    if (nw) nw.onclick = async () => {
      const f = await VEYRS.modal({ title: t('Add a change window'), wide: true,
        body: `<div class="grid2"><div class="field"><label class="lbl" for="chg-wn">${esc(t('Name'))}</label><input id="chg-wn" name="name"></div>
          <div class="field"><label class="lbl" for="chg-wz">${esc(t('Time zone'))}</label><input id="chg-wz" name="timezone" value="UTC"></div></div>
          <div class="field"><span class="lbl">${esc(t('Days'))}</span><div class="checkgrid">${DAYS.map((d, i) => `<label><input type="checkbox" name="d${i}"> ${esc(t(d))}</label>`).join('')}</div></div>
          <div class="grid2"><div class="field"><label class="lbl" for="chg-wt">${esc(t('Start (HH:MM)'))}</label><input id="chg-wt" name="start_time" value="22:00"></div>
          <div class="field"><label class="lbl" for="chg-wm">${esc(t('Duration (minutes)'))}</label><input id="chg-wm" name="duration" type="number" value="240"></div></div>
          <div class="field"><label class="lbl" for="chg-wh">${esc(t('Host names (empty = whole estate)'))}</label><input id="chg-wh" name="hostnames" class="mono"></div>
          <div class="grid2"><div class="field"><label class="lbl" for="chg-wa">${esc(t('Asset ids'))}</label><input id="chg-wa" name="asset_ids" class="mono"></div>
          <div class="field"><label class="lbl" for="chg-wc">${esc(t('Address ranges (CIDR)'))}</label><input id="chg-wc" name="cidrs" class="mono"></div></div>`,
        actions: [{ label: t('Add') }] });
      if (!f) return;
      try {
        await VEYRS.post('/changes/windows', { name: f.name, kind: 'weekly', timezone: f.timezone || 'UTC',
          weekdays: DAYS.map((_, i) => i).filter(i => f['d' + i]), start_time: f.start_time, duration_minutes: Number(f.duration),
          hostnames: list(f.hostnames), asset_ids: list(f.asset_ids), cidrs: list(f.cidrs) });
        configPage(el);
      } catch (e) { fail(e); }
    };
    el.querySelectorAll('[data-pol]').forEach(b => { b.onclick = async () => {
      const p = (pols.items || []).find(x => x.change_type === b.dataset.pol);
      const f = await VEYRS.modal({ title: t('Policy: {type}', { type: t(TYPE_LABEL[p.change_type]) }),
        body: `<div class="field"><label class="lbl" for="chg-pa">${esc(t('Approver roles (slugs, comma-separated)'))}</label><input id="chg-pa" name="roles" class="mono" value="${esc((p.approvers || []).filter(a => a.kind === 'role').map(a => a.value).join(', '))}"></div>
          <div class="field"><label class="lbl" for="chg-pm">${esc(t('Approvals needed'))}</label><input id="chg-pm" name="min" type="number" min="0" max="10" value="${esc(p.min_approvals)}"></div>
          <label class="chg-check"><input type="checkbox" name="auto"${p.auto_approve ? ' checked' : ''}${p.change_type === 'standard' ? '' : ' disabled'}> ${esc(t('Pre-approved (standard changes only)'))}</label>
          <label class="chg-check"><input type="checkbox" name="win"${p.require_window ? ' checked' : ''}> ${esc(t('Must be scheduled inside a change window'))}</label>
          <label class="chg-check"><input type="checkbox" name="scripts"${p.require_approved_scripts ? ' checked' : ''}> ${esc(t('Linked remediation scripts must be approved'))}</label>`,
        actions: [{ label: t('Save') }] });
      if (!f) return;
      try {
        await VEYRS.put(`/changes/policies/${enc(p.change_type)}`, { approvers: list(f.roles).map(v => ({ kind: 'role', value: v })),
          min_approvals: Number(f.min), auto_approve: !!f.auto, require_window: !!f.win, require_approved_scripts: !!f.scripts });
        configPage(el);
      } catch (e) { fail(e); }
    }; });
  }

  VEYRS.registerModule({
    key: 'changes',
    nav: [
      { group: 'work', path: 'changes-requests', label: t('Change requests'), ico: 'tickets', perm: 'change:read' },
      { group: 'work', path: 'changes-calendar', label: t('Change calendar'), ico: 'changes', perm: 'change:read' },
    ],
    configure: [{ path: 'changes-config', label: t('Change management'), ico: 'policies', perm: 'change:read',
      sec: 'Policies & automation', blurb: t('Change windows and CAB approval policies.') }],
    routes: {
      'changes-requests': requestsPage,
      'changes-calendar': calendarPage,
      'changes-config': configPage,
    },
  });
})();
