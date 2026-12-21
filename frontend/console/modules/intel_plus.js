/* VEYRS Console -- Intelligence+ module (intel_plus).
 *
 * Intelligence -> Sources health (per source: status, last sync, freshness,
 * reliability, errors, items), the exploitability timeline of a CVE and of a
 * finding, the priority breakdown of a finding, and the recent intelligence
 * changes. Panels are added to the core CVE and finding detail pages through
 * the console's `panels` hook, and the extended lifecycle states through
 * `findingStates`. Plain JS + SVG on window.VEYRS: no framework, no inline
 * style or handler, every value escaped, every UI string through t() and
 * listed in i18n/en/intel_plus.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('intel_plus module: the console core (window.VEYRS) is not loaded');
    return;
  }
  const t = VEYRS.t;
  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const fmtDay = s => (s ? VEYRS.fmtDay(s) : '—');
  const fmtNum = n => (n === null || n === undefined ? '—' : Number(n).toLocaleString());
  const pct = r => (r === null || r === undefined ? '—' : Math.round(Number(r) * 100) + '%');
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || t('Request failed.'), 'err');
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const pill = (cls, text) => `<span class="pill ${cls}">${esc(text)}</span>`;

  /* ── Pills ──────────────────────────────────────────────────────────── */
  const STATUS = {
    ok: ['st-ok', 'OK'], failing: ['st-failed', 'Failing'], running: ['st-neutral', 'Running'],
    never_run: ['st-neutral', 'Never run'], not_configured: ['st-warn', 'Not configured'],
    disabled: ['st-neutral', 'Disabled'],
  };
  const FRESH = {
    fresh: ['st-ok', 'Fresh'], aging: ['st-warn', 'Aging'], stale: ['st-failed', 'Stale'],
    never: ['st-neutral', 'Never synced'],
  };
  const GRADE = { good: ['st-ok', 'Good'], fair: ['st-warn', 'Fair'], poor: ['st-failed', 'Poor'] };
  const PROVIDER = { ok: ['st-ok', 'Took part'], off: ['st-neutral', 'Module off'], failed: ['st-failed', 'Failed'] };
  const from = (map, key) => { const m = map[key]; return m ? pill(m[0], t(m[1])) : pill('st-neutral', key || '—'); };
  const statusPill = s => from(STATUS, s);
  const freshPill = s => from(FRESH, s);
  const gradePill = s => (s ? from(GRADE, s) : pill('st-neutral', t('No runs yet')));

  const GROUP_LABEL = {
    technical: 'Technical', exploitability: 'Exploitability', business: 'Business',
    exposure: 'Exposure', context: 'Context',
  };
  const KIND_LABEL = {
    published: 'CVE published', advisory: 'Advisory published', patch: 'Patch available',
    exploit: 'Public exploit', exploitation: 'Exploitation reported', kev: 'Added to CISA KEV',
    epss: 'EPSS', cvss: 'CVSS changed', sighting: 'Threat-intel sighting',
    detected: 'Detected on this asset', confirmed: 'Confirmed', exploitable: 'Exploitable',
    mitigated: 'Mitigated', remediation: 'Remediated', verification: 'Verified',
    reopened: 'Reopened', accepted_risk: 'Accepted risk', false_positive: 'False positive',
  };
  const MILESTONE_LABEL = {
    published: 'CVE published', first_advisory: 'First advisory', patch_available: 'Patch available',
    first_exploit: 'First public exploit', kev_added: 'Added to CISA KEV',
    first_exploitation: 'Known exploitation',
  };
  /* What an event means decides its step's dot colour class. */
  const LANE = {
    published: 'intel', advisory: 'intel', patch: 'fix', cvss: 'intel', epss: 'epss',
    exploit: 'exploit', exploitation: 'exploit', kev: 'exploit', sighting: 'exploit',
    detected: 'finding', confirmed: 'finding', exploitable: 'exploit', mitigated: 'fix',
    remediation: 'fix', verification: 'fix', reopened: 'finding', accepted_risk: 'finding',
    false_positive: 'finding',
  };

  /* ── Timeline (ordered steps) ───────────────────────────────────────────
   * Equal spacing, not a time axis: a CVE's events cluster years apart, so a
   * proportional axis is two blobs at the ends. The gap is printed instead.
   * Same-day events share a step; consecutive EPSS readings are one step. */
  const DAY = 86400000;
  const unit = (n, u) => new Intl.NumberFormat(undefined, { style: 'unit', unit: u, unitDisplay: 'short', maximumFractionDigits: 1 }).format(n);
  function gapText(ms) {
    const d = ms / DAY;
    if (d < 1) return '';
    if (d < 60) return '+' + unit(Math.round(d), 'day');
    if (d < 730) return '+' + unit(Math.round(d / 30.44), 'month');
    return '+' + unit(Math.round(d / 36.525) / 10, 'year');
  }
  function timelineSteps(events) {
    const dated = (events || []).filter(e => e.at).sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
    if (!dated.length) {
      return `<div class="empty"><strong>${esc(t('No dated event yet'))}</strong>${esc(t('Dates appear as the intelligence sources report them.'))}</div>`;
    }
    const steps = [];
    for (const e of dated) {
      const prev = steps[steps.length - 1];
      const epss = e.kind === 'epss';
      if (prev && prev.epss === epss && (epss || fmtDay(prev.items[0].at) === fmtDay(e.at))) prev.items.push(e);
      else steps.push({ epss, items: [e] });
    }
    const li = steps.map((s, i) => {
      const first = s.items[0], last = s.items[s.items.length - 1];
      const next = steps[i + 1];
      const gap = next ? gapText(Date.parse(next.items[0].at) - Date.parse(last.at)) : '';
      const lanes = s.items.map(e => LANE[e.kind] || 'intel');
      const lane = ['exploit', 'fix', 'finding', 'epss', 'intel'].find(l => lanes.includes(l));
      const labels = [...new Set(s.items.map(e => t(KIND_LABEL[e.kind] || e.label || e.kind)))];
      let when = fmtDay(first.at), detail;
      if (s.epss) {
        const v = s.items.map(e => Number(e.score)).filter(n => !isNaN(n));
        if (s.items.length > 1) when += ' – ' + fmtDay(last.at);
        detail = `<span class="ip-step-value">${esc(pct(last.score))}</span>${s.items.length > 1 && v.length
          ? `<span class="small muted">${esc(t('{count} readings · {low}–{high}', { count: s.items.length, low: pct(Math.min(...v)), high: pct(Math.max(...v)) }))}</span>` : ''}`;
      } else {
        const refs = [...new Set(s.items.map(e => [e.source, e.ref].filter(Boolean).join(' · ')).filter(Boolean))];
        detail = refs.length ? `<span class="small muted mono" data-no-i18n>${esc(refs.join(', '))}</span>` : '';
      }
      return `<li class="ip-step ip-lane-${lane}${s.items.some(e => e.milestone) ? ' ip-milestone' : ''}">
        <span class="ip-step-dot" aria-hidden="true"></span>${gap ? `<span class="ip-gap">${esc(gap)}</span>` : ''}
        <strong class="ip-step-label">${esc(labels.join(' · '))}</strong>
        <span class="small">${esc(when)}</span>${detail}</li>`;
    }).join('');
    return `<ol class="ip-steps" aria-label="${esc(t('Exploitability timeline'))}">${li}</ol>`;
  }

  function milestonesHtml(m) {
    return `<div class="grid cols-3 ip-milestones">${Object.keys(MILESTONE_LABEL).map(k => {
      const v = (m || {})[k];
      return `<div class="card stat"><span class="label">${esc(t(MILESTONE_LABEL[k]))}</span>
        <span class="value ip-value">${v ? esc(fmtDay(v.at)) : '—'}</span>
        <span class="hint" data-no-i18n>${v ? esc([v.source, v.ref].filter(Boolean).join(' · ')) : esc(t('Not reported'))}</span></div>`;
    }).join('')}</div>`;
  }

  function intervalsHtml(iv) {
    if (!iv) return '';
    const parts = [];
    if (iv.published_to_first_exploit_days !== null && iv.published_to_first_exploit_days !== undefined) {
      parts.push(t('First public exploit {days} days after publication', { days: iv.published_to_first_exploit_days }));
    }
    if (iv.published_to_patch_days !== null && iv.published_to_patch_days !== undefined) {
      parts.push(t('Patch {days} days after publication', { days: iv.published_to_patch_days }));
    }
    if (iv.published_to_kev_days !== null && iv.published_to_kev_days !== undefined) {
      parts.push(t('In CISA KEV {days} days after publication', { days: iv.published_to_kev_days }));
    }
    if (iv.exploit_before_patch) parts.push(t('An exploit was public before a patch was'));
    return parts.length ? `<p class="small muted mt-2">${parts.map(esc).join(' · ')}</p>` : '';
  }

  function eventsTable(events) {
    return VEYRS.table([
      { label: t('When'), cell: e => esc(fmtDate(e.at)) },
      { label: t('Event'), cell: e => `${esc(t(KIND_LABEL[e.kind] || e.label || e.kind))}${e.milestone ? ' ' + pill('st-neutral', t('Milestone')) : ''}` },
      { label: t('Source'), data: true, cell: e => `<span class="mono small">${esc(e.source || '—')}</span>` },
      { label: t('Reference'), data: true, cell: e => e.url
        ? `<a href="${esc(e.url)}" target="_blank" rel="noopener noreferrer" class="mono small">${esc(e.ref || e.url)}</a>`
        : `<span class="mono small">${esc(e.ref || (e.score !== undefined ? pct(e.score) : '—'))}</span>` },
      { label: t('Detail'), data: true, cell: e => esc(e.title || (e.new && e.new.cvss3_base_score !== undefined ? 'CVSS ' + e.new.cvss3_base_score : '') || '') },
    ], (events || []).slice().reverse(), { emptyTitle: t('No event recorded'), emptyHint: t('Nothing about this CVE has been reported yet.') });
  }

  function exploitabilityHtml(x) {
    if (!x) return '';
    const flags = [
      x.kev ? pill('st-failed', t('CISA KEV')) : '',
      x.active_exploitation ? pill('st-failed', t('Exploited in the wild')) : '',
      x.weaponized ? pill('st-warn', t('Weaponized')) : '',
      x.public_exploit ? pill('st-warn', t('Public exploit')) : '',
    ].filter(Boolean).join(' ');
    return `<p>${flags || pill('st-neutral', t('No exploit or exploitation reported'))}
      ${x.epss === null || x.epss === undefined ? '' : `<span class="small muted">${esc(t('EPSS {value}', { value: pct(x.epss) }))}</span>`}</p>`;
  }

  /* ── Priority breakdown ─────────────────────────────────────────────── */
  function bar(points, max) {
    const v = Math.max(0, Math.min(100, max > 0 ? 100 * Math.abs(points) / max : 0));
    return `<svg class="ip-bar" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true"><rect class="ip-bar-track" width="100" height="8"/><rect class="${points < 0 ? 'ip-bar-neg' : 'ip-bar-fill'}" width="${v.toFixed(1)}" height="8"/></svg>`;
  }
  function evidenceText(ev) {
    if (!ev || typeof ev !== 'object') return '';
    const keys = Object.keys(ev);
    if (!keys.length) return '';
    return keys.slice(0, 4).map(k => {
      const v = ev[k];
      const s = Array.isArray(v) ? (v.length + ' × ' + k) : (v && typeof v === 'object') ? k : `${k}: ${v}`;
      return s;
    }).join(' · ');
  }
  function breakdownHtml(b) {
    if (!b || !b.factors) {
      return `<p class="small muted">${esc(t('No breakdown recorded yet: re-score the finding to produce one.'))}</p>`;
    }
    const max = Math.max(1, ...b.factors.map(f => Math.abs(Number(f.points) || 0)));
    const providers = Object.entries(b.providers || {});
    return `<div class="grid cols-3 ip-milestones">
        <div class="card stat"><span class="label">${esc(t('Weighted base'))}</span><span class="value ip-value">${esc(VEYRS.fmtScore(b.base_score))}</span></div>
        <div class="card stat"><span class="label">${esc(t('Context factors'))}</span><span class="value ip-value">${esc((b.context_points > 0 ? '+' : '') + VEYRS.fmtScore(b.context_points))}</span></div>
        <div class="card stat"><span class="label">${esc(t('Final score'))}</span><span class="value ip-value">${esc(VEYRS.fmtScore(b.final_score))}</span><span class="hint">${esc(b.level || '')}</span></div>
      </div>
      ${VEYRS.table([
        { label: t('Factor'), cell: f => `${esc(t(f.label || f.key))}<div class="mono small muted" data-no-i18n>${esc(f.key)}</div>` },
        { label: t('Group'), cell: f => esc(t(GROUP_LABEL[f.group] || f.group)) },
        { label: t('Value'), data: true, cell: f => `<span class="mono small">${esc(Array.isArray(f.value) ? f.value.join(', ') : f.value === null || f.value === undefined ? '—' : f.value)}</span>` },
        { label: t('Effect'), num: true, cell: f => f.counted
          ? `${bar(Number(f.points) || 0, max)} <span class="mono small">${esc(((Number(f.points) || 0) > 0 ? '+' : '') + (Number(f.points) || 0).toFixed(2))}</span>`
          : pill('st-neutral', t('Counted once under {factor}', { factor: f.counted_under || '—' })) },
        { label: t('Evidence'), data: true, cell: f => `<span class="small">${esc(f.note || '')}</span>${evidenceText(f.evidence) ? `<div class="small muted">${esc(evidenceText(f.evidence))}</div>` : ''}<div class="small muted">${esc(f.source || '')}${f.confidence ? ' · ' + esc(f.confidence) : ''}</div>` },
      ], b.factors, { emptyTitle: t('No factor'), emptyHint: '' })}
      ${(b.adjustments || []).length ? `<h3 class="mt-4">${esc(t('Policy adjustments'))}</h3><ul class="small">${b.adjustments.map(a => `<li><span class="mono">${esc(a.rule)}</span> ${esc(a.note || '')}${a.to !== undefined ? ` (${esc(a.from)} → ${esc(a.to)})` : a.points !== undefined ? ` (+${esc(a.points)})` : ''}</li>`).join('')}</ul>` : ''}
      ${providers.length ? `<h3 class="mt-4">${esc(t('Factor providers'))}</h3><p>${providers.map(([n, s]) => `<span class="mono small">${esc(n)}</span> ${from(PROVIDER, s)}`).join(' ')}</p>` : ''}`;
  }

  /* ── Pages ──────────────────────────────────────────────────────────── */
  async function sourcesPage(el) {
    el.innerHTML = loading();
    let data, recent = { items: [] };
    try { data = await VEYRS.get('/intel/feed-sources'); } catch (e) { fail(e); el.innerHTML = ''; return; }
    try { recent = await VEYRS.get('/intel/history?limit=25'); } catch { /* optional */ }
    const items = data.sources || [];
    const count = f => items.filter(f).length;
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Intelligence sources'))}</h1>
        <p class="measure">${esc(t('Every source that feeds CVE, exploit and advisory intelligence: when it last synced, whether its data is fresh, how reliable it has been over 30 days, and what went wrong last.'))}</p></div>
        <div class="page-actions"><a class="btn" href="#/intel?tab=health">${esc(t('Core feeds (NVD, EPSS, KEV, CWE)'))}</a></div></div>
      <div class="grid cols-4">
        <div class="card stat"><span class="label">${esc(t('Healthy'))}</span><span class="value">${fmtNum(count(s => s.status === 'ok' && s.freshness === 'fresh'))}</span></div>
        <div class="card stat"><span class="label">${esc(t('Failing'))}</span><span class="value">${fmtNum(count(s => s.status === 'failing'))}</span></div>
        <div class="card stat"><span class="label">${esc(t('Stale'))}</span><span class="value">${fmtNum(count(s => s.enabled && s.freshness === 'stale'))}</span></div>
        <div class="card stat"><span class="label">${esc(t('Not configured'))}</span><span class="value">${fmtNum(count(s => s.status === 'not_configured'))}</span></div>
      </div>
      <div class="card mt-4">${VEYRS.table([
        { label: t('Source'), cell: s => `<a href="#/intel_plus-source/${enc(s.key)}">${esc(t(s.label))}</a><div class="small muted" data-no-i18n>${esc(s.publisher)}</div>` },
        { label: t('Status'), cell: s => statusPill(s.status) },
        { label: t('Freshness'), cell: s => `${freshPill(s.freshness)}${s.age_hours !== null ? `<div class="small muted">${esc(t('{hours} h ago', { hours: s.age_hours }))}</div>` : ''}` },
        { label: t('Last sync'), cell: s => esc(fmtDate(s.last_success_at)) },
        { label: t('Reliability'), cell: s => `${gradePill(s.reliability.grade)} <span class="small muted">${esc(pct(s.reliability.success_rate))}</span>` },
        { label: t('Items'), num: true, cell: s => fmtNum(s.items) },
        { label: t('Every'), cell: s => esc(t('{hours} h', { hours: Math.round(s.interval_minutes / 6) / 10 })) },
        { label: t('Last error'), data: true, cell: s => s.last_error ? `<span class="small">${esc(s.last_error.slice(0, 160))}</span><div class="small muted">${esc(fmtDate(s.last_error_at))}</div>` : '' },
      ], items, { emptyTitle: t('No source'), emptyHint: '' })}</div>
      <div class="card mt-4"><div class="row-between"><h2>${esc(t('Recent intelligence changes'))}</h2>
        <a class="small" href="#/intel_plus-history">${esc(t('All changes'))}</a></div>
        ${historyTable(recent.items || [])}</div>`;
  }

  function historyTable(items) {
    return VEYRS.table([
      { label: t('Recorded'), cell: h => esc(fmtDate(h.recorded_at)) },
      { label: t('CVE'), data: true, cell: h => `<a class="mono" href="#/intel_plus-cve/${enc(h.cve_id)}">${esc(h.cve_id)}</a>` },
      { label: t('Change'), cell: h => esc(t(h.label || h.kind)) },
      { label: t('Happened'), cell: h => esc(fmtDay(h.occurred_at)) },
      { label: t('Source'), data: true, cell: h => `<span class="mono small">${esc(h.source)}</span>` },
      { label: t('Reference'), data: true, cell: h => h.url ? `<a class="mono small" href="${esc(h.url)}" target="_blank" rel="noopener noreferrer">${esc(h.ref || h.url)}</a>` : `<span class="mono small">${esc(h.ref || '')}</span>` },
    ], items, { emptyTitle: t('No change recorded yet'), emptyHint: t('Changes appear after the sources have synced.') });
  }

  async function historyPage(el, _parts, params) {
    const kind = (params && params.get && params.get('kind')) || '';
    el.innerHTML = loading();
    let data;
    try { data = await VEYRS.get('/intel/history' + VEYRS.qs({ kind, limit: 300 })); } catch (e) { fail(e); el.innerHTML = ''; return; }
    const kinds = ['', 'cvss_changed', 'kev_added', 'exploit_published', 'exploitation_reported', 'advisory_published', 'patch_available', 'malicious_package'];
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Intelligence changes'))}</h1>
        <p class="measure">${esc(t('What changed about which CVE, when it happened and when VEYRS learned it.'))}</p></div>
        <div class="page-actions"><select id="ip-kind" aria-label="${esc(t('Change'))}">${kinds.map(k => `<option value="${esc(k)}"${k === kind ? ' selected' : ''}>${esc(k ? t(k.replace(/_/g, ' ')) : t('All changes'))}</option>`).join('')}</select></div></div>
      <div class="card">${historyTable(data.items || [])}</div>`;
    const sel = document.getElementById('ip-kind');
    if (sel) sel.onchange = () => VEYRS.navigate('#/intel_plus-history' + (sel.value ? '?kind=' + enc(sel.value) : ''));
  }

  async function sourcePage(el, parts) {
    const key = parts[0];
    el.innerHTML = loading();
    let s;
    try { s = await VEYRS.get('/intel/feed-sources/' + enc(key)); } catch (e) { fail(e); el.innerHTML = ''; return; }
    const rel = s.reliability || {};
    const cred = s.credential;
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t(s.label))}</h1>
        <p>${statusPill(s.status)} ${freshPill(s.freshness)} <span class="small muted" data-no-i18n>${esc(s.publisher)}</span></p></div>
        <div class="page-actions"><button class="btn btn-primary" id="ip-sync">${esc(t('Sync now'))}</button>
        <a class="btn" href="#/intel_plus">${esc(t('All sources'))}</a></div></div>
      <p class="measure">${esc(t(s.description))}</p>
      <div class="grid cols-2 mt-3">
        <div class="card"><h2>${esc(t('Status'))}</h2><dl class="kv">
          <dt>${esc(t('Last attempt'))}</dt><dd>${esc(fmtDate(s.last_attempt_at))} ${s.last_status ? pill('st-neutral', s.last_status) : ''}</dd>
          <dt>${esc(t('Last success'))}</dt><dd>${esc(fmtDate(s.last_success_at))}</dd>
          <dt>${esc(t('Records last run'))}</dt><dd>${fmtNum(s.last_records)}</dd>
          <dt>${esc(t('Items stored'))}</dt><dd>${fmtNum(s.items)}</dd>
          <dt>${esc(t('Success rate (30 days)'))}</dt><dd>${esc(pct(rel.success_rate))} · ${esc(t('{ok} of {all} runs', { ok: rel.succeeded || 0, all: rel.attempts || 0 }))} ${gradePill(rel.grade)}</dd>
          <dt>${esc(t('Consecutive failures'))}</dt><dd>${fmtNum(rel.consecutive_failures)}</dd>
          <dt>${esc(t('Next tick'))}</dt><dd>${s.due && s.due.due ? pill('st-warn', t('Due now')) : pill('st-neutral', t('Not due'))} <span class="small muted" data-no-i18n>${esc((s.due && s.due.reason) || '')}</span></dd>
          <dt>${esc(t('Last error'))}</dt><dd class="small" data-no-i18n>${esc(s.last_error || '—')}</dd>
        </dl></div>
        <div class="card"><h2>${esc(t('Configuration'))}</h2>
          <p class="small muted">${esc(t('Installation-wide: every organization reads the same intelligence. Platform administrators only.'))}</p>
          <div class="switches"><label><input type="checkbox" id="ip-enabled"${s.enabled ? ' checked' : ''}><span><span class="t">${esc(t('Enabled'))}</span></span></label></div>
          <div class="field"><label for="ip-interval">${esc(t('Interval (minutes)'))}</label><input type="number" id="ip-interval" min="60" max="43200" value="${esc(s.interval_minutes)}"></div>
          <div class="field"><label for="ip-options">${esc(t('Options (JSON)'))}</label><textarea id="ip-options" class="mono" rows="7" data-no-i18n>${esc(JSON.stringify(s.options || {}, null, 2))}</textarea></div>
          <button class="btn" id="ip-save">${esc(t('Save'))}</button>
          ${cred ? `<h3 class="mt-4">${esc(t('Credential'))}</h3>
            <p class="small">${cred.configured ? pill('st-ok', t('Configured')) : pill(cred.required ? 'st-warn' : 'st-neutral', t('Not configured'))}
              ${cred.origin ? `<span class="small muted">${esc(cred.origin === 'environment' ? t('from the environment') : t('stored encrypted'))}</span>` : ''}</p>
            <p class="small muted">${esc(cred.required ? t('This source cannot run without it.') : t('Optional: without it the source honours the anonymous rate limit.'))}</p>
            <div class="field"><label for="ip-cred">${esc(t('New value'))}</label><input type="password" id="ip-cred" autocomplete="off"></div>
            <button class="btn" id="ip-cred-save">${esc(t('Store'))}</button> <button class="btn btn-danger" id="ip-cred-clear">${esc(t('Clear'))}</button>` : ''}
          <p class="form-error" id="ip-err" hidden></p>
        </div>
      </div>
      <div class="card mt-4"><h2>${esc(t('Recent runs'))}</h2>${VEYRS.table([
        { label: t('Started'), cell: r => esc(fmtDate(r.started_at)) },
        { label: t('Status'), cell: r => pill(r.status === 'succeeded' ? 'st-ok' : r.status === 'failed' ? 'st-failed' : 'st-neutral', t(r.status)) },
        { label: t('Seen'), num: true, cell: r => fmtNum(r.records_seen) },
        { label: t('New'), num: true, cell: r => fmtNum(r.records_created) },
        { label: t('Updated'), num: true, cell: r => fmtNum(r.records_updated) },
        { label: t('Error'), data: true, cell: r => `<span class="small">${esc((r.error || '').slice(0, 200))}</span>` },
      ], s.runs || [], { emptyTitle: t('No run yet'), emptyHint: t('The hourly intelligence tick runs this source when it is due.') })}</div>`;
    const errEl = document.getElementById('ip-err');
    const showErr = e => { errEl.textContent = (e && (e.detail || e.message)) || t('Request failed.'); errEl.hidden = false; };
    document.getElementById('ip-save').onclick = async () => {
      errEl.hidden = true;
      let options;
      try { options = JSON.parse(document.getElementById('ip-options').value || '{}'); } catch { showErr({ message: t('The options are not valid JSON.') }); return; }
      try {
        await VEYRS.put('/intel/feed-sources/' + enc(key), {
          enabled: document.getElementById('ip-enabled').checked,
          interval_minutes: Number(document.getElementById('ip-interval').value), options,
        });
        VEYRS.ok(t('Saved.'));
        VEYRS.render();
      } catch (e) { showErr(e); }
    };
    document.getElementById('ip-sync').onclick = async () => {
      try { await VEYRS.post('/intel/feed-sources/' + enc(key) + '/sync', {}); VEYRS.ok(t('Sync requested: it runs within about a minute.')); }
      catch (e) { fail(e); }
    };
    const credSave = document.getElementById('ip-cred-save');
    if (credSave) {
      const send = async value => {
        try { await VEYRS.put('/intel/feed-sources/' + enc(key) + '/credential', { value }); VEYRS.ok(value ? t('Credential stored.') : t('Credential cleared.')); VEYRS.render(); }
        catch (e) { showErr(e); }
      };
      credSave.onclick = () => { const v = document.getElementById('ip-cred').value.trim(); if (v) send(v); };
      document.getElementById('ip-cred-clear').onclick = () => send(null);
    }
  }

  async function cvePage(el, parts) {
    const id = String(parts[0] || '').toUpperCase();
    el.innerHTML = loading();
    let tl = null, x = null;
    try { tl = await VEYRS.get(`/intel/cves/${enc(id)}/timeline`); } catch (e) { if (e.status !== 404) { fail(e); } }
    try { x = await VEYRS.get(`/intel/cves/${enc(id)}/exploitability`); } catch { /* shown as absent */ }
    el.innerHTML = `<div class="page-head"><div><h1 class="mono">${esc(id)}</h1>
        <p>${esc(t('Exploitability timeline'))}</p></div>
        <div class="page-actions"><a class="btn" href="#/intel/cve/${enc(id)}">${esc(t('CVE detail'))}</a></div></div>
      ${tl ? `${exploitabilityHtml(tl.exploitability)}${milestonesHtml(tl.milestones)}${intervalsHtml(tl.intervals)}
        <div class="card mt-4"><h2>${esc(t('Timeline'))}</h2>${timelineSteps(tl.events)}</div>
        <div class="card mt-4"><h2>${esc(t('Events'))}</h2>${eventsTable(tl.events)}</div>`
        : `<div class="card"><div class="empty"><strong>${esc(t('No intelligence about this CVE yet'))}</strong>${esc(t('It appears here once a source reports it.'))}</div></div>`}
      ${x ? `<div class="card mt-4"><h2>${esc(t('Advisories'))}</h2>${VEYRS.table([
        { label: t('Source'), data: true, cell: a => `<span class="mono small">${esc(a.source)}</span>` },
        { label: t('Advisory'), data: true, cell: a => a.url ? `<a class="mono small" href="${esc(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.advisory_id)}</a>` : `<span class="mono small">${esc(a.advisory_id)}</span>` },
        { label: t('Title'), cell: a => `${esc(a.title || '')}${a.kind === 'malicious' ? ' ' + pill('st-failed', t('Malicious package')) : ''}` },
        { label: t('Published'), cell: a => esc(fmtDay(a.published_at)) },
        { label: t('Patch'), cell: a => a.patch_available ? pill('st-ok', t('Available')) : pill('st-neutral', t('Not stated')) },
        { label: t('Exploited'), cell: a => a.exploited ? pill('st-failed', t('Yes')) : '' },
      ], x.advisories || [], { emptyTitle: t('No advisory'), emptyHint: '' })}</div>
      <div class="card mt-4"><h2>${esc(t('Exploit and exploitation references'))}</h2>
        <p class="small muted">${esc(t('References only: VEYRS never downloads or stores exploit code.'))}</p>${VEYRS.table([
        { label: t('Source'), data: true, cell: r => `<span class="mono small">${esc(r.source)}</span>` },
        { label: t('Reference'), data: true, cell: r => r.url ? `<a class="mono small" href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.ref_id)}</a>` : `<span class="mono small">${esc(r.ref_id)}</span>` },
        { label: t('Kind'), cell: r => esc(t(r.kind)) },
        { label: t('Title'), cell: r => esc(r.title || '') },
        { label: t('Published'), cell: r => esc(fmtDay(r.published)) },
        { label: t('Quality'), data: true, cell: r => esc([r.verified ? t('verified') : '', r.rank || '', r.type || ''].filter(Boolean).join(' · ')) },
      ], x.exploit_refs || [], { emptyTitle: t('No exploit reference'), emptyHint: '' })}</div>` : ''}`;
  }

  async function findingPage(el, parts) {
    const id = parts[0];
    el.innerHTML = loading();
    let tl, pr;
    try { [tl, pr] = await Promise.all([VEYRS.get(`/findings/${enc(id)}/timeline`), VEYRS.get(`/findings/${enc(id)}/priority`)]); }
    catch (e) { fail(e); el.innerHTML = ''; return; }
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Finding intelligence'))}</h1>
        <p>${VEYRS.statePill(tl.state)} ${pill('st-neutral', t(PHASE_LABEL[tl.phase] || tl.phase))} ${tl.cve_id ? `<a class="mono" href="#/intel_plus-cve/${enc(tl.cve_id)}">${esc(tl.cve_id)}</a>` : ''}</p></div>
        <div class="page-actions"><a class="btn" href="#/findings/${enc(id)}">${esc(t('Finding detail'))}</a></div></div>
      ${exploitabilityHtml(tl.exploitability)}${milestonesHtml(tl.milestones)}${findingIntervals(tl.finding_intervals)}
      <div class="card mt-4"><h2>${esc(t('Timeline'))}</h2>${timelineSteps(tl.events)}</div>
      <div class="card mt-4"><div class="row-between"><h2>${esc(t('Priority breakdown'))}</h2>
        ${pr.stale ? pill('st-warn', t('Stored score differs: re-score to refresh')) : ''}</div>
        <p class="small muted">${esc(t('Every factor with its effect on the 0-100 score, computed now with profile {profile}. Facts that describe the same thing are counted once.', { profile: pr.profile }))}</p>
        ${breakdownHtml(pr.live)}</div>
      <div class="card mt-4"><h2>${esc(t('Events'))}</h2>${eventsTable(tl.events)}</div>`;
  }

  const PHASE_LABEL = {
    detected: 'Detected', confirmed: 'Confirmed', exploitable: 'Exploitable', mitigated: 'Mitigated',
    remediated: 'Remediated', verified: 'Verified', accepted_risk: 'Accepted risk',
    false_positive: 'False positive', reopened: 'Reopened',
  };

  function findingIntervals(iv) {
    if (!iv) return '';
    const parts = [];
    if (iv.exploit_to_detected_days !== null && iv.exploit_to_detected_days !== undefined) {
      parts.push(t('Detected {days} days after the first public exploit', { days: iv.exploit_to_detected_days }));
    }
    if (iv.detected_to_remediated_days !== null && iv.detected_to_remediated_days !== undefined) {
      parts.push(t('Remediated {days} days after detection', { days: iv.detected_to_remediated_days }));
    }
    if (iv.exposed_while_exploited_days !== null && iv.exposed_while_exploited_days !== undefined) {
      parts.push(t('Exposed for {days} days while exploitation was known', { days: iv.exposed_while_exploited_days }));
    }
    return parts.length ? `<p class="small muted mt-2">${parts.map(esc).join(' · ')}</p>` : '';
  }

  /* ── Panels on core pages ───────────────────────────────────────────── */
  async function cvePanel(el, ctx) {
    const id = String((ctx && (ctx.cveId || (ctx.cve && ctx.cve.cve_id))) || '');
    el.innerHTML = `<h2>${esc(t('Exploitability timeline'))}</h2>${loading()}`;
    let tl;
    try { tl = await VEYRS.get(`/intel/cves/${enc(id)}/timeline`); }
    catch (e) {
      el.innerHTML = `<h2>${esc(t('Exploitability timeline'))}</h2><p class="small muted">${esc(e.status === 404 ? t('No intelligence source has reported on this CVE yet.') : (e.detail || t('Request failed.')))}</p>`;
      return;
    }
    el.innerHTML = `<div class="row-between"><h2>${esc(t('Exploitability timeline'))}</h2>
        <a class="small" href="#/intel_plus-cve/${enc(id)}">${esc(t('Full timeline'))}</a></div>
      ${exploitabilityHtml(tl.exploitability)}${timelineSteps(tl.events)}${intervalsHtml(tl.intervals)}`;
  }

  async function findingPanel(el, ctx) {
    const id = ctx && ctx.id;
    el.innerHTML = `<h2>${esc(t('Priority breakdown'))}</h2>${loading()}`;
    let pr, tl;
    try { [pr, tl] = await Promise.all([VEYRS.get(`/findings/${enc(id)}/priority`), VEYRS.get(`/findings/${enc(id)}/timeline`)]); }
    catch (e) { el.innerHTML = `<h2>${esc(t('Priority breakdown'))}</h2><p class="small muted">${esc(e.detail || t('Request failed.'))}</p>`; return; }
    const counted = (pr.live.factors || []).filter(f => f.counted && Number(f.points) !== 0)
      .sort((a, b) => Math.abs(b.points) - Math.abs(a.points)).slice(0, 6);
    const max = Math.max(1, ...counted.map(f => Math.abs(Number(f.points) || 0)));
    el.innerHTML = `<div class="row-between"><h2>${esc(t('Priority breakdown'))}</h2>
        <a class="small" href="#/intel_plus-finding/${enc(id)}">${esc(t('Every factor and the timeline'))}</a></div>
      <p>${pill('st-neutral', t(PHASE_LABEL[tl.phase] || tl.phase))} ${exploitabilityHtml(tl.exploitability)}</p>
      ${VEYRS.table([
        { label: t('Factor'), cell: f => esc(t(f.label || f.key)) },
        { label: t('Effect'), num: true, cell: f => `${bar(Number(f.points) || 0, max)} <span class="mono small">${esc(((Number(f.points) || 0) > 0 ? '+' : '') + (Number(f.points) || 0).toFixed(2))}</span>` },
        { label: t('Evidence'), data: true, cell: f => `<span class="small">${esc(f.note || evidenceText(f.evidence) || '')}</span>` },
      ], counted, { emptyTitle: t('No factor'), emptyHint: '' })}
      ${timelineSteps(tl.events)}`;
  }

  /* ── Registration ───────────────────────────────────────────────────── */
  VEYRS.registerModule({
    key: 'intel_plus',
    nav: [
      { group: 'intelligence', path: 'intel_plus', label: 'Sources health', ico: 'intel', perm: 'intel:read' },
      { group: 'intelligence', path: 'intel_plus-history', label: 'Intelligence changes', ico: 'changes', perm: 'cve:read' },
    ],
    routes: {
      intel_plus: sourcesPage,
      'intel_plus-source': sourcePage,
      'intel_plus-history': historyPage,
      'intel_plus-cve': cvePage,
      'intel_plus-finding': findingPage,
    },
    panels: { 'cve-detail': cvePanel, 'finding-detail': findingPanel },
    findingStates: ['confirmed', 'exploitable', 'mitigated', 'reopened'],
  });
})();
