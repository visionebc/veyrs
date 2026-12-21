/* VEYRS Console -- Security events module.
 *
 * Event search (VQL), source health and intake, entity risk, and the
 * configuration of trusted networks, retention and maintenance windows.
 * Plain JS + SVG on the console contract (window.VEYRS): no framework, no
 * inline style or handler, every value escaped, every UI string through
 * VEYRS.t and listed in i18n/en/events.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('events module: the console core (window.VEYRS) is not loaded');
    return;
  }

  /* ── Small helpers ──────────────────────────────────────────────────── */

  const esc = VEYRS.esc;
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const fmtNum = n => (n === null || n === undefined || n === '' || !isFinite(Number(n)))
    ? (n === null || n === undefined || n === '' ? '—' : esc(n)) : Number(n).toLocaleString();
  const fmtPct = r => (r === null || r === undefined || !isFinite(Number(r))) ? '—' : (Number(r) * 100).toFixed(1) + '%';
  const trunc = (s, n) => { const v = String(s); return v.length > n ? v.slice(0, n - 1) + '…' : v; };
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  // Sources, trusted networks, settings and maintenance windows are changed with
  // `event:admin` on the API (features/events/api.py `Admin`): gate on that.
  const canAdmin = () => can('event:admin');
  const qp = (params, k) => {
    if (!params) return null;
    if (typeof params.get === 'function') return params.get(k);
    return params[k] === undefined ? null : params[k];
  };
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || VEYRS.t('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const enc = encodeURIComponent;
  const splitList = s => String(s || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
  const lsGet = (k, dflt) => { try { const v = JSON.parse(localStorage.getItem(k)); return v === null ? dflt : v; } catch { return dflt; } };
  const lsSet = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* private mode: works, forgets */ } };
  const niceMax = v => { if (v <= 0) return 1; const p = Math.pow(10, Math.floor(Math.log10(v))); const r = v / p; return (r <= 1 ? 1 : r <= 2 ? 2 : r <= 5 ? 5 : 10) * p; };
  const loading = () => `<div class="loading">${esc(VEYRS.t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const yesNo = b => (b ? esc(VEYRS.t('Yes')) : esc(VEYRS.t('No')));
  let seq = 0;
  const uid = p => p + (++seq);

  /* Risk-score bands (0-100) -- the same cuts as riskBand() in app.js. */
  function sevBand(n) {
    const v = Number(n);
    if (n === null || n === undefined || n === '' || !isFinite(v)) return null;
    return v >= 90 ? 'critical' : v >= 70 ? 'high' : v >= 40 ? 'medium' : v >= 10 ? 'low' : 'informational';
  }
  function sevCell(n) {
    const b = sevBand(n);
    if (!b) return esc(n === null || n === undefined ? '—' : n);
    return `${VEYRS.sevPill(b)} <span class="muted small">${esc(n)}</span>`;
  }

  /* Run fn once the element exists. modal() builds its DOM synchronously, but
     a loader may wrap it; one deferred retry covers that. */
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

  /* A form in a modal that survives a refusal: on an API error the toast says
     why and the dialog reopens with what was typed. Values are read live from
     the form, so this does not depend on what modal() resolves with. */
  async function formModal({ title, submitLabel, initial, body, onOpen, submit }) {
    let values = initial;
    for (;;) {
      const fid = uid('evform');
      let live = values;
      const p = VEYRS.modal({
        title, wide: true, dismiss: VEYRS.t('Cancel'),
        body: `<div id="${fid}">${body(values)}</div>`,
        actions: [{ label: submitLabel, cls: 'btn-primary' }],
      });
      whenPresent(fid, root => {
        const sync = () => { live = collect(root); };
        sync();
        root.addEventListener('input', sync);
        root.addEventListener('change', sync);
        if (onOpen) onOpen(root);
      });
      const r = await p;
      if (r === null || r === undefined) return null;
      const f = (r && typeof r === 'object' && Object.keys(r).length) ? r : live;
      try { return await submit(f); } catch (e) { fail(e); values = f; }
    }
  }
  const invalid = msg => { const e = new Error(msg); e.detail = msg; return e; };

  async function confirmDelete(title, text) {
    const r = await VEYRS.modal({
      title, body: `<p>${esc(text)}</p>`, dismiss: VEYRS.t('Cancel'),
      actions: [{ label: VEYRS.t('Delete'), cls: 'btn-danger' }],
    });
    return r !== null && r !== undefined;
  }

  /* ── JSON tree (escaped; nested objects fold) ───────────────────────── */

  function jsonScalar(x) {
    if (x === null || x === undefined) return '<span class="ev-jnull">null</span>';
    if (typeof x === 'string') return `<span class="ev-jstr">"${esc(x)}"</span>`;
    if (typeof x === 'object') return `<span class="ev-jstr">${esc(trunc(JSON.stringify(x), 400))}</span>`;
    return `<span class="ev-jnum">${esc(String(x))}</span>`;
  }
  function jsonEntries(obj, depth) {
    const entries = Array.isArray(obj) ? obj.map((x, i) => [String(i), x]) : Object.entries(obj);
    if (!entries.length) return `<li class="muted">${Array.isArray(obj) ? esc(VEYRS.t('(empty list)')) : esc(VEYRS.t('(empty object)'))}</li>`;
    return entries.map(([k, x]) => {
      const key = `<span class="ev-jk">${esc(k)}</span>`;
      if (x !== null && typeof x === 'object' && depth < 16) {
        const n = Array.isArray(x) ? x.length : Object.keys(x).length;
        const meta = Array.isArray(x) ? esc(VEYRS.t('{n} items', { n })) : esc(VEYRS.t('{n} keys', { n }));
        return `<li><details${depth < 1 ? ' open' : ''}><summary>${key} <span class="muted">${meta}</span></summary>
          <ul>${jsonEntries(x, depth + 1)}</ul></details></li>`;
      }
      return `<li>${key}<span class="muted">:</span> ${jsonScalar(x)}</li>`;
    }).join('');
  }
  function jsonTree(v) {
    if (v === null || v === undefined || typeof v !== 'object') return `<div class="ev-json">${jsonScalar(v)}</div>`;
    return `<div class="ev-json"><ul>${jsonEntries(v, 0)}</ul></div>`;
  }

  /* ── Event detail ───────────────────────────────────────────────────── */

  async function openEvent(id, ts) {
    let d;
    try { d = await VEYRS.api(`/events/${enc(id)}${ts ? '?ts=' + enc(String(ts)) : ''}`); } catch (e) { return fail(e); }
    const kv = [
      [VEYRS.t('Time'), fmtDate(d.ts)],
      [VEYRS.t('Ingested'), fmtDate(d.ingested_at)],
      [VEYRS.t('Severity'), sevCell(d.severity)],
      [VEYRS.t('Message'), `<span class="pre-wrap">${esc(d.message || '—')}</span>`],
      [VEYRS.t('Dataset'), esc(d.dataset || '—')],
      [VEYRS.t('Source'), esc(d.source_name || d.source_id || '—')],
      [VEYRS.t('Asset'), d.asset_id ? `<span class="mono">${esc(d.asset_id)}</span>` : '—'],
      [VEYRS.t('In a maintenance window'), yesNo(d.in_maintenance)],
      [VEYRS.t('From a trusted network'), yesNo(d.trusted_source)],
      [VEYRS.t('Occurrences'), fmtNum(d.event_count)],
      [VEYRS.t('Fingerprint'), d.fingerprint ? `<span class="mono small">${esc(d.fingerprint)}</span>` : '—'],
      [VEYRS.t('Event ID'), `<span class="mono small">${esc(d.id)}</span>`],
    ];
    const body = `<dl class="kv">${kv.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>
      <h3 class="sub-h">${esc(VEYRS.t('Normalized document'))}</h3>${jsonTree(d.doc || {})}
      <h3 class="sub-h">${esc(VEYRS.t('Raw record'))}</h3>
      ${d.raw ? `<pre class="ev-raw mono pre-wrap">${esc(d.raw)}</pre>` : `<p class="muted small">${esc(VEYRS.t('No raw record was kept for this event.'))}</p>`}`;
    await VEYRS.modal({ title: VEYRS.t('Event detail'), body, wide: true, dismiss: VEYRS.t('Close') });
  }

  /* ══ Event search ═══════════════════════════════════════════════════ */

  const HISTORY_LS = 'veyrs.events.history';
  const COLUMNS_LS = 'veyrs.events.columns';
  const SERIES_MAX = 8;

  const presets = () => [
    ['-15m', VEYRS.t('Last 15 minutes')], ['-1h', VEYRS.t('Last hour')], ['-4h', VEYRS.t('Last 4 hours')],
    ['-24h', VEYRS.t('Last 24 hours')], ['-7d', VEYRS.t('Last 7 days')], ['-30d', VEYRS.t('Last 30 days')],
    ['custom', VEYRS.t('Custom range')],
  ];
  const history = () => { const h = lsGet(HISTORY_LS, []); return Array.isArray(h) ? h.filter(x => typeof x === 'string') : []; };
  function pushHistory(q) { lsSet(HISTORY_LS, [q].concat(history().filter(x => x !== q)).slice(0, 20)); }
  const hiddenCols = () => { const h = lsGet(COLUMNS_LS, []); return new Set(Array.isArray(h) ? h : []); };

  function insertAtCursor(ta, text) {
    const s = ta.selectionStart ?? ta.value.length, e = ta.selectionEnd ?? s;
    const before = ta.value.slice(0, s), after = ta.value.slice(e);
    const pad = before && !/\s$/.test(before) ? ' ' : '';
    const ins = pad + text + (after && !/^\s/.test(after) ? ' ' : '');
    ta.value = before + ins + after;
    const pos = before.length + ins.length;
    ta.focus();
    ta.setSelectionRange(pos, pos);
  }

  async function searchPage(el, _parts, params) {
    const initialQ = qp(params, 'q') || '';
    const range0 = qp(params, 'earliest') ? 'custom' : '-24h';
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Event search'))}</h1>
        <p>${esc(VEYRS.t('Search normalized security events with VQL: filter, aggregate and chart across every source that sends to VEYRS.'))}</p></div></div>
      <div class="ev-search">
        <section class="card">
          <div class="field">
            <label class="lbl" for="ev-q">${esc(VEYRS.t('VQL query'))}</label>
            <textarea id="ev-q" class="mono ev-editor" spellcheck="false" autocomplete="off" aria-describedby="ev-q-help ev-q-err"
              placeholder="${esc(VEYRS.t('severity >= 70 | stats count by source_name'))}">${esc(initialQ)}</textarea>
            <span class="hint" id="ev-q-help">${esc(VEYRS.t('Ctrl+Enter or Cmd+Enter runs the query. Click a field on the right to insert it.'))}</span>
          </div>
          <div id="ev-q-err" aria-live="polite"></div>
          <div class="filters ev-controls">
            <label class="filter-inline">${esc(VEYRS.t('Time range'))}
              <select id="ev-range">${presets().map(([v, l]) => `<option value="${esc(v)}"${v === range0 ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label>
            <span class="row" id="ev-custom"${range0 === 'custom' ? '' : ' hidden'}>
              <label class="filter-inline">${esc(VEYRS.t('Earliest'))}
                <input id="ev-earliest" value="${esc(qp(params, 'earliest') || '')}" placeholder="${esc(VEYRS.t('-2h or 2026-01-01T00:00:00Z'))}"></label>
              <label class="filter-inline">${esc(VEYRS.t('Latest'))}
                <input id="ev-latest" value="${esc(qp(params, 'latest') || '')}" placeholder="${esc(VEYRS.t('now'))}"></label>
            </span>
            <label class="filter-inline">${esc(VEYRS.t('Recent queries'))}
              <select id="ev-hist"></select></label>
            <span class="spacer"></span>
            <button type="button" class="btn btn-primary" id="ev-run">${esc(VEYRS.t('Run'))}</button>
          </div>
        </section>
        <aside class="card ev-side" aria-labelledby="ev-fields-h">
          <h2 id="ev-fields-h">${esc(VEYRS.t('Fields'))}</h2>
          <input type="search" id="ev-ffilter" aria-label="${esc(VEYRS.t('Filter fields'))}" placeholder="${esc(VEYRS.t('Filter fields'))}">
          <ul class="ev-fields" id="ev-fields"><li class="muted small">${esc(VEYRS.t('Loading fields…'))}</li></ul>
        </aside>
      </div>
      <div id="ev-out" aria-live="polite"></div>`;

    const qEl = el.querySelector('#ev-q'), out = el.querySelector('#ev-out'), errBox = el.querySelector('#ev-q-err');
    const rangeEl = el.querySelector('#ev-range'), custom = el.querySelector('#ev-custom');
    const histEl = el.querySelector('#ev-hist'), runBtn = el.querySelector('#ev-run');
    let last = null;                                   // last successful result, for the column picker

    const drawHistory = () => {
      const h = history();
      histEl.innerHTML = `<option value="">${h.length ? esc(VEYRS.t('Choose a recent query')) : esc(VEYRS.t('No recent queries'))}</option>`
        + h.map((q, i) => `<option value="${i}">${esc(trunc(q.replace(/\s+/g, ' '), 90))}</option>`).join('');
      histEl.disabled = !h.length;
    };
    drawHistory();
    histEl.addEventListener('change', () => {
      const q = history()[Number(histEl.value)];
      if (histEl.value !== '' && q !== undefined) { qEl.value = q; qEl.focus(); }
      histEl.value = '';
    });
    rangeEl.addEventListener('change', () => { custom.hidden = rangeEl.value !== 'custom'; });

    /* Fields side list */
    let fields = [];
    const fieldList = el.querySelector('#ev-fields'), ff = el.querySelector('#ev-ffilter');
    const drawFields = () => {
      const f = ff.value.trim().toLowerCase();
      const rows = fields.filter(x => !f || String(x.name).toLowerCase().includes(f) || String(x.description || '').toLowerCase().includes(f));
      fieldList.innerHTML = rows.length ? rows.map(x => `<li><button type="button" class="ev-field" data-f="${esc(x.name)}"
          title="${esc(x.description || '')}" aria-label="${esc(VEYRS.t('Insert field {name}', { name: x.name }))}">
          <span class="mono">${esc(x.name)}</span><span class="muted small">${esc(x.type || '')}</span></button></li>`).join('')
        : `<li class="muted small">${esc(VEYRS.t('No field matches.'))}</li>`;
    };
    ff.addEventListener('input', drawFields);
    fieldList.addEventListener('click', e => {
      const b = e.target.closest('button[data-f]');
      if (b) insertAtCursor(qEl, b.dataset.f);
    });
    VEYRS.api('/events/fields').then(d => { fields = (d && d.items) || []; drawFields(); })
      .catch(() => { fieldList.innerHTML = `<li class="muted small">${esc(VEYRS.t('The field list could not be loaded.'))}</li>`; });

    function showQueryError(query, e) {
      const d = (e && e.data) || {};
      const msg = d.message || e.detail || VEYRS.t('The query could not be parsed.');
      let caret = '';
      const pos = Number(d.position);
      if (d.position !== undefined && d.position !== null && isFinite(pos) && pos >= 0) {
        const p = Math.min(pos, query.length);
        const start = query.lastIndexOf('\n', p - 1) + 1;
        const endNl = query.indexOf('\n', p);
        const line = query.slice(start, endNl === -1 ? query.length : endNl);
        const lineNo = query.slice(0, start).split('\n').length, col = p - start + 1;
        caret = `<pre class="ev-caret mono" aria-hidden="true">${esc(line)}\n${' '.repeat(p - start)}<b>^</b></pre>
          <span class="small">${esc(VEYRS.t('Line {line}, column {col}', { line: lineNo, col }))}</span>`;
        qEl.focus();
        qEl.setSelectionRange(p, Math.min(p + 1, query.length));
      }
      errBox.innerHTML = `<div class="form-error" role="alert"><strong>${esc(VEYRS.t('Query error'))}</strong> ${esc(msg)}${caret}</div>`;
    }

    async function run() {
      const query = qEl.value.trim();
      errBox.innerHTML = '';
      if (!query) { errBox.innerHTML = `<div class="form-error" role="alert">${esc(VEYRS.t('Write a query first.'))}</div>`; qEl.focus(); return; }
      const body = { query };
      if (rangeEl.value === 'custom') {
        const a = el.querySelector('#ev-earliest').value.trim(), b = el.querySelector('#ev-latest').value.trim();
        if (a) body.earliest = a;
        if (b) body.latest = b;
      } else {
        body.earliest = rangeEl.value;
      }
      runBtn.disabled = true;
      out.innerHTML = loading();
      try {
        last = await call('POST', '/events/search', body);
        pushHistory(query);
        drawHistory();
        renderResult();
      } catch (e) {
        out.innerHTML = '';
        if (e && e.status === 422) showQueryError(query, e); else fail(e);
      } finally { runBtn.disabled = false; }
    }
    runBtn.addEventListener('click', run);
    qEl.addEventListener('keydown', e => {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); }
    });

    function renderResult() {
      const r = last || {};
      const st = r.stats || {}, plan = r.plan || {};
      const stats = `<div class="row ev-stats small">
          <span>${esc(VEYRS.t('{n} rows', { n: fmtNum(st.row_count ?? (r.rows || []).length) }))}</span>
          ${st.truncated ? `<span class="pill st-warn" title="${esc(VEYRS.t('The result hit the row limit; narrow the query or the time range.'))}">${esc(VEYRS.t('Truncated'))}</span>` : ''}
          <span>${esc(VEYRS.t('{ms} ms', { ms: fmtNum(st.elapsed_ms) }))}</span>
          <span>${fmtDate(st.earliest)} → ${fmtDate(st.latest)}</span></div>
        <details class="why ev-plan"><summary>${esc(VEYRS.t('Query plan'))}</summary><div>
          <dl class="kv">
            <dt>${esc(VEYRS.t('Backend'))}</dt><dd>${esc(plan.backend || '—')}</dd>
            <dt>${esc(VEYRS.t('Stages'))}</dt><dd>${fmtNum(plan.stages)}</dd>
            <dt>${esc(VEYRS.t('Commands'))}</dt><dd>${(plan.commands || []).map(c => `<span class="mono">${esc(c)}</span>`).join(' → ') || '—'}</dd>
          </dl>
          ${plan.sql ? `<pre class="ev-raw mono pre-wrap">${esc(plan.sql)}</pre>` : ''}</div></details>`;
      if (r.kind === 'timechart') {
        out.innerHTML = stats + `<section class="card mt-3">${timechart(r.timechart || {})}</section>`;
        return;
      }
      out.innerHTML = stats + `<div id="ev-cols"></div><div id="ev-table"></div>`;
      drawPicker();
      drawTable();
    }

    function drawPicker() {
      const cols = (last && last.columns) || [];
      const box = out.querySelector('#ev-cols');
      if (!box || !cols.length) return;
      const hid = hiddenCols();
      const shown = cols.filter(c => !hid.has(c)).length || cols.length;
      box.innerHTML = `<details class="ev-colpick"><summary>${esc(VEYRS.t('Columns ({shown} of {total})', { shown, total: cols.length }))}</summary>
        <div class="checkgrid">${cols.map(c => `<label><input type="checkbox" data-col="${esc(c)}"${hid.has(c) ? '' : ' checked'}><span class="mono">${esc(c)}</span></label>`).join('')}</div></details>`;
      box.addEventListener('change', e => {
        const cb = e.target.closest('input[data-col]');
        if (!cb) return;
        const h = hiddenCols();
        if (cb.checked) h.delete(cb.dataset.col); else h.add(cb.dataset.col);
        lsSet(COLUMNS_LS, [...h]);
        const sum = box.querySelector('summary');
        const n = cols.filter(c => !h.has(c)).length || cols.length;
        if (sum) sum.textContent = VEYRS.t('Columns ({shown} of {total})', { shown: n, total: cols.length });
        drawTable();
      });
    }

    function drawTable() {
      const box = out.querySelector('#ev-table');
      if (!box) return;
      const cols = (last && last.columns) || [], rows = (last && last.rows) || [];
      if (!rows.length) { box.innerHTML = empty(VEYRS.t('No events match'), VEYRS.t('Nothing matched this query in the selected time range.')); return; }
      const hid = hiddenCols();
      let vis = cols.map((_, i) => i).filter(i => !hid.has(cols[i]));
      if (!vis.length) vis = cols.map((_, i) => i);
      const idI = cols.indexOf('id'), tsI = cols.indexOf('ts');
      const numeric = cols.map((c, i) => c !== 'severity' && rows.some(r => r[i] !== null && r[i] !== undefined)
        && rows.every(r => r[i] === null || r[i] === undefined || typeof r[i] === 'number'));
      box.innerHTML = `<div class="table-wrap"><table>
        <thead><tr>${vis.map(i => `<th scope="col" class="${numeric[i] ? 'num' : ''}">${esc(cols[i])}</th>`).join('')}</tr></thead>
        <tbody>${rows.map((row, ri) => {
          const open = idI >= 0 && row[idI];
          return `<tr${open ? ` class="clickable" tabindex="0" data-ri="${ri}" title="${esc(VEYRS.t('Open event detail'))}"` : ''}>${
            vis.map(i => `<td class="${numeric[i] ? 'num' : ''}">${cellHtml(cols[i], row[i])}</td>`).join('')}</tr>`;
        }).join('')}</tbody></table></div>`;
      box.querySelector('tbody').addEventListener('click', e => {
        const tr = e.target.closest('tr[data-ri]');
        if (!tr) return;
        const row = rows[Number(tr.dataset.ri)];
        if (row) openEvent(row[idI], tsI >= 0 ? row[tsI] : null);
      });
    }

    if (initialQ) run();
  }

  function cellHtml(col, v) {
    if (v === null || v === undefined || v === '') return '<span class="muted">—</span>';
    if (col === 'severity') return sevCell(v);
    if ((col === 'ts' || /_at$/.test(col)) && typeof v === 'string' && !isNaN(Date.parse(v))) return fmtDate(v);
    if (typeof v === 'boolean') return yesNo(v);
    if (typeof v === 'number') return fmtNum(v);
    if (typeof v === 'object') return `<span class="mono small">${esc(trunc(JSON.stringify(v), 200))}</span>`;
    return esc(trunc(v, 300));
  }

  /* ── Time chart (SVG lines over buckets) ────────────────────────────── */

  function fmtTick(iso, span) {
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    return Number(span) < 86400
      ? d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
      : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
  }

  function timechart(tc) {
    const buckets = tc.buckets || [];
    const allSeries = (tc.series || []).filter(s => s && Array.isArray(s.values));
    if (!buckets.length || !allSeries.length) return empty(VEYRS.t('Nothing to chart'), VEYRS.t('The query returned no buckets.'));
    const series = allSeries.slice(0, SERIES_MAX);
    const known = series.flatMap(s => s.values.filter(v => v !== null && v !== undefined && isFinite(v)).map(Number));
    if (!known.length) return empty(VEYRS.t('Nothing to chart'), VEYRS.t('Every bucket is empty.'));
    const W = 720, H = 240, L = 52, R = 16, T = 12, B = 30, n = buckets.length;
    const lo = Math.min(0, ...known), hi = niceMax(Math.max(...known, 0)) || 1;
    const x = i => (n === 1 ? L + (W - L - R) / 2 : L + i / (n - 1) * (W - L - R));
    const y = v => T + (1 - (v - lo) / ((hi - lo) || 1)) * (H - T - B);
    const ticks = [0, 1, 2, 3, 4].map(k => lo + (hi - lo) * k / 4);
    const grid = ticks.map(v => `<line x1="${L}" x2="${W - R}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}" class="grid-l"/>
      <text x="${L - 8}" y="${(y(v) + 3.5).toFixed(1)}" text-anchor="end" class="axis-t">${esc(fmtNum(Math.round(v * 100) / 100))}</text>`).join('');
    const lines = series.map((s, si) => {
      const cls = 'ev-s' + (si % SERIES_MAX);
      const segs = []; let cur = [];
      buckets.forEach((_, i) => {
        const v = s.values[i];
        if (v === null || v === undefined || !isFinite(v)) { if (cur.length) segs.push(cur); cur = []; } else cur.push([x(i), y(Number(v))]);
      });
      if (cur.length) segs.push(cur);
      return segs.map(sg => {
        if (sg.length === 1) return `<circle cx="${sg[0][0].toFixed(1)}" cy="${sg[0][1].toFixed(1)}" r="3" class="ev-dot ${cls}"/>`;
        const d = sg.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
        const area = series.length === 1
          ? `<path d="${d} L${sg[sg.length - 1][0].toFixed(1)} ${y(Math.max(lo, 0)).toFixed(1)} L${sg[0][0].toFixed(1)} ${y(Math.max(lo, 0)).toFixed(1)} Z" fill="currentColor" class="ev-area ${cls}"/>` : '';
        return `${area}<path d="${d}" fill="none" class="ev-line ${cls}"/>`;
      }).join('');
    }).join('');
    const colW = n === 1 ? (W - L - R) : (W - L - R) / (n - 1);
    const hits = buckets.map((b, i) => {
      const tip = [fmtTick(b, tc.span_seconds)].concat(series.map(s => `${s.name}: ${s.values[i] === null || s.values[i] === undefined ? '—' : Number(s.values[i]).toLocaleString()}`));
      const x0 = Math.max(L, x(i) - colW / 2), x1 = Math.min(W - R, x(i) + colW / 2);
      return `<rect x="${x0.toFixed(1)}" y="${T}" width="${Math.max(1, x1 - x0).toFixed(1)}" height="${H - T - B}" class="hit" data-tip="${tip.map(esc).join('&#10;')}"/>`;
    }).join('');
    const xl = [...new Set([0, Math.floor((n - 1) / 2), n - 1])].map(i => `<text x="${x(i).toFixed(1)}" y="${H - 8}"
      text-anchor="${n === 1 ? 'middle' : i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle'}" class="axis-t">${esc(fmtTick(buckets[i], tc.span_seconds))}</text>`).join('');
    const legend = `<div class="legend">${series.map((s, si) => {
      const total = s.values.reduce((a, v) => a + (v === null || v === undefined || !isFinite(v) ? 0 : Number(v)), 0);
      return `<span><i class="sw ev-sw ev-s${si % SERIES_MAX}"></i>${esc(s.name)}<b>${fmtNum(Math.round(total * 100) / 100)}</b></span>`;
    }).join('')}</div>`;
    const more = allSeries.length > SERIES_MAX
      ? `<p class="chart-note">${esc(VEYRS.t('Showing the first {shown} of {total} series.', { shown: SERIES_MAX, total: allSeries.length }))}</p>` : '';
    const head = [VEYRS.t('Bucket')].concat(series.map(s => String(s.name)));
    const rows = buckets.map((b, i) => [esc(fmtTick(b, tc.span_seconds))].concat(series.map(s => fmtNum(s.values[i]))));
    return `<h2>${esc(VEYRS.t('Time chart'))}</h2>${legend}
      <svg class="trend" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(VEYRS.t('Time chart of {n} series over {b} buckets', { n: series.length, b: n }))}">
        ${grid}<line x1="${L}" x2="${W - R}" y1="${H - B}" y2="${H - B}" class="axis-l"/>${lines}${xl}${hits}</svg>
      ${more}<p class="chart-note">${esc(VEYRS.t('Gaps are buckets with no value, not zeros. Bucket span: {s} s.', { s: fmtNum(tc.span_seconds) }))}</p>
      ${dataTable(head, rows)}`;
  }

  /* Every bucket as a table, behind a disclosure: app.js chartData() when it
     exists (cells are HTML there, so they arrive escaped), else the same shape. */
  function dataTable(head, rows) {
    if (typeof VEYRS.chartData === 'function') return VEYRS.chartData(head, rows);
    if (!rows.length) return '';
    return `<details class="chart-data"><summary>${esc(VEYRS.t('Show data'))}</summary><div class="table-wrap mt-2"><table>
      <thead><tr>${head.map((h, i) => `<th class="${i ? 'num' : ''}">${esc(h)}</th>`).join('')}</tr></thead>
      <tbody>${rows.map(r => `<tr>${r.map((c, i) => `<td class="${i ? 'num' : ''}">${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div></details>`;
  }

  /* ══ Sources ════════════════════════════════════════════════════════ */

  const STATUS_CLS = { healthy: 'st-ok', degraded: 'st-warn', silent: 'st-failed', never: 'st-neutral', disabled: 'st-cancelled' };
  const statusLabel = s => ({
    healthy: VEYRS.t('Healthy'), degraded: VEYRS.t('Degraded'), silent: VEYRS.t('Silent'),
    never: VEYRS.t('Never seen'), disabled: VEYRS.t('Disabled'),
  }[s] || String(s || VEYRS.t('Unknown')));
  const statusPill = s => `<span class="pill ${STATUS_CLS[s] || 'st-neutral'}">${esc(statusLabel(s))}</span>`;
  const FIELD_MAP_KINDS = ['json', 'webhook'];

  function sourceForm(v, kinds) {
    const showMap = FIELD_MAP_KINDS.includes(v.kind);
    return `<div class="grid2">
        <div class="field"><label class="lbl" for="evf-name">${esc(VEYRS.t('Name'))}<span class="req">*</span></label>
          <input id="evf-name" name="name" required value="${esc(v.name)}"></div>
        <div class="field"><label class="lbl" for="evf-kind">${esc(VEYRS.t('Kind'))}</label>
          <select id="evf-kind" name="kind">${kinds.map(k => `<option value="${esc(k)}"${k === v.kind ? ' selected' : ''}>${esc(k)}</option>`).join('')}</select></div>
      </div>
      <div class="field"><label class="lbl" for="evf-desc">${esc(VEYRS.t('Description'))}</label>
        <input id="evf-desc" name="description" value="${esc(v.description)}"></div>
      <div class="field"><label class="lbl" for="evf-ips">${esc(VEYRS.t('Sender IPs and CIDRs'))}</label>
        <textarea id="evf-ips" name="sender_ips" rows="3" placeholder="192.0.2.10, 198.51.100.0/24">${esc(v.sender_ips)}</textarea>
        <span class="hint">${esc(VEYRS.t('Comma or newline separated. Events from addresses no source lists are counted as unknown senders.'))}</span></div>
      <div class="grid2">
        <div class="field"><label class="lbl" for="evf-ds">${esc(VEYRS.t('Dataset'))}</label>
          <input id="evf-ds" name="dataset" value="${esc(v.dataset)}" placeholder="${esc(VEYRS.t('firewall'))}"></div>
        <div class="field"><label class="lbl" for="evf-tz">${esc(VEYRS.t('Timezone'))}</label>
          <input id="evf-tz" name="timezone" value="${esc(v.timezone)}" placeholder="UTC"></div>
        <div class="field"><label class="lbl" for="evf-int">${esc(VEYRS.t('Expected interval (minutes)'))}</label>
          <input id="evf-int" name="expected_interval_minutes" type="number" min="1" step="1" value="${esc(v.expected_interval_minutes)}">
          <span class="hint">${esc(VEYRS.t('A source quiet for longer than this is reported as degraded or silent.'))}</span></div>
        <div class="field"><span class="lbl">${esc(VEYRS.t('State'))}</span>
          <label class="check"><input type="checkbox" name="enabled"${v.enabled ? ' checked' : ''}> ${esc(VEYRS.t('Enabled: accept events from this source'))}</label></div>
      </div>
      <div class="field" id="evf-fm-wrap"${showMap ? '' : ' hidden'}><label class="lbl" for="evf-fm">${esc(VEYRS.t('Field map (JSON)'))}</label>
        <textarea id="evf-fm" name="field_map" class="mono" rows="5" placeholder="${esc('{"src": "source.ip", "msg": "message"}')}">${esc(v.field_map)}</textarea>
        <span class="hint">${esc(VEYRS.t('Maps keys of the incoming JSON to normalized field names.'))}</span></div>`;
  }
  const sourceToForm = s => ({
    name: s.name || '', kind: s.kind || '', description: s.description || '',
    sender_ips: (s.sender_ips || []).join('\n'), dataset: s.dataset || '', timezone: s.timezone || '',
    expected_interval_minutes: s.expected_interval_minutes ?? '', enabled: s.enabled !== false,
    field_map: s.field_map && Object.keys(s.field_map).length ? JSON.stringify(s.field_map, null, 2) : '',
  });
  function sourcePayload(f) {
    const name = String(f.name || '').trim();
    if (!name) throw invalid(VEYRS.t('A source needs a name.'));
    const out = { name, kind: f.kind, description: String(f.description || '').trim(), enabled: !!f.enabled, sender_ips: splitList(f.sender_ips) };
    if (String(f.dataset || '').trim()) out.dataset = f.dataset.trim();
    if (String(f.timezone || '').trim()) out.timezone = f.timezone.trim();
    const iv = String(f.expected_interval_minutes ?? '').trim();
    if (iv) {
      if (!(Number(iv) > 0)) throw invalid(VEYRS.t('The expected interval must be a positive number of minutes.'));
      out.expected_interval_minutes = Math.round(Number(iv));
    } else out.expected_interval_minutes = null;
    if (FIELD_MAP_KINDS.includes(f.kind)) {
      const raw = String(f.field_map || '').trim();
      try { out.field_map = raw ? JSON.parse(raw) : {}; } catch { throw invalid(VEYRS.t('The field map is not valid JSON.')); }
      if (!out.field_map || typeof out.field_map !== 'object' || Array.isArray(out.field_map)) throw invalid(VEYRS.t('The field map must be a JSON object.'));
    }
    return out;
  }
  const wireKind = root => {
    const k = root.querySelector('#evf-kind'), w = root.querySelector('#evf-fm-wrap');
    if (k && w) k.addEventListener('change', () => { w.hidden = !FIELD_MAP_KINDS.includes(k.value); });
  };

  async function sourcesPage(el) {
    const write = canAdmin();
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Sources health'))}</h1>
        <p>${esc(VEYRS.t('Every system that sends events to VEYRS: whether it is still sending, how much, and how much of it parses.'))}</p></div>
        <div class="page-actions">${write ? `<button type="button" class="btn btn-primary" id="evs-add">${esc(VEYRS.t('Add source'))}</button>` : ''}</div></div>
      <div id="evs-table">${loading()}</div>
      <div id="evs-unknown"></div>
      <section class="card mt-4" aria-labelledby="evt-h">
        <h2 id="evt-h">${esc(VEYRS.t('Test parse'))}</h2>
        <p class="small muted">${esc(VEYRS.t('Paste sample records (one per line, or a JSON array or object) to see how VEYRS parses and normalizes them. Nothing is stored.'))}</p>
        <div class="field"><label class="lbl" for="evt-sample">${esc(VEYRS.t('Sample'))}</label>
          <textarea id="evt-sample" class="mono" rows="6" spellcheck="false" placeholder="${esc('<134>1 2026-01-01T00:00:00Z fw01 filterlog - - - block in src=203.0.113.7 dst=192.0.2.10')}"></textarea></div>
        <div class="form-grid">
          <div class="field"><label class="lbl" for="evt-kind">${esc(VEYRS.t('Kind'))}</label><select id="evt-kind"></select></div>
          <div class="field"><label class="lbl" for="evt-src">${esc(VEYRS.t('Or parse as a source'))}</label><select id="evt-src"></select></div>
          <div class="field"><label class="lbl" for="evt-tz">${esc(VEYRS.t('Timezone'))}</label><input id="evt-tz" placeholder="UTC"></div>
          <div class="form-actions"><button type="button" class="btn btn-primary" id="evt-run">${esc(VEYRS.t('Test parse'))}</button></div>
        </div>
        <div id="evt-out" aria-live="polite"></div>
      </section>`;

    let kinds = [], sources = [];
    const tableBox = el.querySelector('#evs-table'), unknownBox = el.querySelector('#evs-unknown');

    async function load() {
      const [src, health, k] = await Promise.all([
        VEYRS.api('/events/sources'),
        VEYRS.api('/events/sources/health').catch(() => null),
        kinds.length ? Promise.resolve(null) : VEYRS.api('/events/sources/kinds').catch(() => null),
      ]);
      sources = (src && src.items) || [];
      if (k && Array.isArray(k.kinds)) kinds = k.kinds;
      drawTable();
      drawUnknown(health && health.unknown_senders);
      drawTestSelects();
    }
    const reload = () => load().catch(fail);

    function drawTable() {
      if (!sources.length) {
        tableBox.innerHTML = empty(VEYRS.t('No event sources yet'), write ? VEYRS.t('Add a source to start accepting events.') : '');
        return;
      }
      tableBox.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th scope="col">${esc(VEYRS.t('Source'))}</th><th scope="col">${esc(VEYRS.t('Kind'))}</th><th scope="col">${esc(VEYRS.t('Status'))}</th>
          <th scope="col">${esc(VEYRS.t('Last event'))}</th><th scope="col" class="num">${esc(VEYRS.t('Events/min'))}</th>
          <th scope="col" class="num">${esc(VEYRS.t('Parse error rate'))}</th><th scope="col" class="num">${esc(VEYRS.t('Events'))}</th>
          <th scope="col" class="num">${esc(VEYRS.t('Parse errors'))}</th><th scope="col" class="num">${esc(VEYRS.t('Dropped'))}</th>
          <th scope="col" class="num">${esc(VEYRS.t('Duplicates'))}</th>${write ? `<th scope="col"><span class="sr-only">${esc(VEYRS.t('Actions'))}</span></th>` : ''}</tr></thead>
        <tbody>${sources.map(s => {
          const h = s.health || {};
          const rate = Number(h.parse_error_rate);
          return `<tr>
            <td><strong>${esc(s.name)}</strong><div class="small muted mono">${esc(s.slug || '')}</div>
              ${s.description ? `<div class="small muted">${esc(trunc(s.description, 120))}</div>` : ''}</td>
            <td><span class="mono">${esc(s.kind)}</span></td>
            <td>${statusPill(h.status || (s.enabled === false ? 'disabled' : ''))}
              ${h.status === 'silent' && h.silent_since ? `<div class="small muted">${esc(VEYRS.t('Silent since {when}', { when: fmtDate(h.silent_since) }))}</div>` : ''}
              ${h.last_error ? `<div class="small ev-err" title="${esc(h.last_error)}">${esc(trunc(h.last_error, 80))}</div>` : ''}</td>
            <td>${fmtDate(h.last_event_at)}</td>
            <td class="num">${h.events_per_min === null || h.events_per_min === undefined ? '—' : esc(Number(h.events_per_min).toFixed(2))}</td>
            <td class="num${rate >= 0.05 ? ' ev-rate-bad' : ''}">${fmtPct(h.parse_error_rate)}</td>
            <td class="num">${fmtNum(h.events_total)}</td>
            <td class="num">${fmtNum(h.parse_errors_total)}</td>
            <td class="num">${fmtNum(h.dropped_total)}</td>
            <td class="num">${fmtNum(h.duplicates_total)}</td>
            ${write ? `<td class="nowrap"><button type="button" class="btn btn-sm" data-act="edit" data-id="${esc(s.id)}" aria-label="${esc(VEYRS.t('Edit {name}', { name: s.name }))}">${esc(VEYRS.t('Edit'))}</button>
              <button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${esc(s.id)}" aria-label="${esc(VEYRS.t('Delete {name}', { name: s.name }))}">${esc(VEYRS.t('Delete'))}</button></td>` : ''}
          </tr>`;
        }).join('')}</tbody></table></div>`;
    }

    function drawUnknown(u) {
      if (!u) { unknownBox.innerHTML = ''; return; }
      const recent = u.recent || [];
      unknownBox.innerHTML = `<section class="card mt-4" aria-labelledby="evu-h"><h2 id="evu-h">${esc(VEYRS.t('Unknown senders'))}</h2>
        ${Number(u.total) > 0
          ? `<p class="small muted">${esc(VEYRS.t('{n} events arrived from addresses that no source lists. Add the address to a source to accept them.', { n: fmtNum(u.total) }))}</p>
             ${recent.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(VEYRS.t('Address'))}</th><th scope="col" class="num">${esc(VEYRS.t('Events'))}</th></tr></thead>
               <tbody>${recent.map(x => `<tr><td class="mono">${esc(x.ip)}</td><td class="num">${fmtNum(x.count)}</td></tr>`).join('')}</tbody></table></div>` : ''}`
          : `<p class="small muted">${esc(VEYRS.t('No events from unknown senders.'))}</p>`}</section>`;
    }

    function drawTestSelects() {
      const k = el.querySelector('#evt-kind'), s = el.querySelector('#evt-src');
      const kv = k.value, sv = s.value;
      k.innerHTML = `<option value="">${esc(VEYRS.t('Auto-detect'))}</option>` + kinds.map(x => `<option value="${esc(x)}">${esc(x)}</option>`).join('');
      s.innerHTML = `<option value="">${esc(VEYRS.t('None'))}</option>` + sources.map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join('');
      k.value = kv; s.value = sv;
    }

    async function editSource(s) {
      if (!kinds.length) { VEYRS.toast(VEYRS.t('The list of source kinds could not be loaded.'), 'err'); return; }
      const init = s ? sourceToForm(s) : sourceToForm({ kind: kinds[0], enabled: true, timezone: 'UTC' });
      const saved = await formModal({
        title: s ? VEYRS.t('Edit source') : VEYRS.t('Add source'),
        submitLabel: s ? VEYRS.t('Save') : VEYRS.t('Add source'),
        initial: init, body: v => sourceForm(v, kinds), onOpen: wireKind,
        submit: f => {
          const body = sourcePayload(f);
          return s ? call('PATCH', `/events/sources/${enc(s.id)}`, body) : call('POST', '/events/sources', body);
        },
      });
      if (saved) { VEYRS.toast(s ? VEYRS.t('Source saved.') : VEYRS.t('Source added.'), 'ok'); reload(); }
    }

    if (write) el.querySelector('#evs-add').addEventListener('click', () => editSource(null));
    tableBox.addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const s = sources.find(x => String(x.id) === b.dataset.id);
      if (!s) return;
      if (b.dataset.act === 'edit') return editSource(s);
      if (!await confirmDelete(VEYRS.t('Delete source'), VEYRS.t('Delete the source {name}? It stops accepting events; events already stored are kept.', { name: s.name }))) return;
      try { await call('DELETE', `/events/sources/${enc(s.id)}`); VEYRS.toast(VEYRS.t('Source deleted.'), 'ok'); reload(); } catch (ex) { fail(ex); }
    });

    el.querySelector('#evt-run').addEventListener('click', async () => {
      const sample = el.querySelector('#evt-sample').value;
      const outBox = el.querySelector('#evt-out');
      if (!sample.trim()) { outBox.innerHTML = `<p class="form-error">${esc(VEYRS.t('Paste at least one sample record.'))}</p>`; return; }
      const body = { sample };
      const k = el.querySelector('#evt-kind').value, s = el.querySelector('#evt-src').value, tz = el.querySelector('#evt-tz').value.trim();
      if (k) body.kind = k;
      if (s) body.source_id = s;
      if (tz) body.timezone = tz;
      outBox.innerHTML = loading();
      try {
        const r = await call('POST', '/events/sources/test-parse', body);
        const res = (r && r.results) || [];
        const okN = res.filter(x => x.ok).length;
        outBox.innerHTML = !res.length ? `<p class="muted small mt-3">${esc(VEYRS.t('No records were found in the sample.'))}</p>`
          : `<p class="small mt-3">${esc(VEYRS.t('{ok} of {n} records parsed.', { ok: okN, n: res.length }))}</p>
            <div class="table-wrap"><table><thead><tr><th scope="col" class="num">#</th><th scope="col">${esc(VEYRS.t('Result'))}</th>
              <th scope="col">${esc(VEYRS.t('Detected kind'))}</th><th scope="col">${esc(VEYRS.t('Dataset'))}</th><th scope="col">${esc(VEYRS.t('Normalized document'))}</th></tr></thead>
            <tbody>${res.map((x, i) => `<tr><td class="num">${i + 1}</td>
              <td>${x.ok ? `<span class="pill st-ok">${esc(VEYRS.t('Parsed'))}</span>` : `<span class="pill st-failed">${esc(VEYRS.t('Error'))}</span><div class="small ev-err" title="${esc(x.error || '')}">${esc(trunc(x.error || '', 120))}</div>`}</td>
              <td class="mono">${esc(x.kind || '—')}</td><td>${esc(x.dataset || '—')}</td>
              <td>${x.doc && Object.keys(x.doc).length ? `<details class="ev-doc"${res.length === 1 ? ' open' : ''}><summary>${esc(VEYRS.t('{n} keys', { n: Object.keys(x.doc).length }))}</summary>${jsonTree(x.doc)}</details>` : '—'}</td></tr>`).join('')}</tbody></table></div>`;
      } catch (ex) { outBox.innerHTML = ''; fail(ex); }
    });

    await load();                                      // a refusal here is the router's 403 view
  }

  /* ══ Entity risk ════════════════════════════════════════════════════ */

  const ENTITY_TYPES = ['user', 'host', 'ip', 'asset', 'application', 'service', 'indicator', 'technique'];
  const typeLabel = k => ({
    user: VEYRS.t('User'), host: VEYRS.t('Host'), ip: VEYRS.t('IP address'), asset: VEYRS.t('Asset'),
    application: VEYRS.t('Application'), service: VEYRS.t('Service'), indicator: VEYRS.t('Indicator'), technique: VEYRS.t('Technique'),
  }[k] || String(k));
  const entityHref = (type, value) => `#/entity-risk/${enc(type)}/${enc(value)}`;
  const techList = ids => (ids && ids.length) ? `<span class="mono small">${esc(trunc(ids.join(', '), 80))}</span>` : '<span class="muted">—</span>';

  function scoreMeter(score, threshold, max) {
    const W = 140, H = 12, s = Math.max(0, Number(score) || 0), th = Number(threshold);
    const k = W / (max || 1), over = isFinite(th) && th > 0 && s >= th;
    const tx0 = isFinite(th) && th > 0 ? Math.min(W - 1, th * k) : null;
    return `<svg class="ev-meter" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img"
      aria-label="${esc(VEYRS.t('Score {score} against threshold {threshold}', { score: s.toFixed(1), threshold: isFinite(th) ? th : '—' }))}">
      <rect x="0" y="3" width="${W}" height="6" rx="3" class="ev-track"/>
      <rect x="0" y="3" width="${Math.min(W, s * k).toFixed(1)}" height="6" rx="3" class="${over ? 'ev-bar-over' : 'ev-bar'}"/>
      ${tx0 === null ? '' : `<line x1="${tx0.toFixed(1)}" x2="${tx0.toFixed(1)}" y1="0" y2="${H}" class="ev-thr"/>`}</svg>`;
  }
  const abovePill = above => (above
    ? `<span class="pill st-failed">${esc(VEYRS.t('Above threshold'))}</span>`
    : `<span class="pill st-neutral">${esc(VEYRS.t('Below threshold'))}</span>`);

  async function riskPage(el, parts, params) {
    if (parts && parts.length >= 2) {
      let value;
      try { value = decodeURIComponent(parts.slice(1).join('/')); } catch { value = parts.slice(1).join('/'); }
      let type;
      try { type = decodeURIComponent(parts[0]); } catch { type = parts[0]; }
      return riskDetail(el, type, value);
    }
    const t0 = qp(params, 'entity_type') || '', q0 = qp(params, 'q') || '';
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Entity risk'))}</h1>
        <p>${esc(VEYRS.t('Risk-based alerting: every user, host, address and other entity ranked by the decayed sum of the risk observations against it. Above its threshold, an entity deserves a look.'))}</p></div></div>
      <form class="filters" id="er-f" role="search">
        <label class="filter-inline">${esc(VEYRS.t('Entity type'))}
          <select name="entity_type"><option value="">${esc(VEYRS.t('All types'))}</option>${ENTITY_TYPES.map(k => `<option value="${k}"${k === t0 ? ' selected' : ''}>${esc(typeLabel(k))}</option>`).join('')}</select></label>
        <input type="search" name="q" value="${esc(q0)}" aria-label="${esc(VEYRS.t('Search entities'))}" placeholder="${esc(VEYRS.t('Search entities'))}">
        <button type="submit" class="btn">${esc(VEYRS.t('Apply'))}</button>
      </form>
      <div id="er-list">${loading()}</div>`;
    const form = el.querySelector('#er-f'), box = el.querySelector('#er-list');
    async function load() {
      const f = collect(form);
      const qs = new URLSearchParams({ limit: '200' });
      if (f.entity_type) qs.set('entity_type', f.entity_type);
      if (String(f.q || '').trim()) qs.set('q', f.q.trim());
      const d = await VEYRS.api('/events/risk/entities?' + qs.toString());
      const items = (d && d.items) || [];
      if (!items.length) { box.innerHTML = empty(VEYRS.t('No entity carries risk'), VEYRS.t('No observation in the risk window matches these filters.')); return; }
      const max = Math.max(1, ...items.map(x => Math.max(Number(x.score) || 0, Number(x.threshold) || 0))) * 1.08;
      box.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th scope="col">${esc(VEYRS.t('Entity'))}</th><th scope="col">${esc(VEYRS.t('Score'))}</th><th scope="col" class="num">${esc(VEYRS.t('Threshold'))}</th>
          <th scope="col">${esc(VEYRS.t('Status'))}</th><th scope="col" class="num">${esc(VEYRS.t('Observations'))}</th><th scope="col" class="num">${esc(VEYRS.t('Sources'))}</th>
          <th scope="col">${esc(VEYRS.t('Techniques'))}</th><th scope="col">${esc(VEYRS.t('Last observation'))}</th></tr></thead>
        <tbody>${items.map(x => `<tr>
          <td><span class="muted small">${esc(typeLabel(x.entity_type))}</span><br><a class="mono" href="${esc(entityHref(x.entity_type, x.entity_value))}">${esc(x.entity_value)}</a></td>
          <td><span class="ev-meter-cell">${scoreMeter(x.score, x.threshold, max)}<b>${esc((Number(x.score) || 0).toFixed(1))}</b></span></td>
          <td class="num">${fmtNum(x.threshold)}</td>
          <td>${abovePill(x.above_threshold)}</td>
          <td class="num">${fmtNum(x.observation_count)}</td>
          <td class="num">${fmtNum(x.source_count)}</td>
          <td>${techList(x.technique_ids)}</td>
          <td>${fmtDate(x.last_observation_at)}</td></tr>`).join('')}</tbody></table></div>
        <p class="chart-note">${esc(VEYRS.t('The bar is the score; the dashed mark is the threshold of that entity type.'))}</p>`;
    }
    form.addEventListener('submit', e => { e.preventDefault(); box.innerHTML = loading(); load().catch(ex => { box.innerHTML = ''; fail(ex); }); });
    await load();
  }

  function contributionChart(list) {
    const rows = [...list].sort((a, b) => (Number(b.contribution) || 0) - (Number(a.contribution) || 0)).slice(0, 15);
    if (!rows.length) return `<p class="muted small">${esc(VEYRS.t('No contribution inside the risk window.'))}</p>`;
    const W = 720, RH = 26, LW = 230, VW = 70, H = rows.length * RH + 6;
    const max = Math.max(1, ...rows.map(r => Math.max(Number(r.score) || 0, Number(r.contribution) || 0)));
    const k = (W - LW - VW) / max;
    const body = rows.map((r, i) => {
      const y0 = i * RH + 4, sc = Math.max(0, Number(r.score) || 0), co = Math.max(0, Number(r.contribution) || 0);
      const label = trunc(`${r.source_kind || '?'} · ${r.reason || r.source_id || ''}`, 38);
      const tip = [r.reason || '', VEYRS.t('Original score {score}, decayed contribution {c}', { score: sc.toFixed(1), c: co.toFixed(1) }),
        `${r.source_kind || ''} ${r.source_id || ''}`.trim(), fmtDate(r.ts)].filter(Boolean).map(esc).join('&#10;');
      return `<text x="${LW - 10}" y="${y0 + 13}" text-anchor="end" class="ev-lab">${esc(label)}</text>
        <rect x="${LW}" y="${y0 + 2}" width="${(sc * k).toFixed(1)}" height="14" rx="2" class="ev-bar-orig"/>
        <rect x="${LW}" y="${y0 + 5}" width="${(co * k).toFixed(1)}" height="8" rx="2" class="ev-bar"/>
        <text x="${(LW + Math.max(sc, co) * k + 6).toFixed(1)}" y="${y0 + 13}" class="ev-val">${esc(co.toFixed(1))}</text>
        <rect x="0" y="${y0}" width="${W}" height="${RH}" class="hit" data-tip="${tip}"/>`;
    }).join('');
    return `<div class="legend"><span><i class="sw ev-sw ev-s-orig"></i>${esc(VEYRS.t('Original score'))}</span><span><i class="sw ev-sw ev-s-dec"></i>${esc(VEYRS.t('Decayed contribution'))}</span></div>
      <svg class="trend ev-breakdown" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(VEYRS.t('Risk contributions, largest first'))}">${body}</svg>
      ${list.length > rows.length ? `<p class="chart-note">${esc(VEYRS.t('The {shown} largest of {total} contributions are drawn; the table lists all of them.', { shown: rows.length, total: list.length }))}</p>` : ''}`;
  }

  async function riskDetail(el, type, value) {
    const d = await VEYRS.api(`/events/risk/entities/${enc(type)}/${enc(value)}`);
    const e = d.entity || { entity_type: type, entity_value: value };
    const contribs = d.contributions || [], obs = d.observations || [];
    const above = !!e.above_threshold;
    el.innerHTML = `
      <div class="page-head"><div><h1 class="mono">${esc(e.entity_value ?? value)}</h1>
        <p>${esc(typeLabel(e.entity_type || type))} · ${abovePill(above)} <a href="#/entity-risk">${esc(VEYRS.t('All entities'))}</a></p></div></div>
      <div class="grid cols-4">
        <div class="card stat${above ? ' crit' : ''}"><span class="label">${esc(VEYRS.t('Score'))}</span><span class="value">${esc((Number(e.score) || 0).toFixed(1))}</span>
          <span class="hint">${esc(VEYRS.t('Computed {when}', { when: fmtDate(e.computed_at) }))}</span></div>
        <div class="card stat"><span class="label">${esc(VEYRS.t('Threshold'))}</span><span class="value">${fmtNum(e.threshold)}</span></div>
        <div class="card stat"><span class="label">${esc(VEYRS.t('Observations'))}</span><span class="value">${fmtNum(e.observation_count)}</span></div>
        <div class="card stat"><span class="label">${esc(VEYRS.t('Sources'))}</span><span class="value">${fmtNum(e.source_count)}</span>
          <span class="hint">${esc(VEYRS.t('Last observation {when}', { when: fmtDate(e.last_observation_at) }))}</span></div>
      </div>
      <section class="card mt-4" aria-labelledby="erc-h"><h2 id="erc-h">${esc(VEYRS.t('What makes up the score'))}</h2>
        ${contributionChart(contribs)}
        ${contribs.length ? `<div class="table-wrap mt-3"><table><thead><tr><th scope="col">${esc(VEYRS.t('Source'))}</th><th scope="col" class="num">${esc(VEYRS.t('Original score'))}</th>
          <th scope="col" class="num">${esc(VEYRS.t('Contribution'))}</th><th scope="col">${esc(VEYRS.t('Time'))}</th><th scope="col">${esc(VEYRS.t('Reason'))}</th><th scope="col">${esc(VEYRS.t('Techniques'))}</th></tr></thead>
          <tbody>${contribs.map(c => `<tr><td><span class="mono">${esc(c.source_kind || '—')}</span><div class="small muted mono">${esc(c.source_id || '')}</div></td>
            <td class="num">${esc((Number(c.score) || 0).toFixed(1))}</td><td class="num">${esc((Number(c.contribution) || 0).toFixed(2))}</td>
            <td>${fmtDate(c.ts)}</td><td>${esc(c.reason || '—')}</td><td>${techList(c.technique_ids)}</td></tr>`).join('')}</tbody></table></div>` : ''}
      </section>
      <section class="card mt-4" id="ero" aria-labelledby="ero-h"><h2 id="ero-h">${esc(VEYRS.t('Recent observations'))}</h2>
        ${obs.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(VEYRS.t('Time'))}</th><th scope="col">${esc(VEYRS.t('Score'))}</th>
          <th scope="col">${esc(VEYRS.t('Reason'))}</th><th scope="col">${esc(VEYRS.t('Source'))}</th><th scope="col">${esc(VEYRS.t('Techniques'))}</th><th scope="col">${esc(VEYRS.t('Evidence'))}</th></tr></thead>
          <tbody>${obs.map(o => `<tr><td>${fmtDate(o.ts)}</td><td>${sevCell(o.score)}</td><td>${esc(o.reason || '—')}</td>
            <td><span class="mono">${esc(o.source_kind || '—')}</span><div class="small muted mono">${esc(o.source_id || '')}</div></td>
            <td>${techList(o.technique_ids)}</td>
            <td>${(o.evidence || []).slice(0, 5).map(ev => `<button type="button" class="link-btn" data-ev="${esc(ev.id)}" data-ts="${esc(ev.ts || '')}"
              aria-label="${esc(VEYRS.t('Open evidence event {id}', { id: ev.id }))}">${esc(trunc(ev.id, 10))}</button>`).join(' ') || '—'}
              ${(o.evidence || []).length > 5 ? `<span class="muted small">${esc(VEYRS.t('+{n} more', { n: o.evidence.length - 5 }))}</span>` : ''}</td></tr>`).join('')}</tbody></table></div>`
          : `<p class="muted small">${esc(VEYRS.t('No observation for this entity in the risk window.'))}</p>`}
      </section>`;
    el.querySelector('#ero').addEventListener('click', ev => {
      const b = ev.target.closest('button[data-ev]');
      if (b) openEvent(b.dataset.ev, b.dataset.ts || null);
    });
  }

  /* ══ Configure → Security events ════════════════════════════════════ */

  const CFG_TABS = ['trusted', 'retention', 'maintenance'];
  const cfgTabLabel = k => ({ trusted: VEYRS.t('Trusted networks'), retention: VEYRS.t('Retention and limits'), maintenance: VEYRS.t('Maintenance windows') }[k]);

  async function configPage(el, _parts, params) {
    const tab = CFG_TABS.includes(qp(params, 'tab')) ? qp(params, 'tab') : 'trusted';
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(VEYRS.t('Security events'))}</h1>
        <p>${esc(VEYRS.t('Which networks are trusted, how long events are kept and what a query may cost, and when planned work should not raise risk.'))}</p></div></div>
      <div class="tabs">${CFG_TABS.map(k => `<button type="button" data-t="${k}" class="${k === tab ? 'active' : ''}">${esc(cfgTabLabel(k))}</button>`).join('')}</div>
      <div id="evc-body">${loading()}</div>`;
    el.querySelector('.tabs').addEventListener('click', e => {
      const b = e.target.closest('button[data-t]');
      if (b) location.hash = '#/events-config?tab=' + b.dataset.t;
    });
    const body = el.querySelector('#evc-body');
    if (tab === 'trusted') return trustedTab(body);
    if (tab === 'retention') return settingsTab(body);
    return maintenanceTab(body);
  }

  /* ── Trusted networks ───────────────────────────────────────────────── */

  async function trustedTab(body) {
    const write = canAdmin();
    let items = [];
    const draw = () => {
      body.innerHTML = `<p class="small muted measure">${esc(VEYRS.t('Events from these networks are marked as trusted. Use it for scanners, monitoring and administration hosts whose noise is expected.'))}</p>
        ${write ? `<div class="row mb-2"><button type="button" class="btn btn-sm btn-primary" id="evn-add">${esc(VEYRS.t('Add trusted network'))}</button></div>` : ''}
        ${items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(VEYRS.t('CIDR'))}</th><th scope="col">${esc(VEYRS.t('Reason'))}</th>
          <th scope="col">${esc(VEYRS.t('Added'))}</th><th scope="col">${esc(VEYRS.t('Added by'))}</th>${write ? `<th scope="col"><span class="sr-only">${esc(VEYRS.t('Actions'))}</span></th>` : ''}</tr></thead>
          <tbody>${items.map(n => `<tr><td class="mono">${esc(n.cidr)}</td><td>${esc(n.reason || '—')}</td><td>${fmtDate(n.created_at)}</td>
            <td>${esc(n.created_by_label || '—')}</td>
            ${write ? `<td class="nowrap"><button type="button" class="btn btn-sm" data-act="edit" data-id="${esc(n.id)}" aria-label="${esc(VEYRS.t('Edit {name}', { name: n.cidr }))}">${esc(VEYRS.t('Edit'))}</button>
              <button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${esc(n.id)}" aria-label="${esc(VEYRS.t('Delete {name}', { name: n.cidr }))}">${esc(VEYRS.t('Delete'))}</button></td>` : ''}</tr>`).join('')}</tbody></table></div>`
          : empty(VEYRS.t('No trusted networks'), VEYRS.t('Every sender is treated the same.'))}`;
      const add = body.querySelector('#evn-add');
      if (add) add.addEventListener('click', () => edit(null));
    };
    const load = async () => { const d = await VEYRS.api('/events/trusted-networks'); items = (d && d.items) || []; draw(); };
    async function edit(n) {
      const saved = await formModal({
        title: n ? VEYRS.t('Edit trusted network') : VEYRS.t('Add trusted network'),
        submitLabel: n ? VEYRS.t('Save') : VEYRS.t('Add'),
        initial: { cidr: n ? n.cidr : '', reason: n ? (n.reason || '') : '' },
        body: v => `<div class="field"><label class="lbl" for="evn-cidr">${esc(VEYRS.t('CIDR'))}<span class="req">*</span></label>
            <input id="evn-cidr" name="cidr" required value="${esc(v.cidr)}" placeholder="198.51.100.0/24"></div>
          <div class="field"><label class="lbl" for="evn-reason">${esc(VEYRS.t('Reason'))}</label>
            <input id="evn-reason" name="reason" value="${esc(v.reason)}" placeholder="${esc(VEYRS.t('Vulnerability scanner subnet'))}"></div>`,
        submit: f => {
          const cidr = String(f.cidr || '').trim();
          if (!cidr) throw invalid(VEYRS.t('Enter a network in CIDR notation.'));
          const payload = { cidr, reason: String(f.reason || '').trim() };
          return n ? call('PATCH', `/events/trusted-networks/${enc(n.id)}`, payload) : call('POST', '/events/trusted-networks', payload);
        },
      });
      if (saved) { VEYRS.toast(VEYRS.t('Trusted network saved.'), 'ok'); load().catch(fail); }
    }
    body.addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const n = items.find(x => String(x.id) === b.dataset.id);
      if (!n) return;
      if (b.dataset.act === 'edit') return edit(n);
      if (!await confirmDelete(VEYRS.t('Delete trusted network'), VEYRS.t('Stop trusting {name}? Events already stored keep their marking.', { name: n.cidr }))) return;
      try { await call('DELETE', `/events/trusted-networks/${enc(n.id)}`); VEYRS.toast(VEYRS.t('Trusted network deleted.'), 'ok'); load().catch(fail); } catch (ex) { fail(ex); }
    });
    await load();
  }

  /* ── Retention and limits ───────────────────────────────────────────── */

  const settingSections = () => [
    [VEYRS.t('Retention'), VEYRS.t('How long events are kept before they are deleted.'), [
      ['retention_days', VEYRS.t('Retention (days)'), null]]],
    [VEYRS.t('Deduplication and silence'), VEYRS.t('When a repeated event is folded into one, and when a quiet source is reported as silent.'), [
      ['dedupe_window_seconds', VEYRS.t('Deduplication window (seconds)'), VEYRS.t('Identical events inside this window are stored once, with a count.')],
      ['silent_after_minutes', VEYRS.t('Silent after (minutes)'), VEYRS.t('Default for sources without their own expected interval.')]]],
    [VEYRS.t('Risk-based alerting'), VEYRS.t('How observations add up to an entity score, and the score at which each entity type needs attention.'), [
      ['rba_half_life_hours', VEYRS.t('Half-life (hours)'), VEYRS.t('An observation counts half as much after this long.')],
      ['rba_window_hours', VEYRS.t('Window (hours)'), VEYRS.t('Observations older than this no longer count.')]]],
    [VEYRS.t('Query limits'), VEYRS.t('What a single event search may cost.'), [
      ['query_max_days', VEYRS.t('Maximum time range (days)'), null],
      ['query_max_days_admin', VEYRS.t('Maximum time range for administrators (days)'), null],
      ['query_max_rows', VEYRS.t('Maximum rows'), null],
      ['query_timeout_seconds', VEYRS.t('Timeout (seconds)'), null]]],
  ];

  async function settingsTab(body) {
    const write = canAdmin();
    let data = await VEYRS.api('/events/settings');
    const draw = () => {
      const vals = (data && data.values) || {}, lim = (data && data.limits) || {};
      const cap = lim.max_retention_days;
      const known = new Set(['rba_thresholds']);
      const dis = write ? '' : ' disabled';
      const numField = (key, label, hint, extra) => {
        known.add(key);
        return `<div class="field"><label class="lbl" for="evs-${esc(key)}">${esc(label)}</label>
          <input id="evs-${esc(key)}" name="${esc(key)}" type="number" min="0" step="any" value="${esc(vals[key] ?? '')}"${extra || ''}${dis}>
          ${hint ? `<span class="hint">${esc(hint)}</span>` : ''}</div>`;
      };
      const secs = settingSections().map(([title, lede, fields], si) => {
        const inner = fields.map(([k, l, h]) => {
          if (k === 'retention_days') {
            return numField(k, l, cap ? VEYRS.t('At most {max} days on this installation.', { max: cap }) : h, cap ? ` max="${esc(cap)}"` : '')
              + `<div class="field"><label class="lbl" for="evs-cap">${esc(VEYRS.t('Retention cap (installation)'))}</label>
                <input id="evs-cap" type="number" value="${esc(cap ?? '')}" readonly aria-readonly="true">
                <span class="hint">${esc(VEYRS.t('Set by the installation; it cannot be raised here.'))}</span></div>`;
          }
          return numField(k, l, h);
        }).join('');
        const thr = si === 2 && vals.rba_thresholds && typeof vals.rba_thresholds === 'object'
          ? `<h3 class="sub-h">${esc(VEYRS.t('Thresholds per entity type'))}</h3><div class="form-grid">${Object.keys(vals.rba_thresholds).map(k => `<div class="field">
              <label class="lbl" for="evs-thr-${esc(k)}">${esc(typeLabel(k))}</label>
              <input id="evs-thr-${esc(k)}" name="thr.${esc(k)}" type="number" min="0" step="any" value="${esc(vals.rba_thresholds[k] ?? '')}"${dis}></div>`).join('')}</div>` : '';
        return `<section class="formsec"><h3>${esc(title)}</h3><p class="lede">${esc(lede)}</p><div class="grid2">${inner}</div>${thr}</section>`;
      }).join('');
      const extra = Object.keys(vals).filter(k => !known.has(k) && typeof vals[k] === 'number');
      body.innerHTML = `<form class="card" id="evs-form" novalidate>${secs}
          ${extra.length ? `<section class="formsec"><h3>${esc(VEYRS.t('Other settings'))}</h3><div class="grid2">${extra.map(k => numField(k, k, null)).join('')}</div></section>` : ''}
          ${write ? `<div class="row mt-4"><button type="submit" class="btn btn-primary">${esc(VEYRS.t('Save settings'))}</button></div>`
            : `<p class="small muted mt-3">${esc(VEYRS.t('Your role can read these settings but not change them.'))}</p>`}</form>`;
      const form = body.querySelector('#evs-form');
      form.addEventListener('submit', async e => {
        e.preventDefault();
        if (!write) return;
        const f = collect(form), changed = {}, thr = {};
        for (const [k, raw] of Object.entries(f)) {
          if (String(raw).trim() === '') continue;
          const n = Number(raw);
          if (!isFinite(n)) { VEYRS.toast(VEYRS.t('{field} must be a number.', { field: k }), 'err'); return; }
          if (k.startsWith('thr.')) {
            const t = k.slice(4);
            if (n !== Number((vals.rba_thresholds || {})[t])) thr[t] = n;
          } else if (n !== Number(vals[k])) changed[k] = n;
        }
        if (cap && changed.retention_days > cap) { VEYRS.toast(VEYRS.t('Retention cannot exceed {max} days.', { max: cap }), 'err'); return; }
        if (Object.keys(thr).length) changed.rba_thresholds = Object.assign({}, vals.rba_thresholds || {}, thr);
        if (!Object.keys(changed).length) { VEYRS.toast(VEYRS.t('Nothing changed.')); return; }
        try { data = await call('PUT', '/events/settings', { values: changed }); VEYRS.toast(VEYRS.t('Settings saved.'), 'ok'); draw(); } catch (ex) { fail(ex); }
      });
    };
    draw();
  }

  /* ── Maintenance windows ────────────────────────────────────────────── */

  const dayNames = () => [VEYRS.t('Mon'), VEYRS.t('Tue'), VEYRS.t('Wed'), VEYRS.t('Thu'), VEYRS.t('Fri'), VEYRS.t('Sat'), VEYRS.t('Sun')];
  function toLocalInput(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d)) return '';
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
  }
  const fromLocalInput = v => { const d = new Date(v); return v && !isNaN(d) ? d.toISOString() : null; };

  function mwSchedule(m) {
    if (m.kind === 'weekly') {
      const names = dayNames();
      const days = (m.weekdays || []).slice().sort((a, b) => a - b).map(i => names[i] || String(i)).join(', ');
      return esc(VEYRS.t('{days} at {time} for {min} min', { days: days || '—', time: m.start_time || '—', min: m.duration_minutes ?? '—' }))
        + (m.timezone ? ` <span class="muted small">${esc(m.timezone)}</span>` : '');
    }
    return `${fmtDate(m.starts_at)} → ${fmtDate(m.ends_at)}`;
  }
  function mwScope(m) {
    const bits = [];
    if ((m.asset_ids || []).length) bits.push(VEYRS.t('{n} assets', { n: m.asset_ids.length }));
    if ((m.hostnames || []).length) bits.push(VEYRS.t('{n} hostnames', { n: m.hostnames.length }));
    if ((m.cidrs || []).length) bits.push(VEYRS.t('{n} CIDRs', { n: m.cidrs.length }));
    const all = [].concat(m.asset_ids || [], m.hostnames || [], m.cidrs || []).join(', ');
    return bits.length ? `<span title="${esc(trunc(all, 400))}">${esc(bits.join(' · '))}</span>` : `<span class="muted">${esc(VEYRS.t('No scope'))}</span>`;
  }

  function mwForm(v) {
    const names = dayNames(), weekly = v.kind === 'weekly';
    return `<div class="grid2">
        <div class="field"><label class="lbl" for="evm-name">${esc(VEYRS.t('Name'))}<span class="req">*</span></label>
          <input id="evm-name" name="name" required value="${esc(v.name)}" placeholder="${esc(VEYRS.t('Monthly patching'))}"></div>
        <div class="field"><label class="lbl" for="evm-kind">${esc(VEYRS.t('Kind'))}</label>
          <select id="evm-kind" name="kind"><option value="one_off"${weekly ? '' : ' selected'}>${esc(VEYRS.t('One-off'))}</option>
            <option value="weekly"${weekly ? ' selected' : ''}>${esc(VEYRS.t('Weekly'))}</option></select></div>
      </div>
      <div class="field"><label class="lbl" for="evm-desc">${esc(VEYRS.t('Description'))}</label>
        <input id="evm-desc" name="description" value="${esc(v.description)}"></div>
      <div id="evm-oneoff"${weekly ? ' hidden' : ''}><div class="grid2">
        <div class="field"><label class="lbl" for="evm-start">${esc(VEYRS.t('Starts'))}</label>
          <input id="evm-start" name="starts_at" type="datetime-local" value="${esc(v.starts_at)}"></div>
        <div class="field"><label class="lbl" for="evm-end">${esc(VEYRS.t('Ends'))}</label>
          <input id="evm-end" name="ends_at" type="datetime-local" value="${esc(v.ends_at)}"></div></div>
        <p class="small muted">${esc(VEYRS.t('Start and end are in the local time of this browser.'))}</p></div>
      <div id="evm-weekly"${weekly ? '' : ' hidden'}>
        <fieldset class="field ev-fieldset"><legend class="lbl">${esc(VEYRS.t('Days'))}</legend><div class="ev-days">${names.map((n, i) => `<label>
          <input type="checkbox" name="wd${i}"${v['wd' + i] ? ' checked' : ''}> ${esc(n)}</label>`).join('')}</div></fieldset>
        <div class="grid2">
          <div class="field"><label class="lbl" for="evm-st">${esc(VEYRS.t('Start time'))}</label>
            <input id="evm-st" name="start_time" type="time" value="${esc(v.start_time)}"></div>
          <div class="field"><label class="lbl" for="evm-dur">${esc(VEYRS.t('Duration (minutes)'))}</label>
            <input id="evm-dur" name="duration_minutes" type="number" min="1" step="1" value="${esc(v.duration_minutes)}"></div>
        </div></div>
      <div class="field"><label class="lbl" for="evm-tz">${esc(VEYRS.t('Timezone'))}</label>
        <input id="evm-tz" name="timezone" value="${esc(v.timezone)}" placeholder="UTC"></div>
      <h3 class="sub-h">${esc(VEYRS.t('Scope'))}</h3>
      <p class="small muted">${esc(VEYRS.t('Comma or newline separated. Events that match any entry fall inside the window.'))}</p>
      <div class="grid2">
        <div class="field"><label class="lbl" for="evm-assets">${esc(VEYRS.t('Asset IDs'))}</label>
          <textarea id="evm-assets" name="asset_ids" rows="3">${esc(v.asset_ids)}</textarea></div>
        <div class="field"><label class="lbl" for="evm-hosts">${esc(VEYRS.t('Hostnames'))}</label>
          <textarea id="evm-hosts" name="hostnames" rows="3" placeholder="db01.example.com">${esc(v.hostnames)}</textarea></div>
        <div class="field"><label class="lbl" for="evm-cidrs">${esc(VEYRS.t('CIDRs'))}</label>
          <textarea id="evm-cidrs" name="cidrs" rows="3" placeholder="203.0.113.0/24">${esc(v.cidrs)}</textarea></div>
      </div>
      <label class="check"><input type="checkbox" name="enabled"${v.enabled ? ' checked' : ''}> ${esc(VEYRS.t('Enabled'))}</label>`;
  }
  function mwToForm(m) {
    const f = {
      name: m.name || '', kind: m.kind || 'one_off', description: m.description || '',
      starts_at: toLocalInput(m.starts_at), ends_at: toLocalInput(m.ends_at),
      start_time: m.start_time ? String(m.start_time).slice(0, 5) : '', duration_minutes: m.duration_minutes ?? '',
      timezone: m.timezone || 'UTC', asset_ids: (m.asset_ids || []).join('\n'), hostnames: (m.hostnames || []).join('\n'),
      cidrs: (m.cidrs || []).join('\n'), enabled: m.enabled !== false,
    };
    for (let i = 0; i < 7; i++) f['wd' + i] = (m.weekdays || []).includes(i);
    return f;
  }
  function mwPayload(f) {
    const name = String(f.name || '').trim();
    if (!name) throw invalid(VEYRS.t('A maintenance window needs a name.'));
    const out = {
      name, description: String(f.description || '').trim(), kind: f.kind === 'weekly' ? 'weekly' : 'one_off',
      timezone: String(f.timezone || '').trim() || 'UTC', enabled: !!f.enabled,
      asset_ids: splitList(f.asset_ids), hostnames: splitList(f.hostnames), cidrs: splitList(f.cidrs),
    };
    if (out.kind === 'one_off') {
      out.starts_at = fromLocalInput(f.starts_at);
      out.ends_at = fromLocalInput(f.ends_at);
      if (!out.starts_at || !out.ends_at) throw invalid(VEYRS.t('A one-off window needs a start and an end.'));
      if (out.ends_at <= out.starts_at) throw invalid(VEYRS.t('The end must be after the start.'));
    } else {
      out.weekdays = [0, 1, 2, 3, 4, 5, 6].filter(i => f['wd' + i]);
      out.start_time = String(f.start_time || '').slice(0, 5);
      out.duration_minutes = Math.round(Number(f.duration_minutes));
      if (!out.weekdays.length) throw invalid(VEYRS.t('Pick at least one day.'));
      if (!/^\d{2}:\d{2}$/.test(out.start_time)) throw invalid(VEYRS.t('Enter a start time as HH:MM.'));
      if (!(out.duration_minutes > 0)) throw invalid(VEYRS.t('The duration must be a positive number of minutes.'));
    }
    return out;
  }
  const wireMwKind = root => {
    const k = root.querySelector('#evm-kind'), a = root.querySelector('#evm-oneoff'), b = root.querySelector('#evm-weekly');
    if (k && a && b) k.addEventListener('change', () => { a.hidden = k.value === 'weekly'; b.hidden = k.value !== 'weekly'; });
  };

  async function maintenanceTab(body) {
    const write = canAdmin();
    let items = [];
    const draw = () => {
      body.innerHTML = `<p class="small muted measure">${esc(VEYRS.t('Events inside a maintenance window are marked, so planned work does not raise entity risk or alerts.'))}</p>
        ${write ? `<div class="row mb-2"><button type="button" class="btn btn-sm btn-primary" id="evm-add">${esc(VEYRS.t('Add maintenance window'))}</button></div>` : ''}
        ${items.length ? `<div class="table-wrap"><table><thead><tr><th scope="col">${esc(VEYRS.t('Name'))}</th><th scope="col">${esc(VEYRS.t('Schedule'))}</th>
          <th scope="col">${esc(VEYRS.t('Scope'))}</th><th scope="col">${esc(VEYRS.t('Status'))}</th><th scope="col">${esc(VEYRS.t('Next start'))}</th>
          ${write ? `<th scope="col"><span class="sr-only">${esc(VEYRS.t('Actions'))}</span></th>` : ''}</tr></thead>
          <tbody>${items.map(m => `<tr><td><strong>${esc(m.name)}</strong>${m.description ? `<div class="small muted">${esc(trunc(m.description, 120))}</div>` : ''}</td>
            <td>${mwSchedule(m)}</td><td>${mwScope(m)}</td>
            <td>${m.enabled === false ? `<span class="pill st-cancelled">${esc(VEYRS.t('Disabled'))}</span>`
              : m.active_now ? `<span class="pill st-warn">${esc(VEYRS.t('Active now'))}</span>` : `<span class="pill st-neutral">${esc(VEYRS.t('Scheduled'))}</span>`}</td>
            <td>${fmtDate(m.next_start)}</td>
            ${write ? `<td class="nowrap"><button type="button" class="btn btn-sm" data-act="edit" data-id="${esc(m.id)}" aria-label="${esc(VEYRS.t('Edit {name}', { name: m.name }))}">${esc(VEYRS.t('Edit'))}</button>
              <button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${esc(m.id)}" aria-label="${esc(VEYRS.t('Delete {name}', { name: m.name }))}">${esc(VEYRS.t('Delete'))}</button></td>` : ''}</tr>`).join('')}</tbody></table></div>`
          : empty(VEYRS.t('No maintenance windows'), VEYRS.t('No planned work is excluded from risk.'))}`;
      const add = body.querySelector('#evm-add');
      if (add) add.addEventListener('click', () => edit(null));
    };
    const load = async () => { const d = await VEYRS.api('/events/maintenance-windows'); items = (d && d.items) || []; draw(); };
    async function edit(m) {
      let tz = 'UTC';
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { /* keep UTC */ }
      const saved = await formModal({
        title: m ? VEYRS.t('Edit maintenance window') : VEYRS.t('Add maintenance window'),
        submitLabel: m ? VEYRS.t('Save') : VEYRS.t('Add'),
        initial: mwToForm(m || { kind: 'one_off', timezone: tz, enabled: true }),
        body: mwForm, onOpen: wireMwKind,
        submit: f => {
          const payload = mwPayload(f);
          return m ? call('PATCH', `/events/maintenance-windows/${enc(m.id)}`, payload) : call('POST', '/events/maintenance-windows', payload);
        },
      });
      if (saved) { VEYRS.toast(VEYRS.t('Maintenance window saved.'), 'ok'); load().catch(fail); }
    }
    body.addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const m = items.find(x => String(x.id) === b.dataset.id);
      if (!m) return;
      if (b.dataset.act === 'edit') return edit(m);
      if (!await confirmDelete(VEYRS.t('Delete maintenance window'), VEYRS.t('Delete the maintenance window {name}? Events already stored keep their marking.', { name: m.name }))) return;
      try { await call('DELETE', `/events/maintenance-windows/${enc(m.id)}`); VEYRS.toast(VEYRS.t('Maintenance window deleted.'), 'ok'); load().catch(fail); } catch (ex) { fail(ex); }
    });
    await load();
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */

  VEYRS.registerModule({
    key: 'events',
    nav: [
      { group: 'secops', groupLabel: VEYRS.t('Security operations'), groupIco: 'search',
        path: 'events', label: VEYRS.t('Event search'), ico: 'search', perm: 'event:read' },
      { group: 'secops', path: 'event-sources', label: VEYRS.t('Sources health'), ico: 'sources', perm: 'event:read' },
      { group: 'secops', path: 'entity-risk', label: VEYRS.t('Entity risk'), ico: 'risks', perm: 'event:read' },
      { group: 'settings', sec: 'Data intake', path: 'events-config', label: VEYRS.t('Security events'), ico: 'network', perm: 'event:read',
        children: [
          { path: 'events-config', label: VEYRS.t('Trusted networks'), q: { tab: 'trusted' }, def: true },
          { path: 'events-config', label: VEYRS.t('Retention and limits'), q: { tab: 'retention' } },
          { path: 'events-config', label: VEYRS.t('Maintenance windows'), q: { tab: 'maintenance' } },
        ] },
    ],
    routes: {
      'events': searchPage,
      'event-sources': sourcesPage,
      'entity-risk': riskPage,
      'events-config': configPage,
    },
  });
})();
