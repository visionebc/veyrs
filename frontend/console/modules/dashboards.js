/* VEYRS Console -- Posture dashboards and the report catalogue.
 *
 * Built-in dashboards (posture, security operations, vulnerability, risk,
 * executive) and customisable layouts: drag or move widgets, resize S/M/L,
 * personal or shared, period-over-period comparison and drill-down into the
 * list pages. Every widget is a server-side query (/dashboards/data); the
 * charts are the console's own helpers or plain SVG on its chart classes.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('dashboards module: the console core (window.VEYRS) is not loaded');
    return;
  }
  const tr = (s, v) => VEYRS.t(s, v);
  const esc = VEYRS.esc;
  const enc = encodeURIComponent;
  const fmtNum = n => (n === null || n === undefined || !isFinite(Number(n)) ? '—' : Number(n).toLocaleString());
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || tr('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const loading = () => `<div class="loading">${esc(tr('Loading…'))}</div>`;
  const qp = (params, k) => (params && typeof params.get === 'function' ? params.get(k) : null);
  const SPAN = { S: 'span-4', M: 'span-6', L: 'span-12' };
  const RANGES = [[7, tr('7 days')], [30, tr('30 days')], [90, tr('90 days')], [365, tr('1 year')]];
  let seq = 0;
  const uid = p => p + (++seq);

  /* ── Charts (SVG on the console's chart classes; no colour literals) ──── */
  function lineChart(series, labels, opts) {
    const o = opts || {};
    const n = labels.length;
    const all = series.flatMap(s => s.values.filter(v => v !== null && v !== undefined && isFinite(v)).map(Number));
    if (!n || !all.length) return `<p class="muted small">${esc(tr('No data in this window.'))}</p>`;
    const W = 960, H = 240, L = 40, R = 14, TP = 12, B = 26;
    const top = Math.max(1, ...all);
    const nice = (() => { const p = Math.pow(10, Math.floor(Math.log10(top))); const r = top / p; return (r <= 1 ? 1 : r <= 2 ? 2 : r <= 5 ? 5 : 10) * p; })();
    const x = i => L + (n === 1 ? (W - L - R) / 2 : i / (n - 1) * (W - L - R));
    const y = v => TP + (1 - v / nice) * (H - TP - B);
    const ticks = nice >= 2 ? [0, nice / 2, nice] : [0, nice];
    const grid = ticks.map(v => `<line x1="${L}" x2="${W - R}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}" class="grid-l"/>
      <text x="${L - 6}" y="${(y(v) + 3.5).toFixed(1)}" text-anchor="end" class="axis-t">${esc(fmtNum(Math.round(v)))}</text>`).join('');
    const lines = series.map(s => {
      const pts = s.values.map((v, i) => (v === null || v === undefined ? null : [x(i), y(Number(v))])).filter(Boolean);
      if (!pts.length) return '';
      const d = pts.length > 2 ? VEYRS.smoothPath(pts) : pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
      return `<path d="${d}" class="${s.cls}"/>${pts.map(p => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="2.4" class="${s.cls}-dot"/>`).join('')}`;
    }).join('');
    const colW = (W - L - R) / Math.max(1, n - 1);
    const hits = labels.map((l, i) => `<rect x="${(x(i) - colW / 2).toFixed(1)}" y="${TP}" width="${colW.toFixed(1)}" height="${H - TP - B}" class="hit"
      data-tip="${esc(l)}&#10;${esc(series.map(s => `${s.name} ${fmtNum(s.values[i])}`).join(' · '))}"/>`).join('');
    const xl = [0, Math.floor((n - 1) / 2), n - 1].filter((v, i, a) => a.indexOf(v) === i)
      .map(i => `<text x="${x(i).toFixed(1)}" y="${H - 8}" text-anchor="${i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle'}" class="axis-t">${esc(labels[i])}</text>`).join('');
    const legend = series.length > 1 ? `<div class="legend">${series.map(s => `<span><i class="sw ${s.sw}"></i>${esc(s.name)} <b>${esc(fmtNum(s.values.reduce((a, v) => a + (Number(v) || 0), 0)))}</b></span>`).join('')}</div>` : '';
    return `${legend}<svg class="trend" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(o.label || series.map(s => s.name).join(', '))}">
      ${grid}<line x1="${L}" x2="${W - R}" y1="${H - B}" y2="${H - B}" class="axis-l"/>${lines}${xl}${hits}</svg>`;
  }
  const shortDay = s => { const d = new Date(s); return isNaN(d) ? String(s || '') : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }); };
  const shortHour = s => { const d = new Date(s); return isNaN(d) ? String(s || '') : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit' }); };

  function deltaHtml(now, prev, goodWhen) {
    if (now === null || now === undefined || prev === null || prev === undefined) return '';
    const d = Number(now) - Number(prev);
    if (!isFinite(d)) return '';
    const good = d === 0 ? '' : ((d < 0) === (goodWhen !== 'up') ? 'good' : 'bad');
    return `<span class="delta ${good}" title="${esc(tr('Previous period: {v}', { v: fmtNum(prev) }))}"><span aria-hidden="true">${d > 0 ? '▲' : d < 0 ? '▼' : ''}</span> ${d > 0 ? '+' : d < 0 ? '−' : '±'}${esc(fmtNum(Math.abs(Math.round(d * 10) / 10)))}<span class="sr-only"> ${esc(tr('compared with the previous period'))}</span></span>`;
  }
  const drillHref = (tpl, vals) => String(tpl || '').replace(/\{(\w+)\}/g, (m, k) => enc(vals && vals[k] !== undefined ? vals[k] : ''));

  function renderWidget(w, res) {
    if (!res) return `<p class="muted small">${esc(tr('No data.'))}</p>`;
    if (res.status === 'restricted') return `<p class="muted small">${esc(tr('This figure covers the whole estate and is not shown to a team-scoped account.'))}</p>`;
    if (res.status !== 'ok') return `<p class="muted small">${esc(res.reason || tr('Not available on this installation.'))}</p>`;
    const d = res.data || {}, prev = res.previous;
    switch (w.renderer) {
      case 'kpi': {
        const unit = d.unit ? `<small>${esc(d.unit)}</small>` : '';
        return VEYRS.kpi({ label: w.title, value: d.value === null || d.value === undefined ? '—' : esc(fmtNum(d.value)) + unit,
          hint: esc(d.hint || ''), tone: d.tone || '', delta: prev ? deltaHtml(d.value, prev.value, d.good_when) : '' });
      }
      case 'donut': {
        const order = d.order || Object.keys(d.series || {});
        const chips = w.drill && w.drill.includes('{key}') ? `<div class="dash-drill">${order.filter(k => (d.series || {})[k]).map(k =>
          `<a class="chip" href="${esc(drillHref(w.drill, { key: k }))}">${esc(VEYRS.titleCase(k))} ${esc(fmtNum(d.series[k]))}</a>`).join(' ')}</div>` : '';
        return VEYRS.donut(d.series || {}, order) + chips;
      }
      case 'histogram':
        return VEYRS.histogram(d.series || {}, w.key === 'vm.epss' ? 'EPSS' : 'CVSS')
          + (d.unscored ? `<p class="chart-note">${esc(tr('{n} open findings carry no score and are not plotted.', { n: fmtNum(d.unscored) }))}</p>` : '');
      case 'bars':
        return VEYRS.bars(d.series || {});
      case 'meter':
        return `<div class="dash-meter">${VEYRS.ring(d.ratio, d.target)}<div><div class="value">${esc(d.ratio === null || d.ratio === undefined ? '—' : (d.ratio * 100).toFixed(1) + '%')}</div>
          <div class="small muted">${esc(d.hint || '')}</div>${prev && prev.ratio !== null && prev.ratio !== undefined && d.ratio !== null && d.ratio !== undefined ? deltaHtml(d.ratio * 100, prev.ratio * 100, 'up') : ''}</div></div>`;
      case 'ranked':
        return VEYRS.rankedBars(d.rows || [], { limit: 25, value: r => r.value,
          label: r => (w.drill && w.drill.includes('{') && (r.id || r.label))
            ? `<a href="${esc(drillHref(d.drill_row || w.drill, { id: r.id || '', label: r.label }))}">${esc(r.label)}</a>` : esc(r.label),
          empty: tr('Nothing to rank yet.') });
      case 'table': {
        const cols = (d.columns || []).map(c => ({ label: tr(c.label), num: !!c.num, data: !!c.data,
          cell: r => (r[c.key] === null || r[c.key] === undefined ? '—'
            : c.pct ? esc((r[c.key] * 100).toFixed(1) + '%') : c.date ? fmtDate(r[c.key]) : esc(r[c.key])) }));
        if (d.drill_row && cols.length) {
          const first = cols[0];
          const raw = (d.columns || [])[0];
          first.cell = r => `<a href="${esc(drillHref(d.drill_row, r))}">${esc(r[raw.key] ?? '—')}</a>`;
        }
        return VEYRS.table(cols, d.rows || [], { emptyTitle: tr('Nothing here yet') }) + (d.note ? `<p class="chart-note">${esc(d.note)}</p>` : '');
      }
      case 'trend': {
        const pts = d.points || [];
        if (pts.length && pts[0].average_risk !== undefined) return VEYRS.trendChart(pts, { label: w.title });
        return lineChart([{ name: w.title, cls: 'trend-line', sw: 'sw-in', values: pts.map(p => p.value) }],
          pts.map(p => shortHour(p.from)), { label: w.title })
          + (d.total !== undefined ? `<p class="chart-note">${esc(tr('{n} events in the window.', { n: fmtNum(d.total) }))}</p>` : '');
      }
      case 'flow': {
        const pts = d.points || [];
        return lineChart([
          { name: tr('Detected'), cls: 'line-in', sw: 'sw-in', values: pts.map(p => p.detected) },
          { name: tr('Remediated'), cls: 'line-out', sw: 'sw-out', values: pts.map(p => p.remediated) }],
          pts.map(p => shortDay(p.from)), { label: w.title });
      }
      default:
        return `<p class="muted small">${esc(tr('Unknown widget type.'))}</p>`;
    }
  }

  /* ══ Dashboards page ══════════════════════════════════════════════════ */
  async function dashboardsPage(el, parts, params) {
    const key = parts[0] || qp(params, 'd') || 'posture';
    const days = Number(qp(params, 'days')) || 30;
    const compare = qp(params, 'compare') === '1';
    const editing = qp(params, 'edit') === '1';
    const [list, dash] = await Promise.all([VEYRS.api('/dashboards'), VEYRS.api(`/dashboards/${enc(key)}`)]);
    const canEdit = !dash.builtin && (dash.mine || (dash.shared && can('dashboard:admin'))) && can('dashboard:write');
    const href = (k, extra) => `#/dashboards/${enc(k)}` + VEYRS.qs({ days, compare: compare ? '1' : '', ...(extra || {}) });
    const all = [...(list.builtin || []), ...(list.custom || [])];
    el.innerHTML = `<div class="page-head"><div><h1>${esc(dash.name)}</h1><p>${esc(dash.description || tr('A customised dashboard.'))}</p></div>
        <div class="page-actions">
          <div class="seg seg-sm m-0" role="group" aria-label="${esc(tr('Time range'))}">${RANGES.map(([v, l]) =>
            `<button type="button" data-days="${v}" class="${v === days ? 'active' : ''}" aria-pressed="${v === days}">${esc(l)}</button>`).join('')}</div>
          <label class="check"><input type="checkbox" id="dash-cmp"${compare ? ' checked' : ''}> ${esc(tr('Compare with the previous period'))}</label>
          ${dash.builtin && can('dashboard:write') ? `<button type="button" class="btn" id="dash-copy">${esc(tr('Customize'))}</button>` : ''}
          ${canEdit && !editing ? `<a class="btn" href="${esc(href(key, { edit: '1' }))}">${esc(tr('Edit layout'))}</a>` : ''}
          ${canEdit ? `<button type="button" class="btn btn-danger" id="dash-del">${esc(tr('Delete'))}</button>` : ''}
        </div></div>
      <div class="tabs">${all.map(d => `<button type="button" data-k="${esc(d.key)}" class="${d.key === dash.key ? 'active' : ''}">${esc(d.name)}${d.shared && !d.builtin ? ' ★' : ''}</button>`).join('')}</div>
      ${dash.hidden && dash.hidden.length ? `<p class="small muted">${esc(tr('{n} widget(s) hidden: their module is off or your role cannot read their data.', { n: dash.hidden.length }))}</p>` : ''}
      ${editing ? `<div class="card dash-editbar"><div class="row-between"><span>${esc(tr('Drag cards or use the arrows to reorder; choose S, M or L to resize.'))}</span>
          <span class="dash-editctl"><select id="dash-addw" aria-label="${esc(tr('Add a widget'))}"></select>
          <button type="button" class="btn" id="dash-add">${esc(tr('Add widget'))}</button>
          <button type="button" class="btn btn-primary" id="dash-save">${esc(tr('Save layout'))}</button>
          <a class="btn" href="${esc(href(key))}">${esc(tr('Done editing'))}</a></span></div></div>` : ''}
      <div class="dash" id="dash-grid">${loading()}</div>`;
    el.querySelector('.tabs').addEventListener('click', e => { const b = e.target.closest('button[data-k]'); if (b) location.hash = href(b.dataset.k); });
    el.querySelectorAll('[data-days]').forEach(b => b.addEventListener('click', () => {
      location.hash = `#/dashboards/${enc(key)}` + VEYRS.qs({ days: b.dataset.days, compare: compare ? '1' : '', edit: editing ? '1' : '' });
    }));
    el.querySelector('#dash-cmp').addEventListener('change', e => {
      location.hash = `#/dashboards/${enc(key)}` + VEYRS.qs({ days, compare: e.target.checked ? '1' : '', edit: editing ? '1' : '' });
    });
    const copy = el.querySelector('#dash-copy');
    if (copy) copy.addEventListener('click', async () => {
      try { const d = await call('POST', '/dashboards', { name: tr('My {name}', { name: dash.name }), base: dash.key }); location.hash = `#/dashboards/${enc(d.id)}?edit=1`; } catch (e) { fail(e); }
    });
    const delb = el.querySelector('#dash-del');
    if (delb) delb.addEventListener('click', async () => {
      const r = await VEYRS.modal({ title: tr('Delete dashboard'), body: `<p>${esc(tr('Delete the dashboard {name}?', { name: dash.name }))}</p>`,
        dismiss: tr('Cancel'), actions: [{ label: tr('Delete'), cls: 'btn-danger' }] });
      if (r === null || r === undefined) return;
      try { await call('DELETE', `/dashboards/${enc(dash.id)}`); location.hash = '#/dashboards/posture'; } catch (e) { fail(e); }
    });

    let widgets = (dash.widgets || []).map(w => ({ ...w }));
    const grid = el.querySelector('#dash-grid');
    let data = {};
    const load = async () => {
      if (!widgets.length) { data = {}; return; }
      const r = await call('POST', '/dashboards/data', { days, compare,
        widgets: widgets.map(w => ({ id: w.id, widget: w.widget, params: w.params || {} })) });
      data = r.widgets || {};
    };
    const draw = () => {
      if (!widgets.length) { grid.innerHTML = `<div class="card span-12"><div class="empty"><strong>${esc(tr('No widget to show'))}</strong>${esc(tr('Their modules are off or your role cannot read their data.'))}</div></div>`; return; }
      grid.innerHTML = widgets.map((w, i) => {
        const res = data[w.id];
        const title = w.drill && !w.drill.includes('{') ? `<a href="${esc(w.drill)}">${esc(w.title)}</a>` : esc(w.title);
        const bar = editing ? `<div class="dash-tools" role="group" aria-label="${esc(tr('Arrange {name}', { name: w.title }))}">
            <button type="button" class="icon-btn" data-mv="-1" data-i="${i}" aria-label="${esc(tr('Move earlier'))}">↑</button>
            <button type="button" class="icon-btn" data-mv="1" data-i="${i}" aria-label="${esc(tr('Move later'))}">↓</button>
            ${['S', 'M', 'L'].map(s => `<button type="button" class="btn btn-sm${w.size === s ? ' btn-primary' : ''}" data-sz="${s}" data-i="${i}" aria-pressed="${w.size === s}">${s}</button>`).join('')}
            <button type="button" class="icon-btn" data-rm="${i}" aria-label="${esc(tr('Remove {name}', { name: w.title }))}">✕</button></div>` : '';
        const kpiTitle = w.drill && !w.drill.includes('{') ? `<a href="${esc(w.drill)}">${esc(w.title)}</a>` : esc(w.title);
        const body = w.renderer === 'kpi' ? renderWidget({ ...w, title: kpiTitle }, res) : renderWidget(w, res);
        return `<section class="card ${SPAN[w.size] || 'span-6'}${editing ? ' dash-edit' : ''}" data-w="${i}"${editing ? ' draggable="true"' : ''}>
          ${w.renderer === 'kpi' ? (bar ? `<div class="row-between"><span></span>${bar}</div>` : '') : `<div class="row-between"><h2>${title}</h2>${bar}</div>`}
          <div class="dash-body" data-no-i18n>${body}</div>
          ${res && res.previous_window && w.renderer !== 'kpi' && w.renderer !== 'meter' && res.previous && res.previous.value !== undefined
            ? `<p class="chart-note">${esc(tr('Previous period: {v}', { v: fmtNum(res.previous.value) }))}</p>` : ''}
        </section>`;
      }).join('');
    };
    await load();
    draw();
    if (!editing) return;

    const all_w = await VEYRS.api('/dashboards/widgets').catch(() => ({ widgets: [] }));
    const sel = el.querySelector('#dash-addw');
    sel.innerHTML = (all_w.widgets || []).map(w => `<option value="${esc(w.key)}">${esc(w.title)}</option>`).join('');
    el.querySelector('#dash-add').addEventListener('click', async () => {
      const spec = (all_w.widgets || []).find(w => w.key === sel.value);
      if (!spec) return;
      widgets.push({ ...spec, id: uid('n'), widget: spec.key, size: 'M', params: {} });
      await load().catch(fail); draw();
    });
    el.querySelector('#dash-save').addEventListener('click', async () => {
      try {
        await call('PUT', `/dashboards/${enc(dash.id)}`, { widgets: widgets.map(w => ({ id: w.id, widget: w.widget, size: w.size, params: w.params || {} })) });
        VEYRS.toast(tr('Layout saved.'), 'ok');
      } catch (e) { fail(e); }
    });
    grid.addEventListener('click', e => {
      const b = e.target.closest('button[data-mv],button[data-sz],button[data-rm]');
      if (!b) return;
      if (b.dataset.rm !== undefined) widgets.splice(Number(b.dataset.rm), 1);
      else if (b.dataset.sz) widgets[Number(b.dataset.i)].size = b.dataset.sz;
      else {
        const i = Number(b.dataset.i), j = i + Number(b.dataset.mv);
        if (j < 0 || j >= widgets.length) return;
        [widgets[i], widgets[j]] = [widgets[j], widgets[i]];
      }
      draw();
    });
    let from = null;
    grid.addEventListener('dragstart', e => { const c = e.target.closest('[data-w]'); if (c) { from = Number(c.dataset.w); e.dataTransfer.effectAllowed = 'move'; } });
    grid.addEventListener('dragover', e => { if (from !== null) e.preventDefault(); });
    grid.addEventListener('drop', e => {
      e.preventDefault();
      const c = e.target.closest('[data-w]');
      if (from === null || !c) return;
      const to = Number(c.dataset.w);
      const [moved] = widgets.splice(from, 1);
      widgets.splice(to, 0, moved);
      from = null;
      draw();
    });
  }

  /* ══ Reports ══════════════════════════════════════════════════════════ */
  async function reportsPage(el) {
    const [types, sched, hist] = await Promise.all([VEYRS.api('/dashboards-reports/types'),
      VEYRS.api('/dashboards-reports/schedules'), VEYRS.api('/dashboards-reports/history')]);
    const offered = (types.types || []).filter(t => t.available);
    let frameworks = [];
    if (offered.some(t => t.key === 'compliance')) {
      frameworks = await VEYRS.api('/compliance/frameworks').catch(() => []);
    }
    const label = k => (types.types.find(t => t.key === k) || { title: k }).title;
    el.innerHTML = `<div class="page-head"><div><h1>${esc(tr('Report catalogue'))}</h1>
        <p>${esc(tr('Every report states when it was generated, from which data, for which scope and with which filters. Reports of modules that are off are not offered.'))}</p></div>
        ${can('report:write') ? `<div class="page-actions"><button type="button" class="btn btn-primary" id="rep-new">${esc(tr('Schedule a report'))}</button></div>` : ''}</div>
      <div class="grid cols-3">${offered.map(t => `<section class="card rep-card" data-key="${esc(t.key)}">
          <h2>${esc(t.title)}</h2><p class="small muted">${esc(t.description)}</p>
          <p class="small"><strong>${esc(tr('Data sources'))}:</strong> ${esc(t.data_sources.join(', '))}</p>
          <div class="form-grid">
            ${t.filters.includes('days') ? `<div class="field"><label class="lbl" for="rd-${esc(t.key)}">${esc(tr('Window'))}</label><select id="rd-${esc(t.key)}" name="days">${[30, 90, 180, 365].map(d => `<option value="${d}"${d === 90 ? ' selected' : ''}>${esc(tr('{n} days', { n: d }))}</option>`).join('')}</select></div>` : ''}
            ${t.filters.includes('framework_id') ? `<div class="field"><label class="lbl" for="rf-${esc(t.key)}">${esc(tr('Framework'))}</label><select id="rf-${esc(t.key)}" name="framework_id"><option value="">${esc(tr('All frameworks (posture)'))}</option>${(frameworks || []).map(f => `<option value="${esc(f.id)}">${esc(f.name)} ${esc(f.version)}</option>`).join('')}</select></div>` : ''}
            ${t.filters.includes('severity') ? `<div class="field"><label class="lbl" for="rs-${esc(t.key)}">${esc(tr('Severity'))}</label><select id="rs-${esc(t.key)}" name="severity"><option value="">${esc(tr('All'))}</option>${['critical', 'high', 'medium', 'low'].map(s => `<option value="${s}">${esc(VEYRS.titleCase(s))}</option>`).join('')}</select></div>` : ''}
            ${t.filters.includes('exposure') ? `<div class="field"><label class="lbl" for="re-${esc(t.key)}">${esc(tr('Exposure'))}</label><select id="re-${esc(t.key)}" name="exposure"><option value="">${esc(tr('All'))}</option>${['internet', 'internal', 'isolated'].map(s => `<option value="${s}">${esc(VEYRS.titleCase(s))}</option>`).join('')}</select></div>` : ''}
          </div>
          <div class="row gap-2">${['pdf', 'xlsx', 'csv', 'json'].map(f => `<button type="button" class="btn btn-sm" data-fmt="${f}">${f.toUpperCase()}</button>`).join('')}</div>
        </section>`).join('') || `<div class="empty"><strong>${esc(tr('No report available'))}</strong>${esc(tr('Your role cannot read the data of any report type.'))}</div>`}</div>
      <section class="card mt-4 flush"><h2>${esc(tr('Schedules'))}</h2><div id="rep-sched"></div></section>
      <section class="card mt-4 flush"><h2>${esc(tr('History'))}</h2><div id="rep-hist"></div></section>`;
    const reload = () => reportsPage(el).catch(fail);
    el.querySelectorAll('.rep-card').forEach(card => card.addEventListener('click', async e => {
      const b = e.target.closest('button[data-fmt]');
      if (!b) return;
      const params = {};
      card.querySelectorAll('[name]').forEach(f => { if (f.value) params[f.name] = f.value; });
      b.disabled = true;
      try { await VEYRS.download(`/dashboards-reports/run/${enc(card.dataset.key)}` + VEYRS.qs({ ...params, format: b.dataset.fmt, store: 'true' }), `report.${b.dataset.fmt}`); VEYRS.toast(tr('Report generated.'), 'ok'); }
      catch (ex) { fail(ex); }
      b.disabled = false;
    }));
    el.querySelector('#rep-sched').innerHTML = VEYRS.table([
      { label: tr('Name'), cell: r => esc(r.name) },
      { label: tr('Report'), cell: r => esc(label(r.report_type)) },
      { label: tr('Format'), cell: r => esc(r.format.toUpperCase()) },
      { label: tr('Cron (UTC)'), cell: r => `<span class="mono">${esc(r.cron)}</span>` },
      { label: tr('Next run'), cell: r => r.enabled ? fmtDate(r.next_run_at) : `<span class="pill st-neutral">${esc(tr('Paused'))}</span>` },
      { label: tr('Last run'), cell: r => r.last_status ? `<span class="pill ${r.last_status === 'ok' ? 'st-ok' : 'st-failed'}" title="${esc(r.last_error || '')}">${esc(r.last_status)}</span> ${fmtDate(r.last_run_at)}` : '—' },
      { label: tr('Recipients'), num: true, cell: r => fmtNum((r.recipient_user_ids || []).length) },
      { label: tr('Actions'), cell: r => can('report:write') ? `<span class="nowrap"><button type="button" class="btn btn-sm" data-run="${esc(r.id)}">${esc(tr('Run now'))}</button>
          <button type="button" class="btn btn-sm" data-toggle="${esc(r.id)}" data-on="${r.enabled ? '0' : '1'}">${esc(r.enabled ? tr('Pause') : tr('Resume'))}</button>
          <button type="button" class="btn btn-sm btn-danger" data-del="${esc(r.id)}">${esc(tr('Delete'))}</button></span>` : '' },
    ], sched.items || [], { emptyTitle: tr('No scheduled report') });
    el.querySelector('#rep-hist').innerHTML = VEYRS.table([
      { label: tr('Generated'), cell: r => fmtDate(r.generated_at) },
      { label: tr('Report'), data: true, cell: r => esc(r.title) },
      { label: tr('Format'), cell: r => esc(r.format.toUpperCase()) },
      { label: tr('Status'), cell: r => `<span class="pill ${r.status === 'ok' ? 'st-ok' : 'st-failed'}" title="${esc(r.error || '')}">${esc(r.status)}</span>` },
      { label: tr('By'), cell: r => esc(r.generated_by_label || '—') },
      { label: tr('Delivered'), num: true, cell: r => fmtNum(r.delivered) },
      { label: 'sha256', cell: r => r.sha256 ? `<span class="mono small">${esc(r.sha256.slice(0, 12))}…</span>` : '—' },
      { label: tr('Actions'), cell: r => r.downloadable ? `<button type="button" class="btn btn-sm" data-dl="${esc(r.id)}">${esc(tr('Download'))}</button>` : '' },
    ], hist.items || [], { emptyTitle: tr('No report generated yet') });
    el.querySelector('#rep-hist').addEventListener('click', e => {
      const b = e.target.closest('button[data-dl]');
      if (b) VEYRS.download(`/dashboards-reports/history/${enc(b.dataset.dl)}/download`, 'report').catch(fail);
    });
    el.querySelector('#rep-sched').addEventListener('click', async e => {
      const b = e.target.closest('button[data-run],button[data-toggle],button[data-del]');
      if (!b) return;
      try {
        if (b.dataset.run) { const s = await call('POST', `/dashboards-reports/schedules/${enc(b.dataset.run)}/run`); VEYRS.toast(s.status === 'ok' ? tr('Report generated and delivered.') : (s.error || tr('The run failed.')), s.status === 'ok' ? 'ok' : 'err'); }
        else if (b.dataset.toggle) await call('PATCH', `/dashboards-reports/schedules/${enc(b.dataset.toggle)}`, { enabled: b.dataset.on === '1' });
        else await call('DELETE', `/dashboards-reports/schedules/${enc(b.dataset.del)}`);
        reload();
      } catch (ex) { fail(ex); }
    });
    const nb = el.querySelector('#rep-new');
    if (nb) nb.addEventListener('click', async () => {
      const users = await VEYRS.api('/users?limit=200').catch(() => ({ items: [] }));
      const fid = uid('repf');
      for (let values = { format: 'pdf', cron: '0 7 * * 1', days: '30', report_type: (offered[0] || {}).key };;) {
        const p = VEYRS.modal({ title: tr('Schedule a report'), wide: true, dismiss: tr('Cancel'), actions: [{ label: tr('Schedule report'), cls: 'btn-primary' }],
          body: `<div id="${fid}" class="form-grid">
            <div class="field"><label class="lbl" for="${fid}-n">${esc(tr('Name'))}</label><input id="${fid}-n" name="name" value="${esc(values.name || '')}"></div>
            <div class="field"><label class="lbl" for="${fid}-t">${esc(tr('Report'))}</label><select id="${fid}-t" name="report_type">${offered.map(t => `<option value="${esc(t.key)}"${t.key === values.report_type ? ' selected' : ''}>${esc(t.title)}</option>`).join('')}</select></div>
            <div class="field"><label class="lbl" for="${fid}-f">${esc(tr('Format'))}</label><select id="${fid}-f" name="format">${['pdf', 'xlsx', 'csv', 'json'].map(f => `<option value="${f}"${f === values.format ? ' selected' : ''}>${f.toUpperCase()}</option>`).join('')}</select></div>
            <div class="field"><label class="lbl" for="${fid}-c">${esc(tr('Cron (UTC)'))}</label><input id="${fid}-c" name="cron" class="mono" value="${esc(values.cron)}"><span class="hint">${esc(tr('minute hour day-of-month month day-of-week, e.g. 0 7 * * 1 = Mondays 07:00 UTC'))}</span></div>
            <div class="field"><label class="lbl" for="${fid}-d">${esc(tr('Window (days)'))}</label><input id="${fid}-d" name="days" type="number" min="1" max="730" value="${esc(values.days)}"></div>
            <fieldset class="checkgroup"><legend class="lbl">${esc(tr('Recipients'))}</legend>${(users.items || []).map(u => `<label class="check"><input type="checkbox" name="u_${esc(u.id)}"${values['u_' + u.id] ? ' checked' : ''}> ${esc(u.full_name || u.email)}</label>`).join('') || `<span class="small muted">${esc(tr('The user list could not be read; the schedule is stored without recipients.'))}</span>`}</fieldset>
          </div>` });
        const f = await p;
        if (f === null || f === undefined) return;
        values = f;
        try {
          const t = offered.find(x => x.key === f.report_type);
          await call('POST', '/dashboards-reports/schedules', { name: f.name, report_type: f.report_type, format: f.format, cron: f.cron,
            params: t && t.filters.includes('days') && f.days ? { days: Number(f.days) } : {},
            recipient_user_ids: Object.keys(f).filter(k => k.startsWith('u_') && f[k]).map(k => k.slice(2)) });
          VEYRS.toast(tr('Report scheduled.'), 'ok');
          return reload();
        } catch (ex) { fail(ex); }
      }
    });
  }

  VEYRS.registerModule({
    key: 'dashboards',
    nav: [
      { group: 'overview', path: 'dashboards', label: tr('Posture dashboards'), ico: 'dashboard', perm: 'dashboard:read', children: [
        { path: 'dashboards', label: tr('Security posture'), def: true },
        { path: 'dashboards', label: tr('Security operations'), q: { d: 'secops' } },
        { path: 'dashboards', label: tr('Vulnerability management'), q: { d: 'vulnerability' } },
        { path: 'dashboards', label: tr('Risk management'), q: { d: 'risk' } },
        { path: 'dashboards', label: tr('Executive'), q: { d: 'executive' } },
      ] },
      { group: 'reporting', path: 'dashboards-reports', label: tr('Report catalogue'), ico: 'reports', perm: 'report:read' },
    ],
    routes: { 'dashboards': dashboardsPage, 'dashboards-reports': reportsPage },
  });
})();
