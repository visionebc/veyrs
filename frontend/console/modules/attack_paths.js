/* VEYRS Console -- Attack paths module.
 *
 * The attack graph as an interactive SVG (layered layout computed here:
 * longest-distance layers from the internet, barycentre ordering to reduce
 * crossings), pan and zoom, click a node or an edge for its evidence, filter
 * by confidence, highlight a path from the ranked list. Analyses (entry
 * points, crown jewels, chokepoints, weak segmentation, excessive
 * permissions) and the configuration of zones, flows, relationships and
 * crown-jewel rules.
 *
 * Wording rule: every path is a POTENTIAL path built from configuration and
 * scan data -- never shown as a compromise that happened.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') return;

  const esc = VEYRS.esc;
  const t = (s, v) => VEYRS.t(s, v);
  const enc = encodeURIComponent;
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || t('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const list = v => (Array.isArray(v) ? v : []);
  const splitList = s => String(s || '').split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
  const SVGNS = 'http://www.w3.org/2000/svg';
  const CONF = ['confirmed', 'observed', 'inferred', 'unknown'];
  const CONF_LABEL = { confirmed: t('Confirmed'), observed: t('Observed'), inferred: t('Inferred'), unknown: t('Unknown') };
  const confPill = c => `<span class="pill ap-conf ap-conf-${CONF.includes(c) ? c : 'unknown'}">${esc((CONF_LABEL[c] || CONF_LABEL.unknown))}</span>`;
  const KIND_LABEL = { reachable: t('reachable'), exploits: t('exploits'), credential_access: t('credential access'),
    admin_to: t('admin to'), trusts: t('trusts'), hosts: t('hosts'), depends_on: t('depends on') };
  const PATH_KIND = { direct: t('Direct'), lateral: t('Lateral movement'), privilege_escalation: t('Privilege escalation') };
  /* Enumerations shown to people, as literal t() calls so the catalog has them. */
  const ENUM = {
    critical: t('Critical'), high: t('High'), medium: t('Medium'), low: t('Low'),
    restricted: t('Restricted'), confidential: t('Confidential'), internal: t('Internal'), public: t('Public'),
    full: t('Full'), discover: t('Discover'), services: t('Services'), cloud: t('Cloud'),
    top: t('Top ports'), web: t('Web ports'), minimal: t('Minimal'),
    pending: t('Pending'), verified: t('Verified'), attested: t('Attested'), lapsed: t('Lapsed'), revoked: t('Revoked'),
    domain: t('Domain'), cidr: t('Network'), asn: t('Autonomous system'),
    infrastructure: t('Infrastructure'), availability: t('Availability'), security: t('Security'),
    internet: t('Internet'), dmz: t('DMZ'), restricted_zone: t('Restricted'), management: t('Management'), ot: t('Operational technology'),
    zone: t('Zone'), asset: t('Asset'), identity: t('Identity'), unknown: t('Unknown'),
  };
  const lbl = v => ENUM[v] || VEYRS.titleCase(v || '');
  let seq = 0;
  const uid = p => p + (++seq);

  function collect(root) {
    const out = {};
    root.querySelectorAll('[name]').forEach(f => { out[f.name] = f.type === 'checkbox' ? f.checked : f.value; });
    return out;
  }
  async function formModal({ title, submitLabel, body, submit }) {
    const fid = uid('apf');
    let live = {};
    const p = VEYRS.modal({ title, wide: true, dismiss: t('Cancel'), body: `<div id="${fid}">${body}</div>`,
      actions: [{ label: submitLabel, cls: 'btn-primary' }] });
    setTimeout(() => {
      const root = document.getElementById(fid);
      if (!root) return;
      const sync = () => { live = collect(root); };
      sync();
      root.addEventListener('input', sync);
      root.addEventListener('change', sync);
    }, 0);
    const r = await p;
    if (r === null || r === undefined) return null;
    try { return await submit(live); } catch (e) { fail(e); return null; }
  }
  const field = (label, input, hint) => `<label class="field"><span class="lbl">${esc(label)}</span>${input}${hint ? `<span class="hint">${esc(hint)}</span>` : ''}</label>`;
  const statement = () => `<div class="explainer ap-statement" role="note"><div class="explainer-body"><strong>${esc(t('Potential paths, not observed compromises.'))}</strong>
    ${esc(t('Every path is assembled from configuration and scan data. Its confidence is the weakest confidence of its edges: confirmed (measured), observed (recorded by a data source), inferred (derived by a rule), unknown.'))}</div></div>`;

  /* ── Layout: layered, left to right ──────────────────────────────────── */

  function layout(nodes, edges) {
    const byId = new Map(nodes.map(n => [n.id, n]));
    const out = new Map();
    edges.forEach(e => { if (byId.has(e.src) && byId.has(e.dst)) { if (!out.has(e.src)) out.set(e.src, []); out.get(e.src).push(e.dst); } });
    const depth = new Map();
    const start = byId.has('internet') ? 'internet' : (nodes[0] && nodes[0].id);
    if (start) {
      depth.set(start, 0);
      const queue = [start];
      while (queue.length) {
        const v = queue.shift();
        for (const w of out.get(v) || []) {
          if (!depth.has(w)) { depth.set(w, depth.get(v) + 1); queue.push(w); }
        }
      }
    }
    let maxD = 0;
    depth.forEach(d => { maxD = Math.max(maxD, d); });
    nodes.forEach(n => { if (!depth.has(n.id)) depth.set(n.id, maxD + 1); });
    // Crown jewels sit in the last column, where every path ends.
    const last = Math.max(...depth.values(), 0) + 1;
    nodes.forEach(n => { if (n.crown_jewel) depth.set(n.id, last); });
    const layers = [];
    nodes.forEach(n => { const d = depth.get(n.id); (layers[d] = layers[d] || []).push(n.id); });
    const cols = layers.filter(Boolean);
    const pos = new Map();
    cols.forEach((col, ci) => col.sort().forEach((id, i) => pos.set(id, { x: ci, y: i })));
    const preds = new Map();
    edges.forEach(e => { if (!preds.has(e.dst)) preds.set(e.dst, []); preds.get(e.dst).push(e.src); });
    for (let pass = 0; pass < 4; pass++) {
      cols.forEach((col, ci) => {
        if (!ci) return;
        const bary = id => {
          const ps = (preds.get(id) || []).map(p => pos.get(p)).filter(p => p && p.x < ci);
          return ps.length ? ps.reduce((a, p) => a + p.y, 0) / ps.length : pos.get(id).y;
        };
        col.sort((a, b) => bary(a) - bary(b) || (a < b ? -1 : 1));
        col.forEach((id, i) => { pos.get(id).y = i; });
      });
    }
    const tallest = Math.max(1, ...cols.map(c => c.length));
    const W = 220, H = 64;
    cols.forEach((col, ci) => {
      const offset = (tallest - col.length) * H / 2;
      col.forEach(id => { const p = pos.get(id); p.px = 80 + ci * W; p.py = 50 + offset + p.y * H; });
    });
    return { pos, width: 160 + (cols.length - 1) * W, height: 100 + (tallest - 1) * H };
  }

  /* ── The graph view ───────────────────────────────────────────────────── */

  function svgEl(tag, attrs, cls) {
    const el = document.createElementNS(SVGNS, tag);
    Object.entries(attrs || {}).forEach(([k, v]) => el.setAttribute(k, String(v)));
    if (cls) el.setAttribute('class', cls);
    return el;
  }
  const short = (s, n) => { const v = String(s || ''); return v.length > n ? v.slice(0, n - 1) + '…' : v; };

  function drawGraph(host, graph, onSelect) {
    host.innerHTML = '';
    const nodes = list(graph.nodes), edges = list(graph.edges);
    if (!nodes.length) { host.innerHTML = empty(t('Nothing to draw'), t('No node matches this filter.')); return null; }
    const { pos, width, height } = layout(nodes, edges);
    const svg = svgEl('svg', { viewBox: `0 0 ${Math.max(600, width)} ${Math.max(320, height)}`, role: 'group',
      'aria-label': t('Attack graph: {n} nodes, {m} edges', { n: nodes.length, m: edges.length }) }, 'ap-svg');
    const defs = svgEl('defs');
    CONF.forEach(c => {
      const m = svgEl('marker', { id: `ap-arrow-${c}`, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
      m.appendChild(svgEl('path', { d: 'M0,0 L10,5 L0,10 z' }, `ap-arrow ap-c-${c}`));
      defs.appendChild(m);
    });
    svg.appendChild(defs);
    const viewport = svgEl('g', {}, 'ap-viewport');
    svg.appendChild(viewport);
    const edgeLayer = svgEl('g'), nodeLayer = svgEl('g');
    viewport.appendChild(edgeLayer);
    viewport.appendChild(nodeLayer);
    const edgeEls = new Map(), nodeEls = new Map();
    edges.forEach(e => {
      const a = pos.get(e.src), b = pos.get(e.dst);
      if (!a || !b) return;
      const dx = Math.max(40, Math.abs(b.px - a.px) / 2);
      const d = `M${a.px + 16},${a.py} C${a.px + dx},${a.py} ${b.px - dx},${b.py} ${b.px - 18},${b.py}`;
      const conf = CONF.includes(e.confidence) ? e.confidence : 'unknown';
      const g = svgEl('g', { tabindex: 0, role: 'button', 'data-edge': e.id,
        'aria-label': t('{kind} edge, {conf}', { kind: (KIND_LABEL[e.kind] || e.kind), conf: CONF_LABEL[conf] }) },
        `ap-edge ap-c-${conf}${e.traversable ? '' : ' ap-display'}${e.on_paths ? ' ap-onpath' : ''}`);
      g.appendChild(svgEl('path', { d }, 'ap-edge-hit'));
      g.appendChild(svgEl('path', { d, 'marker-end': `url(#ap-arrow-${conf})` }, 'ap-edge-line'));
      edgeLayer.appendChild(g);
      edgeEls.set(e.id, g);
    });
    nodes.forEach(n => {
      const p = pos.get(n.id);
      const kind = ['internet', 'zone', 'asset', 'identity'].includes(n.kind) ? n.kind : 'asset';
      const g = svgEl('g', { transform: `translate(${p.px},${p.py})`, tabindex: 0, role: 'button', 'data-node': n.id,
        'aria-label': `${n.label || n.id} (${lbl(kind)})` },
        `ap-node ap-n-${kind}${n.crown_jewel ? ' ap-jewel' : ''}${n.entry_point ? ' ap-entry' : ''}`);
      if (kind === 'zone') g.appendChild(svgEl('rect', { x: -16, y: -12, width: 32, height: 24, rx: 4 }, 'ap-shape'));
      else if (kind === 'identity') g.appendChild(svgEl('path', { d: 'M0,-15 L15,0 L0,15 L-15,0 z' }, 'ap-shape'));
      else g.appendChild(svgEl('circle', { r: kind === 'internet' ? 18 : 14 }, 'ap-shape'));
      const label = svgEl('text', { y: 30, 'text-anchor': 'middle' }, 'ap-label');
      label.textContent = short(n.label || n.id, 26);
      g.appendChild(label);
      const title = svgEl('title');
      title.textContent = n.label || n.id;
      g.appendChild(title);
      nodeLayer.appendChild(g);
      nodeEls.set(n.id, g);
    });
    host.appendChild(svg);

    // Pan and zoom on the viewport transform (attributes, never inline style).
    const view = { x: 0, y: 0, k: 1 };
    const apply = () => viewport.setAttribute('transform', `translate(${view.x},${view.y}) scale(${view.k})`);
    const zoom = (factor, cx, cy) => {
      const k = Math.min(4, Math.max(0.2, view.k * factor));
      const f = k / view.k;
      view.x = cx - (cx - view.x) * f;
      view.y = cy - (cy - view.y) * f;
      view.k = k;
      apply();
    };
    const toLocal = ev => {
      const r = svg.getBoundingClientRect();
      const vb = svg.viewBox.baseVal;
      return { x: (ev.clientX - r.left) * vb.width / r.width, y: (ev.clientY - r.top) * vb.height / r.height };
    };
    svg.addEventListener('wheel', ev => {
      ev.preventDefault();
      const p = toLocal(ev);
      zoom(ev.deltaY < 0 ? 1.15 : 1 / 1.15, p.x, p.y);
    }, { passive: false });
    let drag = null;
    svg.addEventListener('pointerdown', ev => {
      if (ev.target.closest('[data-node],[data-edge]')) return;
      drag = { p: toLocal(ev), x: view.x, y: view.y };
      svg.setPointerCapture(ev.pointerId);
      svg.classList.add('ap-grabbing');
    });
    svg.addEventListener('pointermove', ev => {
      if (!drag) return;
      const p = toLocal(ev);
      view.x = drag.x + p.x - drag.p.x;
      view.y = drag.y + p.y - drag.p.y;
      apply();
    });
    const stop = () => { drag = null; svg.classList.remove('ap-grabbing'); };
    svg.addEventListener('pointerup', stop);
    svg.addEventListener('pointercancel', stop);
    const pick = ev => {
      const n = ev.target.closest('[data-node]'), e = ev.target.closest('[data-edge]');
      if (n) onSelect({ node: n.dataset.node });
      else if (e) onSelect({ edge: e.dataset.edge });
    };
    svg.addEventListener('click', pick);
    svg.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); pick(ev); } });
    const vb = svg.viewBox.baseVal;
    return {
      zoomIn: () => zoom(1.25, vb.width / 2, vb.height / 2),
      zoomOut: () => zoom(1 / 1.25, vb.width / 2, vb.height / 2),
      reset: () => { view.x = 0; view.y = 0; view.k = 1; apply(); },
      highlight(path) {
        svg.classList.toggle('ap-dimmed', !!path);
        nodeEls.forEach(el => el.classList.remove('ap-hl'));
        edgeEls.forEach(el => el.classList.remove('ap-hl'));
        if (!path) return;
        list(path.nodes).forEach(id => { const el = nodeEls.get(id); if (el) el.classList.add('ap-hl'); });
        list(path.edges).forEach(id => { const el = edgeEls.get(id); if (el) el.classList.add('ap-hl'); });
      },
      select(sel) {
        nodeEls.forEach(el => el.classList.toggle('ap-sel', !!sel && el.dataset.node === sel.node));
        edgeEls.forEach(el => el.classList.toggle('ap-sel', !!sel && el.dataset.edge === sel.edge));
      },
    };
  }

  function evidenceRow(ev) {
    if (!ev || typeof ev !== 'object') return '';
    const type = ev.type || 'evidence';
    if (type === 'finding') {
      return `<li><span class="pill st-neutral">${esc(t('Finding'))}</span> <a href="#/findings/${esc(ev.id)}">${esc(ev.title || ev.id)}</a>
        <div class="small muted">${[ev.cve, ev.severity, ev.kev ? 'KEV' : '', ev.public_exploit ? t('public exploit') : '',
          ev.active_exploitation ? t('exploited in the wild') : '', ev.epss ? 'EPSS ' + ev.epss : '', ev.port ? t('port {p}', { p: ev.port }) : '']
          .filter(Boolean).map(x => esc(x)).join(' · ')}</div></li>`;
    }
    const label = { zone_flow: t('Allowed zone flow'), zone_membership: t('Zone membership'), easm: t('Observed from outside (EASM)'),
      asset_exposure: t('Declared internet exposure'), relationship: t('Relationship'), compensating_control: t('Compensating control'),
      privileged_principal: t('Privileged identity'), asset_attribute: t('Asset attribute'), same_zone: t('Same zone') }[type] || type;
    const detail = Object.entries(ev).filter(([k, v]) => k !== 'type' && v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length))
      .map(([k, v]) => `${esc(k)}: ${esc(Array.isArray(v) ? v.join(', ') : (typeof v === 'object' ? JSON.stringify(v) : v))}`).join(' · ');
    return `<li><span class="pill st-neutral">${esc(label)}</span><div class="small muted">${detail}</div></li>`;
  }

  function panelHtml(graph, sel) {
    if (!sel) return `<p class="small muted">${esc(t('Select a node or an edge to see its evidence.'))}</p>`;
    if (sel.node) {
      const n = list(graph.nodes).find(x => x.id === sel.node);
      if (!n) return '';
      return `<h3 data-no-i18n>${esc(n.label || n.id)}</h3>
        <p class="small muted">${esc(lbl(n.kind))}${n.asset_type ? ' · ' + esc(n.asset_type) : ''}${n.criticality ? ' · ' + esc(t('criticality {c}', { c: n.criticality })) : ''}</p>
        ${n.crown_jewel ? `<p><span class="pill ap-jewel-pill">${esc(t('Crown jewel'))}</span> <span class="small">${esc(list(n.crown_reasons).join(', '))}</span></p>` : ''}
        ${n.entry_point ? `<p><span class="pill st-warn">${esc(t('Entry point'))}</span> <span class="small">${esc(t('internet-exposed and exploitable'))}</span></p>` : ''}
        ${n.internet_reachable ? `<p class="small">${esc(t('Reachable from the internet'))}: ${confPill(n.internet_reachable)}</p>` : ''}
        ${list(n.controls).length ? `<p class="small">${esc(t('Compensating controls'))}: ${esc(n.controls.join(', '))}</p>` : ''}
        <p class="small">${esc(t('On {n} potential path(s)', { n: n.on_paths || 0 }))}</p>
        ${n.ref && n.kind === 'asset' ? `<p><a href="#/assets/${esc(n.ref)}">${esc(t('Open the asset'))}</a></p>` : ''}`;
    }
    const e = list(graph.edges).find(x => x.id === sel.edge);
    if (!e) return '';
    const name = id => { const n = list(graph.nodes).find(x => x.id === id); return n ? (n.label || n.id) : id; };
    return `<h3>${esc((KIND_LABEL[e.kind] || e.kind))}</h3>
      <p class="small" data-no-i18n>${esc(name(e.src))} → ${esc(name(e.dst))}</p>
      <p class="small">${confPill(e.confidence)} · ${esc(t('likelihood {p}', { p: Number(e.p).toFixed(2) }))}${e.traversable ? '' : ' · ' + esc(t('shown, not traversed'))}</p>
      <ul class="ap-evidence">${list(e.evidence).map(evidenceRow).join('') || `<li class="small muted">${esc(t('No evidence recorded'))}</li>`}</ul>`;
  }

  async function mainPage(el) {
    const write = can('attackpath:write');
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('Attack paths'))}</h1>
        <p>${esc(t('How an attacker could move from the internet to the crown jewels, through exploitable services, allowed flows, relationships and privileged identities.'))}</p></div>
        <div class="page-actions">${write ? `<button type="button" class="btn btn-primary" id="ap-recompute">${esc(t('Recompute now'))}</button>` : ''}
          ${can('attackpath:read') ? `<a class="btn" href="#/attack_paths-config">${esc(t('Zones and rules'))}</a>` : ''}</div></div>
      ${statement()}
      <div id="ap-body">${loading()}</div>`;
    const recompute = el.querySelector('#ap-recompute');
    if (recompute) recompute.addEventListener('click', async () => {
      recompute.disabled = true;
      try { await call('POST', '/attack-paths/recompute'); VEYRS.toast(t('Attack graph rebuilt.'), 'ok'); await load(); } catch (e) { fail(e); }
      recompute.disabled = false;
    });
    const body = el.querySelector('#ap-body');
    async function load() {
      let analyses;
      try { analyses = await VEYRS.api('/attack-paths/analyses'); } catch (e) {
        if (e && e.status === 404) { body.innerHTML = empty(t('No attack graph yet'), write ? t('Recompute to build the first graph.') : t('The hourly job builds the first graph.')); return; }
        throw e;
      }
      const st = analyses.stats || {};
      body.innerHTML = `
        <div class="kpis">
          ${VEYRS.kpi({ label: esc(t('Potential paths')), value: VEYRS.fmtNum(st.paths || 0), hint: esc(t('computed {when}', { when: fmtDate(analyses.computed_at) })) })}
          ${VEYRS.kpi({ label: esc(t('Entry points')), value: VEYRS.fmtNum(st.entry_points || 0), tone: st.entry_points ? 'warn' : '' })}
          ${VEYRS.kpi({ label: esc(t('Crown jewels')), value: VEYRS.fmtNum(st.crown_jewels || 0) })}
          ${VEYRS.kpi({ label: esc(t('Lateral movement paths')), value: VEYRS.fmtNum(analyses.lateral_movement || 0) })}
          ${VEYRS.kpi({ label: esc(t('Privilege escalation paths')), value: VEYRS.fmtNum(analyses.privilege_escalation || 0) })}
        </div>
        <section class="card mt-4"><div class="row-between"><h2>${esc(t('Graph'))}</h2>
          <form class="filters" id="ap-gf">
            <label class="filter-inline">${esc(t('Minimum confidence'))}<select name="min_confidence"><option value="">${esc(t('Any'))}</option>${CONF.slice(0, 3).map(c => `<option value="${c}">${esc(CONF_LABEL[c])}</option>`).join('')}</select></label>
            <label class="filter-inline ap-check"><input type="checkbox" name="only_paths"${(st.nodes && Object.values(st.nodes).reduce((a, b) => a + b, 0) > 150) ? ' checked' : ''}> ${esc(t('Only what lies on a path'))}</label>
            <button type="button" class="btn btn-sm" data-z="in" aria-label="${esc(t('Zoom in'))}">+</button>
            <button type="button" class="btn btn-sm" data-z="out" aria-label="${esc(t('Zoom out'))}">−</button>
            <button type="button" class="btn btn-sm" data-z="reset">${esc(t('Reset view'))}</button></form></div>
          <div class="ap-legend small muted">${CONF.map(c => `<span class="ap-key ap-c-${c}">${esc(CONF_LABEL[c])}</span>`).join('')}
            <span class="ap-key-node ap-n-zone">${esc(t('zone'))}</span><span class="ap-key-node ap-n-asset">${esc(t('asset'))}</span>
            <span class="ap-key-node ap-n-identity">${esc(t('identity'))}</span><span class="ap-key-node ap-jewel">${esc(t('crown jewel'))}</span></div>
          <div class="ap-graph-wrap"><div class="ap-canvas" id="ap-canvas">${loading()}</div>
            <aside class="ap-panel" id="ap-panel" aria-live="polite"></aside></div></section>
        <section class="card mt-4"><h2>${esc(t('Potential paths by business impact × likelihood'))}</h2><div id="ap-paths">${loading()}</div></section>
        <div class="ap-analyses mt-4">
          <section class="card"><h2>${esc(t('Single points of compromise'))}</h2>${chokepointTable(analyses)}</section>
          <section class="card"><h2>${esc(t('Weak segmentation'))}</h2>${segmentationTable(analyses)}</section>
          <section class="card"><h2>${esc(t('Entry points'))}</h2>${entryTable(analyses)}</section>
          <section class="card"><h2>${esc(t('Excessive permissions'))}</h2>${permissionTable(analyses)}</section>
          <section class="card"><h2>${esc(t('Crown jewels'))}</h2>${jewelTable(analyses)}</section>
        </div>`;
      let graph = null, view = null, selected = null, paths = [];
      const canvas = body.querySelector('#ap-canvas'), panel = body.querySelector('#ap-panel'), gf = body.querySelector('#ap-gf');
      const onSelect = sel => { selected = sel; panel.innerHTML = panelHtml(graph, sel); if (view) view.select(sel); };
      async function loadGraph() {
        const f = collect(gf), qs = new URLSearchParams();
        if (f.min_confidence) qs.set('min_confidence', f.min_confidence);
        if (f.only_paths) qs.set('only_paths', 'true');
        graph = await VEYRS.api('/attack-paths/graph?' + qs.toString());
        view = drawGraph(canvas, graph, onSelect);
        panel.innerHTML = panelHtml(graph, selected);
      }
      gf.addEventListener('change', () => loadGraph().catch(fail));
      gf.addEventListener('click', e => {
        const b = e.target.closest('button[data-z]');
        if (!b || !view) return;
        ({ in: view.zoomIn, out: view.zoomOut, reset: view.reset })[b.dataset.z]();
      });
      const pathsBox = body.querySelector('#ap-paths');
      const d = await VEYRS.api('/attack-paths/paths?limit=100');
      paths = list(d.items);
      pathsBox.innerHTML = paths.length ? `<div class="table-wrap"><table>
        <thead><tr><th scope="col" class="num">#</th><th scope="col">${esc(t('Target'))}</th><th scope="col">${esc(t('Route'))}</th><th scope="col" class="num">${esc(t('Score'))}</th>
          <th scope="col" class="num">${esc(t('Likelihood'))}</th><th scope="col">${esc(t('Confidence'))}</th><th scope="col">${esc(t('Kind'))}</th></tr></thead>
        <tbody>${paths.map(p => `<tr class="ap-path-row" tabindex="0" data-path="${esc(p.id)}">
          <td class="num">${esc(p.rank)}</td><td data-no-i18n>${esc(p.target_label || p.target)}</td>
          <td class="small" data-no-i18n>${list(p.node_labels).map(x => esc(short(x, 28))).join(' <span class="muted" aria-hidden="true">→</span> ')}</td>
          <td class="num">${esc(Number(p.score).toFixed(1))}</td><td class="num">${esc((Number(p.probability) * 100).toFixed(2))}%</td>
          <td>${confPill(p.confidence)}</td><td class="small">${list(p.kinds).map(k => esc((PATH_KIND[k] || k))).join(', ')}</td></tr>`).join('')}</tbody></table></div>`
        : empty(t('No potential path to a crown jewel'), t('Either nothing exploitable is reachable, or no crown jewel is defined.'));
      let active = null;
      const choose = row => {
        const p = paths.find(x => x.id === row.dataset.path);
        active = active === p ? null : p;
        pathsBox.querySelectorAll('tr[data-path]').forEach(r => r.classList.toggle('ap-path-active', !!active && r.dataset.path === active.id));
        if (view) view.highlight(active);
        if (active) canvas.scrollIntoView({ block: 'nearest' });
      };
      pathsBox.addEventListener('click', e => { const r = e.target.closest('tr[data-path]'); if (r) choose(r); });
      pathsBox.addEventListener('keydown', e => { const r = e.target.closest('tr[data-path]'); if (r && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); choose(r); } });
      await loadGraph();
    }
    try { await load(); } catch (e) { body.innerHTML = ''; fail(e); }
  }

  const tableOr = (rows, head, none) => (rows.length ? `<div class="table-wrap"><table><thead><tr>${head.map(h => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>` : `<p class="small muted">${esc(none)}</p>`);
  const chokepointTable = a => tableOr(list(a.chokepoints).map(c => `<tr><td data-no-i18n>${esc(c.label || c.node)}</td><td>${esc(lbl(c.kind))}</td><td class="num">${esc(c.paths)}</td><td class="num">${esc(Math.round(c.share * 100))}%</td></tr>`),
    [t('Node'), t('Kind'), t('Paths'), t('Share of paths')], t('No node sits on a quarter of the paths.'));
  const segmentationTable = a => tableOr(list(a.weak_segmentation).map(s => `<tr><td data-no-i18n>${esc(s.src_label || '—')} → ${esc(s.dst_label || '—')}</td><td class="mono small">${s.flat ? esc(t('flat network')) : esc(list(s.ports).join(', ') || t('any port'))}</td><td class="num">${esc(s.paths)}</td></tr>`),
    [t('Flow'), t('Ports'), t('Paths')], t('No allowed flow is used by a path.'));
  const entryTable = a => tableOr(list(a.entry_points).map(e => `<tr><td data-no-i18n><a href="#/assets/${esc(e.asset_id)}">${esc(e.label)}</a></td><td class="num">${esc(Number(e.p).toFixed(2))}</td><td>${confPill(e.reachability)}</td></tr>`),
    [t('Asset'), t('Likelihood'), t('Reachability')], t('No internet-exposed asset carries an exploitable finding.'));
  const permissionTable = a => tableOr(list(a.excessive_permissions).map(i => `<tr><td data-no-i18n>${esc(i.label)}</td><td class="num">${esc(i.admin_count)}</td><td class="num">${esc(i.crown_jewel_admin)}</td><td class="num">${esc(i.credential_exposed_on)}</td><td class="num">${esc(i.on_paths)}</td><td>${i.excessive ? `<span class="pill st-warn">${esc(t('Excessive'))}</span>` : ''}</td></tr>`),
    [t('Identity'), t('Admin of'), t('Crown jewels'), t('Credential exposed on'), t('Paths'), ''], t('No privileged identity is known (identity module or asset attributes).'));
  const jewelTable = a => tableOr(list(a.crown_jewels).map(j => `<tr><td data-no-i18n><a href="#/assets/${esc(j.asset_id)}">${esc(j.label)}</a></td><td class="small">${esc(list(j.reasons).join(', '))}</td><td class="num">${esc(j.impact)}</td><td class="num">${esc(j.paths)}</td></tr>`),
    [t('Asset'), t('Why'), t('Impact'), t('Paths')], t('No asset matches the crown-jewel rules.'));

  /* ── Configuration: zones, flows, relationships, rules ───────────────── */

  const ZONE_KINDS = ['internet', 'dmz', 'internal', 'restricted', 'management', 'cloud', 'ot'];
  const REL_KINDS = ['admin_to', 'credential_access', 'trusts', 'hosts', 'depends_on', 'reachable'];

  async function configPage(el) {
    const admin = can('attackpath:admin'), write = can('attackpath:write'), del = can('attackpath:delete');
    el.innerHTML = `<div id="ap-cfg">
      <div class="page-head"><div><h1>${esc(t('Attack path rules'))}</h1>
        <p>${esc(t('Network zones and the allowed flows between them, relationships between assets and identities, and what counts as a crown jewel.'))}</p></div></div>
      <section class="card"><div class="row-between"><h2>${esc(t('Zones'))}</h2>${admin ? `<button type="button" class="btn btn-sm btn-primary" id="ap-zone-add">${esc(t('Add zone'))}</button>` : ''}</div><div id="ap-zones">${loading()}</div></section>
      <section class="card mt-4"><div class="row-between"><h2>${esc(t('Allowed flows'))}</h2>${admin ? `<button type="button" class="btn btn-sm btn-primary" id="ap-flow-add">${esc(t('Allow a flow'))}</button>` : ''}</div>
        <p class="small muted">${esc(t('A flow lets hosts inside the source zone reach the destination zone on its ports. Reaching a zone does not put an attacker inside it: only compromising one of its hosts does.'))}</p><div id="ap-flows">${loading()}</div></section>
      <section class="card mt-4"><div class="row-between"><h2>${esc(t('Relationships'))}</h2>${write ? `<button type="button" class="btn btn-sm btn-primary" id="ap-rel-add">${esc(t('Add relationship'))}</button>` : ''}</div>
        <p class="small muted">${esc(t('Written in the attack direction: control of the source gives this access to the destination.'))}</p><div id="ap-rels">${loading()}</div></section>
      <section class="card mt-4"><h2>${esc(t('Crown jewels and search bounds'))}</h2><div id="ap-settings">${loading()}</div></section></div>`;
    let zones = [], flows = [];
    const zname = id => (zones.find(z => z.id === id) || {}).name || id;
    async function load() {
      const [z, r, s] = await Promise.all([VEYRS.api('/attack-paths/zones'), VEYRS.api('/attack-paths/relationships'), VEYRS.api('/attack-paths/settings')]);
      zones = list(z.zones); flows = list(z.flows);
      el.querySelector('#ap-zones').innerHTML = tableOr(zones.map(x => `<tr><td data-no-i18n><strong>${esc(x.name)}</strong></td><td>${esc(lbl(x.kind))}</td><td class="mono small">${esc(list(x.cidrs).join(', ') || '—')}</td>
        <td class="nowrap">${admin ? `<button type="button" class="btn btn-sm" data-zone-edit="${esc(x.id)}">${esc(t('Edit'))}</button>` : ''}${del ? ` <button type="button" class="btn btn-sm btn-danger" data-zone-del="${esc(x.id)}">${esc(t('Delete'))}</button>` : ''}</td></tr>`),
        [t('Zone'), t('Kind'), t('Networks'), ''], t('No zone yet: every asset is treated as one flat network.'));
      el.querySelector('#ap-flows').innerHTML = tableOr(flows.map(f => `<tr><td data-no-i18n>${esc(zname(f.src_zone_id))} → ${esc(zname(f.dst_zone_id))}</td><td class="mono small">${esc(list(f.ports).join(', ') || t('any port'))}</td>
        <td class="small">${esc(f.note || '')}${f.source ? ` <span class="muted">(${esc(f.source)})</span>` : ''}</td><td>${del ? `<button type="button" class="btn btn-sm btn-danger" data-flow-del="${esc(f.id)}">${esc(t('Delete'))}</button>` : ''}</td></tr>`),
        [t('Flow'), t('Ports'), t('Note'), ''], t('No flow allowed between zones.'));
      el.querySelector('#ap-rels').innerHTML = tableOr(list(r.items).map(x => `<tr><td class="mono small">${esc(x.src)}</td><td>${esc((KIND_LABEL[x.kind] || x.kind))}</td><td class="mono small">${esc(x.dst)}</td>
        <td>${confPill(x.confidence)}</td><td class="small">${esc(x.evidence || '')}</td><td>${del ? `<button type="button" class="btn btn-sm btn-danger" data-rel-del="${esc(x.id)}">${esc(t('Delete'))}</button>` : ''}</td></tr>`),
        [t('Source'), t('Relationship'), t('Destination'), t('Confidence'), t('Evidence'), ''], t('No relationship recorded.'));
      drawSettings(s);
    }
    function zoneForm(z) {
      const v = z || { kind: 'internal', cidrs: [] };
      return `${field(t('Name'), `<input name="name" value="${esc(v.name || '')}" required maxlength="120">`)}
        ${field(t('Kind'), `<select name="kind">${ZONE_KINDS.map(k => `<option value="${k}"${k === v.kind ? ' selected' : ''}>${esc(lbl(k))}</option>`).join('')}</select>`)}
        ${field(t('Networks'), `<textarea name="cidrs" rows="3" placeholder="192.0.2.0/24">${esc(list(v.cidrs).join('\n'))}</textarea>`, t('An asset belongs to the zone with the most specific network containing one of its addresses.'))}
        ${field(t('Description'), `<input name="description" value="${esc(v.description || '')}">`)}`;
    }
    const zonePayload = f => ({ name: (f.name || '').trim(), kind: f.kind, cidrs: splitList(f.cidrs), description: f.description || null });
    function drawSettings(s) {
      const cj = s.crown_jewels || {};
      const host = el.querySelector('#ap-settings');
      const crit = ['critical', 'high', 'medium', 'low'], cls = ['restricted', 'confidential', 'internal', 'public'];
      host.innerHTML = `<form id="ap-st">
        <div class="checkgroup"><span class="lbl">${esc(t('Asset criticality'))}</span>${crit.map(c => `<label class="opt"><input type="checkbox" name="crit_${c}"${list(cj.criticality).includes(c) ? ' checked' : ''}> ${esc(lbl(c))}</label>`).join('')}</div>
        <div class="checkgroup"><span class="lbl">${esc(t('Data classification'))}</span>${cls.map(c => `<label class="opt"><input type="checkbox" name="cls_${c}"${list(cj.classifications).includes(c) ? ' checked' : ''}> ${esc(lbl(c))}</label>`).join('')}</div>
        <div class="form-grid">
          ${field(t('Tags'), `<input name="tags" value="${esc(list(cj.tags).join(', '))}">`)}
          ${field(t('Designated assets (ids)'), `<input name="asset_ids" class="mono" value="${esc(list(cj.asset_ids).join(', '))}">`)}
          ${field(t('Paths per target'), `<input name="k" type="number" min="1" max="10" value="${esc(s.k)}">`)}
          ${field(t('Maximum hops'), `<input name="max_hops" type="number" min="2" max="16" value="${esc(s.max_hops)}">`)}
          ${field(t('EPSS counts as exploitable from'), `<input name="epss_threshold" type="number" min="0" max="1" step="0.01" value="${esc(s.epss_threshold)}">`)}
          ${field(t('Admin rights flagged from'), `<input name="admin_threshold" type="number" min="2" value="${esc(s.admin_threshold)}">`)}
        </div>
        <div class="checkgroup"><label class="opt"><input type="checkbox" name="critical_service_components"${cj.critical_service_components ? ' checked' : ''}> ${esc(t('Components of critical business services'))}</label>
          <label class="opt"><input type="checkbox" name="flat_network"${s.flat_network ? ' checked' : ''}> ${esc(t('Treat unzoned assets as one flat network'))}</label></div>
        <div class="checkgroup"><span class="lbl">${esc(t('Assume breach in'))}</span>${zones.filter(z => z.kind !== 'internet').map(z => `<label class="opt"><input type="checkbox" name="ab_${esc(z.id)}"${list(s.assume_breach_zones).includes(z.id) ? ' checked' : ''}> ${esc(z.name)}</label>`).join('') || `<span class="small muted">${esc(t('no zone'))}</span>`}</div>
        ${admin ? `<div class="form-actions"><button type="submit" class="btn btn-primary">${esc(t('Save rules'))}</button></div>` : ''}</form>`;
      const form = host.querySelector('#ap-st');
      if (!admin) form.querySelectorAll('input').forEach(i => { i.disabled = true; });
      form.addEventListener('submit', e => {
        e.preventDefault();
        const f = collect(form);
        call('PUT', '/attack-paths/settings', {
          crown_jewels: { criticality: crit.filter(c => f['crit_' + c]), classifications: cls.filter(c => f['cls_' + c]),
            tags: splitList(f.tags), asset_ids: splitList(f.asset_ids), critical_service_components: !!f.critical_service_components },
          k: Number(f.k), max_hops: Number(f.max_hops), epss_threshold: Number(f.epss_threshold),
          admin_threshold: Number(f.admin_threshold), flat_network: !!f.flat_network,
          assume_breach_zones: zones.filter(z => f['ab_' + z.id]).map(z => z.id),
        }).then(() => VEYRS.toast(t('Rules saved; recompute to apply them.'), 'ok')).catch(fail);
      });
    }
    // Delegated on this render's own root: `el` is the console view and outlives the page.
    el.querySelector('#ap-cfg').addEventListener('click', async e => {
      const b = e.target.closest('button');
      if (!b) return;
      try {
        if (b.id === 'ap-zone-add' || b.dataset.zoneEdit) {
          const z = zones.find(x => x.id === b.dataset.zoneEdit) || null;
          const r = await formModal({ title: z ? t('Edit zone') : t('Add zone'), submitLabel: t('Save'), body: zoneForm(z),
            submit: f => (z ? call('PATCH', `/attack-paths/zones/${enc(z.id)}`, zonePayload(f)) : call('POST', '/attack-paths/zones', zonePayload(f))) });
          if (r) await load();
        } else if (b.id === 'ap-flow-add') {
          if (zones.length < 2) { VEYRS.toast(t('Add two zones first.'), 'err'); return; }
          const opts = zones.map(z => `<option value="${esc(z.id)}">${esc(z.name)}</option>`).join('');
          const r = await formModal({ title: t('Allow a flow'), submitLabel: t('Allow'),
            body: `<div class="form-grid">${field(t('From zone'), `<select name="src">${opts}</select>`)}${field(t('To zone'), `<select name="dst">${opts}</select>`)}</div>
              ${field(t('Ports'), `<input name="ports" placeholder="443, 8443">`, t('Empty = any port.'))}${field(t('Note'), `<input name="note">`)}${field(t('Source of the rule'), `<input name="source" placeholder="${esc(t('firewall export, design document…'))}">`)}`,
            submit: f => call('POST', '/attack-paths/flows', { src_zone_id: f.src, dst_zone_id: f.dst, ports: splitList(f.ports).map(Number), note: f.note || null, source: f.source || null }) });
          if (r) await load();
        } else if (b.id === 'ap-rel-add') {
          const r = await formModal({ title: t('Add relationship'), submitLabel: t('Add'),
            body: `${field(t('Source'), `<input name="src" class="mono" placeholder="asset:<id> · identity:<name>" required>`)}
              ${field(t('Relationship'), `<select name="kind">${REL_KINDS.map(k => `<option value="${k}">${esc(KIND_LABEL[k])}</option>`).join('')}</select>`)}
              ${field(t('Destination'), `<input name="dst" class="mono" placeholder="asset:<id> · identity:<name>" required>`)}
              ${field(t('Confidence'), `<select name="confidence">${CONF.map(c => `<option value="${c}"${c === 'observed' ? ' selected' : ''}>${esc(CONF_LABEL[c])}</option>`).join('')}</select>`)}
              ${field(t('Evidence'), `<textarea name="evidence" rows="2"></textarea>`)}`,
            submit: f => call('POST', '/attack-paths/relationships', { src: f.src, dst: f.dst, kind: f.kind, confidence: f.confidence, evidence: f.evidence || null }) });
          if (r) await load();
        } else if (b.dataset.zoneDel || b.dataset.flowDel || b.dataset.relDel) {
          const ok = await VEYRS.modal({ title: t('Delete?'), body: `<p>${esc(t('This changes the next attack graph.'))}</p>`, dismiss: t('Cancel'), actions: [{ label: t('Delete'), cls: 'btn-danger' }] });
          if (ok === null || ok === undefined) return;
          const path = b.dataset.zoneDel ? `/attack-paths/zones/${enc(b.dataset.zoneDel)}` : b.dataset.flowDel
            ? `/attack-paths/flows/${enc(b.dataset.flowDel)}` : `/attack-paths/relationships/${enc(b.dataset.relDel)}`;
          await call('DELETE', path);
          await load();
        }
      } catch (err) { fail(err); }
    });
    try { await load(); } catch (e) { fail(e); }
  }

  VEYRS.registerModule({
    key: 'attack_paths',
    nav: [{ group: 'exposure', groupLabel: t('Exposure management'), groupIco: 'exposure', path: 'attack_paths',
      label: t('Attack paths'), ico: 'graph', perm: 'attackpath:read' }],
    configure: [{ path: 'attack_paths-config', label: t('Attack path rules'), ico: 'graph', perm: 'attackpath:read',
      sec: 'Exposure management', blurb: t('Zones, allowed flows, relationships and crown jewels.') }],
    icons: { graph: '<circle cx="5" cy="6" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7.3 7.2 10.6 16M16.7 7.2 13.4 16M7.5 6h9"/>' },
    routes: { 'attack_paths': mainPage, 'attack_paths-config': configPage },
  });
})();
