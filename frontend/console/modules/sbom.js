/* VEYRS Console -- SBOM module.
 *
 * Software bills of materials: subjects and their version history, components
 * with the dependency depth, vulnerable and malicious components with the
 * chain they are inherited through, license risk against the policy,
 * dependency-confusion indicators, diffs between versions, CycloneDX export,
 * and the policy settings (Configure). Plain JS on the console contract
 * (window.VEYRS): no inline style or handler, every value escaped, every UI
 * string through VEYRS.t and listed in i18n/en/sbom.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('sbom module: the console core (window.VEYRS) is not loaded');
    return;
  }

  const esc = VEYRS.esc;
  const t = (s, v) => VEYRS.t(s, v);
  const enc = encodeURIComponent;
  const fmtDate = s => (s ? VEYRS.fmtDate(s) : '—');
  const num = n => (n === null || n === undefined ? '—' : VEYRS.fmtNum(n));
  const can = p => (typeof VEYRS.can === 'function' ? VEYRS.can(p) : true);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || t('Request failed.'), 'err');
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const empty = (title, hint) => `<div class="empty"><strong>${esc(title)}</strong>${esc(hint || '')}</div>`;
  const qp = (params, k) => {
    if (!params) return null;
    if (typeof params.get === 'function') return params.get(k);
    return params[k] === undefined ? null : params[k];
  };
  const CLASS_LABEL = () => ({
    permissive: t('Permissive'), weak_copyleft: t('Weak copyleft'), strong_copyleft: t('Strong copyleft'),
    network_copyleft: t('Network copyleft'), unknown: t('Unknown'),
  });
  const DECISION_PILL = { allow: 'st-ok', warn: 'st-warn', deny: 'st-failed' };
  const decisionLabel = d => ({ allow: t('Allow'), warn: t('Warn'), deny: t('Deny') }[d] || d);
  const INDICATOR = () => ({
    internal_name: t('Internal name'), no_private_repository: t('No private repository pinned'),
    high_version: t('Suspiciously high version'), public_registry: t('Name exists on the public registry'),
  });
  const classPill = c => `<span class="pill sbom-lic-${esc(c)}">${esc(CLASS_LABEL()[c] || c)}</span>`;
  const sev = s => (s ? VEYRS.sevPill(s) : `<span class="muted">${esc(t('Unknown'))}</span>`);
  const label = c => esc(c.version ? `${c.name}@${c.version}` : c.name);

  function rowNav(container, prefix) {
    container.addEventListener('click', e => {
      const tr = e.target.closest('tr.clickable[data-id]');
      if (tr && tr.dataset.id) VEYRS.navigate(`#/${prefix}/${enc(tr.dataset.id)}`);
    });
  }

  async function download(path, filename) {
    const doc = await VEYRS.api(path);
    const text = typeof doc === 'string' ? doc : JSON.stringify(doc, null, 2);
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([text], { type: 'application/vnd.cyclonedx+json' }));
    link.download = filename;
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  async function assetOptions(selected) {
    let items = [];
    try { const d = await VEYRS.api('/assets?page_size=200'); items = (d && d.items) || []; } catch { items = []; }
    return `<option value="">${esc(t('Not deployed on a known asset'))}</option>` +
      items.map(a => `<option value="${esc(a.id)}"${String(a.id) === String(selected || '') ? ' selected' : ''}>${esc(a.name)}</option>`).join('');
  }

  /* ── Import dialog ───────────────────────────────────────────────────── */
  async function importDialog(subject) {
    const assets = subject ? '' : await assetOptions(null);
    const r = await VEYRS.modal({
      title: subject ? t('Import a new version of {name}', { name: subject.name }) : t('Import an SBOM'),
      wide: true, dismiss: t('Cancel'),
      body: `<form id="sbom-imp" novalidate>
        <div class="field"><label class="lbl" for="sbom-file">${esc(t('Document'))}<span class="req">*</span></label>
          <input id="sbom-file" type="file" name="file" accept=".json,.xml,.spdx,.txt" required>
          <span class="hint">${esc(t('CycloneDX 1.4 to 1.6 (JSON or XML) or SPDX 2.2 / 2.3 (JSON or tag-value). The format is detected.'))}</span></div>
        ${subject ? '' : `<div class="grid2">
          <div class="field"><label class="lbl" for="sbom-sname">${esc(t('SBOM subject'))}</label>
            <input id="sbom-sname" name="subject_name" maxlength="300" placeholder="${esc(t('Defaults to the described component'))}"></div>
          <div class="field"><label class="lbl" for="sbom-asset">${esc(t('Deployed on'))}</label>
            <select id="sbom-asset" name="asset_id">${assets}</select>
            <span class="hint">${esc(t('Findings are raised only for a subject deployed on an asset.'))}</span></div></div>`}
      </form>`,
      actions: [{ label: t('Import'), cls: 'btn-primary' }],
    });
    if (r === null || r === undefined) return null;
    const form = document.getElementById('sbom-imp');
    const input = document.getElementById('sbom-file');
    const file = input && input.files && input.files[0];
    if (!file) { VEYRS.toast(t('Choose a document to import.'), 'err'); return null; }
    const fd = new FormData();
    fd.append('file', file);
    if (subject) fd.append('subject_id', subject.id);
    else if (form) {
      const name = form.querySelector('[name=subject_name]').value.trim();
      const asset = form.querySelector('[name=asset_id]').value;
      if (name) fd.append('subject_name', name);
      if (asset) fd.append('asset_id', asset);
    }
    try {
      const out = await VEYRS.post('/sbom/import', fd);
      const w = (out.warnings || []).length;
      VEYRS.toast(w ? t('Imported with {n} warnings.', { n: w }) : t('SBOM imported.'), 'ok');
      return out;
    } catch (e) {
      const errors = e && e.data && e.data.errors;
      if (errors && errors.length) {
        await VEYRS.modal({
          title: t('The document was not imported'), dismiss: t('Close'),
          body: `<p>${esc(t('Fix these problems and import it again:'))}</p><ul data-no-i18n>${errors.map(x => `<li>${esc(x)}</li>`).join('')}</ul>`,
        });
      } else fail(e);
      return null;
    }
  }

  /* ── Subjects list ───────────────────────────────────────────────────── */
  async function listPage(el, _parts, params) {
    const write = can('sbom:write');
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('Software bills of materials'))}</h1>
        <p>${esc(t('What every application is built from: components, where their vulnerabilities come from, and what their licenses oblige.'))}</p></div>
        <div class="page-actions">${write ? `<button type="button" class="btn btn-primary" id="sbom-add">${esc(t('Import SBOM'))}</button>` : ''}</div></div>
      <div id="sbom-kpi">${loading()}</div>
      <section class="card mt-4" aria-labelledby="sbom-list-h"><h2 id="sbom-list-h">${esc(t('Subjects'))}</h2>
        <div class="row mb-2"><input id="sbom-q" type="search" placeholder="${esc(t('Search subjects'))}" aria-label="${esc(t('Search subjects'))}" value="${esc(qp(params, 'q') || '')}"></div>
        <div id="sbom-list">${loading()}</div></section>`;
    const add = el.querySelector('#sbom-add');
    if (add) add.addEventListener('click', async () => { const out = await importDialog(null); if (out) VEYRS.navigate(`#/sbom-subject/${enc(out.subject.id)}`); });
    const list = el.querySelector('#sbom-list');
    rowNav(list, 'sbom-subject');
    const loadList = async () => {
      const q = el.querySelector('#sbom-q').value.trim();
      const d = await VEYRS.api('/sbom/subjects' + (q ? `?q=${enc(q)}` : ''));
      list.innerHTML = VEYRS.table([
        { label: t('SBOM subject'), data: true, cell: s => `<strong>${esc(s.name)}</strong>${s.application ? `<div class="small muted">${esc(s.application)}</div>` : ''}` },
        { label: t('Deployed on'), data: true, cell: s => (s.asset ? esc(s.asset.name) : `<span class="muted">${esc(t('No asset'))}</span>`) },
        { label: t('Version'), num: true, cell: s => num(s.latest ? s.latest.version_no : null) },
        { label: t('Components'), num: true, cell: s => num(s.latest ? s.latest.component_count : null) },
        { label: t('Vulnerable'), num: true, cell: s => num(s.latest ? s.latest.vulnerable_count : null) },
        { label: t('Format'), data: true, cell: s => (s.latest ? esc(`${s.latest.format} ${s.latest.spec_version}`) : '—') },
        { label: t('Imported'), cell: s => fmtDate(s.latest && s.latest.created_at) },
      ], (d && d.items) || [], { onRow: true, emptyTitle: t('No SBOMs yet'), emptyHint: t('Import a CycloneDX or SPDX document to start.') });
    };
    let timer = null;
    el.querySelector('#sbom-q').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => loadList().catch(fail), 250); });
    const s = await VEYRS.api('/sbom/summary');
    const v = s.vulnerabilities || {};
    el.querySelector('#sbom-kpi').innerHTML = `<div class="grid cols-4">
        ${VEYRS.kpi({ label: esc(t('Subjects')), value: num(s.subjects) })}
        ${VEYRS.kpi({ label: esc(t('Components')), value: num(s.components), hint: esc(t('latest versions')) })}
        ${VEYRS.kpi({ label: esc(t('Vulnerable matches')), value: num(Object.values(v).reduce((a, b) => a + b, 0)),
          tone: (v.critical || v.high) ? 'crit' : '' })}
        ${VEYRS.kpi({ label: esc(t('Malicious packages')), value: num(s.malicious), tone: s.malicious ? 'crit' : '' })}
      </div>
      <div class="grid2 mt-4">
        <section class="card"><h2>${esc(t('Vulnerabilities by severity'))}</h2>${VEYRS.donut(v)}</section>
        <section class="card"><h2>${esc(t('License risk'))}</h2>${VEYRS.bars(Object.fromEntries(
          Object.keys(CLASS_LABEL()).map(k => [k, (s.license_classes || {})[k] || 0])))}</section>
      </div>`;
    await loadList();
  }

  /* ── Subject detail ──────────────────────────────────────────────────── */
  const TABS = ['components', 'vulnerabilities', 'licenses', 'confusion', 'diff'];
  const tabLabel = k => ({ components: t('Components'), vulnerabilities: t('Vulnerabilities'), licenses: t('Licenses'),
    confusion: t('Dependency confusion'), diff: t('Changes') }[k]);

  async function subjectPage(el, parts, params) {
    const id = parts && parts[0];
    if (!id) return VEYRS.navigate('#/sbom');
    const write = can('sbom:write');
    const subject = await VEYRS.api(`/sbom/subjects/${enc(id)}`);
    const versions = (await VEYRS.api(`/sbom/subjects/${enc(id)}/versions`)).items || [];
    let current = versions.find(v => v.id === qp(params, 'version')) || versions[0] || null;
    let tab = TABS.includes(qp(params, 'tab')) ? qp(params, 'tab') : 'components';
    el.innerHTML = `
      <nav class="crumbs" aria-label="${esc(t('Breadcrumb'))}"><a href="#/sbom">${esc(t('Software bills of materials'))}</a><span class="sep">/</span><span aria-current="page" data-no-i18n>${esc(subject.name)}</span></nav>
      <div class="page-head"><div><h1 data-no-i18n>${esc(subject.name)}</h1>
        <p>${subject.asset ? esc(t('Deployed on {asset}', { asset: subject.asset.name })) : esc(t('Not linked to an asset: results are shown here only, no findings are raised.'))}</p></div>
        <div class="page-actions">
          ${write ? `<button type="button" class="btn" id="sbom-edit">${esc(t('Edit'))}</button>
            <button type="button" class="btn" id="sbom-rescan"${current ? '' : ' disabled'}>${esc(t('Re-match'))}</button>
            <button type="button" class="btn btn-primary" id="sbom-newv">${esc(t('Import new version'))}</button>` : ''}
          <button type="button" class="btn" id="sbom-export"${current ? '' : ' disabled'}>${esc(t('Export CycloneDX'))}</button>
          ${can('sbom:delete') ? `<button type="button" class="btn btn-danger" id="sbom-del">${esc(t('Delete'))}</button>` : ''}
        </div></div>
      <div class="row mb-2"><label class="small muted" for="sbom-ver">${esc(t('Version'))}</label>
        <select id="sbom-ver">${versions.map(v => `<option value="${esc(v.id)}"${current && v.id === current.id ? ' selected' : ''}>${esc(t('Version {n}', { n: v.version_no }))} · ${esc(fmtDate(v.created_at))}</option>`).join('')}</select></div>
      <div id="sbom-head"></div>
      <div class="tabs mt-3">${TABS.map(k => `<button type="button" data-t="${k}" class="${k === tab ? 'active' : ''}">${esc(tabLabel(k))}</button>`).join('')}</div>
      <div id="sbom-body">${current ? loading() : empty(t('No versions'), t('Import a document for this subject.'))}</div>`;

    const body = el.querySelector('#sbom-body');
    const head = el.querySelector('#sbom-head');
    const drawHead = async () => {
      if (!current) { head.innerHTML = ''; return; }
      const v = await VEYRS.api(`/sbom/versions/${enc(current.id)}`);
      const sevs = v.vulnerabilities_by_severity || {};
      head.innerHTML = `<div class="grid cols-4">
          ${VEYRS.kpi({ label: esc(t('Components')), value: num(v.component_count) })}
          ${VEYRS.kpi({ label: esc(t('Dependencies')), value: num(v.dependency_count) })}
          ${VEYRS.kpi({ label: esc(t('Vulnerable components')), value: num(v.vulnerable_count), tone: v.vulnerable_count ? 'crit' : '' })}
          ${VEYRS.kpi({ label: esc(t('Critical or high')), value: num((sevs.critical || 0) + (sevs.high || 0)) })}
        </div>
        <p class="small muted mt-2" data-no-i18n>${esc(`${v.format} ${v.spec_version}`)}${v.serial_number ? ' · ' + esc(v.serial_number) : ''} · ${esc((v.metadata && v.metadata.tools || []).join(', '))}</p>
        ${(v.warnings || []).length ? `<details class="mt-2"><summary class="small">${esc(t('{n} import warnings', { n: v.warnings.length }))}</summary><ul class="small" data-no-i18n>${v.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul></details>` : ''}`;
    };

    async function drawTab() {
      if (!current) return;
      body.innerHTML = loading();
      const vid = enc(current.id);
      if (tab === 'components') {
        const d = await VEYRS.api(`/sbom/versions/${vid}/components?limit=2000`);
        body.innerHTML = VEYRS.table([
          { label: t('Component'), data: true, cell: c => `<strong>${esc(c.name)}</strong>${c.group ? `<div class="small muted">${esc(c.group)}</div>` : ''}` },
          { label: t('Version'), data: true, cell: c => esc(c.version || '—') },
          { label: t('Ecosystem'), data: true, cell: c => esc(c.ecosystem || c.type) },
          { label: t('Dependency'), cell: c => (c.direct ? esc(t('Direct')) : esc(t('Transitive, depth {n}', { n: c.depth === null ? '?' : c.depth }))) },
          { label: t('License'), data: true, cell: c => `${classPill(c.license_class)} <span class="small muted">${esc(c.license || '')}</span>` },
          { label: t('Vulnerabilities'), num: true, cell: c => (c.vulnerabilities ? `<strong>${num(c.vulnerabilities)}</strong>` : '0') },
          { label: 'purl', data: true, cell: c => `<span class="mono small">${esc(c.purl || '')}</span>` },
        ], d.items || [], { emptyTitle: t('No components'), emptyHint: '' });
      } else if (tab === 'vulnerabilities') {
        const d = await VEYRS.api(`/sbom/versions/${vid}/vulnerabilities`);
        const items = d.items || [];
        body.innerHTML = items.length ? `<div class="table-wrap"><table><thead><tr>
            <th scope="col">${esc(t('Advisory'))}</th><th scope="col">${esc(t('Severity'))}</th><th scope="col">${esc(t('Component'))}</th>
            <th scope="col">${esc(t('Fixed in'))}</th><th scope="col">${esc(t('How it is included'))}</th></tr></thead>
          <tbody>${items.map(x => `<tr>
            <td data-no-i18n><strong class="mono">${esc(x.advisory_id)}</strong>${x.malicious ? ` <span class="pill st-failed">${esc(t('Malicious'))}</span>` : ''}
              <div class="small muted">${esc((x.aliases || []).join(', '))}</div><div class="small">${esc(x.summary || '')}</div></td>
            <td>${sev(x.severity)}${x.cvss_score !== null && x.cvss_score !== undefined ? ` <span class="small muted">${esc(x.cvss_score)}</span>` : ''}
              <div class="small muted">${esc(x.source.toUpperCase())}</div></td>
            <td data-no-i18n>${label(x.component)}</td>
            <td data-no-i18n>${esc((x.fixed_versions || []).join(', ') || '—')}</td>
            <td>${x.direct ? esc(t('Direct dependency')) : `${esc(t('Inherited through'))}<ol class="small sbom-chain" data-no-i18n>${(x.chains || []).map(ch => `<li>${ch.map(esc).join(' → ')}</li>`).join('')}</ol>`}</td>
          </tr>`).join('')}</tbody></table></div>${d.total > items.length
            ? `<p class="small muted">${esc(t('The first {n} of {total} vulnerable components, worst first.', { n: num(items.length), total: num(d.total) }))}</p>` : ''}`
          : empty(t('No vulnerable components'), t('No OSV advisory or NVD applicability matches this version. Re-match after the advisory data is refreshed.'));
      } else if (tab === 'licenses') {
        const d = await VEYRS.api(`/sbom/versions/${vid}/licenses`);
        const labels = CLASS_LABEL();
        body.innerHTML = `<div class="grid2"><section class="card"><h2>${esc(t('By risk class'))}</h2>${VEYRS.bars(d.classes || {})}</section>
          <section class="card"><h2>${esc(t('Policy'))}</h2><ul class="sbom-policy">${Object.keys(labels).map(k => `<li>${classPill(k)} <span class="pill ${DECISION_PILL[d.policy[k]] || 'st-neutral'}">${esc(decisionLabel(d.policy[k]))}</span></li>`).join('')}</ul>
          ${can('sbom:admin') ? `<p class="small"><a href="#/sbom-config">${esc(t('Change the license policy'))}</a></p>` : ''}</section></div>
          <section class="card mt-4"><h2>${esc(t('Components that need attention'))}</h2>
          ${VEYRS.table([
            { label: t('Component'), data: true, cell: c => label(c) },
            { label: t('License'), data: true, cell: c => esc(c.license || t('No license stated')) },
            { label: t('Class'), cell: c => classPill(c.license_class) },
            { label: t('Decision'), cell: c => `<span class="pill ${DECISION_PILL[c.decision] || 'st-neutral'}">${esc(decisionLabel(c.decision))}</span>` },
          ], d.attention || [], { emptyTitle: t('Every license is allowed'), emptyHint: t('No component is in a class the policy warns about or denies.') })}</section>`;
      } else if (tab === 'confusion') {
        const d = await VEYRS.api(`/sbom/versions/${vid}/confusion`);
        const names = INDICATOR();
        body.innerHTML = `<p class="small muted measure">${esc(t('Components whose name matches an internal namespace pattern, with what makes them look like a dependency-confusion target. Configure the patterns under SBOM policy.'))}</p>
          ${VEYRS.table([
            { label: t('Package'), data: true, cell: c => `<strong>${esc(c.package_name || c.name)}</strong> <span class="small muted">${esc(c.version || '')}</span>` },
            { label: t('Ecosystem'), data: true, cell: c => esc(c.ecosystem || '—') },
            { label: t('Indicators'), cell: c => (c.indicators || []).map(i => `<span class="pill ${i === 'public_registry' ? 'st-failed' : i === 'high_version' ? 'st-warn' : 'st-neutral'}">${esc(names[i] || i)}</span>`).join(' ') },
          ], d.items || [], { emptyTitle: t('No internal-named components'), emptyHint: t('No component matches an internal namespace pattern.') })}`;
      } else if (tab === 'diff') {
        const others = versions.filter(v => v.id !== current.id);
        if (!others.length) { body.innerHTML = empty(t('Only one version'), t('Import another version to compare.')); return; }
        body.innerHTML = `<div class="row mb-2"><label class="small muted" for="sbom-from">${esc(t('Compare with'))}</label>
          <select id="sbom-from">${others.map(v => `<option value="${esc(v.id)}">${esc(t('Version {n}', { n: v.version_no }))}</option>`).join('')}</select></div><div id="sbom-diff"></div>`;
        const sel = body.querySelector('#sbom-from');
        const out = body.querySelector('#sbom-diff');
        const run = async () => {
          const older = versions.find(v => v.id === sel.value);
          const [a, b] = older.version_no < current.version_no ? [older, current] : [current, older];
          const d = await VEYRS.api(`/sbom/diff?from=${enc(a.id)}&to=${enc(b.id)}`);
          const list = (title, items, fmt) => `<section class="card"><h3>${esc(title)} <span class="muted">${num(items.length)}</span></h3>
            ${items.length ? `<ul class="small" data-no-i18n>${items.map(i => `<li>${fmt(i)}</li>`).join('')}</ul>` : `<p class="small muted">${esc(t('None'))}</p>`}</section>`;
          out.innerHTML = `<p class="small muted">${esc(t('From version {a} to version {b}; {n} components unchanged.', { a: d.from.version_no, b: d.to.version_no, n: d.unchanged }))}</p>
            <div class="grid cols-2">
              ${list(t('Added'), d.added, i => label(i))}${list(t('Removed'), d.removed, i => label(i))}
              ${list(t('Upgraded'), d.upgraded, i => esc(`${i.name} ${i.from} → ${i.to}`))}${list(t('Downgraded'), d.downgraded, i => esc(`${i.name} ${i.from} → ${i.to}`))}
            </div>`;
        };
        sel.addEventListener('change', () => run().catch(fail));
        await run();
      }
    }

    el.querySelector('.tabs').addEventListener('click', e => {
      const b = e.target.closest('button[data-t]');
      if (!b) return;
      tab = b.dataset.t;
      el.querySelectorAll('.tabs button').forEach(x => x.classList.toggle('active', x === b));
      drawTab().catch(fail);
    });
    el.querySelector('#sbom-ver').addEventListener('change', e => {
      current = versions.find(v => v.id === e.target.value) || current;
      Promise.all([drawHead(), drawTab()]).catch(fail);
    });
    const exp = el.querySelector('#sbom-export');
    if (exp) exp.addEventListener('click', () => download(`/sbom/versions/${enc(current.id)}/export`,
      `${subject.name.replace(/[^A-Za-z0-9._-]+/g, '-')}-v${current.version_no}.cdx.json`).then(() => VEYRS.toast(t('Export downloaded.'), 'ok'), fail));
    const newv = el.querySelector('#sbom-newv');
    if (newv) newv.addEventListener('click', async () => { if (await importDialog(subject)) VEYRS.render(); });
    const rescan = el.querySelector('#sbom-rescan');
    if (rescan) rescan.addEventListener('click', async () => {
      rescan.disabled = true;
      try {
        const r = await VEYRS.post(`/sbom/versions/${enc(current.id)}/rescan`, {});
        VEYRS.toast(t('Re-matched: {n} vulnerabilities.', { n: r.match.vulnerabilities }), 'ok');
        await Promise.all([drawHead(), drawTab()]);
      } catch (e) { fail(e); } finally { rescan.disabled = false; }
    });
    const edit = el.querySelector('#sbom-edit');
    if (edit) edit.addEventListener('click', async () => {
      const assets = await assetOptions(subject.asset && subject.asset.id);
      const r = await VEYRS.modal({
        title: t('Edit {name}', { name: subject.name }), wide: true, dismiss: t('Cancel'),
        body: `<form id="sbom-edit-f"><div class="grid2">
          <div class="field"><label class="lbl" for="sbe-name">${esc(t('Name'))}</label><input id="sbe-name" name="name" maxlength="300" value="${esc(subject.name)}"></div>
          <div class="field"><label class="lbl" for="sbe-app">${esc(t('Application'))}</label><input id="sbe-app" name="application" maxlength="300" value="${esc(subject.application || '')}"></div></div>
          <div class="field"><label class="lbl" for="sbe-asset">${esc(t('Deployed on'))}</label><select id="sbe-asset" name="asset_id">${assets}</select>
            <span class="hint">${esc(t('Changing the asset moves the findings: the new asset gets them, the old one reconciles them as absent.'))}</span></div>
          <div class="field"><label class="lbl" for="sbe-desc">${esc(t('Description'))}</label><textarea id="sbe-desc" name="description" rows="3">${esc(subject.description || '')}</textarea></div></form>`,
        actions: [{ label: t('Save'), cls: 'btn-primary' }],
      });
      if (r === null || r === undefined) return;
      const f = document.getElementById('sbom-edit-f');
      const asset = f.querySelector('[name=asset_id]').value;
      const payload = { name: f.querySelector('[name=name]').value.trim() || subject.name,
        application: f.querySelector('[name=application]').value.trim(), description: f.querySelector('[name=description]').value };
      if (asset) payload.asset_id = asset; else payload.unlink_asset = true;
      try { await VEYRS.patch(`/sbom/subjects/${enc(subject.id)}`, payload); VEYRS.toast(t('Subject saved.'), 'ok'); VEYRS.render(); } catch (e) { fail(e); }
    });
    const del = el.querySelector('#sbom-del');
    if (del) del.addEventListener('click', async () => {
      const r = await VEYRS.modal({ title: t('Delete subject'), dismiss: t('Cancel'),
        body: `<p>${esc(t('Delete {name} and every version of it? Its findings are reconciled as absent.', { name: subject.name }))}</p>`,
        actions: [{ label: t('Delete'), cls: 'btn-danger' }] });
      if (r === null || r === undefined) return;
      try { await VEYRS.del(`/sbom/subjects/${enc(subject.id)}`); VEYRS.toast(t('Subject deleted.'), 'ok'); VEYRS.navigate('#/sbom'); } catch (e) { fail(e); }
    });
    await drawHead();
    await drawTab();
  }

  /* ── Settings (Configure) ────────────────────────────────────────────── */
  async function configPage(el) {
    const admin = can('sbom:admin');
    const d = await VEYRS.api('/sbom/settings');
    const v = d.values || {};
    const labels = CLASS_LABEL();
    const nsText = (v.internal_namespaces || []).map(n => `${n.ecosystem || '*'} ${n.pattern}`).join('\n');
    const dis = admin ? '' : ' disabled';
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('SBOM policy'))}</h1>
        <p>${esc(t('Which license classes are acceptable, which package names are internal, and whether VEYRS may ask public services about components.'))}</p></div></div>
      <form class="card" id="sbom-cfg" novalidate>
        <section class="formsec"><h3>${esc(t('License policy'))}</h3><p class="lede">${esc(t('A denied class raises a finding on the asset the subject is deployed on; a warned class is shown here only.'))}</p>
          <div class="grid2">${Object.keys(labels).map(k => `<div class="field"><label class="lbl" for="sbc-${k}">${esc(labels[k])}</label>
            <select id="sbc-${k}" name="lp_${k}"${dis}>${['allow', 'warn', 'deny'].map(x => `<option value="${x}"${(v.license_policy || {})[k] === x ? ' selected' : ''}>${esc(decisionLabel(x))}</option>`).join('')}</select></div>`).join('')}</div></section>
        <section class="formsec"><h3>${esc(t('Internal namespaces'))}</h3><p class="lede">${esc(t('One per line: an ecosystem (or *) and a name pattern, for example: npm @acme/* or Maven com.acme.*'))}</p>
          <div class="field"><label class="lbl" for="sbc-ns">${esc(t('Patterns'))}</label><textarea id="sbc-ns" name="ns" rows="5" class="mono"${dis}>${esc(nsText)}</textarea></div>
          <div class="field"><label class="lbl" for="sbc-hv">${esc(t('Suspicious major version from'))}</label><input id="sbc-hv" name="hv" type="number" min="1" value="${esc(v.high_version_threshold)}"${dis}></div></section>
        <section class="formsec"><h3>${esc(t('Outbound lookups'))}</h3><p class="lede">${esc(t('Both are off by default. Calls go through the trust store and the outbound guard.'))}</p>
          <div class="switches">
            <label><input type="checkbox" name="osv_online"${v.osv_online ? ' checked' : ''}${dis}><span><span class="t">${esc(t('Query OSV online'))}</span><span class="d">${esc(t('Ask api.osv.dev about every component when matching and keep the advisories in the local store.'))}</span></span></label>
            <label><input type="checkbox" name="registry_check"${v.registry_check ? ' checked' : ''}${dis}><span><span class="t">${esc(t('Check public registries'))}</span><span class="d">${esc(t('Look up internal-named packages on npm, PyPI, Maven Central and NuGet.'))}</span></span></label>
            <label><input type="checkbox" name="generate_findings"${v.generate_findings ? ' checked' : ''}${dis}><span><span class="t">${esc(t('Raise findings'))}</span><span class="d">${esc(t('Send vulnerable, malicious, denied-license and confusion results to the findings of the linked asset.'))}</span></span></label>
          </div></section>
        ${admin ? `<div class="row"><button type="submit" class="btn btn-primary">${esc(t('Save'))}</button></div>` : `<p class="small muted">${esc(t('Only an SBOM administrator can change these settings.'))}</p>`}
      </form>`;
    const form = el.querySelector('#sbom-cfg');
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const lp = {};
      Object.keys(labels).forEach(k => { lp[k] = form.querySelector(`[name=lp_${k}]`).value; });
      const ns = form.querySelector('[name=ns]').value.split('\n').map(l => l.trim()).filter(Boolean).map(l => {
        const bits = l.split(/\s+/);
        return bits.length > 1 ? { ecosystem: bits[0], pattern: bits.slice(1).join(' ') } : { ecosystem: '*', pattern: bits[0] };
      });
      const payload = { license_policy: lp, internal_namespaces: ns, high_version_threshold: Number(form.querySelector('[name=hv]').value) || 99,
        osv_online: form.querySelector('[name=osv_online]').checked, registry_check: form.querySelector('[name=registry_check]').checked,
        generate_findings: form.querySelector('[name=generate_findings]').checked };
      try { await VEYRS.put('/sbom/settings', payload); VEYRS.toast(t('SBOM policy saved.'), 'ok'); } catch (ex) { fail(ex); }
    });
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */
  VEYRS.registerModule({
    key: 'sbom',
    nav: [
      { group: 'appsec', groupLabel: t('Application security'), groupIco: 'software', before: 'intelligence',
        path: 'sbom', label: t('SBOM'), ico: 'software', perm: 'sbom:read' },
    ],
    configure: [
      { path: 'sbom-config', label: t('SBOM policy'), ico: 'policies', perm: 'sbom:read', sec: 'Application security',
        blurb: t('License policy, internal namespaces and outbound lookups for software bills of materials.') },
    ],
    sections: { 'Application security': ['software', 'Policies for code, dependencies and secrets.'] },
    routes: {
      'sbom': listPage,
      'sbom-subject': subjectPage,
      'sbom-config': configPage,
    },
  });
})();
