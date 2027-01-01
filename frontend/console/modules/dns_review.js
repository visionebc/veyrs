/* VEYRS Console -- DNS and connections review.
 *
 * What needs attention first, one card per device with every reason and its points;
 * one log file reviewed once; the domains nobody asked for before; the
 * organization's own list; and in Configure the marked countries, the company's
 * DNS servers and the public address lists.
 * Titles and reasons come translated from the API; every other string goes
 * through VEYRS.t and is listed in i18n/en/dns_review.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('dns_review module: the console core (window.VEYRS) is not loaded');
    return;
  }
  const esc = VEYRS.esc, t = VEYRS.t, enc = encodeURIComponent, num = VEYRS.fmtNum;
  const BASE = '/dns-review';
  const date = s => (s ? VEYRS.fmtDate(s) : '—');
  const day = s => (s ? VEYRS.fmtDay(s) : '—');
  const can = p => VEYRS.can(p);
  const fail = e => VEYRS.toast((e && (e.detail || e.message)) || t('Request failed.'), 'err');
  const call = (method, path, body) => VEYRS.api(BASE + path, body === undefined ? { method } : { method, body: JSON.stringify(body) });
  const upload = (path, file) => VEYRS.api(BASE + path, { method: 'POST', body: file });
  const loading = () => `<div class="loading">${esc(t('Loading…'))}</div>`;
  const collect = root => Object.fromEntries([...root.querySelectorAll('[name]')].map(f => [f.name, f.type === 'checkbox' ? f.checked : f.value]));
  const option = (v, label, on) => `<option value="${esc(v)}"${on ? ' selected' : ''}>${esc(label)}</option>`;
  const SEV = () => ({ high: t('High'), medium: t('Medium'), low: t('Low'), info: t('For information') });
  const sevPill = s => `<span class="pill ${s === 'info' ? 'sev-informational' : 'sev-' + s}">${esc(SEV()[s] || s)}</span>`;
  let countryNames = null;
  function country(code) {
    try {
      countryNames = countryNames || new Intl.DisplayNames([VEYRS.lang], { type: 'region' });
      const name = countryNames.of(code);
      return name && name !== code ? `${name} (${code})` : code;
    } catch { return code; }
  }
  const NOT_A_PLACE = () => t('The country of an address says where it is registered. It is no proof of where the computer is.');

  /* ══ One finding, in words ══════════════════════════════════════════ */
  function sentence(f) {
    const v = { n: num(f.count), blocked: num(f.blocked), from: date(f.first_seen), to: date(f.last_seen) };
    const what = f.kind === 'network'
      ? (f.count === 1 ? t('One connection, on {from}.', v) : t('{n} connections, from {from} to {to}.', v))
      : (f.count === 1 ? t('It asked once, on {from}.', v) : t('It asked {n} times, from {from} to {to}.', v));
    const done = !f.blocked ? t('Nothing was blocked.') : f.blocked >= f.count ? t('All of it was blocked.') : t('{blocked} of them were blocked.', v);
    return `${what} ${done}`;
  }
  function example(e) {
    const more = [e.port ? t('port {n}', { n: e.port }) : '', e.country ? country(e.country) : '', '× ' + num(e.count)].filter(Boolean).join(' · ');
    return `<li><span class="mono" data-no-i18n>${esc(e.value)}</span> <span class="muted small">${esc(more)}</span></li>`;
  }
  function findingHtml(f, buttons) {
    const cc = (f.subject.match(/^(?:out|in|signin):([A-Z]{2})$/) || [])[1];
    const sum = f.reasons.map(r => r.points).reduce((a, b) => a + b, 0);
    // The small ones stay closed, or they would hide the ones that matter.
    return `<details class="dr-finding" data-id="${esc(f.id || '')}"${f.score >= 40 ? ' open' : ''}>
      <summary>${sevPill(f.severity)} <strong data-no-i18n>${esc(f.title)}</strong>${cc ? ` <span class="muted" data-no-i18n>${esc(country(cc))}</span>` : ''}
        <span class="small muted">${esc(sentence(f))}</span></summary>
      <ul class="dr-reasons">${f.reasons.map(r => `<li><span class="dr-pts" title="${esc(t('Points'))}">${r.points > 0 ? '+' : ''}${esc(r.points)}</span><span data-no-i18n>${esc(r.text)}</span></li>`).join('')}
        <li class="dr-sum"><span class="dr-pts">${esc(f.score)}</span><span>${esc(sum === f.score ? t('Together, of 100') : t('Together (never more than 100)'))}</span></li></ul>
      ${f.reasons.some(r => /country/.test(r.code)) ? `<p class="muted small">${esc(NOT_A_PLACE())}</p>` : ''}
      <details class="small"><summary>${esc(f.kind === 'network' ? t('The addresses') : t('The names'))}</summary><ul class="dr-examples">${f.examples.map(example).join('')}</ul></details>
      ${buttons ? `<div class="row gap-2 mt-2">${buttons(f)}</div>` : ''}</details>`;
  }
  const deviceHead = (d, extra) => `<div class="dr-dev"><h2 data-no-i18n>${d.name ? `${esc(d.name)} <span class="mono muted">${esc(d.device)}</span>` : `<span class="mono">${esc(d.device)}</span>`}</h2>${extra || ''}</div>`;

  /* ══ What needs attention ═══════════════════════════════════════════ */
  async function allowDialog(f) {
    const same = [[f.subject.replace(/^tunnel:/, ''), f.kind === 'domain' || f.subject.startsWith('tunnel:')
      ? t('{name} and everything below it', { name: f.subject.replace(/^tunnel:/, '') })
      : t('Everything of this kind: {name}', { name: f.title })]];
    const single = f.kind === 'pattern' ? [] : f.examples.filter(e => e.value !== same[0][0]).map(e => [e.value, t('Only {name}', { name: e.value })]);
    return VEYRS.modal({ title: t('It is fine'), dismiss: t('Cancel'),
      body: `<p class="small">${esc(t('VEYRS stops showing it. Your name, the reason and the end are kept in the own list, where you can remove it.'))}</p>
        <div class="field"><label class="lbl" for="dr-av">${esc(t('What is fine'))}</label><select id="dr-av" name="value" data-no-i18n>${[...same, ...new Map(single)].map(([v, l]) => option(v, l)).join('')}</select></div>
        <div class="field"><label class="lbl" for="dr-ad">${esc(t('For'))}</label><select id="dr-ad" name="all">${option('', t('Only this device ({name})', { name: f.device }))}${option('1', t('All devices'))}</select></div>
        <div class="field"><label class="lbl" for="dr-ar">${esc(t('Reason'))}<span class="req">*</span></label><input id="dr-ar" name="reason" required minlength="3" maxlength="600" placeholder="${esc(t('For example: the support company uses it'))}"></div>
        <div class="field"><label class="lbl" for="dr-ae">${esc(t('Until (empty: no end)'))}</label><input id="dr-ae" name="until" type="date"></div>`,
      actions: [{ label: t('It is fine') }] });
  }
  async function eventsDialog(f) {
    const d = await call('GET', `/findings/${enc(f.id)}/events`);
    await VEYRS.modal({ title: f.title, dismiss: t('Close'), wide: true,
      body: `<p class="small">${esc(d.more ? t('The last {n} events of that day. There are more.', { n: d.items.length }) : t('Every event of that day.'))}</p>` + VEYRS.table([
        { label: t('When'), cell: e => date(e.ts) },
        { label: t('From'), data: true, cell: e => `<span class="mono">${esc(e['source.ip'] || '—')}</span>` },
        { label: t('Name or address'), data: true, cell: e => `<span class="mono dr-url">${esc(e['dns.question.name'] || [e['destination.ip'], e['destination.port']].filter(Boolean).join(' : ') || '—')}</span> <span class="muted small">${esc(e['dns.question.type'] || '')}</span>` },
        { label: t('Answer'), cell: e => esc(e['event.type'] === 'denied' ? t('Blocked') : e['dns.response_code'] || '—') },
        { label: t('Log'), data: true, cell: e => esc(e['event.dataset']) },
      ], d.items, { emptyTitle: t('No events left'), emptyHint: t('The events of that day are older than your organization keeps them.') })
        + `<p class="muted small mt-2">${esc(t('The search behind it, for the page Events:'))} <code data-no-i18n>${esc(d.query)}</code></p>` });
  }

  async function mainPage(el, parts, params) {
    const get = k => (params && params.get(k)) || '';
    const f = { days: get('days') || '1', severity: get('severity') || 'low', state: get('state') || 'open', q: get('q'), offset: Number(get('offset')) || 0 };
    const write = can('dnsreview:write');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('DNS and connections review'))}</h1>
        <p>${esc(t('Which names and addresses your devices asked for, and which of them deserve a look. The number says how much speaks for a problem; a person decides.'))}</p></div>
        <div class="page-actions">${write ? `<a class="btn" href="#/dns_review-file">${esc(t('Review a file'))}</a>
          <button type="button" class="btn btn-primary" id="dr-now">${esc(t('Review now'))}</button>` : ''}</div></div>
      <div id="dr-kpis"></div>
      <form class="filters mt-3" id="dr-f" role="search">
        <label class="filter-inline">${esc(t('Period'))}<select name="days">${[['1', t('Today')], ['2', t('Today and yesterday')], ['7', t('7 days')], ['30', t('30 days')]].map(([v, l]) => option(v, l, v === f.days)).join('')}</select></label>
        <label class="filter-inline">${esc(t('From'))}<select name="severity">${Object.entries(SEV()).map(([v, l]) => option(v, l, v === f.severity)).join('')}</select></label>
        <label class="filter-inline">${esc(t('Show'))}<select name="state">${option('open', t('What needs a look'), f.state === 'open')}${option('allowed', t('What somebody accepted'), f.state === 'allowed')}</select></label>
        <input type="search" name="q" value="${esc(f.q)}" aria-label="${esc(t('Device or name'))}" placeholder="${esc(t('Device or name'))}">
        <button type="submit" class="btn">${esc(t('Apply'))}</button></form>
      <div id="dr-l">${loading()}</div>`;
    const go = patch => {
      const q = Object.entries({ ...f, offset: '', ...patch }).filter(([, v]) => v).map(([k, v]) => `${k}=${enc(v)}`).join('&');
      return '#/dns_review' + (q ? '?' + q : '');
    };
    el.querySelector('#dr-f').addEventListener('submit', e => { e.preventDefault(); VEYRS.navigate(go(collect(e.target))); });
    const now = el.querySelector('#dr-now');
    if (now) now.addEventListener('click', async () => {
      now.disabled = true;
      try { await call('POST', '/review'); VEYRS.toast(t('Asked for. The result is here within five minutes.'), 'ok'); } catch (e) { fail(e); now.disabled = false; }
    });
    const d = await VEYRS.get(`${BASE}/findings?limit=25&offset=${f.offset}&days=${enc(f.days)}&severity=${enc(f.severity)}&state=${enc(f.state)}&q=${enc(f.q)}`);
    if (!el.isConnected && !el.querySelector('#dr-l')) return;
    const run = d.state.last_run || {};
    el.querySelector('#dr-kpis').innerHTML = `<div class="kpis">
      ${VEYRS.kpi({ label: esc(t('High')), value: num(d.totals.high), tone: d.totals.high ? 'crit' : '' })}
      ${VEYRS.kpi({ label: esc(t('Medium')), value: num(d.totals.medium) })}
      ${VEYRS.kpi({ label: esc(t('Low')), value: num(d.totals.low), hint: esc(t('{n} only for information', { n: num(d.totals.info) })) })}
      ${VEYRS.kpi({ label: esc(t('DNS questions today')), value: num(run.queries || 0), hint: esc(d.state.reviewed_at ? t('Reviewed {when}', { when: date(d.state.reviewed_at) }) : t('Not reviewed yet')) })}</div>`;
    const notes = [];
    if (d.state.requested) notes.push(t('A review was asked for. It is done within five minutes.'));
    if (run.questions_from) notes.push(t('Too many questions for one run: today was read from {when} on.', { when: date(run.questions_from) }));
    if (run.connections_cut) notes.push(t('Too many different connections in ten minutes: some were left out.'));
    if (!d.can.threats) notes.push(t('Names are not compared with threat lists, because the module Threat intelligence platform is off.'));
    if (d.state.learning_until && Date.parse(d.state.learning_until) > Date.now()) notes.push(t('VEYRS is still learning which domains your organization uses. It marks new ones from {when} on.', { when: day(d.state.learning_until) }));
    const all = new Map(d.items.flatMap(x => x.findings.map(y => [y.id, y])));
    const buttons = x => [
      write && f.state === 'open' ? `<button type="button" class="btn btn-sm" data-act="allow">${esc(t('It is fine'))}</button>` : '',
      `<button type="button" class="btn btn-sm" data-act="events">${esc(t('Show the events'))}</button>`,
      x.alert_id ? `<a class="btn btn-sm" href="#/detection-alert/${enc(x.alert_id)}">${esc(t('Go to the alert'))}</a>` : d.can.alert ? `<button type="button" class="btn btn-sm" data-act="alert">${esc(t('Open an alert'))}</button>` : '',
      x.case_id ? `<a class="btn btn-sm" href="#/cases-case/${enc(x.case_id)}">${esc(t('Go to the case'))}</a>` : write && d.can.case ? `<button type="button" class="btn btn-sm" data-act="case">${esc(t('Open a case'))}</button>` : '',
      write && d.can.detection ? `<button type="button" class="btn btn-sm" data-act="detection">${esc(t('Create the detection'))}</button>` : ''].join('');
    const list = el.querySelector('#dr-l');
    list.innerHTML = notes.map(n => `<p class="dr-note small">${esc(n)}</p>`).join('')
      + (d.items.length ? d.items.map(x => `<section class="card mt-3">${deviceHead(x, x.asset_id ? `<a class="btn btn-sm" href="#/assets/${enc(x.asset_id)}">${esc(t('Open the device'))}</a>` : '')}
          ${x.findings.map(y => findingHtml(y, buttons)).join('')}</section>`).join('')
        : `<div class="empty"><strong>${esc(d.state.reviewed_at && !run.queries && !run.connections ? t('No DNS log arrives') : t('Nothing needs a look'))}</strong>${d.state.reviewed_at && !run.queries && !run.connections
          ? `${esc(t('VEYRS has read no DNS question and no connection today.'))} <a href="#/event-sources">${esc(t('Connect a DNS server or a firewall'))}</a>` : esc(t('Nothing at this level in this time.'))}</div>`)
      + VEYRS.pager({ total: d.total, offset: f.offset, limit: 25, mk: p => go(p), noun: 'devices' });
    list.addEventListener('click', async e => {
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      const x = all.get(b.closest('.dr-finding').dataset.id), url = `/findings/${enc(x.id)}`;
      b.disabled = true;
      try {
        if (b.dataset.act === 'events') await eventsDialog(x);
        else if (b.dataset.act === 'allow') {
          const r = await allowDialog(x);
          if (r) {
            await call('POST', url + '/allow', { value: r.value, all_devices: !!r.all, reason: r.reason, expires_at: r.until ? r.until + 'T23:59:59Z' : null });
            VEYRS.toast(t('Accepted.'), 'ok');
            VEYRS.render();
          }
        } else if (b.dataset.act === 'alert') VEYRS.navigate('#/detection-alert/' + enc((await call('POST', url + '/alert')).alert_id));
        else if (b.dataset.act === 'case') VEYRS.navigate('#/cases-case/' + enc((await call('POST', url + '/case')).case_id));
        else VEYRS.navigate('#/detection-rule/' + enc((await call('POST', url + '/detection')).rule_id));
      } catch (ex) { fail(ex); } finally { b.disabled = false; }
    });
  }

  /* ══ One file, once ═════════════════════════════════════════════════ */
  async function filePage(el) {
    if (!can('dnsreview:write')) { el.innerHTML = `<div class="empty"><strong>${esc(t('You may only look'))}</strong></div>`; return; }
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Review a file'))}</h1>
        <p>${esc(t('One log file, reviewed once. Nothing of it is stored: when you leave this page, the result is gone.'))}</p></div></div>
      <form class="card" id="dr-ff"><div class="field"><label class="lbl" for="dr-file">${esc(t('Log file (up to 50 MB)'))}</label><input type="file" id="dr-file" name="file" required></div>
        <p class="muted small">${esc(t('It reads the logs of BIND, Unbound, dnsmasq, Pi-hole, AdGuard Home (querylog.json) and the Windows DNS server, and FortiGate, FortiADC, Suricata, Zeek and Windows events.'))}</p>
        <button type="submit" class="btn btn-primary">${esc(t('Review'))}</button></form><div id="dr-fr"></div>`;
    el.querySelector('#dr-ff').addEventListener('submit', async e => {
      e.preventDefault();
      const out = el.querySelector('#dr-fr'), b = e.target.querySelector('button'), file = e.target.file.files[0];
      b.disabled = true; out.innerHTML = loading();
      try {
        const d = await upload('/review-file', file);
        const by = new Map();
        d.findings.forEach(x => by.set(x.device, [...(by.get(x.device) || []), x]));
        out.innerHTML = `<p class="mt-3">${esc(t('{q} DNS questions and {c} connections of {d} devices were read.', { q: num(d.queries), c: num(d.connections), d: num(d.devices) }))}
            ${d.lines > d.read ? esc(t('The file has {n} lines; only the first {r} were read.', { n: num(d.lines), r: num(d.read) })) : ''}</p>
          ${d.not_understood ? `<p class="dr-note small">${esc(t('{n} lines were not understood, for example:', { n: num(d.not_understood) }))} <code data-no-i18n>${esc(d.not_understood_example)}</code></p>` : ''}
          ${by.size ? [...by].map(([dev, fs]) => `<section class="card mt-3">${deviceHead({ device: dev })}${fs.map(x => findingHtml(x)).join('')}</section>`).join('')
            : `<div class="empty"><strong>${esc(t('Nothing needs a look'))}</strong></div>`}`;
      } catch (ex) { out.innerHTML = ''; fail(ex); } finally { b.disabled = false; }
    });
  }

  /* ══ New domains ════════════════════════════════════════════════════ */
  async function newPage(el, parts, params) {
    const f = { days: (params && params.get('days')) || '7', q: (params && params.get('q')) || '', offset: Number(params && params.get('offset')) || 0 };
    const go = p => '#/dns_review-new?' + Object.entries({ ...f, offset: '', ...p }).filter(([, v]) => v).map(([k, v]) => `${k}=${enc(v)}`).join('&');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('New domains'))}</h1>
        <p>${esc(t('Domains nobody in your organization had asked for before. Most are harmless; look here when you search the beginning of something.'))}</p></div></div>
      <form class="filters" id="dr-nf" role="search"><label class="filter-inline">${esc(t('Period'))}<select name="days">${[['1', t('Today')], ['7', t('7 days')], ['30', t('30 days')]].map(([v, l]) => option(v, l, v === f.days)).join('')}</select></label>
        <input type="search" name="q" value="${esc(f.q)}" aria-label="${esc(t('Domain'))}" placeholder="${esc(t('Domain'))}"><button type="submit" class="btn">${esc(t('Apply'))}</button></form>
      <div id="dr-nl">${loading()}</div>`;
    el.querySelector('#dr-nf').addEventListener('submit', e => { e.preventDefault(); VEYRS.navigate(go(collect(e.target))); });
    const d = await VEYRS.get(`${BASE}/new-domains?limit=50&offset=${f.offset}&days=${enc(f.days)}&q=${enc(f.q)}`);
    const learning = !d.learning_until || Date.parse(d.learning_until) > Date.now();
    el.querySelector('#dr-nl').innerHTML = VEYRS.table([
      { label: t('Domain'), data: true, cell: x => `<strong class="mono">${esc(x.domain)}</strong>` },
      { label: t('First asked on'), cell: x => day(x.first_day) },
      { label: t('Last asked on'), cell: x => day(x.last_day) },
      { label: t('First device'), data: true, cell: x => `<a class="mono" href="#/dns_review?days=7&severity=info&q=${enc(x.device || '')}">${esc(x.device || '—')}</a>` },
    ], d.items, { emptyTitle: learning ? t('VEYRS is still learning') : t('No new domains'),
      emptyHint: learning ? t('It needs a week of DNS logs to know what is usual.') : '' })
      + VEYRS.pager({ total: d.total, offset: f.offset, limit: 50, mk: go, noun: 'domains' });
  }

  /* ══ Own list ═══════════════════════════════════════════════════════ */
  const removeButton = r => `<button type="button" class="btn btn-sm btn-danger" data-del="${esc(r.id)}" aria-label="${esc(t('Remove {name}', { name: r.value }))}">${esc(t('Remove'))}</button>`;
  function wireRemove(root, reload) {
    root.addEventListener('click', async e => {
      const b = e.target.closest('button[data-del]');
      if (!b) return;
      b.disabled = true;
      try { await call('DELETE', '/rules/' + enc(b.dataset.del)); await reload(); } catch (ex) { fail(ex); b.disabled = false; }
    });
  }
  const ruleColumns = (edit, value) => [
    { label: t('What'), data: true, cell: r => value ? value(r) : `<strong class="mono">${esc(r.value)}</strong>` },
    { label: t('Reason'), data: true, cell: r => esc(r.reason) },
    { label: t('Until'), cell: r => r.expired ? `<span class="pill st-warn">${esc(t('Ended'))}</span>` : r.expires_at ? date(r.expires_at) : esc(t('No end')) },
    { label: t('Added by'), data: true, cell: r => `${esc(r.created_by || '—')}<br><span class="muted small">${esc(date(r.created_at))}</span>` },
    ...(edit ? [{ label: '', cell: removeButton }] : [])];
  async function rulesPage(el) {
    const write = can('dnsreview:write');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('Own list'))}</h1>
        <p>${esc(t('What your organization accepts, and what it never allows. A domain also covers everything below it.'))}</p></div>
        <div class="page-actions">${write ? `<button type="button" class="btn btn-primary" id="dr-add">${esc(t('Add'))}</button>` : ''}</div></div><div id="dr-rl">${loading()}</div>`;
    const list = el.querySelector('#dr-rl');
    const load = async () => {
      const items = (await VEYRS.get(BASE + '/rules')).items;
      const cols = ruleColumns(write);
      cols.splice(1, 0, { label: t('For'), data: true, cell: r => r.device ? `<span class="mono">${esc(r.device)}</span>` : esc(t('All devices')) });
      list.innerHTML = `<h2>${esc(t('Never allowed'))}</h2>${VEYRS.table(cols, items.filter(r => r.kind === 'deny'), { emptyTitle: t('Nothing is forbidden') })}
        <h2 class="mt-4">${esc(t('It is fine'))}</h2>${VEYRS.table(cols, items.filter(r => r.kind === 'allow'), { emptyTitle: t('Nothing was accepted yet') })}`;
    };
    wireRemove(list, load);
    const add = el.querySelector('#dr-add');
    if (add) add.addEventListener('click', async () => {
      const r = await VEYRS.modal({ title: t('Add to the own list'), dismiss: t('Cancel'),
        body: `<div class="field"><label class="lbl" for="dr-rk">${esc(t('It is'))}</label><select id="dr-rk" name="kind">${option('deny', t('Never allowed'))}${option('allow', t('Fine'))}</select></div>
          <div class="field"><label class="lbl" for="dr-rv">${esc(t('Domain, address or network'))}<span class="req">*</span></label><input id="dr-rv" name="value" class="mono" required maxlength="300" placeholder="games.example.com"></div>
          <div class="field"><label class="lbl" for="dr-rd">${esc(t('Only for this device (empty: all)'))}</label><input id="dr-rd" name="device" class="mono" maxlength="255"></div>
          <div class="field"><label class="lbl" for="dr-rr">${esc(t('Reason'))}<span class="req">*</span></label><input id="dr-rr" name="reason" required minlength="3" maxlength="600"></div>
          <div class="field"><label class="lbl" for="dr-re">${esc(t('Until (empty: no end)'))}</label><input id="dr-re" name="until" type="date"></div>`,
        actions: [{ label: t('Add') }] });
      if (!r) return;
      try {
        await call('POST', '/rules', { kind: r.kind, value: r.value, device: r.device || null, reason: r.reason, expires_at: r.until ? r.until + 'T23:59:59Z' : null });
        await load();
      } catch (ex) { fail(ex); }
    });
    await load();
  }

  /* ══ Configure ══════════════════════════════════════════════════════ */
  async function configPage(el) {
    const admin = can('dnsreview:admin');
    el.innerHTML = `<div class="page-head"><div><h1>${esc(t('DNS and connections review'))}</h1>
        <p>${esc(t('The countries your organization marks, its own DNS servers, and the public lists that say what an address is.'))}</p></div></div><div id="dr-c">${loading()}</div>`;
    const root = el.querySelector('#dr-c');
    const load = async () => {
      const [rules, lists] = await Promise.all([VEYRS.get(BASE + '/rules'), VEYRS.get(BASE + '/lists')]);
      const of = k => rules.items.filter(r => r.kind === k);
      const form = (kind, label, hint) => admin ? `<form class="filters mt-3" data-kind="${kind}"><input name="value" required maxlength="60" class="mono" aria-label="${esc(label)}" placeholder="${esc(hint)}">
          <input name="reason" required minlength="3" maxlength="600" aria-label="${esc(t('Reason'))}" placeholder="${esc(t('Reason'))}"><button type="submit" class="btn">${esc(t('Add'))}</button></form>` : '';
      const state = x => x.last_error ? `<span class="pill st-warn">${esc(t('Last download failed'))}</span><br><span class="small">${esc(x.last_error)}</span>`
        : !x.loaded_at ? `<span class="pill st-neutral">${esc(t('Empty'))}</span>` : x.old ? `<span class="pill st-warn">${esc(t('Older than 30 days'))}</span>` : `<span class="pill st-ok">${esc(t('Ready'))}</span>`;
      root.innerHTML = `<section class="card"><h2>${esc(t('Marked countries'))}</h2>
          <p class="small">${esc(t('VEYRS marks no country by itself. Add the ones your organization has no business with, and say why: the reason is shown with every finding.'))} ${esc(NOT_A_PLACE())}</p>
          ${VEYRS.table(ruleColumns(admin, r => `<strong>${esc(country(r.value))}</strong>`), of('country'), { emptyTitle: t('No country is marked') })}
          ${form('country', t('Country code (two letters)'), t('Country code'))}</section>
        <section class="card mt-4"><h2>${esc(t('DNS servers of the company'))}</h2>
          <p class="small">${esc(t('A server inside your network that three or more devices ask is recognized by itself. Add the others, for example a DNS service on the Internet that your company chose.'))}</p>
          ${VEYRS.table(ruleColumns(admin), of('resolver'), { emptyTitle: t('None added by hand') })}
          ${form('resolver', t('Address of the server'), '192.0.2.53')}</section>
        <section class="card mt-4"><h2>${esc(t('Address lists'))}</h2>
          <p class="small">${esc(t('Public lists for the whole installation. VEYRS downloads them by itself; without Internet, load the same file by hand. The last copy stays in use when a download fails.'))}</p>
          ${VEYRS.table([
            { label: t('List'), cell: x => `<strong>${esc(x.name)}</strong><br><span class="muted small">${esc(x.licence)}</span><br><span class="mono small dr-url" data-no-i18n>${esc(x.url)}</span>` },
            { label: t('State'), cell: x => x.enabled ? state(x) : `<span class="pill st-neutral">${esc(t('Switched off'))}</span>` },
            { label: t('Ranges'), num: true, cell: x => num(x.ranges) },
            { label: t('Loaded'), cell: x => `${esc(date(x.loaded_at))}${x.origin && x.origin !== 'download' ? `<br><span class="muted small" data-no-i18n>${esc(x.origin)}</span>` : ''}` },
            ...(lists.can_change ? [{ label: '', cell: x => `<div class="dr-acts" data-key="${esc(x.key)}"><button type="button" class="btn btn-sm" data-act="download">${esc(t('Download now'))}</button>
              <label class="btn btn-sm">${esc(t('Load a file'))}<input type="file" class="sr-only" data-act="file"></label>
              <button type="button" class="btn btn-sm" data-act="${x.enabled ? 'off' : 'on'}">${esc(x.enabled ? t('Switch off') : t('Switch on'))}</button></div>` }] : []),
          ], lists.items)}
          ${lists.can_change ? '' : `<p class="muted small">${esc(t('Only a platform administrator can change these lists.'))}</p>`}</section>`;
    };
    wireRemove(root, load);
    root.addEventListener('submit', async e => {
      e.preventDefault();
      try { await call('POST', '/rules', { kind: e.target.dataset.kind, ...collect(e.target) }); await load(); } catch (ex) { fail(ex); }
    });
    const change = async (b, key, act, file) => {
      b.disabled = true;
      try {
        const r = act === 'file' ? await upload(`/lists/${key}/upload?name=${enc(file.name)}`, file)
          : act === 'download' ? await call('POST', `/lists/${key}/download`) : await call('PUT', `/lists/${key}`, { enabled: act === 'on' });
        if (act === 'download' && r.last_error) VEYRS.toast(r.last_error, 'err');
        else VEYRS.toast(t('Done.'), 'ok');
        await load();
      } catch (ex) { fail(ex); b.disabled = false; }
    };
    root.addEventListener('click', e => { const b = e.target.closest('button[data-act]'); if (b) change(b, b.closest('[data-key]').dataset.key, b.dataset.act); });
    root.addEventListener('change', e => { const i = e.target; if (i.dataset.act === 'file' && i.files[0]) change(i, i.closest('[data-key]').dataset.key, 'file', i.files[0]); });
    await load();
  }

  /* ══ Registration ═══════════════════════════════════════════════════ */
  VEYRS.registerModule({
    key: 'dns_review',
    nav: [
      { group: 'secops', groupLabel: t('Security operations'), groupIco: 'search',
        path: 'dns_review', label: t('DNS review'), ico: 'network', perm: 'dnsreview:read', gated: true,
        children: [
          { path: 'dns_review', label: t('What needs a look'), def: true },
          { path: 'dns_review-new', label: t('New domains') },
          { path: 'dns_review-rules', label: t('Own list') },
          { path: 'dns_review-file', label: t('Review a file') },
        ] },
    ],
    configure: [{ path: 'dns_review-config', label: t('DNS and connections review'), ico: 'network', perm: 'dnsreview:read', gated: true,
      sec: 'Policies & automation', blurb: t('Marked countries, your own DNS servers and the public address lists.') }],
    routes: { 'dns_review': mainPage, 'dns_review-new': newPage, 'dns_review-rules': rulesPage, 'dns_review-file': filePage, 'dns_review-config': configPage },
  });
})();
