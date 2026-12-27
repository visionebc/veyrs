/* VEYRS Console -- IP blocking module.
 *
 * Manage what is blocked on FortiGate, OPNsense and Cloudflare, by hand, and
 * the WAF rules of a Cloudflare zone. What is not connected is not offered. A
 * menu group of its own: it needs neither Sentinel nor AI. Plain JS on the
 * console contract (window.VEYRS); every value escaped, every UI string
 * through VEYRS.t and listed in i18n/en/ip_blocking.json.
 */
'use strict';
(function () {
  const VEYRS = window.VEYRS;
  if (!VEYRS || typeof VEYRS.registerModule !== 'function') {
    if (window.console) window.console.warn('ip_blocking module: the console core (window.VEYRS) is not loaded');
    return;
  }

  const esc = VEYRS.esc, t = VEYRS.t, enc = encodeURIComponent;
  const BASE = '/ip-blocking';
  const HOURS = () => [[1, t('1 hour')], [4, t('4 hours')], [24, t('1 day')], [168, t('7 days')], [720, t('30 days')]];
  const KINDS = ['fortigate', 'opnsense', 'cloudflare', 'cf_network'];
  const kindLabel = k => ({ fortigate: 'FortiGate', opnsense: 'OPNsense', cloudflare: 'Cloudflare WAF', cf_network: 'Cloudflare Firewall policies' }[k]);
  const okPill = (ok, label) => `<span class="pill ${ok ? 'st-ok' : 'st-warn'}">${esc(label)}</span>`;
  // The type is added only when the name does not say it already.
  const pointLabel = p => (p.name.toLowerCase().includes(kindLabel(p.kind).toLowerCase()) ? p.name : `${p.name} (${kindLabel(p.kind)})`);
  const isCloud = p => p && (p.kind === 'cloudflare' || p.kind === 'cf_network');
  // The page of each kind of Cloudflare is in the menu only while one is connected.
  const CLOUD = { cloudflare: 'ip_blocking-waf', cf_network: 'ip_blocking-policies' };
  let clouds = [], lists = false;
  function menuFor(any, has) {
    if (any === lists && String(has) === String(clouds)) return;
    lists = any; clouds = has;
    VEYRS.refreshNav();
  }
  async function getPoints() {
    const pts = await VEYRS.get(`${BASE}/points`);
    // A Cloudflare for queries only takes no block, and its own page shows what it has.
    menuFor(pts.items.some(p => !(p.read_only && isCloud(p))), Object.keys(CLOUD).filter(k => pts.items.some(p => p.kind === k)));
    return pts;
  }
  if (VEYRS.can('ipblock:read')) getPoints().catch(() => {});        // not known: only the address opens them
  // What a Cloudflare rule stopped in the last 24 hours; null: not known, which is not zero.
  const hitsText = (n, kind) => (n === null || n === undefined ? '—'
    : kind === 'cf_network' ? t('{n} packets', { n: VEYRS.fmtNum(n) }) : t('{n} requests', { n: VEYRS.fmtNum(n) }));

  /* ══ Activity: a small chart in the row, the big one on click ══════ */

  /* The 24 hours of `key` (a rule, an address or a site); null when they were not read. */
  const seriesOf = (activity, key) => (activity && activity.ok && activity.since ? (activity.series || {})[key] || Array(24).fill(0) : null);
  function activityCell(activity, key, n, kind, name) {
    const hours = seriesOf(activity, key), text = hitsText(n, kind);
    if (!hours || n === null || n === undefined) return esc(text);
    const max = Math.max(...hours, 1);
    const bars = hours.map((v, i) => { const h = v ? Math.max(2, v / max * 24) : 1;
      return `<rect x="${i * 5}" y="${26 - h}" width="4" height="${h}"${v ? '' : ' opacity=".35"'}/>`; }).join('');
    return `<button type="button" class="ibk-act" data-activity="${esc(JSON.stringify({ since: activity.since, hours, kind, name }))}" aria-label="${esc(t('Activity of {name}: {n}. Open the chart', { name, n: text }))}">
      <svg viewBox="0 0 119 26" fill="currentColor" preserveAspectRatio="none" aria-hidden="true">${bars}</svg><span>${esc(text)}</span></button>`;
  }
  function activityDialog({ since, hours, kind, name }) {
    const from = new Date(since).getTime(), max = Math.max(...hours, 1), total = hours.reduce((a, b) => a + b, 0);
    const clock = i => new Date(from + i * 3600000).toLocaleTimeString(VEYRS.lang, { hour: '2-digit', minute: '2-digit' });
    const span = i => `${clock(i)} – ${clock(i + 1)}`, peak = hours.indexOf(Math.max(...hours));
    return VEYRS.modal({ wide: true, dismiss: t('Close'), title: t('Activity of {name}', { name }), body: `<div class="ibk-big">
      <div class="ibk-sum"><div><span class="small muted">${esc(t('Last 24 hours'))}</span><strong>${esc(hitsText(total, kind))}</strong></div>
        ${total ? `<div><span class="small muted">${esc(t('Busiest hour'))}</span><strong>${esc(span(peak))}</strong></div>` : ''}</div>
      <div class="hist" role="img" aria-label="${esc(t('Activity of {name}: {n}', { name, n: hitsText(total, kind) }))}">${hours.map((v, i) =>
        `<span class="hist-col" data-tip="${esc(hitsText(v, kind))}&#10;${esc(span(i))}">${total && i === peak ? `<span class="hist-val">${VEYRS.fmtNum(v)}</span>` : ''}
          <span class="hist-bar${v ? '' : ' zero'}" style="height:${v ? Math.max(v / max * 100, 2) : 0}%"></span></span>`).join('')}</div>
      <div class="hist-axis" aria-hidden="true">${hours.map((_v, i) => `<span>${i % 4 ? '' : esc(clock(i))}</span>`).join('')}</div>
      <p class="small muted">${esc(t('One column per hour, in your local time. The last one is the current hour.'))}</p>
      <details class="chart-data"><summary>${esc(t('Show the numbers'))}</summary>${VEYRS.table([
        { label: t('Hour'), cell: r => esc(span(r.i)) }, { label: kind === 'cf_network' ? t('Packets') : t('Requests'), num: true, cell: r => VEYRS.fmtNum(r.v) },
      ], hours.map((v, i) => ({ v, i })))}</details></div>` });
  }
  const wireActivity = el => el.querySelectorAll('[data-activity]').forEach(b =>
    b.addEventListener('click', () => activityDialog(JSON.parse(b.dataset.activity))));
  // Once per connection, not in every row.
  const activityNotes = points => points.filter(p => isCloud(p) && p.activity && !p.activity.ok).map(p =>
    `<p class="small muted">${esc(t('No activity from {name}:', { name: p.name }))} <span data-no-i18n>${esc(p.activity.detail)}</span></p>`).join('');
  const switchCell = (on, attrs, name) => `<label class="ibk-sw"><input type="checkbox" role="switch" ${attrs}${on ? ' checked' : ''} aria-label="${esc(on ? t('Deactivate {name}', { name }) : t('Activate {name}', { name }))}">
    <span aria-hidden="true">${esc(on ? t('Active') : t('Inactive'))}</span></label>`;

  const connectButtons = kinds => kinds.map(k =>
    `<button type="button" class="btn btn-primary" data-connect="${k}">${esc(t('Connect {name}', { name: kindLabel(k) }))}</button>`).join(' ');
  const wireConnect = (el, done) => el.querySelectorAll('[data-connect]').forEach(b =>
    b.addEventListener('click', () => pointDialog(null, done, b.dataset.connect)));

  const placeState = p => ({
    queued: ['st-queued', t('Sending')], applied: ['st-ok', t('Blocked')], failed: ['st-failed', t('Not blocked')],
    removing: ['st-running', t('Removing')], removed: ['st-neutral', t('Removed')],
  })[p.status] || ['st-neutral', p.status];
  function placePill(p) {
    const s = placeState(p);
    return `<div><span class="pill ${s[0]}">${esc(s[1])}</span> <span data-no-i18n>${esc(p.name)}</span>`
      + `${p.detail && p.status !== 'removed' ? `<div class="small muted" data-no-i18n>${esc(p.detail)}</div>` : ''}</div>`;
  }

  /* ══ Blocked addresses ═════════════════════════════════════════════ */

  /* One request per item, so that one refused address does not hold back the rest.
     Returns [item, why] of each one that failed. */
  async function each(items, send) {
    const failed = [];
    for (const x of items) {
      try { await send(x); } catch (e) { failed.push([x, e.detail || e.message]); }
    }
    return failed;
  }

  /* The end of a block: a duration, a date (in the time of this browser) or none. */
  const localTime = d => new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  const endField = (label, options, value) => `
      <div class="field"><label for="ib-hours">${esc(label)}</label><select id="ib-hours" name="hours">
        ${options}<option value="date">${esc(t('Custom date'))}</option><option value="">${esc(t('No end'))}</option></select>
        <span class="hint">${esc(t('With no end, it stays until somebody removes it.'))}</span></div>
      <div class="field" id="ib-date" hidden><label for="ib-until">${esc(t('Date and time'))}</label>
        <input id="ib-until" name="until" type="datetime-local" required min="${localTime(new Date(Date.now() + 60000))}" value="${value ? localTime(new Date(value)) : ''}">
        <span class="hint">${esc(t('In your local time.'))}</span></div>`;
  function wireEnd() {
    const pick = document.getElementById('ib-hours');
    pick.addEventListener('change', () => { document.getElementById('ib-date').hidden = pick.value !== 'date'; });
  }
  /* Who and what: the same fields when an entry is added and when it is edited. */
  const aboutFields = (points, r) => `
      <div class="field"><label for="ib-name">${esc(t('Name'))}</label>
        <input id="ib-name" name="name" required maxlength="120" autocomplete="off" value="${esc((r && r.name) || '')}">
        <span class="hint">${esc(t('What it is about, for example a campaign or a case.'))}${points.some(p => p.kind === 'cf_network') ? ' ' + esc(t('In Cloudflare Firewall policies, the entries with the same name share one policy.')) : ''}</span></div>`;
  const askedFields = r => `
      <div class="field"><label for="ib-asked">${esc(t('Requested by'))}</label>
        <input id="ib-asked" name="requested_by" required maxlength="200" value="${esc((r && r.requested_by) || '')}">
        <span class="hint">${esc(t('Who asked for it. Your own name and the date are recorded apart.'))}</span></div>
      <div class="field"><label for="ib-why">${esc(t('Reason'))}</label>
        <input id="ib-why" name="reason" required minlength="3" maxlength="600" value="${esc((r && r.reason) || '')}"></div>`;

  /* The expression that Cloudflare gets. The server writes it, with the same code that sends it. */
  const previewField = () => `<div class="field"><span class="lbl">${esc(t('Expression preview'))}</span><div id="ib-preview"></div></div>`;
  function previewHtml(d) {
    const one = p => `<div class="small muted">${p.connected ? `<span data-no-i18n>${esc(p.point)}</span>` : esc(t('How it looks at Cloudflare. None that can take it is chosen.'))}</div>
      <pre class="mono" data-no-i18n style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:180px;overflow:auto">${esc(p.expression)}</pre>
      <div class="small muted" role="status">${esc(t('{n} of {max} characters', { n: VEYRS.fmtNum(p.length), max: VEYRS.fmtNum(p.max) }))}</div>
      ${p.left_out.length ? `<p class="form-error" role="alert">${esc(t('It does not fit: {list}', { list: p.left_out.join(', ') }))}</p>` : ''}`;
    return (d.items.map(one).join('') || (d.invalid.length ? '' : `<p class="small muted">${esc(t('The chosen devices do not use an expression.'))}</p>`))
      + (d.invalid.length ? `<p class="form-error" role="alert">${esc(t('Neither an address nor a site: {list}', { list: d.invalid.join(', ') }))}</p>` : '');
  }
  function wirePreview(ask) {
    const box = document.getElementById('ib-preview'), root = box.closest('.modal');
    let timer, turn = 0;
    const draw = async () => {
      const f = {}, mine = ++turn;
      root.querySelectorAll('[name]').forEach(x => { if (x.type !== 'radio') f[x.name] = x.type === 'checkbox' ? x.checked : x.value; else if (x.checked) f[x.name] = x.value; });
      try {
        const send = ask(f);
        const d = !send.ips.length ? null : await VEYRS.post(`${BASE}/preview`, send);
        if (mine === turn) box.innerHTML = d ? previewHtml(d) : `<p class="small muted">${esc(t('Enter an address to see it.'))}</p>`;
      } catch (e) { if (mine === turn) box.innerHTML = `<p class="form-error" role="alert">${esc(e.detail || e.message)}</p>`; }
    };
    const soon = () => { clearTimeout(timer); timer = setTimeout(draw, 400); };
    root.addEventListener('input', soon);
    root.addEventListener('change', soon);
    draw();
  }
  const listOf = text => {
    const ips = [...new Set(text.split(/[\s,;]+/).filter(Boolean))];
    if (ips.length > 100) throw new Error(t('Enter between 1 and 100 addresses.'));
    return ips;
  };

  const endOf = f => (f.hours === 'date' ? { until: new Date(f.until).toISOString() } : { hours: Number(f.hours) || null });

  /* What can be blocked, and by which devices: a firewall knows addresses; Cloudflare
     knows the visitor's address and the name of the site, not the server's address. */
  const WHAT = { source: KINDS, site: ['cloudflare'], destination: ['fortigate', 'opnsense', 'cf_network'] };

  function addDialog(all, direction, done) {
    const source = direction === 'source', known = what => all.some(p => WHAT[what].includes(p.kind));
    // Only what something connected can block; with nothing connected, the list is still kept.
    const every = source ? ['source'] : ['site', 'destination'], whats = every.some(known) ? every.filter(known) : every;
    const on = what => all.filter(p => WHAT[what].includes(p.kind) && !p.read_only);
    const first = whats.find(what => on(what).length) || whats[0];
    // One text per choice; only the one of the current choice shows.
    const per = html => whats.map(what => `<div data-what="${what}"${what === first ? '' : ' hidden'}>${html(what)}</div>`).join('');
    const choice = (what, label, help) => `<label class="check"><input type="radio" name="what" value="${what}"${what === first ? ' checked' : ''}>
      <span>${esc(label)}<br><span class="small muted">${esc(help)}</span></span></label>`;
    const hours = HOURS().map(([h, l]) => `<option value="${h}"${h === 24 ? ' selected' : ''}>${esc(l)}</option>`).join('');
    const boxes = what => on(what).map(p => `<label class="check">
      <input type="checkbox" name="pt-${esc(p.id)}" checked> <span data-no-i18n>${esc(pointLabel(p))}</span></label>`).join('')
      + all.filter(p => WHAT[what].includes(p.kind) && p.read_only).map(p => `<label class="check">
      <input type="checkbox" disabled> <span class="muted">${esc(t('{name} (queries only)', { name: pointLabel(p) }))}</span></label>`).join('');
    const chosen = f => on(f.what || first).filter(p => f['pt-' + p.id]).map(p => p.id);
    const dialog = VEYRS.modal({ title: source ? t('Add source IPs') : t('Add destination IPs or sites'), dismiss: t('Cancel'), body: `
      ${whats.length < 2 ? '' : `<div class="field" role="radiogroup" aria-label="${esc(t('What to block'))}"><span class="lbl">${esc(t('What to block'))}</span>
        ${choice('site', t('A site, at Cloudflare'), t('Nobody enters it from outside. Your other sites stay open.'))}
        ${choice('destination', t('An IP address, at the firewall'), t('Nothing that passes through the firewall reaches it. Everything else stays open.'))}</div>`}
      ${aboutFields(all)}
      <div class="field"><label for="ib-ip">${per(what => esc(what === 'site' ? t('Sites') : t('IP addresses')))}</label>
        <textarea id="ib-ip" name="ips" required rows="4" maxlength="8000" autocomplete="off" spellcheck="false" class="mono"></textarea>
        <div class="hint">${esc(t('One per line, up to 100.'))} ${per(what => esc(what === 'source' ? t('Traffic that comes from them is refused.')
          : what === 'site' ? t('Only the name, for example blog.example.com.') : t('Traffic that goes to them is refused.')))}</div></div>
      ${endField(t('For'), hours)}
      <div class="field" role="group" aria-label="${esc(t('Where'))}"><span class="lbl">${esc(t('Where'))}</span>${per(what => `${boxes(what)}
        <div class="small muted">${esc(!on(what).length ? t('They are saved now and go into force when a device is connected.')
          : what === 'site' ? t('Each site is blocked in the zone it belongs to.') : t('One is enough.'))}</div>`)}</div>
      ${askedFields()}${previewField()}`,
      actions: [{ label: t('Add'), cls: 'btn-primary', run: async (f, back) => {
        const ips = listOf(f.ips);
        if (!ips.length) throw new Error(t('Enter between 1 and 100 addresses.'));
        const points = on(f.what || first);
        const failed = await each(ips, ip => VEYRS.post(`${BASE}/blocks`, { ip, direction, ...endOf(f), name: f.name,
          requested_by: f.requested_by, reason: f.reason, point_ids: chosen(f) }));
        const n = ips.length - failed.length;
        if (n) {
          VEYRS.toast(points.length ? t('{n} added. In force within a minute.', { n }) : t('{n} added. Not in force yet.', { n }), 'ok');
          done();
        }
        if (failed.length) {
          back.querySelector('#ib-ip').value = failed.map(([ip]) => ip).join('\n');     // what is left to correct
          throw new Error(failed.map(([, why]) => why).join(' · '));
        }
      } }] });
    wireEnd();
    document.querySelectorAll('[name="what"]').forEach(r => r.addEventListener('change', () =>
      document.querySelectorAll('[data-what]').forEach(x => { x.hidden = x.dataset.what !== r.value; })));
    wirePreview(f => ({ ips: listOf(f.ips), direction, name: f.name, point_ids: chosen(f), ...(f.hours === 'date' && !f.until ? {} : endOf(f)) }));
    return dialog;
  }

  function editDialog(r, points, done) {
    const hours = HOURS().map(([h, l]) => `<option value="${h}">${esc(t('{time} from now', { time: l }))}</option>`).join('');
    const dialog = VEYRS.modal({ title: t('Edit {name}', { name: r.ip }), dismiss: t('Cancel'), body: `
      ${aboutFields(points, r)}
      ${endField(t('Until'), `<option value="keep" selected>${esc(t('No change ({end})', { end: r.expires_at ? VEYRS.fmtDate(r.expires_at) : t('No end') }))}</option>${hours}`, r.expires_at)}
      ${askedFields(r)}${previewField()}`,
      actions: [{ label: t('Save'), cls: 'btn-primary', run: async f => {
        await VEYRS.patch(`${BASE}/blocks/${enc(r.id)}`, { name: f.name, requested_by: f.requested_by, reason: f.reason,
          ...(f.hours === 'keep' ? {} : endOf(f)) });
        VEYRS.toast(f.hours === 'keep' || !r.places.length ? t('Saved.') : t('Saved. The new end is in force within a minute.'), 'ok');
        done();
      } }] });
    wireEnd();
    const at = points.filter(p => r.places.some(x => x.name === p.name)).map(p => p.id);
    wirePreview(f => ({ ips: [r.ip], direction: r.direction, name: f.name, point_ids: at,
      ...(f.hours === 'keep' ? { until: r.expires_at } : f.hours === 'date' && !f.until ? {} : endOf(f)) }));
    return dialog;
  }

  /* Off: it stays in the list and no device refuses its traffic. */
  async function switchRows(rows, enabled, done) {
    const failed = await each(rows, r => VEYRS.patch(`${BASE}/blocks/${enc(r.id)}`, { enabled }));
    if (failed.length) VEYRS.err(failed.map(([r, why]) => `${r.ip}: ${why}`).join(' · '));
    else VEYRS.toast(enabled ? t('Activated. In force within a minute.') : t('Deactivated. It stays in the list and stops being refused within a minute.'), 'ok');
    done();
  }

  /* `items`: what to remove, each { ip, … }; `send(item, reason)` removes one. */
  function removeDialog(items, send, done) {
    let left = items;
    return VEYRS.modal({ title: items.length === 1 ? t('Remove {name}', { name: items[0].ip }) : t('Remove {n} addresses', { n: items.length }),
      dismiss: t('Cancel'), body: `
      <p>${esc(t('Their traffic is no longer refused. They stay in the history with your name and the reason.'))}</p>
      <div class="field"><label for="ib-rel">${esc(t('Reason'))}</label>
        <input id="ib-rel" name="reason" required minlength="3" maxlength="600"></div>`,
      actions: [{ label: t('Remove'), cls: 'btn-danger', run: async f => {
        const failed = await each(left, x => send(x, f.reason));
        if (failed.length < left.length) { VEYRS.toast(t('Removed. It takes effect within a minute.'), 'ok'); done(); }
        left = failed.map(([x]) => x);
        if (failed.length) throw new Error(failed.map(([x, why]) => `${x.ip}: ${why}`).join(' · '));
      } }] });
  }

  /* The same page for both directions: only the texts and the devices differ. */
  const blocksPage = direction => async (el, parts, params) => {
    const source = direction === 'source', route = source ? 'ip_blocking' : 'ip_blocking-destination';
    const title = source ? t('Block source IP') : t('Block destination IP');
    const write = VEYRS.can('ipblock:write'), admin = VEYRS.can('ipblock:admin');
    const st = VEYRS.pageState(params);
    const state = params.get('state') === 'past' ? 'past' : 'current';
    const q = params.get('q') || '';
    const [data, pts, quar] = await Promise.all([
      VEYRS.get(`${BASE}/blocks${VEYRS.qs({ state, direction, q, limit: st.limit, offset: st.offset })}`),
      getPoints(), source ? VEYRS.get(`${BASE}/quarantine`) : { items: [] }]);
    if (st.past(data.total)) return;
    const what = source ? t('IP address') : t('IP address or site');
    const opt = (v, label, cur) => `<option value="${v}"${v === cur ? ' selected' : ''}>${esc(label)}</option>`;
    const down = pts.items.filter(p => p.last_error);
    const active = data.items.filter(r => r.status === 'active');
    const pick = write && state === 'current';
    const placed = r => r.places.filter(p => r.enabled || p.status !== 'removed');
    const pointOf = p => pts.items.find(x => x.name === p.name);
    const cloud = r => r.places.filter(p => isCloud(pointOf(p)) && p.rule_id);
    const until = r => (r.expires_at ? VEYRS.fmtDate(r.expires_at) : t('No end'));
    const by = (who, when) => `${esc(who || '—')}<div class="small muted">${esc(VEYRS.fmtDate(when))}</div>`;
    // One value per column, for a spreadsheet; the table below joins some of them.
    const exported = VEYRS.listExport({ title, endpoint: `${BASE}/blocks`, query: { state, direction, q }, cols: [
      { label: 'ID', cell: r => esc(r.id) },
      { label: t('Rule ID at Cloudflare'), cell: r => esc([...new Set(cloud(r).map(p => p.rule_id))].join('; ')) },
      { label: t('Name'), cell: r => esc(r.name || '') },
      { label: what, cell: r => esc(r.ip) },
      ...(state === 'past' ? [] : [{ label: t('State'), cell: r => esc(r.enabled ? t('Active') : t('Inactive')) },
        { label: t('Activity (24 h)'), cell: r => esc(cloud(r).map(p => hitsText(p.hits, pointOf(p).kind)).join('; ')) }]),
      { label: t('Where'), cell: r => esc(placed(r).map(p => `${p.name}: ${placeState(p)[1]}`).join('; ') || (r.status === 'active' && r.enabled ? t('Not in force') : '')) },
      { label: t('Reason'), cell: r => esc(r.reason) },
      { label: t('Requested by'), cell: r => esc(r.requested_by || '') },
      { label: t('Added by'), cell: r => esc(r.created_by || '') },
      { label: t('Added on'), cell: r => esc(r.created_at) },
      { label: t('Until'), cell: r => esc(r.expires_at || t('No end')) },
      { label: t('Edited by'), cell: r => esc(r.edited_by || '') },
      { label: t('Edited on'), cell: r => esc(r.edited_at || '') },
      ...(state === 'past' ? [
        { label: t('Removed by'), cell: r => esc(r.released_by || '') },
        { label: t('Removed on'), cell: r => esc(r.released_at || '') },
        { label: t('Reason for removing'), cell: r => esc(r.release_reason || '') }] : []),
    ] });
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(title)}</h1>
        <p>${esc(source ? t('The addresses whose incoming traffic is refused: add, edit or remove them, and see who did it.')
          : t('The addresses and sites nobody may reach: add, edit or remove them, and see who did it.'))}</p></div>
        <div class="page-actions">${write ? `<button type="button" class="btn btn-primary" id="ib-add">${esc(source ? t('Add IPs') : t('Add IPs or sites'))}</button>` : ''}
          <button type="button" class="btn" id="ib-update">${esc(t('Update'))}</button>${exported}</div></div>
      ${pts.items.length ? '' : `<div class="card"><h2>${esc(t('This list is not in force yet'))}</h2>
        <p class="muted">${esc(t('You can add entries now. They go into force when an administrator connects a device that can block them.'))}</p>
        ${admin ? connectButtons(KINDS) : ''}</div>`}
      ${down.map(p => `<p class="form-error" role="alert"><strong data-no-i18n>${esc(p.name)}</strong>: <span data-no-i18n>${esc(p.last_error)}</span></p>`).join('')}
      ${clouds.length ? `<p class="small muted">${esc(t('This list only has what was added here. Every rule there is at Cloudflare:'))}
        ${clouds.map(k => `<a href="#/${CLOUD[k]}">${esc(kindLabel(k))}</a>`).join(' · ')}</p>` : ''}
      ${state === 'past' ? '' : activityNotes(pts.items)}
      <form class="filters mt-4" id="ib-f" role="search">
        <label class="sr-only" for="ib-q">${esc(t('Search'))}</label>
        <input id="ib-q" name="q" type="search" value="${esc(q)}" placeholder="${esc(source ? t('IP, name, reason or person') : t('IP, site, name, reason or person'))}">
        <label class="sr-only" for="ib-s">${esc(t('State'))}</label>
        <select id="ib-s" name="state">${opt('current', t('In the list'), state)}${opt('past', t('Removed or expired'), state)}</select>
        <button type="submit" class="btn btn-sm">${esc(t('Filter'))}</button>
      </form>
      <section class="card" data-paged aria-label="${esc(title)}">${VEYRS.table([
        { label: what, data: true, cell: r => `<strong class="mono">${esc(r.ip)}</strong>${[...new Set(cloud(r).map(p => p.rule_id))].map(id =>
          `<div class="ibk-id" title="${esc(t('Rule ID at Cloudflare'))}">ID ${esc(id)}</div>`).join('')
          || `<div class="ibk-id" title="${esc(t('Entry {id}', { id: r.id }))}">ID ${esc(r.id.slice(0, 8))}</div>`}` },
        { label: t('Name'), data: true, cell: r => `<strong>${esc(r.name || '—')}</strong><div class="small muted">${esc(r.reason)}</div>` },
        ...(state === 'past' ? [] : [{ label: t('State'), cell: r => (r.status !== 'active' ? '—'
          : `${pick ? switchCell(r.enabled, `data-switch="${esc(r.id)}"`, r.ip) : `<span class="pill ${r.enabled ? 'st-ok' : 'st-neutral'}">${esc(r.enabled ? t('Active') : t('Inactive'))}</span>`}
            <div class="small muted">${esc(r.expires_at ? t('Until {date}', { date: until(r) }) : until(r))}</div>`) }]),
        { label: t('Where'), cell: r => placed(r).map(p => `<div style="min-width:140px">${placePill(p)}</div>`).join('')
          || (r.status === 'active' && r.enabled ? `<span class="pill st-warn">${esc(t('Not in force'))}</span>` : '—') },
        ...(state === 'past' ? [] : [{ label: t('Activity (24 h)'), cell: r => cloud(r).map(p => {
          const at = pointOf(p);
          return `<div>${activityCell(at.activity, at.kind === 'cf_network' ? p.rule_id : r.ip, p.hits, at.kind, (at.kind === 'cf_network' && r.name) || r.ip)}</div>`;
        }).join('') || '—' }]),
        { label: t('Requested by'), data: true, cell: r => `${esc(r.requested_by || '—')}
          <div class="small muted">${esc(t('Added by {who}, {when}', { who: r.created_by || '—', when: VEYRS.fmtDate(r.created_at) }))}</div>`
          + (r.edited_at ? `<div class="small muted">${esc(t('Edited by {who}, {when}', { who: r.edited_by, when: VEYRS.fmtDate(r.edited_at) }))}</div>` : '') },
        ...(state === 'past' ? [
          { label: t('Removed by'), cell: r => (r.released_at ? `<span data-no-i18n>${by(r.released_by, r.released_at)}</span>`
            : `${esc(t('Expired'))}<div class="small muted">${esc(VEYRS.fmtDate(r.expires_at))}</div>`) },
          { label: t('Reason for removing'), data: true, cell: r => esc(r.release_reason || '—') },
        ] : []),
        ...(pick ? [{ label: t('Actions'), cell: r => (r.status === 'active'
          ? `<span class="ibk-acts"><button type="button" class="btn btn-sm" data-edit="${esc(r.id)}" aria-label="${esc(t('Edit {name}', { name: r.ip }))}">${esc(t('Edit'))}</button>
            <button type="button" class="btn btn-sm" data-remove="${esc(r.id)}" aria-label="${esc(t('Remove {name}', { name: r.ip }))}">${esc(t('Remove'))}</button></span>` : '') }] : []),
      ], data.items, { selectable: pick, rowLabel: r => r.ip,
        emptyTitle: q ? t('No address matches') : state === 'past' ? t('Nothing was removed or has expired') : t('No addresses in the list'),
        emptyHint: !write || q || state !== 'current' ? '' : source ? t('Add the first ones with Add IPs.') : t('Add the first ones with Add IPs or sites.') })}
      ${pick ? `<div class="bulk-bar" id="bulk-bar" hidden><span id="bulk-count" class="mono"></span>
        <button type="button" class="btn btn-sm" data-bulk="on">${esc(t('Activate selected'))}</button>
        <button type="button" class="btn btn-sm" data-bulk="off">${esc(t('Deactivate selected'))}</button>
        <button type="button" class="btn btn-sm btn-danger" data-bulk="remove">${esc(t('Remove selected'))}</button></div>` : ''}
      ${VEYRS.pager({ total: data.total, offset: st.offset, limit: st.limit, mk: st.mk })}</section>
      ${quar.items.length ? `<section class="card mt-4"><h2>${esc(t('Also in quarantine on a FortiGate'))}</h2>
        <p class="small muted">${esc(t('Not added here: the FortiGate itself, one of its administrators or another tool did it.'))}</p>
        ${VEYRS.table([
          { label: t('IP address'), data: true, cell: r => `<strong class="mono">${esc(r.ip)}</strong>` },
          { label: 'FortiGate', data: true, cell: r => esc(r.point) },
          { label: t('Added by'), data: true, cell: r => esc(r.by || '—') },
          { label: t('Until'), cell: r => esc(r.expires_at ? VEYRS.fmtDate(r.expires_at) : t('No end')) },
          { label: t('Read'), cell: r => esc(VEYRS.fmtDate(r.read_at)) },
          ...(write ? [{ label: t('Actions'), cell: r => `<button type="button" class="btn btn-sm" data-lift="${esc(r.point_id)}" data-ip="${esc(r.ip)}" aria-label="${esc(t('Remove {name}', { name: r.ip }))}">${esc(t('Remove'))}</button>` }] : []),
        ], quar.items)}</section>` : ''}`;

    const again = () => VEYRS.render();
    el.querySelector('#ib-f').addEventListener('submit', e => {
      e.preventDefault();
      const f = new FormData(e.target);
      VEYRS.navigate('#/' + route + VEYRS.qs({ q: f.get('q'), state: f.get('state') === 'past' ? 'past' : '' }));
    });
    wireConnect(el, again);
    const update = el.querySelector('#ib-update');
    update.addEventListener('click', async () => {
      update.disabled = true;
      try {
        const seen = await VEYRS.post(`${BASE}/refresh`, {});
        if (!seen.items.some(p => p.last_error)) VEYRS.toast(t('List updated.'), 'ok');
        again();
      } catch (e) { update.disabled = false; VEYRS.err(e.detail || e.message); }
    });
    const add = el.querySelector('#ib-add');
    if (add) add.addEventListener('click', () => addDialog(pts.items, direction, again));
    const remove = ids => {
      const rows = active.filter(r => ids.includes(r.id));
      if (rows.length) removeDialog(rows, (r, reason) => VEYRS.post(`${BASE}/blocks/${enc(r.id)}/release`, { reason }), again);
    };
    el.querySelectorAll('[data-edit]').forEach(b => b.addEventListener('click', () => editDialog(active.find(r => r.id === b.dataset.edit), pts.items, again)));
    wireActivity(el);
    el.querySelectorAll('[data-switch]').forEach(b => b.addEventListener('change', () => {
      const r = active.find(x => x.id === b.dataset.switch);
      b.disabled = true;
      switchRows([r], !r.enabled, again);
    }));
    el.querySelectorAll('[data-remove]').forEach(b => b.addEventListener('click', () => remove([b.dataset.remove])));
    VEYRS.wireSelection(el, (act, ids) => {
      if (act === 'remove') return remove(ids);
      const rows = active.filter(r => ids.includes(r.id) && r.enabled !== (act === 'on'));
      return rows.length ? switchRows(rows, act === 'on', again) : again();
    });
    el.querySelectorAll('[data-lift]').forEach(b => b.addEventListener('click', () => removeDialog([{ ip: b.dataset.ip }],
      (x, reason) => VEYRS.post(`${BASE}/quarantine/release`, { point_id: b.dataset.lift, ip: x.ip, reason }), again)));
    // Something is on its way to a device: look again until it has arrived.
    if (data.items.some(r => r.places.some(p => p.status === 'queued' || p.status === 'removing'))) {
      const mark = el.querySelector('#ib-f');
      setTimeout(() => {
        if (mark.isConnected && !document.querySelector('.modal-backdrop') && !mark.contains(document.activeElement)
          && !el.querySelector('[data-pick]:checked')) again();
      }, 15000);
    }
  };

  /* ══ The rules at Cloudflare: of a zone, or of an account ══════════ */

  const ACTIONS = () => ({ block: t('Block'), managed_challenge: t('Managed challenge'), js_challenge: t('JavaScript challenge'),
    challenge: t('Interactive challenge') });
  const actionText = a => ACTIONS()[a] || a;
  const rulePath = (zone, r) => `${BASE}/waf/${enc(zone.id)}/rules${r ? '/' + enc(r.id) : ''}`;

  /* ══ The rule language of Cloudflare, as conditions ════════════════ */

  /* [field, label, type]. A rule may use others: they are shown by their own name. */
  const FIELDS = () => [['ip.src', t('Source IP'), 'ip'], ['ip.src.country', t('Country'), 'str'], ['ip.src.asnum', t('Network (AS number)'), 'num'],
    ['http.host', t('Site'), 'str'], ['http.request.uri.path', t('Path'), 'str'], ['http.request.uri.query', t('Query string'), 'str'],
    ['http.request.uri', t('Path and query'), 'str'], ['http.request.method', t('Method'), 'str'], ['http.user_agent', t('User agent'), 'str'],
    ['http.referer', t('Referer'), 'str'], ['http.cookie', t('Cookie'), 'str'], ['cf.client.bot', t('Known good bot'), 'bool'], ['ssl', 'HTTPS', 'bool']];
  const OPS = () => ({ eq: t('is'), ne: t('is not'), in: t('is one of'), '!in': t('is not one of'), contains: t('contains'), '!contains': t('does not contain'),
    starts_with: t('starts with'), '!starts_with': t('does not start with'), ends_with: t('ends with'), '!ends_with': t('does not end with'),
    matches: t('matches (regular expression)'), '!matches': t('does not match (regular expression)'), wildcard: t('matches (with *)'), '!wildcard': t('does not match (with *)'),
    gt: t('is greater than'), ge: t('is at least'), lt: t('is less than'), le: t('is at most'), is: t('yes'), '!is': t('no') });
  const OPS_OF = { ip: ['eq', 'ne', 'in', '!in'], num: ['eq', 'ne', 'in', '!in', 'gt', 'ge', 'lt', 'le'], bool: ['is', '!is'],
    str: ['eq', 'ne', 'in', '!in', 'contains', '!contains', 'starts_with', '!starts_with', 'ends_with', '!ends_with'] };
  function fieldLabel(f) {
    const known = FIELDS().find(x => x[0] === f), low = /^lower\((.+)\)$/.exec(f);
    return known ? known[1] : low ? t('{name}, any case', { name: fieldLabel(low[1]) }) : f === 'ip.dst' ? t('Destination IP') : f;
  }
  const typeOf = c => { const known = FIELDS().find(x => x[0] === c.f); return known ? known[2] : /is$/.test(c.op) ? 'bool' : c.q ? 'str' : c.f === 'ip.dst' ? 'ip' : 'num'; };

  /* An expression as groups joined by "or" of conditions joined by "and":
     [[{ f: field, op, v: [values], q: are they in quotes }]]. null when it is anything
     else (brackets inside an "and", raw strings, functions of lists): it is then shown and
     edited as text, never guessed. */
  function parseExpr(text) {
    const tokens = [], re = /\s*(?:"((?:[^"\\]|\\["\\])*)"|(&&|\|\||==|!=|<=|>=|[(){},!<>~])|([^\s(){},!<>=~"|&]+))/y;
    let i = 0;
    text = text.trim();
    for (; re.lastIndex < text.length;) {
      const m = re.exec(text);
      if (!m) return null;
      tokens.push(m[1] !== undefined ? { s: m[1].replace(/\\(["\\])/g, '$1') } : { w: m[2] || m[3] });
    }
    const peek = () => (tokens[i] || {}).w, fail = () => { throw new SyntaxError(); };
    const take = (...some) => (some.includes(peek()) ? tokens[i++].w : null), need = w => take(w) || fail();
    const word = () => (/^[\w$][\w.$:/-]*$/.test(peek() || '') && !['and', 'or', 'not', 'xor', 'in'].includes(peek()) ? tokens[i++].w : fail());
    const value = () => { const x = tokens[i]; if (!x) fail(); if (x.s !== undefined) { i++; return x; } return { w: word() }; };
    const NAMES = { '==': 'eq', '!=': 'ne', '<': 'lt', '<=': 'le', '>': 'gt', '>=': 'ge', '~': 'matches' };
    function term() {
      let f = word();
      if (f === 'true' || f === 'false') fail();
      if (take('(')) {
        if (f === 'starts_with' || f === 'ends_with') {
          const c = { op: f, f: word(), q: true };
          need(',');
          const x = value();
          need(')');
          return x.s === undefined ? fail() : { ...c, v: [x.s] };
        }
        f = f === 'lower' ? `lower(${word()})` : fail();
        need(')');
      }
      const op = take('eq', 'ne', 'lt', 'le', 'gt', 'ge', 'contains', 'matches', 'wildcard', 'in', ...Object.keys(NAMES));
      if (!op) return { f, op: 'is', v: [], q: false };
      const v = [];
      if (op === 'in' && take('{')) while (!take('}')) v.push(value()); else v.push(value());
      const q = v.length > 0 && v[0].s !== undefined;
      if (!v.length || v.some(x => (x.s !== undefined) !== q)) fail();
      return { f, op: NAMES[op] || op, v: v.map(x => (q ? x.s : x.w)), q };
    }
    function not() {
      if (take('not', '!')) {
        const g = not(), c = g.length === 1 && g[0].length === 1 ? g[0][0] : fail();
        const op = { eq: 'ne', ne: 'eq' }[c.op] || (c.op[0] === '!' ? c.op.slice(1) : '!' + c.op);
        return OPS()[op] ? [[{ ...c, op }]] : fail();
      }
      if (take('(')) { const g = or(); need(')'); return g; }
      return [[term()]];
    }
    function and() {
      const parts = [not()];
      while (take('and', '&&')) parts.push(not());
      return parts.length === 1 ? parts[0] : parts.some(g => g.length > 1) ? fail() : [parts.flatMap(g => g[0])];
    }
    function or() {
      const groups = and();
      while (take('or', '||')) groups.push(...and());
      return groups;
    }
    try { const groups = or(); return i === tokens.length ? groups : null; } catch (e) { if (e instanceof SyntaxError) return null; throw e; }
  }
  function toExpr(groups) {
    const one = ({ f, op, v, q }) => {
      const no = op[0] === '!' ? 'not ' : '', o = op.replace('!', '');
      const all = v.map(x => (q ? `"${x.replace(/(["\\])/g, '\\$1')}"` : x));
      return no + (o === 'is' ? f : o === 'starts_with' || o === 'ends_with' ? `${o}(${f}, ${all[0]})`
        : o === 'in' && !(all.length === 1 && all[0][0] === '$') ? `${f} in {${all.join(' ')}}` : `${f} ${o} ${all[0]}`);
    };
    return groups.map(g => (g.length > 1 || groups.length > 1 ? `(${g.map(one).join(' and ')})` : one(g[0]))).join(' or ');
  }

  function conditionsHtml(text) {
    const groups = parseExpr(text);
    if (!groups) return `<code class="ibk-raw" data-no-i18n>${esc(text)}</code>`;
    const ops = OPS(), some = 5;
    const more = (n, html) => `<details class="ibk-more"><summary><span>${esc(t('+{n} more', { n: VEYRS.fmtNum(n) }))}</span><span>${esc(t('Show less'))}</span></summary>${html}</details>`;
    const codes = vals => vals.map(x => `<code data-no-i18n>${esc(x)}</code>`).join(' ');
    const term = c => {
      // The end that VEYRS writes in its own rule.
      if (c.f === 'http.request.timestamp.sec' && c.op === 'lt') return `<span class="ibk-term">${esc(t('Until {date}', { date: VEYRS.fmtDate(new Date(c.v[0] * 1000).toISOString()) }))}</span>`;
      const vals = c.v.map(x => (c.q ? x : x.replace(/\/32$/, '')));
      return `<span class="ibk-term"><span>${esc(fieldLabel(c.f))}</span> <span class="ibk-op">${esc(ops[c.op])}</span>
        ${codes(vals.slice(0, some))}${vals.length > some ? more(vals.length - some, codes(vals.slice(some))) : ''}</span>`;
    };
    // Each condition with the word that joins it to the one before.
    const all = groups.flatMap((g, n) => g.map((c, i) => (i ? `<span class="ibk-join">${esc(t('and'))}</span> ` : n ? `<span class="ibk-join ibk-or">${esc(t('or'))}</span> ` : '') + term(c)));
    return `<div class="ibk-cond">${all.slice(0, some).join(' ')}${all.length > some ? more(all.length - some, `<div class="ibk-cond">${all.slice(some).join(' ')}</div>`) : ''}</div>
      <details class="ibk-expr"><summary>${esc(t('Expression'))}</summary><code class="ibk-raw" data-no-i18n>${esc(text)}</code></details>`;
  }

  /* The form of the rule dialog. The text field is what is sent; the form writes it. */
  function wireBuilder() {
    const text = document.getElementById('ibw-expr'), box = document.getElementById('ibw-form'), root = box.closest('.modal');
    const fresh = () => ({ f: 'http.request.uri.path', op: 'eq', v: [''], q: true });
    // An empty value (`http.referer eq ""`) stays as text: in the form it is a field left to fill in.
    const read = x => { const g = parseExpr(x); return g && g.every(r => r.every(c => c.v.every(Boolean))) ? g : null; };
    let groups = text.value.trim() ? read(text.value) : [[fresh()]];
    const start = groups && toExpr(groups);
    const written = text.value;
    const write = () => {
      const full = groups.every(g => g.every(c => /is$/.test(c.op) || (c.v.length && c.v.every(Boolean))));
      const now = full ? toExpr(groups) : '';
      text.value = now === start && written ? written : now;           // untouched: as it was written
      const p = box.querySelector('[data-made]');
      if (p) p.textContent = text.value || '—';
    };
    const options = (all, cur) => all.map(([k, l]) => `<option value="${esc(k)}"${k === cur ? ' selected' : ''}>${esc(l)}</option>`).join('');
    const row = (c, g, i) => {
      const fields = FIELDS().map(x => x.slice(0, 2)), ops = OPS_OF[typeOf(c)], label = OPS();
      if (!fields.some(x => x[0] === c.f)) fields.push([c.f, fieldLabel(c.f)]);
      const at = `data-g="${g}" data-i="${i}"`, many = /in$/.test(c.op);
      return `<div class="ibk-row"><select ${at} data-part="f" aria-label="${esc(t('Field'))}">${options(fields, c.f)}</select>
        <select ${at} data-part="op" aria-label="${esc(t('Comparison'))}">${options([...new Set([...ops, c.op])].map(o => [o, label[o]]), c.op)}</select>
        ${/is$/.test(c.op) ? '<span></span>' : many ? `<textarea ${at} data-part="v" class="mono" rows="3" spellcheck="false" aria-label="${esc(t('Values, one per line'))}" placeholder="${esc(t('One per line'))}">${esc(c.v.join('\n'))}</textarea>`
          : `<input ${at} data-part="v" class="mono" spellcheck="false" autocomplete="off" aria-label="${esc(t('Value'))}" value="${esc(c.v[0] || '')}"${c.f === 'ip.src.country' ? ' placeholder="CH" maxlength="2"' : ''}>`}
        <button type="button" class="icon-btn" ${at} data-part="del" aria-label="${esc(t('Remove this condition'))}"${groups.length === 1 && groups[0].length === 1 ? ' disabled' : ''}>✕</button></div>`;
    };
    const draw = () => {
      box.innerHTML = groups.map((g, n) => `<div class="ibk-group">${g.map((c, i) => row(c, n, i)).join(`<div class="ibk-and">${esc(t('and'))}</div>`)}
        <button type="button" class="btn btn-sm" data-g="${n}" data-part="and">${esc(t('Add "and"'))}</button></div>`).join(`<div class="ibk-orline">${esc(t('or'))}</div>`)
        + `<div class="mt-2"><button type="button" class="btn btn-sm" data-part="or">${esc(t('Add "or"'))}</button></div>
        <div class="small muted mt-2">${esc(t('What Cloudflare gets:'))} <code class="ibk-raw" data-made data-no-i18n></code></div>`;
      write();
    };
    const show = mode => {
      if (mode === 'form') {
        groups = text.value.trim() ? read(text.value) : groups || [[fresh()]];
        if (!groups) { VEYRS.err(t('This expression has parts that the form does not have. Edit it as text.')); return; }
        draw();
      }
      box.hidden = mode !== 'form';
      document.getElementById('ibw-text').hidden = mode === 'form';
      root.querySelectorAll('[data-mode]').forEach(b => { b.classList.toggle('active', b.dataset.mode === mode); b.setAttribute('aria-pressed', String(b.dataset.mode === mode)); });
    };
    root.querySelectorAll('[data-mode]').forEach(b => b.addEventListener('click', () => show(b.dataset.mode)));
    box.addEventListener('input', e => {
      const { g, i, part } = e.target.dataset, c = g && groups[g][i];
      if (part !== 'v') return;
      c.v = e.target.tagName === 'TEXTAREA' ? e.target.value.split(c.q ? /\n/ : /[\s,]+/).map(x => x.trim()).filter(Boolean) : [e.target.value.trim()];
      if (c.f === 'ip.src.country') c.v = c.v.map(x => x.toUpperCase());
      write();
    });
    box.addEventListener('change', e => {
      const { g, i, part } = e.target.dataset, c = g && groups[g][i];
      if (part === 'f') {
        const known = FIELDS().find(x => x[0] === e.target.value), type = known ? known[2] : typeOf(c);
        c.f = e.target.value; c.q = known ? type === 'str' : c.q;
        if (!OPS_OF[type].includes(c.op)) c.op = OPS_OF[type][0];
      } else if (part === 'op') c.op = e.target.value;
      else return;
      if (/is$/.test(c.op)) c.v = []; else if (!/in$/.test(c.op)) c.v = [c.v[0] || ''];
      draw();
      box.querySelector(`[data-g="${g}"][data-i="${i}"][data-part="${part}"]`).focus();
    });
    box.addEventListener('click', e => {
      const b = e.target.closest('button');
      if (!b) return;
      const { g, i, part } = b.dataset;
      if (part === 'and') groups[g].push(fresh());
      else if (part === 'or') groups.push([fresh()]);
      else { groups[g].splice(i, 1); if (!groups[g].length) groups.splice(g, 1); }
      draw();
      const rows = box.querySelectorAll('[data-part="f"]');
      rows[part === 'and' ? groups.slice(0, Number(g) + 1).flat().length - 1 : rows.length - 1].focus();
    });
    show(groups ? 'form' : 'text');
  }

  /* `r`: the rule to change; without it, a new one in one of `zones`. */
  function ruleDialog(zones, r, done) {
    const dialog = VEYRS.modal({ wide: true, title: r ? t('Edit {name}', { name: r.name }) : t('Add a WAF rule'), dismiss: t('Cancel'), body: `
      ${zones.length > 1 ? `<div class="field"><label for="ibw-zone">${esc(t('Zone (domain)'))}</label><select id="ibw-zone" name="zone" data-no-i18n>
        ${zones.map(z => `<option value="${esc(z.id)}">${esc(z.zone)}</option>`).join('')}</select></div>` : ''}
      <div class="field"><label for="ibw-name">${esc(t('Name'))}</label>
        <input id="ibw-name" name="name" required maxlength="120" autocomplete="off" value="${esc(r ? r.name : '')}"></div>
      <div class="field"><div class="row"><span class="lbl">${esc(t('When a request matches'))}</span><span class="spacer"></span>
          <div class="seg seg-sm" role="group" aria-label="${esc(t('How to write it'))}"><button type="button" data-mode="form">${esc(t('Form'))}</button><button type="button" data-mode="text">${esc(t('Expression'))}</button></div></div>
        <div id="ibw-form"></div>
        <div id="ibw-text"><textarea id="ibw-expr" name="expression" rows="5" maxlength="4096" class="mono" spellcheck="false" aria-label="${esc(t('Expression'))}">${esc(r ? r.expression : '')}</textarea>
        <span class="hint">${esc(t('In the rule language of Cloudflare, for example:'))} <code data-no-i18n>http.request.uri.path eq "/wp-login.php" and ip.src.country ne "CH"</code></span></div></div>
      <div class="field"><label for="ibw-act">${esc(t('Action'))}</label><select id="ibw-act" name="action">
        ${Object.entries(ACTIONS()).map(([k, l]) => `<option value="${k}"${r && r.action === k ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></div>
      <p class="small muted">${esc(t('It is in force at Cloudflare as soon as you save it. The never-block list does not apply to it: a rule that is too wide also stops your own visitors.'))}</p>`,
      actions: [{ label: t('Save'), cls: 'btn-primary', run: async f => {
        if (!f.expression.trim()) throw new Error(t('Fill in the conditions first.'));
        const zone = zones.find(z => z.id === f.zone) || zones[0];
        const send = { name: f.name, expression: f.expression, action: f.action, enabled: r ? r.enabled : true };
        await (r ? VEYRS.put(rulePath(zone, r), send) : VEYRS.post(rulePath(zone), send));
        VEYRS.toast(t('Saved.'), 'ok');
        done();
      } }] });
    wireBuilder();
    return dialog;
  }

  /* Everything about one rule, also what the table leaves out. */
  function ruleInfo(z, r, kind) {
    const row = (label, html) => `<div class="mb-2"><strong>${esc(label)}</strong><div>${html}</div></div>`;
    return VEYRS.modal({ wide: true, dismiss: t('Close'), title: r.name || t('Rule'), body: `
      ${row('ID', `<span class="mono" style="overflow-wrap:anywhere" data-no-i18n>${esc(r.id)}</span>`)}
      ${row(t('Order'), esc(t('{n} of {total}', { n: z.rules.indexOf(r) + 1, total: z.rules.length })))}
      ${row(t('When it matches'), conditionsHtml(r.expression))}${row(t('Action'), esc(actionText(r.action)))}
      ${row(t('State'), esc(r.enabled ? t('Active') : t('Inactive')))}${row(t('Activity (24 h)'), esc(hitsText(r.hits, kind)))}
      <p class="small muted">${esc(r.ours ? t('Made in VEYRS.') : t('Not made here: change it at Cloudflare'))}</p>` });
  }

  /* (0.120.0) One filter per column of a rules table. The page has every rule,
     so they are filtered here; what was typed survives the redraw after a change. */
  const ruleFilters = new Map();
  const ruleFilter = (z, name, label, options) => {
    const at = `data-fx="${name}" data-zone="${esc(z.id)}" aria-label="${esc(label)}"`, now = (ruleFilters.get(z.id) || {})[name] || '';
    return options ? `<select ${at}><option value="">${esc(t('Any'))}</option>${options.map(([v, l]) => `<option value="${esc(v)}"${v === now ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>`
      : `<input type="search" ${at} placeholder="${esc(t('Filter…'))}" value="${esc(now)}">`;
  };
  function wireRuleFilters(el, zones) {
    const has = (text, words) => words.toLowerCase().split(/\s+/).every(w => text.toLowerCase().includes(w));
    const apply = z => {
      const f = ruleFilters.get(z.id) || {}, w = el.querySelector(`[data-rules="${CSS.escape(z.id)}"] .table-wrap`);
      if (!w || !z.rules.length) return;
      let left = 0;
      [...w.querySelector('tbody').rows].forEach(tr => {
        const r = z.rules.find(x => x.id === tr.dataset.id);
        const on = has(`${r.name || ''} ${r.id} ${r.ours ? 'VEYRS' : ''}`, f.rule || '')
          && has(`${tr.cells[1].textContent} ${r.expression}`, f.when || '')
          && (!f.then || r.action === f.then) && (!f.state || f.state === (r.enabled ? 'on' : 'off'))
          && (!f.hits || (f.hits === 'yes' ? r.hits > 0 : r.hits === 0));
        tr.classList.toggle('fx-off', !on);
        left += on;
      });
      if (w.pageState) w.pageState.page = 0;
      VEYRS.fitTables(w.parentElement);
      w.parentElement.querySelector('[data-left]').textContent = Object.values(f).some(Boolean)
        ? t('{n} of {total} rules match the filters.', { n: VEYRS.fmtNum(left), total: VEYRS.fmtNum(z.rules.length) }) : '';
    };
    el.querySelectorAll('[data-fx]').forEach(i => i.addEventListener('input', () => {
      ruleFilters.set(i.dataset.zone, { ...ruleFilters.get(i.dataset.zone), [i.dataset.fx]: i.value.trim() });
      apply(zones.find(z => z.id === i.dataset.zone));
    }));
    zones.forEach(apply);
  }

  /* The policies of an account are only read here: VEYRS makes its own from the lists. */
  const rulesPage = kind => async el => {
    const net = kind === 'cf_network';
    const [data] = await Promise.all([VEYRS.get(`${BASE}/waf${VEYRS.qs({ kind })}`), getPoints()]);
    const zones = data.items, admin = VEYRS.can('ipblock:admin'), again = () => VEYRS.render();
    const open = admin && !net ? zones.filter(z => !z.read_only) : [];
    const find = b => { const zone = zones.find(z => z.id === b.dataset.zone); return [zone, zone.rules.find(r => r.id === b.dataset.rule)]; };
    const button = (z, r, act, label, spoken) => `<button type="button" class="btn btn-sm" data-waf="${act}" data-zone="${esc(z.id)}" data-rule="${esc(r.id)}" aria-label="${esc(spoken)}">${esc(label)}</button>`;
    // What VEYRS made from a list is edited in that list: the source or the destination one.
    const listLink = r => { const to = /ip\.dst in \{[^}]*\}\)*$/.test(r.expression) ? 'ip_blocking-destination' : 'ip_blocking';
      return `<a class="btn btn-sm" href="#/${to}${VEYRS.qs({ q: net ? r.name.replace(/^VEYRS: /, '') : '' })}" aria-label="${esc(t('Edit {name} in its list', { name: r.name }))}">${esc(t('Edit in the list'))}</a>`; };
    const acts = (z, r) => (r.editable && open.includes(z) ? `<span class="ibk-acts">
        ${button(z, r, 'edit', t('Edit'), t('Edit {name}', { name: r.name }))}
        ${button(z, r, 'remove', t('Remove'), t('Remove {name}', { name: r.name }))}</span>`
      : r.ours && !r.editable ? listLink(r) : button(z, r, 'view', t('View'), t('View {name}', { name: r.name || r.id })));
    const card = z => `<section class="card mt-4" data-rules="${esc(z.id)}" aria-label="${esc(z.zone || z.name)}"><h2 data-no-i18n>${esc(z.zone || z.name)}</h2>
      <p class="small muted">${net ? `<span class="mono" data-no-i18n>${esc(z.account_id)}</span> · ` : ''}${esc(modeText(z))} · ${esc(z.checked_at ? t('Read on {date}', { date: VEYRS.fmtDate(z.checked_at) }) : t('Not read yet'))}</p>
      ${z.last_error ? `<p class="form-error" role="alert" data-no-i18n>${esc(z.last_error)}</p>` : ''}
      ${activityNotes([z])}
      ${VEYRS.table([
        { label: t('Rule'), headExtra: ruleFilter(z, 'rule', t('Rule')), data: true, cell: r => `<div class="ibk-rule"><span class="ibk-n">${z.rules.indexOf(r) + 1}</span><div><button type="button" class="ibk-name" data-waf="view" data-zone="${esc(z.id)}" data-rule="${esc(r.id)}">${esc(r.name || '—')}</button>${r.ours ? ' <span class="pill st-neutral">VEYRS</span>' : ''}</div></div>` },
        { label: t('When it matches'), headExtra: ruleFilter(z, 'when', t('When it matches')), cell: r => conditionsHtml(r.expression) },
        { label: t('Then'), headExtra: ruleFilter(z, 'then', t('Then'), [...new Set(z.rules.map(r => r.action))].map(a => [a, actionText(a)])), cell: r => `<span class="pill">${esc(actionText(r.action))}</span>` },
        { label: t('State'), headExtra: ruleFilter(z, 'state', t('State'), [['on', t('Active')], ['off', t('Inactive')]]), cell: r => (r.editable && open.includes(z) ? switchCell(r.enabled, `data-waf="switch" data-zone="${esc(z.id)}" data-rule="${esc(r.id)}"`, r.name)
          : `<span class="pill ${r.enabled ? 'st-ok' : 'st-neutral'}">${esc(r.enabled ? t('Active') : t('Inactive'))}</span>`) },
        { label: t('Activity (24 h)'), headExtra: ruleFilter(z, 'hits', t('Activity (24 h)'), [['yes', t('With activity')], ['no', t('No activity')]]), cell: r => activityCell(z.activity, r.id, r.hits, kind, r.name || r.id) },
        ...(z.read_only || !VEYRS.can('ipblock:write') ? [] : [{ label: t('Actions'), cell: r => acts(z, r) }]),
      ], z.rules, { emptyTitle: t('It has no rule yet') })}
      <p class="small muted" role="status" data-left></p></section>`;
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(kindLabel(kind))}</h1>
        <p>${esc(net ? t('The firewall policies of each connected account, in the order in which Cloudflare evaluates them.')
          : t('The custom rules of each connected domain, in the order in which Cloudflare evaluates them.'))}</p></div>
        <div class="page-actions">${open.length ? `<button type="button" class="btn btn-primary" id="ibw-add">${esc(t('Add rule'))}</button>` : ''}
          ${zones.length ? `<button type="button" class="btn" id="ibw-update">${esc(t('Update'))}</button>` : ''}</div></div>
      ${zones.map(card).join('') || `<div class="card"><h2>${esc(net ? t('No account is connected') : t('No domain is connected'))}</h2>
        <p class="muted">${esc(t('An administrator connects it in Settings › IP blocking.'))}</p>${admin ? connectButtons([kind]) : ''}</div>`}`;
    wireConnect(el, again);
    wireActivity(el);
    wireRuleFilters(el, zones);
    const add = el.querySelector('#ibw-add'), update = el.querySelector('#ibw-update');
    if (add) add.addEventListener('click', () => ruleDialog(open, null, again));
    if (update) update.addEventListener('click', async () => {
      update.disabled = true;
      try { await VEYRS.post(`${BASE}/refresh`, {}); again(); } catch (e) { update.disabled = false; VEYRS.err(e.detail || e.message); }
    });
    el.querySelectorAll('[data-waf]').forEach(b => b.addEventListener(b.dataset.waf === 'switch' ? 'change' : 'click', async () => {
      const [zone, r] = find(b);
      if (b.dataset.waf === 'view') return ruleInfo(zone, r, kind);
      if (b.dataset.waf === 'edit') return ruleDialog([zone], r, again);
      if (b.dataset.waf === 'remove') return VEYRS.modal({ title: t('Remove {name}', { name: r.name }), dismiss: t('Cancel'),
        body: `<p>${esc(t('The rule is deleted at Cloudflare. To stop it for a while, deactivate it.'))}</p>`,
        actions: [{ label: t('Remove'), cls: 'btn-danger', run: async () => { await VEYRS.del(rulePath(zone, r)); VEYRS.toast(t('Removed.'), 'ok'); again(); } }] });
      b.disabled = true;
      try {
        await VEYRS.put(rulePath(zone, r), { name: r.name, expression: r.expression, action: r.action, enabled: !r.enabled });
        VEYRS.toast(t('Saved.'), 'ok');
        again();
      } catch (e) { b.disabled = false; b.checked = r.enabled; VEYRS.err(e.detail || e.message); }
    }));
  };

  /* ══ Settings ══════════════════════════════════════════════════════ */

  const cli = (group, v6) => `config firewall addrgrp${v6 ? '6' : ''}
    edit "${group}"
        set member "none"
    next
end`;
  const policyCli = group => `config firewall policy
    edit 0
        set name "VEYRS blocked destinations"
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "${group}"
        set schedule "always"
        set service "ALL"
        set action deny
        set logtraffic all
    next
end`;

  const ready = s => (s ? `${okPill(s.ok, s.ok ? t('Ready') : t('Needs attention'))}<div class="small muted" data-no-i18n>${esc(s.detail)}</div>` : '—');
  const modeText = p => (p.read_only ? t('Queries only') : t('Queries and changes'));

  /* What "Check now" found out. */
  function checkResult(p) {
    const row = (label, html) => `<div class="mb-2"><strong>${esc(label)}</strong><div>${html}</div></div>`;
    return VEYRS.modal({ wide: true, dismiss: t('Close'), title: t('Check of {name}', { name: p.name }), body: `
      <p role="status"><span class="pill ${p.last_error ? 'st-failed' : 'st-ok'}">${esc(p.last_error ? t('The check failed') : t('The check was successful'))}</span>
        <span class="small muted">${esc(VEYRS.fmtDate(p.checked_at))}</span></p>
      ${p.last_error ? `<p class="form-error" data-no-i18n>${esc(p.last_error)}</p>` : `
        ${row(t('Block as source'), ready(p.source))}${row(t('Block as destination'), ready(p.destination))}
        ${p.activity ? row(t('Activity (24 h)'), ready(p.activity)) : ''}
        ${row(t('Access'), `${esc(modeText(p))}<div class="small muted">${esc(p.read_only ? t('VEYRS reads it and never changes it.')
          : t('This check only reads. Whether the token may also write is known with the first block.'))}</div>`)}
        ${p.rules ? `<h3>${esc(t('Rules there now'))}</h3>${VEYRS.table([
          { label: t('Rule'), data: true, cell: r => `<strong>${esc(r.name || '—')}</strong>${r.ours ? ` <span class="pill st-neutral">VEYRS</span>` : ''}
            <div class="ibk-id">ID ${esc(r.id)}</div>${conditionsHtml(r.expression)}` },
          { label: t('Action'), cell: r => esc(actionText(r.action)) },
          { label: t('State'), cell: r => esc(r.enabled ? t('Active') : t('Inactive')) },
          { label: t('Activity (24 h)'), cell: r => esc(hitsText(r.hits, p.kind)) },
        ], p.rules, { emptyTitle: t('It has no rule yet') })}` : ''}`}` });
  }

  const asSent = p => ({ name: p.name, kind: p.kind, base_url: p.base_url, vdom: p.vdom, zone: p.zone, account_id: p.account_id,
    condition: p.condition, verify_tls: p.verify_tls, read_only: p.read_only });

  async function pointDialog(p, done, kind = p.kind) {
    const firewall = kind === 'fortigate' || kind === 'opnsense', opn = kind === 'opnsense', net = kind === 'cf_network';
    let seen = null;
    const mode = (value, label, help) => `<label class="check"><input type="radio" name="mode" value="${value}"${(value === 'read') === Boolean(p && p.read_only) ? ' checked' : ''}>
        <span>${esc(label)}<br><span class="small muted">${esc(help)}</span></span></label>`;
    const secret = (name, label) => `<div class="field"><label for="ibp-${name}">${esc(label)}</label>
        <input id="ibp-${name}" name="${name}" type="password" autocomplete="new-password" maxlength="2000"${p ? '' : ' required'}>
        <span class="hint">${esc(p ? t('Leave empty to keep the stored one.') : t('Stored encrypted and never shown again.'))}</span></div>`;
    const body = `
      <div class="field"><label for="ibp-name">${esc(t('Name'))}</label>
        <input id="ibp-name" name="name" required maxlength="120" value="${esc(p ? p.name : '')}"></div>
      ${firewall ? `<div class="field"><label for="ibp-url">${esc(t('Management address'))}</label>
          <input id="ibp-url" name="base_url" type="url" required maxlength="500" placeholder="https://" value="${esc((p && p.base_url) || '')}"></div>
        ${opn ? '' : `<div class="field"><label for="ibp-vdom">${esc(t('VDOM (empty: the default one)'))}</label>
          <input id="ibp-vdom" name="vdom" maxlength="64" value="${esc((p && p.vdom) || '')}"></div>`}
        <label class="check"><input type="checkbox" name="verify_tls"${!p || p.verify_tls ? ' checked' : ''}> <span>${esc(t('Check its certificate'))}</span></label>`
      : net ? `<div class="field"><label for="ibp-account">${esc(t('Account ID'))}</label>
          <input id="ibp-account" name="account_id" required minlength="32" maxlength="32" pattern="[0-9A-Fa-f]{32}" class="mono" autocomplete="off" value="${esc((p && p.account_id) || '')}">
          <span class="hint">${esc(t('It has no domain: the policies are for the whole account. The ID is in the address of the Cloudflare dashboard, after dash.cloudflare.com/.'))}</span></div>
        <div class="field"><label for="ibp-cond">${esc(t('Extra condition (optional)'))}</label>
          <input id="ibp-cond" name="condition" maxlength="500" class="mono" autocomplete="off" spellcheck="false" placeholder='cf.colo.name ne "test"' value="${esc((p && p.condition) || '')}">
          <span class="hint">${esc(t('Every policy of VEYRS also has it.'))}</span></div>`
      : `<div class="field"><label for="ibp-zone">${esc(t('Zone (domain)'))}</label>
          <input id="ibp-zone" name="zone" required maxlength="253" placeholder="example.com" value="${esc((p && p.zone) || '')}"></div>`}
      ${opn ? secret('api_key', t('API key')) + secret('api_secret', t('API secret')) : secret('api_token', t('API token'))}
      <div class="field" role="radiogroup" aria-label="${esc(t('Access'))}"><span class="lbl">${esc(t('Access'))}</span>
        ${mode('write', t('Queries and changes'), t('VEYRS adds and removes the blocks there.'))}
        ${mode('read', t('Queries only'), t('VEYRS reads it and never changes it.'))}</div>`;
    await VEYRS.modal({ title: p ? t('Edit connection') : t('Connect {name}', { name: kindLabel(kind) }), dismiss: t('Cancel'), body,
      actions: [{ label: t('Save and check'), cls: 'btn-primary', run: async f => {
        const token = opn ? (f.api_key || f.api_secret ? `${f.api_key}:${f.api_secret}` : '') : f.api_token;
        const send = { name: f.name, kind, base_url: firewall ? f.base_url : null, vdom: f.vdom || null,
          zone: f.zone || null, account_id: f.account_id || null, condition: f.condition || null,
          read_only: f.mode === 'read', verify_tls: firewall ? f.verify_tls : true, api_token: token || null };
        const saved = p ? await VEYRS.put(`${BASE}/points/${enc(p.id)}`, send) : await VEYRS.post(`${BASE}/points`, send);
        seen = await VEYRS.post(`${BASE}/points/${enc(saved.id)}/check`, {});
      } }] });
    if (!seen) return;
    await checkResult(seen);
    done();
  }

  /* The log: the entries of the audit log that this module wrote. */
  const DID = () => ({ block: t('Added'), extend: t('Added again'), edit: t('Edited'), enable: t('Activated'), disable: t('Deactivated'),
    release: t('Removed by a person'), applied: t('In force on the device'), failed: t('Not in force on the device'),
    removed: t('No longer on the device'), 'point.create': t('Connection added'), 'point.update': t('Connection changed'),
    'point.check': t('Connection checked'), 'point.delete': t('Connection removed'),
    'waf.create': t('WAF rule added'), 'waf.update': t('WAF rule changed'), 'waf.delete': t('WAF rule removed'), settings: t('Never-block list changed') });
  const shown = v => (v === null || v === undefined || v === '' ? '—' : Array.isArray(v) ? v.join(', ') || '—'
    : typeof v === 'object' ? ('to' in v ? `${shown(v.from)} → ${shown(v.to)}` : JSON.stringify(v))
      : /^\d{4}-\d\d-\d\dT/.test(v) ? VEYRS.fmtDate(v) : String(v));
  const detailOf = r => Object.entries(r.changes).filter(([k, v]) => (v !== null || k === 'expires_at') && v !== '' && (!['name', 'requested_by'].includes(k) || typeof v === 'object'))
    .map(([k, v]) => `${k.replace(/_/g, ' ')}: ${v === null ? t('No end') : shown(v)}`);

  async function configPage(el, parts, params) {
    const admin = VEYRS.can('ipblock:admin'), st = VEYRS.pageState(params), q = params.get('q') || '';
    const [pts, set, log] = await Promise.all([getPoints(), VEYRS.get(`${BASE}/settings`),
      VEYRS.get(`${BASE}/log${VEYRS.qs({ q, limit: st.limit, offset: st.offset })}`)]);
    if (st.past(log.total)) return;
    const again = () => VEYRS.render(), did = DID();
    const logCols = [
      { label: t('Date'), cell: r => esc(VEYRS.fmtDate(r.at)) },
      { label: t('What happened'), cell: r => esc(did[r.action] || r.action) },
      { label: t('Entry or connection'), data: true, cell: r => `<span class="mono">${esc(r.what || '—')}</span>${r.name ? `<div class="small muted">${esc(r.name)}</div>` : ''}
        <div class="small" style="min-width:240px;white-space:normal;overflow-wrap:anywhere">${detailOf(r).map(esc).join('<br>')}</div>` },
      { label: t('Requested by'), data: true, cell: r => esc(r.requested_by || '—') },
      { label: t('Done by'), data: true, cell: r => esc(r.by || '—') },
    ];
    el.innerHTML = `
      <div class="page-head"><div><h1>${esc(t('IP blocking'))}</h1>
        <p>${esc(t('The firewalls and Cloudflare zones that carry out the blocks, and what nobody may block.'))}</p></div>
        <div class="page-actions">${admin ? connectButtons(KINDS) : ''}${VEYRS.listExport({ title: t('IP blocking log'), endpoint: `${BASE}/log`, query: { q }, cols: logCols })}</div></div>
      <p class="muted">${esc(t('None is mandatory, one is enough, and people are only offered the ones connected here. Cloudflare WAF is the rules of one domain, in any plan; Cloudflare Firewall policies are those of the whole account, with no domain, in the paid plans that have Network Firewall.'))}</p>
      <section class="card" aria-label="${esc(t('Connections'))}">${VEYRS.table([
        { label: t('Name'), data: true, cell: r => `<strong>${esc(r.name)}</strong><div class="small">${esc(kindLabel(r.kind))}</div><div class="small muted mono" style="max-width:24ch;white-space:normal;overflow-wrap:anywhere">${esc(r.zone || r.account_id || r.base_url)}${r.vdom ? ' · ' + esc(r.vdom) : ''}${r.condition ? `<br>${esc(r.condition)}` : ''}</div>` },
        { label: t('Connection'), cell: r => (r.last_error ? `${okPill(false, t('Failed'))}<div class="small muted" data-no-i18n>${esc(r.last_error)}</div>`
          : r.checked_at ? `${okPill(true, t('OK'))}<div class="small muted">${esc(VEYRS.fmtDate(r.checked_at))}</div>` : esc(t('Not read yet'))) },
        { label: t('Access'), cell: r => `${esc(modeText(r))}${admin ? `<div><button type="button" class="btn btn-sm" data-act="mode" data-id="${esc(r.id)}">${esc(r.read_only ? t('Allow changes') : t('Allow only queries'))}</button></div>` : ''}` },
        { label: t('State'), cell: r => `<div class="small">${esc(t('Block as source'))}</div>${ready(r.source)}
          <div class="small" style="margin-top:6px">${esc(t('Block as destination'))}</div>${ready(r.destination)}` },
        ...(admin ? [{ label: t('Actions'), cell: r => `<span style="display:inline-flex;flex-direction:column;gap:4px;align-items:stretch">
          <button type="button" class="btn btn-sm" data-act="check" data-id="${esc(r.id)}">${esc(t('Check now'))}</button>
          <button type="button" class="btn btn-sm" data-act="edit" data-id="${esc(r.id)}">${esc(t('Edit'))}</button>
          <button type="button" class="btn btn-sm btn-danger" data-act="del" data-id="${esc(r.id)}">${esc(t('Remove'))}</button></span>` }] : []),
      ], pts.items, { emptyTitle: t('Nothing connected yet') })}</section>
      <section class="card mt-4"><h2>${esc(t('Never block'))}</h2>
        <p class="small muted">${esc(t('One address, network or site per line, for example your own public addresses and the sites that must stay open. Private addresses can never be blocked.'))}</p>
        <form id="ibc-never"><label class="sr-only" for="ibc-nets">${esc(t('Never block'))}</label>
          <textarea id="ibc-nets" rows="6" class="mono"${admin ? '' : ' readonly'}>${esc(set.never_block.join('\n'))}</textarea>
          ${admin ? `<div class="mt-2"><button type="submit" class="btn btn-primary">${esc(t('Save'))}</button></div>` : ''}</form></section>
      <section class="card mt-4" data-paged><h2>${esc(t('Log'))}</h2>
        <p class="small muted">${esc(t('Everything done with these lists and connections: when, by whom and who asked for it. It is part of the audit log.'))}
          ${VEYRS.can('audit:read') ? `<a href="#/audit?object_type=ip_block">${esc(t('Open the audit log'))}</a>` : ''}</p>
        <form class="filters" id="ibc-f" role="search"><label class="sr-only" for="ibc-q">${esc(t('Search the log'))}</label>
          <input id="ibc-q" name="q" type="search" value="${esc(q)}" placeholder="${esc(t('IP, name or person'))}">
          <button type="submit" class="btn btn-sm">${esc(t('Filter'))}</button></form>
        ${VEYRS.table(logCols, log.items, { emptyTitle: q ? t('Nothing matches') : t('Nothing has been done yet') })}
        ${VEYRS.pager({ total: log.total, offset: st.offset, limit: st.limit, mk: st.mk })}</section>
      <section class="card mt-4"><h2>${esc(t('Prepare a FortiGate to block destinations'))}</h2>
        <p>${esc(t('Sources need no preparation: VEYRS uses the FortiGate quarantine. For destinations, create this group and this deny policy once, and move the policy above the ones that allow traffic. VEYRS only changes the members of the group.'))}</p>
        <pre class="mono" data-no-i18n>${esc(cli(pts.group) + '\n' + policyCli(pts.group))}</pre>
        <p class="small muted">${esc(t('For IPv6, create the group in addrgrp6 as well and add it to the policy as dstaddr6:'))}</p>
        <pre class="mono" data-no-i18n>${esc(cli(pts.group, true))}</pre></section>
      <section class="card mt-4"><h2>${esc(t('Prepare Cloudflare'))}</h2>
        <p>${esc(t('Create an API token with only these permissions. With Queries only, Read is enough in all of them.'))}</p>
        <ul><li>${esc(t('For a domain:'))} <code data-no-i18n>Zone Read</code>, <code data-no-i18n>Zone WAF Write</code>, <code data-no-i18n>Analytics Read</code></li>
          <li>${esc(t('For the Firewall policies of the account:'))} <code data-no-i18n>Magic Firewall Write</code>, <code data-no-i18n>Account Analytics Read</code></li></ul>
        <p class="small muted">${esc(t('The Analytics permission is only for the Activity column: without it the blocks work the same. In Firewall policies, VEYRS makes one policy per name and direction, only for IPv4, and changes no other.'))}</p></section>
      <section class="card mt-4"><h2>${esc(t('Prepare an OPNsense'))}</h2>
        <p>${esc(t('Once, in OPNsense. VEYRS only changes the members of the two aliases. Connections that are already open go on until they close.'))}</p>
        <ol><li>${esc(t('In Firewall › Aliases, create two aliases of type Host(s), empty:'))} <code data-no-i18n>${pts.aliases.map(esc).join('</code>, <code data-no-i18n>')}</code></li>
          <li>${esc(t('In Firewall › Rules, on every interface (floating) and above the others, create two rules with Action Block, Quick on and Direction in: one with the first alias as its source, one with the second as its destination.'))}</li>
          <li>${esc(t('In System › Access, create a user with only these two privileges, and an API key for it:'))} <code data-no-i18n>Diagnostics: PF Table IP addresses</code>, <code data-no-i18n>Diagnostics: Firewall statistics</code></li></ol></section>`;
    wireConnect(el, again);
    el.querySelectorAll('button[data-act]').forEach(b => b.addEventListener('click', async () => {
      const p = pts.items.find(x => x.id === b.dataset.id);
      if (b.dataset.act === 'edit') return pointDialog(p, again);
      if (b.dataset.act === 'check') {
        b.disabled = true;
        b.setAttribute('aria-busy', 'true');
        try { await checkResult(await VEYRS.post(`${BASE}/points/${enc(p.id)}/check`, {})); again(); }
        catch (e) { b.disabled = false; b.removeAttribute('aria-busy'); VEYRS.err(e.detail || e.message); }
        return;
      }
      if (b.dataset.act === 'mode') return VEYRS.modal({ title: p.read_only ? t('Allow changes') : t('Allow only queries'), dismiss: t('Cancel'), body: `
        <p><strong data-no-i18n>${esc(p.name)}</strong></p><p>${esc(p.read_only ? t('VEYRS will add and remove blocks there. The entries that wait for a device go into force.')
          : t('VEYRS will keep reading it and will not change it. The blocks it holds now stay there, also after their end if the device has no expiry of its own.'))}</p>`,
        actions: [{ label: p.read_only ? t('Allow changes') : t('Allow only queries'), run: async () => {
          await VEYRS.put(`${BASE}/points/${enc(p.id)}`, { ...asSent(p), read_only: !p.read_only });
          VEYRS.toast(t('Saved.'), 'ok');
          again();
        } }] });
      return VEYRS.modal({ title: t('Remove {name}', { name: p.name }), dismiss: t('Cancel'), body: `
        <p>${esc(t('VEYRS stops blocking there. Unblock its addresses first.'))}</p>
        <label class="check"><input type="checkbox" name="force"> <span>${esc(t('Remove it even if it still holds blocks. They stay on the device.'))}</span></label>`,
        actions: [{ label: t('Remove'), cls: 'btn-danger', run: async f => {
          await VEYRS.del(`${BASE}/points/${enc(p.id)}${f.force ? '?force=true' : ''}`);
          again();
        } }] });
    }));
    el.querySelector('#ibc-f').addEventListener('submit', e => {
      e.preventDefault();
      VEYRS.navigate('#/ip_blocking-config' + VEYRS.qs({ q: new FormData(e.target).get('q') }));
    });
    if (admin) el.querySelector('#ibc-never').addEventListener('submit', async e => {
      e.preventDefault();
      try {
        await VEYRS.put(`${BASE}/settings`, { never_block: el.querySelector('#ibc-nets').value.split('\n') });
        VEYRS.toast(t('Saved.'), 'ok');
        again();
      } catch (ex) { VEYRS.err(ex.detail || ex.message); }
    });
  }

  VEYRS.registerModule({
    key: 'ip_blocking',
    nav: [
      { group: 'netsec', groupLabel: t('Network security'), groupIco: 'network',
        path: 'ip_blocking', label: t('Block source IP'), ico: 'network', perm: 'ipblock:read', gated: true, when: () => lists },
      { group: 'netsec', path: 'ip_blocking-destination', label: t('Block destination IP'), ico: 'network', perm: 'ipblock:read', gated: true, when: () => lists },
      { group: 'netsec', path: 'ip_blocking-waf', label: 'Cloudflare WAF', ico: 'network', perm: 'ipblock:read', gated: true, when: () => clouds.includes('cloudflare') },
      { group: 'netsec', path: 'ip_blocking-policies', label: 'Cloudflare Firewall', ico: 'network', perm: 'ipblock:read', gated: true, when: () => clouds.includes('cf_network') },
    ],
    configure: [
      { path: 'ip_blocking-config', label: t('IP blocking'), ico: 'network', perm: 'ipblock:admin', gated: true, sec: 'Policies & automation',
        blurb: t('The firewalls and Cloudflare zones that carry out the blocks, and what nobody may block.') },
    ],
    routes: { 'ip_blocking': blocksPage('source'), 'ip_blocking-destination': blocksPage('destination'), 'ip_blocking-waf': rulesPage('cloudflare'), 'ip_blocking-policies': rulesPage('cf_network'), 'ip_blocking-config': configPage },
  });
})();
