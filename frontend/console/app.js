/* VEYRS Console
 * Management UI for the VEYRS API. Zero runtime dependencies by design: a
 * vulnerability-management console should not ship a transitive dependency
 * tree that its own SCA would then have to flag.
 *
 * Every contract used here was read from the live OpenAPI document; nothing
 * is assumed. The API is the authority — the console renders what it returns
 * and degrades visibly when a field is absent.
 */
'use strict';

/* ══ API client ════════════════════════════════════════════════════════ */

const API = '/api/v1';
const store = {
  get at()  { return localStorage.getItem('veyrs.at'); },
  get rt()  { return localStorage.getItem('veyrs.rt'); },
  get org() { return localStorage.getItem('veyrs.org') || ''; },
  get perms() { try { return JSON.parse(localStorage.getItem('veyrs.perms') || '[]'); } catch { return []; } },
  save(tok, orgSlug) {
    if (tok.access_token)  localStorage.setItem('veyrs.at', tok.access_token);
    if (tok.refresh_token) localStorage.setItem('veyrs.rt', tok.refresh_token);
    if (tok.permissions)   localStorage.setItem('veyrs.perms', JSON.stringify(tok.permissions));
    if (orgSlug)           localStorage.setItem('veyrs.org', orgSlug);
  },
  clear() { ['at', 'rt', 'perms', 'enroll', 'pwchange', 'pwchange.reason'].forEach(k => localStorage.removeItem('veyrs.' + k)); },
};

/* ══ Team ownership ════════════════════════════════════════════════════
 * The team list is small, changes rarely and is needed by three views at once
 * (asset filter, finding filter, every assign dialog), so it is fetched once
 * per session rather than per render. `teamName()` falls back to the id: a
 * team deleted after assignment must degrade to something the operator can
 * still search for, not to a blank cell.
 */
const teamCache = { list: null, byId: new Map() };

async function teams() {
  if (teamCache.list) return teamCache.list;
  try {
    teamCache.list = pageOf(await get('/teams?limit=200')).items || [];
  } catch { teamCache.list = []; }        // team:read is not granted to every role
  teamCache.byId = new Map(teamCache.list.map(t => [t.id, t.name || t.slug]));
  return teamCache.list;
}

function teamName(id) {
  if (!id) return null;
  return teamCache.byId.get(id) || null;
}

async function teamOptions(extra = []) {
  const rows = await teams();
  return extra.concat(rows.map(t => ({ value: t.id, label: t.name || t.slug })));
}

/* What the signed-in identity may see. Set from /auth/me at boot; every view
 * that shows an aggregate reads it so a narrowed number never reads as total. */
const scope = { restricted: false, team_ids: [], include_unowned: false };

/*
 * Console preferences, as `/auth/me` last reported them. Kept in memory rather
 * than in localStorage: the point of moving this to the profile is that the
 * answer follows the person to another browser, and a local copy would be a
 * second source of truth that disagrees on exactly the machine where somebody
 * notices. Written back optimistically on change so the screen never waits on
 * the round trip.
 */
const prefs = { dashboard_team_id: null };

/*
 * Whether this tenant lets VEYRS probe anything at all -- `services/scanning`
 * -- shipped on `/auth/me` for the same reason `preferences` is: the nav is
 * painted once at boot, and a second call would draw the scanner entry and
 * then take it away, which reads as the console losing pages by itself.
 *
 * It could NOT come from `GET /scanning`: that route requires `settings:read`,
 * and of the ten built-in roles only the wildcard `org-admin` carries it. A
 * menu driven from it would be cleaned for exactly the one persona that did
 * not need it cleaned, and 403 for everybody else.
 *
 * Default true, and every failure path leaves it true. An unreadable answer
 * must SHOW the menu: a hidden entry is indistinguishable from a page that was
 * removed, and the operator has nothing to click to find out which it was.
 */
let activeScanning = true;

/*
 * Which system owns remediation work -- `services/ticketing_mode`. Shipped on
 * `/auth/me` for exactly the reason `activeScanning` is, and it could NOT come
 * from `GET /ticketing`: the nav is painted once at boot, and a second call
 * would draw the Tickets section and then take it away, which reads as the
 * console losing pages by itself.
 *
 * Default 'internal', and every failure path leaves it 'internal'. An
 * unreadable answer must show the queue VEYRS actually owns: hiding Tickets on
 * a tenant that has no external connector would leave an operator with no
 * remediation surface at all and nothing to click to find out why.
 */
let ticketingMode = 'internal';
let ticketingUsable = true;
const externalTicketing = () => ticketingMode === 'external';

/*
 * Whether this tenant keeps a risk register -- `services/risk_register_mode`.
 * On `/auth/me` for the reason `activeScanning` and `ticketingMode` are: the
 * nav is painted once at boot, and a section that appears and then vanishes a
 * moment later reads as the console losing pages by itself.
 *
 * Default true, and every failure path leaves it true. An unreadable answer
 * must SHOW the section: a hidden entry is indistinguishable from a page that
 * was removed, and the operator has nothing to click to find out which.
 */
let riskRegisterOn = true;

function scopeBanner() {
  if (!scope.restricted) return '';
  const names = scope.team_ids.map(id => teamName(id) || id.slice(0, 8)).join(', ');
  return `<div class="scope-banner" role="status">
    <strong>Team view</strong>
    <span>${esc(tr(scope.include_unowned
      ? 'You are seeing only {teams}. Counts, dashboards and queues on this screen describe that slice of the estate plus assets with no owning team.'
      : 'You are seeing only {teams}. Counts, dashboards and queues on this screen describe that slice of the estate, and exclude assets with no owning team.',
    { teams: names || tr('your teams') }))}</span>
  </div>`;
}

function can(perm) {
  const p = store.perms;
  if (!p.length) return true;             // no claim cached → let the API decide
  if (p.includes(perm)) return true;
  const [res] = perm.split(':');
  return p.includes(res + ':admin');
}

class ApiError extends Error {
  constructor(status, detail) { super(detail || ('HTTP ' + status)); this.status = status; this.detail = detail; }
}

async function rawFetch(path, opts = {}, auth = true) {
  const headers = Object.assign({}, opts.headers || {});
  if (auth && store.at) headers['Authorization'] = 'Bearer ' + store.at;
  // The active console language (0.46): API messages a person reads follow it
  // when the account has no stored language (veyrs/i18n.py).
  if (!headers['Accept-Language']) headers['Accept-Language'] = I18N.lang;
  if (opts.body && !(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json';
  const res = await fetch(API + path, Object.assign({}, opts, { headers }));
  return res;
}

async function refreshToken() {
  if (!store.rt) return false;
  const res = await rawFetch('/auth/refresh', { method: 'POST', body: JSON.stringify({ refresh_token: store.rt }) }, false);
  if (!res.ok) return false;
  store.save(await res.json());
  return true;
}

let refreshing = null;

/* Routes that ESTABLISH a session rather than consume one. A 401 from these
   means the credentials are wrong, not that a session ended -- and that
   difference is the whole diagnosis. Routed through the refresh-then-logout
   path below, a mistyped password was reported as "Session expired", which
   sends the reader to look at the token and away from the field they actually
   got wrong. Their 401 falls through to the generic error path instead, which
   surfaces the API's own detail ("invalid credentials"). */
const AUTH_ENTRY = ['/auth/login', '/auth/refresh', '/auth/sso', '/auth/oidc/exchange'];
const isAuthEntry = p => AUTH_ENTRY.some(a => p === a || p.startsWith(a + '?'));
/* Routes that re-check the CURRENT password of a signed-in account (0.44.0).
   Their 401 means "that password is wrong" once a refresh has been tried:
   signing the person out for a typo was the old behaviour, and a bug. */
const CREDENTIAL_CHECK = ['/auth/password', '/auth/me/email', '/auth/mfa/disable', '/auth/mfa/recovery-codes'];

/* 0.68.0 (owner request): every write the console makes runs as a background
   job. Sent with `Prefer: respond-async`, the API answers 202 at once; we poll
   the job and then read its stored response, so every caller below sees the
   same answer it always did -- and nothing holds a request open. Never for
   /auth/* (they make or end the session a job needs) or the jobs API itself. */
const JOB_SYNC = ['/auth/', '/background-jobs'];
const runsAsJob = (path, opts) => (opts.method || 'GET').toUpperCase() !== 'GET'
  && !JOB_SYNC.some(p => path.startsWith(p));

async function awaitJob(job) {
  let wait = 150, note = null;
  const t0 = Date.now();
  try {
    for (;;) {
      await new Promise(r => setTimeout(r, wait));
      wait = Math.min(2000, Math.round(wait * 1.6));
      const j = await api('/background-jobs/' + job.job_id);
      if (j.status === 'queued' || j.status === 'running') {
        /* 0.74.0 (owner request): a job still running after a second says so,
           with a link to it on the Jobs page (Stop is there). Gone when it ends. */
        if (!note && Date.now() - t0 > 1000) {
          note = toast(tr('Running as a job.'), '', { href: '#/jobs?id=' + encodeURIComponent(job.job_id), label: 'Open in Jobs', sticky: true });
        }
        continue;
      }
      if (j.status === 'cancelled' || j.status === 'interrupted') {
        throw new ApiError(409, j.error || tr('The job was stopped.'));
      }
      return rawFetch('/background-jobs/' + job.job_id + '/result');
    }
  } finally { if (note) note.remove(); }
}

async function api(path, opts = {}) {
  const entry = isAuthEntry(path);
  if (runsAsJob(path, opts)) opts = { ...opts, headers: { ...(opts.headers || {}), Prefer: 'respond-async' } };
  let res = await rawFetch(path, opts);
  if (res.status === 401 && store.rt && !entry) {
    // One shared refresh: a dashboard fires several requests at once and we
    // must not rotate the refresh token N times in parallel.
    refreshing = refreshing || refreshToken().finally(() => { refreshing = null; });
    if (await refreshing) res = await rawFetch(path, opts);
  }
  if (res.status === 401 && CREDENTIAL_CHECK.includes(path)) {
    throw new ApiError(401, 'The current password is not right.');
  }
  if (res.status === 401 && !entry) {
    // Only a request that CARRIED a session can have lost one. With no token
    // there was never a session to expire, and saying so points at sign-in
    // rather than at an expiry that never happened.
    const had = !!(store.at || store.rt);
    logout();
    throw new ApiError(401, had ? 'Session expired' : 'Sign in to continue.');
  }
  if (res.status === 202 && (res.headers.get('Preference-Applied') || '').includes('respond-async')) {
    res = await awaitJob(await res.json());
  }
  if (res.status === 204) return null;

  const ct = res.headers.get('content-type') || '';
  if (!res.ok) {
    let detail = 'HTTP ' + res.status, data = null;
    if (ct.includes('json')) {
      const body = await res.json().catch(() => ({}));
      /* A structured refusal ({message, ...}) keeps its fields on `data` so a
         page can show them (the web certificate's failed checks); the message
         is still the toast text. */
      if (body.detail && typeof body.detail === 'object' && !Array.isArray(body.detail)) data = body.detail;
      detail = typeof body.detail === 'string' ? body.detail
             : Array.isArray(body.detail) ? body.detail.map(d => (d.loc || []).slice(-1) + ': ' + d.msg).join('; ')
             : (data && typeof data.message === 'string') ? data.message
             : JSON.stringify(body).slice(0, 300);
    }
    const e = new ApiError(res.status, detail);
    e.data = data;
    throw e;
  }
  return ct.includes('json') ? res.json() : res.text();
}

const get  = (p)    => api(p);
const post = (p, b) => api(p, { method: 'POST', body: b instanceof FormData ? b : JSON.stringify(b || {}) });
const patch= (p, b) => api(p, { method: 'PATCH', body: JSON.stringify(b || {}) });
const put  = (p, b) => api(p, { method: 'PUT', body: JSON.stringify(b || {}) });
const del  = (p)    => api(p, { method: 'DELETE' });

/* ══ Utilities ═════════════════════════════════════════════════════════ */

const $  = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

function esc(v) {
  if (v === null || v === undefined) return '';
  return String(v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function fmtNum(n) { return (n === null || n === undefined) ? '—' : Number(n).toLocaleString(); }
function fmtPct(n, d = 1) { return (n === null || n === undefined) ? '—' : (Number(n) * 100).toFixed(d) + '%'; }
function fmtScore(n) { return (n === null || n === undefined) ? '—' : Number(n).toFixed(1); }
function fmtShortDate(s) {
  const d = new Date(s);
  return isNaN(d) ? esc(s) : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}
/* Dates never break across lines (0.39.1): a narrow table column used to
   stack "Sep / 07, / 2026, / 02:05 PM" four rows high. No-break spaces
   rather than markup, because these strings also land in attributes and
   in esc()'d text. */
const nbsp = s => s.replace(/ /g, '\u00a0');
function fmtDate(s) {
  if (!s) return '—';
  const d = new Date(s);
  return isNaN(d) ? esc(s) : nbsp(d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' }));
}
function fmtDay(s) {
  if (!s) return '—';
  const d = new Date(s);
  return isNaN(d) ? esc(s) : nbsp(d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: '2-digit' }));
}
function titleCase(s) { return String(s || '').replace(/[_-]/g, ' ').replace(/\b\w/g, c => c.toUpperCase()); }

function sevPill(sev) {
  const s = String(sev || '').toLowerCase();
  const known = ['critical', 'high', 'medium', 'low', 'informational'];
  return `<span class="pill ${known.includes(s) ? 'sev-' + s : 'sev-none'}">${esc(sev || 'none')}</span>`;
}
/* Asset criticality is a business rating, not a finding severity: painting
   a "critical" asset in the critical-severity red made every inventory page
   look like an incident (DESIGN_SYSTEM: severity hues are for severities
   only). A neutral pill with a four-step level mark instead. */
function critPill(c) {
  const s = String(c || '').toLowerCase();
  const lv = { low: 1, medium: 2, high: 3, critical: 4 }[s];
  if (!lv) return '<span class="pill st-neutral">—</span>';
  return `<span class="pill crit crit-${s}" title="Asset criticality: ${esc(s)}"><span class="crit-mark" aria-hidden="true">${
    [1, 2, 3, 4].map(i => `<i class="${i <= lv ? 'on' : ''}"></i>`).join('')}</span>${esc(titleCase(s))}</span>`;
}
/* Escalation ladders and assignment conditions are JSON in the API. Shown
   raw, the policy page was one long line of braces that scrolled sideways
   (0.39.1): render them as the sentence they encode, keep the JSON in the
   tooltip for whoever needs the exact value. */
function ladderSteps(steps) {
  const list = Array.isArray(steps) ? steps : [];
  if (!list.length) return '<span class="muted small">No steps</span>';
  const raw = esc(JSON.stringify(list));
  return `<span class="ladder" title="${raw}">${list.map(st => {
    const h = st.after_hours ?? st.hours;
    const who = st.notify || st.target || st.channel || '?';
    const label = /^(ciso|cio|cto|soc|it)$/i.test(String(who)) ? String(who).toUpperCase() : titleCase(String(who));
    return `<span class="ladder-step"><b>L${esc(st.level ?? '?')}</b> ${h != null ? esc(h) + '\u00a0h' : ''} → ${esc(label)}</span>`;
  }).join('<span class="ladder-sep" aria-hidden="true">›</span>')}</span>`;
}
function matchChips(cond) {
  const entries = cond && typeof cond === 'object' ? Object.entries(cond) : [];
  if (!entries.length) return '<span class="muted small">Matches everything</span>';
  return entries.map(([k, v]) => `<span class="cond"><span class="muted">${esc(titleCase(k))}</span> ${
    esc(Array.isArray(v) ? v.join(', ') : (v && typeof v === 'object') ? JSON.stringify(v) : String(v))}</span>`).join(' ');
}
function statePill(state) {
  const s = String(state || '').toLowerCase();
  const good = ['remediated', 'verified', 'closed', 'resolved'];
  const acc  = ['accepted_risk', 'exception'];
  const cls = good.includes(s) ? 'st-' + s : acc.includes(s) ? 'st-' + s : 'st-neutral';
  return `<span class="pill ${cls}">${esc(titleCase(state))}</span>`;
}

/* Toasts (0.45.0). Two live regions share one corner (index.html): an error
   goes to #toast-alerts (role=alert, announced at once), carries a Dismiss
   button and STAYS until dismissed -- a 422 that vanished after 7 s took the
   reason with it. Everything else is polite and fades after 4 s, paused while
   the pointer or the keyboard is on it. At most three errors are kept. */
function toast(msg, kind = '', link = null) {
  const isErr = kind === 'err';
  const region = $(isErr ? '#toast-alerts' : '#toast-status') || $('#toast-stack');
  if (!region) return;
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.innerHTML = `<span class="toast-msg">${esc(msg)}${link ? ` <a href="${esc(link.href)}">${esc(tr(link.label))}</a>` : ''}</span>`
    + (isErr ? '<button type="button" class="toast-x" aria-label="Dismiss this message" title="Dismiss">'
      + '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button>' : '');
  region.appendChild(el);
  if (isErr) {
    el.querySelector('.toast-x').onclick = () => el.remove();
    const all = region.querySelectorAll('.toast');
    for (let i = 0; i < all.length - 3; i++) all[i].remove();
    return el;
  }
  if (link && link.sticky) return el; // the caller removes it
  let timer = null;
  const arm = () => { clearTimeout(timer); timer = setTimeout(() => el.remove(), 4000); };
  const hold = () => clearTimeout(timer);
  el.addEventListener('mouseenter', hold); el.addEventListener('mouseleave', arm);
  el.addEventListener('focusin', hold); el.addEventListener('focusout', arm);
  arm();
  return el;
}
const ok  = m => toast(m, 'ok');
const err = m => toast(m, 'err');

/* `dismiss` is the label on the button that closes without doing anything.
   It defaults to "Cancel" because most modals here ask for something, but a
   modal that only EXPLAINS has nothing to cancel -- offering "Cancel" as the
   single way out of a reference table reads as "discard", and the reader
   hesitates over a button that cannot lose anything. */
let seqModal = 0;
function modal({ title, body, actions = [], wide = false, dismiss = 'Cancel' }) {
  seqModal += 1;
  return new Promise(resolve => {
    const root = $('#modal-root');
    const back = document.createElement('div');
    back.className = 'modal-backdrop';
    back.innerHTML = `
      <div class="modal${wide ? ' wide' : ''}" role="dialog" aria-modal="true" aria-labelledby="mh-${seqModal}">
        <div class="modal-head"><h2 id="mh-${seqModal}">${esc(title)}</h2><div class="spacer"></div>
          <button class="icon-btn" data-x="cancel" aria-label="Close">✕</button></div>
        <div class="modal-body">${body}</div>
        <div class="modal-foot">
          <button class="btn" data-x="cancel">${esc(dismiss)}</button>
          ${actions.map((a, i) => `<button class="btn ${a.cls || 'btn-primary'}" data-i="${i}">${esc(a.label)}</button>`).join('')}
        </div>
      </div>`;
    /* Escape closes the TOPMOST dialog only (dialogs nest: a picker opens
       over a form), Tab cycles inside it, and focus goes back to whatever
       opened it. Without these a keyboard user could tab out into the page
       behind the backdrop and had no way to dismiss short of the mouse. */
    const opener = document.activeElement;
    const onKey = e => {
      if (root.lastElementChild !== back) return;
      if (e.key === 'Escape') { e.preventDefault(); close(null); return; }
      if (e.key !== 'Tab') return;
      const f = $$('button,[href],input,select,textarea,[tabindex]:not([tabindex="-1"])', back)
        .filter(el => !el.disabled && el.offsetParent !== null);
      if (!f.length) return;
      const [first, last] = [f[0], f[f.length - 1]];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    /* The page behind is inert while any dialog is open (0.45.0): the Tab
       trap above only covers the keyboard, `inert` also takes the shell out
       of the accessibility tree and out of pointer reach. Restored when the
       LAST dialog closes -- a picker over a form must not wake the page. */
    const shell = $('#shell');
    const close = v => {
      document.removeEventListener('keydown', onKey, true);
      back.remove();
      if (shell && !root.childElementCount) shell.inert = false;
      if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus();
      resolve(v);
    };
    const foot = $('.modal-foot', back);
    const showError = msg => {
      let p = $('.modal-error', back);
      if (!p) {
        p = document.createElement('p');
        p.className = 'form-error modal-error';
        p.setAttribute('role', 'alert');
        foot.before(p);
      }
      p.textContent = msg;
    };
    document.addEventListener('keydown', onKey, true);
    back.addEventListener('click', async e => {
      if (e.target === back || e.target.dataset.x === 'cancel') return close(null);
      const btn = e.target.closest('[data-i]');
      if (!btn || btn.disabled) return;
      const act = actions[Number(btn.dataset.i)];
      /* (0.45.0) The fields are checked BEFORE anything closes: no <form>
         wraps them, so `required`, `type=email`, `min` were decoration. The
         first invalid field gets the browser's own message and the focus. */
      if (act.validate !== false) {
        // A field in a hidden section (an auth mode not chosen) is not asked.
        const bad = $$('input,select,textarea', back).find(f => !f.disabled && !f.closest('[hidden]') && !f.checkValidity());
        if (bad) {
          $$('[aria-invalid]', back).forEach(f => f.removeAttribute('aria-invalid'));
          bad.setAttribute('aria-invalid', 'true');
          bad.reportValidity();
          bad.focus();
          return;
        }
        $$('[aria-invalid]', back).forEach(f => f.removeAttribute('aria-invalid'));
      }
      const form = {};
      $$('[name]', back).forEach(f => {
        if (f.type === 'radio') { if (f.checked) form[f.name] = f.value; return; }
        form[f.name] = f.type === 'checkbox' ? f.checked : f.value;
      });
      if (!act.run) return close(form);
      /* An action with `run` keeps the dialog open until the request has
         answered: a 422 used to arrive after the dialog was gone, as a toast,
         with the typed input lost. Now the server's sentence lands inside
         the dialog, next to the buttons, and the fields are still there. */
      const btns = $$('.modal-foot .btn', back);
      btns.forEach(b => { b.disabled = true; });
      btn.setAttribute('aria-busy', 'true');
      let r;
      try { r = await act.run(form, back); }
      catch (ex) { r = false; showError(ex?.detail || ex?.message || 'The request failed.'); }
      btns.forEach(b => { b.disabled = false; });
      btn.removeAttribute('aria-busy');
      if (r !== false) close(form);
    });
    /* Every `<label>` is linked to its control (0.45.0). The bodies are
       written as `<div><label>X</label><input>` all over the console, which
       leaves 10 of 10 labels nameless to a screen reader and unclickable.
       One pass here fixes every dialog, present and future. */
    $$('label:not([for])', back).forEach((l, n) => {
      if ($('input,select,textarea', l)) return;
      let c = l.nextElementSibling;
      if (c && !c.matches('input,select,textarea')) c = $('input,select,textarea', c);
      if (!c) return;
      if (!c.id) c.id = `mf-${seqModal}-${n}`;
      l.htmlFor = c.id;
    });
    // A corrected field stops being marked invalid as soon as it is valid.
    back.addEventListener('input', e => {
      if (e.target.hasAttribute?.('aria-invalid') && e.target.checkValidity()) e.target.removeAttribute('aria-invalid');
    });
    root.appendChild(back);
    if (shell) shell.inert = true;
    const first = $('input:not([type=hidden]),select,textarea', back) || $('.modal-foot .btn', back);
    if (first) first.focus();
  });
}

/* ══ Explainers ════════════════════════════════════════════════════════
   A configuration screen that assumes ITIL vocabulary is a screen only the
   person who built it can use. Every one of them now answers the same three
   questions in the same order, in the page itself rather than in a manual
   nobody opens mid-task:

     what this decides · who normally touches it · what changes if you change it

   The third is the one that was always missing. "Escalation policy" tells a
   reader what the row is called; "raise a level here and the CISO starts
   getting paged at hour 24" tells them whether to touch it.

   It renders COLLAPSED after the first read and remembers per browser: an
   explanation you cannot dismiss becomes furniture, and furniture gets
   scrolled past. The key is versioned (`v1`) so rewriting an explainer
   re-opens it for people who had dismissed the old text -- otherwise the one
   improvement most worth reading is the one nobody sees. */
const EXPLAIN_LS = 'veyrs.explain.dismissed.v1';
const explainDismissed = (() => {
  try { return new Set(JSON.parse(localStorage.getItem(EXPLAIN_LS) || '[]')); }
  catch { return new Set(); }
})();

function explainer(key, { title, what, who, effect, warn = null, links = [] }) {
  const open = !explainDismissed.has(key);
  return `<div class="explainer${open ? '' : ' collapsed'}" data-explain="${esc(key)}">
    <button type="button" class="explainer-head" data-explain-toggle aria-expanded="${open}">
      <span class="explainer-ico" aria-hidden="true">?</span>
      <span class="explainer-title">${esc(title)}</span>
      <span class="explainer-caret">${open ? '▾' : '▸'}</span>
    </button>
    <div class="explainer-body"${open ? '' : ' hidden'}>
      <dl>
        <dt>What this decides</dt><dd>${what}</dd>
        <dt>Who normally touches it</dt><dd>${who}</dd>
        <dt>What changes if you change it</dt><dd>${effect}</dd>
      </dl>
      ${warn ? `<p class="explainer-warn">${warn}</p>` : ''}
      ${links.length ? `<p class="small">${links.map(l =>
        `<a href="${esc(l.href)}">${esc(l.label)}</a>`).join(' · ')}</p>` : ''}
    </div>
  </div>`;
}

/* Delegated once, on the document, rather than wired per render: the router
   replaces `#view` wholesale on every navigation and a per-page listener would
   have to be re-attached by every route that happens to remember. */
document.addEventListener('click', e => {
  const head = e.target.closest?.('[data-explain-toggle]');
  if (!head) return;
  const box = head.closest('.explainer');
  const key = box?.dataset.explain;
  const body = box?.querySelector('.explainer-body');
  if (!box || !body) return;
  const nowOpen = body.hasAttribute('hidden');
  body.toggleAttribute('hidden', !nowOpen);
  box.classList.toggle('collapsed', !nowOpen);
  head.setAttribute('aria-expanded', String(nowOpen));
  box.querySelector('.explainer-caret').textContent = nowOpen ? '▾' : '▸';
  if (nowOpen) explainDismissed.delete(key); else explainDismissed.add(key);
  try { localStorage.setItem(EXPLAIN_LS, JSON.stringify([...explainDismissed])); }
  catch { /* private mode: it still opens and closes, it just forgets */ }
});

/* A `.more-menu` (a <details> folding secondary actions, 0.45.0) closes on
   a choice, on a click elsewhere and on Escape -- one delegated pair of
   listeners for every page, like the explainer toggle above. */
document.addEventListener('click', e => {
  $$('details.more-menu[open]').forEach(m => {
    if (!m.contains(e.target) || e.target.closest('.more-menu-list .btn')) m.open = false;
  });
});
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape') return;
  const m = e.target.closest?.('details.more-menu[open]');
  if (m) { m.open = false; $('summary', m).focus(); }
});

/* Reads a paginated envelope: {items,total,limit,offset} */
function pageOf(r) {
  if (Array.isArray(r)) return { items: r, total: r.length, limit: r.length, offset: 0 };
  return { items: r.items || [], total: r.total ?? (r.items || []).length, limit: r.limit ?? 50, offset: r.offset ?? 0 };
}

function qs(obj) {
  const p = new URLSearchParams();
  Object.entries(obj || {}).forEach(([k, v]) => { if (v !== '' && v !== null && v !== undefined) p.set(k, v); });
  const s = p.toString();
  return s ? '?' + s : '';
}

/* ══ Reusable renderers ════════════════════════════════════════════════ */

function table(cols, rows, opts = {}) {
  // (0.75.0) `keepHead`: a list whose filters live in its header keeps the
  // header on an empty result, or the filter that emptied it could not be edited.
  if (!rows.length && !opts.keepHead) {
    return `<div class="table-wrap"><div class="empty"><strong>${esc(opts.emptyTitle || 'Nothing here yet')}</strong>${esc(opts.emptyHint || '')}</div></div>`;
  }
  // The checkbox column is opt-in. It carries `data-pick` rather than reusing
  // the row's click handler because the row navigates to the detail view --
  // selecting rows to act on them and opening one of them are different
  // intents and must not share a hit area.
  // (0.45.0) The box sits in a 32 px label so the hit area is the cell, not
  // a 13 px square, and each one is named after its row: twenty-five
  // checkboxes all called "Select" tell a screen reader nothing.
  const rowName = r => String(opts.rowLabel ? opts.rowLabel(r) : (r.title || r.name || r.cve_id || r.id || 'row')).slice(0, 120);
  const pick = opts.selectable
    ? `<th class="pick"><label class="pick-hit"><input type="checkbox" data-pick-all aria-label="Select all on this page"></label></th>` : '';
  const pickCell = r => opts.selectable
    ? `<td class="pick"><label class="pick-hit"><input type="checkbox" data-pick="${esc(r.id || '')}" aria-label="Select ${esc(rowName(r))}"></label></td>` : '';
  /* Sortable headers (0.45.0) are links, not buttons: the order lives in the
     address bar like every other list parameter, and the SERVER sorts -- a
     page of 50 re-sorted in the browser would claim an order the other
     1,950 rows do not have. A column is sortable only when it names an
     `order` value the endpoint accepts (`col.sort`); each key has one
     direction, the one the API applies (`col.dir`, default descending). */
  const s = opts.sort;
  const head = c => {
    const cls = c.num ? 'num' : '';
    const fx = c.headExtra ? `<div class="th-filter">${c.headExtra}</div>` : '';
    if (!s || !c.sort) return `<th class="${cls}" scope="col">${esc(c.label)}${fx}</th>`;
    const on = s.current === c.sort;
    const dir = c.dir || 'descending';
    return `<th class="${cls} sortable${on ? ' sorted' : ''}" scope="col"${on ? ` aria-sort="${dir}"` : ''}>`
      + `<a class="th-sort" href="${esc(s.href(c.sort))}"${on ? ' aria-current="true"' : ''} title="Sort by ${esc(c.sortLabel || c.label.toLowerCase())}">`
      + `${esc(c.label)}<span class="sort-ico" aria-hidden="true">${dir === 'ascending' ? '▲' : '▼'}</span></a>${fx}</th>`;
  };
  const wrapCls = 'table-wrap' + (opts.list ? ' list' : '');
  /* A named, focusable region: a phone user can scroll it with the keyboard
     and hears what it is, and the caption names the table itself. */
  const region = opts.caption ? ` role="region" aria-label="${esc(opts.caption)}" tabindex="0"` : '';
  const caption = opts.caption ? `<caption class="sr-only">${esc(opts.caption)}</caption>` : '';
  return `<div class="${wrapCls}"${region}><table>${caption}
    <thead><tr>${pick}${cols.map(head).join('')}</tr></thead>
    <tbody>${rows.length ? '' : `<tr><td colspan="${cols.length + (opts.selectable ? 1 : 0)}"><div class="empty"><strong>${esc(opts.emptyTitle || 'Nothing here yet')}</strong>${esc(opts.emptyHint || '')}</div></td></tr>`}${rows.map(r => `<tr class="${opts.onRow ? 'clickable' : ''}"${opts.onRow ? ' tabindex="0"' : ''} data-id="${esc(opts.idOf ? opts.idOf(r) : (r.id || ''))}">
      ${pickCell(r)}${cols.map(c => `<td class="${c.num ? 'num' : ''}"${dataCol(c) ? ' data-no-i18n' : ''}>${c.cell(r)}</td>`).join('')}
    </tr>`).join('')}</tbody></table></div>`;
}

/* (0.45.0) A tab's own create/run buttons go to the page head, the same
   slot every list page uses ("New asset", "Import scan results"), instead of
   a small button in the body that sat in a different place on every
   Configure page. `el` is anywhere inside the page. */
function headActions(el, html) {
  const root = el.closest('.cfg-body') || el.closest('#view') || document;
  const head = $('.page-head', root);
  if (!head) { el.insertAdjacentHTML('beforebegin', `<div class="row mb-2">${html}</div>`); return; }
  let pa = $(':scope > .page-actions', head);
  if (!pa) { pa = document.createElement('div'); pa.className = 'page-actions'; head.appendChild(pa); }
  $('.head-acts', pa)?.remove();   // a body re-render must not stack a second set
  pa.insertAdjacentHTML('afterbegin', `<span class="head-acts">${html}</span>`);
}

/* ── One table format (0.50.5, owner request: "every table like Findings") ──
   Every `.table-wrap` -- table(), hand-written module tables, Settings --
   gets what the Findings list has: a sticky header while the table fits its
   column (0.45.0 rule), a horizontal scroller that is a named, focusable
   region when it does not (`.wide`), and sortable columns. fitTables() runs
   after every change to #view (observer below), so a module table that
   arrives later is covered too, without a call in each module.

   Sorting in the browser only where the table holds ALL its rows: a paged
   table (a .pager beside it) keeps the server order -- one page re-sorted
   here would claim an order the other pages do not have -- and a table the
   server already sorts (th.sortable) keeps its links. Tables with merged
   cells, uneven rows, chart "Show data" tables or [data-no-sort] are left
   alone. */
function fitTables(root = document) {
  $$('.table-wrap', root).forEach(w => {
    const t = $(':scope > table', w);
    if (!t) return;
    w.classList.remove('wide');
    if (t.offsetWidth > w.clientWidth + 1) w.classList.add('wide');
    if (w.classList.contains('wide') && !w.hasAttribute('role')) {
      const near = w.closest('section, .card, .cfg-body, #view');
      const name = ($('caption', t) || (near && $('h2, h1', near)) || { textContent: 'Table' }).textContent.trim();
      w.setAttribute('role', 'region');
      w.setAttribute('tabindex', '0');
      w.setAttribute('aria-label', name.slice(0, 120));
    }
    sortableTable(t, w);
  });
}
function sortableTable(t, w) {
  if (t.dataset.sortReady) return;
  t.dataset.sortReady = '1';
  const ths = [...t.querySelectorAll(':scope > thead > tr > th')];
  const body = t.tBodies[0];
  if (!ths.length || !body || t.querySelector('th.sortable, [colspan], [rowspan]')
      || t.closest('details.chart-data, [data-no-sort]')) return;
  const rows = [...body.rows];
  if (rows.length < 2 || rows.some(row => row.cells.length !== ths.length)) return;
  if (w.parentElement && w.parentElement.querySelector(':scope > .pager')) return;
  ths.forEach((th, i) => {
    if (th.classList.contains('pick') || !th.textContent.trim()) return;
    th.classList.add('sortable');
    th.innerHTML = `<button type="button" class="th-sort" data-col="${i}">${th.innerHTML}<span class="sort-ico" aria-hidden="true">▼</span></button>`;
  });
}
const SORT_UNIT = { ms: 0.001, s: 1, sec: 1, min: 60, h: 3600, d: 86400, kb: 1e3, mb: 1e6, gb: 1e9 };
function sortKey(cell) {
  const raw = (cell.dataset.sort ?? cell.textContent).replace(/\s+/g, ' ').trim();
  if (!raw || /^[—–-]$/.test(raw)) return null;
  const n = raw.match(/^([-+]?\d[\d,]*(?:\.\d+)?)\s*(%|[a-zA-Z]{1,3})?$/);
  if (n) return { num: parseFloat(n[1].replace(/,/g, '')) * (SORT_UNIT[(n[2] || '').toLowerCase()] || 1) };
  if (/^\d{4}-\d{2}-\d{2}|^[A-Z][a-z]{2} \d{1,2}, \d{4}/.test(raw)) {
    const d = Date.parse(raw.replace(/, (\d{1,2}:\d{2})/, ' $1'));
    if (!Number.isNaN(d)) return { num: d };
  }
  return { text: raw };
}
document.addEventListener('click', e => {
  const b = e.target.closest('thead button.th-sort[data-col]');
  if (!b) return;
  const th = b.closest('th'), t = th.closest('table'), body = t.tBodies[0], i = +b.dataset.col;
  const keyed = [...body.rows].map(row => ({ row, k: sortKey(row.cells[i]) }));
  const numeric = keyed.every(x => !x.k || 'num' in x.k);
  // First click: numbers and dates high-to-low (like Findings), words A-Z.
  const was = th.getAttribute('aria-sort');
  const dir = was ? (was === 'ascending' ? 'descending' : 'ascending') : (numeric ? 'descending' : 'ascending');
  $$('thead th[aria-sort]', t).forEach(x => { x.removeAttribute('aria-sort'); x.classList.remove('sorted'); });
  th.setAttribute('aria-sort', dir);
  th.classList.add('sorted');
  $$('thead .th-sort .sort-ico', t).forEach(x => { x.textContent = '▼'; });
  $('.sort-ico', b).textContent = dir === 'ascending' ? '▲' : '▼';
  const sign = dir === 'ascending' ? 1 : -1;
  keyed.sort((a, z) => {
    if (!a.k || !z.k) return (a.k ? 0 : 1) - (z.k ? 0 : 1);       // empty cells last, both ways
    const c = numeric ? a.k.num - z.k.num
      : String(a.k.text ?? a.k.num).localeCompare(String(z.k.text ?? z.k.num), undefined, { numeric: true, sensitivity: 'base' });
    return c * sign;
  });
  body.append(...keyed.map(x => x.row));
});
let fitPending = false;
const fitSoon = () => {
  if (fitPending) return;
  fitPending = true;
  requestAnimationFrame(() => { fitPending = false; fitTables(); });
};
window.addEventListener('resize', fitSoon);
if ($('#view') && typeof MutationObserver !== 'undefined') {
  new MutationObserver(fitSoon).observe($('#view'), { childList: true, subtree: true });
}

/* A JSON textarea read inside a dialog's `run`: a parse error becomes the
   dialog's inline message instead of a toast over a dialog that closed. */
function jsonField(text, what = 'This field') {
  try { return JSON.parse(text || '{}'); }
  catch { throw new Error(what + ' must be valid JSON.'); }
}

/* A log tab that shows only its newest rows says so (0.45.0) instead of
   looking like the whole history. `d` is a page envelope or a row array. */
function latestNote(d, n, msg) {
  const shown = Array.isArray(d) ? d.length : (d.items || []).length;
  const total = Array.isArray(d) ? null : d.total;
  if (shown < n && !(total > shown)) return '';
  /* `msg` holds whole sentences (text: newest rows only; note: "of {total}"),
     never a noun spliced into an English sentence. */
  return `<p class="small muted note-caption"><span>${esc(tr(total > shown ? msg.note : msg.text, { n: fmtNum(shown), total: fmtNum(total) }))}</span>
    Older entries are in the <a href="#/audit">Audit Log</a> and in the exports under <a href="#/reports">Reports</a>.</p>`;
}

/* "2 h ago" (0.45.0): a KPI tile has room for a short relative time; the
   absolute timestamp goes in the hint. "Nov 29, 2026, 01" was a full date
   clipped by the tile. */
function fmtAgo(s) {
  if (!s) return '—';
  const t = new Date(s).getTime();
  if (isNaN(t)) return String(s);
  const sec = Math.round((Date.now() - t) / 1000);
  if (sec < 0) return 'in the future';
  if (sec < 60) return 'just now';
  const min = Math.round(sec / 60);
  if (min < 120) return min + ' min ago';
  const h = Math.round(min / 60);
  if (h < 48) return h + ' h ago';
  const d = Math.round(h / 24);
  return d < 60 ? d + ' days ago' : fmtDay(s);
}

/* The pager (0.45.0), shared by every paged list. It renders nothing when
   everything fits on one page; an end it cannot move past is a real
   disabled control (`aria-disabled`, not a styled live link); and "Next"
   stops at the last page instead of walking into "5001–2012 of 2,012". */
function pager({ total, offset, limit, mk, noun = 'records' }) {
  if (!total || (total <= limit && offset <= 0)) return '';
  const from = Math.min(offset + 1, total), to = Math.min(offset + limit, total);
  const prev = offset > 0
    ? `<a class="btn btn-sm" href="${esc(mk({ offset: Math.max(0, offset - limit) || '' }))}" rel="prev">Previous</a>`
    : '<span class="btn btn-sm" aria-disabled="true">Previous</span>';
  const next = offset + limit < total
    ? `<a class="btn btn-sm" href="${esc(mk({ offset: offset + limit }))}" rel="next">Next</a>`
    : '<span class="btn btn-sm" aria-disabled="true">Next</span>';
  return `<nav class="pager" aria-label="Pages of ${esc(noun)}"><span>${fmtNum(from)}–${fmtNum(to)} of ${fmtNum(total)}</span>${prev}${next}</nav>`;
}
/* Past the end (a stale bookmark, a list that shrank): the last real page. */
const lastOffset = (total, limit) => Math.max(0, Math.floor((total - 1) / limit) * limit);

/* Wires the checkbox column to a sticky action bar. Returns nothing: the bar
   reads the DOM, so a re-render cannot leave a stale selection behind. */
function wireSelection(view, onAct) {
  const bar = $('#bulk-bar', view);
  if (!bar) return;
  const picked = () => $$('[data-pick]:checked', view).map(i => i.dataset.pick);
  const sync = () => {
    const n = picked().length;
    bar.hidden = n === 0;
    const label = $('#bulk-count', bar);
    if (label) label.textContent = n === 1 ? '1 selected' : n + ' selected';
  };
  const all = $('[data-pick-all]', view);
  if (all) all.onchange = () => { $$('[data-pick]', view).forEach(i => { i.checked = all.checked; }); sync(); };
  $$('[data-pick]', view).forEach(i => { i.onchange = sync; });
  // A click anywhere in the checkbox cell (the 32 px hit label included)
  // must not also open the row it sits in.
  $$('td.pick', view).forEach(td => { td.onclick = e => e.stopPropagation(); });
  $$('[data-bulk]', bar).forEach(b => {
    b.onclick = () => onAct(b.dataset.bulk, picked());
  });
  sync();
}

function bars(obj, palette) {
  const entries = Object.entries(obj || {});
  const total = entries.reduce((a, [, v]) => a + (Number(v) || 0), 0);
  if (!entries.length || !total) return '<p class="muted small">Every bucket is empty — nothing to plot.</p>';
  const max = Math.max(1, ...entries.map(([, v]) => Number(v) || 0));
  return `<div class="bars">${entries.map(([k, v]) => {
    const n = Number(v) || 0;
    const colour = palette ? palette(k) : 'var(--series-1)';
    return `<div class="bar-row" title="${fmtNum(n)} · ${Math.round(n / total * 100)}% of ${fmtNum(total)}&#10;${esc(titleCase(k))}">
      <span class="bar-label">${esc(titleCase(k))}</span>
      <span class="bar-track"><span class="bar-fill" style="width:${n / max * 100}%;background:${colour}"></span></span>
      <span class="num">${fmtNum(n)}</span></div>`;
  }).join('')}</div>`;
}

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'informational'];
/* Rows keyed by `severity` in scale order. `/dashboard/sla` returns them in
   GROUP BY order, which put Low above Medium in the SLA table. */
const sevSorted = rows => [...(rows || [])].sort((a, b) =>
  (SEV_ORDER.indexOf(String(a.severity).toLowerCase()) + 99) % 99 - (SEV_ORDER.indexOf(String(b.severity).toLowerCase()) + 99) % 99);

/* Composition of ONE total, as a single 100% strip plus a legend that carries
   every number. Answers "what is the open backlog made of" before any of the
   cards below ask the reader to compare two of its parts. Segments under 0.5%
   still get a 3px sliver: a critical finding must never round to invisible. */
function stackBar(obj, order) {
  const keys = (order || SEV_ORDER).filter(k => (obj || {})[k] !== undefined);
  const total = keys.reduce((a, k) => a + (Number(obj[k]) || 0), 0);
  if (!total) return '<p class="muted small">Nothing open — nothing to plot.</p>';
  const seg = keys.filter(k => Number(obj[k]) > 0).map(k => {
    const n = Number(obj[k]), pct = n / total * 100;
    return `<span class="stack-seg" style="flex-grow:${pct};background:${sevColour(k)}" title="${fmtNum(n)} · ${pct.toFixed(1)}%&#10;${esc(titleCase(k))}"></span>`;
  }).join('');
  const legend = keys.map(k => {
    const n = Number(obj[k]) || 0;
    return `<span class="stack-key"><i style="background:${sevColour(k)}"></i>${esc(titleCase(k))}<b>${fmtNum(n)}</b><span class="muted">${Math.round(n / total * 100)}%</span></span>`;
  }).join('');
  /* `.compo`, not `.stack`: `.stack` is the console's vertical layout class
     (CVSS calculator, automation, forms). 0.36.0 shipped this strip as
     `.stack`, and its 12 px height + overflow:hidden collapsed those six
     layouts to an invisible sliver. */
  return `<div class="compo" role="img" aria-label="${keys.map(k => `${titleCase(k)} ${fmtNum(obj[k])}`).join(', ')}">${seg}</div><div class="stack-legend">${legend}</div>`;
}

/* ── Compact trend marks for KPI tiles (0.37.0) ────────────────────────
   Real series only: the risk trend and the detected/remediated flow the
   dashboard payload already carries. A null bucket is a GAP, never a zero
   and never interpolated -- a line drawn across an empty week claims a
   measurement nobody took. */
function segmentsOf(vals) {
  const segs = []; let cur = [];
  vals.forEach((v, i) => {
    if (v === null || v === undefined || !isFinite(v)) { if (cur.length) segs.push(cur); cur = []; }
    else cur.push([i, Number(v)]);
  });
  if (cur.length) segs.push(cur);
  return segs;
}
/* Fewer than four known points is a stub, not a trend (0.45.0): at 365 days
   the risk spark was one invisible dot and a two-point dash. The stroke does
   not scale with the tile -- at 390 px the viewBox shrinks to half. */
function kpiSpark(vals, label) {
  const known = vals.filter(v => v !== null && v !== undefined && isFinite(v));
  if (known.length < 4) return '';
  const W = 120, H = 32, P = 3;
  const lo = Math.min(...known), hi = Math.max(...known), span = (hi - lo) || 1;
  const x = i => P + i / Math.max(1, vals.length - 1) * (W - 2 * P);
  const y = v => H - P - (v - lo) / span * (H - 2 * P);
  const paths = segmentsOf(vals).map(s => {
    if (s.length === 1) return `<circle cx="${x(s[0][0]).toFixed(1)}" cy="${y(s[0][1]).toFixed(1)}" r="2" fill="currentColor"/>`;
    const pts = s.map(p => [x(p[0]), y(p[1])]);
    const d = smoothPath(pts);
    return `<path d="${d} L${pts[pts.length - 1][0].toFixed(1)} ${H} L${pts[0][0].toFixed(1)} ${H} Z" fill="currentColor" opacity=".1"/>
      <path d="${d}" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round" vector-effect="non-scaling-stroke"/>`;
  }).join('');
  return `<svg class="kpi-spark" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label || 'Trend')}: ${esc(known.map(v => Number.isInteger(v) ? fmtNum(v) : fmtScore(v)).join(', '))}">${paths}</svg>`;
}
/* Change over the window, signed. `goodWhen` says which direction is the
   improvement, so a falling backlog is green and a falling compliance red. */
function delta(n, opts) {
  const o = opts || {};
  if (n === null || n === undefined || !isFinite(n)) return '';
  const v = Number(n);
  const good = v === 0 ? '' : ((v < 0) === (o.goodWhen !== 'up') ? 'good' : 'bad');
  const txt = (v > 0 ? '+' : v < 0 ? '−' : '±') + (o.fmt ? o.fmt(Math.abs(v)) : fmtNum(Math.abs(v)));
  const said = good === 'good' ? ' (improved)' : good === 'bad' ? ' (worse)' : '';
  return `<span class="delta ${good}" title="${esc(o.title || '')}"><span aria-hidden="true">${v > 0 ? '▲' : v < 0 ? '▼' : ''}</span> ${txt}<span class="sr-only">${said}${o.title ? ' — ' + esc(o.title) : ''}</span></span>`;
}
/* One KPI tile. `tone` is the semantic edge (crit/warn/ok) and only applies
   when the value is non-zero -- see tone(). */
function kpi(o) {
  return `<div class="stat kpi ${o.tone || ''}">
    <span class="label">${o.label}</span>
    <span class="value">${o.value}</span>
    ${o.hint ? `<span class="hint">${o.hint}</span>` : ''}
    ${(o.delta || o.spark) ? `<span class="kpi-foot">${o.delta || ''}${o.spark || ''}</span>` : ''}
  </div>`;
}
/* A single ratio against a target, as a ring. Used for SLA compliance only:
   one number, one target, nothing to compare across -- the case a radial
   gauge is actually good at. */
function ring(ratio, target) {
  if (ratio === null || ratio === undefined) return '';
  const pct = Math.max(0, Math.min(1, Number(ratio)));
  const t = target ?? 0.9;
  const R = 34, C = 2 * Math.PI * R;
  const colour = bandMark(pct, t);
  const tick = (a => [44 + 40 * Math.sin(a), 44 - 40 * Math.cos(a), 44 + 30 * Math.sin(a), 44 - 30 * Math.cos(a)])(t * 2 * Math.PI);
  const said = `${(pct * 100).toFixed(1)}% against a ${Math.round(t * 100)}% target`;
  /* The unfilled track is a light step of the fill's own hue, so the state
     reads across the whole ring, not only along the filled arc. */
  return `<svg class="ring" viewBox="0 0 88 88" role="img" aria-label="${said}"><title>${said}</title>
    <circle cx="44" cy="44" r="${R}" fill="none" style="stroke:color-mix(in srgb, ${colour} 18%, var(--surface-2))" stroke-width="9"/>
    <circle cx="44" cy="44" r="${R}" fill="none" stroke="${colour}" stroke-width="9" stroke-linecap="round"
      stroke-dasharray="${(C * pct).toFixed(1)} ${C.toFixed(1)}" transform="rotate(-90 44 44)"/>
    <line x1="${tick[0].toFixed(1)}" y1="${tick[1].toFixed(1)}" x2="${tick[2].toFixed(1)}" y2="${tick[3].toFixed(1)}" stroke="var(--text-secondary)" stroke-width="1.5"/>
  </svg>`;
}

/* ── Charts drawn at their real pixel width (0.45.0) ───────────────────
   A fixed 720-unit viewBox stretched to the card scaled EVERYTHING with
   the container: 4.7 px axis text on a phone, 15 px and a 3 px line on an
   ultrawide. SVG has no non-scaling text, so a chart is redrawn per width
   instead: chartHost() takes a pure draw(width) -> svg function, prints a
   first draft at 720, and a ResizeObserver redraws it at the host's actual
   width before the first paint (and again whenever the card resizes). The
   draw functions are kept off the DOM until the host is connected. */
const CHART_DRAW = new Map(); let chartHostSeq = 0;
function chartHost(draw) {
  const id = 'ch' + (++chartHostSeq);
  CHART_DRAW.set(id, draw);
  if (CHART_DRAW.size > 64) CHART_DRAW.delete(CHART_DRAW.keys().next().value);   // drafts never mounted
  return `<div class="chart-host" data-chart="${id}">${draw(720)}</div>`;
}
const chartRO = typeof ResizeObserver === 'function' ? new ResizeObserver(entries => {
  for (const e of entries) {
    const h = e.target;
    if (!h.isConnected) { chartRO.unobserve(h); continue; }
    const w = Math.round(e.contentRect.width);
    if (!w || w === h._w) continue;
    h._w = w;
    // Keep keyboard focus on the same bucket across a redraw.
    const f = h.contains(document.activeElement) ? [...h.querySelectorAll('.hit')].indexOf(document.activeElement) : -1;
    h.innerHTML = h._draw(w);
    if (f >= 0) { const hits = h.querySelectorAll('.hit'); chartRove(hits, Math.min(f, hits.length - 1)); }
  }
}) : null;
if (chartRO) new MutationObserver(ms => ms.forEach(m => m.addedNodes.forEach(n => {
  if (n.nodeType !== 1) return;
  (n.matches('[data-chart]') ? [n] : n.querySelectorAll('[data-chart]')).forEach(h => {
    if (h._draw) return;
    h._draw = CHART_DRAW.get(h.dataset.chart);
    CHART_DRAW.delete(h.dataset.chart);
    if (h._draw) chartRO.observe(h);
  });
}))).observe(document.documentElement, { childList: true, subtree: true });

/* One tab stop per chart: the buckets are a roving group. Arrow keys,
   Home and End move between them; each bucket shows the same tooltip on
   focus as on hover (see the tooltip block further down). */
function chartRove(hits, i) {
  hits.forEach((h, k) => h.setAttribute('tabindex', k === i ? '0' : '-1'));
  if (hits[i]) hits[i].focus();
}
document.addEventListener('keydown', e => {
  const t = e.target;
  if (!t || !t.classList || !t.classList.contains('hit') || !t.closest('.chart-host')) return;
  const hits = [...t.closest('svg').querySelectorAll('.hit')];
  const i = hits.indexOf(t);
  const to = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: hits.length - 1 }[e.key];
  if (to === undefined) return;
  e.preventDefault();
  chartRove(hits, Math.max(0, Math.min(hits.length - 1, to)));
});

/* x labels by width, not a fixed three: at most one every 90 px, on an even
   stride counted back from the latest bucket (the one a reader looks for),
   so the gaps between labels are all the same. */
function xLabelIdx(n, plotW) {
  if (n <= 1) return [0];
  const k = Math.max(2, Math.min(n, Math.floor(plotW / 90) + 1));
  const stride = Math.ceil((n - 1) / (k - 1));
  const out = []; for (let i = n - 1; i >= 0; i -= stride) out.unshift(i);
  return out;
}
/* A clean step for a 0-100 axis: 5, 10, 20 or 25 -- never 48 or 63. */
function cleanStep(span) { return [5, 10, 20, 25].find(s => span / s <= 5) || 25; }

/* Line chart with axes for a 0-100 score over time buckets. Replaces the
   bare sparkline on the executive dashboard: a trend the reader cannot put
   a number or a date on is decoration. The y range is snapped to clean steps
   around the data (never stretched to fill), gaps stay gaps, and every
   bucket has a hover AND focus target that names its value, date and sample
   size, with a crosshair that finds the bucket. */
function trendChart(points, opts) {
  const o = opts || {};
  const rows = points || [];
  const vals = rows.map(p => (p.average_risk === null || p.average_risk === undefined) ? null : Number(p.average_risk));
  const known = vals.filter(v => v !== null);
  if (!known.length) return `<p class="muted small">No scored findings in this window — nothing to trend.</p>`;
  if (known.length < 2) return sparkline(points);
  let lo = Math.max(0, Math.floor((Math.min(...known) - 5) / 10) * 10);
  let hi = Math.min(100, Math.ceil((Math.max(...known) + 5) / 10) * 10);
  if (hi - lo < 20) { hi = Math.min(100, lo + 20); lo = Math.max(0, hi - 20); }
  const step = cleanStep(hi - lo);
  lo = Math.floor(lo / step) * step; hi = Math.min(100, Math.ceil(hi / step) * step);
  const segs = segmentsOf(vals);
  const first = known[0], last = known[known.length - 1];
  const lead = vals.findIndex(v => v !== null);
  const notes = [];
  if (lead > 0) notes.push(`No scored findings before ${esc(fmtShortDate(rows[lead].from))}.`);
  if (segs.length > 1) notes.push('Gaps are buckets with no scored finding — not zeros.');
  notes.push(`Scale ${lo}–${hi} of 100.`);
  const draw = W => {
    const H = W < 480 ? 180 : 230, L = 34, R = 46, T = 14, B = 28;
    const x = i => L + i / Math.max(1, vals.length - 1) * (W - L - R);
    const y = v => T + (1 - (v - lo) / (hi - lo)) * (H - T - B);
    const ticks = []; for (let v = lo; v <= hi; v += step) ticks.push(v);
    const grid = ticks.map(v => `<line x1="${L}" x2="${W - R}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}" class="grid-l"/>
      <text x="${L - 8}" y="${(y(v) + 3.5).toFixed(1)}" text-anchor="end" class="axis-t">${Math.round(v)}</text>`).join('');
    const body = segs.map(sg => {
      const pts = sg.map(p => [x(p[0]), y(p[1])]);
      if (pts.length === 1) return '';
      const d = smoothPath(pts);
      return `<path d="${d} L${pts[pts.length - 1][0].toFixed(1)} ${H - B} L${pts[0][0].toFixed(1)} ${H - B} Z" class="trend-area"/>
        <path d="${d}" class="trend-line" pathLength="1"/>`;
    }).join('');
    const lonely = segs.filter(sg => sg.length === 1).map(sg => `<circle cx="${x(sg[0][0]).toFixed(1)}" cy="${y(sg[0][1]).toFixed(1)}" r="4" class="trend-dot"/>`).join('');
    let li = vals.length - 1; while (li >= 0 && vals[li] === null) li--;
    const lastMark = `<circle cx="${x(li).toFixed(1)}" cy="${y(vals[li]).toFixed(1)}" r="4" class="trend-last"/>
      <text x="${(x(li) + 9).toFixed(1)}" y="${(y(vals[li]) + 4).toFixed(1)}" class="trend-val">${fmtScore(vals[li])}</text>`;
    const colW = (W - L - R) / Math.max(1, vals.length - 1);
    const hits = rows.map((p, i) => `<g class="hitg"><line x1="${x(i).toFixed(1)}" x2="${x(i).toFixed(1)}" y1="${T}" y2="${H - B}" class="xhair"/>
      ${vals[i] === null ? '' : `<circle cx="${x(i).toFixed(1)}" cy="${y(vals[i]).toFixed(1)}" r="4" class="xdot"/>`}
      <rect x="${(x(i) - colW / 2).toFixed(1)}" y="${T}" width="${colW.toFixed(1)}" height="${H - T - B}" class="hit" tabindex="${i === li ? 0 : -1}" role="img"
        aria-label="${esc(fmtShortDate(p.from))}: ${vals[i] === null ? 'no scored findings' : 'average risk ' + fmtScore(vals[i])}"
        data-tip="${vals[i] === null ? 'No scored findings' : fmtScore(vals[i]) + ' average risk'}&#10;${esc(fmtDay(p.from))} – ${esc(fmtDay(p.to))}${vals[i] === null ? '' : ' · n=' + fmtNum(p.sample)}"/></g>`).join('');
    const lab = i => `<text x="${x(i).toFixed(1)}" y="${H - 8}" text-anchor="${x(i) - L < 24 ? 'start' : i === rows.length - 1 ? 'end' : 'middle'}" class="axis-t">${esc(fmtShortDate(rows[i].from))}</text>`;
    const xl = xLabelIdx(rows.length, W - L - R).map(lab).join('');
    return `<svg class="trend" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="group" aria-label="${esc(o.label || 'Average VEYRS risk over time')}: from ${fmtScore(first)} to ${fmtScore(last)}. Arrow keys step through the buckets.">
      ${grid}<line x1="${L}" x2="${W - R}" y1="${H - B}" y2="${H - B}" class="axis-l"/>${body}${lonely}${xl}${hits}${lastMark}</svg>`;
  };
  return `${chartHost(draw)}
    <p class="chart-note">${notes.map(x => `<span>${x}</span>`).join(' ')}</p>
    ${chartData(['From', 'To', 'Average risk', 'Scored findings'], rows.map((p, i) => [fmtDay(p.from), fmtDay(p.to), vals[i] === null ? '—' : fmtScore(vals[i]), fmtNum(p.sample)]))}`;
}

/* Monotone cubic (Fritsch-Carlson) through the given points: smooth, but it
   never overshoots -- a curve that dips below its lowest bucket would draw a
   value nobody measured. */
let chartSeq = 0;
function smoothPath(pts) {
  const n = pts.length;
  const f = v => v.toFixed(1);
  if (n < 3) return pts.map((p, i) => (i ? 'L' : 'M') + f(p[0]) + ' ' + f(p[1])).join(' ');
  const dx = [], m = [], t = [];
  for (let i = 0; i < n - 1; i++) { dx[i] = pts[i + 1][0] - pts[i][0]; m[i] = (pts[i + 1][1] - pts[i][1]) / (dx[i] || 1); }
  t[0] = m[0]; t[n - 1] = m[n - 2];
  for (let i = 1; i < n - 1; i++) t[i] = m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2;
  for (let i = 0; i < n - 1; i++) {
    if (m[i] === 0) { t[i] = 0; t[i + 1] = 0; continue; }
    const a = t[i] / m[i], b = t[i + 1] / m[i], q = a * a + b * b;
    if (q > 9) { const k = 3 / Math.sqrt(q); t[i] = k * a * m[i]; t[i + 1] = k * b * m[i]; }
  }
  let d = 'M' + f(pts[0][0]) + ' ' + f(pts[0][1]);
  for (let i = 0; i < n - 1; i++) {
    const h = dx[i] / 3;
    d += ` C${f(pts[i][0] + h)} ${f(pts[i][1] + t[i] * h)} ${f(pts[i + 1][0] - h)} ${f(pts[i + 1][1] - t[i + 1] * h)} ${f(pts[i + 1][0])} ${f(pts[i + 1][1])}`;
  }
  return d;
}
const niceMax = v => { if (v <= 0) return 1; const p = Math.pow(10, Math.floor(Math.log10(v))); const r = v / p; return (r <= 1 ? 1 : r <= 2 ? 2 : r <= 5 ? 5 : 10) * p; };

/* Part-to-whole of ONE total with five ordered parts: the case a donut is
   honest for. The ring carries proportion, the legend carries every number --
   nobody has to read an angle. */
function donut(obj, order) {
  const keys = (order || SEV_ORDER).filter(k => (obj || {})[k] !== undefined);
  const total = keys.reduce((a, k) => a + (Number(obj[k]) || 0), 0);
  if (!total) return '<p class="muted small">Nothing open — nothing to break down.</p>';
  const R = 54, C = 2 * Math.PI * R, GAP = 2;
  let acc = 0;
  const arcs = keys.filter(k => Number(obj[k]) > 0).map(k => {
    const n = Number(obj[k]), len = n / total * C;
    const seg = `<circle cx="70" cy="70" r="${R}" fill="none" stroke="${sevColour(k)}" stroke-width="16"
      stroke-dasharray="${Math.max(len - GAP, 1.5).toFixed(2)} ${C.toFixed(2)}" stroke-dashoffset="${(-acc).toFixed(2)}"
      transform="rotate(-90 70 70)" data-tip="${fmtNum(n)} · ${(n / total * 100).toFixed(1)}%&#10;${esc(titleCase(k))}"/>`;
    acc += len; return seg;
  }).join('');
  const max = Math.max(...keys.map(k => Number(obj[k]) || 0));
  return `<div class="donut-wrap">
    <svg class="donut" viewBox="0 0 140 140" role="img" aria-label="${keys.map(k => `${titleCase(k)} ${fmtNum(obj[k])}`).join(', ')}">
      <circle cx="70" cy="70" r="${R}" fill="none" stroke="var(--surface-2)" stroke-width="16"/>${arcs}
      <text x="70" y="68" text-anchor="middle" class="donut-n">${fmtNum(total)}</text>
      <text x="70" y="86" text-anchor="middle" class="donut-l">open</text></svg>
    <div class="legend-table">${keys.map(k => { const n = Number(obj[k]) || 0; return `
      <div class="lt-row" title="${fmtNum(n)} · ${(n / total * 100).toFixed(1)}%&#10;${esc(titleCase(k))}"><i style="background:${sevColour(k)}"></i><span class="lt-k">${esc(titleCase(k))}</span>
        <span class="lt-bar"><span style="width:${(n / max * 100).toFixed(1)}%;background:${sevColour(k)}"></span></span>
        <b>${fmtNum(n)}</b><span class="lt-p">${(n / total * 100).toFixed(0)}%</span></div>`; }).join('')}</div>
  </div>`;
}

/* Compact operational list: label + context on the left, value on the right.
   For figures that matter together but are not worth a tile each. */
function opsList(rows) {
  return `<div class="ops">${rows.map(r => `<div class="ops-row">
    <span class="ops-l">${r.label}${r.hint ? `<small>${r.hint}</small>` : ''}</span>
    <span class="ops-v ${r.tone || ''}">${r.value}</span></div>`).join('')}</div>`;
}

/* Every bucket of a chart as a table, behind a disclosure. The hover
   tooltip is mouse-only; this is the same data for the keyboard, a screen
   reader, and anybody checking a chart against its numbers. */
function chartData(head, rows) {
  if (!rows.length) return '';
  return `<details class="chart-data"><summary>Show data</summary><div class="table-wrap mt-2"><table>
    <thead><tr>${head.map((h, i) => `<th class="${i ? 'num' : ''}">${esc(h)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map(r => `<tr>${r.map((c, i) => `<td class="${i ? 'num' : ''}">${c}</td>`).join('')}</tr>`).join('')}</tbody>
  </table></div></details>`;
}

/* A ratio against its target band. The number stays the headline; the bar
   only says where it sits between 0 and 100 %. */
function meter(ratio) {
  if (ratio === null || ratio === undefined) return '';
  const pct = Math.max(0, Math.min(100, Number(ratio) * 100));
  const c = bandMark(pct / 100, 0.9);
  return `<span class="meter" role="img" aria-label="${pct.toFixed(1)}% against a target band of 90% or more" title="${pct.toFixed(1)}% — target band ≥ 90%"><span style="width:${pct}%;background:${c}"></span><i style="left:90%"></i></span>`;
}

/* Two distributions over the SAME ordinal scale are one comparison, not two
   lists. Drawn back-to-back around a shared centre column so the eye reads the
   disagreement — which is the only reason both numbers exist.

   The severity ramp is a *status* palette, and it is measurably weak in the
   middle: high (#EA580C) and medium (#D97706) sit at ΔE 6.7 for normal vision
   and 1.6 under deuteranopia. Every mark here therefore carries its labelled
   pill and its own number; colour is never the only encoding. Do not "clean
   this up" by dropping the labels. */
function splitBars(left, right, opts) {
  const o = opts || {};
  const L = left || {}, R = right || {};
  const palette = o.palette || sevColour;
  const keys = (o.order || SEV_ORDER).filter(k => (k in L) || (k in R));
  const totalL = keys.reduce((a, k) => a + (Number(L[k]) || 0), 0);
  const totalR = keys.reduce((a, k) => a + (Number(R[k]) || 0), 0);
  if (!totalL && !totalR) return '<p class="muted small">No open findings — nothing to compare.</p>';
  const max = Math.max(1, ...keys.map(k => Math.max(Number(L[k]) || 0, Number(R[k]) || 0)));
  const side = (n, k, cls) => `<span class="split-side ${cls}">
      <span class="split-track"><span class="split-fill" style="width:${n / max * 100}%;background:${palette(k)}"></span></span>
      <span class="num">${fmtNum(n)}</span></span>`;
  return `<div class="split">
    <div class="split-head"><span class="l">${esc(o.leftLabel || 'Left')}</span><span class="c">Level</span><span>${esc(o.rightLabel || 'Right')}</span></div>
    ${keys.map(k => {
      const l = Number(L[k]) || 0, r = Number(R[k]) || 0, d = r - l;
      return `<div class="split-row" title="${fmtNum(l)} → ${fmtNum(r)}&#10;${esc(titleCase(k))}: ${esc(o.leftLabel || 'left')} → ${esc(o.rightLabel || 'right')}">
        ${side(l, k, 'l')}
        <span class="split-mid">${sevPill(k)}<span class="split-delta ${d > 0 ? 'up' : d < 0 ? 'down' : ''}">${d === 0 ? '±0' : (d > 0 ? '+' : '−') + Math.abs(d)}</span></span>
        ${side(r, k, 'r')}</div>`;
    }).join('')}
    <p class="split-foot small muted">${fmtNum(totalL)} open findings on each side — the same population, scored twice.</p>
  </div>`;
}

/* Ordered numeric bins are a histogram: the x axis carries the scale, height
   carries magnitude, and one hue carries everything else. A per-bin colour
   here would double-encode height and buy nothing.
   The API lists the bins high to low (analytics.CVSS_BANDS starts at
   9.0-10.0), which drew the scale backwards and made both captions -- "a
   wall on the right is a patching backlog" -- say the opposite of the chart.
   Low to high, left to right; `unscored` stays last. */
function histogram(obj, unit) {
  const entries = (e => [...e.filter(([k]) => k !== 'unscored').reverse(), ...e.filter(([k]) => k === 'unscored')])(Object.entries(obj || {}));
  const total = entries.reduce((a, [, v]) => a + (Number(v) || 0), 0);
  if (!entries.length || !total) return `<p class="muted small">No ${esc(unit || 'scored')} data on open findings — nothing to bin.</p>`;
  const max = Math.max(1, ...entries.map(([, v]) => Number(v) || 0));
  return `<div class="hist">${entries.map(([k, v]) => {
    const n = Number(v) || 0;
    return `<span class="hist-col" title="${fmtNum(n)} · ${Math.round(n / total * 100)}% of ${fmtNum(total)}&#10;${esc(unit || '')} ${esc(String(k))}">
      ${n ? `<span class="hist-val">${fmtNum(n)}</span>` : ''}
      <span class="hist-bar${n ? '' : ' zero'}" style="height:${n ? Math.max(n / max * 100, 3) : 0}%"></span></span>`;
  }).join('')}</div>
  <div class="hist-axis">${entries.map(([k]) => `<span>${esc(String(k))}</span>`).join('')}</div>`;
}

/* Detected vs remediated is a flow: risk arriving and risk leaving, counted
   per bucket. Drawn as columns back-to-back around a zero baseline (0.45.0):
   detected grows up, remediated grows down, on ONE linear scale, so position
   carries identity and colour (--chart-in / --chart-out, two categorical
   slots that pass the CVD gates) only reinforces it. Columns, not a smoothed
   line: a bucket count is discrete, and a curve between buckets claims
   values nobody counted. A side whose window total is zero is not drawn at
   all -- twelve dots on the axis read as a measurement. */
function flowColumns(points) {
  const rows = (points || []).filter(Boolean);
  const inflow = rows.map(p => Number(p.detected) || 0);
  const outflow = rows.map(p => Number(p.remediated) || 0);
  const totalIn = inflow.reduce((a, b) => a + b, 0), totalOut = outflow.reduce((a, b) => a + b, 0);
  if (!rows.length || (!totalIn && !totalOut)) return '<p class="muted small">No findings detected or remediated in this window.</p>';
  const net = totalIn - totalOut;
  const maxIn = Math.max(0, ...inflow), maxOut = Math.max(0, ...outflow);
  const step = Math.max(1, niceMax((maxIn + maxOut) / 4));   // whole findings, never 0.5
  const top = Math.ceil(maxIn / step) * step, bot = Math.ceil(maxOut / step) * step;
  const peakIn = maxIn ? inflow.indexOf(maxIn) : -1, peakOut = maxOut ? outflow.indexOf(maxOut) : -1;
  const draw = W => {
    const H = W < 480 ? 190 : 240, L = 40, R = 14, T = 18, B = 28;
    const plotH = H - T - B - (bot ? 14 : 0);          // room under the lowest column for its label
    const y = v => T + (top - v) / ((top + bot) || 1) * plotH;   // v is signed: up +, down -
    const y0 = y(0);
    const band = (W - L - R) / rows.length;
    const bw = Math.min(24, Math.max(4, band * 0.6));
    const cx = i => L + (i + 0.5) * band;
    const ticks = []; for (let v = -bot; v <= top; v += step) ticks.push(v);
    const grid = ticks.map(v => `<line x1="${L}" x2="${W - R}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}" class="${v === 0 ? 'axis-l' : 'grid-l'}"/>
      <text x="${L - 8}" y="${(y(v) + 3.5).toFixed(1)}" text-anchor="end" class="axis-t">${fmtNum(Math.abs(v))}</text>`).join('');
    /* A 4 px rounded data end, square at the baseline. */
    const col = (i, v, dir, cls, colour) => {
      if (!v) return '';
      const x0 = cx(i) - bw / 2, x1 = cx(i) + bw / 2, end = y(dir * v), r = Math.min(4, bw / 2, Math.abs(y0 - end));
      const f = n => n.toFixed(1);
      return dir > 0
        ? `<path class="${cls}" fill="${colour}" d="M${f(x0)} ${f(y0)} V${f(end + r)} Q${f(x0)} ${f(end)} ${f(x0 + r)} ${f(end)} H${f(x1 - r)} Q${f(x1)} ${f(end)} ${f(x1)} ${f(end + r)} V${f(y0)} Z"/>`
        : `<path class="${cls}" fill="${colour}" d="M${f(x0)} ${f(y0)} V${f(end - r)} Q${f(x0)} ${f(end)} ${f(x0 + r)} ${f(end)} H${f(x1 - r)} Q${f(x1)} ${f(end)} ${f(x1)} ${f(end - r)} V${f(y0)} Z"/>`;
    };
    /* Direct labels only on the extremes: the peak arrival and the peak
       departure. The tooltip and "Show data" carry every other bucket. */
    const peak = (i, v, dir) => i < 0 ? '' : `<text x="${cx(i).toFixed(1)}" y="${(dir > 0 ? y(v) - 5 : y(-v) + 12).toFixed(1)}" text-anchor="middle" class="trend-val">${fmtNum(v)}</text>`;
    /* Each bucket is one group -- band, both columns, hit target -- so the
       hovered or focused bucket lifts as a whole. */
    const hits = rows.map((p, i) => `<g class="hitg"><rect x="${(L + i * band).toFixed(1)}" y="${T}" width="${band.toFixed(1)}" height="${(H - T - B).toFixed(1)}" class="hit-band"/>
      ${col(i, inflow[i], 1, 'col-in', 'var(--chart-in)')}${col(i, outflow[i], -1, 'col-out', 'var(--chart-out)')}
      <rect x="${(L + i * band).toFixed(1)}" y="${T}" width="${band.toFixed(1)}" height="${(H - T - B).toFixed(1)}" class="hit" tabindex="${i === rows.length - 1 ? 0 : -1}" role="img"
        aria-label="${esc(fmtShortDate(p.from))}: detected ${fmtNum(inflow[i])}, remediated ${fmtNum(outflow[i])}"
        data-tip="${fmtNum(inflow[i])} detected · ${fmtNum(outflow[i])} remediated&#10;${esc(fmtDay(p.from))} – ${esc(fmtDay(p.to))} · net ${inflow[i] - outflow[i] > 0 ? '+' : ''}${fmtNum(inflow[i] - outflow[i])}"/></g>`).join('');
    const lab = i => `<text x="${cx(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" class="axis-t">${esc(fmtShortDate(rows[i].from))}</text>`;
    const xl = xLabelIdx(rows.length, W - L - R).map(lab).join('');
    return `<svg class="trend flowc" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="group" aria-label="Detected ${fmtNum(totalIn)} and remediated ${fmtNum(totalOut)} findings over the window, net ${net > 0 ? '+' : ''}${fmtNum(net)}. Arrow keys step through the buckets.">
      ${grid}${hits}${peak(peakIn, maxIn, 1)}${peak(peakOut, maxOut, -1)}${xl}</svg>`;
  };
  const notes = [net > 0 ? 'The backlog grew in this window: more risk arrived than left.' : net < 0 ? 'The backlog shrank in this window.' : 'The backlog held level.'];
  if (!totalOut) notes.push('Nothing remediated in this window.');
  if (!totalIn) notes.push('Nothing new detected in this window.');
  return `<div class="legend">
      <span><i class="sw sw-in"></i>Detected <b>${fmtNum(totalIn)}</b></span>
      <span><i class="sw sw-out"></i>Remediated <b>${fmtNum(totalOut)}</b></span>
      <span class="legend-net ${net > 0 ? 'neg' : 'pos'}">Net ${net > 0 ? '+' : ''}${fmtNum(net)}</span>
    </div>
    ${chartHost(draw)}
    <p class="chart-note">${notes.map(x => `<span>${x}</span>`).join(' ')}${totalIn && totalOut ? ' <span>Detected rises above the zero line, remediated falls below it.</span>' : ''}</p>
    ${chartData(['From', 'To', 'Detected', 'Remediated', 'Net'], rows.map((p, i) => [fmtDay(p.from), fmtDay(p.to), fmtNum(inflow[i]), fmtNum(outflow[i]), (inflow[i] - outflow[i] > 0 ? '+' : '') + fmtNum(inflow[i] - outflow[i])]))}`;
}

/* A ranked list is still a chart: the bar is the comparison, the row is the
   record. Nominal categories get ONE hue — darker-where-bigger would encode
   length twice and say nothing new. */
function rankedBars(rows, opts) {
  const o = opts || {};
  const items = (rows || []).slice(0, o.limit || 8);
  if (!items.length) return `<p class="muted small">${o.empty || 'Nothing to rank yet.'}</p>`;
  const max = Math.max(1, ...items.map(r => Number(o.value(r)) || 0));
  return `<div class="ranked">${items.map(r => {
    const n = Number(o.value(r)) || 0;
    const label = o.label(r), shown = o.display ? o.display(r) : fmtNum(n);
    // The tip repeats the row as text: value first, then the name and its
    // context line. `label` is already escaped markup; only tags are dropped.
    const said = label.split('<span class="ranked-sub">').map(t => t.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim()).filter(Boolean).join('&#10;');
    return `<div class="ranked-row" title="${shown}&#10;${said}">
      <span class="ranked-label">${label}</span>
      <span class="bar-track"><span class="bar-fill" style="width:${n / max * 100}%;background:${o.colour ? o.colour(r) : 'var(--series-1)'}"></span></span>
      <span class="num">${shown}</span>
    </div>`;
  }).join('')}</div>`;
}
/* Semantic colour is a claim that something is wrong. A zero is not wrong, so
   a count of zero stays neutral no matter which tone the card asks for. */
function tone(cls, value) { return Number(value) > 0 ? cls : ''; }

/* The risk *score* is continuous (0-100, NOT a CVSS 0-10); the ramp is ordinal.
   These cuts mirror LEVEL_BANDS in backend/veyrs/engines/risk.py — if that tuple
   moves, this moves with it, or a bar will be coloured a level the backend does
   not agree with. */
function riskBand(score) {
  const n = Number(score);
  if (!isFinite(n)) return 'informational';
  if (n >= 90) return 'critical';
  if (n >= 70) return 'high';
  if (n >= 40) return 'medium';
  if (n >= 10) return 'low';
  return 'informational';
}

/* Severity MARKS (bars, arcs, swatches, dots) wear --sev-*; severity TEXT
   wears --veyrs-* (0.45.0). One token used to do both jobs: the light values
   were darkened until pill text held 4.5:1, and the same olive and brown then
   filled every chart -- medium vs high failed the colour-blind check at
   ΔE 1.5. The --sev-* steps pass the dataviz validator in both themes; text
   that needs a severity hue goes through sevInk(). */
const sevColour = k => ({
  critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)',
  low: 'var(--sev-low)', informational: 'var(--sev-info)',
}[String(k).toLowerCase()] || 'var(--veyrs-neutral)');
const sevInk = k => ({
  critical: 'var(--veyrs-critical)', high: 'var(--veyrs-high)', medium: 'var(--veyrs-medium)',
  low: 'var(--veyrs-low)', informational: 'var(--veyrs-informational)',
}[String(k).toLowerCase()] || 'var(--text-secondary)');
/* A ratio against its target as a status mark: good at or over target,
   warning within 20 points under it, critical below that. */
const bandMark = (ratio, target) => ratio >= target ? 'var(--veyrs-remediated)' : ratio >= target - 0.2 ? 'var(--sev-medium)' : 'var(--sev-critical)';
/* The fallback was `--primary`, so a CVSS score of 0.0 ("None") was painted in
   VEYRS blue -- the identity colour standing in for a severity (DESIGN_SYSTEM
   §12 item 3). Anything outside the five severities is neutral. */

/* The single-bucket case of the risk trend: one scored bucket is a number,
   not a line. (Its only caller, trendChart, draws every longer series itself;
   the SVG half that used to live here could never run -- removed in 0.45.0.) */
function sparkline(points) {
  const rows = points || [];
  const known = rows.map(p => p.average_risk).filter(v => v !== null && v !== undefined).map(Number);
  if (!known.length) return `<p class="muted small">No scored findings in this window — nothing to trend.</p>`;
  return `<div class="single-point"><span class="value">${fmtScore(known[known.length - 1])}</span>
      <span class="hint">${esc(tr(known.length === 1 ? 'Average VEYRS risk — one scored bucket in this window.' : 'Average VEYRS risk — {n} scored buckets in this window.', { n: fmtNum(known.length) }))}</span></div>
      <p class="small muted">A line through a single point is not a trend. This fills in as risk history accumulates.</p>`;
}

let assistSource = {};   /* see the bulletin assistant, further down */

/* ══ Router ════════════════════════════════════════════════════════════ */

/* The nav is split along ONE axis: what you do every day, and what you set up
   once. That split is the answer to two complaints that sounded like different
   problems -- "Workflows is too complicated" and "Governance is absurdly
   complicated" -- and were the same one. Both screens are platform
   configuration, and both sat next to the queues an analyst lives in, so every
   operator was asked to understand the whole data model before triaging their
   first finding.

   What moved, and why it is worth the disruption:
   * `Governance` is gone as a group. It held four unrelated things: Compliance
     and Reports are OUTPUTS (they belong with reporting), Integrations and
     Administration are SETUP. A group whose members share only "senior people
     care about this" is a group nobody can navigate.
   * `Vulnerability Scanner` moves to Configure. Phase 33 deliberately put it
     FIRST under Risk, reasoning that a reader who cannot find what produced
     the findings assumes nothing did -- a real concern, and the reason the
     Findings page now carries a "Where do these come from?" line pointing at
     it. The page itself is a settings page; keeping it in the daily lane to
     serve as documentation was solving a documentation problem with a menu.
   * `SLA & Policies`, `Workflows` and the two new automation screens are all
     Configure. They are read constantly and written rarely.

   Nothing was renamed for the sake of it. `Documents` became `Documents &
   Advisories` because "Documents" next to "Knowledge Base" reads as "files"
   and gave no clue that this is where a vendor advisory goes. */
const NAV = [
  { group: 'Overview', key: 'overview', ico: 'dashboard', items: [
    /* 0.44.0 (owner request): Dashboards first, and the console opens on them. */
    /* `open: true` (0.44.1, owner request): its sub-entries are always shown,
       on every page; no caret, nothing to collapse. */
    { path: 'dashboard', label: 'Dashboards', ico: 'dashboard', perm: 'report:read', open: true, children: [
      { path: 'dashboard', label: 'Executive', q: { tab: 'executive' }, def: true },
      { path: 'dashboard', label: 'Technical', q: { tab: 'technical' } },
      { path: 'dashboard', label: 'SLA',       q: { tab: 'sla' } },
    ] },
    { path: 'search',        label: 'Search',        ico: 'search', hidden: true },
    { path: 'notifications', label: 'Notifications', ico: 'bell', hidden: true },
  ] },

  /* ── Work: the two queues, and the CVE rollup that groups one of them ── */
  { group: 'Work', key: 'work', ico: 'findings', items: [
    { path: 'findings', label: 'Findings', ico: 'findings', perm: 'finding:read', children: [
      { path: 'findings', label: 'All findings' },
      { path: 'findings', label: 'Critical',        q: { severity: 'critical' } },
      { path: 'findings', label: 'New / untriaged', q: { state: 'new' } },
      { path: 'findings', label: "My teams' queue", q: { queue: 'my_teams' } },
      { path: 'findings', label: 'No owner at all', q: { queue: 'unowned' } },
    ] },
    { path: 'changes', label: 'Recent changes', ico: 'changes', perm: 'finding:read' },
    /* Exactly one of these two is ever in the menu. `mode` is matched against
       `ticketingMode` in the nav filter above -- the same mechanism `scan`
       already used, rather than a second one. */
    { path: 'tickets', label: 'Tickets', ico: 'tickets', perm: 'ticket:read', mode: 'internal', children: [
      { path: 'tickets', label: 'All tickets' },
      { path: 'tickets', label: 'Remediation', q: { ticket_type: 'remediation' } },
      { path: 'tickets', label: 'Changes',     q: { ticket_type: 'change' } },
      { path: 'tickets', label: 'Incidents',   q: { ticket_type: 'incident' } },
    ] },
    { path: 'issues', label: 'Issues', ico: 'issues', perm: 'ticket:read', mode: 'external', children: [
      { path: 'issues', label: 'All issues' },
      { path: 'issues', label: 'Critical',  q: { severity: 'critical' } },
      { path: 'issues', label: 'High',      q: { severity: 'high' } },
      { path: 'issues', label: 'Unlinked',  q: { is_active: 'false' } },
    ] },
    { path: 'vulnerabilities', label: 'Vulnerabilities', ico: 'vulns', perm: 'vulnerability:read', children: [
      { path: 'vulnerabilities', label: 'All vulnerabilities' },
      { path: 'vulnerabilities', label: 'Critical', q: { severity: 'critical' } },
      { path: 'vulnerabilities', label: 'High',     q: { severity: 'high' } },
    ] },
    /* `reg: true` -- out of the menu entirely while this tenant does not keep a
       register, through the same filter `scan` and `mode` already use rather
       than a third mechanism. The entries stay readable by URL and by API on
       purpose: they are evidence, and hiding them to tidy a menu would destroy
       the reason somebody wrote them down. */
    { path: 'risks', label: 'Risk Register', ico: 'risks', perm: 'riskregister:read', reg: true, module: 'risk_register', children: [
      { path: 'risks', label: 'All risks' },
      { path: 'risks', label: 'Open only',          q: { open_only: 'true' } },
      { path: 'risks', label: 'Nobody accountable', q: { unassigned: 'true' } },
      { path: 'risks', label: 'Review overdue',     q: { review_overdue: 'true' } },
      { path: 'risks', label: 'Mine',               q: { mine: 'true' } },
    ] },
  ] },

  /* Assets is its own top-level menu, not an entry under Work. The inventory
     is not a sub-topic of the vulnerability list: it is the denominator every
     other number on this console is computed against. */
  { group: 'Estate', key: 'assets', ico: 'assets', items: [
    { path: 'assets', label: 'Inventory', ico: 'assets', perm: 'asset:read', children: [
      { path: 'assets', label: 'All assets' },
      { path: 'assets', label: 'Internet-exposed',  q: { exposure: 'internet' } },
      /* Negation gets its OWN entry rather than four positive ones. Listing
         staging/test/development/dr by hand would stop covering the estate the
         day a sixth environment is added -- and nobody would notice, because
         the list would still return rows. */
      { path: 'assets', label: 'Not internet-facing', q: { exclude_exposure: 'internet' } },
      { path: 'assets', label: 'Business-critical', q: { criticality: 'critical' } },
      { path: 'assets', label: 'Production',        q: { environment: 'production' } },
      { path: 'assets', label: 'Non-production',    q: { exclude_environment: 'production' } },
      { path: 'assets', label: 'No owning team',    q: { unowned: 'true' } },
    ] },
  ] },

  { group: 'Intelligence', key: 'intelligence', ico: 'intel', items: [
    { path: 'intel', label: 'Threat Intel', ico: 'intel', perm: 'cve:read', children: [
      { path: 'intel', label: 'CVE',       q: { tab: 'cve' }, def: true },
      { path: 'intel', label: 'CISA KEV',  q: { tab: 'kev' } },
      { path: 'intel', label: 'News',      q: { tab: 'news' } },
    ] },
    { path: 'documents', label: 'Documents & Advisories', ico: 'documents', perm: 'document:read', module: 'knowledge' },
    /* 0.63.0: advisories typed or pasted by hand, with their own affected versions. */
    { path: 'advisories', label: 'Vendor advisories', ico: 'documents', perm: 'vulnerability:read' },
    /* 0.43.0 (owner request): opened from the top bar, beside the search
       (#kb-btn), not from this menu. `hidden` keeps the route and its crumb. */
    { path: 'knowledge', label: 'Knowledge Base', ico: 'knowledge', perm: 'knowledge:read', hidden: true, module: 'knowledge' },
    /* The calculator had a group of its own ("Tools"): a heading over a single
       entry is a menu level that carries no information. It scores the CVEs
       listed directly above it, so it lives with them. */
    { path: 'cvss', label: 'CVSS Calculator', ico: 'cvss' },
    { path: 'ai',        label: 'AI Assistant',   ico: 'ai', perm: 'ai:read', module: 'ai', children: [
      { path: 'ai', label: 'Ask',                     q: { tab: 'ask' }, def: true },
      { path: 'ai', label: 'Natural-language search', q: { tab: 'search' } },
    ] },
  ] },

  /* Outputs. What you hand to somebody who was not in the room. */
  { group: 'Reporting', key: 'reporting', ico: 'reports', items: [
    { path: 'reports',    label: 'Reports',    ico: 'reports', perm: 'report:read', module: 'reports' },
    { path: 'compliance', label: 'Compliance', ico: 'compliance', perm: 'compliance:read', module: 'compliance' },
    { path: 'audit',      label: 'Audit Log',  ico: 'audit', perm: 'audit:read' },
    /* 0.68.0 (owner request): every change runs as a job; this lists them and stops them. */
    { path: 'jobs',       label: 'Jobs',       ico: 'jobs' },
  ] },

  /* ── Configure: set up once, read often, change rarely ──────────────── */
  /* pin: 'bottom' (0.38.2, owner request): rendered in #nav-pinned, its own
     block at the foot of the sidebar right above the account bar (0.38.3).
     0.39.0 (owner request): the sidebar shows Configure as ONE entry; these
     pages and their sub-views are listed inside the Configure page itself
     (configureFrame), like a settings screen, not as a tree in the menu. */
  { group: 'Settings', key: 'settings', ico: 'admin', pin: 'bottom', items: [
    /* Two related but genuinely different pages, and they cross-link:
       this one is the runner, its queue and its jobs; Administration ->
       Scanning is the single switch that decides whether VEYRS is allowed to
       probe anything at all. Collapsing them would put an estate-wide policy
       toggle in the middle of an operational queue. */
    /* `scan: true` -- out of the menu entirely while this tenant is
       ingest-only. Two neighbours are deliberately NOT flagged, and that
       distinction is the whole design:
         * `Administration -> Scanning` is the SWITCH. Hiding it together with
           what it controls is a one-way door: whoever turned scanning off
           would have no menu path left to turn it back on.
         * `Data sources` is INGESTION, which is what the mode IS. An
           ingest-only deployment without an import screen cannot receive a
           finding at all -- the menu would be consistent and the product dead.
       The ROUTE stays registered either way. A bookmark or a runbook link must
       not land on "No view is registered", and the page already carries the
       banner naming the mode and linking to the switch. */
    /* `sec:` (0.43.0) is the Settings menu group a page belongs to. Every
       page and every Administration tab is in exactly one of the groups in
       CONFIGURE_SECTION, in that order -- the frame and the hub read it. */
    { path: 'scanner', label: 'Vulnerability scanner', ico: 'scanner', perm: 'agent:read', sec: 'Data intake', module: 'agents', scan: true },
    { path: 'integrations', label: 'Data sources', ico: 'integrations', perm: 'importer:read', sec: 'Data intake', children: [
      { path: 'integrations', label: 'Scanner import',    q: { tab: 'import' }, def: true },
      { path: 'integrations', label: 'Scanner connectors', q: { tab: 'scanners' } },
      { path: 'integrations', label: 'Import runs',       q: { tab: 'runs' } },
      { path: 'integrations', label: 'ITSM connectors',   q: { tab: 'connectors' } },
      { path: 'integrations', label: 'Documentation',     q: { tab: 'docs' } },
    ] },
    /* 0.43.0 (owner request): the feed settings were tabs of Threat Intel and
       the AI settings tabs of the AI Assistant, next to the screens people
       READ. Configuration lives here; those pages keep what they show. */
    { path: 'feeds', label: 'Threat intel feeds', ico: 'intel', perm: 'cve:read', sec: 'Intelligence & AI', children: [
      { path: 'feeds', label: 'Sources',   q: { tab: 'sources' }, def: true },
      { path: 'feeds', label: 'Feed runs', q: { tab: 'runs' } },
      { path: 'feeds', label: 'Schedule',  q: { tab: 'schedule' } },
    ] },
    { path: 'aiconfig', label: 'AI providers & policy', ico: 'ai', perm: 'ai:read', sec: 'Intelligence & AI', module: 'ai', children: [
      { path: 'aiconfig', label: 'Providers', q: { tab: 'providers' }, def: true },
      { path: 'aiconfig', label: 'Policy',    q: { tab: 'policy' } },
      { path: 'aiconfig', label: 'AI audit',  q: { tab: 'audit' } },
    ] },
    { path: 'policies', label: 'SLA & Policies', ico: 'policies', perm: 'sla:read', sec: 'Policies & automation', children: [
      { path: 'policies', label: 'SLA policies',     q: { tab: 'sla' }, def: true },
      { path: 'policies', label: 'Escalation',       q: { tab: 'escalation' } },
      { path: 'policies', label: 'Assignment rules', q: { tab: 'assignment' } },
      { path: 'policies', label: 'Risk profiles',    q: { tab: 'risk' } },
      { path: 'policies', label: 'SLA events',       q: { tab: 'events' } },
      { path: 'policies', label: 'Upgrade paths',    q: { tab: 'upgrade' } },
    ] },
    { path: 'automation', label: 'Automation', ico: 'automation', perm: 'workflow:read', sec: 'Policies & automation', children: [
      { path: 'automation', label: 'Automatic tickets', q: { tab: 'tickets' }, def: true },
      { path: 'automation', label: 'Workflows',         q: { tab: 'workflows' } },
      { path: 'automation', label: 'Workflow runs',     q: { tab: 'runs' } },
    ] },
    /* `flat: true` (0.42.0, owner request): Administration is not ONE page
       in the Settings menu with twenty sub-items hanging off it -- that read
       as a text tree, unlike every other entry. Its three sections (`sec:`)
       are menu groups of their own and every tab is a first-class row with
       its own icon; the page head names the tab, not "Administration". */
    { path: 'admin', label: 'Administration', ico: 'admin', perm: 'user:read', flat: true, children: [
      { path: 'admin', label: 'Users',        q: { tab: 'users' }, def: true, sec: 'Access', ico: 'users' },
      { path: 'admin', label: 'Teams',        q: { tab: 'teams' }, ico: 'teams' },
      { path: 'admin', label: 'Roles',        q: { tab: 'roles' }, ico: 'roles' },
      { path: 'admin', label: 'Departments',  q: { tab: 'departments' }, ico: 'departments' },
      { path: 'admin', label: 'API keys',     q: { tab: 'apikeys' }, ico: 'apikeys' },
      { path: 'admin', label: 'Password policy', q: { tab: 'passwords' }, ico: 'secrets' },
      /* Deliberately NOT flagged `scan: true`. The scanning-mode filter hides
         what the mode switched off; this is how people sign in, and it is on
         in an ingest-only deployment exactly as it is in a scanning one. */
      { path: 'admin', label: 'Directory',    q: { tab: 'directory' }, ico: 'directory' },
      { path: 'admin', label: 'RADIUS',       q: { tab: 'radius' }, ico: 'radius' },
      { path: 'admin', label: 'Single sign-on', q: { tab: 'sso' }, ico: 'sso' },
      { path: 'admin', label: 'Ticketing',    q: { tab: 'ticketing' }, sec: 'Data intake', ico: 'tickets' },
      /* Also NOT flagged `scan: true`. Reading somebody else's inventory is
         what an ingest-only deployment DOES: hiding it alongside the scanner
         would leave that deployment with no way to receive an asset at all. */
      { path: 'admin', label: 'Asset sources', q: { tab: 'sources' }, ico: 'sources', module: 'cmdb' },
      { path: 'admin', label: 'Import teams',  q: { tab: 'teamimport' }, ico: 'teamimport' },
      { path: 'admin', label: 'Scanning',     q: { tab: 'scanning' }, ico: 'toggle' },
      /* The page had this tab and the menu did not: the register switch was
         reachable only by knowing the URL. */
      { path: 'admin', label: 'Risk register', q: { tab: 'riskregister' }, sec: 'Policies & automation', ico: 'risks', module: 'risk_register' },
      { path: 'admin', label: 'Organization', q: { tab: 'org' }, sec: 'Platform', ico: 'org' },
      { path: 'admin', label: 'Secret storage', q: { tab: 'secrets' }, ico: 'secrets' },
      { path: 'admin', label: 'Installed software', q: { tab: 'software' }, ico: 'software' },
      { path: 'admin', label: 'Network access', q: { tab: 'network' }, ico: 'network' },
      { path: 'admin', label: 'Outbound proxy', q: { tab: 'proxy' }, ico: 'proxy' },
      { path: 'admin', label: 'Trust store', q: { tab: 'truststore' }, ico: 'truststore' },
      { path: 'admin', label: 'Web certificate', q: { tab: 'webcert' }, ico: 'webcert' },
      { path: 'admin', label: 'Software update', q: { tab: 'updates' }, ico: 'updates' },
      /* 0.46: optional modules (veyrs.modules) and the health of their jobs.
         Installation-wide, platform administrators only (the API says so). */
      { path: 'admin', label: 'Modules', q: { tab: 'modules' }, ico: 'modules' },
      { path: 'admin', label: 'Module jobs', q: { tab: 'jobs' }, ico: 'jobs' },
      /* 0.50: what runs on every app node against what its role should run,
         plus the database, jobs, feeds, queue, agents and AI. Deterministic. */
      { path: 'admin', label: 'Diagnostics', q: { tab: 'diagnostics' }, ico: 'diagnostics' },
    ] },
  ] },
];

/* ── Icons ───────────────────────────────────────────────────────────────
   One drawn set, 24-unit grid, 1.75 stroke, round joins, currentColor. The
   menu used to mix Unicode glyphs from five blocks and an emoji, which render
   at different sizes and weights in every font -- and differently again on
   each operating system. Drawn here, not fetched: the console loads nothing
   from outside its own origin (tests/test_phase53_system_inventory.py). */
const ICONS = {
  dashboard: '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  bell: '<path d="M6 16v-5a6 6 0 0 1 12 0v5l2 2H4z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
  findings: '<path d="M12 3.5 2.5 20h19z"/><path d="M12 10v4.5"/><path d="M12 17.2v.1"/>',
  changes: '<path d="M3.5 12a8.5 8.5 0 1 0 2.6-6.1L3.5 8.5"/><path d="M3.5 3.5v5h5"/><path d="M12 7.5V12l3 2"/>',
  tickets: '<path d="M4 6h16v4a2 2 0 0 0 0 4v4H4v-4a2 2 0 0 0 0-4z"/><path d="M14.5 6v2.5M14.5 11v2M14.5 15.5V18"/>',
  issues: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
  vulns: '<rect x="7.5" y="7" width="9" height="13" rx="4.5"/><path d="M12 11v9M9.5 4.5 10.5 7M14.5 4.5 13.5 7M3.5 13h4M16.5 13h4M4.5 8.5l3 1.5M19.5 8.5l-3 1.5M4.5 18.5l3-1.5M19.5 18.5l-3-1.5"/>',
  risks: '<path d="M5 21V4"/><path d="M5 4h12l-2.5 4.5L17 13H5"/>',
  assets: '<rect x="3" y="4" width="18" height="7" rx="1"/><rect x="3" y="13" width="18" height="7" rx="1"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>',
  intel: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12l6.4-6.4"/>',
  documents: '<path d="M14 3H6v18h12V7z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>',
  knowledge: '<path d="M5 5.5A2.5 2.5 0 0 1 7.5 3H19v14H7.5A2.5 2.5 0 0 0 5 19.5z"/><path d="M5 19.5A2.5 2.5 0 0 0 7.5 22H19v-5"/><path d="M9 7.5h6M9 11h4"/>',
  ai: '<path d="M11 3.5l1.8 5.2 5.2 1.8-5.2 1.8L11 17.5l-1.8-5.2L4 10.5l5.2-1.8z"/><path d="M18.5 15l.7 2 2 .7-2 .7-.7 2-.7-2-2-.7 2-.7z"/>',
  reports: '<rect x="4" y="3" width="16" height="18" rx="1"/><path d="M8 17v-3M12 17V9M16 17v-5"/>',
  compliance: '<path d="M12 3 4.5 6v6c0 4.6 3.2 7.8 7.5 9 4.3-1.2 7.5-4.4 7.5-9V6z"/><path d="m8.8 12 2.3 2.3 4.2-4.6"/>',
  audit: '<rect x="5" y="4" width="14" height="17" rx="1"/><path d="M9 4V2.8h6V4M9 10h6M9 14h6M9 18h3.5"/>',
  cvss: '<rect x="5" y="3" width="14" height="18" rx="1"/><path d="M8.5 7h7M8.5 11.5h.01M12 11.5h.01M15.5 11.5h.01M8.5 15h.01M12 15h.01M15.5 15h.01M8.5 18h.01M12 18h3.5"/>',
  scanner: '<path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3"/><path d="M4 12h16"/>',
  integrations: '<path d="M3 7.5h12.5M12 4l3.5 3.5L12 11"/><path d="M21 16.5H8.5M12 13l-3.5 3.5L12 20"/>',
  policies: '<circle cx="12" cy="13.5" r="7.5"/><path d="M12 9.5v4l2.5 2M9.5 2.5h5"/>',
  automation: '<rect x="3" y="3" width="6.5" height="6.5" rx="1"/><rect x="14.5" y="14.5" width="6.5" height="6.5" rx="1"/><path d="M6.25 9.5v2.5a3 3 0 0 0 3 3h5.25"/>',
  admin: '<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>',
  /* Configure -> Access / Data intake / Platform (0.42.0). */
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.2a6.5 6.5 0 0 1 3.5 5.8"/>',
  teams: '<circle cx="12" cy="7.5" r="3"/><circle cx="5" cy="10" r="2.2"/><circle cx="19" cy="10" r="2.2"/><path d="M7 20a5 5 0 0 1 10 0M1.5 18.5a3.5 3.5 0 0 1 5-3.2M22.5 18.5a3.5 3.5 0 0 0-5-3.2"/>',
  roles: '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2.2"/><path d="M5.8 16a3.4 3.4 0 0 1 6.4 0M14.5 10h4M14.5 13.5h3"/>',
  departments: '<path d="M4 21V5a1 1 0 0 1 1-1h9a1 1 0 0 1 1 1v16"/><path d="M15 9h4a1 1 0 0 1 1 1v11M2.5 21h19M7.5 8h4M7.5 12h4M7.5 16h4"/>',
  apikeys: '<circle cx="8" cy="15" r="4.5"/><path d="m11.2 11.8 8.8-8.8M16.5 6.5 19 9M14 9l2 2"/>',
  directory: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="2.5" y="16" width="6" height="5" rx="1"/><rect x="15.5" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M5.5 16v-2a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v2"/>',
  radius: '<circle cx="12" cy="12" r="1.8"/><path d="M8.2 15.8a5.4 5.4 0 0 1 0-7.6M15.8 8.2a5.4 5.4 0 0 1 0 7.6M5.3 18.7a9.5 9.5 0 0 1 0-13.4M18.7 5.3a9.5 9.5 0 0 1 0 13.4"/>',
  sso: '<path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4"/><path d="M3 12h11M10 8l4 4-4 4"/>',
  sources: '<ellipse cx="12" cy="5.5" rx="7.5" ry="2.5"/><path d="M4.5 5.5v13c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5v-13M4.5 12c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5"/>',
  teamimport: '<path d="M12 15V3.5M7.5 8 12 3.5 16.5 8"/><path d="M4 14v5a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-5"/>',
  toggle: '<rect x="2.5" y="7" width="19" height="10" rx="5"/><circle cx="16.5" cy="12" r="2.8"/>',
  modules: '<rect x="3" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.5"/><path d="M17.25 13.5v7.5M13.5 17.25H21"/>',
  jobs: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 2.5M9.5 2.5h5"/>',
  diagnostics: '<path d="M3 12h4l2.5-6 4 12 2.5-6H21"/>',
  secrets: '<rect x="4.5" y="10.5" width="15" height="10" rx="1.5"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5M12 14.5V17"/>',
  org: '<path d="M3 21h18M5 21V10l7-5 7 5v11"/><path d="M9.5 21v-5h5v5"/>',
  software: '<path d="M12 2.8 20.5 7.5v9L12 21.2 3.5 16.5v-9z"/><path d="M3.5 7.5 12 12l8.5-4.5M12 12v9.2"/>',
  proxy: '<circle cx="5" cy="12" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M7.5 12h4l5-5M11.5 12l5 5"/>',
  network: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  truststore: '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M7 8h10M7 11.5h5"/><circle cx="16" cy="15.5" r="2.5"/><path d="m14.6 17.6-.9 3.9 2.3-1.2 2.3 1.2-.9-3.9"/>',
  webcert: '<rect x="2.5" y="4" width="19" height="14" rx="1.5"/><path d="M2.5 8h19"/><rect x="9" y="12" width="6" height="4.5" rx=".8"/><path d="M10.5 12v-1.2a1.5 1.5 0 0 1 3 0V12"/>',
  updates: '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v8M8.5 12.5 12 16l3.5-3.5"/>',
};
const icon = name => `<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;

/* ── Sidebar state ─────────────────────────────────────────────────────
   0.50.4 (owner request, same rule as the Settings menu in 0.50.3): an
   accordion that follows the page. On every page only the group that holds
   the current link is open (its header lit), and inside it only the item
   that holds it shows its sub-pages. Opening another group, or another
   item's sub-pages, folds the others; clicking the open one folds it. Those
   clicks are TRANSIENT: the next navigation goes back to following the page,
   so the menu always shows where you are. Nothing is persisted any more;
   the 0.3x-0.44 keys are removed once. Items marked `open: true`
   (Dashboards) always show their sub-pages and have no caret. Only the
   icon rail is still remembered per browser (NAV_LS.rail). */
const NAV_LS = { rail: 'veyrs.nav.rail' };
try {
  ['veyrs.nav.open.groups', 'veyrs.nav.open.items', 'veyrs.nav.closed.groups']
    .forEach(k => localStorage.removeItem(k));
} catch { /* storage blocked */ }
/* `undefined` = follow the page; a key = that one is open; '' = all folded. */
const navPick = { at: null, group: undefined, item: undefined };
function navFollow(active) {
  if (navPick.at === active) return;
  navPick.at = active;
  navPick.group = undefined;
  navPick.item = undefined;
}
let navCtx = { name: 'dashboard', params: new URLSearchParams() };

/* The group that holds a route, resolved the way renderNav lights it: by its
   items, never by its own key. Pinned groups (Settings) are not in the menu. */
const navGroupOf = name => (NAV.find(g => !g.pin && g.items.some(i => i.path === name)) || {}).key;

const navChildHref = c => '#/' + c.path + (c.q ? '?' + new URLSearchParams(c.q).toString() : '');

/* A `flat` item's children split at every `sec:` label: [{ sec, kids }].
   One reader for the Settings menu, its hub and the breadcrumb. */
function navSections(item) {
  const out = [];
  (item.children || []).filter(navShown).forEach(c => {
    if (c.sec || !out.length) out.push({ sec: c.sec || item.label, kids: [] });
    out[out.length - 1].kids.push(c);
  });
  return out;
}

/* A sub-item without `q` is the "All …" entry. It is active only while none
   of its siblings' filters are applied, so "All assets" and "Internet-exposed"
   are never lit at once -- two highlighted rows would claim the list is both
   filtered and complete. */
function navChildActive(c, name, params, siblingKeys) {
  if (c.path !== name) return false;
  const q = c.q || {};
  const keys = Object.keys(q);
  if (!keys.length) return !siblingKeys.some(k => params.get(k));
  return keys.every(k => {
    const cur = params.get(k);
    return cur === null ? !!c.def : cur === q[k];
  });
}

/* One filter for every list built from NAV (sidebar and Configure frame), so
   a page the tenant switched off never shows up in one and not the other. */
const navShown = i => !i.hidden && !(i.scan && !activeScanning)
  && !(i.module && !moduleOn(i.module))
  && !(i.reg && !riskRegisterOn)
  && !(i.mode && i.mode !== ticketingMode);

function renderNav(active, params) {
  const p = params || new URLSearchParams();
  navFollow(active);
  /* The pinned group is one link to its own page (0.39.0). Lit on the hub
     and on every page it holds, which is what the gold marker means. */
  const navSolo = g => {
    const on = active === g.key || g.items.some(i => i.path === active);
    return `<div class="nav-sec"><a href="#/${esc(g.key)}" class="nav-solo${on ? ' active' : ''}" title="${esc(g.group)}"${on ? ' aria-current="page"' : ''}>`
      + `<span class="ico">${icon(g.ico)}</span><span class="nav-label">${esc(g.group)}</span></a></div>`;
  };
  const navSec = g => {
    const holdsActive = g.items.some(i => i.path === active);
    const open = navPick.group === undefined ? holdsActive : navPick.group === g.key;
    const items = g.items.filter(navShown).map(i => {
      const isActive = active === i.path;
      const kids = i.children || [];
      const siblingKeys = [...new Set(kids.flatMap(c => Object.keys(c.q || {})))];
      const subOpen = kids.length > 0 && (!!i.open || (navPick.item === undefined ? isActive : navPick.item === i.path));
      /* 0.45.0: the sub-item toggle is a real button BESIDE the link, not a
         role=button span inside it (nested interactive, unreachable by Tab).
         Carets are drawn by CSS and hidden from the accessibility tree, so the
         link reads "Findings", not "Findings▸". */
      const subId = 'nav-sub-' + String(i.path).replace(/[^\w-]/g, '-');
      const caret = kids.length && !i.open
        ? `<button type="button" class="nav-toggle" data-item="${esc(i.path)}" aria-expanded="${subOpen}" aria-controls="${subId}"
             aria-label="${esc(i.label)} sub-pages" title="${subOpen ? 'Hide' : 'Show'} ${esc(i.label)} sub-pages"><span class="nav-caret" data-open="${subOpen}" aria-hidden="true"></span></button>`
        : '';
      const sub = kids.length
        ? `<div class="nav-sub" id="${subId}"${subOpen ? '' : ' hidden'}>${kids.map(c => {
            const on = navChildActive(c, active, p, siblingKeys);
            return (c.sec ? `<span class="nav-subhead">${esc(c.sec)}</span>` : '')
              + `<a href="${navChildHref(c)}" class="nav-subitem${on ? ' active' : ''}"${on ? ' aria-current="page"' : ''}>${esc(c.label)}</a>`;
          }).join('')}</div>`
        : '';
      // The item is the current page only when no sub-item is: one aria-current per nav.
      const here = isActive && !(sub && sub.includes('aria-current'));
      return `<div class="nav-item${caret ? ' has-toggle' : ''}">
        <a href="#/${i.path}" class="${isActive ? 'active' : ''}" title="${esc(i.label)}"${here ? ' aria-current="page"' : ''}><span class="ico">${icon(i.ico)}</span><span class="nav-label">${esc(i.label)}</span></a>
        ${caret}${sub}</div>`;
    }).join('');
    return `<div class="nav-sec">
      <button type="button" class="nav-group${holdsActive ? ' here' : ''}" data-group="${esc(g.key)}" aria-expanded="${open}" aria-controls="nav-grp-${esc(g.key)}" title="${esc(g.group)}">
        <span class="ico">${icon(g.ico)}</span><span class="nav-group-label">${esc(g.group)}</span><span class="nav-caret" data-open="${open}" aria-hidden="true"></span>
      </button>
      <div class="nav-items" id="nav-grp-${esc(g.key)}"${open ? '' : ' hidden'}>${items}</div>
    </div>`;
  };
  $('#nav').innerHTML = NAV.filter(g => !g.pin).map(navSec).join('');
  const kbBtn = $('#kb-btn');
  if (kbBtn) {
    kbBtn.classList.toggle('active', active === 'knowledge');
    if (active === 'knowledge') kbBtn.setAttribute('aria-current', 'page'); else kbBtn.removeAttribute('aria-current');
  }
  const pinned = $('#nav-pinned');
  if (pinned) pinned.innerHTML = NAV.filter(g => g.pin === 'bottom').map(navSolo).join('');
  /* Administration alone has 18 sub-entries: its Platform block opens below
     the fold of a 900 px window, so the highlighted page was off-screen and
     the menu looked as if nothing were selected. Scroll the NAV (never the
     page) just enough to bring it into view. */
  renderCrumbs(active, p);
  for (const nav of [$('#nav'), $('#nav-pinned')]) {
    const cur = nav && (nav.querySelector('a.nav-subitem.active') || nav.querySelector('a.active'));
    if (!cur) continue;
    const r = cur.getBoundingClientRect(), n = nav.getBoundingClientRect();
    if (r.bottom > n.bottom || r.top < n.top) nav.scrollTop += r.top - n.top - n.height / 3;
  }
  navOverflow();
}

/* 0.45.0: #nav is taller than the window on every page (UX#10) and nothing
   said so. A fade at the foot while there is more below; gone at the end. */
function navOverflow() {
  const nav = $('#nav');
  if (!nav) return;
  nav.classList.toggle('more-below', nav.scrollHeight - nav.scrollTop - nav.clientHeight > 4);
}

/* ── Breadcrumbs (0.37.0) ──────────────────────────────────────────────
   Group › Page › Sub-view, derived from NAV -- the same source the sidebar
   reads, so the two can never name a page differently. A detail view (a
   path with an id) adds the record's own title as the last crumb once the
   page has rendered it. */
function renderCrumbs(name, params, leaf) {
  const el = $('#crumbs');
  if (!el) return;
  let g = null, it = null;
  for (const grp of NAV) {
    const f = grp.items.find(i => i.path === name);
    if (f) { g = grp; it = f; break; }
  }
  const crumbs = [];
  if (g) crumbs.push({ text: g.group, href: g.pin ? '#/' + g.key : '' });
  const kids = (it && it.children) || [];
  const siblingKeys = [...new Set(kids.flatMap(c => Object.keys(c.q || {})))];
  const kid = kids.find(c => c.q && navChildActive(c, name, params || new URLSearchParams(), siblingKeys));
  // A flat item is not a page of its own in the menu: its section is.
  const sec = it && it.flat && kid ? navSections(it).find(s => s.kids.includes(kid)) : null;
  if (sec) crumbs.push({ text: sec.sec, href: navChildHref(sec.kids[0]) });
  else if (it) crumbs.push({ text: it.label, href: '#/' + it.path });
  if (kid) crumbs.push({ text: kid.label, href: navChildHref(kid) });
  if (leaf) crumbs.push({ text: leaf });
  if (!crumbs.length) crumbs.push({ text: titleCase(name) });
  el.innerHTML = crumbs.map((c, i) => {
    const last = i === crumbs.length - 1;
    return last ? `<span aria-current="page"${leaf ? ' data-no-i18n' : ''}>${esc(c.text)}</span>`
      : c.href ? `<a href="${esc(c.href)}">${esc(c.text)}</a>` : `<span>${esc(c.text)}</span>`;
  }).join('<span class="sep" aria-hidden="true">/</span>');
}

/* Runs after every view has rendered. Three things every page gets without
   any of the ~60 templates having to opt in: the tab title, the detail
   crumb, and a long page description folded to two lines behind "More". */
/* Tabs (the `.tabs` bars of dashboards, policies, admin ...) are buttons that
   change the route. Give them the tab pattern after every render instead of in
   each of the ~12 templates: tablist / tab / aria-selected, and a roving
   tabindex so Tab visits the bar once and the arrow keys move along it (Home
   and End jump). Enter and Space are the buttons' own activation. Link tab
   bars (`.tabs-inline`, Configure) are navigation, not tabs, and are left alone. */
/* 0.45.0 (a11y#22): a tab bar wider than its box scrolls sideways, and
   nothing showed it. The clipped end fades out while there is more to see
   (the start too, once scrolled), and the current tab is brought into view. */
function tabsOverflow(bar) {
  const over = bar.scrollWidth - bar.clientWidth > 2;
  bar.classList.toggle('more-end', over && bar.scrollLeft + bar.clientWidth < bar.scrollWidth - 2);
  bar.classList.toggle('more-start', over && bar.scrollLeft > 2);
}
function enhanceTabs(root) {
  $$('.tabs', root).forEach(bar => {
    if (!bar.dataset.ovf) {
      bar.dataset.ovf = '1';
      bar.addEventListener('scroll', () => tabsOverflow(bar), { passive: true });
    }
    const cur = bar.querySelector(':scope > .active');
    if (cur && bar.scrollWidth > bar.clientWidth) {
      const r = cur.getBoundingClientRect(), n = bar.getBoundingClientRect();
      if (r.right > n.right - 24 || r.left < n.left) bar.scrollLeft += r.left - n.left - 24;
    }
    tabsOverflow(bar);
  });
  $$('.tabs:not(.tabs-inline)', root).forEach(bar => {
    const tabs = [...bar.querySelectorAll(':scope > button')];
    if (!tabs.length || bar.getAttribute('role') === 'tablist') return;
    bar.setAttribute('role', 'tablist');
    const current = tabs.find(b => b.classList.contains('active')) || tabs[0];
    tabs.forEach(b => {
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-selected', String(b === current));
      b.tabIndex = b === current ? 0 : -1;
    });
  });
}
document.addEventListener('keydown', e => {
  const tab = e.target.closest && e.target.closest('.tabs > button[role="tab"]');
  if (!tab || !['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(e.key)) return;
  const tabs = [...tab.parentElement.querySelectorAll(':scope > button[role="tab"]')];
  let i = tabs.indexOf(tab);
  i = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1
    : (i + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
  e.preventDefault();
  tabs.forEach(b => { b.tabIndex = b === tabs[i] ? 0 : -1; });
  tabs[i].focus();
});

/* A list row that opens a record is a focusable row: Enter or Space opens it,
   exactly as a click does (TD-13). Only when the row itself has focus, so a
   link, button or checkbox inside the row keeps its own keys. */
document.addEventListener('keydown', e => {
  if ((e.key !== 'Enter' && e.key !== ' ') || !e.target.matches || !e.target.matches('tr.clickable')) return;
  e.preventDefault();
  e.target.click();
});

/* The skip link points at #view, but the address bar IS the router: following
   the fragment would navigate. Move focus instead. */
document.addEventListener('click', e => {
  if (!e.target.closest || !e.target.closest('#skip-link')) return;
  e.preventDefault();
  const v = $('#view');
  if (v) v.focus();
});

function enhancePage(view, name, params, parts) {
  enhanceTabs(view);
  const h1 = view.querySelector('.page-head h1');
  const title = h1 ? h1.textContent.replace(/\s+/g, ' ').trim() : '';
  document.title = (title ? title + ' · ' : '') + 'VEYRS Console';
  if (parts.length && title) renderCrumbs(name, params, title);
  /* 0.45.0 (UX#20): the fold covers the WHOLE description. It used to clip
     only the first paragraph, and a second one stayed visible under "More".
     Several paragraphs are wrapped in one .page-blurb that folds as a block. */
  const headText = view.querySelector('.page-head > div:first-child');
  const paras = headText ? [...headText.querySelectorAll(':scope > p')] : [];
  let p = paras[0] || null;
  if (paras.length > 1 && !headText.dataset.fold && paras.map(x => x.textContent).join(' ').trim().length > 180) {
    const wrap = document.createElement('div');
    wrap.className = 'page-blurb';
    paras[0].before(wrap);
    paras.forEach(x => wrap.appendChild(x));
    p = wrap;
  }
  if (p && headText && !headText.dataset.fold && p.textContent.trim().length > 180) {
    headText.dataset.fold = '1';
    p.dataset.fold = '1';
    p.id = p.id || 'page-blurb';
    p.classList.add('folded');
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'more-btn'; b.textContent = 'More';
    b.setAttribute('aria-expanded', 'false'); b.setAttribute('aria-controls', p.id);
    b.setAttribute('aria-label', 'Full page description');
    b.onclick = () => {
      const open = !p.classList.toggle('folded');
      b.textContent = open ? 'Less' : 'More';
      b.setAttribute('aria-expanded', String(open));
    };
    /* A link inside the folded text stays in the tab order; landing on it
       unfolds the paragraph, so focus never sits on a clipped line. */
    p.addEventListener('focusin', () => { if (p.classList.contains('folded')) b.click(); });
    p.after(b);
    // Folded by length, but only kept folded if the clamp actually clips.
    requestAnimationFrame(() => { if (p.scrollHeight <= p.clientHeight + 2) { p.classList.remove('folded'); b.remove(); } });
  }
}

/* One tooltip for every chart. Marks keep their `title` until first hover
   (so a mark is never without its text), then it moves to `data-tip` so the
   browser's own slow, unstyled tooltip does not show on top of this one.
   0.45.0: the value leads (first line, strong), the label follows; the
   donut and its legend are covered; and a focused bucket of a trend or flow
   chart shows the same tip as a hovered one, anchored to the bucket. */
(() => {
  const CHART = '.bars,.compo,.split,.hist,.flow,.ranked,.meter,.trend,.kpi-spark,.ring,.donut-wrap';
  let tip = null;
  const show = t => {
    if (!tip) {
      tip = document.createElement('div');
      tip.className = 'tip'; tip.setAttribute('role', 'tooltip');
      document.body.appendChild(tip);
    }
    if (t.hasAttribute('title')) { t.dataset.tip = t.getAttribute('title'); t.removeAttribute('title'); }
    const [head, ...rest] = String(t.dataset.tip || '').split('\n');
    const b = document.createElement('strong'); b.textContent = head;
    tip.replaceChildren(b);
    if (rest.length) { const s = document.createElement('span'); s.textContent = rest.join('\n'); tip.append(s); }
    tip.hidden = false;
  };
  const placeAt = (x, y, flipX, flipY) => {
    const r = tip.getBoundingClientRect();
    let left = x + 14, top = y + 16;
    if (left + r.width > innerWidth - 8) left = (flipX ?? x) - r.width - 14;
    if (top + r.height > innerHeight - 8) top = (flipY ?? y) - r.height - 12;
    tip.style.left = Math.max(8, left) + 'px'; tip.style.top = Math.max(8, top) + 'px';
  };
  const place = e => placeAt(e.clientX, e.clientY);
  const hide = () => { if (tip) tip.hidden = true; };
  document.addEventListener('mouseover', e => {
    const t = e.target.closest && e.target.closest('[title],[data-tip]');
    if (!t || !t.closest(CHART)) { hide(); return; }
    show(t); place(e);
  });
  document.addEventListener('mousemove', e => { if (tip && !tip.hidden && e.target.closest && e.target.closest('[data-tip]')) place(e); });
  document.addEventListener('focusin', e => {
    const t = e.target.closest && e.target.closest('[data-tip]');
    if (!t || !t.closest(CHART)) { hide(); return; }
    show(t);
    const r = t.getBoundingClientRect();
    placeAt(r.left + r.width / 2, r.top, r.left, r.top);
  });
  document.addEventListener('focusout', hide);
  document.addEventListener('keydown', e => { if (e.key === 'Escape') hide(); });
  document.documentElement.addEventListener('mouseleave', hide);
  document.addEventListener('scroll', hide, true);
})();

const routes = {};
function route(name, fn) { routes[name] = fn; }

/* ── Configure frame (0.39.0, owner request) ───────────────────────────
   Everything under Configure lives on its own page: a menu of its own on
   the left (pages, and the current page's sub-views), the page on the
   right. The sidebar carries a single Configure entry. Built from the NAV
   group, so the frame, the breadcrumbs and the routes cannot disagree.
   A page whose sub-views are all in this menu hides its own tab bar (and
   Administration its section switch): two menus for one choice is noise.
   test_console_configure_frame.py pins that every hidden tab is listed. */
const CONFIGURE_BLURB = {
  scanner: 'The scanning runner, its job queue and what it last found.',
  integrations: 'Scanner imports and connectors that bring findings in; ITSM connectors that mirror tickets out.',
  policies: 'Deadlines, escalation ladders, who owns new work and how risk is scored.',
  automation: 'Tickets opened automatically, workflows, and what each run did.',
  feeds: 'The intelligence sources (NVD, EPSS, KEV, CWE, RSS and CERT), how often they refresh, and every run.',
  aiconfig: 'Which models the AI Assistant may use, what data may reach them, and the record of every call.',
  admin: 'Who can sign in, where assets come from, and how this installation runs.',
};
/* The Configure menu groups, in menu order: [icon, what the group is for].
   Every `sec:` in the Configure NAV group is one of these keys. */
const CONFIGURE_SECTION = {
  'Data intake': ['sources', 'How findings, assets and tickets get in: scanning, imports, connectors and inventories.'],
  'Intelligence & AI': ['intel', 'The threat intelligence VEYRS reads, and the AI models that may answer questions about it.'],
  'Policies & automation': ['policies', 'Deadlines, escalation, ownership, risk scoring, what happens on its own, and the risk register.'],
  'Access': ['users', 'Who can sign in and what they may do: accounts, teams, roles, API keys, directory, RADIUS and single sign-on.'],
  'Platform': ['software', 'How this installation runs: organization, secrets, network access, certificates, software and updates.'],
};
/* Every row of the Settings menu, grouped: [{ sec, rows: [{ href, label,
   ico, item, child, blurb }] }] in CONFIGURE_SECTION order. A `flat` item
   (Administration) gives each of its tabs as a row of its own; any other page
   is one row. One reader for the frame and the hub, so they cannot disagree. */
function configureSections(items) {
  const by = new Map(Object.keys(CONFIGURE_SECTION).map(k => [k, []]));
  const put = (sec, row) => { if (!by.has(sec)) by.set(sec, []); by.get(sec).push(row); };
  items.forEach(i => {
    if (i.flat) {
      navSections(i).forEach(s => s.kids.forEach(c => put(s.sec, {
        href: navChildHref(c), label: c.label, ico: c.ico || i.ico, item: i, child: c,
        blurb: ADMIN_BLURB[(c.q || {}).tab] || '' })));
    } else {
      put(i.sec || 'Other', { href: '#/' + i.path, label: i.label, ico: i.ico, item: i, child: null,
        blurb: CONFIGURE_BLURB[i.path] || '' });
    }
  });
  return [...by].filter(([, rows]) => rows.length).map(([sec, rows]) => ({ sec, rows }));
}
const configureGroup = () => NAV.find(g => g.key === 'settings');
const CFG_RAIL_LS = 'veyrs.cfg.rail';
/* 0.49.0 (owner request): the Settings menu groups fold.
   0.50.3 (owner request): an accordion driven by the page on screen. Only
   the group that holds the active link is open (its heading lit); opening a
   group folds every other one. Nothing is remembered per browser any more:
   the 0.49.0 key is dropped once. */
try { localStorage.removeItem('veyrs.cfg.open'); } catch { /* storage blocked */ }
const CFG_RAIL_SVG = '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M9.5 4.5v15"/></svg>';

function configureFrame(view, name, params) {
  const g = configureGroup();
  if (!g || (name !== g.key && !g.items.some(i => i.path === name))) return null;
  const items = g.items.filter(navShown);
  const cur = items.find(i => i.path === name);
  const link = (href, label, cls, on, ico) =>
    `<a href="${esc(href)}" class="${cls}${on ? ' active' : ''}" title="${esc(label)}"${on ? ' aria-current="page"' : ''}>`
    + (ico ? `<span class="ico">${icon(ico)}</span>` : '') + `<span class="cfg-label">${esc(label)}</span></a>`;
  /* One level only (0.42.0): every row is a page with an icon, grouped under
     small headings. Pages with tabs keep their tab bar in the body; a `flat`
     item (Administration) contributes its sections as groups of their own. */
  const on = r => {
    if (!r.child) return r.item.path === name;
    const siblingKeys = [...new Set((r.item.children || []).flatMap(c => Object.keys(c.q || {})))];
    return navChildActive(r.child, name, params, siblingKeys);
  };
  const pages = configureSections(items).map((s, n) => {
    const open = s.rows.some(on);
    const id = 'cfg-grp-' + n;
    return `<div class="cfg-grp${open ? ' here' : ' closed'}" data-sec="${esc(s.sec)}">
      <button type="button" class="cfg-subhead" aria-expanded="${open}" aria-controls="${id}"><span class="cfg-label">${esc(s.sec)}</span><span class="nav-caret" data-open="${open}" aria-hidden="true"></span></button>
      <div class="cfg-grp-rows" id="${id}">${s.rows.map(r => link(r.href, r.label, 'cfg-page', on(r), r.ico)).join('')}</div></div>`;
  }).join('');
  const curLabel = !cur ? 'Overview' : (cur.flat && adminTabLabel(params.get('tab'))) || cur.label;
  /* The menu folds to an icon rail (0.39.1), remembered per browser: wide
     tables get the full width back, and the page's own tab bar returns so
     the sub-views stay one click away (see the .cfg.rail rules). */
  let rail = false;
  try { rail = localStorage.getItem(CFG_RAIL_LS) === '1'; } catch { /* private mode */ }
  view.innerHTML = `<div class="cfg${rail ? ' rail' : ''}">
    <aside class="cfg-nav" id="cfg-nav">
      <button type="button" class="cfg-menu-btn" aria-expanded="false" aria-controls="cfg-links">
        <span class="ico">${icon(g.ico)}</span><span class="cfg-label">${esc(curLabel)}</span><span class="nav-caret" data-open="false"></span></button>
      <nav class="cfg-links" id="cfg-links" aria-label="${esc(g.group)} pages">
        <div class="cfg-head"><span class="cfg-title">${esc(g.group)}</span>
          <button type="button" class="cfg-rail-btn" title="${rail ? 'Expand' : 'Collapse'} the Settings menu" aria-label="${rail ? 'Expand' : 'Collapse'} the Settings menu">${CFG_RAIL_SVG}</button></div>
        ${link('#/' + g.key, 'Overview', 'cfg-page', name === g.key, 'dashboard')}
        <div class="cfg-sep" role="presentation"></div>
        ${pages}
      </nav>
    </aside>
    <div class="cfg-body"${cur && cur.flat ? ' data-subnav' : ''}><div class="loading">Loading…</div></div>
  </div>`;
  /* The menu scrolls on its own when it is taller than the window: bring the
     current row into view without scrolling the page (scrollIntoView would). */
  const here = view.querySelector('.cfg-nav a.active');
  const scroller = view.querySelector('.cfg-nav');
  if (here && scroller && scroller.scrollHeight > scroller.clientHeight) {
    const top = here.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop;
    if (top + here.offsetHeight > scroller.clientHeight) scroller.scrollTop = top - scroller.clientHeight / 2;
  }
  const btn = view.querySelector('.cfg-menu-btn');
  btn.onclick = () => {
    const open = $('#cfg-nav').classList.toggle('open');
    btn.setAttribute('aria-expanded', String(open));
    btn.querySelector('.nav-caret').dataset.open = String(open);
  };
  const heads = [...view.querySelectorAll('.cfg-grp > .cfg-subhead')];
  const fold = (h, open) => {
    h.parentElement.classList.toggle('closed', !open);
    h.setAttribute('aria-expanded', String(open));
    h.querySelector('.nav-caret').dataset.open = String(open);
  };
  heads.forEach(h => {
    h.onclick = () => {
      const open = h.parentElement.classList.contains('closed');
      // Accordion: opening one group folds the others.
      if (open) heads.forEach(o => { if (o !== h) fold(o, false); });
      fold(h, open);
    };
  });
  const railBtn = view.querySelector('.cfg-rail-btn');
  railBtn.onclick = () => {
    const on = view.querySelector('.cfg').classList.toggle('rail');
    // The accessible name states the action the button will perform NOW. It is
    // not also a toggle (aria-pressed): a changing name plus a pressed state is
    // announced twice and contradicts itself ("Expand ... pressed").
    railBtn.title = (on ? 'Expand' : 'Collapse') + ' the Settings menu';
    railBtn.setAttribute('aria-label', railBtn.title);
    try { localStorage.setItem(CFG_RAIL_LS, on ? '1' : '0'); } catch { /* private mode */ }
  };
  return view.querySelector('.cfg-body');
}

route('settings', async (view) => {
  const items = configureGroup().items.filter(navShown);
  view.innerHTML = `
    <div class="page-head"><div><h1>Settings</h1>
      <p>The settings of ${orgName ? `<strong>${esc(orgName)}</strong>` : 'this organization'}: set up once, read often, change rarely —
      where findings come from, the deadlines they are measured against, what happens on its own, and who can sign in.</p></div></div>
    ${configureSections(items).map(s => `
    <section class="cfg-hub-sec" aria-labelledby="cfg-sec-${esc(s.sec.replace(/\W+/g, '-'))}">
      <h2 id="cfg-sec-${esc(s.sec.replace(/\W+/g, '-'))}"><span class="ico">${icon((CONFIGURE_SECTION[s.sec] || ['admin'])[0])}</span>${esc(s.sec)}</h2>
      <p class="small muted measure">${esc((CONFIGURE_SECTION[s.sec] || [, ''])[1])}</p>
      <div class="cfg-cards">${s.rows.map(r => {
        // The hub mirrors the menu: one card per row, in the same groups.
        const kids = r.child ? [] : (r.item.children || []);
        return `<a class="card cfg-card" href="${esc(r.href)}">
        <span class="cfg-card-ico">${icon(r.ico)}</span>
        <span class="cfg-card-text"><strong>${esc(r.label)}</strong>
          <span class="small muted">${esc(r.blurb)}</span>
          ${kids.length ? `<span class="cfg-card-meta">${esc(kids.map(c => c.label).join(' · '))}</span>` : ''}</span></a>`;
      }).join('')}</div>
    </section>`).join('')}`;
});

/* Old hashes that moved in the v0.21.0 reorganisation. A bookmark or a link in
   somebody's runbook must not land on "No view is registered": a 404 for a page
   that still exists under a new name teaches people the console is unreliable.
   `replace` rather than assignment so the dead hash does not sit in the back
   button waiting to bounce them again. */
const MOVED = {
  workflows: '#/automation?tab=workflows',
  // 0.49.0: Configure was renamed Settings (owner request).
  configure: '#/settings',
};
Object.entries(MOVED).forEach(([from, to]) => route(from, async () => {
  location.replace(location.pathname + location.search + to);
}));

/* Error, refusal and not-found pages (0.45.0, UX#16): a page head with an h1
   like every other page, the reason, and a next step -- not a bare card. In
   the Configure frame they draw into the frame's body, so its menu stays. */
function statePage({ title, text, detail = '', actions = '' }) {
  const next = `<div class="row gap-2${detail ? ' mt-3' : ''}">${actions}<a class="btn" href="#/dashboard">Back to Dashboards</a></div>`;
  return `<div class="page-head"><div><h1>${esc(title)}</h1><p>${text}</p></div></div>
    ${detail ? `<div class="card state-card">${detail}${next}</div>` : next}`;
}
function deniedPage(e) {
  const det = String(e.detail || '');
  const perm = (det.match(/\b[a-z_]+:[a-z_*]+\b/) || [])[0];
  return statePage({
    title: 'Access denied',
    text: 'Your role does not carry the permission this page needs. VEYRS enforces authorization on the server; the console only reflects it.',
    detail: `<p class="m-0">${perm
      ? `Ask an administrator of your organization for a role that includes <code>${esc(perm)}</code>.`
      : 'Ask an administrator of your organization for a role that includes this page.'}</p>
      ${det && det !== perm ? `<p class="small muted mono mt-2 m-0">${esc(det)}</p>` : ''}`,
  });
}

/* Same-route re-renders (a filter, a page of the list, a tab) keep the page
   on screen, dimmed and aria-busy, instead of blanking it to a skeleton: the
   header, the explainer and the filter bar no longer flash, the scroll
   position holds, and focus comes back to the control that caused it (UX#7).
   A new page still starts from the skeleton, and focus moves to its h1 so a
   screen reader hears where it landed (a11y#14). */
let lastRouteKey = null;
const focusKey = (el, root) => {
  if (!el || el === document.body || !root.contains(el) || el === root) return null;
  return { id: el.id, name: el.getAttribute('name'), tag: el.tagName,
           text: (el.textContent || '').trim().slice(0, 60), within: el.closest('.tabs,.seg,.pager,.filters,.page-actions') ? 1 : 0 };
};
function refocus(root, k) {
  if (!k) return;
  let el = (k.id && root.querySelector('#' + CSS.escape(k.id)))
    || (k.name && root.querySelector(`${k.tag}[name="${CSS.escape(k.name)}"]`));
  if (!el && k.within) {
    el = [...root.querySelectorAll(`:is(.tabs,.seg,.pager,.filters,.page-actions) ${k.tag}`)]
      .find(x => (x.textContent || '').trim().slice(0, 60) === k.text);
  }
  if (el) el.focus({ preventScroll: true });
}
const overlayOpen = () => !!(($('#modal-root') && $('#modal-root').children.length) || palette.el);

async function render() {
  const raw = (location.hash || '#/dashboard').slice(2);
  const [path, query] = raw.split('?');
  const parts = path.split('/').filter(Boolean);
  const name = parts[0] || 'dashboard';
  const params = new URLSearchParams(query || '');
  // Never paint a view behind the login screen: an unauthenticated hash change
  // would otherwise fire pointless API calls and leave a hidden, stale shell.
  if (!store.at || $('#shell').hidden) return;
  const routeKey = [name].concat(parts.slice(1)).join('/');
  const sameRoute = routeKey === lastRouteKey;
  const newPage = lastRouteKey !== null && !sameRoute;
  lastRouteKey = routeKey;
  navCtx = { name, params };
  renderNav(name, params);
  setDrawer(false, { focus: false });
  setRailPeek(false, { focus: false });
  const view = $('#view');
  // The Configure frame rebuilds itself on every render, so it gets the skeleton.
  const keep = sameRoute && !view.querySelector(':scope > .loading, :scope > .cfg');
  const restore = keep ? focusKey(document.activeElement, view) : null;
  view.classList.toggle('is-refreshing', keep);
  view.classList.toggle('same-route', keep);      // no entry animation on a refresh
  if (!keep) view.innerHTML = '<div class="loading">Loading…</div>';
  const landed = () => {
    if (restore) return refocus(view, restore);
    if (!newPage || overlayOpen()) return;
    const h1 = view.querySelector('.page-head h1') || view.querySelector('h1');
    if (h1) { h1.tabIndex = -1; h1.focus({ preventScroll: true }); } else view.focus({ preventScroll: true });
  };
  const fn = routes[name];
  /* A section switched off on this installation (0.46, veyrs.modules): its
     page says so instead of failing on a 404 or claiming nothing exists. */
  const offKey = routeModuleOff(name, params);
  if (!fn && !offKey) {
    view.classList.remove('is-refreshing');
    view.innerHTML = statePage({
      title: 'Page not found',
      text: `No page is registered for “${esc(name)}”. The link may come from an older version of VEYRS, or it was mistyped.`,
      actions: '<button type="button" class="btn btn-primary" data-act="palette">Search for it</button>',
    });
    $('#crumbs').innerHTML = '<span aria-current="page">Not found</span>';
    document.title = 'Page not found · VEYRS Console';
    landed();
    return;
  }
  view.setAttribute('aria-busy', 'true');
  // A Configure page draws into the frame's body; the frame (its own menu)
  // stays on screen even when the page itself fails or is refused.
  const target = configureFrame(view, name, params) || view;
  if (offKey) {
    target.innerHTML = moduleOffState(offKey);
    view.removeAttribute('aria-busy');
    return;
  }
  try {
    await fn(target, parts.slice(1), params);
    enhancePage(view, name, params, parts.slice(1));
  } catch (e) {
    if (e.status === 403) {
      target.innerHTML = deniedPage(e);
    } else {
      target.innerHTML = statePage({
        title: 'Could not load this page',
        text: esc(e.detail || e.message || 'The server did not answer.'),
        actions: '<button type="button" class="btn btn-primary" data-act="retry">Retry</button>',
      });
    }
    enhanceTabs(view);
    document.title = (e.status === 403 ? 'Access denied' : 'Could not load') + ' · VEYRS Console';
  } finally {
    view.removeAttribute('aria-busy');
    view.classList.remove('is-refreshing');
  }
  landed();
}

/* ══ Auth flow ═════════════════════════════════════════════════════════ */

function logout() {
  store.clear();
  $('#shell').hidden = true;
  $('#login').hidden = false;
}

async function boot() {
  // 0.45.0: three preferences (Light, Dark, System); System when nothing is
  // stored. theme-boot.js already resolved it before the first paint; this
  // re-applies it through the one setter, which also draws the controls. The
  // attribute is always light or dark: both themes are scoped to [data-theme].
  setThemePref(themePref(), { persist: false });
  setStylePref(stylePref(), { persist: false });
  await i18nBoot();
  // Only the organization this browser last signed in to. A hard-coded slug
  // here pre-filled the author's own tenant on every other installation.
  $('#l-org').value = store.org || '';
  // Back from the identity provider: finish that sign-in before anything else.
  if (location.hash.startsWith('#/sso') && await ssoLanding()) return;
  if (!store.at) { $('#login').hidden = false; ssoButton(); return; }
  if (localStorage.getItem('veyrs.enroll') === '1') { enrolmentScreen(); return; }
  if (localStorage.getItem('veyrs.pwchange') === '1') { passwordChangeScreen(); return; }
  try {
    const me = await get('/auth/me');
    await enterApp(me);
  } catch { logout(); }
}

async function enterApp(me) {
  $('#login').hidden = true;
  $('#shell').hidden = false;
  $('#user-name').textContent = me.full_name || me.email;
  const an = $('#acct-name'), am = $('#acct-mail');
  if (an) an.textContent = me.full_name || me.email || '';
  if (am) am.textContent = me.full_name ? (me.email || '') : '';
  await loadLook();
  const av = $('#user-avatar');
  if (av) {
    const words = String(me.full_name || me.email || '?').replace(/@.*/, '').split(/[\s._-]+/).filter(Boolean);
    av.textContent = ((words[0] || '?')[0] + (words.length > 1 ? words[words.length - 1][0] : '')).toUpperCase();
  }
  if (me.permissions) localStorage.setItem('veyrs.perms', JSON.stringify(me.permissions));
  appVersion();
  // Optional modules and the language, before the first paint (0.46): the
  // nav is drawn once, and a section must not appear and vanish a moment later.
  await loadPlatform(me);
  renderLangMenu();
  const kb = $('#kb-btn');
  if (kb) kb.hidden = !can('knowledge:read') || !moduleOn('knowledge');
  Object.assign(scope, me.scope || { restricted: false, team_ids: [] });
  Object.assign(prefs, { dashboard_team_id: null }, me.preferences || {});
  // `!== false`, not a truthiness test: an API that predates the field sends
  // nothing, and nothing must mean "leave the scanner where it is".
  activeScanning = me.active_scanning !== false;
  ticketingMode = me.ticketing_mode === 'external' ? 'external' : 'internal';
  ticketingUsable = me.ticketing_usable !== false;
  riskRegisterOn = me.risk_register_enabled !== false;
  teamCache.list = null;                       // a new identity may read a different set
  if (scope.restricted) await teams();
  try {
    const org = await get('/organization');
    orgName = org.name || org.slug || '';
  } catch { orgName = store.org; }
  $('#org-name').textContent = orgName || '—';
  passwordNotice(me);
  refreshNotifications();
  setInterval(refreshNotifications, 60000);
  // A dashboard answers "how bad is it"; it is not a place to work. The
  // queue is. Anyone who wants the numbers is one click away in the nav.
  if (!location.hash) location.hash = '#/dashboard';
  await render();
}

/* Password rotation notice (0.45.0): inside the policy's warn_days the topbar
   carries a link to My account until the password is changed, and the
   sign-in says it once. Built here, not in index.html, from the existing
   topbar-link look. */
function passwordDaysText(days) {
  return days <= 0 ? 'today' : days === 1 ? 'tomorrow' : `in ${days} days`;
}
function passwordNotice(me) {
  const old = $('#pw-expiry-link');
  if (old) old.remove();
  if (!me || !me.password_warn) return;
  const when = passwordDaysText(me.password_days_left ?? 0);
  const a = document.createElement('a');
  a.id = 'pw-expiry-link';
  a.className = 'topbar-link';
  a.href = '#/account';
  a.title = `Your password expires ${when}. Change it under My account.`;
  a.innerHTML = `${icon('secrets')}<span class="topbar-link-label">Password expires ${esc(when)}</span>`;
  const right = $('.topbar-right');
  if (right) right.insertBefore(a, $('#notif-btn', right));
  toast(`Your password expires ${when}. You can change it now under My account.`);
}

/* The footer names the version this console is talking to (0.43.0, owner
   request): /healthz is what the API itself reports, so a failover node or a
   half-finished update shows up here, not only on the Software update page. */
/* The organization's name: shown in the footer and on the Configure page
   (0.44.0, owner request), no longer under the logo. */
let orgName = '';

/* A tab left open across a deploy keeps running the old app.js against the
   new API (0.69.2: a Save that dropped ticked NetBox fields kept "failing" after
   the fix). The version first seen is this page's; any later one means reload. */
let pageVersion = null;
async function appVersion() {
  const el = $('#app-version');
  if (!el) return;
  try {
    const r = await fetch('/healthz', { cache: 'no-store' });
    const h = await r.json();
    el.textContent = h.version || '—';
    if (!pageVersion) {
      pageVersion = h.version;
      setInterval(appVersion, 60000);
      document.addEventListener('visibilitychange', () => { if (!document.hidden) appVersion(); });
    } else if (h.version && h.version !== pageVersion && !$('#stale-banner')) {
      document.body.insertAdjacentHTML('beforeend', `<div id="stale-banner" class="stale-banner" role="alert">
        <span>${esc(tr('VEYRS was updated to {v}. This page still runs the previous version: reload it before you go on.', { v: h.version }))}</span>
        <button type="button" class="btn btn-sm btn-primary">${esc(tr('Reload'))}</button></div>`);
      $('#stale-banner button').addEventListener('click', () => location.reload());
    }
  } catch { el.textContent = '—'; }
}

async function refreshNotifications() {
  try {
    const r = await get('/notifications?size=1');
    const n = Number(r.unread ?? 0) || 0;
    const b = $('#notif-badge');
    // "9+" (0.45.0): three digits covered the bell. The exact count is in the
    // button's name, which a screen reader reads instead of the badge (a11y#13).
    b.hidden = !n; b.textContent = n > 9 ? '9+' : String(n);
    const btn = $('#notif-btn');
    if (btn) {
      const label = n ? `Notifications, ${n.toLocaleString('en-US')} unread` : 'Notifications';
      btn.setAttribute('aria-label', label); btn.title = label;
    }
  } catch { /* notifications are not load-bearing */ }
}

/* ── Theme manager (0.45.0) ───────────────────────────────────────────
   `veyrs.theme` holds the PREFERENCE: light | dark | system; nothing stored
   means system. data-theme holds the RESOLVED theme and is only ever light or
   dark -- "system" there matches neither palette and the console falls back
   to the bare brand tokens (a11y#6). data-theme-pref mirrors the preference.
   One setter, setThemePref(), serves the sidebar menu, the Account page and
   the palette; with System selected the OS switching is followed live. */
const THEME_LS = 'veyrs.theme';
const THEME_PREFS = ['light', 'dark', 'system'];
const THEME_LABEL = { light: 'Light', dark: 'Dark', system: 'System' };
const THEME_HINT = {
  light: 'Light canvas, in the colours of the chosen style.',
  dark: 'Dark canvas, in the colours of the chosen style.',
  system: 'Follows your operating system, also while the console is open.',
};
const THEME_ICON = {
  light: '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.6 4.6 6 6M18 18l1.4 1.4M2.5 12h2M19.5 12h2M4.6 19.4 6 18M18 6l1.4-1.4"/>',
  dark: '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
  system: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
};
const themeSvg = p => `<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${THEME_ICON[p]}</svg>`;
const mqLight = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;
let themeChoice = 'system';

function themePref() {
  let p = null;
  try { p = localStorage.getItem(THEME_LS); } catch { /* storage blocked */ }
  return THEME_PREFS.includes(p) ? p : 'system';
}
function resolveTheme(pref) {
  if (pref === 'light' || pref === 'dark') return pref;
  return mqLight && mqLight.matches ? 'light' : 'dark';
}
function applyTheme(t) {
  document.documentElement.setAttribute('data-theme', t === 'light' ? 'light' : 'dark');
}
function setThemePref(pref, { persist = true, account = persist } = {}) {
  themeChoice = THEME_PREFS.includes(pref) ? pref : 'system';
  if (persist) {
    try { localStorage.setItem(THEME_LS, themeChoice); } catch { /* private mode: applied, not remembered */ }
  }
  if (account) saveLook({ ui_appearance: themeChoice });
  document.documentElement.setAttribute('data-theme-pref', themeChoice);
  applyTheme(resolveTheme(themeChoice));
  syncThemeControls();
}
/* Every control that shows the preference reads it from here, so the three
   can never disagree. Called after each change, OS changes included. */
function syncThemeControls() {
  const now = resolveTheme(themeChoice);
  $$('#acct-menu [data-theme-set]').forEach(b => b.setAttribute('aria-checked', String(b.dataset.themeSet === themeChoice)));
  $$('#acct-menu [data-style-set]').forEach(b => b.setAttribute('aria-checked', String(b.dataset.styleSet === styleChoice)));
  $$('#acct-menu [data-lang-set]').forEach(b => b.setAttribute('aria-checked', String(b.dataset.langSet === I18N.lang)));
  /* 0.49.0: each submenu row of the account menu names what is chosen. */
  const val = (id, text) => { const el = $(id); if (el) el.textContent = text; };
  val('#acct-style-val', tr(STYLE_LABEL[styleChoice] || 'Current'));
  val('#acct-theme-val', tr(THEME_LABEL[themeChoice] || 'System'));
  val('#acct-lang-val', (LANGUAGES.find(([c]) => c === I18N.lang) || [, 'English'])[1]);
  $$('input[name="theme-pref"]').forEach(r => { r.checked = r.value === themeChoice; });
  $$('input[name="style-pref"]').forEach(r => { r.checked = r.value === styleChoice; });
  const hint = $('#theme-now');
  if (hint) hint.textContent = themeChoice === 'system'
    ? `Your system is set to ${THEME_LABEL[now].toLowerCase()}, so the console is ${THEME_LABEL[now].toLowerCase()}.`
    : `The console stays ${THEME_LABEL[now].toLowerCase()} whatever your system is set to.`;
}
if (mqLight) {
  const follow = () => { if (themeChoice === 'system') { applyTheme(resolveTheme('system')); syncThemeControls(); } };
  if (mqLight.addEventListener) mqLight.addEventListener('change', follow); else if (mqLight.addListener) mqLight.addListener(follow);
}
// Another tab changed it: follow, without writing it back.
window.addEventListener('storage', e => {
  if (e.key === THEME_LS) setThemePref(themePref(), { persist: false });
  if (e.key === STYLE_LS) setStylePref(stylePref(), { persist: false });
});

/* ── Console style (0.48.0, owner request) ──────────────────────────────
   Four looks over the same console: Current (Midnight / Porcelain), Atlas
   (executive, airy), Mono (minimal, typographic) and Sentinel (SOC mission
   control). Each has its own light and dark palette in console.css, scoped to
   :root[data-style="…"]; "current" is the base stylesheet with no layer.
   Style and appearance are stored on the ACCOUNT (PATCH /auth/me/preferences:
   ui_style, ui_appearance) so they follow the person to any browser;
   localStorage only caches them for the first paint (theme-boot.js). */
const STYLE_LS = 'veyrs.style';
const STYLES = ['current', 'atlas', 'mono', 'sentinel'];
const STYLE_LABEL = { current: 'Current', atlas: 'Atlas', mono: 'Mono', sentinel: 'Sentinel' };
const STYLE_HINT = {
  current: 'Midnight and Porcelain: graphite panels, gold markers.',
  atlas: 'Executive and airy: brand navy sidebar, separate cards.',
  mono: 'Minimal and typographic: neutral greys, outlines, big numerals.',
  sentinel: 'SOC mission control: dense, square, cyan signal, mono numerals.',
};
let styleChoice = 'current';
function stylePref() {
  let s = null;
  try { s = localStorage.getItem(STYLE_LS); } catch { /* storage blocked */ }
  return STYLES.includes(s) ? s : 'current';
}
function setStylePref(style, { persist = true, account = persist } = {}) {
  styleChoice = STYLES.includes(style) ? style : 'current';
  if (persist) { try { localStorage.setItem(STYLE_LS, styleChoice); } catch { /* private mode */ } }
  document.documentElement.setAttribute('data-style', styleChoice);
  if (account) saveLook({ ui_style: styleChoice });
  syncThemeControls();
}
/* One PATCH per change. Signed out (the sign-in page), the choice is only
   cached locally; the next sign-in uploads it if the account has none. */
async function saveLook(patchBody) {
  if (!store.at) return;
  try { await patch('/auth/me/preferences', patchBody); } catch { /* kept locally; sent again at the next change */ }
}
/* After sign-in: the account's stored look wins over this browser's cache.
   An account with nothing stored yet adopts what this browser was using, so
   the first sign-in after 0.48 changes nothing on screen. */
async function loadLook() {
  let p = null;
  try { p = await get('/auth/me/preferences'); } catch { return; }
  const upload = {};
  if (p && STYLES.includes(p.ui_style)) setStylePref(p.ui_style, { account: false });
  else upload.ui_style = styleChoice;
  if (p && THEME_PREFS.includes(p.ui_appearance)) setThemePref(p.ui_appearance, { account: false });
  else upload.ui_appearance = themeChoice;
  if (Object.keys(upload).length) saveLook(upload);
}

/* ══ Views ═════════════════════════════════════════════════════════════ */

/* ── Dashboards ─────────────────────────────────────────────────────── */
route('dashboard', async (view, _p, params) => {
  const tab = params.get('tab') || 'executive';
  // A team dashboard is the estate dashboard with a smaller set -- same tabs,
  // same cards, one query parameter -- not a screen of its own. Two screens
  // drift, and then the two numbers stop being comparable, which is the whole
  // reason to look at a team in the first place.
  const rows = await teams();
  // Three sources for one answer, in this order:
  //   1. `?team=` in the URL -- a link somebody followed. It wins for this
  //      render and is NOT written back: a colleague's screenshot link must
  //      not silently repoint every dashboard session that follows.
  //   2. the profile preference, for a bare `#/dashboard`.
  //   3. the estate.
  // `team=all` is the explicit estate token rather than an absent parameter.
  // Without it, choosing "Whole estate" would produce a URL with no `team=`,
  // which rule 2 then reads as "use the preference" -- and the picker would
  // spring back to the team the operator just left.
  const asked = params.get('team') || prefs.dashboard_team_id || '';
  const teamId = rows.some(t => t.id === asked) ? asked : '';
  /* Time range (0.37.0): the API has always taken `days` (7-730) on the
     executive and SLA dashboards; the console never offered it, so every
     trend was the same fixed 90 days. Technical has no window: it is a
     snapshot of what is open now, and the control is hidden there rather
     than shown doing nothing. */
  const RANGES = [['30', '30 d'], ['90', '90 d'], ['180', '6 mo'], ['365', '1 yr']];
  const days = RANGES.some(r => r[0] === params.get('days')) ? params.get('days') : '90';
  const href = (t, team, d) => '#/dashboard?tab=' + t + '&team=' + encodeURIComponent(team || 'all') + '&days=' + (d || days);
  const qStr = new URLSearchParams(Object.assign(teamId ? { team_id: teamId } : {}, tab === 'technical' ? {} : { days })).toString();
  const q = qStr ? '?' + qStr : '';
  const rangeCtl = tab === 'technical' ? '' : `<div class="seg seg-sm m-0" role="group" aria-label="Time range">${RANGES.map(([v, l]) =>
    `<button type="button" data-days="${v}" class="${v === days ? 'active' : ''}" aria-pressed="${v === days}">${l}</button>`).join('')}</div>`;
  const picker = rows.length ? `<label class="filter-inline">Scope
      <select id="dash-team" title="Remembered in your profile: this scope comes back the next time you open Dashboards, on any browser.">
        <option value=""${teamId ? '' : ' selected'}>Whole estate</option>
        ${rows.map(t => `<option value="${esc(t.id)}"${t.id === teamId ? ' selected' : ''}>${esc(t.name || t.slug)}</option>`).join('')}
      </select></label>` : '';
  view.innerHTML = `
    <div class="page-head"><div><h1>Dashboards</h1>
      <p>Risk posture across the whole chain: assets, exploitation pressure, SLA health and remediation throughput.</p></div>
      <div class="page-actions">${rangeCtl}${picker}<a class="btn" href="#/reports">Export a report</a></div></div>
    <div class="tabs">
      <button data-t="executive" class="${tab === 'executive' ? 'active' : ''}">Executive</button>
      <button data-t="technical" class="${tab === 'technical' ? 'active' : ''}">Technical</button>
      <button data-t="sla" class="${tab === 'sla' ? 'active' : ''}">SLA</button>
    </div><div id="dash-body"><div class="loading">Loading…</div></div>`;
  view.querySelector('.tabs').onclick = e => {
    if (e.target.dataset.t) location.hash = href(e.target.dataset.t, teamId);
  };
  $$('[data-days]', view).forEach(b => { b.onclick = () => { location.hash = href(tab, teamId, b.dataset.days); }; });
  const sel = $('#dash-team', view);
  if (sel) sel.onchange = async () => {
    const chosen = sel.value || null;
    // Applied first, persisted second. A profile write that fails must not
    // stop the operator from looking at the team they just picked, so the
    // failure is reported as what it is -- the view changed, the memory did
    // not -- rather than as a broken filter.
    prefs.dashboard_team_id = chosen;
    location.hash = href(tab, chosen);
    try { await patch('/auth/me/preferences', { dashboard_team_id: chosen }); }
    catch (e) { err('Scope applied, but not saved to your profile: ' + (e.detail || 'unknown error')); }
  };
  const body = $('#dash-body');
  // The banner is rendered from the payload's own `scope` block, not from the
  // cached token claim: the number and the caveat then come from the same
  // response and cannot disagree after a role change mid-session.
  //
  // Two narrowings, two sentences. "Filtered to a team" is a choice the reader
  // just made and can undo; "restricted" is a limit they cannot. Printing the
  // second over the first would tell an administrator their access is capped.
  const withScope = (payload, html) => {
    const s = (payload && payload.scope) || null;
    if (!s) return html;
    let banner = '';
    if (s.team_filter) {
      banner = `<div class="scope-banner" role="status"><strong>${esc(s.team_filter.team_name || 'Team')}</strong>
        <span>${esc(tr(s.restricted
          ? "Every figure below counts only what this team owns — a finding's explicit assignment first, the owning team of its asset otherwise. Assets with no owning team are excluded, and this narrows your own team scope further. Pick"
          : "Every figure below counts only what this team owns — a finding's explicit assignment first, the owning team of its asset otherwise. Assets with no owning team are excluded. Pick"))}
        <em>Whole estate</em> to compare against the rest. This choice is remembered
        in your profile, on every browser you sign in from.</span></div>`;
    } else if (s.restricted) {
      const teamsTxt = (s.team_ids || []).map(id => teamName(id) || id.slice(0, 8)).join(', ') || tr('your teams');
      banner = `<div class="scope-banner" role="status"><strong>Team view</strong><span>${esc(tr(s.includes_unowned
          ? 'These figures cover {teams} only, plus assets with no owning team. A zero here means zero'
          : 'These figures cover {teams} only. Assets with no owning team are excluded. A zero here means zero',
        { teams: teamsTxt }))} <em>in your scope</em>.</span></div>`;
    }
    return banner + html;
  };
  if (tab === 'executive') {
    const d = await get('/dashboard/executive' + q);
    body.innerHTML = withScope(d, execDash(d));
  } else if (tab === 'technical') {
    const d = await get('/dashboard/technical' + q);
    body.innerHTML = withScope(d, techDash(d));
  }
  else {
    // `/policies/sla/summary` takes the same `?team_id=` as the dashboards since
    // v0.17.1, so it is shown under a filter instead of hidden. Dropping it was
    // a workaround for an endpoint that answered with the estate no matter who
    // asked -- an estate total beside filtered counters is the misread this
    // screen exists to avoid, but hiding the widget only hid the symptom.
    const [d, sum] = await Promise.all([
      get('/dashboard/sla' + q),
      get('/policies/sla/summary' + q).catch(() => ({})),
    ]);
    body.innerHTML = withScope(d, slaDash(d, sum));
  }
});

function execDash(d) {
  const t = d.totals || {}, x = d.exploitation || {}, s = d.sla || {}, m = d.mttr || {};
  const sev = d.by_severity || {};
  /* Window deltas come from the flow the payload already carries: arrivals
     minus departures over the selected range. It is a change in the open
     backlog, not a comparison against a second query -- the tile says so. */
  const ft = (d.finding_trend || []).filter(Boolean);
  const netFlow = ft.length ? ft.reduce((a, p) => a + (Number(p.detected) || 0) - (Number(p.remediated) || 0), 0) : null;
  const riskVals = (d.risk_trend || []).map(p => (p.average_risk === null || p.average_risk === undefined) ? null : Number(p.average_risk));
  const riskKnown = riskVals.filter(v => v !== null);
  const riskDelta = riskKnown.length > 1 ? riskKnown[riskKnown.length - 1] - riskKnown[0] : null;
  /* The tile's value is the backlog, so its spark is the backlog's path over
     the window (running net flow from the window start), not the per-bucket
     net change -- at 365 days that read as a flat line with one spike. */
  let acc = 0;
  const backlogPath = ft.length ? [0, ...ft.map(p => (acc += (Number(p.detected) || 0) - (Number(p.remediated) || 0)))] : [];
  const mttr = m.hours === null || m.hours === undefined ? '—' : Number(m.hours).toFixed(1) + '<small>h</small>';
  return `
  <div class="kpis">
    ${kpi({ label: 'Open findings', value: fmtNum(t.open_findings),
      hint: `${fmtNum(t.assets_with_open_findings)} of ${fmtNum(t.assets)} assets affected`,
      delta: delta(netFlow, { title: `Detected minus remediated over the last ${d.window_days} days` }),
      spark: kpiSpark(backlogPath, 'Backlog change since the window start') })}
    ${kpi({ label: 'Critical', tone: tone('crit', sev.critical), value: fmtNum(sev.critical),
      hint: `${fmtNum((d.by_risk_level || {}).critical)} at critical VEYRS risk` })}
    ${kpi({ label: 'Known exploited (KEV)', tone: tone('crit', x.kev_open), value: fmtNum(x.kev_open),
      hint: `${fmtNum(x.kev_and_internet_facing)} also internet-facing` })}
    ${kpi({ label: 'Average VEYRS risk', value: fmtScore(d.average_risk_score), hint: 'Composite 0–100, not CVSS',
      delta: delta(riskDelta, { fmt: v => v.toFixed(1), title: `First to last scored bucket in the last ${d.window_days} days` }),
      spark: kpiSpark(riskVals, 'Average risk per bucket') })}
    ${kpi({ label: 'SLA breached (open)', tone: s.breached_open ? 'crit' : 'ok', value: fmtNum(s.breached_open), hint: `${fmtNum(s.escalated_open)} escalated` })}
  </div>
  <div class="dash">
    <section class="card span-8"><div class="row-between"><h2>Risk trend</h2>${delta(riskDelta, { fmt: v => v.toFixed(1) })}</div>${trendChart(d.risk_trend || [])}</section>
    <section class="card span-4"><h2>Backlog composition</h2>${donut(d.by_severity)}</section>
    <section class="card span-6"><h2>Detected vs remediated</h2>${flowColumns(d.finding_trend || [])}</section>
    <section class="card span-6"><h2>Severity vs VEYRS risk</h2>
      ${splitBars(d.by_severity, d.by_risk_level, { leftLabel: 'Scanner severity', rightLabel: 'VEYRS risk level' })}
      <p class="chart-note">Risk level combines CVSS, EPSS, KEV, exposure, asset criticality and business impact. It deliberately disagrees with severity — the signed delta beside each level <em>is</em> that disagreement, and it is the reason this platform exists.</p></section>
    <section class="card span-4"><h2>Exposure and operations</h2>${opsList([
      { label: 'Internet-facing open', value: fmtNum(x.internet_facing_open), tone: tone('warn', x.internet_facing_open) },
      { label: 'High EPSS open', hint: 'Likely exploited within 30 days', value: fmtNum(x.high_epss_open), tone: tone('warn', x.high_epss_open) },
      { label: 'Escalated', value: fmtNum(s.escalated_open), tone: tone('crit', s.escalated_open) },
      { label: 'Asset coverage', hint: 'Assets carrying open findings', value: fmtPct(t.asset_coverage_ratio) },
      { label: 'MTTR', hint: m.hours === null || m.hours === undefined ? 'No remediated findings yet' : (m.reliable ? `n=${fmtNum(m.sample)}` : `n=${fmtNum(m.sample)} — too few to be reliable`), value: mttr },
    ])}</section>
    <section class="card span-4"><h2>Assets carrying the most risk</h2>
      ${rankedBars(d.top_assets, {
        value: r => r.max_risk_score,
        colour: r => sevColour(riskBand(r.max_risk_score)),
        label: r => `<a href="#/assets/${esc(r.asset_id)}">${esc(r.name || 'Unnamed asset')}</a>
          <span class="ranked-sub">${esc(titleCase(r.criticality || '—'))} · ${esc(titleCase(r.exposure || '—'))} · ${fmtNum(r.open_findings)} open${r.kev_findings ? ` · <strong class="kev-note">${fmtNum(r.kev_findings)} KEV</strong>` : ''}</span>`,
        display: r => fmtScore(r.max_risk_score),
        empty: 'No asset carries an open finding yet.',
      })}
      <p class="chart-note">Ranked by <em>peak</em> risk, not by count: forty informational findings on a lab box must not outrank one known-exploited flaw on the payment gateway.</p></section>
    <section class="card span-4"><h2>Open risk by environment</h2>
      ${rankedBars(d.by_environment, {
        value: r => r.open_findings,
        label: r => `${esc(titleCase(r.environment || 'unassigned'))}
          <span class="ranked-sub">avg risk ${fmtScore(r.average_risk_score)}${r.kev_findings ? ` · <strong class="kev-note">${fmtNum(r.kev_findings)} KEV</strong>` : ''}</span>`,
        empty: 'No finding is attached to an asset with an environment.',
      })}
      <h2 class="sub-h">Products carrying the most risk</h2>
      ${rankedBars(d.top_products, {
        limit: 6,
        value: r => r.open_findings,
        label: r => `${esc(r.vendor || '—')} <strong>${esc(r.product || '—')}</strong>
          <span class="ranked-sub">peak risk ${fmtScore(r.max_risk_score)}${r.kev_findings ? ` · <strong class="kev-note">${fmtNum(r.kev_findings)} KEV</strong>` : ''}</span>`,
        empty: 'No finding is linked to a resolved product — load software inventory to populate this.',
      })}</section>
    ${(d.top_teams || []).length ? `<section class="card span-12"><h2>Open risk by team</h2>
      ${rankedBars(d.top_teams, {
        value: r => r.open_findings,
        label: r => `${esc(r.name || '—')}<span class="ranked-sub">avg risk ${fmtScore(r.average_risk_score)} · ${fmtNum(r.sla_breached)} breached (${fmtPct(r.breach_ratio, 0)})</span>`,
      })}</section>` : ''}
  </div>
  <p class="page-foot">Generated ${fmtDate(d.generated_at)} · ${d.window_days}-day window.</p>`;
}

function techDash(d) {
  const e = d.exploitability || {};
  return `
  <div class="kpis">
    ${kpi({ label: 'Scored sample', value: fmtNum(d.sample), hint: 'Open findings with a score' })}
    ${kpi({ label: 'Known exploited', tone: tone('crit', e.known_exploited), value: fmtNum(e.known_exploited), hint: 'On the CISA KEV list' })}
    ${kpi({ label: 'EPSS &gt; 10%', tone: tone('warn', e.epss_over_10_percent), value: fmtNum(e.epss_over_10_percent), hint: 'Likely exploited within 30 days' })}
    ${kpi({ label: 'Theoretical only', value: fmtNum(e.theoretical_only), hint: 'No exploit signal on record' })}
  </div>
  <div class="dash">
    <section class="card span-6"><h2>CVSS distribution</h2>${histogram(d.cvss_distribution, 'CVSS')}
      <p class="chart-note">Base severity as the scanner scored it. Shape, not headline: a wall on the right is a patching backlog, a wall on the left is scanner noise.</p></section>
    <section class="card span-6"><h2>EPSS distribution</h2>${histogram(d.epss_distribution, 'EPSS')}
      <p class="chart-note">Probability of exploitation in the next 30 days. Most real estates are heavily left-skewed — the right-hand bins are the queue that matters.</p></section>
    <section class="card span-7 flush"><h2>Top CWE</h2>${(d.top_cwe || []).length
      ? table([
          { label: 'CWE', cell: r => `<a href="#/intel/cwe/${esc(r.cwe || r.cwe_id || r.id)}" class="mono">${esc(r.cwe || r.cwe_id || r.id)}</a>` },
          { label: 'Name', cell: r => esc(r.name || '—') },
          { label: 'Findings', num: true, cell: r => fmtNum(r.open_findings ?? r.count) },
        ], d.top_cwe)
      : '<p class="muted small">No CWE data — no findings carry a classified weakness yet.</p>'}</section>
    <section class="card span-5"><h2>Lifecycle state</h2>${Object.keys(d.state_breakdown || {}).length
      ? bars(d.state_breakdown) : '<p class="muted small">No findings recorded.</p>'}</section>
    <section class="card span-12 flush"><h2>By scanner</h2>${(d.scanner_breakdown || []).length
      ? table([
          { label: 'Scanner', cell: r => esc(r.scanner || r.source || '—') },
          { label: 'Findings', num: true, cell: r => fmtNum(r.findings ?? r.count) },
          { label: 'Last seen', cell: r => fmtDate(r.last_seen_at) },
        ], d.scanner_breakdown)
      : '<p class="muted small">Nothing imported yet. Load a Nessus, Qualys or Greenbone export from <a href="#/integrations">Integrations</a>.</p>'}</section>
  </div>`;
}

function slaDash(d, sum = {}) {
  const compliance = d.compliance_ratio == null
    ? `<span class="value">—</span><span class="hint">No finding carries an SLA deadline yet</span>`
    : `<span class="value">${fmtPct(d.compliance_ratio)}</span><span class="hint">${d.reliable ? `n=${fmtNum(d.sample)}` : `n=${fmtNum(d.sample)} — too few to be reliable`}</span>`;
  return `
  <div class="kpis">
    ${kpi({ label: 'Under an SLA', value: fmtNum(d.with_sla), hint: `${d.window_days}-day window` })}
    ${kpi({ label: 'Due within 3 days', tone: d.due_within_3_days ? 'warn' : '', value: fmtNum(d.due_within_3_days) })}
    ${kpi({ label: 'Breached &amp; still open', tone: d.open_and_breached ? 'crit' : 'ok', value: fmtNum(d.open_and_breached), hint: `${fmtNum(d.breached)} breached in total` })}
    ${kpi({ label: 'Escalated', tone: sum.escalated ? 'crit' : '', value: fmtNum(sum.escalated), hint: `${fmtNum(sum.due_24h)} due in the next 24 h` })}
  </div>
  <div class="dash">
    <section class="card span-4"><h2>SLA compliance</h2>
      <div class="stat sla-ring">${d.compliance_ratio == null ? '' : ring(d.compliance_ratio, 0.9)}
        <div>${compliance}</div></div>
      <p class="chart-note">Deadlines come from the SLA policies in <a href="#/policies">SLA &amp; Policies</a>. A finding matched by no policy has no clock — and nothing to breach. Target 90 %; amber below it, red below 70 %.</p></section>
    <section class="card span-8 flush"><h2>By severity</h2>
      ${(d.by_severity || []).length
        ? table([
            { label: 'Severity', cell: r => sevPill(r.severity) },
            { label: 'Under SLA', num: true, cell: r => fmtNum(r.with_sla ?? r.total) },
            { label: 'Breached', num: true, cell: r => fmtNum(r.breached) },
            { label: 'Compliance', num: true, cell: r => r.compliance_ratio == null ? '—' : `<span class="cell-bar"><span style="width:${(Number(r.compliance_ratio) * 100).toFixed(1)}%;background:${bandMark(Number(r.compliance_ratio), 0.9)}"></span></span>${fmtPct(r.compliance_ratio)}` },
          ], sevSorted(d.by_severity))
        : '<p class="muted small">No findings under an SLA yet — nothing to break down.</p>'}</section>
  </div>
  <p class="page-foot">Generated ${fmtDate(d.generated_at)} · ${d.window_days}-day window.</p>`;
}

/* ── Generic list view factory ──────────────────────────────────────── */
const sortKeys = cols => cols.filter(c => c.sort).map(c => c.sort);
/* The words for a list parameter that has no control in the filter bar. */
const EXTRA_BOOL = {
  kev: ['Known exploited (KEV)', 'Not in KEV'],
  sla_breached: ['SLA breached', 'Within SLA'],
  open_only: ['Open only', 'Including closed'],
  my_teams: ["My teams' queue", ''], mine: ['Assigned to me', ''], unowned: ['No owning team', ''],
  is_active: ['Live', 'Unlinked'],
};
function extraLabel(name, value) {
  const v = String(value);
  if (EXTRA_BOOL[name]) return EXTRA_BOOL[name][v === 'true' ? 0 : 1] || titleCase(name);
  if (name === 'min_risk') return 'Risk ≥ ' + v;
  if (name === 'min_cvss') return 'CVSS ≥ ' + v;
  if (name === 'min_epss') return 'EPSS ≥ ' + fmtPct(Number(v), 0);
  if (name === 'risk_level') return 'Risk level: ' + titleCase(v);
  if (name === 'exposure') return 'Exposure: ' + titleCase(v);
  if (name === 'asset_id') return 'One asset';
  if (name === 'assigned_team_id') return 'Assigned to ' + (teamName(v) || 'one team');
  if (name === 'assigned_user_id') return 'Assigned to one person';
  if (name === 'order') return 'Sorted by ' + ({ sla: 'SLA due date', detected: 'newest', severity: 'severity',
    risk: 'risk', published: 'publication date', epss: 'EPSS', cvss: 'CVSS', id: 'identifier' }[v] || v);
  if (name === 'q') return `Search: “${v}”`;
  return titleCase(name) + ': ' + titleCase(v);
}
/* ── Findings, grouped (0.48.0, owner request) ──────────────────────────
   The same work queue as the flat list, rolled up so the same CVE on ten
   servers is ONE row a reader can open, not ten rows to scan past. Groups come
   from GET /findings/groups (by CVE, asset, owning team or severity) with
   EVERY filter of the page; a group's rows come from GET /findings with the
   same filters plus the group's own one -- the API shares one WHERE clause,
   so a group never promises rows its list does not show (test_findings_
   groups_0480). Nothing is filtered or sorted in the browser.
   The open group's header stays pinned under the top bar while its rows
   scroll (position: sticky inside the group), so a reader always knows which
   CVE they are in. A row opens an inline panel (why the risk, the SLA, the
   owner) with the link to the full finding. Bulk selection works as in the
   list: the same bar, the same actions. */
const FG_BY = [['cve', 'CVE'], ['asset', 'Asset'], ['team', 'Team'], ['severity', 'Severity']];
const FG_ORDERS = ['risk', 'epss', 'cvss', 'sla', 'oldest', 'count'];
// The list's `order` for the rows inside a group.
const FG_ROW_ORDER = { risk: 'risk', epss: 'epss', cvss: 'cvss', sla: 'sla', oldest: 'oldest', count: 'risk' };
const FG_PAGE = 50;
const FG_CLOCK = '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>';
const FG_CARET = '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>';

const fgSev = s => (SEV_ORDER.includes(String(s || '').toLowerCase()) ? String(s).toLowerCase() : 'informational');
function fgRisk(v, level) {
  if (v === null || v === undefined) return '<span class="muted">—</span>';
  const lvl = fgSev(level || 'low');
  return `<div class="fg-risk"><span class="fg-bar" role="img" aria-label="${esc(tr('Risk {n} of 100', { n: Math.round(v) }))}"><i style="width:${Math.max(2, Math.min(100, v))}%" data-sev="${lvl}"></i></span><span class="fg-v num">${Math.round(v)}</span></div>`;
}
function fgEpss(p) {
  if (p === null || p === undefined) return '<span class="muted">—</span>';
  const on = Math.round(p * 10);
  const cells = Array.from({ length: 10 }, (_, i) => `<i${i < on ? ' class="on"' : ''}></i>`).join('');
  const pct = p * 100;
  return `<div class="fg-epss" title="${esc(tr('EPSS {p}% chance of exploitation in the next 30 days', { p: pct.toFixed(2) }))}"><span class="fg-cells" aria-hidden="true">${cells}</span><span class="fg-v num">${pct >= 10 ? pct.toFixed(0) : pct.toFixed(1)}%</span></div>`;
}
function fgSla(r) {
  if (!r.sla_due_at) return `<span class="fg-sla muted">${esc(tr('no clock'))}</span>`;
  const d = (Date.parse(r.sla_due_at) - Date.now()) / 864e5;
  const txt = d < 0 ? tr('{n} d overdue', { n: Math.ceil(-d) }) : d < 3 ? tr('due in {n} d', { n: Math.max(1, Math.round(d)) }) : tr('in {n} d', { n: Math.round(d) });
  const lv = Number(r.escalation_level || 0);
  const dots = [1, 2, 3, 4].map(i => `<i${i <= lv ? ' class="on"' : ''}></i>`).join('');
  return `<span class="fg-sla ${d < 0 ? 'over' : d < 3 ? 'soon' : ''}">${FG_CLOCK}${esc(txt)}<span class="fg-esc" role="img" aria-label="${esc(tr('Escalation level {n} of 4', { n: lv }))}">${dots}</span></span>`;
}
function fgAvatar(name) {
  if (!name) return '<span class="fg-av fg-av-none" aria-hidden="true">–</span>';
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  const ini = name.split(/\s+/).filter(w => /^[A-Z]/.test(w)).map(w => w[0]).join('').slice(0, 2) || name[0].toUpperCase();
  return `<span class="fg-av" data-hue="${h % 4}" aria-hidden="true">${esc(ini)}</span>`;
}
function fgFactor(label, v) {
  return `<div class="fg-factor"><span>${esc(tr(label))}</span><span class="fg-bar"><i style="width:${Math.max(2, Number(v) || 0)}%"></i></span><b class="num">${v === null || v === undefined ? '—' : Math.round(v)}</b></div>`;
}

function fgRowName(r, by) {
  const cve = `<span class="mono">${esc(r.cve_id || '—')}</span>`;
  const asset = `<span>${esc(r.asset_name || r.title || '—')}</span>`;
  const name = by === 'cve' ? asset : by === 'asset' ? cve : `${cve} <span class="muted">${esc(tr('on'))}</span> ${asset}`;
  const where = [r.port && ('port ' + r.port), r.protocol, r.path].filter(Boolean).join(' · ');
  return `<span class="fg-t" data-no-i18n>${name}</span>${r.kev ? '<span class="pill pill-kev">KEV</span>' : ''}${where ? `<span class="fg-where small muted mono" data-no-i18n>${esc(where)}</span>` : ''}`;
}
function fgRow(r, by, i, selectable) {
  const sev = fgSev(r.severity);
  const team = r.owning_team_name || teamName(r.owning_team_id);
  return `<div class="fg-row" role="row" tabindex="-1" data-id="${esc(r.id)}" aria-expanded="false" style="--i:${Math.min(i, 30)}" data-sev="${sev}">
      <span class="fg-tree" role="presentation">${selectable ? `<input type="checkbox" class="fg-pick" data-pick="${esc(r.id)}" aria-label="${esc(tr('Select {t}', { t: r.title || r.id }))}">` : ''}</span>
      <span class="fg-c-sev" role="cell">${sevPill(r.severity)}</span>
      <span class="fg-c-name" role="cell">${fgRowName(r, by)}</span>
      <span class="fg-c-risk" role="cell">${fgRisk(r.risk_score, r.risk_level)}</span>
      <span class="fg-c-epss" role="cell">${fgEpss(r.epss_score)}</span>
      <span class="fg-c-cvss num" role="cell">${fmtScore(r.cvss_score)}</span>
      <span class="fg-c-sla" role="cell">${fgSla(r)}</span>
      <span class="fg-c-team" role="cell">${fgAvatar(team)}<span class="fg-team-t"><span data-no-i18n>${esc(team || tr('unowned'))}</span><span class="small muted">${esc(titleCase(r.state))}${r.assigned_user_name ? ' · <span data-no-i18n>' + esc(r.assigned_user_name) + '</span>' : ''}</span></span></span>
      <span class="fg-c-age num" role="cell">${r.age_days === null || r.age_days === undefined ? '—' : r.age_days + ' d'}</span>
    </div><div class="fg-det" data-det="${esc(r.id)}"><div></div></div>`;
}
function fgDetail(r) {
  const sla = r.sla_due_at ? fmtDay(r.sla_due_at) : tr('no clock');
  return `<div class="fg-det-in">
    <div><h4>${esc(tr('Why the risk is {n}', { n: r.risk_score === null || r.risk_score === undefined ? '—' : Math.round(r.risk_score) }))}</h4>
      ${fgFactor('Technical', r.technical_risk)}${fgFactor('Exploitability', r.exploitability_risk)}${fgFactor('Business', r.business_risk)}${fgFactor('Exposure', r.exposure_risk)}</div>
    <div><h4>${esc(tr('Finding'))}</h4><dl class="fg-kv">
      <dt>CVE</dt><dd class="mono" data-no-i18n>${esc(r.cve_id || '—')}</dd>
      <dt>${esc(tr('Asset'))}</dt><dd data-no-i18n>${esc(r.asset_name || '—')}</dd>
      <dt>${esc(tr('State'))}</dt><dd>${statePill(r.state)}</dd>
      <dt>CVSS</dt><dd class="num">${fmtScore(r.cvss_score)}</dd>
      <dt>EPSS</dt><dd class="num">${r.epss_score === null || r.epss_score === undefined ? '—' : fmtPct(r.epss_score, 2)}</dd></dl></div>
    <div><h4>${esc(tr('Ownership and SLA'))}</h4><dl class="fg-kv">
      <dt>${esc(tr('Owning team'))}</dt><dd data-no-i18n>${esc(r.owning_team_name || '—')}${r.owning_team_id && !r.assigned_team_id ? ` <span class="muted small">${esc(tr('(via asset)'))}</span>` : ''}</dd>
      <dt>${esc(tr('Assignee'))}</dt><dd data-no-i18n>${esc(r.assigned_user_name || tr('Unassigned'))}</dd>
      <dt>${esc(tr('Detected'))}</dt><dd>${fmtDay(r.detected_at)}</dd>
      <dt>${esc(tr('SLA due'))}</dt><dd>${esc(sla)}</dd>
      <dt>${esc(tr('Escalation'))}</dt><dd>${esc(tr('Level {n} of 4', { n: r.escalation_level || 0 }))}</dd></dl>
      <a class="btn btn-sm btn-primary mt-3" href="#/findings/${esc(r.id)}">${esc(tr('Open the finding'))}</a></div>
  </div>`;
}
function fgHead(g, by) {
  const sev = fgSev(g.severity);
  let title, sub;
  if (by === 'cve') {
    title = `<span class="mono fg-key" data-no-i18n>${esc(g.label || '—')}</span>`;
    const more = g.assets - (g.sample_assets || []).length;
    sub = `<span>${esc(tr(g.assets === 1 ? '{n} asset' : '{n} assets', { n: fmtNum(g.assets) }))}</span>`
      + (g.sample_assets || []).map(a => `<span class="fg-tag" data-no-i18n>${esc(a)}</span>`).join('')
      + (more > 0 ? `<span class="fg-tag">+${fmtNum(more)}</span>` : '');
  } else {
    title = by === 'severity' ? sevPill(g.key || 'none')
      : `<span class="fg-key" data-no-i18n>${esc(g.label || (by === 'team' ? tr('No owning team') : '—'))}</span>`;
    const c = g.severity_counts || {};
    const mix = SEV_ORDER.filter(s => c[s]).map(s => `<i data-sev="${s}" style="flex-grow:${c[s]}"></i>`).join('');
    sub = `<span>${esc(tr(g.count === 1 ? '{n} finding' : '{n} findings', { n: fmtNum(g.count) }))} · ${esc(tr(g.cves === 1 ? '{n} CVE' : '{n} CVEs', { n: fmtNum(g.cves) }))}</span>`
      + (by !== 'severity' ? `<span class="fg-mix" aria-hidden="true">${mix}</span><span class="muted">${SEV_ORDER.filter(s => c[s]).map(s => esc(fmtNum(c[s]) + ' ' + tr(s))).join(' · ')}</span>` : '');
  }
  const teams = (g.teams || []);
  const teamCell = teams.map(t => fgAvatar(t.name)).join('')
    + `<span class="fg-team-t" data-no-i18n>${esc(g.team_count === 1 ? (teams[0] && teams[0].name) || tr('No owning team') : tr('{n} teams', { n: g.team_count }))}</span>`;
  return `<div class="fg-h" role="row" tabindex="-1" aria-expanded="false" data-sev="${sev}">
      <span class="fg-rail" role="presentation"></span>
      <span class="fg-c-sev" role="cell">${by === 'severity' ? '' : sevPill(g.severity)}</span>
      <span class="fg-c-name fg-name" role="rowheader"><span class="fg-title"><span class="fg-caret">${FG_CARET}</span>${title}${g.kev ? '<span class="pill pill-kev">KEV</span>' : ''}</span><span class="fg-sub">${sub}</span></span>
      <span class="fg-c-risk" role="cell">${fgRisk(g.risk_score, g.risk_level)}</span>
      <span class="fg-c-epss" role="cell">${fgEpss(g.epss_score)}</span>
      <span class="fg-c-cvss num fg-strong" role="cell">${fmtScore(g.cvss_score)}</span>
      <span class="fg-c-sla" role="cell"><span class="fg-sla ${g.overdue ? 'over' : ''}">${FG_CLOCK}${esc(g.overdue ? tr('{n} overdue', { n: fmtNum(g.overdue) }) : tr('on time'))}</span></span>
      <span class="fg-c-team" role="cell">${teamCell}</span>
      <span class="fg-c-age num" role="cell">${g.age_days === null || g.age_days === undefined ? '—' : g.age_days + ' d'}</span>
    </div>`;
}

/* `query` is the page's API query (filters already mapped); `params` the
   address bar; `mk` builds a link that keeps every other parameter. */
async function findingsGrouped(host, { query, params, mk, selectable, onPick }) {
  const by = FG_BY.some(([k]) => k === params.get('by')) ? params.get('by') : 'cve';
  const order = FG_ORDERS.includes(params.get('order')) ? params.get('order') : 'risk';
  const base = Object.assign({}, query);
  delete base.order;
  const state = { page: 0, total: 0, groups: [] };
  const sortBtn = (k, label, extra = '') => `<a class="fg-sort${order === k ? ' on' : ''}" href="${esc(mk({ order: k === 'risk' ? '' : k }))}"${order === k ? ' aria-current="true"' : ''}${extra}>${esc(tr(label))}</a>`;
  host.innerHTML = `<div class="fg" role="treegrid" aria-label="${esc(tr('Findings grouped by {by}', { by: tr(FG_BY.find(([k]) => k === by)[1]) }))}" data-by="${by}">
      <div class="fg-colhead" role="row">
        <span></span><span role="columnheader">${esc(tr('Severity'))}</span>
        <span role="columnheader">${esc(tr({ cve: 'CVE / affected asset', asset: 'Asset / CVE', team: 'Team / finding', severity: 'Severity / finding' }[by]))}</span>
        <span role="columnheader">${sortBtn('risk', 'Risk')}</span>
        <span role="columnheader">${sortBtn('epss', 'EPSS')}</span>
        <span role="columnheader" class="fg-c-cvss">${sortBtn('cvss', 'CVSS')}</span>
        <span role="columnheader">${sortBtn('sla', 'SLA')}</span>
        <span role="columnheader" class="fg-c-team">${esc(tr('Owner'))}</span>
        <span role="columnheader" class="fg-c-age">${sortBtn('oldest', 'Age')}</span>
      </div>
      <div class="fg-list" id="fg-list"><div class="loading">${esc(tr('Loading…'))}</div></div>
      <div class="fg-foot" id="fg-foot"></div>
    </div>`;
  const list = $('#fg-list', host), foot = $('#fg-foot', host);

  function childQuery(g) {
    const q = Object.assign({}, base, { order: FG_ROW_ORDER[order] });
    if (by === 'cve') q.vulnerability_id = g.key;
    else if (by === 'asset') q.asset_id = g.key;
    else if (by === 'team') { if (g.key) q.owning_team_id = g.key; else q.unowned = 'true'; }
    else q.severity = g.key;
    return q;
  }
  async function loadRows(sec, g, page) {
    const inner = $('.fg-inner', sec);
    const data = pageOf(await get('/findings' + qs(Object.assign(childQuery(g), { page, size: FG_PAGE, limit: FG_PAGE, offset: (page - 1) * FG_PAGE }))));
    const start = (page - 1) * FG_PAGE;
    const html = data.items.map((r, i) => fgRow(r, by, start + i, selectable)).join('');
    const moreBtn = $('.fg-more', inner);
    if (moreBtn) moreBtn.remove();
    inner.insertAdjacentHTML('beforeend', html);
    data.items.forEach(r => { sec._rows.set(String(r.id), r); });
    const shown = start + data.items.length;
    if (shown < data.total) {
      inner.insertAdjacentHTML('beforeend', `<div class="fg-more"><button type="button" class="btn btn-sm" data-fg-more="${page + 1}">${esc(tr('Show {n} more of {left}', { n: Math.min(FG_PAGE, data.total - shown), left: fmtNum(data.total - shown) }))}</button></div>`);
    }
    if (onPick) onPick();
  }
  async function toggle(sec, open) {
    const g = state.groups[Number(sec.dataset.i)];
    const isOpen = sec.classList.contains('open');
    if (open === undefined) open = !isOpen;
    if (open === isOpen || (by === 'severity' && g.key === null)) return;
    const head = $('.fg-h', sec);
    head.setAttribute('aria-expanded', String(open));
    sec.classList.toggle('open', open);
    if (open && !sec._rows) {
      sec._rows = new Map();
      $('.fg-inner', sec).innerHTML = '';
      try { await loadRows(sec, g, 1); } catch (e) { $('.fg-inner', sec).innerHTML = `<p class="small muted fg-err">${esc(e.detail || tr('Could not load these findings.'))}</p>`; }
    }
    if (!open) {
      const top = sec.getBoundingClientRect().top, bar = (($('.topbar') || {}).offsetHeight) || 0;
      if (top < bar) window.scrollBy({ top: top - bar - 8, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    }
  }
  function toggleRow(row) {
    const sec = row.closest('.fg-g');
    const r = sec && sec._rows && sec._rows.get(row.dataset.id);
    const det = row.nextElementSibling;
    if (!r || !det) return;
    const open = row.getAttribute('aria-expanded') !== 'true';
    $$('.fg-row[aria-expanded="true"]', host).forEach(o => { if (o !== row) { o.setAttribute('aria-expanded', 'false'); o.classList.remove('sel'); o.nextElementSibling.classList.remove('open'); } });
    if (open) det.firstElementChild.innerHTML = fgDetail(r);
    row.setAttribute('aria-expanded', String(open));
    row.classList.toggle('sel', open);
    requestAnimationFrame(() => det.classList.toggle('open', open));
  }
  async function loadGroups() {
    state.page += 1;
    const data = await get('/findings/groups' + qs(Object.assign({}, base, { by, order, page: state.page, size: FG_PAGE })));
    state.total = data.total;
    if (state.page === 1) list.innerHTML = '';
    const first = state.groups.length;
    state.groups.push(...data.items);
    list.insertAdjacentHTML('beforeend', data.items.map((g, j) => `<section class="fg-g" data-i="${first + j}">${fgHead(g, by)}<div class="fg-b"><div class="fg-inner"></div></div></section>`).join(''));
    if (!state.groups.length) {
      list.innerHTML = `<div class="empty"><strong>${esc(tr('No findings match these filters'))}</strong><p class="small muted">${esc(tr('The list itself is not empty — clear the filters to see it.'))}</p></div>`;
    }
    const shown = state.groups.length;
    foot.innerHTML = `<span class="small muted">${esc(tr('{f} findings in {g} groups', { f: fmtNum(data.findings), g: fmtNum(data.total) }))}</span>`
      + (shown < data.total ? `<button type="button" class="btn btn-sm" id="fg-more-groups">${esc(tr('Show {n} more groups', { n: Math.min(FG_PAGE, data.total - shown) }))}</button>` : '');
    // The first group opens on its own: the page lands on work, not on a
    // list of folders.
    if (state.page === 1 && state.groups.length && !(by === 'severity' && state.groups[0].key === null)) toggle($('.fg-g', list), true);
  }

  host.onclick = async e => {
    if (e.target.closest('a, input, label')) return;
    const more = e.target.closest('[data-fg-more]');
    if (more) { more.disabled = true; const sec = more.closest('.fg-g'); try { await loadRows(sec, state.groups[Number(sec.dataset.i)], Number(more.dataset.fgMore)); } catch (ex) { err(ex.detail); more.disabled = false; } return; }
    if (e.target.closest('#fg-more-groups')) { e.target.closest('button').disabled = true; try { await loadGroups(); } catch (ex) { err(ex.detail); } return; }
    const h = e.target.closest('.fg-h');
    if (h) { fgFocus(h); toggle(h.parentElement); return; }
    const row = e.target.closest('.fg-row');
    if (row) { fgFocus(row); toggleRow(row); }
  };
  host.onchange = e => { if (e.target.matches('[data-pick]') && onPick) onPick(); };
  function fgItems() { return $$('.fg-h, .fg-g.open .fg-row', host); }
  function fgFocus(el) { $$('.fg [tabindex="0"]', host).forEach(x => { x.tabIndex = -1; }); el.tabIndex = 0; el.focus({ preventScroll: false }); }
  host.onkeydown = e => {
    const cur = document.activeElement;
    if (!cur || !cur.matches('.fg-h, .fg-row')) return;
    const items = fgItems(), i = items.indexOf(cur);
    if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); if (items[i + 1]) fgFocus(items[i + 1]); }
    else if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); if (i > 0) fgFocus(items[i - 1]); }
    else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); if (cur.matches('.fg-h')) toggle(cur.parentElement); else toggleRow(cur); }
    else if (e.key === 'ArrowRight' && cur.matches('.fg-h')) { e.preventDefault(); toggle(cur.parentElement, true); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); if (cur.matches('.fg-h')) toggle(cur.parentElement, false); else fgFocus($('.fg-h', cur.closest('.fg-g'))); }
    else if (e.key === 'Escape' && cur.matches('.fg-row') && cur.getAttribute('aria-expanded') === 'true') { e.preventDefault(); toggleRow(cur); }
  };
  try { await loadGroups(); } catch (e) { list.innerHTML = `<div class="empty"><strong>${esc(tr('The grouped view could not be loaded.'))}</strong><p class="small muted">${esc(e.detail || '')}</p><p><a href="${esc(mk({ layout: 'list', order: '' }))}">${esc(tr('Open the list instead'))}</a></p></div>`; }
  const first = $('.fg-h', host);
  if (first) first.tabIndex = 0;
}

function listView({ title, blurb, endpoint, cols: colsOpt, filters: filtersOpt = [], detail, actions = '',
                   emptyHint, bulk = null, onBulk = null, showScope = false, mapQuery = null,
                   /* `savedEntity` opts this list into saved views: the chips row and
                      the Save button. `setup` is what to show when the list is empty
                      AND unfiltered -- see notConfigured(). */
                   savedEntity = null, setup = [],
                   /* `extraParams`: API filters a saved view or a link may carry that
                      have no control in the form (kev, exposure, order...). Read from
                      the address bar and shown as "Also filtered by", never silently. */
                   extraParams = [],
                   /* (0.45.0) `defaultOrder`: the `order` the endpoint applies when
                      none is sent, so its header shows as sorted on a bare list.
                      Columns opt in with `sort: '<order value>'`. `rowLabel(r)`
                      names a row's checkbox. */
                   defaultOrder = null, rowLabel = null,
                   /* (0.48.0) `grouped`: the list can also be shown rolled up
                      (findingsGrouped). It is the default; `?layout=list` is
                      the flat table with its pager. */
                   grouped = false }) {
  /* (0.75.0) `cols` and `filters` may be functions: the Assets list adds a
     column (and its filter) per synced field the operator picked. A column
     with `filter: '<name>'` shows that filter in its own header cell. */
  /* `blurb` and `setup` accept a function. Both can name the VEYRS scanner,
     and whether that page exists is tenant state read at login -- long after
     this object literal was evaluated at module load. A plain string would be
     frozen with the scanner in it for the life of the tab. */
  const lazy = v => (typeof v === 'function' ? v() : v);
  return async (view, parts, params) => {
    if (parts.length && detail) return detail(view, parts, params);
    const cols = lazy(colsOpt), filters = lazy(filtersOpt);
    const limit = Number(params.get('limit') || 50);
    const offset = Number(params.get('offset') || 0);
    const q = {};
    filters.forEach(f => { const v = params.get(f.name); if (v) q[f.name] = v; });
    extraParams.forEach(n => { const v = params.get(n); if (v) q[n] = v; });
    // 0.50.5: a list with sortable columns sends its order -- only a key one
    // of its columns names, so a stale or hand-typed one never reaches the API.
    const ord = params.get('order');
    if (ord && q.order === undefined && sortKeys(cols).includes(ord)) q.order = ord;
    const extraOn = extraParams.filter(n => q[n] !== undefined);
    const query = mapQuery ? mapQuery(Object.assign({}, q)) : q;
    const layout = grouped && params.get('layout') !== 'list' ? 'grouped' : 'list';
    // Grouped, this request only answers "is the list empty?": one row, and
    // no `order` (the grouped orders include `count`, which the list refuses).
    const listQuery = layout === 'grouped'
      ? Object.fromEntries(Object.entries(query).filter(([k]) => k !== 'order')) : query;
    // The API speaks two pagination dialects: most list routers take page/size,
    // a few (users, audit, agents, teams, imports) take limit/offset. Unknown
    // query params are ignored server-side, so sending BOTH is correct for
    // either dialect — sending only limit/offset silently pinned every
    // page/size list to its first page.
    const data = pageOf(await get(endpoint + qs(Object.assign(layout === 'grouped'
      ? { limit: 1, offset: 0, page: 1, size: 1 }
      : { limit, offset, page: Math.floor(offset / limit) + 1, size: limit }, listQuery))));
    const base = '#/' + location.hash.slice(2).split('?')[0].split('/')[0];
    const mk = (o) => base + qs(Object.assign({}, Object.fromEntries(params), o));
    // Options may be a function so a filter can be built from live data (the
    // team list). Resolved here, once, rather than baked in at registration.
    const resolved = await Promise.all(filters.map(async f =>
      Object.assign({}, f, { options: typeof f.options === 'function' ? await f.options() : f.options })));
    if (showScope) await teams();      // names for the banner
    // The starter views are seeded on first visit (GET /saved-views?seed=true,
    // once per user: services/views.seed_defaults) where the chips are shown.
    if (savedEntity) await loadViews({ seed: true });
    // The sort order is not a filter: an empty list sorted by SLA is still
    // "nothing in findings yet", not "no records match".
    const filtered = Object.keys(q).some(k => k !== 'order');
    // Past the last page (a stale bookmark, a list that shrank): go to the
    // last real one instead of rendering "5001–2012 of 2,012" over nothing.
    if (layout === 'list' && data.total > 0 && offset >= data.total) {
      location.replace(mk({ offset: lastOffset(data.total, limit) || '' }));
      return;
    }
    // The saved view these filters ARE, when it is the caller's own: it can be
    // renamed or deleted from here (shared views are read-only to others).
    const ownView = savedEntity ? (savedViews.items || []).find(v =>
      v.entity === savedEntity && v.is_mine && sameFilters(v.filters, q)) : null;
    // (0.45.0) An empty AND unfiltered list is a setup question, not a
    // search: no filter bar to narrow nothing, no pager over zero rows.
    const unconfigured = data.total === 0 && !filtered;

    /* The filter bar (0.45.0): one behaviour everywhere. A select applies
       the moment it changes (as Recent changes and the Risk Register always
       did), a text field applies on Enter, every control is named, and the
       rarely used ones fold under "More filters" so the bar stays one row. */
    const inHead = new Set(cols.map(c => c.filter).filter(Boolean));
    const anyText = tr('Any'), filterText = tr('Filter…');
    const control = f => f.options
      ? `<select name="${esc(f.name)}" form="filters" aria-label="${esc(f.label)}"><option value="">${inHead.has(f.name) ? esc(anyText) : `${esc(f.label)}: any`}</option>
          ${f.options.map(o => `<option value="${esc(o.value ?? o)}" ${params.get(f.name) === String(o.value ?? o) ? 'selected' : ''}>${esc(o.label ?? titleCase(o))}</option>`).join('')}</select>`
      : `<input name="${esc(f.name)}" form="filters" type="search" aria-label="${esc(f.label)}" placeholder="${esc(inHead.has(f.name) ? filterText : f.label)}" value="${esc(params.get(f.name) || '')}"${f.suggest ? ` list="fl-${f.name}" autocomplete="off"` : ''}>${f.suggest
          ? `<datalist id="fl-${f.name}">${[...new Set(f.suggest(data.items).filter(Boolean))].sort().map(v => `<option value="${esc(v)}">`).join('')}</datalist>` : ''}`;
    const main = resolved.filter(f => !f.more && !inHead.has(f.name)), more = resolved.filter(f => f.more && !inHead.has(f.name));
    const byName = Object.fromEntries(resolved.map(f => [f.name, f]));
    const headCols = cols.map(c => (c.filter && byName[c.filter] ? Object.assign({}, c, { headExtra: control(byName[c.filter]) }) : c));
    const moreOn = more.filter(f => params.get(f.name)).length;
    const filterBar = resolved.length && !unconfigured ? `<form class="filters" id="filters" role="search" aria-label="Filter ${esc(title.toLowerCase())}">
        ${main.map(control).join('')}
        ${filtered ? `<a class="btn btn-sm btn-ghost" href="${base}">Clear filters</a>` : ''}
        ${more.length ? `<details class="more-filters"${moreOn ? ' open' : ''}>
          <summary>More filters${moreOn ? ` <span class="count">${moreOn}</span>` : ''}</summary>
          <div class="more-filters-body">${more.map(control).join('')}</div></details>` : ''}
        <button type="submit" hidden>Apply</button></form>` : '';
    /* What a saved view or a link carries beyond the form, in words, each
       one removable on its own -- `kev=true order=sla` was code, not a
       sentence. The sort order is shown on the column header instead. */
    const extraChips = extraOn.filter(n => n !== 'order');
    const extraBar = extraChips.length ? `<div class="extra-filters small" role="group" aria-label="Also filtered by">
        <span class="muted">Also filtered by</span>
        ${extraChips.map(n => `<a class="chip chip-x" href="${esc(mk({ [n]: '', offset: '' }))}" aria-label="${esc(extraLabel(n, q[n]))} — remove this filter">${esc(extraLabel(n, q[n]))}<span aria-hidden="true">✕</span></a>`).join('')}
        <a class="small" href="${base}">Clear all</a></div>` : '';
    const curBy = FG_BY.some(([k]) => k === params.get('by')) ? params.get('by') : 'cve';
    const layoutBar = grouped && !unconfigured ? `<div class="fg-toolbar" role="group" aria-label="${esc(tr('Layout'))}">
        <div class="seg" role="group" aria-label="${esc(tr('Layout'))}">
          <a class="btn-seg" href="${esc(mk({ layout: '', offset: '' }))}"${layout === 'grouped' ? ' aria-current="true"' : ''}>${esc(tr('Grouped'))}</a>
          <a class="btn-seg" href="${esc(mk({ layout: 'list', offset: '', order: q.order === 'count' ? '' : (q.order || '') }))}"${layout === 'list' ? ' aria-current="true"' : ''}>${esc(tr('List'))}</a>
        </div>
        ${layout === 'grouped' ? `<span class="small muted">${esc(tr('Group by'))}</span>
        <div class="seg" role="group" aria-label="${esc(tr('Group by'))}">
          ${FG_BY.map(([k, l]) => `<a class="btn-seg" href="${esc(mk({ by: k === 'cve' ? '' : k }))}"${curBy === k ? ' aria-current="true"' : ''}>${esc(tr(l))}</a>`).join('')}
        </div>` : ''}
      </div>` : '';
    const sort = sortKeys(cols).length ? {
      current: q.order || defaultOrder,
      href: k => mk({ order: k === defaultOrder ? '' : k, offset: '' }),
    } : null;

    view.innerHTML = `
      <div class="page-head"><div><h1>${esc(title)}</h1><p>${lazy(blurb)}</p></div>
        <div class="page-actions">${savedEntity
          ? `<button class="btn btn-sm" data-save-view>Save this view</button>` : ''}${ownView
          ? `<button class="btn btn-sm" data-rename-view>Rename view</button>
             <button class="btn btn-sm" data-delete-view>Delete view</button>` : ''}${typeof actions === 'function' ? actions() : actions}</div></div>
      ${showScope ? scopeBanner() : ''}
      ${filterBar}
      ${extraBar}
      ${savedEntity ? viewChips(savedEntity, q) : ''}
      ${layoutBar}
      ${unconfigured
        ? notConfigured({ title: `Nothing in ${title.toLowerCase()} yet`, hint: emptyHint || '', steps: lazy(setup) })
        : layout === 'grouped' ? '<div id="fg-host"></div>'
        : table(headCols, data.items, {
            emptyTitle: filtered ? 'No records match these filters' : 'No records',
            emptyHint: filtered ? 'The list itself is not empty — clear the filters to see it.' : (emptyHint || ''),
            onRow: !!detail, selectable: !!bulk, list: true, caption: title, sort, rowLabel,
            keepHead: !!filterBar && headCols.some(c => c.headExtra) })}
      ${bulk ? `<div class="bulk-bar" id="bulk-bar" hidden>
        <span id="bulk-count" class="mono"></span>
        ${bulk.map(b => `<button class="btn btn-sm ${b.cls || ''}" data-bulk="${esc(b.act)}">${esc(b.label)}</button>`).join('')}
      </div>` : ''}
      ${unconfigured || layout === 'grouped' ? '' : pager({ total: data.total, offset: data.offset, limit: data.limit || limit, mk, noun: title.toLowerCase() })}`;

    fitTables(view);
    const f = $('#filters', view);
    if (f) {
      f.onsubmit = e => {
        e.preventDefault();
        const o = {};
        // f.elements, not a query inside the form: the header filters sit in
        // the table and join the form through form="filters".
        [...f.elements].forEach(i => { if (i.name && i.value) o[i.name] = i.value; });
        // The parameters without a control (kev, order...) survive a filter
        // change: narrowing by severity must not silently drop "known exploited".
        extraOn.forEach(n => { o[n] = q[n]; });
        location.hash = base + qs(Object.assign(o, { limit }));
      };
      [...f.elements].filter(i => i.tagName === 'SELECT').forEach(s => { s.onchange = () => f.requestSubmit(); });
    }
    if (detail) $$('tbody tr.clickable', view).forEach(tr => {
      tr.onclick = () => { if (tr.dataset.id) location.hash = base + '/' + tr.dataset.id; };
    });
    if (bulk && onBulk && layout === 'list') wireSelection(view, (act, ids) => onBulk(act, ids, render));
    const fgHost = $('#fg-host', view);
    if (fgHost) {
      // Rows arrive as groups open, so the selection is read at click time.
      const bar = $('#bulk-bar', view);
      const picked = () => $$('[data-pick]:checked', view).map(i => i.dataset.pick);
      const onPick = bar ? () => {
        const n = picked().length;
        bar.hidden = n === 0;
        const label = $('#bulk-count', bar);
        if (label) label.textContent = n === 1 ? '1 selected' : n + ' selected';
      } : null;
      if (bar && onBulk) $$('[data-bulk]', bar).forEach(b => { b.onclick = () => onBulk(b.dataset.bulk, picked(), render); });
      await findingsGrouped(fgHost, { query, params, mk, selectable: !!bulk, onPick });
    }
    const saveBtn = $('[data-save-view]', view);
    if (saveBtn) saveBtn.onclick = () => saveViewDialog(savedEntity, q).then(v => { if (v) render(); });
    const renameBtn = $('[data-rename-view]', view);
    if (renameBtn) renameBtn.onclick = () => saveViewDialog(savedEntity, q, { existing: ownView }).then(v => { if (v) render(); });
    const deleteBtn = $('[data-delete-view]', view);
    if (deleteBtn) deleteBtn.onclick = () => deleteViewDialog(ownView).then(done => { if (done) location.hash = base; });
    const chipRow = $('.view-chips', view);
    if (chipRow) chipRow.onclick = e => {
      const b = e.target.closest('[data-view]');
      if (!b) return;
      const v = (savedViews.items || []).find(x => x.id === b.dataset.view);
      // Replace the filters wholesale rather than merging: a view is a
      // complete question, and merging it into whatever was already in the
      // address bar produces a query nobody saved and nobody can name.
      if (v) location.hash = base + qs(Object.assign({ limit }, v.filters));
    };
  };
}

/* ── Ownership dialogs ──────────────────────────────────────────────────
 * One dialog shape for both estates. "Leave unchanged" is the default and
 * "Clear the owner" is a separate, explicit choice, mirroring the API: an
 * omitted field and an explicit null are different requests, because a client
 * that forgets a field must never be able to orphan 500 rows silently.
 */
async function assignDialog({ title, note, extraUser = false }) {
  const rows = await teams();
  if (!rows.length) { err('No teams exist yet, or your role cannot read them.'); return null; }
  const r = await modal({
    title,
    body: `<p class="muted small">${esc(note)}</p>
      <div><label>Team</label><select name="team">
        <option value="">Leave unchanged</option>
        <option value="__clear__">— Clear the owner —</option>
        ${rows.map(t => `<option value="${esc(t.id)}">${esc(t.name || t.slug)}</option>`).join('')}
      </select></div>
      ${extraUser ? `<div><label>Reason (recorded on each finding)</label>
        <input name="reason" placeholder="owner confirmed during triage"></div>` : ''}`,
    actions: [{ label: 'Assign' }],
  });
  if (!r) return null;
  if (!r.team) { err('Nothing selected — no change was made.'); return null; }
  return r;
}

/* ── Vulnerability scanner ────────────────────────────── */

// A tool "version" is whatever the binary printed. nuclei writes its banner
// through a coloured logger, so the declared string arrives carrying ANSI
// escapes that render as `[34mINF[0m]` inside a table cell. The runner and the
// API both strip them now; this keeps rows declared BEFORE that fix readable
// without rewriting stored data.
function toolVersion(raw) {
  if (!raw) return { short: '—', full: '' };
  const flat = String(raw)
    .replace(/\x1B\[[0-9;]*[A-Za-z]/g, '')
    .replace(/[\x00-\x1F\x7F]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!flat) return { short: '—', full: '' };
  const m = flat.match(/v?\d+\.\d+[\w.+-]*/);
  return { short: m ? m[0] : flat.slice(0, 28), full: flat };
}

// Three missed check-ins. Below that a restart looks like an outage; above it,
// a dead runner looks alive - and a queued job that nobody will ever claim is
// the most expensive kind of silence this page exists to break.
const RUNNER_STALE_MS = 15 * 60 * 1000;

function scanDuration(from, to) {
  if (!from || !to) return '—';
  const s = Math.round((Date.parse(to) - Date.parse(from)) / 1000);
  if (!isFinite(s) || s < 0) return '—';
  return s < 60 ? s + 's' : Math.floor(s / 60) + 'm ' + String(s % 60).padStart(2, '0') + 's';
}

function scanBytes(n) {
  if (n === null || n === undefined) return '—';
  if (n < 1024) return fmtNum(n) + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' kB';
  return (n / 1048576).toFixed(1) + ' MB';
}

// `statePill` maps FINDING states; a job's are a different vocabulary and the
// distinction that matters most (succeeded vs failed) is exactly the one it
// would flatten into the same grey.
const JOB_STATE_CLASSES = ['queued', 'leased', 'running', 'succeeded', 'failed', 'cancelled', 'expired'];
function jobStatePill(state) {
  const s = String(state || '').toLowerCase();
  return `<span class="pill ${JOB_STATE_CLASSES.includes(s) ? 'st-' + s : 'st-neutral'}">${esc(titleCase(state))}</span>`;
}

// Correlation is not a scanner. It reads the inventory against the CVE
// dictionary and never touches the host, so counting it beside nuclei under a
// "scanners" heading overstates how much of the estate has actually been
// looked at.
const CORRELATION_PRODUCER = 'veyrs-correlation';

route('scanner', async (view) => {
  const fail = (e) => ({ error: e });
  const [agents, queue, jobs, tech, importers, runs, mode] = await Promise.all([
    get('/agents?limit=50').then(pageOf).catch(fail),
    get('/agents/jobs/summary').catch(fail),
    get('/agents/jobs?limit=12').then(pageOf).catch(fail),
    get('/dashboard/technical').catch(fail),
    get('/integrations/importers').catch(fail),
    get('/integrations/imports?limit=1').then(pageOf).catch(fail),
    get('/scanning').catch(fail),
  ]);
  const okOf = (r) => (r && !r.error) ? r : null;
  const agentPage = okOf(agents);
  const agentRows = agentPage ? agentPage.items : [];
  const agentsRefused = agents && agents.error && agents.error.status === 403;

  const tools = agentRows.flatMap(a => (a.tools || []).map(t => ({ ...t, agentName: a.name || a.slug })));
  const beats = agentRows.map(a => a.last_heartbeat_at || a.last_seen_at).filter(Boolean).sort();
  const lastBeat = beats.length ? beats[beats.length - 1] : null;
  const stale = agentRows.length > 0 && (!lastBeat || (Date.now() - Date.parse(lastBeat)) > RUNNER_STALE_MS);

  const jobPage = okOf(jobs);
  const jobRows = jobPage ? jobPage.items : [];
  const finished = jobRows.map(j => j.finished_at).filter(Boolean).sort();
  const lastScan = finished.length ? finished[finished.length - 1] : null;
  const q = okOf(queue) || {};
  const queued = (q.queued || 0) + (q.leased || 0);

  const breakdown = (okOf(tech) || {}).scanner_breakdown || [];
  const scanned = breakdown.filter(r => (r.scanner || '') !== CORRELATION_PRODUCER);
  const correlated = breakdown.filter(r => (r.scanner || '') === CORRELATION_PRODUCER);
  const sum = (rows) => rows.reduce((a, r) => a + (r.findings ?? r.count ?? 0), 0);
  const nScanned = sum(scanned);
  const nCorrelated = sum(correlated);

  const formats = (okOf(importers) || {}).formats || [];
  const nRuns = okOf(runs) ? runs.total : null;

  const queueBits = okOf(queue)
    ? Object.entries(q).filter(([k, v]) => typeof v === 'number' && v > 0 && k !== 'active' && k !== 'terminal')
        .map(([k, v]) => `<span class="pill ${JOB_STATE_CLASSES.includes(k) ? 'st-' + k : 'st-neutral'}">${esc(titleCase(k))}: ${fmtNum(v)}</span>`).join(' ')
    : '';

  view.innerHTML = `
    <div class="page-head"><div><h1>Vulnerability scanner</h1>
      <p>VEYRS never scans from the console. An <strong>enrolled agent</strong> pulls authorised jobs,
         runs the scanner on its own host and uploads the raw output for parsing — so the platform holds
         no target credentials and no ability to run a command of its own choosing. This page is the whole
         picture: which engines exist, how a scan is built, when one last ran, and what it produced.</p></div>
      <div class="page-actions">
        <a class="btn" href="#/integrations?tab=import">Import scan results</a>
        <a class="btn" href="#/findings">Findings</a></div></div>

    ${(okOf(mode) && mode.active_scanning_enabled === false) ? `<div class="scope-banner" role="status">
      <strong>Active scanning is off — this deployment is ingest-only</strong>
      <span>VEYRS is not probing anything: jobs cannot be queued and agents cannot claim work.
      Findings still arrive from uploads, scanner connectors and agent results, and everything below
      the scan itself — triage, ownership, SLA, tickets, traceability — is unaffected.
      ${can('settings:admin') ? '<a href="#/admin?tab=scanning">Change it in Administration &rarr; Scanning</a>.' : 'An administrator can change it in Administration &rarr; Scanning.'}</span></div>` : ''}

    ${agentsRefused ? `<div class="scope-banner" role="status"><strong>Estate-wide screen</strong>
      <span>Agents, jobs and scan output are not divided by team, so a team-restricted identity is refused
      rather than served an unfiltered view. Ask an administrator for <em>agent:read</em> without a team
      restriction to see this page.</span></div>` : ''}

    ${stale ? `<div class="scope-banner" role="status" style="border-left-color:var(--veyrs-high);border-color:color-mix(in srgb,var(--veyrs-high) 30%,transparent);background:color-mix(in srgb,var(--veyrs-high) 6%,var(--surface))">
      <strong>No runner has checked in.</strong>
      <span>${esc(tr(queued
        ? 'The last heartbeat was {date}. An agent that is not checking in declares no engines and claims no jobs, and {n} job(s) are waiting in the queue for one — anything scheduled now will sit unclaimed rather than fail. Check'
        : 'The last heartbeat was {date}. An agent that is not checking in declares no engines and claims no jobs — anything scheduled now will sit unclaimed rather than fail. Check',
      { date: fmtDate(lastBeat), n: fmtNum(queued) }))}
      <code class="mono">veyrs-agent</code> on the runner host and the <code class="mono">VEYRS_URL</code>
      in its environment file.</span></div>` : ''}

    <div class="grid cols-4">
      <div class="card stat"><span class="label">Runner</span>
        <span class="value">${fmtNum(agentRows.length)}</span>
        <span class="hint">${agentRows.length
          ? esc(agentRows.map(a => a.name || a.slug).join(', ')) : 'None enrolled'}</span></div>
      <div class="card stat ${stale ? 'warn' : ''}"><span class="label">Last check-in</span>
        <span class="value t-lg" title="${esc(fmtDate(lastBeat))}">${esc(fmtAgo(lastBeat))}</span>
        <span class="hint">${lastBeat ? esc(fmtDate(lastBeat)) + ' · ' : ''}${agentRows.length ? esc(titleCase(agentRows[0].status || 'unknown')) : '—'}</span></div>
      <div class="card stat"><span class="label">Last scan finished</span>
        <span class="value t-lg" title="${esc(fmtDate(lastScan))}">${esc(fmtAgo(lastScan))}</span>
        <span class="hint">${lastScan ? esc(fmtDate(lastScan)) + ' · ' : ''}${okOf(queue) ? esc(tr('{done} completed · {active} active', { done: fmtNum(q.terminal ?? 0), active: fmtNum(q.active ?? 0) })) : '—'}</span></div>
      <div class="card stat"><span class="label">Findings from a scan</span>
        <span class="value">${fmtNum(nScanned)}</span>
        <span class="hint">${fmtNum(nCorrelated)} more came from correlation, not a scan</span></div>
    </div>

    <div class="grid cols-2 mt-4">
      <div class="card"><h2>Engines on the runner</h2>
        ${tools.length ? table([
          { label: 'Engine', cell: r => `<strong>${esc(r.name)}</strong>` },
          { label: 'Version', cell: r => `<span class="mono" title="${esc(toolVersion(r.tool_version).full)}">${esc(toolVersion(r.tool_version).short)}</span>` },
          { label: 'Parser', cell: r => `<span class="mono small">${esc(r.parser || '—')}</span>` },
          { label: 'Profiles', cell: r => (r.profiles || []).map(p => `<span class="pill st-neutral">${esc(p)}</span>`).join(' ') || '—' },
          { label: 'Authorised', cell: r => r.enabled
              ? '<span class="pill st-verified">Yes</span>'
              : '<span class="pill st-neutral">No — declared only</span>' },
          { label: 'Declared', cell: r => fmtDate(r.declared_at) },
        ], tools) : `<p class="small muted">${agentsRefused
          ? 'Your role cannot read agents.'
          : 'No engine declared. A runner reports only the binaries it can actually find on its PATH, so an engine missing from this table is not installed — queueing a job for it would wait forever.'}</p>`}
        <p class="small muted mt-2">The runner declares only what is on its PATH, and a
          declaration is <strong>not</strong> an authorisation: an operator has to enable an engine before a
          job of that type can be claimed. Installing a binary can never widen what VEYRS may run.</p></div>

      <div class="card"><h2>Scan queue</h2>
        ${queueBits ? `<p class="row gap-2">${queueBits}</p>`
          : '<p class="small muted">The queue is empty — no scan has ever been requested, or your role cannot read it.</p>'}
        <dl class="kv mt-3">
          <dt>Target allow-list</dt><dd>${agentRows.length
            ? agentRows.map(a => (a.allowed_targets || []).map(t => `<span class="pill st-neutral mono">${esc(t)}</span>`).join(' ') || '<em>empty — the agent can run nothing</em>').join(' ')
            : '—'}</dd>
          <dt>Denied</dt><dd>${agentRows.length
            ? (agentRows.flatMap(a => a.denied_targets || []).map(t => `<span class="pill sev-critical mono">${esc(t)}</span>`).join(' ') || 'none')
            : '—'}</dd>
          <dt>Must match an asset</dt><dd>${agentRows.length ? (agentRows[0].require_asset_match ? 'Yes' : 'No') : '—'}</dd>
          <dt>Concurrency · lease</dt><dd>${agentRows.length
            ? `${fmtNum(agentRows[0].max_concurrency)} job(s) · ${fmtNum(agentRows[0].lease_seconds)}s` : '—'}</dd>
          <dt>Runner host</dt><dd>${agentRows.length
            ? `${esc(agentRows[0].hostname || '—')} <span class="small muted">${esc(agentRows[0].platform || '')}</span>` : '—'}</dd>
          <dt>Agent version</dt><dd class="mono">${agentRows.length ? esc(agentRows[0].agent_version || '—') : '—'}</dd>
        </dl></div>
    </div>

    <div class="card mt-4"><h2>How a scan is built and run</h2>
      <div class="guide-chain" style="margin:0 0 14px">
        <div class="chain-node"><span class="chain-step">1</span><b>Claim</b><span class="chain-sub">the agent asks for work</span></div>
        <div class="chain-arrow">→</div>
        <div class="chain-node"><span class="chain-step">2</span><b>Authorise</b><span class="chain-sub">allow-list checked again, locally</span></div>
        <div class="chain-arrow">→</div>
        <div class="chain-node"><span class="chain-step">3</span><b>Probe</b><span class="chain-sub">is the target reachable from here</span></div>
        <div class="chain-arrow">→</div>
        <div class="chain-node"><span class="chain-step">4</span><b>Run</b><span class="chain-sub">argv from a fixed template, no shell</span></div>
        <div class="chain-arrow">→</div>
        <div class="chain-node"><span class="chain-step">5</span><b>Import</b><span class="chain-sub">raw output parsed into findings</span></div>
      </div>
      <ul class="small guide-list">
        <li><strong>The server never sends a command line.</strong> A job is
          <code class="mono">{tool, target, profile, params}</code>. The argument vector is assembled on the
          runner, by the builder registered for that engine, from a fixed template — a key the builder does
          not recognise is dropped, not passed through. A compromised or impersonated VEYRS cannot turn the
          agent into a remote shell.</li>
        <li><strong>No shell, ever.</strong> The process is spawned with an argument list, never a string,
          so there is no interpolation anywhere near execution.</li>
        <li><strong>The allow-list is enforced twice</strong> — once by VEYRS when the job is queued and
          again by the agent against its own local configuration at claim time. A refusal by the local
          operator does <em>not</em> requeue the job: another agent may legitimately be authorised for that
          target, and retrying here would only burn the attempts.</li>
        <li><strong>Reachability is probed before scanning</strong>, over TCP and with the host's own
          resolver. That evidence is deliberately taken outside the scanner: when the probe connects and the
          scan then reports nothing, the disagreement is itself the finding — typically split-horizon DNS.</li>
        <li><strong>Rate limit, timeout and template tags are clamped.</strong> Tags are restricted to a
          fixed set; an arbitrary template directory supplied by the server would be remote code execution
          under another name.</li>
        <li><strong>Output is streamed, then uploaded whole.</strong> Progress lines arrive as job events
          while the scan runs and the lease is extended periodically; at the end the raw report file is
          posted and handed to the same importer used for a manual upload, producing an auditable import
          run.</li>
      </ul></div>

    <div class="grid cols-2 mt-4">
      <div class="card"><h2>What a scan can see</h2>
        <p class="small muted">Remote and unauthenticated. It never logs in, so it sees exactly what the
          host exposes to the network:</p>
        <ul class="small guide-list">
          <li><strong>CVEs</strong> — responses fingerprinting a version with known vulnerabilities.</li>
          <li><strong>Exposures</strong> — <code class="mono">.git</code>, <code class="mono">.env</code>,
            backups, admin panels and config files reachable without authentication.</li>
          <li><strong>Misconfiguration</strong> — headers, TLS, directory listing, unchanged defaults.</li>
          <li>Banners, detected technologies and default endpoints — informational, and usually the bulk
            of the volume.</li>
        </ul></div>
      <div class="card"><h2>What it cannot see</h2>
        <p class="small muted">The gap this page exists to make visible:</p>
        <ul class="small guide-list">
          <li><strong>Installed packages and patch level.</strong> That comes from the agent's inventory
            report, which is a separate function and off unless a target is configured for it.</li>
          <li><strong>Anything behind authentication</strong> — internal configuration, local users,
            file permissions.</li>
          <li><strong>Hosts outside the allow-list</strong>, and hosts nobody has queued a job for. There is
            <strong>no discovery</strong>: one job scans one named target.</li>
          <li><strong>Anything at all on a schedule.</strong> Scans run when a job is requested; the nightly
            timer feeds the CVE, EPSS, KEV and CWE dictionaries, it does not scan.</li>
        </ul></div>
    </div>

    <div class="card mt-4"><h2>Recent scans</h2>
      ${jobRows.length ? table([
        { label: 'Requested', cell: r => fmtDate(r.created_at) },
        { label: 'Engine', cell: r => `<strong>${esc(r.tool)}</strong>` },
        { label: 'Target', cell: r => `<span class="mono small">${esc(r.target)}</span>` },
        { label: 'Profile', cell: r => esc(r.profile || 'default') },
        { label: 'Parameters', cell: r => `<span class="mono small">${esc(Object.entries(r.params || {}).map(([k, v]) => k + '=' + v).join(' ') || '—')}</span>` },
        { label: 'State', cell: r => jobStatePill(r.state) },
        { label: 'Duration', cell: r => esc(scanDuration(r.started_at, r.finished_at)) },
        { label: 'Output', num: true, cell: r => `${esc(scanBytes(r.output_bytes))}${r.output_bytes === 0 ? ' <span class="pill st-neutral">empty</span>' : ''}` },
        { label: 'Findings', cell: r => r.import_run_id
            ? `<a href="#/integrations?tab=runs">imported</a>` : '—' },
      ], jobRows) : `<p class="small muted">${okOf(jobs)
        ? 'No scan has ever been requested on this tenant.'
        : 'Your role cannot read the job history.'}</p>`}
      <p class="small muted mt-2">An empty output on a job that exited cleanly is
        <em>not</em> proof of a clean host: an aborted run and a genuinely clean one produce the same three
        facts. Coverage statistics reported by the engine are what separates them — which is why the runner
        asks for them and why a scan without an internal resolver is worth re-running.</p></div>

    <div class="grid cols-2 mt-4">
      <div class="card"><h2>Who produced the findings</h2>
        ${breakdown.length ? table([
          { label: 'Producer', cell: r => (r.scanner === CORRELATION_PRODUCER
              ? `<strong>${esc(r.scanner)}</strong> <span class="pill st-neutral">not a scan</span>`
              : `<strong>${esc(r.scanner || 'manual')}</strong>`) },
          { label: 'Findings', num: true, cell: r => fmtNum(r.findings ?? r.count) },
          { label: 'Last seen', cell: r => fmtDate(r.last_seen_at) },
        ], breakdown) : `<p class="small muted">${okOf(tech)
          ? 'No findings recorded yet.' : 'Your role cannot read the dashboards.'}</p>`}
        <p class="small muted mt-2">Correlation compares the software recorded against
          each asset with the CVE dictionary. It never touches the host, so its findings say what the
          inventory implies, not what a scan observed — an inventory that is stale or absent produces
          silence, not an error.</p></div>

      <div class="card"><h2>Third-party reports VEYRS can ingest</h2>
        ${formats.length ? `<p class="row" style="gap:5px">${formats.map(f =>
            `<span class="pill st-neutral mono">${esc(f)}</span>`).join('')}</p>
          <p class="small muted mt-2">${fmtNum(formats.length)} parsers. Format is
            auto-detected from the file's own signature, and every upload lands as an auditable import run
            ${nRuns === null ? '' : `— <strong>${fmtNum(nRuns)}</strong> so far`}.</p>`
        : '<p class="small muted">Your role cannot read the importer registry.</p>'}
        <div class="row mt-3">
          <a class="btn btn-sm btn-primary" href="#/integrations?tab=import">Upload a report</a>
          <a class="btn btn-sm" href="#/integrations?tab=runs">Import runs</a></div></div>
    </div>

    <div class="card mt-4"><h2>Where every number on this page comes from</h2>
      <dl class="kv">
        <dt>Runner, status, check-in</dt><dd><code class="mono">GET /agents</code> — written by the
          agent's own heartbeat; nothing else updates it, so a stale timestamp means the agent is not
          talking, not that it is idle.</dd>
        <dt>Engines, versions, profiles</dt><dd><code class="mono">GET /agents</code> — each agent
          declares the binaries it found at check-in. An engine the runner stops declaring is disabled,
          never deleted, so its job history stays readable.</dd>
        <dt>Queue counters</dt><dd><code class="mono">GET /agents/jobs/summary</code> — grouped by job
          state.</dd>
        <dt>Recent scans, parameters, exit codes</dt><dd><code class="mono">GET /agents/jobs</code> — the
          job record itself, including the exact parameters the job was queued with.</dd>
        <dt>Live scan output</dt><dd><code class="mono">GET /agents/jobs/{id}/events</code> — a durable
          log, tailed by polling, so yesterday's scrollback survives a restart of either end.</dd>
        <dt>Who produced the findings</dt><dd><code class="mono">GET /dashboard/technical</code> — grouped
          by the <code class="mono">scanner</code> recorded on each finding when it was created.</dd>
        <dt>Ingestible formats</dt><dd><code class="mono">GET /integrations/importers</code> — the parser
          registry itself, not a hand-kept list, so it cannot drift from what the server accepts.</dd>
        <dt>Import history</dt><dd><code class="mono">GET /integrations/imports</code>.</dd>
      </dl>
      <p class="small muted mt-2">Everything above is read live. The only fixed text on
        this page is the description of the execution model, which is a property of the code rather than of
        the data.</p></div>`;
});

/* ── Findings ───────────────────────────────────────────────────────── */
const FINDING_STATES =['new', 'triaged', 'risk_assessed', 'assigned', 'in_progress', 'mitigation',
  'remediated', 'verification', 'verified', 'closed', 'false_positive', 'duplicate', 'accepted_risk', 'exception', 'deferred'];

route('findings', listView({
  title: 'Findings',
  /* The distinction between a finding and a vulnerability, and the pointer to
     what produced them, live in the blurb rather than in a manual: they are
     the two questions every new operator asks in their first hour, and the
     scanner page moved out of this group in v0.21.0 -- a reader who cannot
     find what produced the findings concludes nothing did. */
  blurb: () => 'A <strong>finding</strong> is one vulnerability on one asset — the unit of work, with a state, an owner, a deadline and a ticket. '
       + 'The same CVE on twelve servers is <a href="#/vulnerabilities">one vulnerability and twelve findings</a>. '
       + 'Severity is what the scanner said; <strong>risk</strong> is what VEYRS computed from exploitation pressure and business context. '
       + 'These come from <a href="#/intel?tab=cve">intelligence feeds correlated against your inventory</a>, from '
       + '<a href="#/integrations?tab=import">imported scanner reports</a>'
       /* Naming a producer this deployment does not have sends the reader to
          look for a page that is not in the menu. When VEYRS does not scan,
          the sentence has to stop being true rather than be hedged. */
       + (activeScanning
           ? ', and from the <a href="#/scanner">VEYRS scanner</a> if it is enabled.'
           : ', and from <a href="#/integrations?tab=scanners">scanner connectors</a>. '
             + 'This deployment does not scan: VEYRS ingests what your own scanner reports.'),
  endpoint: '/findings',
  /* (0.51.0, SI-0019) The upload used to be reachable only through
     Settings → Data sources; the list it feeds now carries it. A function:
     permissions are known only after sign-in, not when the route is defined. */
  actions: () => (can('finding:write')
    ? '<a class="btn btn-sm" href="#/advisories/new">Add advisory</a> ' : '')
    + (can('importer:write')
    ? '<a class="btn btn-sm btn-primary" href="#/integrations?tab=import">Import scan results</a>' : ''),
  emptyHint: 'A finding is raised when something VEYRS ingested matches something it knows about your estate. With no findings at all, one of those two halves is missing.',
  savedEntity: 'findings',
  setup: () => [
    { label: 'Load the estate', href: '#/assets', note: 'nothing can be affected until VEYRS knows it exists' },
    { label: 'Import a scanner export', href: '#/integrations?tab=import', note: 'Nessus, nuclei or a connector pull' },
    { label: 'Check the intelligence feeds', href: '#/feeds?tab=runs', note: 'NVD, EPSS, KEV and CWE must have run at least once' },
    ...(activeScanning
      ? [{ label: 'Or enable the scanner', href: '#/scanner', note: 'VEYRS probes the estate itself' }]
      : [{ label: 'Or configure a scanner connector', href: '#/integrations?tab=scanners', note: 'VEYRS pulls the export from your scanner on a schedule' }]),
  ],
  showScope: true,
  // Everything else GET /findings filters on (services/views.ALLOWED_FILTERS),
  // so the starter saved views and the digest link open the list they name.
  extraParams: ['open_only', 'risk_level', 'min_risk', 'kev', 'min_epss', 'exposure',
                'asset_id', 'assigned_team_id', 'assigned_user_id', 'sla_breached', 'order'],
  defaultOrder: 'risk',
  grouped: true,
  filters: [
    { name: 'state', label: 'State', options: FINDING_STATES },
    { name: 'severity', label: 'Severity', options: ['critical', 'high', 'medium', 'low', 'informational'] },
    // `owning_team_id`, not `assigned_team_id`: most findings are never
    // explicitly assigned and inherit the team that owns their asset. Filtering
    // on the raw column would answer "this team has no work" for a fully owned
    // estate -- see services/teams.owning_team().
    { name: 'owning_team_id', label: 'Owning team', options: () => teamOptions() },
    { name: 'queue', label: 'Queue', options: [
      { value: 'my_teams', label: "My teams' queue" },
      { value: 'mine', label: 'Assigned to me' },
      { value: 'unowned', label: 'No owner at all' },
    ] },
    { name: 'q', label: 'Search' },
  ],
  // `queue` is a UI convenience over three boolean API flags; translated here
  // so the address bar stays one readable parameter instead of three.
  mapQuery: q => {
    if (q.queue) { q[q.queue] = 'true'; delete q.queue; }
    return q;
  },
  cols: [
    { label: 'Title', cell: r => `<div>${esc(r.title || r.id)}</div><div class="small muted mono">${esc([r.port && ('port ' + r.port), r.protocol, r.path].filter(Boolean).join(' · '))}</div>` },
    // `sort` names a GET /findings `order` value (findings.py: risk|sla|
    // detected|severity), with the one direction the API applies.
    { label: 'Severity', sort: 'severity', cell: r => sevPill(r.severity) },
    { label: 'Risk', num: true, sort: 'risk', cell: r => `<strong>${fmtScore(r.risk_score)}</strong><div class="small muted">${esc(r.risk_level || '')}</div>` },
    { label: 'CVSS', num: true, cell: r => fmtScore(r.cvss_score) },
    { label: 'EPSS', num: true, cell: r => r.epss_score == null ? '—' : fmtPct(r.epss_score) },
    { label: 'KEV', cell: r => r.kev ? '<span class="pill pill-kev">KEV</span>' : '' },
    { label: 'State', cell: r => statePill(r.state) },
    { label: 'Age', num: true, sort: 'detected', dir: 'ascending', sortLabel: 'newest first', cell: r => r.age_days == null ? '—' : r.age_days + 'd' },
    { label: 'Owner', cell: r => {
        const team = r.owning_team_name || teamName(r.owning_team_id);
        if (!team) return '<span class="muted small">unowned</span>';
        // An implicit owner is shown as such: it comes from the asset and will
        // move with it, which is a different fact from a deliberate assignment.
        const implicit = !r.assigned_team_id;
        return `<div>${esc(team)}${implicit ? ' <span class="muted small">(via asset)</span>' : ''}</div>`
             + (r.assigned_user_name ? `<div class="small muted">${esc(r.assigned_user_name)}</div>` : '');
      } },
    { label: 'SLA', sort: 'sla', dir: 'ascending', sortLabel: 'SLA due date', cell: r => !r.sla_due_at ? '<span class="muted small">no clock</span>'
        : r.sla_breached ? `<span class="pill sev-critical">Breached</span><div class="small muted">${fmtDay(r.sla_due_at)}</div>`
        : `<div class="small">${fmtDay(r.sla_due_at)}</div>${r.escalation_level ? `<span class="pill st-warn">L${esc(r.escalation_level)}</span>` : ''}` },
  ],
  bulk: (can('finding:write') || can('ticket:write')) ? [
    ...(can('finding:write') ? [{ act: 'assign', label: 'Assign to team…', cls: 'btn-primary' }] : []),
    ...(can('ticket:write') ? [{ act: 'ticket', label: externalTicketing() ? 'Raise issues…' : 'Create tickets…' }] : []),
  ] : null,
  onBulk: async (act, ids, reload) => {
    if (!ids.length) return;
    if (act === 'ticket') {
      const ext = externalTicketing();
      const r = await modal({
        title: ext ? 'Raise remediation issues' : 'Create remediation tickets',
        body: ext
          ? `<p class="small muted">One issue per selected finding (${ids.length}), raised in your
             external ITSM. A finding that already has a live issue keeps it — the server returns
             the existing one instead of raising a duplicate in somebody else's queue.</p>
             <p class="small muted">Each issue carries the device, the CVE, the severity, the ports
             and the SLA date, so it can be worked without opening VEYRS. VEYRS keeps the relation
             under <em>Issues</em>.</p>
             <p class="small muted">This talks to a remote system, so ${ids.length} finding(s) means
             ${ids.length} network call(s) — a large selection is not instant.</p>`
          : `<p class="small muted">One remediation ticket per selected finding (${ids.length}).
             A finding that already has an open remediation ticket keeps it — the server
             returns the existing ticket instead of creating a duplicate. Resolving a
             remediation ticket advances its finding to <em>remediated</em>.</p>`,
        actions: [{ label: ext ? 'Raise issues' : 'Create tickets' }],
      });
      if (!r) return;
      let made = 0, failed = 0, lastError = '';
      for (const fid of ids) {
        try { await openRemediationForFinding(await get('/findings/' + fid)); made++; }
        catch (e) { failed++; lastError = e.detail || lastError; }
      }
      // Whole sentences chosen by count, never a noun or an "s" spliced in.
      const readyMsg = ext
        ? (made === 1 ? (failed ? '{n} issue ready, {failed} failed.' : '{n} issue ready.')
          : (failed ? '{n} issues ready, {failed} failed.' : '{n} issues ready.'))
        : (made === 1 ? (failed ? '{n} remediation ticket ready, {failed} failed.' : '{n} remediation ticket ready.')
          : (failed ? '{n} remediation tickets ready, {failed} failed.' : '{n} remediation tickets ready.'));
      if (made) ok(tr(readyMsg, { n: made, failed }));
      // The remote's own sentence, not a generic failure. "No tickets could be
      // created" sent operators to check permissions when the answer was
      // "project SEC does not exist".
      else err(lastError || tr(ext ? 'No issues could be created.' : 'No remediation tickets could be created.'));
      reload();
      return;
    }
    if (act !== 'assign') return;
    const r = await assignDialog({
      title: tr(ids.length === 1 ? 'Assign {count} finding' : 'Assign {count} findings', { count: ids.length }),
      note: 'Each finding records the change in its own history, so a reassignment stays visible to an auditor.',
      extraUser: true,
    });
    if (!r) return;
    const body = { finding_ids: ids, reason: r.reason || null };
    if (r.team === '__clear__') body.clear = ['assigned_team_id'];
    else body.assigned_team_id = r.team;
    try {
      const res = await post('/findings/bulk-assign', body);
      ok(tr(res.rejected_count ? '{n} assigned, {skipped} skipped.' : '{n} assigned.', { n: res.changed_count, skipped: res.rejected_count }));
      reload();
    } catch (e) { err(e.detail); }
  },
  detail: findingDetail,
}));

/* One call closes the scan → risk → work chain for one finding, in WHICHEVER
 * system this tenant put its remediation work in.
 *
 * It used to post to `/tickets` with a finding_id, which hardcoded the internal
 * queue into the front end: the console decided where work went, and any tenant
 * running Jira got a second queue nobody read. `/findings/{id}/remediation`
 * asks the API to arrange the fix and lets `services/ticketing_mode` answer;
 * the response says which system did (`kind`), so nothing here has to guess.
 *
 * The title and description are NOT sent any more. In external mode the server
 * composes them from the finding, the asset, the CVE, the ports and the SLA
 * date — an engineer who opens SEC-4412 and finds a bare CVE id with no host
 * has been handed a riddle. Two composers would be two chances to disagree.
 *
 * Still idempotent, and now in both modes: an open remediation ticket, or a
 * live external issue, is returned rather than doubled.
 */
async function openRemediationForFinding(f) {
  return post(`/findings/${f.id}/remediation`, {});
}

/* Where to send the operator after the work was raised. An external issue lives
 * in somebody else's system, so the useful destination is the relation row --
 * which carries the device, the CVE, the dates and the remote status without a
 * round trip -- and the remote URL is one click from there. Opening Jira in
 * this tab instead would navigate the console away from itself. */
function remediationHref(r) {
  return r.kind === 'external' ? '#/issues?q=' + encodeURIComponent(r.reference || '')
                               : '#/tickets/' + r.id;
}

/* "Why this score" (0.45.0), from the engine's real explanation shape
   (engines/risk.py): {summary, drivers[], weights{}, technical[],
   exploitability[], business[], exposure[], adjustments[], base_score,
   final_score}. The old renderer looked for a `factors` key that never
   existed and dumped the whole object as JSON. */
const RISK_GROUPS = ['technical', 'exploitability', 'business', 'exposure'];
const driverLabel = d => {
  const [k, v] = String(d).split('=');
  const name = { cvss: 'CVSS', epss: 'EPSS', cisa_kev: 'CISA KEV' }[k] || titleCase(k);
  return v === undefined ? name : `${name} ${v === 'True' || v === 'true' ? '' : v}`.trim();
};
function whyThisScore(x) {
  if (!x || !Object.keys(x).length) return '<p class="small muted mt-3">No explanation recorded — re-score to generate one.</p>';
  const w = x.weights || {};
  const factors = RISK_GROUPS.flatMap(g => (Array.isArray(x[g]) ? x[g] : []).map(r => Object.assign({ group: g }, r)));
  const adj = Array.isArray(x.adjustments) ? x.adjustments : [];
  const val = v => v === null || v === undefined ? '—' : typeof v === 'boolean' ? (v ? 'Yes' : 'No') : esc(v);
  return `<h3 class="mt-4">Why this score</h3>
    ${x.summary ? `<p class="small">${esc(x.summary)}</p>` : ''}
    ${(x.drivers || []).length ? `<div class="why-drivers" aria-label="Leading factors">${x.drivers.map(d =>
      `<span class="pill st-neutral">${esc(driverLabel(d))}</span>`).join('')}</div>` : ''}
    ${factors.length ? table([
      { label: 'Sub-score', cell: r => `<span class="nowrap">${esc(titleCase(r.group))}${w[r.group] != null ? ` <span class="muted small">× ${esc(Number(w[r.group]).toFixed(2))}</span>` : ''}</span>` },
      { label: 'Factor', cell: r => `${esc(driverLabel(r.factor))}${r.note ? `<div class="small muted">${esc(r.note)}</div>` : ''}` },
      { label: 'Value', cell: r => val(r.value) },
      { label: 'Points', num: true, cell: r => fmtScore(r.points) },
    ], factors, { caption: 'Risk factors' }) : ''}
    ${adj.length ? `<h3 class="mt-3">Rules applied after weighting</h3>${table([
      { label: 'Rule', cell: r => esc(titleCase(r.rule)) },
      { label: 'Effect', num: true, cell: r => r.points != null ? '+' + fmtScore(r.points) : `${fmtScore(r.from)} → ${fmtScore(r.to)}` },
      { label: 'Why', cell: r => `<span class="small muted">${esc(r.note || '')}</span>` },
    ], adj, { caption: 'Score adjustments' })}` : ''}
    ${x.base_score != null ? `<p class="small muted note-caption">Weighted score ${fmtScore(x.base_score)} → final ${fmtScore(x.final_score)}${x.level ? ' (' + esc(x.level) + ')' : ''}.</p>` : ''}`;
}

async function findingDetail(view, parts) {
  const id = parts[0];
  const f = await get('/findings/' + id);
  const asset = f.asset || {};
  const cve = f.cve || {};
  const sla = f.sla || {};
  const explanation = f.risk_explanation || {};
  view.innerHTML = `
    <div class="page-head"><div>
      <h1 data-no-i18n>${esc(f.title || cve.cve_id || 'Finding')}</h1>
      <p>${sevPill(f.severity)} ${statePill(f.state)} ${f.kev ? '<span class="pill pill-kev">Known exploited</span>' : ''}
         ${f.sla_breached ? '<span class="pill sev-critical">SLA breached</span>' : ''}</p></div>
      <div class="page-actions">
        <button class="btn btn-ai" id="explain">✦ Explain</button>
        <button class="btn btn-ai" id="remediation">✦ Remediation</button>
        ${can('ticket:write') ? `<button class="btn" id="mk-ticket">${externalTicketing() ? 'Raise issue' : 'Create ticket'}</button>` : ''}
        <details class="more-menu" id="more-menu"><summary class="btn" aria-haspopup="true">More<span aria-hidden="true"> ▾</span></summary>
          <div class="more-menu-list">
            <button class="btn" id="rescore">Re-score</button>
            <button class="btn" id="accept">Accept risk…</button>
          </div></details>
        <button class="btn btn-primary" id="transition">Transition…</button>
      </div></div>
    <div class="grid cols-2">
      <div class="card"><h2>Risk</h2>
        <div class="grid cols-3">
          <div class="stat"><span class="label">VEYRS risk</span><span class="value">${fmtScore(f.risk_score)}</span><span class="hint">${esc(f.risk_level || '')}</span></div>
          <div class="stat"><span class="label">CVSS</span><span class="value">${fmtScore(f.cvss_score)}</span><span class="hint mono small">${esc(cve.cvss_vector || '')}</span></div>
          <div class="stat"><span class="label">EPSS</span><span class="value">${f.epss_score == null ? '—' : fmtPct(f.epss_score)}</span><span class="hint">${cve.epss_percentile == null ? '' : esc(tr('percentile {n}', { n: Math.round(cve.epss_percentile * 100) }))}</span></div>
        </div>
        <div class="score-sub" style="grid-template-columns:repeat(4,1fr)">
          <div>Technical<b>${fmtScore(f.technical_risk)}</b></div><div>Exploitability<b>${fmtScore(f.exploitability_risk)}</b></div>
          <div>Business<b>${fmtScore(f.business_risk)}</b></div><div>Exposure<b>${fmtScore(f.exposure_risk)}</b></div></div>
        ${whyThisScore(explanation)}
      </div>
      <div class="card"><h2>Context</h2><dl class="kv">
        <dt>Finding ID</dt><dd class="mono">${esc(f.id)}</dd>
        <dt>CVE</dt><dd>${cve.cve_id ? `<a href="#/intel/cve/${esc(cve.cve_id)}" class="mono">${esc(cve.cve_id)}</a>` : '—'}</dd>
        <dt>Vulnerability</dt><dd>${f.vulnerability_id ? `<a href="#/vulnerabilities/${esc(f.vulnerability_id)}"${cve.cve_id ? ' class="mono"' : ''}>${esc(cve.cve_id || cve.title || 'Open the vulnerability record')}</a>` : '—'}</dd>
        <dt>Asset</dt><dd>${f.asset_id ? `<a href="#/assets/${esc(f.asset_id)}">${esc(asset.name || asset.hostname || f.asset_id)}</a>` : '—'}</dd>
        <dt>Asset criticality</dt><dd>${asset.criticality ? critPill(asset.criticality) : '—'}</dd>
        <dt>Asset exposure</dt><dd>${asset.exposure ? exposurePill(asset.exposure) : '—'}</dd>
        <dt>Service</dt><dd class="mono small">${esc([f.port && ('port ' + f.port), f.protocol, f.path].filter(Boolean).join(' · ') || '—')}</dd>
        <dt>Owner team</dt><dd>${esc(f.owning_team_name || teamName(f.owning_team_id) || '—')}${
          f.owning_team_id && !f.assigned_team_id ? ' <span class="muted small">(via asset)</span>' : ''}</dd>
        <dt>Assignee</dt><dd class="mono small">${esc(f.assigned_user_id || '—')}</dd>
        <dt>Why this owner</dt><dd>${esc(f.assignment_reason || '—')}</dd>
        <dt>Detected</dt><dd>${fmtDate(f.detected_at)}</dd>
        <dt>Remediated</dt><dd>${fmtDate(f.remediated_at)}</dd>
        <dt>SLA due</dt><dd>${fmtDate(f.sla_due_at)} ${f.sla_breached ? '<span class="pill sev-critical">Breached</span>' : ''}</dd>
        <dt>Escalation level</dt><dd>${fmtNum(f.escalation_level ?? 0)}${sla.policy_name ? ` <span class="muted small">(${esc(sla.policy_name)})</span>` : ''}</dd>
      </dl></div>
    </div>
    ${f.detail ? `<div class="card mt-4"><h2>Detail</h2><p>${esc(f.detail)}</p></div>` : ''}
    ${f.recommendation ? `<div class="card mt-4"><h2>Recommendation</h2><p>${esc(f.recommendation)}</p></div>` : ''}
    <div class="card mt-4" id="fix-plan"><h2>Fix plan</h2><div class="loading">Loading…</div></div>
    ${(f.events || []).length ? `<div class="card mt-4"><h2>History</h2>${table([
      { label: 'When', cell: r => fmtDate(r.created_at || r.occurred_at) },
      { label: 'Event', cell: r => statePill(r.event || r.kind || r.type) },
      { label: 'Actor', cell: r => esc(r.actor_label || '—') },
      { label: 'Note', cell: r => esc((r.note || r.message || '').slice(0, 160)) },
    ], f.events)}</div>` : ''}
    <div class="card mt-4" id="why-changed"><h2>Why did this change?</h2><p class="small muted">Loading…</p></div>
    <div class="card mt-4" id="ai-out" hidden><h2>✦ AI analysis</h2><div id="ai-body"></div></div>`;
  loadWhyChanged(id);
  fillPanels('finding-detail', view, { finding: f, id });

  loadFixPlan($('#fix-plan'), `/findings/${id}/fix-plan`);
  $('#transition').onclick = async () => {
    const r = await modal({
      title: 'Transition finding',
      body: `<div><label>Target state</label><select name="state">${FINDING_STATES.map(s => `<option value="${s}">${titleCase(s)}</option>`).join('')}</select></div>
             <div><label>Note (recorded in the audit trail)</label><textarea name="note" placeholder="Why is this moving?"></textarea></div>`,
      actions: [{ label: 'Transition', run: v => post(`/findings/${id}/transition`, { state: v.state, note: v.note || null }) }],
    });
    if (!r) return;
    ok('Finding transitioned.'); render();
  };
  $('#rescore').onclick = async () => {
    try { await post(`/findings/${id}/rescore`, {}); ok('Re-scored.'); render(); } catch (e) { err(e.detail); }
  };
  const mkTicket = $('#mk-ticket');
  if (mkTicket) mkTicket.onclick = async () => {
    try {
      const r = await openRemediationForFinding(f);
      ok(r.kind === 'external'
        ? tr(r.created ? '{ref} raised in the external system.' : '{ref} already open in the external system.', { ref: r.reference })
        : tr(r.created ? 'Remediation ticket {ref} ready.' : 'Remediation ticket {ref} already open.', { ref: r.reference || '' }));
      location.hash = remediationHref(r);
    } catch (e) { err(e.detail); }
  };
  $('#accept').onclick = async () => {
    let triaged = false;
    const r = await modal({
      title: 'Accept risk',
      body: `<p class="small muted">Accepting risk is a decision, not a fix. It is recorded against your user and surfaces in compliance evidence.</p>
             ${f.state === 'new' ? `<p class="explainer-warn">This finding has never been triaged.
               VEYRS will move it to <strong>triaged</strong> first, because the lifecycle has no
               edge from <code>new</code> straight to <code>accepted_risk</code>.</p>` : ''}
             <div><label>Reason (10 characters minimum)</label><textarea name="reason" required minlength="10"></textarea></div>
             <div><label>Review date</label><input type="date" name="until"></div>`,
      actions: [{ label: 'Accept risk', cls: 'btn-danger', run: async r => {
        // The API reads `reason` and `until` from the QUERY STRING (POST
        // /findings/{id}/accept-risk). A JSON body here was a 422 on every click
        // until 0.35.3.
        const reason = String(r.reason || '').trim();
        if (reason.length < 10) throw new Error('The reason has to say something — 10 characters minimum.');
        // A retry after a refused acceptance must not triage a second time.
        if (f.state === 'new' && !triaged) {
          await post(`/findings/${id}/transition`, { state: 'triaged', note: 'Triaged for risk acceptance' });
          triaged = true;
        }
        await post(`/findings/${id}/accept-risk` + qs({ reason, until: r.until || '' }), {});
      } }],
    });
    if (!r) return;
    ok('Risk accepted.'); render();
  };
  const aiCall = async (path, label) => {
    $('#ai-out').hidden = false;
    $('#ai-body').innerHTML = '<div class="loading">Asking the configured provider…</div>';
    try {
      // The AI router is mounted at /ai, not beneath /findings. Posting to
      // `/findings/<id>/explain` was a 404 that aiCall rendered as one muted
      // line, so both ✦ buttons had never once produced an answer.
      const r = await post(`/ai/findings/${id}/${path}`, {});
      $('#ai-body').innerHTML = `<div class="ai-msg veyrs"><strong>${esc(label)}</strong><pre>${esc(r.answer || r.text || r.content || JSON.stringify(r, null, 2))}</pre></div>`;
    } catch (e) { $('#ai-body').innerHTML = `<p class="muted">${esc(e.detail)}</p>`; }
  };
  $('#explain').onclick = () => aiCall('explain', 'Risk explanation');
  $('#remediation').onclick = () => aiCall('remediation', 'Remediation guidance');
}

/* ── Attribution: why did this finding change? ─────────────────────────
   Reads GET /findings/{id}/attribution and GET /findings/changes
   (services/attribution.py). The server reads causes from facts recorded at
   the time of the change and never guesses, so nothing here infers either:
   an `unknown` cause is shown with the sentence naming what was not recorded,
   because an empty cell would read as "no reason" rather than "no record". */
function causePill(t) {
  const cls = t.cause === 'unknown' ? 'st-neutral'
    : t.kind === 'closed' ? 'st-ok' : t.kind === 'reopened' ? 'st-warn' : 'st-neutral';
  return `<span class="pill ${cls}" title="${esc(t.cause)}">${esc(t.cause_label || titleCase(t.cause))}</span>`;
}

function attributionActor(a) {
  if (!a) return '—';
  const where = a.kind === 'external'
    ? [a.system, a.connector && ('connector ' + a.connector)].filter(Boolean).join(', ')
    : a.component || '';
  return esc(a.label || a.kind) + (where ? ` <span class="muted small">(${esc(where)})</span>` : '');
}

function attributionEvidence(t) {
  const sentence = (t.evidence && t.evidence.sentence) || t.evidence || '';
  return `<div>${esc(sentence)}</div>`
    + (t.regression ? `<div class="small"><strong>Regression:</strong> ${esc(t.regression.sentence)}</div>` : '')
    + ((t.missing || []).length ? `<div class="small muted">Not recorded: ${esc(t.missing.join('; '))}</div>` : '');
}

async function loadWhyChanged(id) {
  const box = $('#why-changed');
  if (!box) return;
  let data;
  try { data = await get(`/findings/${encodeURIComponent(id)}/attribution`); }
  catch (e) {
    box.innerHTML = `<h2>Why did this change?</h2><p class="small muted">${esc(e.detail || 'The explanation could not be loaded.')}</p>`;
    return;
  }
  const rows = (data.transitions || []).slice().reverse();
  box.innerHTML = `<h2>Why did this change?</h2>
    <p class="small muted">Every state change of this finding, newest first, with the cause VEYRS
      recorded when it happened. Where a fact was not recorded the entry says which one; causes are
      never guessed. Detailed causes are recorded since ${esc(data.detail_recorded_since)}.</p>
    ${table([
      { label: 'When', cell: t => fmtDate(t.at) },
      { label: 'Change', cell: t => `${statePill(t.from || 'unknown')} → ${statePill(t.to || 'unknown')}` },
      { label: 'Cause', cell: t => causePill(t) },
      { label: 'By', cell: t => attributionActor(t.actor) },
      { label: 'Evidence', cell: t => attributionEvidence(t) },
    ], rows, { emptyTitle: 'No state changes recorded',
               emptyHint: 'This finding has not moved since it was detected.' })}`;
}

route('changes', async (view, _parts, params) => {
  const kind = params.get('kind') || '';
  const cause = params.get('cause') || '';
  const days = ['1', '7', '30', '90'].includes(params.get('days')) ? params.get('days') : '30';
  const page = Math.max(1, Number(params.get('page')) || 1);
  const q = new URLSearchParams({
    since: new Date(Date.now() - Number(days) * 86400000).toISOString(),
    page: String(page), size: '50',
  });
  if (kind) q.set('kind', kind);
  if (cause) q.set('cause', cause);
  const data = await get('/findings/changes?' + q.toString());
  const causes = data.causes || {};
  const href = o => '#/changes?' + new URLSearchParams(
    Object.entries({ kind, cause, days, ...o }).filter(([, v]) => v !== '' && v != null)).toString();
  const opt = (value, label, current) =>
    `<option value="${esc(value)}"${value === current ? ' selected' : ''}>${esc(label)}</option>`;
  view.innerHTML = `
    <div class="page-head"><div><h1>Recent changes</h1>
      <p>Findings that left the queue or came back into it, and the recorded reason: the re-import that
         stopped seeing it, the operator, the ticket closed in Jira, the workflow, the expired risk
         acceptance, the installed version that moved.</p></div>
      <div class="page-actions"><a class="btn btn-sm" href="#/findings">Open the findings list</a></div></div>
    ${scopeBanner()}
    <div class="filters">
      <select id="chg-kind" aria-label="Kind">${opt('', 'Closed and reopened', kind)}${opt('closed', 'Closed', kind)}${opt('reopened', 'Reopened', kind)}</select>
      <select id="chg-cause" aria-label="Cause">${opt('', 'Any cause', cause)}${
        Object.entries(causes).map(([k, label]) => opt(k, label, cause)).join('')}</select>
      <select id="chg-days" aria-label="Window">${opt('1', 'Last 24 hours', days)}${opt('7', 'Last 7 days', days)}${opt('30', 'Last 30 days', days)}${opt('90', 'Last 90 days', days)}</select>
    </div>
    ${data.truncated ? '<p class="small muted">Only the most recent state changes in this window were read; narrow the window to see the rest.</p>' : ''}
    ${table([
      { label: 'When', cell: r => fmtDate(r.at) },
      { label: 'Finding', cell: r => `<a href="#/findings/${esc(r.finding_id)}">${esc(r.finding_title || r.finding_id)}</a><div class="small muted">${esc(r.asset_name || '')}</div>` },
      { label: 'Change', cell: r => `${statePill(r.from || 'unknown')} → ${statePill(r.to || 'unknown')}` },
      { label: 'Cause', cell: r => causePill(r) },
      { label: 'By', cell: r => attributionActor(r.actor) },
      { label: 'Evidence', cell: r => attributionEvidence(r) },
    ], data.items || [], { emptyTitle: 'No closes or reopens in this window',
                           emptyHint: 'Widen the window or clear the cause filter.' })}
    <div class="pager">
      <span>${esc(tr(data.total === 1 ? '{total} change · page {page} of {pages}' : '{total} changes · page {page} of {pages}',
        { total: fmtNum(data.total), page: fmtNum(data.page), pages: fmtNum(Math.max(1, data.pages || 1)) }))}</span>
      ${page > 1 ? `<a class="btn btn-sm" href="${href({ page: String(page - 1) })}">Previous</a>` : ''}
      ${page < (data.pages || 1) ? `<a class="btn btn-sm" href="${href({ page: String(page + 1) })}">Next</a>` : ''}
    </div>`;
  const go = () => {
    location.hash = href({ kind: $('#chg-kind', view).value, cause: $('#chg-cause', view).value,
                           days: $('#chg-days', view).value, page: '' });
  };
  ['#chg-kind', '#chg-cause', '#chg-days'].forEach(sel => { $(sel, view).onchange = go; });
});

/* ── Jobs (0.68.0) ────────────────────────────────────────────────────
   Every write made from this console runs as a background job (api()). This
   page lists them, follows the ones still running and stops them. */
const BG_JOB_PILL = { queued: 'st-neutral', running: 'st-warn', succeeded: 'st-ok', failed: 'st-bad',
                   cancelled: 'st-neutral', interrupted: 'st-bad' };
const BG_JOB_LABEL = { queued: 'Queued', running: 'Running', succeeded: 'Succeeded', failed: 'Failed',
                    cancelled: 'Stopped', interrupted: 'Interrupted' };
const jobActive = j => j.status === 'queued' || j.status === 'running';
function fmtSpan(a, b) {
  if (!a) return '—';
  const ms = Math.max(0, (b ? new Date(b) : new Date()) - new Date(a));
  if (ms < 1000) return ms + ' ms';
  if (ms < 10000) return (ms / 1000).toFixed(1) + ' s';
  const sec = Math.round(ms / 1000);
  if (sec < 60) return sec + ' s';
  if (sec < 3600) return Math.floor(sec / 60) + ' min ' + (sec % 60) + ' s';
  return Math.floor(sec / 3600) + ' h ' + Math.floor((sec % 3600) / 60) + ' min';
}
route('jobs', async (view, _parts, params) => {
  const scope = params.get('scope') === 'all' ? 'all' : 'mine';
  const state = params.get('state') || '';
  const q = new URLSearchParams({ scope, limit: '200' });
  if (state) q.set('state', state);
  const one = params.get('id');
  const data = one ? await get('/background-jobs/' + encodeURIComponent(one)).then(j => ({ items: [j], active: jobActive(j) ? 1 : 0 }))
                   : await get('/background-jobs?' + q.toString());
  const href = o => '#/jobs?' + new URLSearchParams(
    Object.entries({ scope, state, ...o }).filter(([, v]) => v !== '' && v != null)).toString();
  const opt = (value, label, current) =>
    `<option value="${esc(value)}"${value === current ? ' selected' : ''}>${esc(tr(label))}</option>`;
  view.innerHTML = `<div id="jobs-page">
    <div class="page-head"><div><h1>Jobs</h1>
      <p>Every change made in VEYRS runs as a job in the background, so a long sync or import never holds
         the page or the web server. Follow each one here and stop the ones still running: a stopped job
         saves nothing of what it did.</p></div></div>
    <div class="filters">
      ${data.sees_all ? `<select id="job-scope" aria-label="Whose jobs">${opt('mine', 'My jobs', scope)}${opt('all', 'Everybody in this organization', scope)}</select>` : ''}
      <select id="job-state" aria-label="State">${opt('', 'Any state', state)}${opt('active', 'Queued or running', state)}${
        opt('succeeded', 'Succeeded', state)}${opt('failed', 'Failed', state)}${opt('cancelled', 'Stopped', state)}${opt('interrupted', 'Interrupted', state)}</select>
      <span class="small muted">${esc(tr('{n} queued or running', { n: fmtNum(data.active || 0) }))}</span>
      ${one ? `<span class="small">${esc(tr('Showing one job.'))} <a href="#/jobs">${esc(tr('All jobs'))}</a></span>` : ''}
    </div>
    ${table([
      { label: 'Started', cell: j => fmtDate(j.created_at) },
      { label: 'Job', cell: j => `${esc(tr(j.title))}<div class="small muted mono">${esc(j.method)} ${esc(j.path.replace(/^\/api\/v1/, ''))}</div>` },
      { label: 'State', cell: j => `<span class="pill ${BG_JOB_PILL[j.status] || 'st-neutral'}">${esc(tr(BG_JOB_LABEL[j.status] || j.status))}</span>${
          j.cancel_requested && jobActive(j) ? `<div class="small muted">${esc(tr('stopping…'))}</div>` : ''}${
          j.progress ? `<div class="small muted">${esc(j.progress)}</div>` : ''}` },
      ...(scope === 'all' ? [{ label: 'By', cell: j => esc(j.requested_by_label || '—') }] : []),
      { label: 'Duration', cell: j => esc(fmtSpan(j.started_at || j.created_at, j.finished_at)) },
      { label: 'Result', cell: j => j.error ? `<span class="small st-bad">${esc(j.error)}</span>`
          : j.http_status ? `<span class="small muted">HTTP ${esc(j.http_status)}</span>` : '' },
      { label: '', cell: j => jobActive(j) && !j.cancel_requested
          ? `<button type="button" class="btn btn-sm btn-danger" data-stop="${esc(j.id)}">Stop</button>` : '' },
    ], data.items || [], { emptyTitle: 'No jobs yet', emptyHint: 'Saving, syncing or importing anything creates one.' })}</div>`;
  const go = () => {
    location.hash = href({ scope: $('#job-scope', view)?.value || scope, state: $('#job-state', view).value });
  };
  $('#job-state', view).onchange = go;
  if ($('#job-scope', view)) $('#job-scope', view).onchange = go;
  $('#jobs-page', view).onclick = async e => {
    const id = e.target.dataset && e.target.dataset.stop;
    if (!id) return;
    e.target.disabled = true;
    try { await post('/background-jobs/' + id + '/cancel', {}); ok(tr('Stop requested. The job stops at its next safe point.')); }
    catch (e2) { err(e2.detail || 'Could not stop it.'); }
    render();
  };
  /* Follow the running ones: re-read while anything is active and this page is open. */
  if ((data.items || []).some(jobActive)) {
    const here = location.hash;
    setTimeout(() => { if (location.hash === here && view.isConnected) render(); }, 3000);
  }
});

/* ── Vulnerabilities ────────────────────────────────────────────────── */
route('vulnerabilities', listView({
  savedEntity: 'vulnerabilities',
  title: 'Vulnerabilities',
  blurb: 'The canonical vulnerability, independent of where it was found. One vulnerability, many findings.',
  endpoint: '/vulnerabilities',
  emptyHint: 'No CVE data yet. Feeds run on the intelligence schedule (Settings → Threat intel feeds → Schedule), from the host CLI or through POST /intel/feeds/nvd; correlation against the inventory follows.',
  filters: [{ name: 'q', label: 'CVE or title' }, { name: 'severity', label: 'Severity', options: ['critical', 'high', 'medium', 'low'] }],
  cols: [
    { label: 'Identifier', sort: 'id', dir: 'ascending', cell: r => `<span class="mono">${esc(r.cve_id || r.internal_ref || r.id)}</span>` },
    // (0.45.0) NVD often carries no title: the feed then repeats the CVE id,
    // and the row said "CVE-2026-123158  CVE-2026-123158". Say what it is.
    { label: 'Title', cell: r => (!r.title || r.title === r.cve_id || r.title === r.internal_ref)
        ? '<span class="muted small">No title in feed</span>' : esc(r.title.slice(0, 110)) },
    { label: 'Severity', sort: 'severity', cell: r => sevPill(r.severity) },
    { label: 'CVSS', num: true, sort: 'cvss', cell: r => `${fmtScore(r.cvss_score)}${r.cvss_version ? `<div class="small muted">v${esc(r.cvss_version)}</div>` : ''}` },
    { label: 'EPSS', num: true, sort: 'epss', cell: r => r.epss_score == null ? '—' : `${fmtPct(r.epss_score)}${r.epss_percentile == null ? '' : `<div class="small muted">p${Math.round(r.epss_percentile * 100)}</div>`}` },
    { label: 'KEV', sort: 'kev', cell: r => r.kev ? '<span class="pill pill-kev">KEV</span>' : '' },
    { label: 'Risk', num: true, sort: 'risk', cell: r => `<strong>${fmtScore(r.risk_score)}</strong><div class="small muted">${esc(r.risk_level || '')}</div>` },
    { label: 'State', cell: r => statePill(r.state) },
  ],
  defaultOrder: 'risk',
  detail: async (view, parts) => {
    const v = await get('/vulnerabilities/' + parts[0]);
    view.innerHTML = `
      <div class="page-head"><div><h1 class="mono">${esc(v.cve_id || v.internal_ref || v.id)}</h1>
        <p>${sevPill(v.severity)} ${statePill(v.state)} ${v.kev ? '<span class="pill pill-kev">KEV</span>' : ''}</p></div>
        <div class="page-actions">${v.cve_id ? `<a class="btn" href="#/intel/cve/${esc(v.cve_id)}">Threat intel</a>` : ''}</div></div>
      <div class="grid cols-4">
        <div class="card stat"><span class="label">VEYRS risk</span><span class="value">${fmtScore(v.risk_score)}</span><span class="hint">${esc(v.risk_level || '')}</span></div>
        <div class="card stat"><span class="label">CVSS</span><span class="value">${fmtScore(v.cvss_score)}</span><span class="hint mono small">${esc(v.cvss_vector || '')}</span></div>
        <div class="card stat"><span class="label">EPSS</span><span class="value">${v.epss_score == null ? '—' : fmtPct(v.epss_score)}</span><span class="hint">${v.epss_percentile == null ? '' : esc(tr('percentile {n}', { n: Math.round(v.epss_percentile * 100) }))}</span></div>
        <div class="card stat"><span class="label">Created</span><span class="value t-lg">${fmtDay(v.created_at)}</span></div>
      </div>
      <div class="card mt-4"><h2>${esc(v.title || 'Description')}</h2>
        <p>${esc(v.description || 'No description recorded.')}</p></div>`;
  },
}));

/* ── Assets ─────────────────────────────────────────────────────────── */
/* Mirrors veyrs.models.assets — same order, same values. */
const ASSET_TYPES = ['server', 'vm', 'container', 'kubernetes', 'workstation', 'laptop', 'firewall', 'router',
  'switch', 'network_device', 'application', 'database', 'website', 'api', 'cloud_resource', 'saas', 'iot', 'other'];
const CRITICALITY = ['critical', 'high', 'medium', 'low'];
const CLASSIFICATIONS = ['restricted', 'confidential', 'internal', 'public'];
const ENVIRONMENTS = ['production', 'staging', 'test', 'development', 'dr'];
/* Exposure is a four-level enum, not a boolean — "partner" and "isolated" carry
   their own weight in the risk engine and a checkbox would erase them. */
const EXPOSURES = ['internet', 'partner', 'internal', 'isolated'];
const exposurePill = e => {
  const v = String(e || 'internal');
  // Exposure is a property, not a severity (DESIGN_SYSTEM §12 item 4).
  const cls = v === 'internet' ? 'pill-net' : v === 'partner' ? 'st-warn' : v === 'isolated' ? 'st-ok' : 'st-neutral';
  return `<span class="pill ${cls}">${esc(titleCase(v))}</span>`;
};
const ipList = a => (a.ip_addresses || []).join(', ');

/* (0.75.0) Synced columns: what a sync staged beside each asset (the
   template's extra.* targets, team/owner/status labels...), picked per
   browser from GET /assets/synced-fields. Each picked field is a column with
   its own header filter (`sf.<field>`, server-side, contains). */
const ASSET_COLS_KEY = 'veyrs.assetCols';
function assetSyncedCols() {
  try { return JSON.parse(localStorage.getItem(ASSET_COLS_KEY) || '[]').filter(k => typeof k === 'string'); }
  catch { return []; }
}
const syncedLabel = k => (k.startsWith('extra.') ? k.slice(6) : titleCase(k.replace(/_/g, ' ')));
async function assetColumnsDialog() {
  let fields;
  try { fields = await get('/assets/synced-fields'); } catch (e) { err(e.detail || 'Could not read the synced fields.'); return; }
  if (!fields.length) { err('Nothing synced yet: sync an asset source first.'); return; }
  const on = new Set(assetSyncedCols());
  const r = await modal({
    title: 'Columns from synced data',
    body: `<p class="muted small">Fields the asset sources synced. Each one ticked becomes a column of Assets, with a filter in its header. The number is how many assets carry it.</p>
      <div class="col-picks">${fields.map(f => `<label class="inline"><input type="checkbox" name="c:${esc(f.key)}"${on.has(f.key) ? ' checked' : ''}>
        <span data-no-i18n>${esc(syncedLabel(f.key))}</span> <span class="muted small mono" data-no-i18n>${esc(f.key)} · ${fmtNum(f.count)}</span></label>`).join('')}</div>`,
    actions: [{ label: 'Show these columns' }],
  });
  if (!r) return;
  localStorage.setItem(ASSET_COLS_KEY, JSON.stringify(fields.map(f => f.key).filter(k => r['c:' + k])));
  render();
}

/* (0.75.0) Match assets to teams by a synced field: every distinct value of
   the field, the team it pairs with (same name or slug, or the one chosen
   here), and what applying it would change. "Keep applying" saves the rule
   on the source, so the devices of later syncs get their team too. */
async function teamMatchView(view) {
  const [sources, teamRows] = await Promise.all([get('/asset-sources').catch(() => []), teams()]);
  const srcs = (sources || []).filter(x => x.last_sync_at);
  view.innerHTML = `<div class="page-head"><div><h1>Match assets to teams</h1>
      <p>Pick the synced field that names each device's team (a NetBox tenant, a site, a custom field...). Every value is paired with the team of the same name or slug, or with the team you choose for it. Nothing changes until you apply.</p></div>
      <div class="page-actions"><a class="btn" href="#/assets">Assets</a></div></div>
    ${!srcs.length ? '<div class="card"><p class="muted">No asset source has synced yet.</p></div>' : !teamRows.length
      ? '<div class="card"><p class="muted">No teams yet: create or import them first (Teams → Import).</p></div>' : `
    <div class="card"><div class="grid cols-3">
      <div><label for="tm-src">Source</label><select id="tm-src">${srcs.map(x => `<option value="${esc(x.id)}" data-no-i18n>${esc(x.name)}</option>`).join('')}</select></div>
      <div><label for="tm-field">Synced field</label><select id="tm-field"></select></div>
      <div class="row tm-go"><button class="btn" id="tm-prev">Preview</button></div>
    </div>
    <p class="small muted mt-1" id="tm-rule"></p></div>
    <div id="tm-out" class="mt-3"></div>`}`;
  if (!srcs.length || !teamRows.length) return;
  const teamSel = (value, cur) => `<select data-tm-value="${esc(value)}" aria-label="${esc(tr('Team for {value}', { value }))}">
      <option value="">${esc(tr('Same name or slug (automatic)'))}</option>
      <option value="__skip__"${cur === '' ? ' selected' : ''}>${esc(tr('— Leave these assets alone —'))}</option>
      ${teamRows.map(t => `<option value="${esc(t.id)}"${cur === t.id ? ' selected' : ''} data-no-i18n>${esc(t.name || t.slug)}</option>`).join('')}</select>`;
  const valueCols = map => [
    { label: 'Value', cell: v => `<span class="mono" data-no-i18n>${esc(v.value)}</span>` },
    { label: 'Assets', num: true, cell: v => fmtNum(v.assets) },
    { label: 'Team', cell: v => teamSel(v.value, Object.prototype.hasOwnProperty.call(map, v.value) ? map[v.value] : undefined)
        + (v.how === 'name' ? `<div class="small muted">${esc(tr('automatic: {team}', { team: v.team_name }))}</div>`
          : v.how === null ? `<div class="small st-bad">${esc(tr('no team with this name'))}</div>` : '') },
    { label: 'Would assign', num: true, cell: v => fmtNum(v.assign) },
    { label: 'Already on it', num: true, cell: v => fmtNum(v.already) },
    { label: 'Keep their team', num: true, cell: v => fmtNum(v.kept) },
  ];
  let source = null;
  const loadFields = async () => {
    source = srcs.find(x => x.id === $('#tm-src', view).value);
    const rule = source.team_match;
    let fields = [];
    try { fields = (await get('/assets/synced-fields' + qs({ source_id: source.id }))).filter(f => !['tags', 'ip_addresses', 'mac_addresses'].includes(f.key)); } catch { /* none */ }
    $('#tm-field', view).innerHTML = fields.map(f => `<option value="${esc(f.key)}"${rule && rule.field === f.key ? ' selected' : ''} data-no-i18n>${esc(syncedLabel(f.key))} (${fmtNum(f.count)})</option>`).join('')
      || `<option value="">${esc(tr('Nothing synced'))}</option>`;
    $('#tm-rule', view).textContent = rule
      ? tr('Saved rule: {field} is applied after every sync of this source.', { field: rule.field })
      : tr('No saved rule on this source.');
    $('#tm-out', view).innerHTML = '';
  };
  const chosen = () => {
    const map = Object.assign({}, (source.team_match && source.team_match.field === $('#tm-field', view).value && source.team_match.value_map) || {});
    $$('[data-tm-value]', view).forEach(sel => {
      const v = sel.dataset.tmValue;
      if (sel.value === '__skip__') map[v] = ''; else if (sel.value) map[v] = sel.value; else delete map[v];
    });
    return map;
  };
  const run = async (dryRun, btn) => {
    const field = $('#tm-field', view).value;
    if (!field) { err('Pick a synced field first.'); return; }
    const body = { source_id: source.id, field, value_map: chosen(), dry_run: dryRun,
                   overwrite: !!$('#tm-over', view)?.checked };
    if (!dryRun) body.keep = !!$('#tm-keep', view)?.checked;
    if (btn) btn.disabled = true;
    let r;
    try { r = await post('/teams/import/match-assets', body); }
    catch (e) { err(e.detail || 'Could not match.'); return; }
    finally { if (btn) btn.disabled = false; }
    if (!dryRun) {
      ok(tr('{n} assets pointed at their team.', { n: r.assigned }));
      source.team_match = r.rule_saved ? { field, value_map: body.value_map, overwrite: body.overwrite } : (body.keep === false ? null : source.team_match);
      $('#tm-rule', view).textContent = source.team_match
        ? tr('Saved rule: {field} is applied after every sync of this source.', { field: source.team_match.field })
        : tr('No saved rule on this source.');
      return run(true);
    }
    const map = body.value_map;
    // Ticked by default (the point is that later devices get their team);
    // a re-preview keeps whatever the operator chose.
    const keepWas = $('#tm-keep', view) ? $('#tm-keep', view).checked : true;
    $('#tm-out', view).innerHTML = `<div class="card">
      <p>${esc(tr('{assets} assets carry {values} distinct values. Applying now: {n} assigned, {already} already on that team, {kept} keep the team they have, {none} without a team to pair with.',
        { assets: fmtNum(r.assets), values: fmtNum(r.values_total), n: fmtNum(r.assigned), already: fmtNum(r.already), kept: fmtNum(r.kept), none: fmtNum(r.unmatched_assets) }))}</p>
      ${r.values_total > r.values.length ? `<p class="small muted">${esc(tr('Showing the {n} most common values.', { n: r.values.length }))}</p>` : ''}
      ${table(valueCols(map), r.values, { emptyTitle: 'No asset of this source carries this field' })}
      <div class="row mt-2 tm-actions">
        <label class="inline"><input type="checkbox" id="tm-over"${r.overwrite ? ' checked' : ''}> Replace a team already set by hand</label>
        <label class="inline"><input type="checkbox" id="tm-keep"${keepWas ? ' checked' : ''}> Keep applying after every sync</label>
        <button class="btn" id="tm-prev2">Preview again</button>
        <button class="btn btn-primary" id="tm-apply">Apply</button>
      </div></div>`;
    $('#tm-prev2', view).onclick = e => run(true, e.target);
    $('#tm-over', view).onchange = () => run(true);
    $('#tm-apply', view).onclick = e => run(false, e.target);
  };
  $('#tm-src', view).onchange = loadFields;
  $('#tm-field', view).onchange = () => { $('#tm-out', view).innerHTML = ''; };
  $('#tm-prev', view).onclick = e => run(true, e.target);
  await loadFields();
  if (source.team_match) await run(true);
}

route('assets', listView({
  savedEntity: 'assets',
  setup: () => [
    { label: 'Import an inventory', href: '#/integrations?tab=import', note: 'a scanner export carries the hosts it scanned' },
    ...(activeScanning
      ? [{ label: 'Or enrol an agent', href: '#/scanner', note: 'it reports what is installed on the host it runs on' }]
      : []),
  ],
  title: 'Assets',
  blurb: 'The inventory every other number depends on. Criticality, exposure and data classification are what turn a CVSS score into a business risk.',
  endpoint: '/assets',
  defaultOrder: 'name',
  emptyHint: 'Create one manually, or let a scanner import create them.',
  actions: () => `<button class="btn" data-act="assetColumns">Columns…</button>${can('team:write')
    ? '<a class="btn" href="#/assets/team-match">Match to teams</a>' : ''}<button class="btn btn-primary" data-act="newAsset">New asset</button>`,
  showScope: true,
  mapQuery: q => { const k = assetSyncedCols(); if (k.length) q.fields = k.join(','); return q; },
  filters: () => [
    { name: 'q', label: 'Name, hostname or IP' },
    { name: 'asset_type', label: 'Type', options: ASSET_TYPES },
    { name: 'criticality', label: 'Criticality', options: CRITICALITY },
    { name: 'exposure', label: 'Exposure', options: EXPOSURES },
    { name: 'environment', label: 'Environment', options: ENVIRONMENTS },
    { name: 'data_classification', label: 'Classification', options: CLASSIFICATIONS },
    // The two negations. They are separate SELECTs rather than extra options
    // on the ones above because "internal" and "not internet" are different
    // questions: the first names one of four values, the second covers the
    // other three AND whatever fifth value the enum grows later. A dropdown
    // that mixed them would answer the wrong one for anyone who read it as a
    // list of environments.
    { name: 'exclude_environment', label: 'Excluding environment', more: true,
      options: [{ value: 'production', label: 'Non-production only' }].concat(
        ENVIRONMENTS.map(e => ({ value: e, label: 'Not ' + e }))) },
    { name: 'exclude_exposure', label: 'Excluding exposure', more: true,
      options: [{ value: 'internet', label: 'Not internet-facing' }].concat(
        EXPOSURES.filter(e => e !== 'internet').map(e => ({ value: e, label: 'Not ' + e }))) },
    { name: 'team_id', label: 'Team', options: () => teamOptions() },
    // Unowned assets are invisible to every team-scoped identity at once, so
    // finding them has to be one click and not a saved search nobody runs.
    { name: 'unowned', label: 'Ownership', more: true, options: [{ value: 'true', label: 'No owning team' }] },
  ].concat(assetSyncedCols().map(k => ({ name: 'sf.' + k, label: syncedLabel(k) }))),
  cols: () => [
    { label: 'Name', filter: 'q', sort: 'name', dir: 'ascending', cell: r => `<strong>${esc(r.name || r.hostname || r.id)}</strong><div class="small muted mono">${esc(r.hostname && r.hostname !== r.name ? r.hostname : '')} ${esc(ipList(r))}</div>` },
    { label: 'Type', filter: 'asset_type', sort: 'type', dir: 'ascending', cell: r => esc(titleCase(r.asset_type)) },
    { label: 'Environment', filter: 'environment', sort: 'environment', dir: 'ascending', cell: r => esc(titleCase(r.environment || '—')) },
    { label: 'Criticality', filter: 'criticality', sort: 'criticality', cell: r => critPill(r.criticality) },
    { label: 'Exposure', filter: 'exposure', sort: 'exposure', cell: r => exposurePill(r.exposure) },
    { label: 'Classification', filter: 'data_classification', sort: 'classification', dir: 'ascending', cell: r => esc(titleCase(r.data_classification || '—')) },
    { label: 'Team', filter: 'team_id', cell: r => {
        const team = r.team_name || teamName(r.team_id);
        return team
          ? `<div>${esc(team)}</div>${r.owner_name ? `<div class="small muted">${esc(r.owner_name)}</div>` : ''}`
          : '<span class="muted small">unowned</span>';
      } },
    { label: 'Open findings', num: true, cell: r => fmtNum(r.open_findings) },
    { label: 'Max risk', num: true, cell: r => fmtScore(r.max_risk_score) },
  ].concat(assetSyncedCols().map(k => ({
    label: syncedLabel(k), filter: 'sf.' + k,
    cell: r => { const v = (r.synced || {})[k]; return v ? `<span data-no-i18n>${esc(v)}</span>` : '<span class="muted">—</span>'; },
  }))),
  bulk: can('asset:write') ? [{ act: 'assign', label: 'Assign to team…', cls: 'btn-primary' }] : null,
  onBulk: async (act, ids, reload) => {
    if (act !== 'assign' || !ids.length) return;
    const r = await assignDialog({
      title: tr(ids.length === 1 ? 'Assign {count} asset' : 'Assign {count} assets', { count: ids.length }),
      note: 'Ownership here also decides which findings a team sees: a finding with no explicit assignee inherits the team that owns its asset.',
    });
    if (!r) return;
    const body = { asset_ids: ids };
    if (r.team === '__clear__') body.clear = ['team_id'];
    else body.team_id = r.team;
    try {
      const res = await post('/assets/bulk-assign', body);
      ok(tr(res.rejected_count ? '{n} assigned, {skipped} skipped.' : '{n} assigned.', { n: res.changed_count, skipped: res.rejected_count }));
      reload();
    } catch (e) { err(e.detail); }
  },
  detail: async (view, parts) => {
    const id = parts[0];
    if (id === 'team-match') return teamMatchView(view);
    const a = await get('/assets/' + id);
    let findings = { items: [] };
    try { findings = pageOf(await get('/findings' + qs({ asset_id: id, size: 25 }))); } catch { /* optional */ }
    view.innerHTML = `
      <div class="page-head"><div><h1 data-no-i18n>${esc(a.name || a.hostname)}</h1>
        <p>${critPill(a.criticality)} ${exposurePill(a.exposure)} <span class="muted small">${a.is_active === false ? esc(tr('{type} · inactive', { type: titleCase(a.asset_type || '') })) : esc(titleCase(a.asset_type || ''))}</span></p></div>
        <div class="page-actions"><button class="btn" id="rescan">Re-correlate</button><button class="btn btn-danger" id="delete">Delete</button></div></div>
      <div class="grid cols-4 mb-3">
        <div class="card stat ${tone('crit', a.open_findings)}"><span class="label">Open findings</span><span class="value">${fmtNum(a.open_findings)}</span></div>
        <div class="card stat"><span class="label">Max VEYRS risk</span><span class="value">${fmtScore(a.max_risk_score)}</span></div>
        <div class="card stat"><span class="label">First seen</span><span class="value t-lg">${fmtDay(a.first_seen_at || a.created_at)}</span></div>
        <div class="card stat"><span class="label">Last seen</span><span class="value t-lg">${fmtDay(a.last_seen_at)}</span></div>
      </div>
      <div class="grid cols-2">
        <div class="card"><h2>Identity</h2><dl class="kv">
          <dt>Name</dt><dd>${esc(a.name || '—')}</dd>
          <dt>Hostname</dt><dd>${esc(a.hostname || '—')}</dd>
          <dt>FQDN</dt><dd class="mono">${esc(a.fqdn || '—')}</dd>
          <dt>IP addresses</dt><dd class="mono">${esc(ipList(a) || '—')}</dd>
          <dt>Operating system</dt><dd>${esc(a.operating_system || '—')} ${esc(a.os_version || '')}</dd>
          <dt>Location</dt><dd>${esc(a.location || '—')}</dd>
          <dt>Environment</dt><dd>${esc(titleCase(a.environment || '—'))}</dd>
          <dt>Source</dt><dd>${esc(titleCase(a.source || '—'))}</dd>
          <dt>External ID</dt><dd class="mono">${esc(a.external_id || '—')}</dd>
        </dl></div>
        <div class="card"><h2>Business context</h2><dl class="kv">
          <dt>Criticality</dt><dd>${critPill(a.criticality)}</dd>
          <dt>Data classification</dt><dd>${esc(titleCase(a.data_classification || '—'))}</dd>
          <dt>Exposure</dt><dd>${exposurePill(a.exposure)}</dd>
          <dt>Owner</dt><dd class="mono small">${esc(a.owner_id || '—')}</dd>
          <dt>Team</dt><dd>${esc(a.team_name || teamName(a.team_id) || '—')}</dd>
          <dt>Business service</dt><dd class="mono small">${esc(a.business_service_id || '—')}</dd>
          <dt>Compensating controls</dt><dd>${(a.compensating_controls || []).map(t => `<span class="pill st-ok">${esc(t)}</span>`).join(' ') || '—'}</dd>
          <dt>Tags</dt><dd>${(a.tags || []).map(t => `<span class="pill st-neutral">${esc(t)}</span>`).join(' ') || '—'}</dd>
        </dl></div>
      </div>
      <div id="asset-synced"></div>
      <div class="card mt-4"><h2>Installed products</h2>
        ${table([
          { label: 'Vendor', cell: r => esc(r.vendor || r.vendor_name || '—') },
          { label: 'Product', cell: r => esc(r.product || r.product_name || '—') },
          { label: 'Version', cell: r => `<span class="mono">${esc(r.version || '—')}</span>` },
          { label: 'CPE', cell: r => `<span class="mono small">${esc(r.cpe || '—')}</span>` },
        ], a.products || [], { emptyTitle: 'No products recorded', emptyHint: 'Without a product and version, VEYRS cannot correlate CVEs to this asset.' })}</div>
      <div class="card mt-4"><h2>Open findings</h2>
        ${table([
          { label: 'Title', cell: r => `<a href="#/findings/${esc(r.id)}">${esc(r.title || r.cve_id)}</a>` },
          { label: 'Severity', cell: r => sevPill(r.severity) },
          { label: 'Risk', num: true, cell: r => fmtScore(r.risk_score) },
          { label: 'State', cell: r => statePill(r.state) },
        ], findings.items, { emptyTitle: 'No findings on this asset' })}</div>
      <div class="card mt-4" id="fix-plan"><h2>Fix plan</h2><div class="loading">Loading…</div></div>`;
    loadFixPlan($('#fix-plan'), `/assets/${id}/fix-plan`);
    get(`/assets/${id}/synced`).then(recs => {
      const host = $('#asset-synced', view);
      if (!host || !recs.length) return;
      host.innerHTML = recs.map(rec => `<div class="card mt-4"><h2>${esc(tr('Synced from {source}', { source: rec.source }))}</h2>
        <p class="small muted"><span class="mono" data-no-i18n>${esc(rec.external_key)}</span> · ${esc(tr('Last synced'))} ${esc(fmtDay(rec.last_seen_at))}${rec.is_absent ? ` · <span class="pill st-warn">${esc(tr('absent from the last sync'))}</span>` : ''}</p>
        <dl class="kv">${Object.entries(rec.fields).map(([k, v]) => `<dt data-no-i18n>${esc(syncedLabel(k))}</dt><dd data-no-i18n>${esc(v)}</dd>`).join('')
          || `<dt>${esc(tr('Fields'))}</dt><dd class="muted">—</dd>`}</dl>
        ${Object.keys(rec.raw || {}).length ? `<details class="mt-2"><summary>${esc(tr('Everything the source returned'))}</summary>
          <pre class="mono small asset-raw" data-no-i18n>${esc(JSON.stringify(rec.raw, null, 2))}</pre></details>` : ''}</div>`).join('');
    }).catch(() => { /* optional: an asset nothing synced */ });
    $('#rescan').onclick = async () => {
      try { const r = await post(`/assets/${id}/rescan`, {}); ok('Correlation run complete. ' + (r && r.matched !== undefined ? r.matched + ' matches.' : '')); render(); }
      catch (e) { err(e.detail); }
    };
    $('#delete').onclick = async () => {
      const c = await modal({ title: 'Delete asset', body: `<p>Delete <strong>${esc(a.name || a.hostname)}</strong>? Its findings go with it.</p>`, actions: [{ label: 'Delete', cls: 'btn-danger' }] });
      if (!c) return;
      try { await del('/assets/' + id); ok('Asset deleted.'); location.hash = '#/assets'; } catch (e) { err(e.detail); }
    };
  },
}));

window.newAsset = async function () {
  const split = s => (s || '').split(',').map(x => x.trim()).filter(Boolean);
  let a;
  const sel = (name, values, dflt) =>
    `<select name="${name}">${values.map(t => `<option value="${t}" ${t === dflt ? 'selected' : ''}>${titleCase(t)}</option>`).join('')}</select>`;
  const r = await modal({
    title: 'New asset',
    body: `
      <div><label>Name *</label><input name="name" required placeholder="scanner-01"></div>
      <div><label>Hostname</label><input name="hostname" placeholder="web-01.example.com"></div>
      <div><label>IP addresses (comma separated)</label><input name="ips" placeholder="192.0.2.10"></div>
      <div><label>Type</label>${sel('asset_type', ASSET_TYPES, 'server')}</div>
      <div><label>Environment</label>${sel('environment', ENVIRONMENTS, 'production')}</div>
      <div><label>Criticality</label>${sel('criticality', CRITICALITY, 'medium')}</div>
      <div><label>Data classification</label>${sel('data_classification', CLASSIFICATIONS, 'internal')}</div>
      <div><label>Exposure</label>${sel('exposure', EXPOSURES, 'internal')}</div>
      <div><label>Location</label><input name="location"></div>
      <div><label>Tags (comma separated)</label><input name="tags"></div>
      <p class="small muted">Criticality, classification and exposure are risk inputs, not labels — the engine weights each one.</p>`,
    actions: [{ label: 'Create asset', run: async r => {
    a = await post('/assets', {
      name: r.name,
      hostname: r.hostname || null,
      ip_addresses: split(r.ips),
      asset_type: r.asset_type,
      environment: r.environment,
      criticality: r.criticality,
      data_classification: r.data_classification,
      exposure: r.exposure,
      location: r.location || null,
      tags: split(r.tags),
    });
    } }],
  });
  if (!r) return;
  ok('Asset created.');
  location.hash = '#/assets/' + a.id;
};

/* ── Tickets ────────────────────────────────────────────────────────── */
/* ── Issues: the relation, when an external ITSM owns the work ─────────
 * This screen REPLACES Tickets for a tenant in external mode. It is not a
 * queue: VEYRS does not own the work and cannot move it. It is the record of
 * WHICH external issue was raised for WHICH finding on WHICH device and WHEN,
 * which is the thing an auditor asks for and the thing that would otherwise
 * exist only inside somebody else's Jira.
 *
 * Every column is answered from the `external_links` row alone. Fanning out one
 * Jira call per row is how a list view starts timing out at 200 findings and
 * gets blamed on VEYRS; Refresh is per-row and explicit.
 */
route('issues', listView({
  savedEntity: 'issues',
  title: 'Issues',
  blurb: () => `Remediation work for this organization lives in your ITSM. VEYRS keeps the
    relation: which issue covers which finding, on which device, raised when, due when.
    ${ticketingUsable ? '' : '<strong>The configured connector is missing or disabled — no new issue can be raised.</strong>'}`,
  endpoint: '/integrations/links',
  emptyHint: 'No external issue has been raised yet. Open a finding and press Raise issue, or select several in Findings.',
  setup: () => [
    { label: 'Choose who owns ticketing', href: '#/admin?tab=ticketing', note: 'internal queue, or an external ITSM' },
    { label: 'Configure the connector', href: '#/integrations?tab=itsm', note: 'base URL, credentials, project key' },
    { label: 'Raise the first issue', href: '#/findings?severity=critical', note: 'from a finding, or in bulk' },
  ],
  filters: [
    { name: 'q', label: 'Issue key, CVE or summary' },
    { name: 'severity', label: 'Severity', options: ['critical', 'high', 'medium', 'low'] },
    { name: 'remote_status', label: 'Remote status' },
    { name: 'is_active', label: 'Linked', options: [{ value: 'true', label: 'live' }, { value: 'false', label: 'unlinked' }] },
  ],
  cols: [
    { label: 'Issue', cell: r => (r.remote_url
        // rel=noopener: this opens a system whose page we do not control.
        ? `<a class="mono" href="${esc(r.remote_url)}" target="_blank" rel="noopener noreferrer">${esc(r.remote_key || r.remote_id)}</a>`
        : `<span class="mono">${esc(r.remote_key || r.remote_id)}</span>`)
      + `<div class="small muted">${esc(r.connector_name || r.system || '')}</div>`
      + (r.is_active ? '' : '<span class="pill st-neutral">unlinked</span>') },
    { label: 'What', cell: r => `<div>${esc(r.summary || '—')}</div>`
      + `<div class="small muted">${[r.cve_id, r.severity, r.risk_score != null ? 'risk ' + r.risk_score : null]
          .filter(Boolean).map(esc).join(' · ')}</div>` },
    { label: 'Device', cell: r => r.asset_name
        ? `<a href="#/assets/${esc(r.asset_id)}">${esc(r.asset_name)}</a>`
          + (r.asset_environment ? `<div class="small muted">${esc(r.asset_environment)}</div>` : '')
        : '<span class="muted small">—</span>' },
    { label: 'Remote status', cell: r => r.remote_status
        ? `<span class="pill st-neutral">${esc(r.remote_status)}</span>`
        : '<span class="muted small">never read</span>' },
    /* Printed next to the remote status on purpose. A finding VEYRS has since
       verified as fixed while its Jira issue is still open -- or the reverse --
       is the single most useful disagreement this screen can show, and it only
       exists because both sides are on the row. */
    { label: 'VEYRS finding', cell: r => r.finding_id
        ? `<a href="#/findings/${esc(r.finding_id)}">${esc(r.finding_state || 'open')}</a>`
        : '<span class="muted small">detached</span>' },
    { label: 'Dates', cell: r => `<div class="small">raised ${fmtDay(r.created_at)}</div>`
      + (r.due_at ? `<div class="small muted">due ${fmtDay(r.due_at)}</div>` : '')
      + (r.last_pulled_at ? `<div class="small muted">read ${fmtDay(r.last_pulled_at)}</div>` : '') },
    { label: '', cell: r => (can('ticket:write')
        ? `<button class="btn btn-sm" data-refresh="${esc(r.id)}">Refresh</button>`
          + (r.is_active ? ` <button class="btn btn-sm" data-unlink="${esc(r.id)}">Unlink</button>` : '')
        : '') + (r.last_error ? `<div class="small form-error">${esc(r.last_error)}</div>` : '') },
  ],
}));

/* Row actions for the Issues list. Delegated on the view rather than wired per
   row, because `listView` re-renders the table wholesale on every filter. */
document.addEventListener('click', async (e) => {
  const rb = e.target.closest('[data-refresh]');
  if (rb) {
    rb.disabled = true;
    try { const l = await post(`/integrations/links/${rb.dataset.refresh}/refresh`, {});
      // The route never throws for a remote failure -- it records it. So a
      // "success" with last_error set is the case to report honestly.
      if (l.last_error) err(l.last_error); else ok(`Status: ${l.remote_status || 'unchanged'}.`);
      render();
    } catch (ex) { err(ex.detail); rb.disabled = false; }
    return;
  }
  const ub = e.target.closest('[data-unlink]');
  if (!ub) return;
  const r = await modal({
    title: 'Unlink this issue',
    body: `<p class="small">VEYRS forgets the relation. <strong>The issue in the remote system is not
      closed, changed or deleted</strong> — VEYRS is the system of record for the finding, never for
      somebody else's queue.</p>
      <p class="small muted">The finding becomes eligible to have a new issue raised for it.</p>`,
    actions: [{ label: 'Unlink' }],
  });
  if (!r) return;
  try { await post(`/integrations/links/${ub.dataset.unlink}/unlink`, {}); ok('Unlinked.'); render(); }
  catch (ex) { err(ex.detail); }
});

/* Mirrors veyrs.models.ticketing.TicketState / OPEN_TICKET_STATES. */
const TICKET_STATES = ['open', 'in_progress', 'on_hold', 'awaiting_approval', 'approved', 'rejected',
  'scheduled', 'implemented', 'verifying', 'resolved', 'closed', 'cancelled'];
const OPEN_TICKET_STATES = ['open', 'in_progress', 'on_hold', 'awaiting_approval', 'approved', 'scheduled', 'implemented', 'verifying'];
/* Past its due date and still open, whether or not the SLA sweep has set
   `sla_breached` yet: "Aug 19, 2026" with no marker read as on time. */
const ticketOverdue = t => !!t.due_at && OPEN_TICKET_STATES.includes(t.state) && new Date(t.due_at) < new Date();

route('tickets', listView({
  savedEntity: 'tickets',
  setup: [
    { label: 'Open a finding', href: '#/findings', note: 'Create ticket on the finding, or bulk-select several' },
    { label: 'Or let VEYRS open them', href: '#/automation?tab=tickets', note: 'automatic tickets above a risk threshold' },
  ],
  title: 'Tickets',
  blurb: 'ITIL-shaped work items. A <em>change</em> cannot close without approval — the graph enforces it, not a convention.',
  endpoint: '/tickets',
  defaultOrder: 'due',
  emptyHint: 'Tickets are usually created by a workflow when a finding crosses a risk threshold.',
  actions: `<button class="btn btn-primary" data-act="newTicket">New ticket</button>`,
  // (0.45.0) State is a fixed set (models/ticketing.TicketState), so it is a
  // select: a free-text "inprogress" silently returned an empty list.
  filters: [
    { name: 'q', label: 'Reference or title' },
    { name: 'state', label: 'State', options: TICKET_STATES },
    { name: 'ticket_type', label: 'Type', options: ['incident', 'problem', 'change', 'remediation', 'service_request', 'exception'] },
    { name: 'priority', label: 'Priority', options: ['critical', 'high', 'medium', 'low'] },
  ],
  cols: [
    { label: 'Reference', sort: 'reference', dir: 'ascending', cell: r => `<span class="mono">${esc(r.reference || String(r.id).slice(0, 8))}</span>` },
    { label: 'Title', cell: r => esc(r.title) },
    { label: 'Type', sort: 'type', dir: 'ascending', cell: r => esc(titleCase(r.ticket_type)) },
    { label: 'Priority', sort: 'priority', cell: r => sevPill(r.priority) },
    { label: 'State', sort: 'state', dir: 'ascending', cell: r => statePill(r.state) },
    { label: 'Due', sort: 'due', dir: 'ascending', sortLabel: 'due date, breached first', cell: r => r.sla_breached ? `<span class="pill sev-critical">Breached</span><div class="small muted">${fmtDay(r.due_at)}</div>`
        : ticketOverdue(r) ? `<span class="pill st-warn">Overdue</span><div class="small muted">${fmtDay(r.due_at)}</div>` : fmtDay(r.due_at) },
    { label: 'External', cell: r => r.external_key ? `<span class="mono small">${esc(r.external_system || '')} ${esc(r.external_key)}</span>` : '' },
    { label: 'Created', sort: 'created', cell: r => fmtDate(r.created_at) },
  ],
  detail: async (view, parts) => {
    const id = parts[0];
    const t = await get('/tickets/' + id);
    let links = [];
    try { links = (await get(`/integrations/tickets/${id}/links`)) || []; } catch { /* optional */ }
    const allowed = t.allowed_transitions || [];
    view.innerHTML = `
      <div class="page-head"><div><h1 data-no-i18n>${esc(t.title)}</h1>
        <p><span class="mono">${esc(t.reference || id)}</span> · ${esc(titleCase(t.ticket_type || ''))} ${statePill(t.state)} ${sevPill(t.priority)}
          ${t.sla_breached ? '<span class="pill sev-critical">SLA breached</span>' : ''}</p></div>
        <div class="page-actions"><button class="btn btn-primary" id="tr" ${allowed.length ? '' : 'disabled'}>Transition…</button><button class="btn" id="cm">Comment…</button><button class="btn" id="push">Push to ITSM…</button></div></div>
      <div class="grid cols-2">
        <div class="card"><h2>Detail</h2><dl class="kv">
          <dt>Description</dt><dd>${esc(t.description || '—')}</dd>
          <dt>Resolution</dt><dd>${esc(t.resolution || '—')}</dd>
          <dt>Team</dt><dd>${esc(teamName(t.assigned_team_id) || '—')}</dd>
          <dt>Assignee</dt><dd class="mono small">${esc(t.assigned_user_id || '—')}</dd>
          <dt>Finding</dt><dd>${t.finding_id ? `<a href="#/findings/${esc(t.finding_id)}" class="mono small">${esc(t.finding_id)}</a>` : '—'}</dd>
          <dt>Asset</dt><dd>${t.asset_id ? `<a href="#/assets/${esc(t.asset_id)}" class="mono small">${esc(t.asset_id)}</a>` : '—'}</dd>
          ${t.ticket_type === 'change' ? `<dt>Change type</dt><dd>${esc(titleCase(t.change_type || '—'))}</dd>
          <dt>Approver</dt><dd class="mono small">${esc(t.approver_id || '— not yet approved')}</dd>
          <dt>Approved</dt><dd>${fmtDate(t.approved_at)}</dd>
          <dt>Window</dt><dd>${fmtDate(t.scheduled_start)} → ${fmtDate(t.scheduled_end)}</dd>` : ''}
          <dt>Due</dt><dd>${fmtDate(t.due_at)}</dd>
          <dt>Resolved</dt><dd>${fmtDate(t.resolved_at)}</dd>
          <dt>Closed</dt><dd>${fmtDate(t.closed_at)}</dd>
          <dt>Created</dt><dd>${fmtDate(t.created_at)}</dd>
          <dt>Labels</dt><dd>${(t.labels || []).map(l => `<span class="pill st-neutral">${esc(l)}</span>`).join(' ') || '—'}</dd>
          <dt>Next states</dt><dd>${allowed.map(s => `<span class="pill st-neutral">${esc(titleCase(s))}</span>`).join(' ') || '<span class="muted">terminal state</span>'}</dd>
        </dl></div>
        <div class="card"><h2>External links</h2>
          ${table([
            { label: 'Connector', cell: r => esc(r.connector_name || r.connector || '—') },
            { label: 'Remote key', cell: r => r.url ? `<a href="${esc(r.url)}" target="_blank" rel="noopener" class="mono">${esc(r.remote_key || r.external_id)}</a>` : `<span class="mono">${esc(r.remote_key || r.external_id || '—')}</span>` },
            { label: 'Synced', cell: r => fmtDate(r.last_synced_at) },
          ], links, { emptyTitle: 'Not pushed anywhere', emptyHint: 'Configure a ServiceNow or Jira connector under Integrations.' })}</div>
      </div>
      <div class="grid cols-2 mt-4">
        <div class="card"><h2>Comments</h2>
          ${table([
            { label: 'When', cell: r => fmtDate(r.created_at) },
            { label: 'Who', cell: r => esc(r.author_label || r.actor_label || '—') },
            { label: 'Comment', cell: r => esc(r.body || '') },
          ], t.comments || [], { emptyTitle: 'No comments yet' })}</div>
        <div class="card"><h2>History</h2>
          ${table([
            { label: 'When', cell: r => fmtDate(r.created_at || r.occurred_at) },
            { label: 'Event', cell: r => statePill(r.event || r.kind || r.type) },
            { label: 'Detail', cell: r => esc((r.note || r.message || '').slice(0, 120)) },
          ], t.events || [], { emptyTitle: 'No events yet' })}</div>
      </div>`;
    $('#tr').onclick = async () => {
      // The backend owns the ITIL graph; offer only what it will accept.
      const r = await modal({
        title: 'Transition ticket',
        body: `<div><label>Target state</label><select name="state">${allowed.map(s => `<option value="${esc(s)}">${esc(titleCase(s))}</option>`).join('')}</select></div>
          <div><label>Note</label><textarea name="note"></textarea></div>
          <div><label>Resolution (required by closing states)</label><input name="resolution"></div>`,
        actions: [{ label: 'Transition', run: f => post(`/tickets/${id}/transition`, { state: f.state, note: f.note || null, resolution: f.resolution || null }) }],
      });
      if (!r) return;
      ok('Transitioned.'); render();
    };
    $('#cm').onclick = async () => {
      const r = await modal({ title: 'Add comment', body: `<div><label>Comment</label><textarea name="body" required></textarea></div>`,
        actions: [{ label: 'Add comment', run: f => post(`/tickets/${id}/comments`, { body: f.body }) }] });
      if (!r) return;
      ok('Comment added.'); render();
    };
    $('#push').onclick = async () => {
      const conns = await get('/integrations/connectors').catch(() => []);
      const list = Array.isArray(conns) ? conns : (conns.items || []);
      if (!list.length) return err('No ITSM connector is configured.');
      const r = await modal({ title: 'Push to ITSM', body: `<div><label>Connector</label><select name="cid">${list.map(c => `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.kind || c.provider)})</option>`).join('')}</select></div>`, actions: [{ label: 'Push', run: f => post(`/integrations/connectors/${f.cid}/push/${id}`, {}) }] });
      if (!r) return;
      ok('Pushed.'); render();
    };
  },
}));

window.newTicket = async function () {
  let t;
  const r = await modal({
    title: 'New ticket',
    body: `<div><label>Title *</label><input name="title" required></div>
      <div><label>Type</label><select name="ticket_type">${['remediation', 'incident', 'problem', 'change', 'service_request'].map(t => `<option value="${t}">${titleCase(t)}</option>`).join('')}</select></div>
      <div><label>Priority</label><select name="priority">${CRITICALITY.map(t => `<option value="${t}" ${t === 'medium' ? 'selected' : ''}>${titleCase(t)}</option>`).join('')}</select></div>
      <div><label>Description</label><textarea name="description"></textarea></div>`,
    actions: [{ label: 'Create', run: async f => {
      t = await post('/tickets', { title: f.title, ticket_type: f.ticket_type, priority: f.priority, description: f.description || null });
    } }],
  });
  if (!r) return;
  ok('Ticket created.'); location.hash = '#/tickets/' + t.id;
};

/* ── CVSS calculator (brief §25) ────────────────────────────────────── */
const CVSS_VERSIONS = ['2.0', '3.0', '3.1', '4.0'];

route('cvss', async (view, _p, params) => {
  const version = params.get('v') || '3.1';
  // Provenance is per visit: arriving at the calculator fresh must not show
  // chips left over from a bulletin somebody analysed twenty minutes ago.
  assistSource = {};
  const spec = await get('/cvss/metrics/' + version);
  const selected = {};
  (spec.groups || []).forEach(g => g.metrics.forEach(m => {
    if (m.mandatory) selected[m.abbrev] = m.values[0].value;
  }));

  view.innerHTML = `
    <div class="page-head"><div><h1>CVSS Calculator</h1>
      <p>Scores come from the VEYRS engine, which is validated against FIRST's official reference vectors — 4,382 of them, every release. Nothing here is an approximation.</p></div>
      <div class="page-actions"><button class="btn btn-primary" id="assist-btn">Analyse a bulletin…</button></div></div>
    <div class="tabs">${CVSS_VERSIONS.map(v => `<button data-v="${v}" class="${v === version ? 'active' : ''}">CVSS v${v}</button>`).join('')}</div>
    <div class="cvss-layout">
      <div class="card" id="metrics"></div>
      <div class="stack">
        <div class="card score-panel" id="score"><div class="loading">Select metrics…</div></div>
        <div class="card"><h2>Load a vector</h2>
          <input id="vec-in" class="mono" placeholder="CVSS:3.1/AV:N/AC:L/…">
          <div class="row mt-2"><button class="btn btn-sm" id="vec-load">Parse &amp; load</button>
          <button class="btn btn-sm" id="vec-validate">Validate</button></div></div>
      </div>
    </div>
    <div class="card mt-4" id="explain-card" hidden><h2>Metric breakdown</h2><div id="explain-body"></div></div>`;

  view.querySelector('.tabs').onclick = e => { if (e.target.dataset.v) location.hash = '#/cvss?v=' + e.target.dataset.v; };

  function paint() {
    /* (0.45.0) Each metric is a radio group (WCAG 4.1.2 / 1.4.1): the chosen
       value is announced as "checked", not shown by colour alone; one tab
       stop per metric, arrows move the choice. Group titles are h2 under the
       page h1 (they were h3 with no h2 between). */
    $('#metrics').innerHTML = (spec.groups || []).map((g, gi) => `
      <div class="metric-group"><h2>${esc(g.group)}</h2>
        ${g.metrics.map((m, mi) => {
          // Several specifications already expose an explicit "Not Defined"
          // value (X). Adding our own would show the option twice.
          const hasUndefined = m.values.some(v => v.value === 'X' || /not\s*defined/i.test(v.name || ''));
          // A metric the bulletin assistant filled in carries a chip saying
          // which half of the answer it came from. Once the analyst clicks a
          // different value it is theirs, so the chip flips to "you" -- a
          // provenance mark that survives being overruled is a lie.
          const prov = assistSource[m.abbrev];
          const radio = (on, v, label) => `<button type="button" class="opt ${on ? 'on' : ''}" role="radio" aria-checked="${on}" tabindex="${on ? 0 : -1}" data-m="${esc(m.abbrev)}" data-v="${esc(v)}">${esc(label)}</button>`;
          return `<div class="metric">
          <div class="metric-name" id="m-${gi}-${mi}">${esc(m.name)}<span class="abbr">${esc(m.abbrev)}</span>${
            prov ? `<span class="prov prov-${prov === 'bulletin' ? 'bulletin' : 'model'}">${esc(prov)}</span>` : ''}</div>
          <div class="opts" role="radiogroup" aria-labelledby="m-${gi}-${mi}">
            ${(m.mandatory || hasUndefined) ? '' : radio(selected[m.abbrev] === undefined, '', 'Not defined')}
            ${m.values.map(v => {
              const isUndef = v.value === 'X' || /not\s*defined/i.test(v.name || '');
              // With nothing chosen, the spec's own "Not Defined" is the state.
              const on = selected[m.abbrev] === v.value || (selected[m.abbrev] === undefined && isUndef);
              return radio(on, v.value, v.name);
            }).join('')}
          </div></div>`;
        }).join('')}
      </div>`).join('');
    // A group with nothing checked still needs its one tab stop.
    $$('#metrics .opts').forEach(g => { if (!$('[tabindex="0"]', g)) { const f = $('.opt', g); if (f) f.tabIndex = 0; } });
    $$('#metrics .opt').forEach(b => b.onclick = () => {
      const m = b.dataset.m, v = b.dataset.v;
      if (v === '') delete selected[m]; else selected[m] = v;
      delete assistSource[m];      // the analyst just took ownership of this one
      paint(); score();
      // paint() rebuilt the buttons: keep the focus on the choice just made.
      $$('#metrics .opt').find(x => x.dataset.m === m && x.dataset.v === v)?.focus();
    });
  }
  // Roving choice inside a radio group: arrows move AND select, as a native
  // radio group does; Home/End jump to the ends.
  $('#metrics').addEventListener('keydown', e => {
    const b = e.target.closest?.('.opt[role="radio"]');
    if (!b) return;
    const all = $$('.opt', b.parentElement);
    const i = all.indexOf(b);
    const to = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: all.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    all[(to + all.length) % all.length].click();
  });

  function buildVector() {
    const parts = Object.entries(selected).map(([k, v]) => `${k}:${v}`);
    if (!parts.length) return null;
    return version === '2.0' ? parts.join('/') : `CVSS:${version}/${parts.join('/')}`;
  }

  async function score() {
    const vector = buildVector();
    if (!vector) return;
    try {
      const r = await post('/cvss/score', { vector });
      const sev = String(r.severity || '').toLowerCase();
      $('#score').innerHTML = `
        <h2>Score</h2>
        <div class="score-big" style="color:${sevInk(sev)}">${fmtScore(r.score ?? r.base_score)}</div>
        <div>${sevPill(r.severity)} ${r.nomenclature ? `<span class="pill st-neutral">${esc(r.nomenclature)}</span>` : ''}</div>
        <div class="score-vector">${esc(r.vector)}</div>
        <div class="score-sub">
          <div>Base<b>${fmtScore(r.base_score)}</b></div>
          <div>Temporal / Threat<b>${fmtScore(r.temporal_score)}</b></div>
          <div>Environmental<b>${fmtScore(r.environmental_score)}</b></div>
          <div>Version<b>${esc(r.version)}</b></div>
        </div>
        <div class="row mt-3">
          <button class="btn btn-sm" id="copy">Copy vector</button>
          <button class="btn btn-sm" id="explain-btn">Explain</button>
        </div>`;
      $('#copy').onclick = () => { navigator.clipboard.writeText(r.vector); ok('Vector copied.'); };
      $('#explain-btn').onclick = async () => {
        $('#explain-card').hidden = false;
        const x = await post('/cvss/explain', { vector: r.vector }).catch(() => null);
        const metrics = (x && (x.metrics || x.explanation)) || r.metrics || [];
        $('#explain-body').innerHTML = table([
          { label: 'Group', cell: m => esc(m.group) },
          { label: 'Metric', cell: m => `${esc(m.name)} <span class="mono muted">(${esc(m.abbrev)})</span>` },
          { label: 'Value', cell: m => esc(m.value_name || m.value) },
          { label: 'Weight', num: true, cell: m => m.weight === undefined ? '—' : m.weight },
          { label: 'Source', cell: m => m.defaulted ? '<span class="muted small">default</span>' : 'selected' },
        ], metrics);
        if (x && x.narrative) $('#explain-body').insertAdjacentHTML('afterbegin', `<p>${esc(x.narrative)}</p>`);
      };
    } catch (e) {
      $('#score').innerHTML = `<h2>Score</h2><p class="muted">${esc(e.detail)}</p><div class="score-vector">${esc(vector)}</div>`;
    }
  }

  $('#vec-load').onclick = async () => {
    const v = $('#vec-in').value.trim();
    if (!v) return;
    try {
      const r = await post('/cvss/score', { vector: v });
      if (String(r.version) !== String(version)) { location.hash = '#/cvss?v=' + r.version; return; }
      Object.keys(selected).forEach(k => delete selected[k]);
      (r.metrics || []).forEach(m => { if (!m.defaulted) selected[m.abbrev] = m.value; });
      paint(); score();
    } catch (e) { err(e.detail); }
  };
  $('#vec-validate').onclick = async () => {
    const v = $('#vec-in').value.trim();
    try { const r = await post('/cvss/validate', { vector: v }); (r.valid ?? true) ? ok('Vector is valid (v' + (r.version || '?') + ').') : err(r.detail || 'Invalid vector.'); }
    catch (e) { err(e.detail); }
  };

  $('#assist-btn').onclick = () => assistDialog(version, (metrics, source) => {
    Object.keys(selected).forEach(k => delete selected[k]);
    Object.entries(metrics).forEach(([k, v]) => { selected[k] = v; });
    assistSource = source;
    paint(); score();
  });

  paint();
  score();
});

/* ── Bulletin assistant ────────────────────────────────────────────────
   A bulletin answers the calculator's eight questions in prose, in a
   different order, usually without naming a single metric. This reads it and
   fills the form in — and, more usefully, tells you whether the thing it
   describes is on any of your assets.

   Three properties are deliberate and visible in the UI, because they are the
   difference between a helper and something that quietly makes a report
   wrong:

   * A vector the bulletin PRINTS wins outright. The model is never asked to
     second-guess a number the vendor published, and the chip on each metric
     says which of the two it came from.
   * The score is never the model's. Whatever vector comes out is scored by
     the same engine the rest of the page uses.
   * Nothing is applied. It fills the form; the analyst confirms it. */
function assistDialog(version, apply) {
  return modal({
    title: 'Analyse a security bulletin',
    wide: true,
    body: `
      <p class="small muted">Paste the advisory text — a vendor PSIRT page, a CERT
        bulletin, a mailing-list post. VEYRS pulls out the CVE identifiers and any
        CVSS vector it already carries, checks both against <strong>your</strong>
        inventory, and asks the model only about the metrics nothing else could
        settle.</p>
      <div><label>Bulletin text *</label>
        <textarea name="text" rows="12" placeholder="Paste the advisory here…"></textarea></div>
      <label class="inline mt-2"><input type="checkbox" name="use_ai" checked>
        Ask the AI model for the metrics the text does not spell out</label>
      <p class="field-help">Untick to run only the deterministic half — extraction plus
        the inventory cross-check. Nothing leaves your infrastructure either way unless
        your AI policy allows an external provider, and the result says which was used.</p>
      <div id="assist-out"></div>`,
    actions: [{
      label: 'Analyse', keepOpen: true,
      run: async (form, root) => {
        const out = root.querySelector('#assist-out');
        if (!form.text || form.text.trim().length < 20) { err('Paste the bulletin text first.'); return false; }
        out.innerHTML = '<div class="loading">Reading the bulletin…</div>';
        let r;
        try {
          r = await post('/cvss/assist', { text: form.text, version, use_ai: form.use_ai });
        } catch (e) { out.innerHTML = `<p class="muted">${esc(e.detail)}</p>`; return false; }

        const src = k => {
          const s = r.metric_source[k];
          return `<span class="prov prov-${s === 'bulletin' ? 'bulletin' : 'model'}">${s}</span>`;
        };
        const inv = r.inventory || {};
        const affected = (inv.cves || []).reduce((n, c) => n + (c.open_findings || 0), 0);

        out.innerHTML = `
          <div class="card mt-4">
            <h3>Does this affect you?</h3>
            ${(inv.cves || []).length ? `<ul class="small">${(inv.cves || []).map(c => `
              <li><a href="#/intel/cve/${esc(c.cve_id)}" class="mono">${esc(c.cve_id)}</a> —
                ${c.in_catalogue
                  ? `${c.open_findings ? `<strong>${fmtNum(c.open_findings)} open finding(s)</strong> in your estate`
                                        : 'no open findings in your estate'}${
                      c.internet_exposed ? `, ${fmtNum(c.internet_exposed)} on internet-facing assets` : ''}${
                      c.kev ? ' · <span class="pill pill-kev">KEV</span>' : ''}${
                      c.epss_score != null ? ` · EPSS ${fmtPct(c.epss_score)}` : ''}`
                  : '<span class="muted">not in the VEYRS CVE catalogue — either it is very new, or the identifier is wrong</span>'}
              </li>`).join('')}</ul>`
              : '<p class="small muted">The text names no CVE identifier.</p>'}
            ${(inv.products || []).length ? `<p class="small mt-2">Software the bulletin names that you actually run:
              ${(inv.products || []).map(p => `<span class="pill st-neutral">${esc(p.vendor || '?')} ${esc(p.product)} ×${fmtNum(p.installations)}</span>`).join(' ')}</p>`
              : '<p class="small muted mt-2">None of the software it names is in your inventory — which may mean you are not affected, or may mean that product is not mapped to a CPE on your assets.</p>'}
            ${inv.scope_restricted ? '<p class="small muted">These counts cover the assets your role can see, not the whole estate.</p>' : ''}
            ${affected ? '' : '<p class="small muted">Nothing in your estate matches — the vector below is still worth having for the record.</p>'}
          </div>

          <div class="card mt-3">
            <h3>Proposed vector</h3>
            ${r.vector
              ? `<p class="mono">${esc(r.vector)} — <strong>${fmtScore((r.score || {}).score)}</strong> ${sevPill((r.score || {}).severity)}</p>`
              : '<p class="muted small">Not enough to build a complete vector yet.</p>'}
            <p class="small">${Object.keys(r.metrics).map(k => `<span class="mono">${esc(k)}:${esc(r.metrics[k])}</span>${src(k)}`).join(' &nbsp; ')}</p>
            ${(r.needs_decision || []).length ? `<p class="explainer-warn small">Still yours to decide:
              ${esc((r.needs_decision || []).join(', '))}. The bulletin does not say, and a guess here is
              the kind that lands in a report.</p>` : ''}
            ${(r.ai || {}).summary ? `<p class="small mt-2"><strong>Model summary.</strong> ${esc(r.ai.summary)}</p>` : ''}
            ${(r.ai || {}).rationale ? `<details class="mt-2"><summary class="small muted">Why the model chose each metric</summary>
              <dl class="kv mt-2">${Object.entries(r.ai.rationale).map(([k, v]) =>
                `<dt class="mono">${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl></details>` : ''}
            ${(r.ai || {}).used && !(r.ai || {}).allowed
              ? `<p class="small muted">The model was not consulted: ${esc(r.ai.block_reason || tr('blocked by your AI policy'))}.
                 Everything above came from the text and your inventory.</p>`
              : ((r.ai || {}).used ? `<p class="small muted">Model: <span class="mono">${esc(r.ai.provider)}/${esc(r.ai.model)}</span>${
                    r.ai.external ? ' — <strong>external provider</strong>' : ' (local)'}.
                 The score itself is computed by VEYRS, never by the model.</p>` : '')}
            ${((r.ai || {}).rejected || []).length ? `<p class="small muted">Discarded as not valid CVSS ${esc(version)}:
              ${esc(r.ai.rejected.join('; '))}.</p>` : ''}
            ${r.truncated ? `<p class="small muted">Only the first ${fmtNum(r.chars_analysed)} characters were analysed.</p>` : ''}
            ${Object.keys(r.metrics).length
              ? '<button type="button" class="btn btn-primary mt-3" id="assist-apply">Fill the calculator with this</button>'
              : ''}
          </div>`;

        const applyBtn = out.querySelector('#assist-apply');
        if (applyBtn) applyBtn.onclick = () => {
          apply(r.metrics, r.metric_source);
          ok('Calculator filled — check the metrics marked “model” before you use the score.');
          // Through modal()'s own close path: removing the node by hand left
          // the page behind inert (0.45.0 dialogs make it inert).
          root.querySelector('[data-x="cancel"]')?.click();
        };
        return false;   // keep the dialog open: the result IS the point
      },
    }],
  });
}

/* ── Threat intelligence ────────────────────────────────────────────── */
const FEED_TABS = ['sources', 'runs', 'schedule'];
route('intel', async (view, parts, params) => {
  if (parts[0] === 'cve' && parts[1]) return cveDetail(view, parts[1]);
  if (parts[0] === 'cwe' && parts[1]) return cweDetail(view, parts[1]);
  // 0.43.0: the feed settings moved to Configure. An old bookmark lands there.
  if (FEED_TABS.includes(params.get('tab'))) {
    location.replace(location.pathname + location.search + '#/feeds?tab=' + params.get('tab'));
    return;
  }
  const tab = ['cve', 'kev', 'news'].includes(params.get('tab')) ? params.get('tab') : 'cve';
  // The estate lens. Default ON, and it lives in the URL rather than in a
  // module variable so a bookmarked or pasted link carries the same view the
  // person who sent it was looking at — a screenshot of "17 CVEs" is not the
  // same claim as a screenshot of "17 of 359 353".
  // Three lenses, narrowest first. 'exposed' (default since 0.35.1) = an open
  // finding exists, i.e. a version was actually evaluated; 'estate' = the CVE
  // names a product you run, versions NOT compared (Heartbleed shows up for
  // OpenSSL 3.0); 'all' = the catalogue.
  const scope = ['estate', 'all'].includes(params.get('scope')) ? params.get('scope') : 'exposed';
  const scoped = scope !== 'all';
  const health = await get('/intel/health').catch(() => ({}));
  // /intel/health nests everything: counts.{cve,epss,kev} plus one block per
  // feed with status/age_hours/watermark. The flat cve_count-style fields the
  // first version read here never existed — the cards showed "—" over a loaded
  // dictionary, which is exactly the misread the resolved/placeholder work in
  // phase 25 exists to prevent.
  const counts = health.counts || {};
  const feedPill = (k) => {
    const f = health[k];
    if (!f) return `<span class="pill st-neutral mono">${k}: ?</span>`;
    const okF = f.status === 'ok';
    const age = Number(f.age_hours);
    return `<span class="pill ${okF ? 'st-ok' : 'st-warn'} mono" title="watermark ${esc(f.watermark || '—')}">${k}: ${okF ? (isFinite(age) ? age.toFixed(0) + ' h ago' : 'ok') : esc(f.status || 'unknown')}</span>`;
  };
  const ages = ['nvd', 'epss', 'kev'].map(k => Number((health[k] || {}).age_hours)).filter(isFinite);
  const inv = health.inventory || {};
  // Under the estate lens the inventory IS the boundary of what you can see, so
  // a broken inventory and a clean estate render the same empty table. Say so
  // where the numbers are, not in a document nobody opens during an incident.
  const warnStyle = 'border-left-color:var(--veyrs-high);border-color:color-mix(in srgb,var(--veyrs-high) 30%,transparent);background:color-mix(in srgb,var(--veyrs-high) 6%,var(--surface))';
  let invWarning = '';
  if (!inv.installations) {
    invWarning = `<div class="scope-banner" role="status" style="${warnStyle}">
      <strong>No software inventory.</strong>
      <span>Nothing on this screen can be scoped to your estate, because nothing has been
      inventoried yet. The filtered lists below will look empty — that is a missing inventory,
      not a clean estate. Feed it from ${activeScanning
        ? '<a href="#/scanner">the execution agent</a>, a '
        : ''}<a href="#/integrations?tab=scanners">scanner connector</a>, or a credentialled scan import.</span></div>`;
  } else if (inv.unresolved) {
    invWarning = `<div class="scope-banner" role="status" style="${warnStyle}">
      <strong>${fmtNum(inv.unresolved)} of ${fmtNum(inv.installations)} installations did not resolve to a dictionary entry.</strong>
      <span>Their CVEs cannot appear under the estate filter at all — not as “unmatched”, but as
      nothing. Until they resolve, treat the counters below as a floor.</span></div>`;
  }
  // The hourly tick drives the feeds, the SLA sweep and housekeeping. Shown only
  // when the API reports it (GET /intel/health -> tick.status): never_run, ok,
  // failing (last run failed) or stale (no success within stale_after_minutes).
  const tick = health.tick;
  const tickBad = tick && tick.status && tick.status !== 'ok';
  const tickAge = tick && Number.isFinite(Number(tick.minutes_since_success))
    ? (tick.minutes_since_success >= 120 ? tr('{n} h ago', { n: Math.round(tick.minutes_since_success / 60) })
      : tr('{n} min ago', { n: Math.round(tick.minutes_since_success) })) : tr('never');
  const tickPill = tick ? `<span class="pill ${tickBad ? 'st-warn' : 'st-ok'} mono" title="last success ${esc(tick.last_success_at || '—')}">tick: ${tickBad ? esc(String(tick.status).replace('_', ' ')) : tickAge}</span>` : '';
  if (tickBad) {
    invWarning += `<div class="scope-banner" role="status" style="${warnStyle}">
      <strong>The hourly maintenance tick is ${esc(String(tick.status).replace('_', ' '))}.</strong>
      <span>${esc(tr(tick.last_detail
        ? 'Last success: {age} (expected within {n} min). Feeds, the SLA sweep, notification dispatch and housekeeping all ride on it — {detail}. Check the timer that runs'
        : 'Last success: {age} (expected within {n} min). Feeds, the SLA sweep, notification dispatch and housekeeping all ride on it. Check the timer that runs',
      { age: tickAge, n: fmtNum(tick.stale_after_minutes || 0), detail: String(tick.last_detail || '').slice(0, 200) }))}
      <span class="mono">scripts/sync-intel.sh</span> on the application node.</span></div>`;
  }
  view.innerHTML = `
    <div class="page-head"><div><h1>Threat Intelligence</h1>
      <p>Authoritative feeds only: MITRE CWE, NVD, FIRST EPSS and the CISA KEV catalog. How often each one
      refreshes is <a href="#/feeds?tab=schedule">a setting</a> (Settings → Threat intel feeds), not a hard-coded timer — the pills below are
      each feed's freshness, and a red one means the last run needs looking at, not that a button needs
      pressing.</p>
      <p class="small muted">The catalogue is deliberately larger than your estate: correlation is computed
      <em>from</em> it, so a CVE that was never ingested cannot match an asset — it is simply absent, which
      reads as “not affected”. The lists below therefore show <strong>only CVEs with an open finding on
      your assets</strong> by default; “Software you run” widens to every CVE that names one of your products
      (versions not compared), and the whole catalogue is one more click away.</p></div>
      <div class="page-actions">${feedPill('nvd')} ${feedPill('epss')} ${feedPill('kev')} ${tickPill}</div></div>
    ${invWarning}
    <div class="grid cols-4 mb-3">
      <div class="card stat crit"><span class="label">CVEs affecting you</span>
        <span class="value">${fmtNum(counts.cve_exposed)}</span>
        <span class="hint">with an open finding · ${fmtNum(counts.cve_affecting_estate)} name software you run · ${fmtNum(counts.cve)} in the catalogue</span></div>
      <div class="card stat crit"><span class="label">KEV affecting you</span>
        <span class="value">${fmtNum(counts.kev_exposed)}</span>
        <span class="hint">with an open finding · ${fmtNum(counts.kev_affecting_estate)} name software you run · ${fmtNum(counts.kev)} known exploited</span></div>
      <div class="card stat"><span class="label">Products resolved</span>
        <span class="value">${fmtNum(inv.distinct_products)}</span>
        <span class="hint">${esc(tr(inv.unresolved ? '{n} installations · {unresolved} unresolved' : '{n} installations', { n: fmtNum(inv.installations), unresolved: fmtNum(inv.unresolved) }))}</span></div>
      <div class="card stat"><span class="label">Freshest feed</span>
        <span class="value t-lg">${ages.length ? Math.min(...ages).toFixed(1) + ' h ago' : '—'}</span>
        <span class="hint">${fmtNum(counts.epss)} EPSS scores</span></div>
    </div>
    <div class="tabs">
      ${[['cve', 'CVE'], ['kev', 'CISA KEV'], ['news', 'News']]
        .map(([k, l]) => `<button data-t="${k}" class="${tab === k ? 'active' : ''}">${l}</button>`).join('')}
    </div><div id="intel-body"><div class="loading">Loading…</div></div>`;

  // Carry the lens across tabs: switching CVE → KEV and silently re-widening to
  // the whole catalogue is how somebody ends up reading 1 678 KEV entries as
  // though they were theirs.
  view.querySelector('.tabs').onclick = e => {
    if (e.target.dataset.t) location.hash = '#/intel?tab=' + e.target.dataset.t + (scope === 'exposed' ? '' : '&scope=' + scope);
  };

  /* The switch, and why it is two labelled buttons rather than a checkbox: the
     number of rows behind each option is part of the control. "Estate (2 578)"
     vs "Catalogue (359 353)" answers "what am I not seeing" without a click. */
  const scopeSwitch = (exposedN, estateN, allN, noun) => {
    const btn = (k, label, n) => `<button class="btn btn-sm ${scope === k ? 'btn-primary' : ''}" data-scope="${k}">${label}${n == null ? '' : ' (' + fmtNum(n) + ')'}</button>`;
    const say = {
      exposed: 'Showing only ' + noun + ' with an open finding on at least one of your assets: the installed version was evaluated and is affected.',
      estate: 'Showing ' + noun + ' that name a product you run. Versions are NOT compared: a 0 under “Your assets” means no open finding, usually because your version is outside the affected range.',
      all: 'Showing all ' + noun + ' in the catalogue, including software you do not run.',
    }[scope];
    return `<div class="row mb-2">
      ${btn('exposed', 'Affecting you', exposedN)}
      ${btn('estate', 'Software you run', estateN)}
      ${btn('all', 'Whole catalogue', allN)}
      <span class="small muted">${say}</span>
    </div>`;
  };
  const wireScope = () => {
    (view.querySelectorAll('[data-scope]') || []).forEach(b => {
      b.onclick = () => {
        location.hash = '#/intel?tab=' + tab + (b.dataset.scope === 'exposed' ? '' : '&scope=' + b.dataset.scope);
      };
    });
  };

  const body = $('#intel-body');
  /* (0.45.0) Both catalogue tabs page through the whole lens instead of
     stopping at row 50 of "Affecting you (400)", and the CVE tab gets the
     same filter bar as every other list. Page, filters and sort live in the
     address bar, so a link reproduces the view. */
  const size = 50;
  const offset = Math.max(0, Number(params.get('offset') || 0));
  const mk = o => '#/intel' + qs(Object.assign(Object.fromEntries(params), o));
  const toLast = d => {
    if (d.total > 0 && offset >= d.total) { location.replace(mk({ offset: lastOffset(d.total, size) || '' })); return true; }
    return false;
  };
  const page = { size, page: Math.floor(offset / size) + 1 };
  if (tab === 'cve') {
    const order = ['published', 'epss', 'cvss', 'id'].includes(params.get('order')) ? params.get('order') : 'risk';
    const f = { q: params.get('q') || '', kev: params.get('kev') || '', min_cvss: params.get('min_cvss') || '' };
    const d = pageOf(await get('/intel/cve' + qs(Object.assign({
      q: f.q, kev: f.kev, min_cvss: f.min_cvss, order: order === 'risk' ? '' : order,
      affects_estate: scoped, exposed: scope === 'exposed',
    }, page))));
    if (toLast(d)) return;
    const sel = (name, label, opts) => `<select name="${name}" aria-label="${label}"><option value="">${label}: any</option>${opts.map(([v, l]) =>
      `<option value="${v}"${f[name] === v ? ' selected' : ''}>${l}</option>`).join('')}</select>`;
    const cveFiltered = !!(f.q || f.kev || f.min_cvss);
    body.innerHTML = scopeSwitch(counts.cve_exposed, counts.cve_affecting_estate, counts.cve, 'CVEs')
      + `<form class="filters" id="cve-filters" role="search" aria-label="Filter CVEs">
          <input name="q" type="search" aria-label="CVE, title or description" placeholder="CVE, title or description" value="${esc(f.q)}">
          ${sel('kev', 'Known exploited', [['true', 'In CISA KEV'], ['false', 'Not in KEV']])}
          ${sel('min_cvss', 'CVSS', [['9', 'CVSS ≥ 9 (critical)'], ['7', 'CVSS ≥ 7 (high+)'], ['4', 'CVSS ≥ 4 (medium+)']])}
          ${cveFiltered ? `<a class="btn btn-sm btn-ghost" href="${esc(mk({ q: '', kev: '', min_cvss: '', offset: '' }))}">Clear filters</a>` : ''}
          <button type="submit" hidden>Apply</button></form>`
      + table([
      // `sort` = GET /intel/cve `order` (intel.py: risk|published|epss|cvss|id).
      { label: 'CVE', sort: 'id', sortLabel: 'identifier, newest first', cell: r => `<a href="#/intel/cve/${esc(r.cve_id)}" class="mono">${esc(r.cve_id)}</a>` },
      { label: 'Published', sort: 'published', sortLabel: 'publication date, newest first', cell: r => fmtDay(r.published_at) },
      { label: 'CVSS', num: true, sort: 'cvss', cell: r => fmtScore(r.cvss_score ?? r.cvss_base_score) },
      { label: 'Severity', cell: r => sevPill(r.severity) },
      { label: 'EPSS', num: true, sort: 'epss', cell: r => r.epss_score == null ? '—' : fmtPct(r.epss_score) },
      { label: 'KEV', sort: 'risk', sortLabel: 'priority: KEV first, then EPSS, then CVSS', cell: r => r.kev ? `<span class="pill pill-kev">KEV</span>${r.kev_due_date ? `<div class="small muted">due ${fmtDay(r.kev_due_date)}</div>` : ''}` : '' },
      { label: 'Your assets', num: true, cell: r => r.affected_assets ? `<strong>${fmtNum(r.affected_assets)}</strong>` : fmtNum(r.affected_assets ?? 0) },
      { label: 'Age', num: true, cell: r => r.age_days == null ? '—' : r.age_days + 'd' },
      { label: 'Title', cell: r => esc((r.title || '').slice(0, 80)) },
    ], d.items, Object.assign({ list: true, caption: 'CVEs', sort: { current: order, href: k => mk({ order: k === 'risk' ? '' : k, offset: '' }) } }, cveFiltered
      ? { emptyTitle: 'No CVE matches these filters', emptyHint: 'Clear the filters, or widen the lens above.' }
      : scope === 'exposed'
      ? { emptyTitle: 'No open finding is linked to a CVE',
          emptyHint: 'Either nothing is open, or correlation and scans have not produced findings yet. “Software you run” lists the CVEs that name your products before versions are compared.' }
      : scoped
      ? { emptyTitle: 'Nothing in the catalogue names software you run',
          emptyHint: 'That is either genuinely good news or an inventory that has not resolved. Check the Products resolved counter above, then switch to the whole catalogue to confirm the feeds have data.' }
      : { emptyTitle: 'No CVE records', emptyHint: 'Feeds run on the intelligence schedule (Settings → Threat intel feeds → Schedule), from the host CLI or through POST /intel/feeds/nvd.' }))
      + pager({ total: d.total, offset: d.offset, limit: d.limit || size, mk, noun: 'CVEs' });
    wireScope();
    const cf = $('#cve-filters', body);
    cf.onsubmit = e => {
      e.preventDefault();
      const o = { offset: '' };
      $$('[name]', cf).forEach(i => { o[i.name] = i.value; });
      location.hash = mk(o);
    };
    $$('select', cf).forEach(x => { x.onchange = () => cf.requestSubmit(); });
    fitTables(body);
  } else if (tab === 'kev') {
    const d = pageOf(await get('/intel/kev' + qs(Object.assign({ affects_estate: scoped, exposed: scope === 'exposed' }, page))));
    if (toLast(d)) return;
    body.innerHTML = scopeSwitch(counts.kev_exposed, counts.kev_affecting_estate, counts.kev, 'KEV entries') + table([
      { label: 'CVE', cell: r => `<a href="#/intel/cve/${esc(r.cve_id)}" class="mono">${esc(r.cve_id)}</a>` },
      { label: 'Vendor', cell: r => esc(r.vendor || r.vendor_project) },
      { label: 'Product', cell: r => esc(r.product) },
      { label: 'Added', cell: r => fmtDay(r.date_added) },
      { label: 'Due', cell: r => fmtDay(r.due_date) },
      { label: 'Required action', cell: r => esc((r.required_action || '').slice(0, 110)) },
    ], d.items, scope === 'exposed'
      ? { emptyTitle: 'No open finding is a known-exploited vulnerability',
          emptyHint: 'Good news if findings are current. Check “Software you run” for KEV entries that name your products before versions are compared.' }
      : scoped
      ? { emptyTitle: 'No known-exploited vulnerability names software you run',
          emptyHint: 'CISA KEV is the shortest, most urgent list there is — an empty estate view here is worth confirming against the whole catalogue before believing it.' }
      : { emptyTitle: 'KEV catalogue empty', emptyHint: 'Feeds run on the intelligence schedule (Settings → Threat intel feeds → Schedule), from the host CLI or through POST /intel/feeds/kev.' })
      + pager({ total: d.total, offset: d.offset, limit: d.limit || size, mk, noun: 'KEV entries' });
    wireScope();
  } else if (tab === 'news') {
    const d = pageOf(await get('/intel/news?limit=40'));
    body.innerHTML = table([
      { label: 'Published', cell: r => fmtDay(r.published_at) },
      { label: 'Source', cell: r => esc(r.source_name || r.source || '—') },
      { label: 'Title', cell: r => r.url ? `<a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.title)}</a>` : esc(r.title) },
      { label: 'Relevance', num: true, cell: r => r.relevance == null ? '—' : fmtScore(r.relevance) },
      { label: 'CVEs', cell: r => (r.cve_ids || []).slice(0, 4).map(c => `<a href="#/intel/cve/${esc(c)}" class="mono small">${esc(c)}</a>`).join(' ') },
    ], d.items, { emptyTitle: 'No articles', emptyHint: 'Add an RSS or CERT source under Settings → Threat intel feeds → Sources.' });
  }
});

/* ── Configure → Threat intel feeds (0.43.0) ─────────────────────────────
   Where intelligence comes from (sources), how often it refreshes (schedule)
   and what each refresh did (runs). Moved out of Threat Intel, which keeps
   the lists people read. */
route('feeds', async (view, _p, params) => {
  const tab = FEED_TABS.includes(params.get('tab')) ? params.get('tab') : 'sources';
  view.innerHTML = `
    <div class="page-head"><div><h1>Threat intelligence feeds</h1>
      <p>Where VEYRS takes its intelligence from and how often: the authoritative feeds (MITRE CWE, NVD,
      FIRST EPSS, CISA KEV) on their schedule, and the RSS, CERT and vendor sources behind Threat Intel → News.
      The CVE and KEV lists themselves are under <a href="#/intel">Threat Intel</a>.</p></div></div>
    <div class="tabs">${[['sources', 'Sources'], ['runs', 'Feed runs'], ['schedule', 'Schedule']]
      .map(([k, l]) => `<button data-t="${k}" class="${tab === k ? 'active' : ''}">${l}</button>`).join('')}</div>
    <div id="feeds-body"><div class="loading">Loading…</div></div>`;
  view.querySelector('.tabs').onclick = e => { if (e.target.dataset.t) location.hash = '#/feeds?tab=' + e.target.dataset.t; };
  const body = $('#feeds-body');
  if (tab === 'sources') {
    const d = pageOf(await get('/intel/sources'));
    headActions(body, `<button class="btn btn-primary" id="add-src">Add source</button>`);
    body.innerHTML = table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Kind', cell: r => esc(titleCase(r.kind || r.type)) },
      { label: 'URL', cell: r => `<span class="mono small">${esc(r.url || '')}</span>` },
      { label: 'Enabled', cell: r => r.enabled === false ? 'No' : 'Yes' },
      { label: 'Last fetched', cell: r => fmtDate(r.last_fetched_at) },
    ], d.items, { emptyTitle: 'No intelligence sources' });
    $('#add-src').onclick = async () => {
      const r = await modal({
        title: 'Add intelligence source',
        body: `<div><label>Name *</label><input name="name" required></div>
               <div><label>Kind</label><select name="kind">${['rss', 'cert', 'vendor_advisory', 'misp', 'opencti'].map(k => `<option value="${k}">${titleCase(k)}</option>`).join('')}</select></div>
               <div><label>URL *</label><input name="url" required placeholder="https://…"></div>`,
        actions: [{ label: 'Add', run: f => post('/intel/sources', { name: f.name, kind: f.kind, url: f.url }) }],
      });
      if (!r) return;
      ok('Source added.'); render();
    };
  } else if (tab === 'schedule') {
    return intelScheduleTab(body);
  } else {
    const d = pageOf(await get('/intel/feeds/runs?size=40'));
    body.innerHTML = table([
      { label: 'Feed', cell: r => esc(r.feed || r.source) },
      { label: 'Started', cell: r => fmtDate(r.started_at || r.created_at) },
      { label: 'Finished', cell: r => fmtDate(r.finished_at) },
      { label: 'Status', cell: r => statePill(r.status) },
      { label: 'Seen', num: true, cell: r => fmtNum(r.records_seen) },
      { label: 'Created', num: true, cell: r => fmtNum(r.records_created) },
      { label: 'Updated', num: true, cell: r => fmtNum(r.records_updated) },
      { label: 'Error', cell: r => esc((r.error || '').slice(0, 120)) },
    ], d.items, { emptyTitle: 'No feed runs yet' }) + latestNote(d, 40, { text: 'Showing the latest {n} feed runs.', note: 'Showing the latest {n} of {total} feed runs.' });
  }
});

async function cveDetail(view, cveId) {
  const c = await get('/intel/cve/' + encodeURIComponent(cveId));
  let exposure = null, hist = [];
  try { exposure = await get(`/intel/cve/${encodeURIComponent(cveId)}/exposure`); } catch { }
  try { hist = pageOf(await get(`/intel/cve/${encodeURIComponent(cveId)}/epss-history`)).items; } catch { }
  view.innerHTML = `
    <div class="page-head"><div><h1 class="mono">${esc(c.cve_id)}</h1>
      <p>${sevPill(c.severity)} ${c.kev || c.known_exploited ? '<span class="pill pill-kev">CISA KEV</span>' : ''}
      <span class="muted small">Published ${fmtDay(c.published_at)} · modified ${fmtDay(c.modified_at)}</span></p></div>
      <div class="page-actions">${can('ai:read') ? '<button class="btn btn-ai" id="ai-cve">✦ Analyse</button>' : ''}</div></div>
    <div class="grid cols-4">
      <div class="card stat"><span class="label">CVSS</span><span class="value">${fmtScore(c.cvss_score ?? c.cvss_base_score)}</span><span class="hint mono small">${esc(c.cvss_vector || '')}</span></div>
      <div class="card stat"><span class="label">EPSS</span><span class="value">${c.epss_score == null ? '—' : fmtPct(c.epss_score)}</span><span class="hint">${c.epss_percentile == null ? 'no score' : esc(tr('percentile {n}', { n: Math.round(c.epss_percentile * 100) }))}</span></div>
      <div class="card stat ${c.kev ? 'crit' : ''}"><span class="label">Known exploited</span><span class="value t-xl">${c.kev || c.known_exploited ? 'Yes' : 'No'}</span><span class="hint">${c.kev_due_date ? 'CISA due ' + fmtDay(c.kev_due_date) : ''}</span></div>
      <div class="card stat ${exposure && exposure.affected_assets ? 'crit' : ''}"><span class="label">Your exposure</span><span class="value">${fmtNum(exposure && (exposure.affected_assets ?? exposure.asset_count))}</span><span class="hint">${fmtNum(exposure && exposure.internet_facing)} internet-facing</span></div>
    </div>
    <div class="grid cols-2 mt-4">
      <div class="card"><h2>Description</h2><p>${esc(c.description || '—')}</p>
        <h3 class="mt-4">Weakness</h3>
        <p>${(c.cwes || c.cwe_ids || []).map(w => { const id = w.cwe_id || w; return `<a href="#/intel/cwe/${esc(id)}" class="mono">${esc(id)}</a>`; }).join(', ') || '—'}</p>
        <h3 class="mt-4">References</h3>
        <ul class="small">${(c.references || []).slice(0, 12).map(r => `<li><a href="${esc(r.url || r)}" target="_blank" rel="noopener">${esc((r.url || r).slice(0, 90))}</a></li>`).join('') || '<li class="muted">None recorded</li>'}</ul></div>
      <div class="card"><h2>Affected products</h2>
        ${table([
          { label: 'Vendor', cell: r => esc(r.vendor || r.vendor_name) },
          { label: 'Product', cell: r => esc(r.product || r.product_name) },
          { label: 'Affected', cell: r => `<span class="mono small">${esc(r.version_range || r.affected_versions || '—')}</span>` },
          { label: 'Fixed in', cell: r => `<span class="mono small">${esc(r.fixed_version || '—')}</span>` },
        ], c.products || c.configurations || [], { emptyTitle: 'No product mapping', emptyHint: 'Without CPE data this CVE cannot be correlated to assets.' })}
        <h3 style="margin-top:16px">EPSS history</h3>
        ${hist.length ? table([
          { label: 'Date', cell: r => fmtDay(r.recorded_at || r.date) },
          { label: 'Probability', num: true, cell: r => fmtPct(r.epss_score ?? r.score, 2) },
          { label: 'Percentile', num: true, cell: r => r.percentile == null ? '—' : Math.round(r.percentile * 100) },
        ], hist) : '<p class="small muted">No history yet — EPSS history accrues from each ingest.</p>'}
      </div>
    </div>
    <div class="card mt-4"><h2>Affected assets</h2>
      ${table([
        { label: 'Asset', cell: r => `<a href="#/assets/${esc(r.asset_id || r.id)}">${esc(r.name || r.hostname || r.asset_hostname)}</a>${r.hostname && r.hostname !== r.name ? ` <span class="mono small muted">${esc(r.hostname)}</span>` : ''}` },
        { label: 'Criticality', cell: r => critPill(r.criticality) },
        { label: 'Exposure', cell: r => exposurePill(r.exposure || (r.internet_exposed ? 'internet' : 'internal')) },
        { label: 'State', cell: r => esc(titleCase(r.state || '')) },
        { label: 'Risk', num: true, cell: r => fmtScore(r.risk_score) },
        { label: 'SLA due', cell: r => fmtDay(r.sla_due_at) },
        { label: 'Finding', cell: r => r.finding_id ? `<a href="#/findings/${esc(r.finding_id)}">open</a>` : '—' },
      ], (exposure && (exposure.assets || exposure.items)) || [], { emptyTitle: 'No open finding on your assets', emptyHint: 'Either your installed versions are outside the affected range, or the products on your assets are not mapped to CPEs. The CVE list’s “Software you run” lens shows CVEs that name your products before versions are compared.' })}</div>
    <div class="card mt-4" id="ai-card" hidden><h2>✦ AI analysis</h2><div id="ai-body"></div></div>`;
  fillPanels('cve-detail', view, { cve: c, cveId });
  const b = $('#ai-cve');
  if (b) b.onclick = async () => {
    $('#ai-card').hidden = false;
    $('#ai-body').innerHTML = '<div class="loading">Analysing…</div>';
    try { const r = await post(`/ai/cve/${encodeURIComponent(cveId)}/analysis`, {}); $('#ai-body').innerHTML = `<div class="ai-msg veyrs"><pre>${esc(r.answer || r.text || JSON.stringify(r, null, 2))}</pre></div>`; }
    catch (e) { $('#ai-body').innerHTML = `<p class="muted">${esc(e.detail)}</p>`; }
  };
}

async function cweDetail(view, cweId) {
  const c = await get('/intel/cwe/' + encodeURIComponent(cweId));
  view.innerHTML = `
    <div class="page-head"><div><h1 class="mono">${esc(c.id)}</h1>
      <p>${c.name
        ? esc(c.name)
        : '<span class="muted">Not in the loaded dictionary — this row was created from an NVD identifier. Run <code class="mono">veyrs sync-cwe</code>.</span>'}</p></div>
      <div class="page-actions">${c.reference
        ? `<a class="btn" href="${esc(c.reference)}" target="_blank" rel="noopener">MITRE definition ↗</a>` : ''}</div></div>
    <div class="grid cols-4">
      <div class="card stat ${tone('warn', c.open_findings)}"><span class="label">Open findings</span>
        <span class="value">${fmtNum(c.open_findings)}</span><span class="hint">in your estate, this weakness class</span></div>
      <div class="card stat"><span class="label">Abstraction</span>
        <span class="value t-xl">${esc(c.abstraction || '—')}</span>
        <span class="hint">Class → Base → Variant, most general first</span></div>
      <div class="card stat"><span class="label">Catalogue status</span>
        <span class="value t-xl">${esc(c.status || '—')}</span></div>
      <div class="card stat"><span class="label">Dictionary</span>
        <span class="value t-xl">${c.resolved ? 'Loaded' : 'Placeholder'}</span>
        <span class="hint">${c.resolved ? 'MITRE CWE catalogue' : 'identifier only, no definition'}</span></div>
    </div>
    <div class="card mt-4"><h2>Description</h2>
      <p>${esc(c.description || '—')}</p>
      <p class="small muted mt-2">A CWE is the <em>class</em> of flaw, not an instance of it. Counting findings by weakness is how a backlog stops reading as 400 unrelated tickets and starts reading as three engineering problems.</p></div>`;
}

/* ── Intelligence refresh schedule ──────────────────────────────────────
   Until v0.21.0 the cadence lived in a systemd unit on the primary node, so
   "how often does this update?" was a question only somebody with SSH could
   answer, and "make KEV hourly this week" was a deployment change. The timer
   now ticks hourly and asks the database what is due; this screen is the
   database. */
async function intelScheduleTab(body) {
  const st = await get('/intel/schedule');
  const editable = can('intel:write');
  const HUMAN = [
    [60, 'Every hour'], [180, 'Every 3 hours'], [360, 'Every 6 hours'],
    [720, 'Every 12 hours'], [1440, 'Daily'], [2880, 'Every 2 days'],
    [10080, 'Weekly'], [43200, 'Every 30 days'],
  ];
  const humanise = m => (HUMAN.find(([v]) => v === m) || [null, `Every ${fmtNum(m)} min`])[1];

  body.innerHTML = explainer('intel.schedule', {
    title: 'What this schedule does — and the part that surprises people',
    what: 'How often each feed is refreshed. The timer wakes hourly and runs only '
        + 'the feeds whose interval has elapsed since their last <em>successful</em> '
        + 'run — a failed run does not reset the clock, so a broken feed keeps '
        + 'reporting itself as due.',
    who: 'Whoever owns intelligence. It cannot be set from a team-scoped identity.',
    effect: 'From the next hourly tick. Nothing re-downloads immediately; use the '
          + 'Refresh all feeds now button in Settings → Network access for that.',
    warn: 'The CVE corpus is <strong>shared by the whole deployment</strong> — '
        + '<span class="mono">cves</span>, <span class="mono">epss_scores</span> and '
        + '<span class="mono">kev_entries</span> have no tenant column, because '
        + 'CVE-2024-3094 is the same row for everybody. So this is your '
        + '<em>demand</em>, and what actually runs is the <strong>tightest</strong> '
        + 'demand across all tenants. If you ask for daily and the column on the '
        + 'right says hourly, another organization asked for hourly — that is not a '
        + 'bug, and it is why both numbers are shown.',
    links: [{ label: 'Feed run history', href: '#/feeds?tab=runs' }],
  }) + `<div class="card">
      <h2>Feeds</h2>
      <form id="sched-form">${(st.feeds || []).map(f => `
        <div class="wf-step">
          <div class="wf-step-head">
            <strong>${esc(f.label)}</strong>
            <span class="pill ${f.effective_enabled ? 'st-ok' : 'st-neutral'} mono">${esc(f.feed)}</span>
          </div>
          <div class="grid cols-3">
            <div>
              <label class="inline"><input type="checkbox" data-feed="${esc(f.feed)}" data-k="enabled"${f.enabled ? ' checked' : ''}${editable ? '' : ' disabled'}> Keep this feed refreshed</label>
              <label class="mt-2">You want</label>
              <select data-feed="${esc(f.feed)}" data-k="interval"${editable ? '' : ' disabled'}>
                ${HUMAN.map(([v, l]) => `<option value="${v}"${v === f.interval_minutes ? ' selected' : ''}>${l}</option>`).join('')}
                ${HUMAN.some(([v]) => v === f.interval_minutes) ? '' : `<option value="${f.interval_minutes}" selected>${esc(humanise(f.interval_minutes))}</option>`}
              </select>
              <p class="field-help">${f.explicit ? 'Chosen deliberately.' : 'Never changed — this is the shipped default.'}</p>
            </div>
            <div>
              <label>Actually in force</label>
              <p style="margin:6px 0 0"><strong>${f.effective_enabled ? esc(humanise(f.effective_interval_minutes)) : 'Not refreshed'}</strong></p>
              <p class="field-help">${f.effective_interval_minutes === f.interval_minutes && f.effective_enabled === f.enabled
                  ? 'Same as what you asked for.'
                  : 'Tighter than your setting because another tenant asked for more.'}</p>
            </div>
            <div>
              <label>Last success</label>
              <p style="margin:6px 0 0">${f.last_success_at ? fmtDate(f.last_success_at) : '<span class="muted">never</span>'}</p>
              <p class="field-help">${f.due_now
                  ? '<span class="pill st-warn">Due at the next tick</span>'
                  : (f.next_due_at ? 'Next: ' + fmtDate(f.next_due_at) : '—')}</p>
            </div>
          </div>
        </div>`).join('')}
        ${editable
          ? '<button class="btn btn-primary" type="submit">Save schedule</button>'
          : '<p class="small muted">You can read this schedule but not change it — it needs <span class="mono">intel:write</span> and an estate-wide grant.</p>'}
      </form>
      <p class="small muted mt-3">Intervals are clamped between
        ${fmtNum(st.min_interval_minutes)} minutes and ${fmtNum(st.max_interval_minutes)} minutes.
        The floor is the tick itself: offering “every 15 minutes” on a scheduler that can
        only act hourly would be a control that lies.</p>
    </div>`;

  const form = $('#sched-form');
  if (form && editable) form.onsubmit = async e => {
    e.preventDefault();
    const feeds = {};
    form.querySelectorAll('[data-feed]').forEach(el => {
      const f = (feeds[el.dataset.feed] ||= {});
      if (el.dataset.k === 'enabled') f.enabled = el.checked;
      else f.interval_minutes = Number(el.value);
    });
    try { await put('/intel/schedule', { feeds }); ok('Schedule saved.'); render(); }
    catch (ex) { err(ex.detail); }
  };
}

/* ── Fix plan (finding + asset cards) and Upgrade paths (policies tab) ──
   One block on purpose: the plan card, its loader and the rules tab are the
   whole console surface of the feature, so the three call sites elsewhere are
   one line each. Every interpolated value goes through esc(); a rule's
   source_url is only ever rendered as a link when it is http(s). */
const FIX_STEP_CLASS = { patch: 'st-ok', minor: 'st-neutral', major: 'st-warn', unknown: 'st-neutral' };
function fixStepPill(step) {
  return `<span class="pill ${FIX_STEP_CLASS[step] || 'st-neutral'}">${esc(step || 'unknown')}</span>`;
}
function fixSafeLink(url, label) {
  return url && /^https?:\/\//i.test(String(url))
    ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label || url)}</a>` : esc(label || '');
}
function fixPathHtml(path) {
  if (!path) return '';
  const hops = (path.hops || []).map(h => `<li><span class="mono">${esc(h.from)}</span> → <span class="mono">${esc(h.to)}</span> ${fixStepPill(h.step)}
      ${(h.required_by || []).length ? ' <span class="muted small">required by an upgrade-path rule</span>' : ''}
      ${(h.prerequisites || []).length ? `<ul>${h.prerequisites.map(p => `<li class="small">${esc(p.note)}${p.source_url ? ' — ' + fixSafeLink(p.source_url, 'source') : ''}</li>`).join('')}</ul>` : ''}</li>`).join('');
  const warn = [...(path.warnings || []), ...(path.ignored_rules || []).map(r => r.reason)];
  return `<h3 class="mt-3">Upgrade path ${path.path_required ? '<span class="pill st-warn">intermediate stop required</span>' : '<span class="pill st-neutral">direct</span>'}</h3>
    <ol>${hops}</ol>
    ${warn.length ? `<p class="small muted">${warn.map(w => esc(w)).join('<br>')}</p>` : ''}`;
}
function fixPlanHtml(plan) {
  if (!plan.available) return `<p class="muted">${esc(plan.reason || 'No fix plan available.')}</p>`;
  const byId = {};
  (plan.findings || []).forEach(f => { byId[f.finding_id] = f; });
  const label = id => { const f = byId[id] || {}; return esc(f.cve_id || f.title || String(id).slice(0, 8)); };
  const best = plan.best_single_target;
  const near = plan.nearest_on_branch;
  const cov = plan.coverage || {};
  return `<p class="small muted">${esc(plan.vendor || '')} ${esc(plan.product || '')} · installed <span class="mono">${esc(plan.installed_version || 'unknown')}</span></p>
    ${best ? `<dl class="kv">
        <dt>Best single target</dt><dd><strong class="mono">${esc(best.version)}</strong> ${fixStepPill(best.step)} <span class="muted small">fixes ${fmtNum((best.fixes || []).length)} finding(s)</span></dd>
        ${near && near.version !== best.version ? `<dt>Nearest on your branch</dt><dd><span class="mono">${esc(near.version)}</span> ${fixStepPill(near.step)} <span class="muted small">${esc(tr(near.fixes_all ? 'fixes {n} (all)' : 'fixes {n} — not all', { n: fmtNum((near.fixes || []).length) }))}</span></dd>` : ''}
      </dl>${fixPathHtml(best.path)}`
      : `<p><strong>No single target.</strong> <span class="muted">${esc(plan.best_single_target_reason || '')}</span></p>
         ${near ? `<p class="small">Nearest on your branch: <span class="mono">${esc(near.version)}</span> ${fixStepPill(near.step)} fixes ${fmtNum((near.fixes || []).length)}</p>` : ''}`}
    ${(plan.candidates || []).length ? `<h3 class="mt-3">Which version fixes what</h3>${table([
      { label: 'Version', cell: c => `<span class="mono">${esc(c.version)}</span>` },
      { label: 'Step', cell: c => fixStepPill(c.step) },
      { label: 'Fixes', cell: c => (c.fixes || []).map(label).join(', ') || '—' },
      { label: 'All?', cell: c => c.fixes_all ? 'Yes' : 'No' },
    ], plan.candidates, { idOf: c => c.version })}` : ''}
    ${(plan.no_fix_known || []).length ? `<h3 class="mt-3">No known fix</h3><ul>${plan.no_fix_known.map(f =>
      `<li><a href="#/findings/${esc(f.finding_id)}">${esc(f.cve_id || f.title)}</a> <span class="muted small">${esc(f.note)}</span></li>`).join('')}</ul>` : ''}
    <p class="small muted mt-2">${esc(cov.statement || '')} · computed ${fmtDate(plan.computed_at)}</p>`;
}
async function loadFixPlan(el, path) {
  if (!el) return;
  try {
    const r = await get(path);
    if (Array.isArray(r.plans)) {
      el.innerHTML = '<h2>Fix plan</h2>' + (r.plans.length
        ? r.plans.map(p => `<div class="mt-2">${fixPlanHtml(p)}</div>`).join('<hr>')
        : '<p class="muted">No installed product on this asset has open findings.</p>')
        + (r.unlinked_open_findings ? `<p class="small muted">${fmtNum(r.unlinked_open_findings)} open finding(s) are not tied to an installed product and are not covered by any plan.</p>` : '');
    } else {
      el.innerHTML = '<h2>Fix plan</h2>' + fixPlanHtml(r);
    }
  } catch (e) { el.innerHTML = `<h2>Fix plan</h2><p class="muted">${esc(e.detail || 'Unavailable')}</p>`; }
}
async function upgradePathsTab(body) {
  const rows = pageOf(await get('/upgrade-path-rules')).items;
  const writable = can('sla:write');
  const range = r => [r.from_start_including && '≥ ' + r.from_start_including, r.from_start_excluding && '> ' + r.from_start_excluding,
    r.from_end_excluding && '< ' + r.from_end_excluding, r.from_end_including && '≤ ' + r.from_end_including].filter(Boolean).join(' and ') || 'any version';
  if (writable) headActions(body, `<button class="btn btn-primary" id="upr-add">New upgrade-path rule</button>`);
  body.innerHTML = explainer('policies.upgrade', {
    title: 'What an upgrade-path rule is',
    what: 'A vendor requirement the fix plan cannot read from NVD: when the installed version is inside the '
        + '<em>from</em> range, the upgrade must stop at the <em>via</em> version first, and/or do the prerequisite. '
        + 'VEYRS ships no rules — each one is what you read in the vendor\'s upgrade guide, with its URL.',
    who: 'The security manager, from the vendor documentation. Writing one needs an estate-wide grant.',
    effect: 'Every fix plan for that vendor and product is recomputed with the extra stop on the next view. Nothing is stored on findings.',
    warn: 'A rule whose via version is below the version a hop starts from is ignored and reported, never followed, and a path stops after 16 hops.',
  }) + table([
    { label: 'Vendor', cell: r => esc(r.vendor) },
    { label: 'Product', cell: r => esc(r.product) },
    { label: 'From', cell: r => `<span class="mono small">${esc(range(r))}</span>` },
    { label: 'Via', cell: r => `<span class="mono">${esc(r.via_version || '—')}</span>` },
    { label: 'Prerequisite', cell: r => esc((r.prerequisite || '—').slice(0, 160)) },
    { label: 'Source', cell: r => r.source_url ? fixSafeLink(r.source_url, 'link') : '—' },
    { label: 'Enabled', cell: r => r.is_enabled === false ? 'No' : 'Yes' },
    { label: '', cell: r => writable ? `<button class="btn btn-sm" data-upr-edit="${esc(r.id)}">Edit</button> <button class="btn btn-sm btn-danger" data-upr-del="${esc(r.id)}">Delete</button>` : '' },
  ], rows, { emptyTitle: 'No upgrade-path rules', emptyHint: 'Fix plans assume a direct upgrade until a rule says otherwise.' });
  const form = (r = {}) => `<div><label>Vendor *</label><input name="vendor" required value="${esc(r.vendor || '')}" placeholder="Acme"></div>
    <div><label>Product *</label><input name="product" required value="${esc(r.product || '')}" placeholder="Widget"></div>
    <div><label>From: start (including)</label><input name="from_start_including" value="${esc(r.from_start_including || '')}"></div>
    <div><label>From: start (excluding)</label><input name="from_start_excluding" value="${esc(r.from_start_excluding || '')}"></div>
    <div><label>From: end (excluding)</label><input name="from_end_excluding" value="${esc(r.from_end_excluding || '')}"></div>
    <div><label>From: end (including)</label><input name="from_end_including" value="${esc(r.from_end_including || '')}"></div>
    <div><label>Via version (mandatory stop)</label><input name="via_version" value="${esc(r.via_version || '')}"></div>
    <div><label>Prerequisite</label><textarea name="prerequisite">${esc(r.prerequisite || '')}</textarea></div>
    <div><label>Source URL</label><input name="source_url" value="${esc(r.source_url || '')}" placeholder="https://example.com/upgrade-guide"></div>
    <div><label><input type="checkbox" name="is_enabled"${r.is_enabled === false ? '' : ' checked'}> Enabled</label></div>`;
  const payload = f => { const out = {}; Object.entries(f).forEach(([k, v]) => { out[k] = typeof v === 'string' ? (v.trim() || null) : v; }); return out; };
  const add = $('#upr-add');
  if (add) add.onclick = async () => {
    const f = await modal({ title: 'New upgrade-path rule', body: form(), actions: [{ label: 'Create', run: v => post('/upgrade-path-rules', payload(v)) }] });
    if (!f) return;
    ok('Rule created.'); render();
  };
  $$('[data-upr-edit]', body).forEach(b => b.onclick = async () => {
    const r = rows.find(x => x.id === b.dataset.uprEdit) || {};
    const f = await modal({ title: 'Edit upgrade-path rule', body: form(r), actions: [{ label: 'Save', run: v => patch('/upgrade-path-rules/' + r.id, payload(v)) }] });
    if (!f) return;
    ok('Rule saved.'); render();
  });
  $$('[data-upr-del]', body).forEach(b => b.onclick = async () => {
    const c = await modal({ title: 'Delete rule', body: '<p>Delete this upgrade-path rule? Fix plans stop applying it immediately.</p>', actions: [{ label: 'Delete', cls: 'btn-danger' }] });
    if (!c) return;
    try { await del('/upgrade-path-rules/' + b.dataset.uprDel); ok('Rule deleted.'); render(); } catch (e) { err(e.detail); }
  });
}

/* ── Policies (SLA / escalation / assignment) ───────────────────────── */
route('policies', async (view, _p, params) => {
  const tab = params.get('tab') || 'sla';
  /* One explainer per tab, not one for the page. The five tabs are five
     unrelated decisions that happen to share a screen -- deadlines, who gets
     woken up, who owns the work, how the number is computed, and what already
     happened. A single paragraph covering all five is the reason this page
     read as "absurdly complicated". */
  const POLICY_HELP = {
    sla: explainer('policies.sla', {
      title: 'What an SLA policy is, in one screen',
      what: 'How long a finding may stay open before it is late. The FIRST policy '
          + 'whose conditions match a finding wins, and lower <em>priority</em> '
          + 'numbers are checked first — so a narrow rule ("critical + KEV + '
          + 'internet-facing: 4 hours") must have a lower number than a broad one.',
      who: 'The security manager. It is a commitment the whole organization is '
         + 'measured against, so it is deliberately not a team-level setting.',
      effect: 'The deadline is recomputed for <strong>every open finding</strong> '
            + 'in the organization, not just new ones. Findings whose new '
            + 'deadline is already in the past become breached immediately.',
      warn: 'A finding that matches no policy has <strong>no deadline at all</strong>. '
          + 'It never turns red, never escalates, and never appears in a breach '
          + 'count — it simply sits there. Keep one broad catch-all policy with a '
          + 'high priority number.',
      links: [{ label: 'SLA events (what actually fired)', href: '#/policies?tab=events' }],
    }),
    escalation: explainer('policies.escalation', {
      title: 'What escalation does when a deadline passes',
      what: 'Who else finds out, and after how long. A ladder is a list of steps: '
          + '<span class="mono small">{"level":2,"after_hours":8,"notify":"team_manager"}</span> '
          + 'means eight hours past the deadline, the manager is notified.',
      who: 'The security manager, usually once, then rarely.',
      effect: 'Nothing retroactive: a finding only ever moves <em>up</em> a level, '
            + 'and only when the sweep runs. Lowering a threshold does not re-notify '
            + 'people about levels already passed.',
      warn: 'A breached SLA with no escalation policy notifies nobody beyond the '
          + 'owning team — and if the finding is unowned, nobody at all.',
    }),
    assignment: explainer('policies.assignment', {
      title: 'How work finds its owner',
      what: 'Which team a finding is routed to. Rules are tried in <em>priority</em> '
          + 'order and the first match wins. If none match, the finding inherits '
          + 'the team that owns its <strong>asset</strong>.',
      who: 'The security manager. A team that could write its own routing rule '
         + 'would be choosing its own queue, so this requires an estate-wide grant.',
      effect: 'New and re-scored findings only. Existing assignments are not '
            + 'rewritten — use <em>Assign to team…</em> on the findings list for those.',
      warn: 'Findings that match no rule and sit on an unowned asset stay unowned, '
          + 'and unowned work is invisible to every team-scoped user at once.',
      links: [{ label: 'Assets with no owning team', href: '#/assets?unowned=true' },
              { label: 'Findings with no owner', href: '#/findings?queue=unowned' }],
    }),
    risk: explainer('policies.risk', {
      title: 'How the 0–100 VEYRS risk score is built',
      what: 'The weighting between the four sub-scores. The shipped default is '
          + '<span class="mono small">0.30 technical + 0.30 exploitability + '
          + '0.25 business + 0.15 exposure</span>, then floors are applied '
          + '(KEV ≥ 75, internet-facing KEV ≥ 90, active exploitation ≥ 80) and '
          + '+3 points per 30 days since detection (6 once the SLA deadline has '
          + 'passed), capped at +15.',
      who: 'Whoever owns prioritisation. Different profiles exist because an '
         + 'executive and a penetration tester are ranking the same estate for '
         + 'different reasons.',
      effect: 'Nothing until you re-score. Existing findings keep the number they '
            + 'were given; <em>Re-score everything</em> rewrites them and writes '
            + 'the change to each finding\'s history.',
      warn: 'Re-scoring moves findings across the priority bands (≥90 critical, '
          + '≥70 high, ≥40 medium), which changes what automatic ticketing and '
          + 'the SLA policies match. Check <a href="#/automation?tab=tickets">'
          + 'Automatic tickets</a> before a large re-weighting.',
    }),
    events: explainer('policies.events', {
      title: 'What this log is for',
      what: 'Every warning, breach and escalation the SLA sweep has produced. It is '
          + 'the evidence trail behind a breach number, not a queue of work.',
      who: 'Anyone auditing why somebody was — or was not — notified.',
      effect: 'Read-only. Nothing on this tab changes anything.',
    }),
  };

  view.innerHTML = `
    <div class="page-head"><div><h1>SLA &amp; Policies</h1>
      <p>Clocks and ownership are configuration, not code. Change a weight or a deadline here and every open finding is re-evaluated on the next pass.</p></div>
      <div class="page-actions"><button class="btn" id="evaluate">Evaluate SLA now</button></div></div>
    <div class="tabs">${[['sla', 'SLA policies'], ['escalation', 'Escalation'], ['assignment', 'Assignment rules'], ['risk', 'Risk profiles'], ['events', 'SLA events'], ['upgrade', 'Upgrade paths']]
      .map(([k, l]) => `<button data-t="${k}" class="${tab === k ? 'active' : ''}">${l}</button>`).join('')}</div>
    ${POLICY_HELP[tab] || ''}
    <div id="pol-body"><div class="loading">Loading…</div></div>`;
  view.querySelector('.tabs').onclick = e => { if (e.target.dataset.t) location.hash = '#/policies?tab=' + e.target.dataset.t; };
  $('#evaluate').onclick = async () => {
    try { const r = await post('/policies/sla/evaluate', {}); ok(`Evaluated. ${fmtNum(r.evaluated ?? r.updated ?? 0)} findings touched.`); render(); } catch (e) { err(e.detail); }
  };
  const body = $('#pol-body');

  if (tab === 'sla') {
    const rows = pageOf(await get('/policies/sla')).items;
    headActions(body, `<button class="btn btn-primary" id="add">New SLA policy</button>`);
    body.innerHTML = table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Applies when', cell: r => matchChips(r.conditions || r.criteria || {}) },
      { label: 'Deadline', num: true, cell: r => fmtNum(r.remediate_within_hours) + ' h' },
      { label: 'Priority', num: true, cell: r => fmtNum(r.priority) },
      { label: 'Enabled', cell: r => r.is_enabled === false ? 'No' : 'Yes' },
    ], rows, { emptyTitle: 'No SLA policies', emptyHint: 'Without a policy, findings have no deadline and nothing escalates.' });
    $('#add').onclick = async () => {
      const r = await modal({
        title: 'New SLA policy',
        body: `<div><label>Name *</label><input name="name" required placeholder="Critical + KEV + internet-facing"></div>
          <div><label>Deadline (hours) *</label><input name="hours" type="number" min="1" value="4" required></div>
          <div><label>Priority (lower wins)</label><input name="priority" type="number" value="10"></div>
          <div><label>Conditions (JSON)</label><textarea name="conditions">{"severity":["critical"],"kev":true,"exposure":["internet"]}</textarea></div>
          <p class="small muted">Keys: severity, kev, exposure, asset_criticality, environment, asset_type, and min_/max_ on cvss, epss, risk.</p>`,
        actions: [{ label: 'Create', run: async r => {
          let conditions;
          try { conditions = JSON.parse(r.conditions || '{}'); } catch { throw new Error('Conditions must be valid JSON.'); }
          // SlaPolicyWrite: `slug` and `remediate_within_hours` are required; the
          // old payload (`hours`, no slug) was a 422 on every click until 0.35.3.
          await post('/policies/sla', {
            slug: slugify(r.name, 'sla-policy'), name: r.name,
            remediate_within_hours: Number(r.hours), priority: Number(r.priority || 10), conditions,
          });
        } }],
      });
      if (!r) return;
      ok('Policy created.'); render();
    };
  } else if (tab === 'escalation') {
    const rows = pageOf(await get('/policies/escalation')).items;
    body.innerHTML = table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Ladder', cell: r => ladderSteps(r.steps || r.levels || []) },
      { label: 'Enabled', cell: r => r.enabled === false ? 'No' : 'Yes' },
    ], rows, { emptyTitle: 'No escalation policies', emptyHint: 'A breached SLA with no escalation policy notifies nobody beyond the owning team.' });
  } else if (tab === 'assignment') {
    const rows = pageOf(await get('/policies/assignment')).items;
    headActions(body, `<button class="btn" id="test">Test a rule set</button>`);
    body.innerHTML = table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Match', cell: r => matchChips(r.conditions || r.match || {}) },
      { label: 'Team', cell: r => esc(r.team_name || r.team_id || '—') },
      { label: 'Priority', num: true, cell: r => fmtNum(r.priority) },
    ], rows, { emptyTitle: 'No assignment rules', emptyHint: 'Findings with no rule match stay unowned — and unowned work never gets done.' });
    $('#test').onclick = async () => {
      let out;
      const r = await modal({ title: 'Test assignment', body: `<div><label>Candidate context (JSON)</label><textarea name="ctx">{"vendor":"Fortinet","product_type":"firewall"}</textarea></div>`, actions: [{ label: 'Test', run: async v => { out = await post('/policies/assignment/test', jsonField(v.ctx, 'The candidate context')); } }] });
      if (!r) return;
      await modal({ title: 'Result', dismiss: 'Close', body: `<pre class="mono small pre-wrap">${esc(JSON.stringify(out, null, 2))}</pre>`, actions: [] });
    };
  } else if (tab === 'risk') {
    const rows = pageOf(await get('/risk/profiles')).items;
    headActions(body, `<button class="btn btn-primary" id="add">New risk profile</button>
        <button class="btn" id="sim">Simulate</button>
        <button class="btn" id="rescore">Re-score everything</button>`);
    body.innerHTML = table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Slug', cell: r => `<span class="mono small">${esc(r.slug || '')}</span>` },
      { label: 'Weights', cell: r => matchChips(r.weights || {}) },
      { label: 'Default', cell: r => r.is_default ? 'Yes' : '' },
    ], rows, { emptyTitle: 'No custom risk profiles', emptyHint: 'The built-in weighting is in effect. Create a profile to prioritise differently for executives, exposure or compliance.' });
    $('#add').onclick = async () => {
      const r = await modal({
        title: 'New risk profile',
        body: `<div><label>Name *</label><input name="name" required placeholder="Executive Risk Profile"></div>
          <div><label>Weights (JSON)</label><textarea name="weights">{"technical":0.30,"exploitability":0.30,"business":0.25,"exposure":0.15}</textarea></div>
          <p class="small muted">The engine reads four keys: technical, exploitability, business, exposure. Any other key is ignored.</p>`,
        actions: [{ label: 'Create', run: async r => {
          const weights = jsonField(r.weights || '{}', 'Weights');
          // RiskProfileWrite requires `slug`; derived from the name like workflows.
          await post('/risk/profiles', { slug: slugify(r.name, 'risk-profile'), name: r.name, weights });
        } }],
      });
      if (!r) return;
      ok('Profile created.'); render();
    };
    $('#sim').onclick = async () => {
      let out;
      const r = await modal({ title: 'Simulate risk', body: `<div><label>Inputs (JSON)</label><textarea name="i">{"cvss_score":8.8,"epss_score":0.91,"kev":true,"internet_exposed":true,"asset_criticality":"critical"}</textarea></div>`,
        actions: [{ label: 'Simulate', run: async v => { out = await post('/risk/simulate', jsonField(v.i, 'The inputs')); } }] });
      if (!r) return;
      await modal({ title: 'Simulated risk', dismiss: 'Close', body: `<pre class="mono small pre-wrap">${esc(JSON.stringify(out, null, 2))}</pre>`, actions: [] });
    };
    $('#rescore').onclick = async () => {
      const c = await modal({ title: 'Re-score all findings', body: '<p>Recompute VEYRS risk for every finding using the current profile and the latest EPSS/KEV data. Safe, but it writes history.</p>', actions: [{ label: 'Re-score' }] });
      if (!c) return;
      try { const out = await post('/risk/rescore', {}); ok(`Re-scored ${fmtNum(out.updated ?? out.count ?? 0)} findings.`); } catch (e) { err(e.detail); }
    };
  } else if (tab === 'upgrade') {
    await upgradePathsTab(body);
  } else {
    const rows = pageOf(await get('/policies/sla/events?size=50')).items;
    body.innerHTML = table([
      { label: 'When', cell: r => fmtDate(r.created_at || r.occurred_at) },
      { label: 'Event', cell: r => statePill(r.event || r.kind) },
      { label: 'Finding', cell: r => r.finding_id ? `<a href="#/findings/${esc(r.finding_id)}">${esc(String(r.finding_id).slice(0, 8))}</a>` : '—' },
      { label: 'Level', num: true, cell: r => fmtNum(r.escalation_level) },
      { label: 'Detail', cell: r => esc((r.message || '').slice(0, 120)) },
    ], rows, { emptyTitle: 'No SLA events recorded' }) + latestNote(rows, 50, { text: 'Showing the latest {n} SLA events.', note: 'Showing the latest {n} of {total} SLA events.' });
  }
});

/* ── Automation ─────────────────────────────────────────────────────────
   Two things that were previously in different places and are the same
   question -- "what does VEYRS do without me?" -- now share one screen:
   automatic ticket creation (new) and workflows (moved here from its own
   top-level entry).

   The workflow editor is the reason this section existed in its current form:
   it asked an operator to hand-write a JSON array of steps, from an example
   that put the parameters under the wrong key. It is now a guided builder that
   renders its fields from `/workflows/actions` -- the same file that executes
   them -- so the form and the engine cannot describe a step differently.
   The JSON is still reachable behind an "Advanced" toggle, because somebody
   pasting a step from support should not have to click through a wizard. */

/* `WorkflowWrite.slug` is required by the API and the old editor never sent
   one, so every "New workflow" attempt 422'd. Derived here rather than asked
   for: a slug is an identifier the operator has no reason to choose.
   Same for SLA policies, risk profiles and teams (0.35.3): each requires a
   slug and none of their dialogs asked for one. Team slugs must be 2+
   characters, so a one-character result gets the fallback appended. */
const slugify = (v, fallback = 'workflow') => {
  const s = String(v || '').toLowerCase().replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '').slice(0, 80);
  return !s ? fallback : s.length < 2 ? `${s}-${fallback}` : s;
};

/* Renders one field of an action's config, from the schema the API returned. */
function wfField(step, field, idx) {
  const id = `wf-${idx}-${field.name}`;
  const cur = (step.config || {})[field.name];
  const val = cur === undefined ? field.default : cur;
  const help = field.help ? `<p class="field-help">${field.help}</p>` : '';
  const label = `<label for="${id}">${esc(field.label)}${field.required ? ' *' : ''}</label>`;
  if (field.type === 'select') {
    return `${label}<select id="${id}" data-step="${idx}" data-field="${esc(field.name)}">
      ${!field.required ? '<option value="">—</option>' : ''}
      ${(field.options || []).map(o =>
        `<option value="${esc(o.value)}"${String(val) === String(o.value) ? ' selected' : ''}>${esc(o.label)}</option>`).join('')}
    </select>${help}`;
  }
  if (field.type === 'multiselect') {
    const chosen = Array.isArray(val) ? val.map(String) : [];
    return `${label}<div class="stack" data-step="${idx}" data-field="${esc(field.name)}" data-kind="multi">
      ${(field.options || []).map(o =>
        `<label class="inline"><input type="checkbox" value="${esc(o.value)}"${chosen.includes(String(o.value)) ? ' checked' : ''}> ${esc(o.label)}</label>`).join('')}
    </div>${help}`;
  }
  if (field.type === 'tags') {
    const joined = Array.isArray(val) ? val.join(', ') : (val || '');
    return `${label}<input id="${id}" data-step="${idx}" data-field="${esc(field.name)}" data-kind="tags"
      value="${esc(joined)}" placeholder="comma-separated">${help}`;
  }
  if (field.type === 'textarea') {
    return `${label}<textarea id="${id}" data-step="${idx}" data-field="${esc(field.name)}">${esc(val || '')}</textarea>${help}`;
  }
  return `${label}<input id="${id}" data-step="${idx}" data-field="${esc(field.name)}" value="${esc(val == null ? '' : val)}">${help}`;
}

/* Reads the builder back into the step array the ENGINE expects.

   `config`, never `params`. Spelled out here because the previous example in
   this file used `params` and the engine reads `step.get("config")`, so every
   workflow built from it ran with an empty configuration and reported success
   — a silent misconfiguration, which is the worst kind. */
function wfCollect(root, schema, steps) {
  return steps.map((step, idx) => {
    const spec = schema[step.action];
    const config = {};
    (spec?.fields || []).forEach(field => {
      const el = root.querySelector(`[data-step="${idx}"][data-field="${CSS.escape(field.name)}"]`);
      if (!el) return;
      if (el.dataset.kind === 'multi') {
        const on = [...el.querySelectorAll('input:checked')].map(i => i.value);
        if (on.length) config[field.name] = on;
      } else if (el.dataset.kind === 'tags') {
        const list = el.value.split(',').map(v => v.trim()).filter(Boolean);
        if (list.length) config[field.name] = list;
      } else if (el.value !== '') {
        // "true"/"false" come back as strings from a <select>. Left as strings
        // would make `internal: "false"` truthy in the engine, which is how a
        // comment marked internal ends up visible to the requester.
        config[field.name] = el.value === 'true' ? true
          : el.value === 'false' ? false : el.value;
      }
    });
    return { action: step.action, config };
  });
}

function workflowDialog(cat, existing = null) {
  const schema = cat.action_schema || {};
  const actions = Object.keys(schema).sort();
  let steps = (existing?.steps || []).map(s => ({
    action: s.action,
    // Tolerate a workflow saved by the old editor: read `params` when `config`
    // is absent, so opening one does not silently blank its configuration.
    config: s.config || s.params || {},
  })).filter(s => schema[s.action]);
  if (!steps.length) steps = [{ action: 'create_ticket', config: {} }];

  const stepsHtml = () => steps.map((step, idx) => {
    const spec = schema[step.action] || { label: step.action, fields: [] };
    return `<div class="wf-step">
      <div class="wf-step-head">
        <span class="wf-step-num">${idx + 1}</span>
        <strong>${esc(spec.label || step.action)}</strong>
        <select data-pick="${idx}" aria-label="Change step ${idx + 1}">
          ${actions.map(a => `<option value="${esc(a)}"${a === step.action ? ' selected' : ''}>${esc(schema[a].label)}</option>`).join('')}
        </select>
        <button type="button" class="btn btn-sm" data-del="${idx}"${steps.length === 1 ? ' disabled' : ''}>Remove</button>
      </div>
      <p class="small muted">${esc(spec.summary || '')}${spec.requires ? ` <em>Needs ${esc(spec.requires)}.</em>` : ''}</p>
      ${(spec.fields || []).map(f => wfField(step, f, idx)).join('')}
    </div>`;
  }).join('');

  const body = `
    <div><label>Name *</label><input name="name" required value="${esc(existing?.name || '')}"></div>
    <div><label>Run this when…</label>
      <select name="trigger">${(cat.triggers || []).map(t =>
        `<option value="${esc(t)}"${existing?.trigger === t ? ' selected' : ''}>${esc(t)} — ${esc((cat.trigger_help || {})[t] || '')}</option>`).join('')}</select></div>
    <h3 style="margin:16px 0 8px">Then do this, in order</h3>
    <div id="wf-steps">${stepsHtml()}</div>
    <button type="button" class="btn btn-sm" id="wf-add">Add a step</button>
    <p class="small muted mt-2">Steps share context and run top to
      bottom: a step that acts on a ticket does nothing unless an “Open a ticket”
      step came before it. It reports <span class="mono">skipped</span> rather than
      failing, so the order is worth checking twice.</p>`;

  const promise = modal({
    title: existing ? `Edit ${existing.name}` : 'New workflow',
    wide: true,
    body,
    actions: [{
      label: existing ? 'Save' : 'Create',
      keepOpen: true,
      run: async (form, root) => {
        if (!form.name?.trim()) throw new Error('Name is required.');
        const built = wfCollect(root, schema, steps);
        const payload = { name: form.name.trim(), trigger: form.trigger, steps: built };
        // A refusal stays in the dialog (modal() shows it inline), so the
        // steps somebody just arranged are still there to fix.
        if (existing) await patch('/workflows/' + existing.id, payload);
        else await post('/workflows', Object.assign({ slug: slugify(form.name) }, payload));
        ok(existing ? 'Workflow saved.' : 'Workflow created.');
        render();
        return true;
      },
    }],
  });

  // `modal()` appends its node synchronously inside the Promise executor, so
  // the body is already in the document here. Re-painting keeps the mutable
  // `steps` array as the single source of truth: reading the DOM back into it
  // on every keystroke is how a half-typed field disappears on re-render.
  const host = document.querySelector('#modal-root .modal-body');
  if (host) {
    const repaint = () => {
      // Preserve what is typed before the structure changes underneath it.
      wfCollect(host, schema, steps).forEach((s, i) => { steps[i].config = s.config; });
      host.querySelector('#wf-steps').innerHTML = stepsHtml();
    };
    host.addEventListener('click', e => {
      if (e.target.id === 'wf-add') {
        repaint();
        steps.push({ action: actions[0], config: {} });
        host.querySelector('#wf-steps').innerHTML = stepsHtml();
      }
      const del = e.target.dataset?.del;
      if (del !== undefined) {
        repaint();
        steps.splice(Number(del), 1);
        host.querySelector('#wf-steps').innerHTML = stepsHtml();
      }
    });
    host.addEventListener('change', e => {
      const idx = e.target.dataset?.pick;
      if (idx === undefined) return;
      const i = Number(idx);
      const chosen = e.target.value;
      repaint();
      // A changed action gets a FRESH config. Carrying the old one over would
      // leave, say, `state: "closed"` sitting under a "tag the asset" step:
      // invisible in the form, still posted to the API.
      steps[i] = { action: chosen, config: {} };
      host.querySelector('#wf-steps').innerHTML = stepsHtml();
    });
  }
  return promise;
}

route('automation', async (view, _p, params) => {
  const tab = params.get('tab') || 'tickets';
  view.innerHTML = `
    <div class="page-head"><div><h1>Automation</h1>
      <p>What VEYRS does on its own. Everything here is off or conservative by default: a platform that starts opening tickets and sending mail the moment it is upgraded is a platform nobody trusts with the switch.</p></div></div>
    <div class="tabs">${[['tickets', 'Automatic tickets'], ['workflows', 'Workflows'], ['runs', 'Workflow runs']]
      .map(([k, l]) => `<button data-t="${k}" class="${tab === k ? 'active' : ''}">${l}</button>`).join('')}</div>
    <div id="auto-body"><div class="loading">Loading…</div></div>`;
  view.querySelector('.tabs').onclick = e => { if (e.target.dataset.t) location.hash = '#/automation?tab=' + e.target.dataset.t; };
  const body = $('#auto-body');

  if (tab === 'tickets') return autoTicketTab(body);

  const cat = await get('/workflows/actions');
  if (tab === 'workflows') {
    const rows = pageOf(await get('/workflows')).items;
    headActions(body, `<button class="btn btn-primary" id="add">New workflow</button>
        <button class="btn" id="seed">Seed the built-in set</button>`);
    body.innerHTML = explainer('automation.workflows', {
      title: 'What a workflow is, and what it cannot do',
      what: 'A trigger plus an ordered list of steps. When the trigger fires, the '
          + 'steps run against the finding or ticket that caused it.',
      who: 'Whoever owns the remediation process. Rarely, and usually once.',
      effect: 'From the next matching event onward. Nothing runs retroactively — '
            + 'enabling a workflow does not act on findings that already exist.',
      warn: 'Steps run <strong>in order and share context</strong>. “Set ticket '
          + 'priority” and “Comment on the ticket” do nothing unless an “Open a '
          + 'ticket” step ran before them — they report <em>skipped</em>, not an '
          + 'error, so a workflow with the steps in the wrong order looks '
          + 'perfectly healthy in the run log.',
      links: [{ label: 'Workflow runs', href: '#/automation?tab=runs' }],
    })
      + table([
        { label: 'Name', cell: r => esc(r.name) },
        { label: 'Runs when', cell: r => `<span class="pill st-neutral mono">${esc(r.trigger)}</span>
            <div class="small muted">${esc((cat.trigger_help || {})[r.trigger] || '')}</div>` },
        { label: 'Steps', cell: r => (r.steps || []).length
            ? (r.steps || []).map((st, i) =>
                `<div class="small">${i + 1}. ${esc((cat.action_schema?.[st.action]?.label) || st.action)}${
                  // A step whose config is empty when the action has required
                  // fields is the fingerprint of the old `params` bug. Named
                  // here rather than left to be discovered at 3am.
                  (cat.action_schema?.[st.action]?.fields || []).some(f => f.required)
                  && !Object.keys(st.config || {}).length
                    ? ' <span class="pill st-warn">unconfigured</span>' : ''
                }</div>`).join('')
            : '<span class="muted small">no steps</span>' },
        { label: 'Enabled', cell: r => r.is_enabled === false || r.enabled === false ? 'No' : 'Yes' },
        { label: '', cell: r => `<button class="btn btn-sm" data-edit="${esc(r.id)}">Edit</button>` },
      ], rows, { emptyTitle: 'No workflows defined',
                 emptyHint: 'Use “Seed the built-in set” for the detect → assess → assign → ticket → SLA chain.' });

    $('#seed').onclick = async () => {
      try { await post('/workflows/seed', {}); ok('Built-in workflows installed.'); render(); }
      catch (e) { err(e.detail); }
    };
    $('#add').onclick = () => workflowDialog(cat);
    body.addEventListener('click', e => {
      const id = e.target.dataset?.edit;
      if (id) workflowDialog(cat, rows.find(r => String(r.id) === id));
    });

  } else {
    const rows = pageOf(await get('/workflows/runs?size=50')).items;
    body.innerHTML = explainer('automation.runs', {
      title: 'Reading a run',
      what: 'One row per time a workflow fired, with how many of its steps executed.',
      who: 'Anyone asking why an email did or did not arrive.',
      effect: 'Read-only.',
      warn: 'A run can be <em>succeeded</em> and still have done nothing: steps that '
          + 'find no ticket or no recipient report <span class="mono">skipped</span> '
          + 'and <span class="mono">warning</span>, which do not fail the run. '
          + 'Compare “Steps run” against the workflow’s step count.',
    }) + table([
      { label: 'When', cell: r => fmtDate(r.started_at || r.created_at) },
      { label: 'Workflow', cell: r => esc(r.workflow_name || r.workflow_id) },
      { label: 'Trigger', cell: r => `<span class="mono small">${esc(r.trigger)}</span>` },
      { label: 'Status', cell: r => statePill(r.status) },
      { label: 'Steps run', num: true, cell: r => fmtNum(r.steps_executed) },
      { label: 'Error', cell: r => esc((r.error || '').slice(0, 100)) },
    ], rows, { emptyTitle: 'No workflow runs' }) + latestNote(rows, 50, { text: 'Showing the latest {n} runs.', note: 'Showing the latest {n} of {total} runs.' });
  }
});

/* ── Automatic tickets ─────────────────────────────────────────────────
   The screen that answers the question this feature has to answer BEFORE it
   is switched on: how many tickets is this about to create? The preview runs
   the real predicate against the real estate and writes nothing. */
async function autoTicketTab(body) {
  const state = await get('/tickets/automation');
  const editable = can('ticket:admin');

  const preview = async (overrides) => {
    const out = $('#at-preview');
    out.innerHTML = '<div class="loading">Counting…</div>';
    try {
      const r = await post('/tickets/automation/preview', overrides || {});
      out.innerHTML = `<div class="grid cols-3 mt-3">
          <div class="card stat"><span class="label">Would open now</span>
            <span class="value">${fmtNum(r.would_create)}</span>
            <span class="hint">${Object.entries(r.by_severity || {}).map(([k, v]) => `${v} ${k}`).join(' · ') || 'nothing matches'}</span></div>
          <div class="card stat"><span class="label">Already ticketed</span>
            <span class="value">${fmtNum(r.already_ticketed)}</span>
            <span class="hint">these are skipped, never duplicated</span></div>
          <div class="card stat"><span class="label">Findings examined</span>
            <span class="value">${fmtNum(r.scanned)}</span>
            <span class="hint">${r.truncated ? 'capped — the real number is higher' : 'the whole backlog'}</span></div>
        </div>
        ${(r.sample || []).length ? `<div class="card mt-3"><h3>First ${r.sample.length}</h3>` + table([
          { label: 'Finding', cell: f => `<a href="#/findings/${esc(f.finding_id)}">${esc(f.title || f.finding_id)}</a>` },
          { label: 'Severity', cell: f => sevPill(f.severity) },
          { label: 'Risk', num: true, cell: f => fmtScore(f.risk_score) },
          { label: 'KEV', cell: f => f.kev ? '<span class="pill pill-kev">KEV</span>' : '' },
        ], r.sample) + '</div>' : ''}`;
    } catch (e) { out.innerHTML = `<p class="muted">${esc(e.detail)}</p>`; }
  };

  body.innerHTML = explainer('automation.tickets', {
    title: 'When VEYRS opens a ticket without being asked',
    what: 'Every finding that clears <strong>all</strong> the conditions below gets '
        + 'one <span class="mono">remediation</span> ticket, with the priority its '
        + 'risk score implies (≥90 critical, ≥70 high, ≥40 medium) and the SLA '
        + 'deadline it already carries.',
    who: 'The security manager. It governs the whole estate, so a team-scoped '
       + 'identity cannot change it.',
    effect: 'Findings from that moment on — including existing ones whose risk '
          + '<em>rises</em> past the threshold, which is the case worth having: a '
          + 'CVE you have lived with for months joins CISA KEV overnight and the '
          + 'ticket is waiting in the morning. To catch up on the existing '
          + 'backlog you have to ask, below.',
    warn: 'One open remediation ticket per finding, always: creating a second is a '
        + 'no-op that returns the first. And the automation is <strong>capped</strong> '
        + `at ${fmtNum(state.max_per_run)} tickets per ${fmtNum(state.budget_window_minutes)} minutes — `
        + 'when the cap is hit, work is skipped and logged rather than queued.',
  }) + `
    <div class="grid cols-2">
      <div class="card"><h2>Conditions</h2>
        <form id="at-form">
          <label class="inline"><input type="checkbox" name="enabled"${state.enabled ? ' checked' : ''}${editable ? '' : ' disabled'}>
            <strong>Open tickets automatically</strong></label>
          <p class="small muted">${state.explicit
            ? `Set deliberately${state.changed_at ? ' on ' + fmtDate(state.changed_at) : ''}.`
            : 'Never configured — this is the shipped default (off).'}</p>

          <label class="mt-3">Minimum VEYRS risk score</label>
          <input type="number" name="min_risk_score" min="0" max="100" step="1"
            value="${state.min_risk_score == null ? '' : state.min_risk_score}"${editable ? '' : ' disabled'}>
          <p class="field-help">Leave empty for “no risk threshold” — allowed only if
            you also restrict by severity or KEV, otherwise every open finding qualifies.</p>

          <label class="mt-3">Only these severities</label>
          <div class="stack" id="at-sev">
            ${['critical', 'high', 'medium', 'low'].map(sv =>
              `<label class="inline"><input type="checkbox" value="${sv}"${(state.severities || []).includes(sv) ? ' checked' : ''}${editable ? '' : ' disabled'}> ${titleCase(sv)}</label>`).join('')}
          </div>
          <p class="field-help">None ticked means “do not filter by severity”, not “nothing”.</p>

          <div class="stack mt-3">
            <label class="inline"><input type="checkbox" name="require_kev"${state.require_kev ? ' checked' : ''}${editable ? '' : ' disabled'}>
              Only CVEs in the CISA KEV catalogue</label>
            <label class="inline"><input type="checkbox" name="internet_exposed_only"${state.internet_exposed_only ? ' checked' : ''}${editable ? '' : ' disabled'}>
              Only findings on internet-facing assets</label>
            <label class="inline"><input type="checkbox" name="require_owner"${state.require_owner ? ' checked' : ''}${editable ? '' : ' disabled'}>
              Only findings that already have an owner</label>
          </div>
          <p class="field-help">The ownership rule is on by default: a ticket with no
            assignee lands in a queue nobody reads.
            <a href="#/findings?queue=unowned">See what has no owner</a>.</p>

          <label class="mt-3">Cap per hour</label>
          <input type="number" name="max_per_run" min="1" max="500" value="${fmtNum(state.max_per_run)}"${editable ? '' : ' disabled'}>

          <div class="row mt-4">
            <button class="btn" type="button" id="at-preview-btn">Preview these settings</button>
            ${editable ? '<button class="btn btn-primary" type="submit">Save</button>' : ''}
          </div>
          ${editable ? '' : '<p class="small muted">You can read this policy but not change it — it needs an estate-wide <span class="mono">ticket:admin</span> grant.</p>'}
        </form>
      </div>

      <div class="card"><h2>The existing backlog</h2>
        <p class="small">Turning the switch on changes nothing about findings that
          already exist. That is deliberate: an estate with hundreds of open
          findings would produce hundreds of tickets and hundreds of
          notifications on the next correlation pass.</p>
        <p class="small">Catching up is a separate, deliberate action — and it
          always shows you the number first.</p>
        <div class="row mt-3">
          <button class="btn" id="at-dry">Dry run the backfill</button>
          ${editable ? '<button class="btn btn-primary" id="at-run">Open them for real…</button>' : ''}
        </div>
        <div id="at-backfill"></div>
      </div>
    </div>
    <div id="at-preview"></div>`;

  const readForm = () => {
    const f = $('#at-form');
    const severities = [...$('#at-sev').querySelectorAll('input:checked')].map(i => i.value);
    const body = {
      enabled: f.enabled.checked,
      severities,
      require_kev: f.require_kev.checked,
      internet_exposed_only: f.internet_exposed_only.checked,
      require_owner: f.require_owner.checked,
      max_per_run: Number(f.max_per_run.value || 50),
    };
    // An empty box means "no threshold" and must be sent as an explicit null,
    // not omitted: `exclude_unset` on the server would otherwise leave the old
    // number in place and the operator would watch their change do nothing.
    body.min_risk_score = f.min_risk_score.value === '' ? null : Number(f.min_risk_score.value);
    return body;
  };

  $('#at-preview-btn').onclick = () => preview(readForm());
  $('#at-form').onsubmit = async e => {
    e.preventDefault();
    try { await put('/tickets/automation', readForm()); ok('Policy saved.'); render(); }
    catch (ex) { err(ex.detail); }
  };
  $('#at-dry').onclick = async () => {
    const out = $('#at-backfill');
    out.innerHTML = '<div class="loading">Counting…</div>';
    try {
      const r = await post('/tickets/automation/backfill', { dry_run: true, limit: 2000 });
      out.innerHTML = `<p class="mt-3"><strong>${fmtNum(r.eligible)}</strong> finding(s) would
        get a ticket. ${fmtNum(r.skipped_existing)} already have one.
        ${r.capped ? `<span class="pill st-warn">${fmtNum(r.remaining)} beyond the limit</span>` : ''}</p>
        <p class="small muted">Nothing was written.</p>`;
    } catch (e) { out.innerHTML = `<p class="muted">${esc(e.detail)}</p>`; }
  };
  if (editable) $('#at-run').onclick = async () => {
    const dry = await post('/tickets/automation/backfill', { dry_run: true, limit: 2000 });
    const c = await modal({
      title: 'Open tickets for the backlog',
      body: `<p>This will create <strong>${fmtNum(Math.min(dry.eligible, 500))}</strong> remediation
          ticket(s) right now, each with a reference number, an SLA deadline and whatever
          notifications your workflows send.</p>
        <p class="small muted">There is no undo. Tickets are closed individually.</p>
        <div><label>How many at most</label><input name="limit" type="number" min="1" max="2000" value="${Math.min(dry.eligible, 500) || 1}"></div>`,
      actions: [{ label: 'Open them', cls: 'btn-danger' }],
    });
    if (!c) return;
    try {
      const r = await post('/tickets/automation/backfill', { dry_run: false, limit: Number(c.limit) });
      ok(tr(r.capped ? 'Opened {n} ticket(s). {remaining} left — run it again.' : 'Opened {n} ticket(s).', { n: fmtNum(r.created), remaining: fmtNum(r.remaining) }));
      render();
    } catch (e) { err(e.detail); }
  };

  preview(null);
}

/* ── Compliance ─────────────────────────────────────────────────────── */
route('compliance', async (view, parts) => {
  if (parts[0]) return frameworkDetail(view, parts[0]);
  const fws = pageOf(await get('/compliance/frameworks')).items;
  view.innerHTML = `
    <div class="page-head"><div><h1>Compliance</h1>
      <p>Controls linked to real evidence: assets, findings, remediation and tickets. VEYRS ships partial catalogues where the source text is copyrighted, and says so on every one.</p></div></div>
    <div class="grid cols-2">${fws.map(f => `
      <a class="card" href="#/compliance/${esc(f.id)}" style="text-decoration:none;color:inherit">
        <h2>${esc(f.name)} <span class="muted small">v${esc(f.version || '')}</span></h2>
        <p class="small muted">${esc(f.description || '')}</p>
        <p class="small"><strong>${esc(f.publisher || '')}</strong>${f.licence_note ? ' · <span class="muted">licence-constrained catalogue</span>' : ''}</p>
      </a>`).join('') || '<div class="card"><div class="empty"><strong>No frameworks</strong>Import a framework to begin.</div></div>'}</div>`;
});

async function frameworkDetail(view, id) {
  // The coverage payload already joins the catalogue with each control's
  // implementation status, evidence count and automation signal — the separate
  // /controls list is the bare catalogue and carries NO state. Rendering the
  // catalogue here painted every control "Not Assessed" forever.
  const cov = await get(`/compliance/frameworks/${id}/coverage`);
  const fw = cov.framework || {};
  const counts = cov.counts || {};
  const rows = cov.controls || [];
  view.innerHTML = `
    <div class="page-head"><div><h1 data-no-i18n>${esc(fw.name || 'Framework')} <span class="muted small">v${esc(fw.version || '')}</span></h1>
      <p>Implementation state is <strong>derived from evidence</strong>, never self-declared. Automatic signals can reach “partial” — only a human with evidence reaches “implemented”.</p></div>
      <div class="page-actions"><button class="btn" id="refresh">Refresh signals</button><a class="btn" href="#/compliance">All frameworks</a></div></div>
    ${fw.is_partial && fw.disclaimer ? `<div class="scope-banner" role="note"><strong>Partial catalogue</strong><span>${esc(fw.disclaimer)}</span></div>` : ''}
    <div class="grid cols-4">
      <div class="card stat"><span class="label">Applicable controls</span><span class="value">${fmtNum(cov.applicable_controls ?? rows.length)}</span></div>
      <div class="card stat ${tone('ok', cov.implemented)}"><span class="label">Implemented</span><span class="value">${fmtNum(cov.implemented)}</span></div>
      <div class="card stat ${tone('warn', counts.partial)}"><span class="label">Partial</span><span class="value">${fmtNum(counts.partial)}</span></div>
      <div class="card stat"><span class="label">Coverage</span><span class="value">${cov.implemented_ratio == null ? '—' : fmtPct(cov.implemented_ratio)}</span></div>
    </div>
    <div class="card mt-4"><h2>Controls</h2>
      ${table([
        { label: 'Ref', cell: r => `<span class="mono">${esc(r.ref)}</span>` },
        { label: 'Title', cell: r => esc(r.title) },
        { label: 'Theme', cell: r => esc(titleCase(r.theme || '—')) },
        { label: 'State', cell: r => statePill(r.status || 'not_assessed') + (r.is_stale ? ' <span class="pill st-warn">Stale</span>' : '') },
        { label: 'Signal', cell: r => r.automation_signal ? `<span class="mono small" title="${esc(r.automation_signal)}">${esc(String(r.automated_result ?? 'auto'))}</span>` : '<span class="muted small">manual</span>' },
        { label: 'Evidence', num: true, cell: r => fmtNum(r.evidence_count) },
        { label: '', cell: r => `<button class="btn btn-sm" data-chain="${esc(r.control_id)}">Chain</button>` },
      ], rows, { emptyTitle: 'No controls imported', emptyHint: 'Import the catalogue for this framework first.' })}</div>`;
  $('#refresh').onclick = async () => {
    try { const r = await post(`/compliance/frameworks/${id}/refresh-signals`, {}); ok(`Signals refreshed: ${fmtNum(r.updated ?? 0)} controls touched.`); render(); }
    catch (e) { err(e.detail); }
  };
  $$('[data-chain]', view).forEach(b => b.onclick = async () => {
    try {
      const chain = await get(`/compliance/controls/${b.dataset.chain}/chain`);
      await modal({ title: 'Control → evidence chain', wide: true, body: `<pre class="mono small pre-wrap">${esc(JSON.stringify(chain, null, 2))}</pre>`, actions: [] });
    } catch (e) { err(e.detail); }
  });
}

/* ── Reports ────────────────────────────────────────────────────────── */
route('reports', async (view, _p, params) => {
  const tab = params.get('tab') || 'fixed';
  view.innerHTML = `
    <div class="page-head"><div><h1>Reports</h1>
      <p>Every export carries its provenance: which data, which window, generated when and by whom. A report you cannot trace is a report you cannot defend in an audit.</p></div></div>
    <div class="tabs">${[['fixed', 'Fixed reports'], ['builder', 'Builder']]
      .map(([k, l]) => `<button data-t="${k}" class="${tab === k ? 'active' : ''}">${l}</button>`).join('')}</div>
    <div id="reports-body"><div class="loading">Loading…</div></div>`;
  view.querySelector('.tabs').onclick = e => { if (e.target.dataset.t) location.hash = '#/reports?tab=' + e.target.dataset.t; };
  if (tab === 'builder') return reportBuilderTab($('#reports-body'));
  const cat = await get('/reports');
  $('#reports-body').innerHTML = `
    <div class="grid cols-2">${(cat.reports || []).map(r => `
      <div class="card"><h2>${esc(r.title)}</h2>
        <p class="small muted">${esc(r.description || '')}</p>
        <div class="report-actions mt-3">
          <button class="btn btn-sm btn-primary" data-preview="${esc(r.slug)}">Preview</button>
          <span class="small muted" id="dl-${esc(r.slug)}">Download</span>
          <span class="seg-formats" role="group" aria-labelledby="dl-${esc(r.slug)}">${(r.formats || cat.formats).map(f =>
            `<a href="${API}/reports/${esc(r.slug)}/export?format=${esc(f)}" data-dl="${esc(r.slug)}|${esc(f)}" aria-label="${esc(r.title)} as ${esc(f.toUpperCase())}">${esc(f.toUpperCase())}</a>`).join('')}</span>
        </div>
        ${r.available === false ? '<p class="small muted mt-2">Not available: no data in scope yet.</p>' : ''}</div>`).join('')}</div>`;

  /* The Compliance Coverage report is per framework: the API refuses it without
     `framework_id`, and the buttons used to send none (a 422 on every click
     until 0.35.3). Ask which framework; null = the operator cancelled. */
  const reportParams = async slug => {
    if (slug !== 'compliance') return {};
    const fws = pageOf(await get('/compliance/frameworks')).items;
    if (!fws.length) { err('No compliance framework is loaded yet.'); return null; }
    const form = await modal({
      title: 'Which framework?',
      body: `<div><label>Framework</label><select name="framework_id">${fws.map(f =>
        `<option value="${esc(f.id)}">${esc(f.name)} v${esc(f.version || '')}</option>`).join('')}</select></div>`,
      actions: [{ label: 'Continue' }],
    });
    return form ? { framework_id: form.framework_id } : null;
  };

  /* Preview = the same JSON the export is built from, in a dialog. It used to
     link to #/reports/{slug}, which this route answers with the catalogue. */
  $$('[data-preview]', view).forEach(b => b.onclick = async () => {
    const slug = b.dataset.preview;
    try {
      const extra = await reportParams(slug);
      if (extra === null) return;
      const data = await get(`/reports/${slug}` + qs(extra));
      const text = JSON.stringify(data, null, 2);
      await modal({ title: 'Preview', wide: true, actions: [],
        body: `<pre class="mono small" style="white-space:pre-wrap;max-height:60vh;overflow:auto">${esc(text.length > 20000 ? text.slice(0, 20000) + '\n…' : text)}</pre>` });
    } catch (ex) { err(ex.detail || ex.message); }
  });

  // Exports need the bearer token, so download through fetch rather than a bare link.
  $$('[data-dl]', view).forEach(a => a.onclick = async e => {
    e.preventDefault();
    const [slug, fmt] = a.dataset.dl.split('|');
    const extra = await reportParams(slug).catch(ex => { err(ex.detail || ex.message); return null; });
    if (extra === null) return;
    a.textContent = '…';
    try {
      const res = await rawFetch(`/reports/${slug}/export` + qs({ format: fmt, ...extra }));
      if (!res.ok) throw new ApiError(res.status, await res.text());
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url; link.download = `veyrs-${slug}.${fmt}`;
      link.click(); URL.revokeObjectURL(url);
      ok('Export downloaded.');
    } catch (ex) { err(ex.detail || ex.message); }
    a.textContent = fmt.toUpperCase();
  });
});

/* ── Report builder (Reports → Builder) ─────────────────────────────────
   The client builds a JSON spec from the catalog the server offers and never
   anything else: there is no SQL box, and every field, operator and value
   below is re-validated server-side (`services/report_builder.py`). Results
   are the caller's own slice -- the API applies role and team scope -- and the
   scope line from the provenance is printed above the table so a narrowed
   count is never read as the estate's. Self-contained on purpose: one entry
   point, `reportBuilderTab(body)`, called from the Reports route. */
async function reportBuilderTab(body) {
  const cat = await get('/report-builder/catalog');
  const entities = (cat.entities || []).filter(e => e.available);
  if (!entities.length) {
    body.innerHTML = `<div class="card"><h2>Nothing to report on</h2><p class="muted">Your role can open the builder but cannot read any of the entities it reports on (findings, assets, vulnerabilities, tickets, the risk register).</p></div>`;
    return;
  }
  const rb = { saved: [], current: null, result: null,
               spec: { entity: entities[0].key, columns: [...entities[0].default_columns],
                       filters: [], group_by: [], aggregates: [], sort: [], limit: null } };
  const ent = () => entities.find(e => e.key === rb.spec.entity) || entities[0];
  const fld = k => ent().fields.find(f => f.key === k);
  const opts = (items, sel) => items.map(([v, l]) => `<option value="${esc(v)}" ${v === sel ? 'selected' : ''}>${esc(l)}</option>`).join('');
  const fieldOpts = (sel, pred = () => true) => opts(ent().fields.filter(pred).map(f => [f.key, f.label]), sel);
  const aggKey = a => a.fn === 'count' ? 'count' : `${a.fn}:${a.field}`;

  async function loadSaved() {
    try { rb.saved = (await get('/report-builder/queries')).items || []; } catch (e) { rb.saved = []; }
  }

  function valueInput(f, i) {
    const field = fld(f.field) || { type: 'string' };
    const v = f.value;
    if (['is_null', 'not_null'].includes(f.op)) return '<span class="muted small">no value</span>';
    if (['last_days', 'older_than_days', 'next_days'].includes(f.op))
      return `<input type="number" min="1" max="3650" data-fv="${i}" value="${esc(v ?? 30)}" placeholder="days">`;
    if (field.type === 'bool')
      return `<select data-fv="${i}">${opts([['true', 'true'], ['false', 'false']], String(v ?? true))}</select>`;
    if (field.type === 'enum' && ['eq', 'ne'].includes(f.op))
      return `<select data-fv="${i}">${opts((field.values || []).map(x => [x, x]), v)}</select>`;
    const list = Array.isArray(v) ? v.join(', ') : (v ?? '');
    const hint = ['in', 'not_in'].includes(f.op) ? 'a, b, c' : f.op === 'between' ? 'low, high'
               : field.type === 'date' ? 'YYYY-MM-DD' : 'value';
    return `<input data-fv="${i}" value="${esc(list)}" placeholder="${esc(hint)}">`;
  }

  function coerce(field, raw) {
    if (field.type === 'number') return Number(raw);
    if (field.type === 'bool') return raw === true || raw === 'true';
    return String(raw);
  }

  /* Form → spec. Values are typed here for convenience only; the server
     re-checks every one of them against the field's type. */
  function readForm() {
    const s = rb.spec;
    s.columns = $$('[data-col]', body).filter(c => c.checked).map(c => c.dataset.col);
    s.group_by = $$('[data-gb]', body).map(x => x.value).filter(Boolean);
    s.aggregates = $$('[data-agg]', body).map(row => {
      const fn = $('[data-agg-fn]', row).value;
      if (fn === 'count') return { fn };
      // Switching from `count` there is no field picker yet: start from the
      // first field this function accepts, and let the repaint offer the rest.
      const pick = $('[data-agg-field]', row);
      const types = cat.aggregates[fn] || [];
      const okField = pick && types.includes((fld(pick.value) || {}).type);
      return { fn, field: okField ? pick.value : (ent().fields.find(f => types.includes(f.type)) || {}).key };
    });
    s.filters = $$('[data-filter]', body).map((row, i) => {
      const field = fld($('[data-ff]', row).value) || { type: 'string' };
      const ops = cat.operators[field.type] || [];
      // A field change can leave an operator the new type does not have.
      const op = ops.includes($('[data-fo]', row).value) ? $('[data-fo]', row).value : ops[0];
      const out = { field: field.key, op };
      const input = $(`[data-fv="${i}"]`, row);
      if (['is_null', 'not_null'].includes(op) || !input) return out;
      const raw = input.value;
      if (['last_days', 'older_than_days', 'next_days'].includes(op)) out.value = parseInt(raw, 10);
      else if (['in', 'not_in', 'between'].includes(op))
        out.value = raw.split(',').map(x => x.trim()).filter(x => x !== '').map(x => coerce(field, x));
      else out.value = coerce(field, raw);
      return out;
    });
    const sf = $('#rb-sort', body).value;
    s.sort = sf ? [{ field: sf, dir: $('#rb-dir', body).value }] : [];
    const lim = parseInt($('#rb-limit', body).value, 10);
    s.limit = Number.isFinite(lim) && lim > 0 ? lim : null;
    // Grouped reports send no columns, but the ticks are kept for when the
    // grouping is removed again.
    const grouped = s.group_by.length || s.aggregates.length;
    return { entity: s.entity, columns: grouped ? [] : s.columns, filters: s.filters, group_by: s.group_by,
             aggregates: s.aggregates, sort: s.sort, limit: s.limit };
  }

  function sortChoices() {
    const s = rb.spec;
    if (s.group_by.length || s.aggregates.length) {
      const aggs = s.aggregates.length ? s.aggregates : [{ fn: 'count' }];
      return [...s.group_by.map(k => [k, (fld(k) || {}).label || k]),
              ...aggs.map(a => [aggKey(a), a.fn === 'count' ? 'Count' : `${a.fn} of ${(fld(a.field) || {}).label || a.field}`])];
    }
    return ent().fields.map(f => [f.key, f.label]);
  }

  function resultHtml() {
    const r = rb.result;
    if (!r) return '<p class="muted small">Choose what to see and press Run. Nothing is saved until you press Save.</p>';
    const cols = (r.columns || []).map(c => ({
      label: c.label, num: c.type === 'number',
      cell: row => { const v = row[c.key]; return v === null || v === undefined ? '<span class="muted">—</span>' : esc(v); },
    }));
    return `<p class="small muted">${esc(fmtNum(r.row_count))} row(s)${r.truncated ? ` — <strong>truncated at ${esc(fmtNum(r.limit))}</strong>; narrow the filters or export for more` : ''}.
        Scope: <strong>${esc(r.provenance && r.provenance.scope)}</strong>. Generated ${esc(fmtDate(r.provenance && r.provenance.generated_at))}.</p>
      ${table(cols, r.rows || [], { emptyTitle: 'No rows match', emptyHint: 'Loosen a filter, or check the scope line above.' })}`;
  }

  function paint() {
    const s = rb.spec, e = ent();
    const grouped = s.group_by.length || s.aggregates.length;
    const savedOpts = rb.saved.map(q => [q.id, `${q.name}${q.is_shared ? ' (shared)' : ''}${q.valid ? '' : ' (needs editing)'}`]);
    const mine = rb.current && rb.current.is_mine;
    body.innerHTML = `
      <div class="stack">
      <div class="card">
        <div class="filters">
          <label>Report on <select id="rb-entity">${opts(entities.map(x => [x.key, x.label]), s.entity)}</select></label>
          <label>Saved reports <select id="rb-saved"><option value="">— new report —</option>${opts(savedOpts, rb.current && rb.current.id)}</select></label>
          ${mine ? '<button class="btn btn-sm btn-danger" id="rb-delete">Delete saved</button>' : ''}
        </div>
        ${rb.current && !rb.current.valid ? `<p class="small muted">This saved report no longer matches the catalog: ${esc(rb.current.problem)}</p>` : ''}
        <p class="small muted">${esc(e.description || '')}</p>

        <h3 class="section-h">Columns${grouped ? ' <span class="muted small">(a grouped report shows the group-by fields and the aggregates instead)</span>' : ''}</h3>
        <div class="checkgrid">${e.fields.map(f => `<label title="${esc(f.description || '')}"><input type="checkbox" data-col="${esc(f.key)}" ${s.columns.includes(f.key) ? 'checked' : ''} ${grouped ? 'disabled' : ''}> ${esc(f.label)}</label>`).join('')}</div>

        <h3 class="section-h">Filters</h3>
        ${s.filters.map((f, i) => {
          const field = fld(f.field) || e.fields[0];
          return `<div class="filters" data-filter="${i}">
            <select data-ff="${i}">${fieldOpts(field.key)}</select>
            <select data-fo="${i}">${opts((cat.operators[field.type] || []).map(o => [o, o.replace(/_/g, ' ')]), f.op)}</select>
            ${valueInput(f, i)}
            <button class="btn btn-sm btn-ghost" data-frm="${i}" aria-label="Remove filter">✕</button></div>`;
        }).join('')}
        <button class="btn btn-sm" id="rb-addf">Add filter</button>

        <h3 class="section-h">Group by and aggregate <span class="muted small">(optional, up to ${esc(cat.limits.group_by)} fields)</span></h3>
        <div class="filters">${[0, 1, 2].slice(0, cat.limits.group_by).map(i => `<select data-gb="${i}"><option value="">—</option>${fieldOpts(s.group_by[i], f => f.groupable)}</select>`).join('')}</div>
        ${s.aggregates.map((a, i) => `<div class="filters" data-agg="${i}">
            <select data-agg-fn>${opts(Object.keys(cat.aggregates).map(k => [k, k.replace(/_/g, ' ')]), a.fn)}</select>
            ${a.fn === 'count' ? '' : `<select data-agg-field>${fieldOpts(a.field, f => (cat.aggregates[a.fn] || []).includes(f.type))}</select>`}
            <button class="btn btn-sm btn-ghost" data-arm="${i}" aria-label="Remove aggregate">✕</button></div>`).join('')}
        <button class="btn btn-sm" id="rb-adda">Add aggregate</button>

        <h3 class="section-h">Sort and limit</h3>
        <div class="filters">
          <select id="rb-sort"><option value="">— default —</option>${opts(sortChoices(), s.sort[0] && s.sort[0].field)}</select>
          <select id="rb-dir">${opts([['desc', 'descending'], ['asc', 'ascending']], (s.sort[0] && s.sort[0].dir) || 'desc')}</select>
          <input id="rb-limit" type="number" min="1" max="${esc(cat.limits.export_rows)}" value="${esc(s.limit ?? '')}" placeholder="rows (default ${esc(cat.limits.default_rows)})">
        </div>
        <div class="row mt-4">
          <button class="btn btn-primary" id="rb-run">Run</button>
          ${(cat.formats || []).filter(f => f !== 'json').map(f => `<button class="btn" data-rbx="${esc(f)}">Export ${esc(f.toUpperCase())}</button>`).join('')}
          <button class="btn" id="rb-save">${mine ? 'Save changes' : 'Save'}</button>
        </div>
        <p class="small muted">On screen at most ${esc(fmtNum(cat.limits.run_rows))} rows; exports at most ${esc(fmtNum(cat.limits.export_rows))}. Every export carries provenance, including the scope it was produced under, and is audited.</p>
      </div>
      <div class="card"><h2>Result</h2><div id="rb-result">${resultHtml()}</div></div>
      </div>`;
    wire();
  }

  function wire() {
    const s = rb.spec;
    const repaint = () => { readForm(); paint(); };
    $('#rb-entity', body).onchange = ev => {
      const next = entities.find(x => x.key === ev.target.value);
      rb.spec = { entity: next.key, columns: [...next.default_columns], filters: [], group_by: [],
                  aggregates: [], sort: [], limit: null };
      rb.current = null; rb.result = null; paint();
    };
    $('#rb-saved', body).onchange = ev => {
      const q = rb.saved.find(x => x.id === ev.target.value);
      if (!q) { rb.current = null; paint(); return; }
      if (!entities.some(x => x.key === q.spec.entity)) { err('Your role cannot read the entity this report is about.'); return; }
      rb.current = q; rb.result = null;
      rb.spec = Object.assign({ columns: [], filters: [], group_by: [], aggregates: [], sort: [], limit: null },
                              JSON.parse(JSON.stringify(q.spec)));
      paint();
    };
    $$('[data-ff], [data-fo], [data-gb], [data-agg-fn]', body).forEach(x => x.onchange = repaint);
    $$('[data-col]', body).forEach(x => x.onchange = () => readForm());
    $('#rb-addf', body).onclick = () => {
      readForm();
      const f = ent().fields[0];
      s.filters.push({ field: f.key, op: (cat.operators[f.type] || ['eq'])[0], value: '' });
      paint();
    };
    $('#rb-adda', body).onclick = () => { readForm(); s.aggregates.push({ fn: 'count' }); paint(); };
    $$('[data-frm]', body).forEach(b => b.onclick = () => { readForm(); s.filters.splice(Number(b.dataset.frm), 1); paint(); });
    $$('[data-arm]', body).forEach(b => b.onclick = () => { readForm(); s.aggregates.splice(Number(b.dataset.arm), 1); paint(); });
    $('#rb-run', body).onclick = async () => {
      const spec = readForm();
      try { rb.result = await post('/report-builder/run', spec); paint(); }
      catch (e) { err(e.detail || 'The report could not run.'); }
    };
    $$('[data-rbx]', body).forEach(b => b.onclick = async () => {
      const fmt = b.dataset.rbx, spec = readForm();
      b.textContent = '…';
      try {
        const res = await rawFetch(`/report-builder/export?format=${encodeURIComponent(fmt)}`,
                                   { method: 'POST', body: JSON.stringify(spec) });
        if (!res.ok) {
          const detail = await res.json().then(j => j.detail, () => 'HTTP ' + res.status);
          throw new ApiError(res.status, typeof detail === 'string' ? detail : JSON.stringify(detail));
        }
        const url = URL.createObjectURL(await res.blob());
        const link = document.createElement('a');
        link.href = url; link.download = `veyrs-report-${spec.entity}.${fmt}`;
        link.click(); URL.revokeObjectURL(url);
        ok('Export downloaded.');
      } catch (e) { err(e.detail || e.message); }
      b.textContent = 'Export ' + fmt.toUpperCase();
    });
    $('#rb-save', body).onclick = async () => {
      const spec = readForm();
      const existing = rb.current && rb.current.is_mine ? rb.current : null;
      const form = await modal({
        title: existing ? 'Save changes to this report' : 'Save this report',
        body: `<p class="muted small">A saved report stores the question, not the answer. Whoever runs it
            sees what <em>their own</em> role and team scope allow at that moment.</p>
          <label>Name *<input name="name" required maxlength="120" value="${esc(existing ? existing.name : '')}" placeholder="Open criticals per team"></label>
          <label>Note (optional)<input name="description" maxlength="400" value="${esc(existing ? (existing.description || '') : '')}"></label>
          <label><input type="checkbox" name="is_shared" ${existing && existing.is_shared ? 'checked' : ''} ${cat.can_share ? '' : 'disabled'}>
            Share with everyone in this organization</label>
          <p class="small muted">${cat.can_share ? 'Shared means <em>visible</em>. Only you can change or delete it.'
            : 'Sharing needs the <span class="mono">report:write</span> permission; you can still save it for yourself.'}</p>`,
        actions: [{ label: existing ? 'Save changes' : 'Save report', run: async f => {
          if (!String(f.name || '').trim()) throw new Error('Give the report a name.');
          const payload = { name: f.name.trim(), description: f.description || null, spec,
                            is_shared: !!f.is_shared };
          rb.current = existing ? await patch('/report-builder/queries/' + existing.id, payload)
                                : await post('/report-builder/queries', payload);
        } }],
      });
      if (!form) return;
      await loadSaved(); ok('Report saved.'); paint();
    };
    const delBtn = $('#rb-delete', body);
    if (delBtn) delBtn.onclick = async () => {
      const q = rb.current;
      const yes = await modal({ title: 'Delete this saved report?',
        body: `<p>${esc(tr(q.is_shared ? '“{name}” will be removed for everyone it was shared with. No data is touched.' : '“{name}” will be removed. No data is touched.', { name: q.name }))}</p>`,
        actions: [{ label: 'Delete', cls: 'btn-danger' }] });
      if (!yes) return;
      try { await del('/report-builder/queries/' + q.id); rb.current = null; await loadSaved(); ok('Saved report deleted.'); paint(); }
      catch (e) { err(e.detail || 'Could not delete the report.'); }
    };
  }

  await loadSaved();
  paint();
}

/* ── Integrations ───────────────────────────────────────────────────── */
route('integrations', async (view, _p, params) => {
  const tab = params.get('tab') || 'import';
  // Optional: only the import tab's format list and the page blurb use it, and
  // the ITSM connectors / Documentation tabs must open without importer:read.
  const meta = await get('/integrations/importers').catch(() => ({}));
  const INT_HELP = {
    import: explainer('integrations.import', {
      title: 'What a scanner import actually does',
      what: 'Parses a report you already have — a Nessus/Qualys/Greenbone export — '
          + 'and turns each row into a finding against the asset it names. '
          + 'Optionally it also records what each host <em>has installed</em>, which '
          + 'is what the correlation engine joins CVEs against.',
      who: 'Whoever runs the scanner. This is ingestion, not scanning: VEYRS '
         + 'touches nothing on your network here.',
      effect: 'Findings appear, are scored, assigned and given a deadline like any '
            + 'other. <strong>Every upload is reviewed first</strong> — nothing is '
            + 'written until you press Import.',
      warn: 'A record whose asset cannot be identified is <em>rejected with a reason</em>: '
          + 'VEYRS will not invent an asset to make an import look clean. And '
          + 'inventory is only ever added, never pruned — a scan of three hosts is '
          + 'not a statement about the estate.',
    }),
    scanners: explainer('integrations.scanners', {
      title: 'Connectors pull the same file you would have downloaded',
      what: 'A saved connection to a Nessus or Tenable console. On each sync it '
          + 'exports the scans you have allowed, downloads them, and runs them '
          + 'through the <em>same parser</em> a hand upload uses.',
      who: 'Whoever owns the scanner. Needs the same <span class="mono">importer:*</span> '
         + 'permission as an upload — a pulled file is not more privileged than a '
         + 'pushed one.',
      effect: 'One import run per scan. A byte-identical export is skipped, so a '
            + 'connector polling an unchanged scan does nothing rather than '
            + 'duplicating findings.',
      warn: 'Connectors are created <strong>disabled</strong>, and an empty scan '
          + 'allow-list means <strong>inert</strong>, not “everything”. The blast '
          + 'radius of a sync is the set of scans it pulls, so it has to be named.',
    }),
    runs: explainer('integrations.runs', {
      title: 'Reading an import run',
      what: 'One row per import, with what it saw and what it did. Findings and '
          + 'inventory are counted separately on purpose: an import that created '
          + 'no findings and 900 inventory rows did useful work.',
      who: 'Anyone reconciling “the scanner found 40 things and VEYRS shows 31”.',
      effect: 'Read-only.',
      warn: '<span class="mono">Rejected</span> is about records whose <em>asset</em> '
          + 'could not be identified, not about findings VEYRS disagreed with. '
          + 'A non-zero number there means part of the report was not ingested.',
    }),
    connectors: explainer('integrations.connectors', {
      title: 'ITSM connectors push OUT, they do not pull in',
      what: 'Where a VEYRS ticket is mirrored — Jira, ServiceNow, a webhook. The '
          + 'ticket still lives here; this is the copy your organization works from.',
      who: 'Whoever owns the ITSM platform. It needs credentials for that system.',
      effect: 'New tickets from the moment it is enabled. Existing tickets are not '
            + 'back-filled into the external system.',
      warn: 'This is the opposite direction from “Scanner connectors” on the tab '
          + 'before it, despite the similar name. One brings vulnerability data '
          + 'in; this one sends work out.',
    }),
  };

  view.innerHTML = `
    <div class="page-head"><div><h1>Data sources</h1>
      <p>${esc(meta.notes || '')}</p></div></div>
    <div class="tabs">${[['import', 'Scanner import'], ['scanners', 'Scanner connectors'], ['runs', 'Import runs'], ['connectors', 'ITSM connectors'], ['docs', 'Documentation']]
      .map(([k, l]) => `<button data-t="${k}" class="${tab === k ? 'active' : ''}">${l}</button>`).join('')}</div>
    ${INT_HELP[tab] || ''}
    <div id="int-body"><div class="loading">Loading…</div></div>`;
  view.querySelector('.tabs').onclick = e => { if (e.target.dataset.t) location.hash = '#/integrations?tab=' + e.target.dataset.t; };
  const body = $('#int-body');

  /* ── Documentation (Confluence) ──────────────────────────────────────
     Publishing is ONE-WAY. Nothing is ever read back from the wiki, because a
     page anybody can edit is not a source of truth for a security procedure --
     if it were, "who changed the remediation steps for CVE-2023-44487?" would
     have no answer, which is the question a runbook exists to make answerable. */
  if (tab === 'docs') {
    const st = await get('/knowledge-publishing').catch(e => ({ error: e }));
    if (st.error) { body.innerHTML = `<div class="card"><p class="muted">Could not read the documentation connectors.</p></div>`; return; }
    const rows = st.connectors || [];
    body.innerHTML = `
      <div class="card">
        <div class="row row-split">
          <div><h2 class="mt-0">Publish runbooks to Confluence</h2>
            <p class="small muted measure">Articles in the Knowledge Base are published
              into a Confluence space and re-published in place when they change. <strong>VEYRS stays the
              system of record</strong> — nothing is read back, and every published page carries a footer
              saying so, so the first person to edit it there knows they are editing a mirror.</p></div>
          <span class="pill ${st.ready ? 'st-ok' : 'st-neutral'} nowrap">${st.ready ? 'ready' : 'not configured'}</span>
        </div>
        ${can('ticket:admin') ? `<div class="row mt-3"><button class="btn btn-primary" id="doc-new">Add a Confluence space</button></div>`
          : `<p class="small muted mt-3">Adding one needs <em>ticket:admin</em>.</p>`}
      </div>
      <div class="card mt-4">
        ${table([
          { label: 'Name', cell: r => `<div>${esc(r.name)}</div><div class="small muted mono">${esc(r.slug)}</div>` },
          { label: 'Site', cell: r => `<span class="small mono">${esc(r.base_url || '—')}</span>` },
          { label: 'Space', cell: r => r.space_key ? `<span class="mono">${esc(r.space_key)}</span>`
              : '<span class="pill st-warn">none set</span>' },
          /* `usable` and `is_enabled` are printed apart on purpose. A row that
             exists is not a row that can publish -- the phase 42 lesson, where
             a source with no token reported ready and pressing the button
             surfaced the remote's bare 403. */
          { label: 'State', cell: r => (r.is_enabled ? '<span class="pill st-ok">Enabled</span>' : '<span class="pill st-warn">Disabled</span>')
              + (r.credentials_set ? '' : ' <span class="pill st-warn">no credential</span>')
              + (r.usable ? '' : ' <span class="pill st-neutral">cannot publish</span>') },
          { label: '', cell: r => can('ticket:admin')
              ? `<button class="btn btn-sm" data-doctest="${esc(r.id)}">Test</button>`
              : '' },
        ], rows, { emptyTitle: 'No Confluence space is configured',
                   emptyHint: 'Add one to publish runbooks out of the Knowledge Base.' })}
        <div id="doc-test"></div>
      </div>
      <details class="why mt-4"><summary>What Markdown survives the trip</summary>
        <p class="small muted">${esc(st.supported_markdown || '')}. Anything else — tables, blockquotes,
          images, nested lists — arrives as plain paragraphs: the text survives, the formatting does not.
          Said here rather than left to be discovered, because a runbook that arrives subtly reformatted
          is worse than one that arrives plainly.</p>
        <p class="small muted"><strong>Cloud vs Data Center:</strong> Cloud is your
          <span class="mono">https://site.atlassian.net</span> URL (the <span class="mono">/wiki</span>
          segment is added for you) with your account e-mail plus an API token. Data Center is the wiki
          base URL with a personal access token.</p></details>`;

    const add = $('#doc-new', body);
    if (add) add.onclick = async () => {
      const r = await modal({
        title: 'Add a Confluence space',
        body: `<div class="grid2">
            <div class="field"><label>Name *</label><input name="name" required placeholder="Security wiki"></div>
            <div class="field"><label>Slug *</label><input name="slug" required placeholder="confluence-sec"></div>
          </div>
          <div class="field"><label>Base URL *</label><input name="base_url" required placeholder="https://acme.atlassian.net"></div>
          <div class="grid2">
            <div class="field"><label>Space key *</label><input name="space_key" required placeholder="SEC"></div>
            <div class="field"><label>Parent page id</label><input name="parent_page_id" placeholder="optional"></div>
          </div>
          <div class="grid2">
            <div class="field"><label>Account e-mail <span class="small muted">(Cloud)</span></label><input name="email" placeholder="you@acme.com"></div>
            <div class="field"><label>API token / PAT *</label><input name="token" type="password" required></div>
          </div>
          <p class="small muted">Leave the e-mail empty for Data Center: the token is then sent as a Bearer.</p>`,
        actions: [{ label: 'Add', run: async r => {
          const credentials = r.email ? { email: r.email, token: r.token } : { token: r.token };
          await post('/integrations/connectors', {
            slug: r.slug, name: r.name, system: 'confluence', base_url: r.base_url,
            field_mapping: Object.assign({ space_key: r.space_key },
              r.parent_page_id ? { parent_page_id: r.parent_page_id } : {}),
            credentials,
          });
        } }],
      });
      if (!r) return;
      ok('Confluence space added. Press Test before relying on it.');
      render();
    };

    body.onclick = async (e) => {
      const b = e.target.closest('[data-doctest]');
      if (!b) return;
      const out = $('#doc-test', body);
      out.innerHTML = '<p class="small muted mt-3">Testing…</p>';
      try {
        const res = await post(`/integrations/connectors/${b.dataset.doctest}/test`, {});
        out.innerHTML = `<p class="small mt-3">${res.ok ? 'Connection OK.' : 'Not usable yet.'}</p>`
          + table([
            { label: 'Step', cell: s => esc(s.step) },
            { label: '', cell: s => s.status === 'ok' ? '<span class="pill st-succeeded">OK</span>'
                : s.status === 'skipped' ? '<span class="pill st-neutral">Skipped</span>'
                : '<span class="pill st-failed">Failed</span>' },
            { label: 'Detail', cell: s => `<span class="small muted">${esc(s.detail || '')}</span>` },
          ], res.steps || []);
      } catch (ex) { out.innerHTML = `<p class="form-error mt-3">${esc(ex.detail || 'Test failed.')}</p>`; }
    };
    return;
  }

  if (tab === 'import') {
    body.innerHTML = `<div class="card" style="max-width:640px"><h2>Import a scanner export</h2>
      <form id="imp">
        <label>Format</label>
        <select name="source"><option value="">Detect from the file</option>${(meta.formats || []).map(f => `<option value="${f}">${f.toUpperCase()}</option>`).join('')}</select>
        <label class="mt-3">File</label>
        <input type="file" name="file" required>
        <p class="small muted mt-0">CSV works as Excel saves it: comma or semicolon, UTF-8 or Windows encoding.
          It needs a title column (Plugin Name, Name, Title…) and a host column (IP Address, Hostname, DNS Name…);
          CVE, Severity, Port, Plugin and Plugin Output are read when present.</p>
        <div class="stack mt-4">
          <label class="inline"><input type="checkbox" name="create_assets"> Create assets the scanner reports but VEYRS does not know</label>
          <label class="inline"><input type="checkbox" name="close_absent"> Close findings this test previously reported and no longer does</label>
          <label class="inline"><input type="checkbox" name="import_inventory"> Also record what each host has installed (software inventory)</label>
          <label class="inline"><input type="checkbox" name="inventory_from_plugin_output"> &nbsp;&nbsp;…including software read from plugin text output <span class="muted small">(inferred, not a CPE)</span></label>
        </div>
        <label class="mt-3">Minimum severity</label>
        <select name="min_severity"><option value="">All</option>${['informational', 'low', 'medium', 'high', 'critical'].map(s => `<option value="${s}">${titleCase(s)}</option>`).join('')}</select>
        <button class="btn btn-primary btn-block" type="submit">Review the import</button>
        <p class="small muted mt-2">Nothing is written yet: you see what the file would create, untick what you do not want, then import.</p>
      </form>
      <p class="small muted mt-3">A Nessus report answers two questions and VEYRS reads only the first unless you ask: what is <em>wrong</em> with each host, and what each host <em>has</em>. The second is what the correlation engine joins CVEs against. Inventory is only ever added, never pruned — a scan of three hosts is not a statement about the estate.</p>
      <p class="small muted mt-3">A record whose asset cannot be identified is rejected with a reason — VEYRS will not invent an asset to make an import look clean. Closure is scoped to the test that ran: an import can never close a finding on a host it did not look at.</p>
      <div id="imp-out"></div></div>`;
    /* (0.53.0) Every upload is reviewed first: a dry run lists the rows that
       would CREATE a finding, flags the ones that look like an open finding
       already in VEYRS under another name, and the real import sends back the
       rows left unticked (`skip_records`) with the reviewed file's hash. */
    const form = $('#imp');
    const formData = (dry, extra = {}) => {
      const f = form;
      const fd = new FormData();
      fd.append('file', f.file.files[0]);
      // The field is `source`, not `format` (it was posted as `format` once
      // and the server silently fell back to detection).
      if (f.source.value) fd.append('source', f.source.value);
      fd.append('dry_run', dry);
      fd.append('create_assets', f.create_assets.checked);
      fd.append('close_absent', f.close_absent.checked);
      fd.append('import_inventory', f.import_inventory.checked);
      fd.append('inventory_from_plugin_output', f.inventory_from_plugin_output.checked);
      if (f.min_severity.value) fd.append('min_severity', f.min_severity.value);
      Object.entries(extra).forEach(([k, v]) => fd.append(k, v));
      return fd;
    };
    const counts = r => `<dl class="kv mt-3">
        <dt>${esc(tr('Rows read'))}</dt><dd>${fmtNum(r.records_seen)}</dd>
        <dt>${esc(tr('New findings'))}</dt><dd>${fmtNum(r.findings_created)}</dd>
        <dt>${esc(tr('Existing findings seen again'))}</dt><dd>${fmtNum(r.findings_updated)}</dd>
        <dt>${esc(tr('Rejected'))}</dt><dd>${fmtNum(r.records_rejected)}${Object.keys(r.reject_reasons || {}).length
          ? ` <span class="small muted">(${esc(Object.entries(r.reject_reasons).map(([k, n]) => `${k}: ${n}`).join('; '))})</span>` : ''}</dd>
      </dl>`;
    const dupNote = d => d ? `<span class="pill st-warn">${esc(tr('Possible duplicate'))}</span>
        <span class="small">${esc(tr({ plugin: 'Same plugin as', cve: 'Same CVE as', title: 'Same title as' }[d.reason] || 'Looks like'))}
        <a href="#/findings/${esc(d.id)}" target="_blank" rel="noopener">${esc(d.title)}</a>${d.port ? ` <span class="mono">:${esc(d.port)}</span>` : ''}</span>` : '';
    const showReview = (r) => {
      const rows = r.review || [];
      const dups = rows.filter(x => x.duplicate_of).length;
      const titleOnly = rows.filter(x => x.title_only).length;
      const cols = [
        { label: 'Import', cell: x => `<label class="pick-hit"><input type="checkbox" data-keep="${x.row}" checked aria-label="${esc(tr('Import'))} ${esc(x.title)}"></label>` },
        { label: 'Finding', cell: x => `${esc(x.title)}${x.title_only ? ` <span class="pill st-neutral">${esc(tr('Title only'))}</span>` : ''}<div class="mt-2">${dupNote(x.duplicate_of)}</div>` },
        { label: 'Asset', cell: x => esc(x.asset || '') },
        { label: 'Port', cell: x => x.port != null ? `<span class="mono">${esc(x.port)}</span>` : '' },
        { label: 'CVE / plugin', cell: x => x.ref ? `<span class="mono small">${esc(x.ref)}</span>` : '' },
      ];
      const list = rows.length ? `<div class="row-split mt-3"><span class="small muted" id="imp-sel"></span><span>
            <button class="btn btn-sm" type="button" id="imp-all">${esc(tr('Tick all'))}</button>
            ${dups ? `<button class="btn btn-sm" type="button" id="imp-nodup">${esc(tr('Untick possible duplicates'))}</button>` : ''}</span></div>`
          + table(cols, rows.map(x => ({ ...x, id: String(x.row) })), { caption: tr('Rows that would create a finding') })
          : `<p class="small muted mt-3">${esc(tr('This file creates no new findings.'))}</p>`;
      $('#imp-out').innerHTML = `<div class="card mt-4"><h3>${esc(tr('Review — nothing written yet'))}</h3>
        ${counts(r)}
        ${dups ? `<div class="scope-banner mt-3" role="status">${esc(tr('{n} new rows look like a finding that is already open on the same asset. Untick them to keep the existing finding; it still counts as seen by this scan.').replace('{n}', dups))}</div>` : ''}
        ${titleOnly ? `<p class="small muted mt-2">${esc(tr('{n} rows have no plugin ID and no CVE: only their title identifies them, so a reworded title in a later export will create a new finding.').replace('{n}', titleOnly))}</p>` : ''}
        ${r.review_truncated ? `<p class="small muted mt-2">${esc(tr('Only the first {n} new rows are listed; the rest will be imported.').replace('{n}', rows.length))}</p>` : ''}
        ${list}
        <div class="row-split mt-4"><span></span><span>
          <button class="btn" type="button" id="imp-cancel">${esc(tr('Cancel'))}</button>
          <button class="btn btn-primary" type="button" id="imp-go">${esc(tr('Import'))}</button></span></div>
      </div>`;
      const boxes = () => [...$('#imp-out').querySelectorAll('[data-keep]')];
      const tally = () => {
        const el = $('#imp-sel');
        if (el) el.textContent = tr('{a} of {b} new rows will be imported').replace('{a}', boxes().filter(b => b.checked).length).replace('{b}', rows.length);
      };
      tally();
      $('#imp-out').onchange = tally;
      const all = $('#imp-all');
      if (all) all.onclick = () => { boxes().forEach(b => { b.checked = true; }); tally(); };
      const nodup = $('#imp-nodup');
      if (nodup) nodup.onclick = () => {
        const flagged = new Set(rows.filter(x => x.duplicate_of).map(x => String(x.row)));
        boxes().forEach(b => { if (flagged.has(b.dataset.keep)) b.checked = false; });
        tally();
      };
      $('#imp-cancel').onclick = () => { $('#imp-out').innerHTML = ''; };
      $('#imp-go').onclick = async (ev) => {
        ev.target.disabled = true;
        const skip = boxes().filter(b => !b.checked).map(b => b.dataset.keep);
        try {
          const done = await post('/integrations/imports', formData(false, skip.length
            ? { skip_records: skip.join(','), review_hash: r.content_hash } : {}));
          $('#imp-out').innerHTML = `<div class="card mt-4"><h3>${esc(tr('Imported'))}</h3>${counts(done)}</div>`;
          ok('Import finished.');
        } catch (ex) {
          ev.target.disabled = false;
          err(ex.detail || 'Import failed.');
        }
      };
    };
    form.onsubmit = async e => {
      e.preventDefault();
      $('#imp-out').innerHTML = '<div class="loading">Parsing…</div>';
      try {
        showReview(await post('/integrations/imports', formData(true)));
      } catch (ex) { $('#imp-out').innerHTML = `<p class="muted">${esc(ex.detail)}</p>`; }
    };

  } else if (tab === 'runs') {
    const rows = pageOf(await get('/integrations/imports?limit=50')).items;
    // Column keys match ImportRunOut. They did not: `format`, `parsed`,
    // `imported`, `rejected` and `dry_run` are fields the API has never
    // returned, so five of the seven columns rendered blank on every row and
    // the page read as "the import did nothing".
    body.innerHTML = table([
      { label: 'When', cell: r => fmtDate(r.started_at) },
      { label: 'Source', cell: r => esc(r.source || '') },
      { label: 'File', cell: r => `<span class="mono small">${esc(r.filename || '')}</span>` },
      { label: 'Status', cell: r => statePill(r.status) },
      { label: 'Seen', num: true, cell: r => fmtNum(r.records_seen) },
      { label: 'Created', num: true, cell: r => fmtNum(r.findings_created) },
      { label: 'Updated', num: true, cell: r => fmtNum(r.findings_updated) },
      { label: 'Rejected', num: true, cell: r => fmtNum(r.records_rejected) },
      { label: 'Closed absent', num: true, cell: r => fmtNum(r.findings_closed_absent) },
      // Inventory is reported separately from findings on purpose: an import
      // that created no findings and 900 inventory rows did useful work, and
      // one number for both would hide that in either direction.
      { label: 'Inv. hosts', num: true, cell: r => fmtNum(r.inventory_hosts) },
      { label: 'Inv. added', num: true, cell: r => fmtNum(r.inventory_added) },
      { label: 'Inv. unmatched', num: true, cell: r => r.inventory_unmatched
          ? `<span class="pill st-warn">${fmtNum(r.inventory_unmatched)}</span>`
          : fmtNum(0) },
    ], rows, { emptyTitle: 'No imports yet', emptyHint: 'Upload an export, or pull one with a scanner connector.' });

  } else if (tab === 'scanners') {
    await renderScannerConnectors(body);

  } else {
    const rows = pageOf(await get('/integrations/connectors')).items;
    // `kind`/`enabled` were read from fields the API does not return; it
    // serialises `system` and `is_enabled`. Every row therefore claimed to be
    // enabled, whatever it actually was.
    headActions(body, `<button class="btn btn-primary" id="add">Add connector</button>`);
    body.innerHTML = table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Slug', cell: r => `<span class="mono small">${esc(r.slug)}</span>` },
      { label: 'System', cell: r => esc(titleCase(r.system || '')) },
      { label: 'Base URL', cell: r => `<span class="mono small">${esc(r.base_url || '')}</span>` },
      { label: 'Enabled', cell: r => r.is_enabled ? 'Yes' : 'No' },
      { label: 'Inbound', cell: r => r.inbound_enabled ? 'Yes' : 'No' },
      { label: 'Last error', cell: r => r.last_error ? `<span class="pill st-failed">${esc(r.last_error.slice(0, 60))}</span>` : '' },
      { label: 'Credentials', cell: r => r.credentials_set ? '<span class="pill st-ok">Set</span>' : '<span class="pill st-warn">Missing</span>' },
      { label: '', cell: r => `<button class="btn btn-sm" data-test="${esc(r.id)}">Test</button> <button class="btn btn-sm" data-edit="${esc(r.id)}">Edit</button> <button class="btn btn-sm" data-pull="${esc(r.id)}">Refresh status</button> <button class="btn btn-sm btn-danger" data-del="${esc(r.id)}">Delete</button>` },
    ], rows, { emptyTitle: 'No ITSM connectors', emptyHint: 'Add ServiceNow, Jira Service Management, or a generic webhook.' });
    // The credential a connector needs depends on WHICH system it is, and the
    // previous form ignored that: it posted {username, password} for every
    // system, so a Jira connector reached `JiraAdapter._headers` with neither
    // `email` nor `token` and authenticated as `Basic ""`. Every Jira
    // connector ever built from this console returned 401, and the operator
    // had no way to tell that from a wrong password.
    const connectorForm = (r = {}) => {
      const fm = r.field_mapping || {};
      const sys = ['jira', 'servicenow', 'webhook'];
      return `<div class="grid2">
          <div class="field"><span class="lbl">Slug${r.id ? '' : '<span class="req">*</span>'}</span>
            <input name="slug" ${r.id ? `value="${esc(r.slug)}" disabled` : 'required placeholder="jira-sec"'}></div>
          <div class="field"><span class="lbl">Name<span class="req">*</span></span>
            <input name="name" required value="${esc(r.name || '')}" placeholder="Jira — security backlog"></div>
        </div>
        <div class="grid2">
          <div class="field"><span class="lbl">System</span>
            <select name="system" ${r.id ? 'disabled' : ''}>${sys.map(k => `<option value="${k}" ${r.system === k ? 'selected' : ''}>${titleCase(k)}</option>`).join('')}</select>
            ${r.id ? '<span class="hint">Not editable. The stored credential was entered for this system; switching it would send it somewhere else.</span>' : ''}</div>
          <div class="field"><span class="lbl">Jira deployment</span>
            <select name="api_version">
              <option value="3" ${String(fm.api_version) === '2' ? '' : 'selected'}>Cloud — REST v3</option>
              <option value="2" ${String(fm.api_version) === '2' ? 'selected' : ''}>Data Center / Server — REST v2</option>
            </select>
            <span class="hint">Cloud wants Atlassian Document Format; Data Center wants plain text. Ignored for other systems.</span></div>
        </div>
        <div class="field"><span class="lbl">Base URL<span class="req">*</span></span>
          <input name="base_url" required value="${esc(r.base_url || '')}" placeholder="https://yourteam.atlassian.net">
          <span class="hint">The site root, not a REST path. VEYRS appends <code>/rest/api/&lt;version&gt;</code> itself.</span></div>
        <div class="grid2">
          <div class="field"><span class="lbl">Account email <span class="muted">(Jira Cloud)</span></span>
            <input name="email" placeholder="you@example.com"></div>
          <div class="field"><span class="lbl">API token / PAT</span>
            <input name="token" type="password" autocomplete="new-password"></div>
        </div>
        <div class="grid2">
          <div class="field"><span class="lbl">Username <span class="muted">(ServiceNow, Jira DC basic)</span></span>
            <input name="username"></div>
          <div class="field"><span class="lbl">Password</span>
            <input name="password" type="password" autocomplete="new-password"></div>
        </div>
        <div class="grid2">
          <div class="field"><span class="lbl">Project key <span class="muted">(Jira)</span></span>
            <input name="project_key" value="${esc(fm.project_key || '')}" placeholder="SEC"></div>
          <div class="field"><span class="lbl">Issue type <span class="muted">(Jira)</span></span>
            <input name="issue_type" value="${esc(fm.issue_type || '')}" placeholder="Task"></div>
        </div>
        ${r.id ? `<p class="small muted">${r.credentials_set ? 'A credential is stored. Leave every credential field blank to keep it — this form cannot read it back.' : 'No credential is stored yet.'}</p>` : ''}
        <details class="why"><summary>Which credential does my Jira want?</summary>
          <p><strong>Jira Cloud</strong> (<code>*.atlassian.net</code>) takes your <strong>account email</strong> plus an <strong>API token</strong> minted at id.atlassian.com. Atlassian removed password authentication from the Cloud REST API in 2019 — your login password returns 401 no matter how correct it is.</p>
          <p><strong>Jira Data Center / Server</strong> takes a <strong>personal access token</strong> in the token field on its own (sent as <code>Bearer</code>), or a real username and password.</p>
          <p><strong>ServiceNow</strong> takes the integration user's username and password.</p>
          <p>The project key and issue type are checked by <strong>Test</strong>. A valid token pointed at a project that does not exist fails on the first real ticket, not on the button.</p>
        </details>
        <p class="small muted">Credentials are stored with envelope encryption and are never returned by the API.</p>`;
    };

    // Jira reads `email`/`token`; ServiceNow reads `username`/`password`.
    const credsOf = r => {
      const c = {};
      ['email', 'token', 'username', 'password'].forEach(k => { if (r[k]) c[k] = r[k]; });
      return c;
    };
    const mappingOf = r => {
      const fm = {};
      if (r.system === 'jira') {
        if (r.project_key) fm.project_key = r.project_key;
        if (r.issue_type) fm.issue_type = r.issue_type;
        fm.api_version = Number(r.api_version || 3);
      }
      return fm;
    };

    const add = $('#add');
    if (add) add.onclick = async () => {
      const r = await modal({ title: 'Add ITSM connector', wide: true,
                              body: connectorForm(), actions: [{ label: 'Add', run: r => post('/integrations/connectors', {
          slug: r.slug, name: r.name, system: r.system, base_url: r.base_url,
          credentials: credsOf(r), field_mapping: mappingOf(r),
        }) }] });
      if (!r) return;
      ok('Connector added. Press Test before enabling it.'); render();
    };

    $$('[data-edit]', view).forEach(b => b.onclick = async () => {
      const row = rows.find(x => String(x.id) === b.dataset.edit);
      if (!row) return;
      const r = await modal({ title: `Edit ${row.name}`, wide: true,
                              body: connectorForm(row), actions: [{ label: 'Save', run: r => {
        const credentials = credsOf(r);
        const body = { name: r.name, base_url: r.base_url,
                       field_mapping: { ...(row.field_mapping || {}), ...mappingOf({ ...r, system: row.system }) } };
        // Omitted, not empty: an empty object would encrypt `{}` over the stored
        // token and the connector would start failing for a reason the operator
        // never chose. `null`/absent means "keep what is there".
        if (Object.keys(credentials).length) body.credentials = credentials;
        return patch('/integrations/connectors/' + row.id, body);
      } }] });
      if (!r) return;
      ok('Saved.'); render();
    });

    $$('[data-test]', view).forEach(b => b.onclick = async () => {
      b.disabled = true;
      try {
        const res = await post('/integrations/connectors/' + b.dataset.test + '/test', {});
        const pill = s => s === 'ok' ? 'st-ok' : s === 'skipped' ? 'st-warn' : 'st-failed';
        await modal({
          title: res.ok ? 'Connection verified' : 'Connection failed',
          body: `<div class="table-wrap"><table><tbody>${(res.steps || []).map(s =>
            `<tr><td><b>${esc(titleCase(s.step))}</b></td><td><span class="pill ${pill(s.status)}">${esc(s.status)}</span></td><td class="small">${esc(s.detail || '')}</td></tr>`).join('')}</tbody></table></div>
            <p class="small muted">Steps run in order and stop at the first failure — the last line is the one to fix.</p>`,
          actions: [],
        });
        render();
      } catch (e) { err(e.detail); } finally { b.disabled = false; }
    });

    $$('[data-pull]', view).forEach(b => b.onclick = async () => {
      b.disabled = true;
      try {
        const res = await post('/integrations/connectors/' + b.dataset.pull + '/pull', {});
        if (!res.links_total) ok('Nothing to refresh: no ticket has been pushed through this connector yet.');
        else if (res.changed.length) ok(`${res.refreshed} refreshed, ${res.changed.length} changed: ` + res.changed.map(c => `${c.remote_key} ${c.from || '—'} → ${c.to || '—'}`).join(', '));
        else ok(tr(res.failed
          ? (res.not_attempted ? '{n} refreshed, none changed. {failed} failed. {missed} not reached this pass — press again.' : '{n} refreshed, none changed. {failed} failed.')
          : (res.not_attempted ? '{n} refreshed, none changed. {missed} not reached this pass — press again.' : '{n} refreshed, none changed.'),
          { n: res.refreshed, failed: res.failed, missed: res.not_attempted }));
        render();
      } catch (e) { err(e.detail); } finally { b.disabled = false; }
    });

    $$('[data-del]', view).forEach(b => b.onclick = async () => {
      try { await del('/integrations/connectors/' + b.dataset.del); ok('Deleted.'); render(); } catch (e) { err(e.detail); }
    });
  }
});

/* ── Scanner connectors (pull) ──────────────────────────────────────────
   The import tab above receives a file someone downloaded. This one makes
   VEYRS go and fetch it. Both end in the same parser on the server, which is
   why there is no second "format" choice here: the driver declares it. */
async function renderScannerConnectors(body) {
  const [meta, rows] = await Promise.all([
    get('/integrations/scanner-drivers'),
    get('/integrations/scanners'),
  ]);
  const drivers = meta.drivers || [];
  const byDriver = Object.fromEntries(drivers.map(d => [d.driver, d]));

  headActions(body, `<button class="btn btn-primary" id="sc-add">Add scanner connector</button>`);
  body.innerHTML = `
    ${table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Driver', cell: r => esc((byDriver[r.driver] || {}).label || r.driver) },
      { label: 'Base URL', cell: r => `<span class="mono small">${esc(r.base_url || (byDriver[r.driver] || {}).default_base_url || '')}</span>` },
      { label: 'State', cell: r => (!r.is_enabled
          ? `<span class="pill st-neutral">Disabled</span>`
          : r.is_inert
            ? `<span class="pill st-running">Inert — no allowed scans</span>`
            : `<span class="pill st-succeeded">Enabled</span>`) },
      { label: 'Allowed scans', num: true, cell: r => fmtNum((r.allowed_scans || []).length) },
      { label: 'Inventory', cell: r => r.import_inventory
          ? `<span class="pill st-succeeded">Harvested</span>${r.inventory_from_plugin_output ? ' <span class="pill st-neutral">+ plugin text</span>' : ''}`
          : '<span class="pill st-neutral">Findings only</span>' },
      { label: 'Last sync', cell: r => r.last_sync_at ? fmtDate(r.last_sync_at) : '—' },
      { label: 'Last error', cell: r => r.last_error ? `<span class="pill st-failed">${esc(r.last_error.slice(0, 60))}</span>` : '' },
      { label: '', cell: r => `
          <button class="btn btn-sm" data-sc-test="${esc(r.id)}">Test</button>
          <button class="btn btn-sm" data-sc-scans="${esc(r.id)}">Scans</button>
          <button class="btn btn-sm btn-primary" data-sc-sync="${esc(r.id)}">Sync</button>
          <button class="btn btn-sm btn-danger" data-sc-del="${esc(r.id)}">Delete</button>` },
    ], rows, {
      emptyTitle: 'No scanner connectors',
      emptyHint: 'Add a Nessus, Tenable Vulnerability Management or Tenable Security Center console and VEYRS will pull its exports instead of waiting for an upload.',
    })}
    <p class="small muted mt-2">${esc(meta.notes || '')}</p>`;

  const addBtn = $('#sc-add');   // in the page head (headActions), not in `body`
  if (addBtn) addBtn.onclick = async () => {
    const r = await modal({
      title: 'Add scanner connector',
      body: `<div><label>Slug *</label><input name="slug" required placeholder="nessus-lab"></div>
        <div><label>Name *</label><input name="name" required placeholder="Nessus (lab)"></div>
        <div><label>Driver</label><select name="driver">${drivers.map(d => `<option value="${esc(d.driver)}">${esc(d.label)}</option>`).join('')}</select></div>
        <div><label>Base URL</label><input name="base_url" placeholder="https://nessus.example:8834 — leave blank for the cloud default"></div>
        <div><label>Access key <span class="muted small">(Nessus / Tenable VM)</span></label><input name="access_key" autocomplete="off"></div>
        <div><label>Secret key <span class="muted small">(Nessus / Tenable VM)</span></label><input name="secret_key" type="password" autocomplete="new-password"></div>
        <div><label>Username <span class="muted small">(Security Center)</span></label><input name="username" autocomplete="off"></div>
        <div><label>Password <span class="muted small">(Security Center)</span></label><input name="password" type="password" autocomplete="new-password"></div>
        <label class="inline mt-2"><input type="checkbox" name="verify_tls" checked> Verify the TLS certificate</label>
        <label class="inline"><input type="checkbox" name="import_inventory" checked> Harvest the host inventory from every export it pulls</label>
        <label class="inline"><input type="checkbox" name="inventory_from_plugin_output"> &nbsp;&nbsp;…including software read from plugin text output <span class="muted small">(inferred, not a CPE)</span></label>
        <p class="small muted">Inventory defaults <strong>on</strong> here and off for a hand upload: a connector exists to keep VEYRS fed from a scanner you own, and the software list is already sitting in the bytes it downloads. Plugin text output stays off — a CPE is the scanner naming a dictionary entry, a line of output is a guess, and a wrong guess creates a product that matches no CVE.</p>
        <p class="small muted">The connector is created <strong>disabled and inert</strong>: enable it, then choose which scans it may pull. Only the credentials your driver declares are sent — a Security Center password is never stored as an API key.</p>`,
      actions: [{ label: 'Add', run: r => {
        const fields = (byDriver[r.driver] || {}).credential_fields || [];
        const credentials = {};
        fields.forEach(f => { if (r[f]) credentials[f] = r[f]; });
        return post('/integrations/scanners', {
          slug: r.slug, name: r.name, driver: r.driver,
          base_url: r.base_url || '', verify_tls: r.verify_tls, credentials,
          import_inventory: r.import_inventory !== false,
          inventory_from_plugin_output: r.inventory_from_plugin_output === true,
        });
      } }],
    });
    if (!r) return;
    ok('Connector added — disabled and inert until you enable it.');
    render();
  };

  $$('[data-sc-test]', body).forEach(b => b.onclick = async () => {
    b.disabled = true;
    try {
      const r = await post('/integrations/scanners/' + b.dataset.scTest + '/test', {});
      ok(tr(r.inert ? 'Credentials work — {n} scan(s) visible. Connector is still inert: choose its scans.' : 'Credentials work — {n} scan(s) visible.', { n: r.scans_visible }));
      render();
    } catch (e) { err(e.detail); } finally { b.disabled = false; }
  });

  $$('[data-sc-scans]', body).forEach(b => b.onclick = async () => {
    const id = b.dataset.scScans;
    let remote;
    b.disabled = true;
    try { remote = await get('/integrations/scanners/' + id + '/scans'); }
    catch (e) { b.disabled = false; return err(e.detail); }
    b.disabled = false;
    const scans = remote.scans || [];
    if (!scans.length) return err('The remote console lists no scans for these credentials.');
    let allowed = [];
    const r = await modal({
      title: 'Scans this connector may pull',
      wide: true,
      body: `<p class="small muted">An unchecked scan is not merely hidden — the connector refuses to pull it. A connector with nothing checked is inert.</p>
        <div class="stack">${scans.map(s => `<label class="inline"><input type="checkbox" name="s_${esc(s.id)}"${s.allowed ? ' checked' : ''}> <strong>${esc(s.name)}</strong> <span class="muted small mono">#${esc(s.id)}${s.status ? ' · ' + esc(s.status) : ''}${s.finished_at ? ' · ' + esc(s.finished_at) : ''}</span></label>`).join('')}</div>`,
      actions: [{ label: 'Save', run: v => { allowed = scans.filter(s => v['s_' + s.id]).map(s => s.id);
        return patch('/integrations/scanners/' + id, { allowed_scans: allowed }); } }],
    });
    if (!r) return;
    ok(allowed.length ? `${allowed.length} scan(s) allowed.` : 'Connector is now inert.');
    render();
  });

  $$('[data-sc-sync]', body).forEach(b => b.onclick = async () => {
    const id = b.dataset.scSync;
    const r = await modal({
      title: 'Sync now',
      body: `<p class="small muted">Each allowed scan is pulled and ingested as its own import run, through the same parser an uploaded file uses.</p>
        <label class="inline"><input type="checkbox" name="dry_run" checked> Dry run — parse and report without persisting</label>
        <label class="inline"><input type="checkbox" name="force"> Re-import an export identical to the last one</label>`,
      actions: [{ label: 'Sync' }],
    });
    if (!r) return;
    b.disabled = true;
    try {
      const out = await post('/integrations/scanners/' + id + '/sync', { dry_run: r.dry_run, force: r.force });
      const results = out.results || [];
      const done = results.filter(x => x.status === 'imported').length;
      const failed = results.filter(x => x.status === 'failed');
      await modal({
        title: out.dry_run ? 'Sync preview — nothing written' : 'Sync finished',
        wide: true,
        body: `<pre class="mono small pre-wrap m-0">${esc(JSON.stringify(results, null, 2))}</pre>`,
        actions: [{ label: 'Close' }],
      });
      if (failed.length) err(`${failed.length} scan(s) failed.`); else ok(`${done} scan(s) imported.`);
      render();
    } catch (e) { err(e.detail); } finally { b.disabled = false; }
  });

  $$('[data-sc-del]', body).forEach(b => b.onclick = async () => {
    try { await del('/integrations/scanners/' + b.dataset.scDel); ok('Deleted.'); render(); }
    catch (e) { err(e.detail); }
  });
}

/* ── Documents ──────────────────────────────────────────────────────── */
/* ── Documents & Advisories ─────────────────────────────────────────────
   Renamed in the nav from plain "Documents", which sat next to "Knowledge
   Base" and read as "files somebody uploaded". This is where a vendor
   advisory, a pentest report or a customer security questionnaire goes, and
   the name has to say so or nobody puts one here.

   Everything on the form beyond the file is metadata a PERSON owns: the
   extractor fills `cve_ids` from the text, and no amount of parsing tells you
   which team should read this or which vendor published it. */
const DOC_CLASSES = ['advisory', 'pentest_report', 'scan_report', 'policy',
                     'questionnaire', 'contract', 'other'];

route('documents', listView({
  title: 'Documents & Advisories',
  blurb: 'Drop a vendor advisory in and VEYRS extracts CVEs, products, versions and remediation, then correlates them against your inventory. Give it a title, an owning team and a vendor so somebody can find it again. XML parsing is hardened against XXE.',
  endpoint: '/documents',
  actions: () => `${can('finding:write') ? '<a class="btn" href="#/advisories/new">Add advisory</a> ' : ''}<button class="btn btn-primary" data-act="uploadDoc">Upload document</button>`,
  emptyHint: 'Accepted: PDF, DOCX, TXT, HTML, CSV, JSON, XML.',
  filters: [
    { name: 'q', label: 'Title or filename' },
    { name: 'doc_class', label: 'Kind', options: DOC_CLASSES },
    { name: 'status', label: 'Status', options: ['pending', 'processed', 'failed', 'unsupported_format'] },
    { name: 'team_id', label: 'Team', options: () => teamOptions() },
    { name: 'cve_id', label: 'Mentions CVE' },
  ],
  cols: [
    { label: 'Title', cell: r => `<strong>${esc(r.title || r.filename)}</strong>${
        r.title && r.title !== r.filename ? `<div class="small muted mono">${esc(r.filename)}</div>` : ''}` },
    { label: 'Kind', cell: r => esc(titleCase(r.doc_class || '—')) },
    { label: 'Vendor', cell: r => esc(r.vendor_name || '—') },
    { label: 'Team', cell: r => r.team_name ? esc(r.team_name) : '<span class="muted small">unassigned</span>' },
    { label: 'Status', cell: r => statePill(r.status) },
    // Extracted and hand-attached are counted separately: they answer different
    // questions ("what does this text say" vs "what did somebody decide it
    // relates to") and one merged number hides both.
    { label: 'CVEs', cell: r => {
        const auto = (r.cve_ids || []).length, manual = (r.manual_cve_ids || []).length;
        if (!auto && !manual) return '<span class="muted small">none</span>';
        return `${fmtNum(auto)} found${manual ? ` <span class="pill st-neutral">+${fmtNum(manual)} linked</span>` : ''}`;
      } },
    { label: 'Uploaded', cell: r => fmtDate(r.created_at) },
  ],
  detail: async (view, parts) => {
    const d = await get('/documents/' + parts[0]);
    const editable = can('document:write');
    const cveChips = (ids, cls) => (ids || []).map(c =>
      `<a href="#/intel/cve/${esc(c)}" class="pill ${cls} mono">${esc(c)}</a>`).join(' ');
    view.innerHTML = `<div class="page-head"><div><h1 data-no-i18n>${esc(d.title || d.filename)}</h1>
      <p>${statePill(d.status)} <span class="muted small mono">${esc(d.filename)} · ${esc(d.content_type || '')}</span></p></div>
      <div class="page-actions">
        ${editable ? '<button class="btn btn-primary" id="edit">Edit details</button>' : ''}
        ${can('document:delete') ? '<button class="btn btn-danger" id="del">Delete</button>' : ''}</div></div>
      <div class="grid cols-2">
        <div class="card"><h2>Filing</h2>
          <dl class="kv">
            <dt>Kind</dt><dd>${esc(titleCase(d.doc_class || '—'))}</dd>
            <dt>Vendor</dt><dd>${esc(d.vendor_name || '—')}</dd>
            <dt>Owning team</dt><dd>${d.team_name ? esc(d.team_name) : '<span class="muted">unassigned</span>'}</dd>
            <dt>Classification</dt><dd>${esc(titleCase(d.data_classification || '—'))}</dd>
            <dt>Uploaded</dt><dd>${fmtDate(d.created_at)}</dd>
          </dl>
          <h3 class="mt-4">Notes</h3>
          <p>${d.notes ? esc(d.notes) : '<span class="muted">None. Why was this uploaded, and what was decided?</span>'}</p>
        </div>
        <div class="card"><h2>Vulnerabilities</h2>
          <h3>Found in the text</h3>
          <p>${cveChips(d.cve_ids, 'st-neutral') || '<span class="muted">The extractor found none.</span>'}</p>
          <h3 class="mt-3">Linked by a person</h3>
          <p>${cveChips(d.manual_cve_ids, 'pill-net') || '<span class="muted">None.</span>'}</p>
          ${(d.unknown_cves || []).length ? `<p class="small muted mt-3">
            Referenced but not in the VEYRS catalogue: <span class="mono">${esc((d.unknown_cves || []).join(', '))}</span>.
            A document may reference a vulnerability; it cannot create one.</p>` : ''}
        </div>
      </div>
      ${d.text_preview ? `<div class="card mt-4"><h2>Extracted text</h2>
        <pre class="mono small" style="white-space:pre-wrap;margin:0;max-height:340px;overflow:auto">${esc(d.text_preview)}</pre></div>` : ''}
      <div class="card mt-4"><h2>Extracted entities</h2>
        <pre class="mono small pre-wrap m-0">${esc(JSON.stringify(d.extracted || {}, null, 2))}</pre></div>`;

    const delBtn = $('#del');
    if (delBtn) delBtn.onclick = async () => {
      const c = await modal({ title: 'Delete document',
        body: `<p>Delete <strong>${esc(d.title || d.filename)}</strong>? Its extracted text and chunks go with it.</p>`,
        actions: [{ label: 'Delete', cls: 'btn-danger' }] });
      if (!c) return;
      try { await del('/documents/' + parts[0]); ok('Deleted.'); location.hash = '#/documents'; }
      catch (e) { err(e.detail); }
    };

    const editBtn = $('#edit');
    if (editBtn) editBtn.onclick = async () => {
      const teams_ = await teamOptions();
      const r = await modal({
        title: 'Edit document details',
        wide: true,
        body: `<div><label>Title</label><input name="title" value="${esc(d.title || '')}" placeholder="${esc(d.filename)}"></div>
          <p class="field-help">The filename is kept as evidence — it is what the content hash was taken over — so a title never overwrites it.</p>
          <div><label>Kind</label><select name="doc_class"><option value="">—</option>
            ${DOC_CLASSES.map(k => `<option value="${k}"${d.doc_class === k ? ' selected' : ''}>${titleCase(k)}</option>`).join('')}</select></div>
          <div><label>Owning team</label><select name="team_id"><option value="">Unassigned</option>
            ${teams_.map(t => `<option value="${esc(t.value)}"${String(d.team_id) === String(t.value) ? ' selected' : ''}>${esc(t.label)}</option>`).join('')}</select></div>
          <div><label>Vendor</label><input name="vendor" value="${esc(d.vendor_name || '')}" placeholder="Type a name, e.g. Fortinet"></div>
          <p class="field-help">Matched against the same vendor dictionary the CPE catalogue uses, so
            “every Fortinet advisory” and “every Fortinet product you run” answer from one identifier.
            Leave empty to clear it.</p>
          <div><label>Linked CVEs</label><input name="manual_cve_ids" class="mono"
            value="${esc((d.manual_cve_ids || []).join(', '))}" placeholder="CVE-2024-21762, CVE-2024-3400"></div>
          <p class="field-help">Comma-separated. These are yours: re-extraction never touches them.
            An identifier that is not in the CVE catalogue is rejected rather than stored.</p>
          <div><label>Notes</label><textarea name="notes" rows="4">${esc(d.notes || '')}</textarea></div>`,
        actions: [{ label: 'Save', keepOpen: true, run: async (form) => {
          const body = { title: form.title.trim() || null, notes: form.notes.trim() || null,
                         doc_class: form.doc_class || null,
                         manual_cve_ids: form.manual_cve_ids.split(',').map(v => v.trim().toUpperCase()).filter(Boolean) };
          const clear = [];
          if (form.team_id) body.team_id = form.team_id; else clear.push('team_id');
          // The vendor is typed by name, so it has to be resolved to an id
          // before it can be stored. An unmatched name is REFUSED here rather
          // than silently dropped: a form that accepts "Fortnet" and saves
          // nothing looks exactly like one that saved it.
          if (form.vendor.trim()) {
            const hit = pageOf(await get('/intel/vendors' + qs({ q: form.vendor.trim(), size: 10 }))).items
              .find(v => (v.name || '').toLowerCase() === form.vendor.trim().toLowerCase());
            if (!hit) throw new Error(`No vendor called “${form.vendor.trim()}” in the dictionary.`);
            body.vendor_id = hit.id;
          } else clear.push('vendor_id');
          if (clear.length) body.clear = clear;
          await patch('/documents/' + parts[0], body);
          ok('Saved.'); render(); return true;
        } }],
      });
      return r;
    };
  },
}));

/* ── Vendor advisories (0.63.0, owner request: "add by hand or copy from an e-mail") ──
   Paste a PSIRT e-mail, the text of a PDF or a web page -- or type it -- and
   VEYRS reads it into this form (POST /advisories/parse: fixed rules, no AI
   model, because the text may be under TLP). "Check the inventory" shows which
   assets the version ranges hit (POST /advisories/preview); Create records the
   advisory and raises one finding per affected asset (POST /advisories). */
const ADV_TLP = ["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"];
const ADV_RANGE_KEYS = ["product", "affected_from", "affected_to", "fixed_below", "exact", "fixed_in", "solution"];

function advTlpPill(t) {
  if (!t) return "";
  return `<span class="pill ${/AMBER|RED/.test(t) ? "st-warn" : "st-neutral"} mono" data-no-i18n>TLP:${esc(t)}</span>`;
}

function advRowHtml(r = {}) {
  const cell = (k, label, mono) =>
    `<td><input data-k="${k}" class="${mono ? "mono" : ""}" value="${esc(r[k] || "")}" aria-label="${label}"></td>`;
  return `<tr>${cell("product", "Product")}${cell("affected_from", "Affected from (inclusive)", true)}
    ${cell("affected_to", "Affected through (inclusive)", true)}${cell("fixed_below", "Affected below (exclusive)", true)}
    ${cell("exact", "Exactly this version", true)}
    <td><input type="checkbox" data-k="all_versions"${r.all_versions ? " checked" : ""} aria-label="Every version"></td>
    ${cell("fixed_in", "Fixed in", true)}${cell("solution", "Solution")}
    <td><button type="button" class="btn btn-sm" data-adv-del>Remove</button></td></tr>`;
}

function advCheckCard(r, title) {
  const c = r.counts || {};
  const verdict = { affected: ["Affected", "st-failed"], unknown_version: ["Version unknown", "st-warn"],
                    not_affected: ["Not affected", "st-ok"] };
  const cols = [
    { label: "Asset", cell: a => `<a href="#/assets/${esc(a.asset_id)}">${esc(a.asset_name)}</a>` },
    { label: "Seen as", cell: a => `${esc(a.seen_as || "")}<div class="small muted">${esc(a.matched_on)}</div>` },
    { label: "Version", cell: a => a.installed_version ? `<span class="mono">${esc(a.installed_version)}</span>` : "<span class=\"muted\">unknown</span>" },
    { label: "Verdict", cell: a => `<span class="pill ${verdict[a.state][1]}">${verdict[a.state][0]}</span>` },
    { label: "Range", cell: a => esc(a.range || "—") },
    { label: "Fixed in", cell: a => a.fixed_in ? `<span class="mono">${esc(a.fixed_in)}</span>` : "—" },
  ];
  return `<div class="card"><h2>${esc(title)}</h2>
    <p>${fmtNum(c.affected || 0)} affected · ${fmtNum(c.unknown_version || 0)} to review (version unknown) · ${fmtNum(c.not_affected || 0)} not affected</p>
    ${(r.assets || []).length ? table(cols, r.assets, { caption: "Assets running the product" })
      : "<p class=\"muted\">No asset in the inventory runs a product the advisory names. Compare the product name with the operating system or the installed software of the asset.</p>"}
    ${c.unknown_version ? "<p class=\"field-help\">An asset whose version VEYRS does not know gets no finding. Record its version in Inventory, then check again.</p>" : ""}
  </div>`;
}

async function advisoryForm(view) {
  view.innerHTML = `<div class="page-head"><div><h1>Add advisory</h1>
      <p>Paste a vendor advisory (a PSIRT e-mail, the text of a PDF, a web page) or fill the form by hand. Nothing is written until you press Create.</p></div></div>
    <div class="card"><h2>Paste the advisory</h2>
      <textarea id="adv-text" rows="10" class="mono small" placeholder="Paste the whole e-mail here"></textarea>
      <p class="field-help">Read by VEYRS itself with fixed rules, not by an AI model: text under TLP stays in this installation.</p>
      <div class="row mt-2"><button type="button" class="btn" id="adv-parse">Read the text</button>
        <label class="inline"><input type="checkbox" id="adv-keep" checked> Keep the pasted text with the advisory</label></div>
      <div id="adv-notes"></div>
    </div>
    <form id="adv-form" class="card mt-4" novalidate><h2>Advisory</h2>
      <div class="grid cols-2">
        <div><label>Title</label><input name="title" maxlength="500"></div>
        <div><label>Vendor reference</label><input name="reference" class="mono" maxlength="120" placeholder="e.g. FG-IR-26-281"></div>
        <div><label>Vendor</label><input name="vendor" maxlength="200"></div>
        <div><label>Product</label><input name="product" maxlength="300"></div>
        <div><label>CVEs</label><input name="cve_ids" class="mono" placeholder="CVE-2026-12345, CVE-2026-12346"></div>
        <div><label>CWEs</label><input name="cwe_ids" class="mono" placeholder="CWE-787"></div>
        <div><label>Severity</label><select name="severity"><option value="">From the CVSS vector</option>
          ${["critical", "high", "medium", "low", "info"].map(s => `<option value="${s}">${titleCase(s)}</option>`).join("")}</select></div>
        <div><label>TLP</label><select name="tlp"><option value="">None</option>
          ${ADV_TLP.map(t => `<option value="${t}">${t}</option>`).join("")}</select></div>
        <div><label>Known exploited</label><select name="known_exploited"><option value="">Unknown</option>
          <option value="true">Yes</option><option value="false">No</option></select></div>
      </div>
      <div><label>CVSS vector</label><input name="cvss_vector" class="mono" maxlength="400" placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H">
        <p class="field-help" id="adv-cvss">VEYRS ranks on the base score. A vector with temporal metrics (E, RL, RC) is kept as published; its base part goes to the vulnerability.</p></div>
      <div><label>Summary</label><textarea name="summary" rows="5"></textarea></div>
      <div><label>Solution</label><textarea name="solution" rows="3"></textarea></div>
      <h3 class="mt-4">Affected versions</h3>
      <p class="field-help">One row per affected branch. From and Through are inclusive; Below is the first version that is NOT affected. An asset counts as affected only when VEYRS knows its version and it falls inside a row.</p>
      <div class="table-wrap"><table data-no-sort><thead><tr><th>Product</th><th>From</th><th>Through</th><th>Below</th>
        <th>Exactly</th><th>Every version</th><th>Fixed in</th><th>Solution</th><th></th></tr></thead>
        <tbody id="adv-rows"></tbody></table></div>
      <div class="row mt-2"><button type="button" class="btn btn-sm" id="adv-add">Add a row</button></div>
      <div class="row mt-4"><button type="button" class="btn" id="adv-check">Check the inventory</button>
        ${can("finding:write") ? "<button type=\"submit\" class=\"btn btn-primary\">Create advisory and findings</button>" : ""}</div>
    </form>
    <div id="adv-result" class="mt-4"></div>`;

  const form = $("#adv-form", view);
  const rowsEl = $("#adv-rows", view);
  const addRow = r => rowsEl.insertAdjacentHTML("beforeend", advRowHtml(r));
  rowsEl.addEventListener("click", e => { const b = e.target.closest("[data-adv-del]"); if (b) b.closest("tr").remove(); });
  $("#adv-add", view).onclick = () => addRow({ product: form.elements.product.value });
  addRow({});
  const list = s => (s || "").split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
  const showCvss = c => {
    if (!c) return;
    $("#adv-cvss", view).textContent = `Base score ${c.base_score} (${c.base_vector})`
      + (c.published_score != null && c.published_score !== c.base_score ? `; the advisory shows ${c.published_score}` : "");
  };
  const fill = d => {
    ["title", "reference", "vendor", "product", "cvss_vector", "summary", "solution", "severity", "tlp"]
      .forEach(k => { form.elements[k].value = d[k] || ""; });
    form.elements.cve_ids.value = (d.cve_ids || []).join(", ");
    form.elements.cwe_ids.value = (d.cwe_ids || []).join(", ");
    form.elements.known_exploited.value = d.known_exploited == null ? "" : String(d.known_exploited);
    rowsEl.innerHTML = "";
    ((d.affected || []).length ? d.affected : [{}]).forEach(addRow);
  };
  const collect = () => {
    const f = form.elements, val = k => (f[k].value || "").trim() || null;
    const known = f.known_exploited.value;
    return {
      title: (f.title.value || "").trim(), reference: val("reference"), vendor: val("vendor"),
      product: val("product"), cve_ids: list(f.cve_ids.value), cwe_ids: list(f.cwe_ids.value),
      severity: val("severity"), cvss_vector: val("cvss_vector"), tlp: val("tlp"),
      known_exploited: known === "" ? null : known === "true",
      summary: val("summary"), solution: val("solution"),
      affected: [...rowsEl.querySelectorAll("tr")].map(tr => {
        const row = {};
        ADV_RANGE_KEYS.forEach(k => { row[k] = (tr.querySelector(`[data-k="${k}"]`).value || "").trim() || null; });
        row.all_versions = tr.querySelector("[data-k=\"all_versions\"]").checked;
        return row;
      }).filter(r => r.all_versions || ADV_RANGE_KEYS.some(k => k !== "product" && r[k])),
    };
  };

  $("#adv-parse", view).onclick = async () => {
    const text = $("#adv-text", view).value;
    if (!text.trim()) { err("Paste the advisory first."); return; }
    try {
      const r = await post("/advisories/parse", { text });
      fill(r.draft);
      showCvss(r.cvss);
      $("#adv-notes", view).innerHTML = (r.notes || []).length
        ? `<div class="card mt-3"><h3>Check before you create</h3><ul>${r.notes.map(n => `<li>${esc(n)}</li>`).join("")}</ul></div>` : "";
      ok("Read. Check every field before you create the advisory.");
    } catch (e) { err(e.detail); }
  };
  $("#adv-check", view).onclick = async () => {
    try {
      const r = await post("/advisories/preview", collect());
      showCvss(r.cvss);
      $("#adv-result", view).innerHTML = advCheckCard(r, "Inventory check (nothing written)");
    } catch (e) { err(e.detail); }
  };
  form.onsubmit = async e => {
    e.preventDefault();
    const body = collect();
    if (!body.title) { err("Give the advisory a title."); return; }
    const text = $("#adv-text", view).value;
    if ($("#adv-keep", view).checked && text.trim()) body.source_text = text;
    try {
      const r = await post("/advisories", body);
      ok(`Advisory recorded: ${r.findings.created} new findings, ${r.findings.updated} updated.`);
      location.hash = "#/advisories/" + r.id;
    } catch (e) { err(e.detail); }
  };
}

async function advisoryDetail(view, id) {
  const d = await get("/advisories/" + id);
  const kv = (k, v) => `<dt>${k}</dt><dd>${v}</dd>`;
  const rows = (d.affected || []).map(r => `<tr><td>${esc(r.product)}</td><td class="mono">${esc(
      r.all_versions ? "every version" : r.exact ? r.exact
      : [r.affected_from && "from " + r.affected_from, r.affected_to && "through " + r.affected_to,
         r.fixed_below && "below " + r.fixed_below].filter(Boolean).join(" "))}</td>
      <td class="mono">${esc(r.fixed_in || "—")}</td><td>${esc(r.solution || "—")}</td></tr>`).join("");
  const pending = (d.vulnerabilities || []).some(v => v.pending_cve);
  view.innerHTML = `<div class="page-head"><div><h1 data-no-i18n>${esc(d.title)}</h1>
      <p><span class="mono" data-no-i18n>${esc(d.reference || "")}</span> ${advTlpPill(d.tlp)} ${sevPill(d.severity)}</p></div>
      <div class="page-actions">${can("finding:write") ? "<button class=\"btn btn-primary\" id=\"adv-recheck\">Check the inventory again</button>" : ""}</div></div>
    <div class="grid cols-2">
      <div class="card"><h2>Advisory</h2><dl class="kv">
        ${kv("Vendor", esc(d.vendor || "—"))}${kv("Product", esc(d.product || "—"))}
        ${kv("CVEs", (d.cve_ids || []).map(c => `<span class="mono">${esc(c)}</span>`).join(", ") || "none")}
        ${kv("CWEs", esc((d.cwe_ids || []).join(", ") || "—"))}
        ${kv("CVSS base", d.cvss_base_score != null ? `${d.cvss_base_score} <span class="small muted mono">${esc(d.cvss_vector || "")}</span>` : "—")}
        ${kv("Known exploited", d.known_exploited == null ? "unknown" : d.known_exploited ? "yes" : "no")}
        ${kv("Recorded", `${fmtDate(d.created_at)} · ${esc(d.created_by_label || "")}`)}
        ${kv("Last inventory check", d.last_checked_at ? fmtDate(d.last_checked_at) : "never")}
      </dl></div>
      <div class="card"><h2>Findings</h2>
        <p>${fmtNum(d.findings.open)} open of ${fmtNum(d.findings.total)}.
          Last check: ${fmtNum(d.last_check.affected || 0)} affected, ${fmtNum(d.last_check.unknown_version || 0)} with an unknown version, ${fmtNum(d.last_check.not_affected || 0)} not affected.</p>
        <ul>${(d.vulnerabilities || []).map(v => `<li><a href="#/vulnerabilities/${esc(v.id)}">${esc(v.title)}</a></li>`).join("")}</ul>
        ${pending ? "<p class=\"field-help\">The CVE is not in the VEYRS CVE database yet. When the NVD feed brings it, the nightly maintenance moves these findings onto it, with its NVD score, EPSS and KEV.</p>" : ""}
      </div>
    </div>
    <div class="card mt-4"><h2>Affected versions</h2>
      <div class="table-wrap"><table data-no-sort><thead><tr><th>Product</th><th>Affected</th><th>Fixed in</th><th>Solution</th></tr></thead>
      <tbody>${rows || "<tr><td colspan=\"4\" class=\"muted\">None recorded.</td></tr>"}</tbody></table></div></div>
    ${d.summary ? `<div class="card mt-4"><h2>Summary</h2><p class="pre-wrap" data-no-i18n>${esc(d.summary)}</p></div>` : ""}
    ${d.solution ? `<div class="card mt-4"><h2>Solution</h2><p class="pre-wrap" data-no-i18n>${esc(d.solution)}</p></div>` : ""}
    ${d.source_text ? `<details class="card mt-4"><summary>Pasted text</summary>
      <pre class="mono small pre-wrap m-0" data-no-i18n>${esc(d.source_text)}</pre></details>` : ""}
    <div id="adv-result" class="mt-4"></div>`;
  const again = $("#adv-recheck", view);
  if (again) again.onclick = async () => {
    try {
      const r = await post(`/advisories/${id}/recheck`, {});
      ok(`Checked: ${r.findings.created} new, ${r.findings.updated} updated, ${r.findings.closed} closed.`);
      $("#adv-result", view).innerHTML = advCheckCard(r, "Inventory check");
    } catch (e) { err(e.detail); }
  };
}

route("advisories", listView({
  title: "Vendor advisories",
  blurb: "Advisories entered by hand or pasted from a vendor e-mail. Each one carries its own affected versions, so VEYRS finds the affected assets even before NVD publishes the CVE; when it does, the findings move onto the CVE.",
  endpoint: "/advisories",
  actions: () => can("finding:write") ? "<a class=\"btn btn-primary\" href=\"#/advisories/new\">Add advisory</a>" : "",
  emptyHint: "No advisory yet. Add one by pasting the vendor e-mail.",
  filters: [{ name: "q", label: "Title, reference or CVE" }],
  cols: [
    { label: "Advisory", cell: r => `<strong>${esc(r.title)}</strong><div class="small muted mono">${esc(r.reference || "")}</div>` },
    { label: "CVE", cell: r => (r.cve_ids || []).map(c => `<span class="mono">${esc(c)}</span>`).join(", ") || "<span class=\"muted small\">none</span>" },
    { label: "Severity", cell: r => sevPill(r.severity) },
    { label: "TLP", cell: r => advTlpPill(r.tlp) || "—" },
    { label: "Affected", num: true, cell: r => fmtNum((r.last_check || {}).affected || 0) },
    { label: "Recorded", cell: r => fmtDate(r.created_at) },
  ],
  detail: (view, parts) => parts[0] === "new" ? advisoryForm(view) : advisoryDetail(view, parts[0]),
}));

window.uploadDoc = async function () {
  const teams_ = await teamOptions();
  const r = await modal({
    title: 'Upload document',
    body: `<div><label>File *</label><input type="file" name="__file" id="doc-file" required></div>
           <div><label>Title</label><input name="title" placeholder="Defaults to the filename"></div>
           <div><label>Owning team</label><select name="team_id"><option value="">Unassigned</option>
             ${teams_.map(t => `<option value="${esc(t.value)}">${esc(t.label)}</option>`).join('')}</select></div>
           <div><label>Notes</label><textarea name="notes" rows="3" placeholder="Why this was uploaded, and what was decided."></textarea></div>
           <p class="small muted">The document is parsed server-side. Untrusted content is wrapped before it ever reaches a model, and XML entity declarations are rejected outright.</p>`,
    actions: [{ label: 'Upload', run: async (r, back) => {
      // Read from the dialog itself, while it is still open: once it closes
      // the file input is gone from the document.
      const input = $('#doc-file', back);
      const file = input && input.files[0];
      if (!file) throw new Error('No file selected.');
      const fd = new FormData();
      fd.append('file', file);
      // The metadata rides in the QUERY STRING, not in the multipart body. The
      // route declares these as `Query(...)` parameters, so a `fd.append('title')`
      // is read by nobody and thrown away in silence — which is exactly what the
      // previous version of this function did, and why every document here is
      // called by its filename.
      await post('/documents' + qs({
        title: r.title || undefined,
        notes: r.notes || undefined,
        team_id: r.team_id || undefined,
      }), fd);
    } }],
  });
  if (!r) return;
  ok('Uploaded — extraction ran.');
  render();
};

/* ── Knowledge base ─────────────────────────────────────────────────── */
route('knowledge', listView({
  title: 'Knowledge Base',
  blurb: 'Versioned runbooks, remediation guides and internal procedures. Every edit keeps the previous revision.',
  endpoint: '/knowledge',
  actions: `<button class="btn btn-primary" data-act="newArticle">New article</button>`,
  filters: [{ name: 'q', label: 'Search' }],
  cols: [
    { label: 'Title', cell: r => esc(r.title) },
    { label: 'Tags', cell: r => (r.tags || []).map(t => `<span class="pill st-neutral">${esc(t)}</span>`).join(' ') },
    { label: 'Version', num: true, cell: r => fmtNum(r.version) },
    { label: 'Updated', cell: r => fmtDate(r.updated_at) },
  ],
  detail: async (view, parts) => {
    const a = await get('/knowledge/' + parts[0]);
    const [pubState, pubs] = await Promise.all([
      get('/knowledge-publishing').catch(() => ({ ready: false, connectors: [] })),
      get(`/knowledge/${parts[0]}/publications`).catch(() => []),
    ]);
    const live = (pubs || []).filter(p => p.is_active);
    view.innerHTML = `<div class="page-head"><div><h1 data-no-i18n>${esc(a.title)}</h1>
      <p class="muted small">Version ${fmtNum(a.version)} · updated ${fmtDate(a.updated_at)}</p></div>
      <div class="page-actions"><button class="btn" id="edit">Edit</button>
      ${pubState.ready && can('knowledge:write') ? `<button class="btn btn-primary" id="publish">${live.length ? 'Re-publish' : 'Publish to Confluence'}</button>` : ''}</div></div>
      ${live.length ? `<div class="card mb-3">
        <h2 class="mt-0">Published</h2>
        ${table([
          { label: 'Page', cell: p => p.url
              ? `<a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">${esc(p.title || p.page_id)}</a>`
              : `<span class="mono">${esc(p.page_id)}</span>` },
          { label: 'Space', cell: p => `<span class="mono">${esc(p.space_key || '—')}</span>` },
          /* The wiki's own version, not ours. They diverge the moment somebody
             edits the page in Confluence, and seeing that they have diverged is
             the point of printing it. */
          { label: 'Wiki version', cell: p => `<span class="small muted">${esc(p.remote_version || '—')}</span>` },
          { label: 'Last published', cell: p => `<span class="small">${fmtDate(p.published_at) || '—'}</span>`
              + (p.last_error ? `<div class="small form-error">${esc(p.last_error)}</div>` : '') },
        ], live)}
        <p class="small muted mt-2">One way. VEYRS is the system of record — edits made
          on the wiki page are not read back, and re-publishing overwrites them.</p></div>` : ''}
      <div class="card"><pre style="white-space:pre-wrap;margin:0;font-family:inherit">${esc(a.body || a.content || '')}</pre></div>`;
    const pub = $('#publish');
    if (pub) pub.onclick = async () => {
      pub.disabled = true;
      try {
        const p = await post(`/knowledge/${parts[0]}/publish`, {});
        ok(`Published to ${p.space_key || tr('the wiki')} (${p.remote_version || tr('page updated')}).`);
        render();
      } catch (e) { err(e.detail); pub.disabled = false; }
    };
    $('#edit').onclick = async () => {
      const r = await modal({ title: 'Edit article', wide: true, body: `<div><label>Title</label><input name="title" value="${esc(a.title)}"></div><div><label>Body</label><textarea name="body" style="min-height:280px">${esc(a.body || a.content || '')}</textarea></div>`,
        actions: [{ label: 'Save', run: v => patch('/knowledge/' + parts[0], { title: v.title, body: v.body }) }] });
      if (!r) return;
      ok('Saved as a new revision.'); render();
    };
  },
}));

window.newArticle = async function () {
  let a;
  const r = await modal({ title: 'New article', wide: true, body: `<div><label>Title *</label><input name="title" required></div><div><label>Body</label><textarea name="body" style="min-height:240px"></textarea></div><div><label>Tags (comma separated)</label><input name="tags"></div>`,
    actions: [{ label: 'Create', run: async v => {
      a = await post('/knowledge', { title: v.title, body: v.body, tags: (v.tags || '').split(',').map(s => s.trim()).filter(Boolean) });
    } }] });
  if (!r) return;
  ok('Article created.'); location.hash = '#/knowledge/' + a.id;
};

/* ── AI assistant ───────────────────────────────────────────────────── */
const AICONFIG_TABS = ['providers', 'policy', 'audit'];
route('ai', async (view, _p, params) => {
  // 0.43.0: providers, policy and the AI audit moved to Configure.
  if (AICONFIG_TABS.includes(params.get('tab'))) {
    location.replace(location.pathname + location.search + '#/aiconfig?tab=' + params.get('tab'));
    return;
  }
  const tab = params.get('tab') === 'search' ? 'search' : 'ask';
  const caps = await get('/ai/capabilities').catch(() => ({}));
  view.innerHTML = `
    <div class="page-head"><div><h1>AI Assistant</h1>
      <p><strong>Ask</strong> answers a question in writing; <strong>Natural-language search</strong> turns a question into a
      filtered list of records. Either way the model sees only what your role may read, and it never runs anything it wrote.
      Which models are used and what data may reach them is set under
      <a href="#/aiconfig">Settings → AI providers &amp; policy</a>.</p></div></div>
    <div class="tabs">${[['ask', 'Ask'], ['search', 'Natural-language search']]
      .map(([k, l]) => `<button data-t="${k}" class="${tab === k ? 'active' : ''}">${l}</button>`).join('')}</div>
    <div id="ai-body"><div class="loading">Loading…</div></div>`;
  view.querySelector('.tabs').onclick = e => { if (e.target.dataset.t) location.hash = '#/ai?tab=' + e.target.dataset.t; };
  const body = $('#ai-body');

  if (tab === 'ask') {
    body.innerHTML = `<div class="card">
      <div class="ai-log" id="log"><p class="muted small">Capabilities: ${(caps.capabilities || []).map(c => `<span class="pill pill-ai">${esc(c)}</span>`).join(' ') || 'none advertised'}</p></div>
      <form id="ask" class="row" style="margin-top:14px;flex-wrap:nowrap">
        <input name="q" placeholder="Which internet-facing assets carry a KEV vulnerability?" class="grow">
        <button class="btn btn-ai" type="submit">Ask</button></form>
      <p class="small muted mt-2">Prompt-injection guards, secret and PII detection, and the data-classification ceiling all apply before anything leaves this host.</p></div>`;
    $('#ask').onsubmit = async e => {
      e.preventDefault();
      const q = e.target.q.value.trim(); if (!q) return;
      e.target.q.value = '';
      const log = $('#log');
      log.insertAdjacentHTML('beforeend', `<div class="ai-msg you">${esc(q)}</div>`);
      const slot = document.createElement('div');
      slot.className = 'ai-msg veyrs'; slot.textContent = 'Thinking…';
      log.appendChild(slot); log.scrollTop = log.scrollHeight;
      try {
        const r = await post('/ai/ask', { question: q });
        slot.innerHTML = `<pre>${esc(r.answer || r.text || JSON.stringify(r, null, 2))}</pre>` +
          (r.provider ? `<p class="small muted" style="margin:8px 0 0">via ${esc(r.provider)}${r.model ? ' · ' + esc(r.model) : ''}</p>` : '');
      } catch (ex) { slot.innerHTML = `<span class="muted">${esc(ex.detail)}</span>`; }
      log.scrollTop = log.scrollHeight;
    };
  } else if (tab === 'search') {
    const g = await get('/ai/search/grammar').catch(() => ({}));
    const examples = [
      'critical findings on internet-facing assets with KEV',
      'open high findings older than 30 days',
      'vulnerabilities with EPSS above 0.5 on production assets',
    ];
    body.innerHTML = `<div class="card">
      <h2 class="mt-0">What natural-language search is</h2>
      <p class="small muted measure">Search your findings, assets and vulnerabilities by typing what you want the way you would
        ask a colleague, instead of setting filters by hand. VEYRS asks the model to translate the sentence into a
        <strong>structured filter</strong> (what to list, severity, KEV, EPSS, exposure, environment, age…) written in a fixed,
        closed grammar; it checks that filter, shows you below exactly how it understood the question, and runs it with
        <strong>your</strong> permissions. The model only proposes filter values: it never writes or runs a database query,
        so it cannot reach data your role cannot. Use <a href="#/ai?tab=ask">Ask</a> when you want a written answer
        instead of a list.</p>
      <div class="row mt-2" style="gap:6px;flex-wrap:wrap">${examples.map(x =>
        `<button type="button" class="btn btn-sm" data-example="${esc(x)}">${esc(x)}</button>`).join('')}</div>
      <form id="nls" class="row mt-3" style="flex-wrap:nowrap">
        <input name="q" placeholder="critical findings on internet-facing FortiWeb with EPSS above 0.5 and KEV" class="grow" aria-label="Question">
        <button class="btn btn-ai" type="submit">Search</button></form>
      <div id="nls-out" class="mt-4"></div>
      <details class="mt-4"><summary class="small muted">Closed grammar the model must produce</summary>
        <pre class="mono small pre-wrap">${esc(JSON.stringify(g, null, 2))}</pre></details></div>`;
    $$('[data-example]', body).forEach(b => { b.onclick = () => {
      const f = $('#nls'); f.q.value = b.dataset.example; f.requestSubmit();
    }; });
    $('#nls').onsubmit = async e => {
      e.preventDefault();
      const out = $('#nls-out'); out.innerHTML = '<div class="loading">Compiling query…</div>';
      try {
        const r = await post('/ai/search', { question: e.target.q.value });
        const items = r.results || r.items || [];
        if (r.understood === false) {
          out.innerHTML = `<p class="muted">${esc(r.error || 'Could not interpret the question.')}</p>` +
            (r.hint ? `<p class="small muted">${esc(r.hint)}</p>` : '');
          return;
        }
        out.innerHTML = `<p class="small muted">Compiled query: <span class="mono">${esc(JSON.stringify(r.query || r.structured || {}))}</span></p>` +
          table([
            { label: 'Type', cell: x => esc(x.type || x.entity || '—') },
            { label: 'Label', cell: x => esc(x.label || x.title || x.hostname || x.cve_id || '') },
            { label: 'Severity', cell: x => x.severity ? sevPill(x.severity) : '' },
            { label: 'Risk', num: true, cell: x => fmtScore(x.risk_score) },
          ], items, { emptyTitle: 'No matches', emptyHint: 'The query compiled but nothing in your tenant satisfies it.' });
      } catch (ex) { out.innerHTML = `<p class="muted">${esc(ex.detail)}</p>`; }
    };
  }
});

/* ── Configure → AI providers & policy (0.43.0) ──────────────────────────
   Which models the AI Assistant may use (providers), what data may reach them
   (policy) and the record of every call (audit). Moved out of the Assistant,
   which keeps Ask and Natural-language search. */
route('aiconfig', async (view, _p, params) => {
  const tab = AICONFIG_TABS.includes(params.get('tab')) ? params.get('tab') : 'providers';
  view.innerHTML = `
    <div class="page-head"><div><h1>AI providers &amp; policy</h1>
      <p>The models the <a href="#/ai">AI Assistant</a> may call, the rules every request passes before it is sent, and the
      audit of each call, allowed or refused.</p></div></div>
    <div class="tabs">${[['providers', 'Providers'], ['policy', 'Policy'], ['audit', 'AI audit']]
      .map(([k, l]) => `<button data-t="${k}" class="${tab === k ? 'active' : ''}">${l}</button>`).join('')}</div>
    <div id="aicfg-body"><div class="loading">Loading…</div></div>`;
  view.querySelector('.tabs').onclick = e => { if (e.target.dataset.t) location.hash = '#/aiconfig?tab=' + e.target.dataset.t; };
  const body = $('#aicfg-body');
  if (tab === 'policy') {
    const p = await get('/ai/policy');
    const levels = ['public', 'internal', 'confidential', 'restricted'];
    const lvl = (name, cur) => `<select name="${name}">${levels.map(c =>
      `<option value="${c}" ${cur === c ? 'selected' : ''}>${titleCase(c)}</option>`).join('')}</select>`;
    const chk = (name, on, label, help) => `<div class="mt-3"><label class="inline"><input type="checkbox" name="${name}" ${on ? 'checked' : ''}> ${label}</label>
      <p class="small muted mt-2">${help}</p></div>`;
    body.innerHTML = `<div class="card measure-wide"><h2 class="mt-0">What the AI policy is</h2>
      <p class="small muted">The rules this organization applies to <strong>every</strong> AI request, before anything is sent to a
        model. VEYRS labels the data in each request with a classification (<em>public</em> &lt; <em>internal</em> &lt;
        <em>confidential</em> &lt; <em>restricted</em>); the policy decides which kinds of model may be used, the most sensitive
        data each kind may receive, what is removed first, and how much can be asked. When no allowed model may take a request,
        VEYRS answers from its own data without a model (a plainer answer, never a refusal), and every decision lands in the
        AI audit.</p></div>
      <form id="pol" class="card mt-4 measure-wide">
        <h2 class="mt-0">Which models may be used</h2>
        ${chk('allow_local', p.allow_local !== false, 'Allow <strong>local</strong> providers',
          'Models that run inside your own network (for example Ollama on your servers). The data does not leave your infrastructure.')}
        <div class="mt-3"><label>Most sensitive data a local provider may receive</label>${lvl('max_local_classification', p.max_local_classification)}</div>
        ${chk('allow_external', p.allow_external, 'Allow <strong>external</strong> providers',
          'Cloud models such as OpenAI, Anthropic or Gemini. The request leaves your network. Off by default.')}
        <div class="mt-3"><label>Most sensitive data an external provider may receive</label>${lvl('max_external_classification', p.max_external_classification)}
          <p class="small muted mt-2">Anything classified above this is never sent outside: a local model or VEYRS itself answers instead.</p></div>
        <h2 class="mt-5">What is removed or stopped first</h2>
        ${chk('redact_secrets', p.redact_secrets !== false, 'Remove secrets', 'Passwords, keys and tokens found in the request are replaced before any model sees it.')}
        ${chk('redact_pii', p.redact_pii !== false, 'Remove personal data', 'E-mail addresses, phone numbers and similar personal data are replaced before any model sees it.')}
        ${chk('block_on_injection', p.block_on_injection !== false, 'Block prompt injection',
          'If imported content (a finding description, an advisory) tries to give the model instructions, the request is refused instead of sent.')}
        <h2 class="mt-5">How much can be asked</h2>
        <div class="mt-3"><label>Maximum prompt size (characters)</label>
          <input name="max_prompt_chars" type="number" min="500" max="200000" value="${esc(p.max_prompt_chars ?? 24000)}">
          <p class="small muted mt-2">A request larger than this is refused, not cut short.</p></div>
        <div class="mt-3"><label>AI calls per day for this organization</label>
          <input name="daily_call_limit" type="number" min="0" max="1000000" value="${esc(p.daily_call_limit ?? 2000)}">
          <p class="small muted mt-2">After this many calls in a day, further requests are refused until the next day. 0 = no limit.</p></div>
        <button class="btn btn-primary btn-block mt-4" type="submit">Save policy</button>
        <p class="small muted mt-3">An organization that never saved a policy gets the strictest defaults: local models only, no
          external provider, secrets and personal data removed. The guard fails closed, not open.</p>
      </form>`;
    $('#pol').onsubmit = async e => {
      e.preventDefault();
      const f = e.target;
      try {
        await put('/ai/policy', {
          allow_external: f.allow_external.checked, allow_local: f.allow_local.checked,
          max_external_classification: f.max_external_classification.value,
          max_local_classification: f.max_local_classification.value,
          redact_secrets: f.redact_secrets.checked, redact_pii: f.redact_pii.checked,
          block_on_injection: f.block_on_injection.checked,
          max_prompt_chars: Number(f.max_prompt_chars.value),
          daily_call_limit: Number(f.daily_call_limit.value),
        });
        ok('Policy saved.');
      } catch (ex) { err(ex.detail); }
    };
  } else if (tab === 'providers') {
    const rows = pageOf(await get('/ai/providers')).items;
    const AUTH_LABEL = { api_key: 'API key', session: 'Sign-in (user)', oauth2: 'OAuth 2.0 client' };
    headActions(body, `<button class="btn btn-primary" id="add">Add provider</button>`);
    body.innerHTML = table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Kind', cell: r => esc(titleCase(r.kind || r.provider)) },
      { label: 'Model', cell: r => `<span class="mono small">${esc(r.model || '')}</span>` },
      { label: 'Placement', cell: r => r.is_external ? '<span class="pill pill-net">External</span>' : '<span class="pill st-ok">Local</span>' },
      { label: 'Authentication', cell: r => esc(AUTH_LABEL[r.auth_mode || 'api_key'] || r.auth_mode) },
      { label: 'Enabled', cell: r => r.is_enabled === false ? 'No' : 'Yes' },
      { label: '', cell: r => (r.auth_mode && r.auth_mode !== 'api_key' ? `<button class="btn btn-sm" data-test="${esc(r.id)}">Test sign-in</button> ` : '') + `<button class="btn btn-sm btn-danger" data-del="${esc(r.id)}">Delete</button>` },
    ], rows, { emptyTitle: 'No AI providers configured', emptyHint: 'VEYRS falls back to a deterministic backend that answers without a model — degraded, but never wrong by hallucination.' });
    const add = $('#add');
    if (add) add.onclick = async () => {
      const pending = modal({
        title: 'Add AI provider',
        wide: true,
        body: `<div><label>Name *</label><input name="name" required placeholder="Local Ollama"></div>
          <div><label>Kind</label><select name="kind" id="aip-kind">${[['ollama', 'Ollama'], ['openai_compatible', 'OpenAI-compatible gateway'], ['openai', 'OpenAI'], ['anthropic', 'Anthropic'], ['gemini', 'Gemini']].map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join('')}</select></div>
          <div><label>Base URL</label><input name="base_url" placeholder="https://ai-gateway.example.com"></div>
          <div><label>Model *</label><input name="model" required placeholder="llama3.1:8b"></div>
          <div><label class="row"><input type="checkbox" name="is_external"> External endpoint (data leaves your network; the policy's external ceiling applies)</label></div>
          <div><label>Authentication</label><select name="auth_mode" id="aip-auth">
            <option value="api_key">API key</option>
            <option value="session">Sign in with a user (token renewed automatically)</option>
            <option value="oauth2">OAuth 2.0 client credentials (token renewed automatically)</option></select>
            <p class="small muted">Sign-in modes are available for OpenAI and OpenAI-compatible gateways.</p></div>
          <div data-auth="api_key"><label>API key</label><input name="api_key" type="password" autocomplete="off"></div>
          <div data-auth="session oauth2" hidden><label>Token URL *</label><input name="token_url" placeholder="https://ai-gateway.example.com/auth/token"></div>
          <div data-auth="session" hidden><label>User name *</label><input name="username" autocomplete="off"></div>
          <div data-auth="session" hidden><label>Password *</label><input name="auth_secret_session" type="password" autocomplete="new-password"></div>
          <div data-auth="session" hidden class="row">
            <div><label>User field</label><input name="username_field" placeholder="username"></div>
            <div><label>Password field</label><input name="password_field" placeholder="password"></div>
            <div><label>Body</label><select name="body_format"><option value="json">JSON</option><option value="form">Form</option></select></div></div>
          <div data-auth="oauth2" hidden><label>Client ID *</label><input name="client_id" autocomplete="off"></div>
          <div data-auth="oauth2" hidden><label>Client secret *</label><input name="auth_secret_oauth2" type="password" autocomplete="new-password"></div>
          <div data-auth="oauth2" hidden><label>Scope</label><input name="scope"></div>
          <div data-auth="session oauth2" hidden><label>Token field</label><input name="token_field" placeholder="Auto (access_token, token, id_token)"></div>
          <div data-auth="session oauth2" hidden><label>Session lifetime (minutes)</label><input name="lifetime_minutes" type="number" min="1" max="1440" placeholder="Auto">
            <p class="small muted">Leave empty if you do not know it: VEYRS reads it from the sign-in answer (<span class="mono">expires_in</span>, <span class="mono">expires_at</span>) or from the token itself, and renews before it expires. A value you type is a maximum; if the server says less, the server wins.</p></div>`,
        actions: [{ label: 'Add', run: r => addProvider(r) }],
      });
      const kindSel = $('#aip-kind'), authSel = $('#aip-auth');
      const sync = () => {
        const tokenKinds = ['openai', 'openai_compatible'].includes(kindSel.value);
        [...authSel.options].forEach(o => { o.disabled = o.value !== 'api_key' && !tokenKinds; });
        if (!tokenKinds) authSel.value = 'api_key';
        $$('[data-auth]').forEach(el => { el.hidden = !el.dataset.auth.split(' ').includes(authSel.value); });
      };
      if (kindSel && authSel) { kindSel.onchange = sync; authSel.onchange = sync; sync(); }
      const r = await pending;
      if (!r) return;
      ok('Provider added.'); render();
    };
    const addProvider = r => {
      const mode = r.auth_mode || 'api_key';
      const auth_config = {};
      if (mode !== 'api_key') {
        const keys = mode === 'session'
          ? ['token_url', 'username', 'username_field', 'password_field', 'body_format', 'token_field', 'lifetime_minutes']
          : ['token_url', 'client_id', 'scope', 'token_field', 'lifetime_minutes'];
        keys.forEach(k => {
          if (r[k] !== undefined && String(r[k]).trim() !== '') auth_config[k] = k === 'lifetime_minutes' ? Number(r[k]) : String(r[k]).trim();
        });
      }
      const slug = String(r.name || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'provider';
      return post('/ai/providers', {
        slug, name: r.name, kind: r.kind, base_url: r.base_url || null, model: r.model,
        is_external: !!r.is_external, auth_mode: mode, auth_config,
        api_key: mode === 'api_key' ? (r.api_key || null) : null,
        auth_secret: mode === 'session' ? (r.auth_secret_session || null) : mode === 'oauth2' ? (r.auth_secret_oauth2 || null) : null,
      });
    };
    $$('[data-test]', body).forEach(b => b.onclick = async () => {
      b.disabled = true;
      try {
        const t = await post('/ai/providers/' + b.dataset.test + '/test', {});
        if (t.ok) ok(`Signed in. Session lifetime: ${Math.round(t.lifetime_seconds / 6) / 10} min (from ${t.lifetime_source}); renewed after ${t.renews_after_seconds} s.`);
        else err('Sign-in failed: ' + (t.error || 'unknown error'));
      } catch (e) { err(e.detail); } finally { b.disabled = false; }
    });
    $$('[data-del]', body).forEach(b => b.onclick = async () => {
      try { await del('/ai/providers/' + b.dataset.del); ok('Deleted.'); render(); } catch (e) { err(e.detail); }
    });
  } else {
    const rows = pageOf(await get('/ai/audit?limit=50')).items;
    body.innerHTML = table([
      { label: 'When', cell: r => fmtDate(r.created_at) },
      { label: 'Actor', cell: r => esc(r.actor_label || '—') },
      { label: 'Capability', cell: r => `<span class="pill pill-ai">${esc(r.capability || r.action)}</span>` },
      { label: 'Provider', cell: r => esc(r.provider || '—') },
      { label: 'Verdict', cell: r => statePill(r.verdict || r.status) },
      { label: 'Reason', cell: r => esc((r.reason || '').slice(0, 120)) },
    ], rows, { emptyTitle: 'No AI calls recorded' }) + latestNote(rows, 50, { text: 'Showing the latest {n} AI calls.', note: 'Showing the latest {n} of {total} AI calls.' });
  }
});

/* Narrow (or restore) which teams a user's role grants cover.
 *
 * Deliberately blunt: a checkbox list and a warning, no live preview. The
 * decision is "which slice of the estate does this person answer for", and a
 * preview of today's counts would invite tuning the scope to make a number
 * look better. */
/* Edit a user (0.51.0, SI-0018). `PATCH /users/{id}` existed from the start;
   the console never offered it, so a typo in a name or address, a role, an
   account to switch off, could not be fixed without the API. Roles are sent
   only when they changed (a directory account's group-derived roles must not
   be re-written as manual ones), and the server keeps the account's team
   scope. Your own account: active and roles are locked, as the server
   refuses them too. */
/* 0.72.0: team memberships from the user's side, written through the same
   member routes as Teams → Edit. One or more addresses typed with commas,
   spaces or new lines. */
const splitMails = v => String(v || '').split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
const userTeamsHtml = (all, mine) => `<div class="mt-3"><h3 class="mt-0">${esc(tr('Teams'))}</h3>
  ${all.length ? `<div class="table-wrap"><table><thead><tr><th>${esc(tr('Team'))}</th><th>${esc(tr('Role'))}</th><th>${esc(tr('Extra emails'))}</th></tr></thead><tbody>
  ${all.map(t => { const m = mine.find(x => x.team_id === t.id); return `<tr data-ut="${esc(t.id)}">
    <td><label class="inline"><input type="checkbox" data-utin ${m ? 'checked' : ''}> ${esc(t.name)}</label></td>
    <td><label class="inline"><input type="checkbox" data-utlead ${m && m.role_in_team === 'lead' ? 'checked' : ''}> ${esc(tr('Responsible'))}</label></td>
    <td><input data-utmails value="${esc(((m && m.emails) || []).join(', '))}" placeholder="${esc(tr('extra addresses, optional'))}" aria-label="${esc(tr('Extra emails'))}"></td></tr>`; }).join('')}
  </tbody></table></div>
  <p class="small muted mt-0">${esc(tr('Membership decides who owns the team\'s work and gets its notifications; Scope… is a separate setting that limits what the person can see.'))}</p>`
  : `<p class="small muted">${esc(tr('No teams yet: import them under Import teams, or create one under Teams.'))}</p>`}</div>`;
async function saveUserTeams(dlg, uid, mine) {
  for (const row of $$('tr[data-ut]', dlg)) {
    const tid = row.dataset.ut;
    const was = mine.find(x => x.team_id === tid);
    const want = { role_in_team: $('[data-utlead]', row).checked ? 'lead' : 'member', emails: splitMails($('[data-utmails]', row).value) };
    // Responsible or extra addresses imply membership.
    const on = $('[data-utin]', row).checked || want.role_in_team === 'lead' || want.emails.length > 0;
    if (!on) { if (was) await del(`/teams/${tid}/members/${uid}`); continue; }
    if (!was) await post(`/teams/${tid}/members/${uid}`, {});
    if (!was || was.role_in_team !== want.role_in_team || (was.emails || []).join() !== want.emails.join()) {
      await patch(`/teams/${tid}/members/${uid}`, want);
    }
  }
  teamCache.list = null;
}

async function editUser(u) {
  if (!u) return;
  const mayTeams = can('team:write');
  const [roles, me, allTeams] = await Promise.all([
    get('/roles').then(pageOf).then(p => p.items || []).catch(() => []),
    get('/auth/me').catch(() => ({})),
    mayTeams ? get('/teams?limit=500').then(pageOf).then(p => p.items || []).catch(() => []) : [],
  ]);
  const self = me && me.id === u.id;
  const dir = !!u.ldap_dn;
  const local = !dir && u.password_state !== 'not_local';
  const had = new Set(u.roles || []);
  const lockRoles = self || dir;
  const r = await modal({
    title: `Edit ${u.full_name || u.email}`,
    body: `
      <div><label>Email *</label><input name="email" type="email" required value="${esc(u.email || '')}"></div>
      <div><label>Username</label><input name="username" spellcheck="false" autocapitalize="none" value="${esc(u.username || '')}">
        <p class="small muted mt-0">Optional. Empty = signs in with the e-mail address only.</p></div>
      <div><label>Full name *</label><input name="full_name" required minlength="2" value="${esc(u.full_name || '')}"></div>
      <div><label>Job title</label><input name="job_title" value="${esc(u.job_title || '')}"></div>
      <div class="mt-3"><h3 class="mt-0">Roles</h3>
        <div class="grid2">${roles.map(x => { const slug = x.slug || x.id; return `<label class="inline"><input type="checkbox" name="role:${esc(slug)}"${had.has(slug) ? ' checked' : ''}${lockRoles ? ' disabled' : ''}> ${esc(x.name)}</label>`; }).join('')}</div>
        <p class="small muted mt-0">${self ? 'Your own roles are changed by another administrator.'
          : dir ? 'This account signs in through the directory: its roles follow its directory groups.'
          : 'A user restricted to teams keeps that restriction (Scope…).'}</p></div>
      <div class="mt-3"><label class="inline"><input type="checkbox" name="is_active"${u.is_active !== false ? ' checked' : ''}${self ? ' disabled' : ''}> Active — may sign in</label>
        <p class="small muted mt-0">Switching it off ends this person's sessions now. Nothing they did is deleted.</p></div>
      ${mayTeams ? userTeamsHtml(allTeams, u.teams || []) : ''}
      <div><label class="inline"><input type="checkbox" name="mfa_required"${u.mfa_required ? ' checked' : ''}> Require two-factor sign-in for this account</label>
        <p class="small muted mt-0">${u.mfa_enabled ? 'Two-factor sign-in is already set up for this account.'
          : 'Without a second factor yet, the next sign-in opens only the two-factor set-up.'}</p></div>
      ${local ? `<div class="mt-3"><h3 class="mt-0">Set a new password</h3>
        <div><label>New password</label><input name="new_password" type="password" autocomplete="new-password">
          <p class="small muted mt-0">Leave it empty to keep the current one. The password policy applies, and this person is signed out everywhere.</p></div>
        <div><label class="inline"><input type="checkbox" name="new_password_change" checked> Ask for a new password at the next sign-in</label></div>
      </div>` : ''}`,
    actions: [{ label: 'Save', run: async (f, dlg) => {
      const body = {};
      const email = String(f.email || '').trim().toLowerCase();
      if (email !== (u.email || '')) body.email = email;
      const username = String(f.username || '').trim();
      if (username !== (u.username || '')) body.username = username || null;
      const fullName = String(f.full_name || '').trim();
      if (fullName.length < 2) throw new Error('Full name is required (2 characters minimum).');
      if (fullName !== (u.full_name || '')) body.full_name = fullName;
      const job = String(f.job_title || '').trim();
      if (job !== (u.job_title || '')) body.job_title = job || null;
      if (!self && !!f.is_active !== (u.is_active !== false)) body.is_active = !!f.is_active;
      if (!!f.mfa_required !== !!u.mfa_required) body.mfa_required = !!f.mfa_required;
      if (!lockRoles) {
        const picked = roles.map(x => x.slug || x.id).filter(s => f['role:' + s]);
        const same = picked.length === had.size && picked.every(s => had.has(s));
        if (!same) {
          if (!picked.length) throw new Error('Pick at least one role.');
          body.role_slugs = picked;
        }
      }
      if (Object.keys(body).length) await patch('/users/' + u.id, body);
      if (local && f.new_password) {
        await post(`/users/${u.id}/password`, {
          password: f.new_password, require_password_change: !!f.new_password_change });
      }
      if (mayTeams) await saveUserTeams(dlg, u.id, u.teams || []);
    } }],
  });
  if (!r) return;
  ok('User saved.'); render();
}

async function scopeUser(userId) {
  const [rows, user] = await Promise.all([teams(), get('/users/' + userId).catch(() => ({}))]);
  if (!rows.length) { err('No teams exist yet — create one before scoping a user.'); return; }
  let team_ids = [], res = {};
  const r = await modal({
    title: `Visibility for ${user.full_name || user.email || 'user'}`,
    body: `<p class="muted small">Selecting nothing leaves this identity <strong>estate-wide</strong>, which is
        the default and what every existing user is. Selecting teams narrows every one of their role grants:
        they stop seeing assets, findings and tickets owned by anyone else, and assets with no owning team
        become invisible to them entirely.</p>
      <div class="pick-list">${rows.map(t => `<label class="inline">
        <input type="checkbox" name="t_${esc(t.id)}"> ${esc(t.name || t.slug)}</label>`).join('')}</div>`,
    actions: [{ label: 'Apply', run: async v => {
      team_ids = rows.map(t => t.id).filter(id => v['t_' + id]);
      res = await put('/users/' + userId + '/scope', { team_ids });
    } }],
  });
  if (!r) return;
  ok(res.restricted ? `Narrowed to ${team_ids.length} team(s).` : 'Restored estate-wide visibility.');
  render();
}

/* ── Audit log ──────────────────────────────────────────────────────── */
route('audit', listView({
  title: 'Audit Log',
  blurb: 'Append-only. Entries cannot be edited or deleted through any API surface — that is the point of an audit log.',
  endpoint: '/audit',
  defaultOrder: 'newest',
  /* Both filters are EXACT matches server-side (admin.py: action ==,
     object_type ==) over an open vocabulary, so a typo returned an empty
     list. The fields now suggest the values on the page (a datalist), and
     every action/object cell is itself a link that filters by it. */
  filters: [
    { name: 'action', label: 'Action', suggest: rows => rows.map(r => r.action) },
    { name: 'object_type', label: 'Object type', suggest: rows => rows.map(r => r.object_type) },
  ],
  cols: [
    { label: 'When', sort: 'newest', sortLabel: 'newest first', cell: r => fmtDate(r.created_at) },
    { label: 'Actor', sort: 'actor', dir: 'ascending', cell: r => esc(r.actor_label || '—') },
    { label: 'Action', sort: 'action', dir: 'ascending', cell: r => r.action ? `<a class="mono small" href="#/audit?action=${encodeURIComponent(r.action)}" title="Only this action">${esc(r.action)}</a>` : '—' },
    { label: 'Object', sort: 'object', dir: 'ascending', cell: r => `${r.object_type ? `<a href="#/audit?object_type=${encodeURIComponent(r.object_type)}" title="Only this object type">${esc(r.object_type)}</a>` : ''} ${r.object_label ? '· ' + esc(r.object_label) : ''}` },
    { label: 'Changes', cell: r => auditChanges(r.changes) },
    { label: 'IP', cell: r => `<span class="mono small">${esc(r.ip_address || '—')}</span>` },
  ],
}));

/* The `changes` column (services/audit.diff: {field: {from, to}}, or any
   small dict) as one readable line per field, not a 1,600 px JSON string. */
function auditChanges(c) {
  if (!c || typeof c !== 'object' || !Object.keys(c).length) return '<span class="muted small">—</span>';
  const short = v => {
    if (v === null || v === undefined || v === '') return '∅';
    const t = typeof v === 'object' ? JSON.stringify(v) : String(v);
    return t.length > 60 ? t.slice(0, 59) + '…' : t;
  };
  const entries = Object.entries(c);
  const lines = entries.slice(0, 4).map(([k, v]) => {
    if (v && typeof v === 'object' && !Array.isArray(v) && ('from' in v || 'to' in v)) {
      return `<span><span class="mono small">${esc(k)}</span>: ${v.from === null || v.from === undefined
        ? '' : `<span class="from">${esc(short(v.from))}</span> → `}${esc(short(v.to))}</span>`;
    }
    return `<span><span class="mono small">${esc(k)}</span>: ${esc(short(v))}</span>`;
  });
  if (entries.length > 4) lines.push(`<span class="muted small">+${entries.length - 4} more</span>`);
  return `<span class="changes-list small">${lines.join('')}</span>`;
}

/* ── Administration ─────────────────────────────────────────────────── */
/* ── Risk Register ──────────────────────────────────────────────────────

   Risks that are not findings. No asset is required and none is implied: the
   supplier with no exit plan and the process nobody documented belong here, and
   neither of them will ever be reported by a scanner.

   The screen is built around the two questions a register is opened for --
   "how bad" and "who answers for it" -- so the band and the Accountable are
   columns in the list, not facts you have to open a row to discover. A register
   whose list view cannot tell you who owns a risk is a list of worries.       */

const RISK_BAND_CLASS = {
  critical: 'sev-critical', high: 'sev-high', medium: 'sev-medium', low: 'sev-low',
};
const RACI_ORDER = ['A', 'R', 'C', 'I'];

function riskBandPill(band) {
  if (!band) return '<span class="pill st-neutral">Unscored</span>';
  return `<span class="pill ${RISK_BAND_CLASS[band] || 'st-neutral'}">${esc(band)}</span>`;
}

function riskSeatLabel(seat) {
  const who = seat.user_name || seat.team_name || '—';
  /* A person seated under a team is rendered as "Ana Ruiz · Platform" rather
     than as two columns: the team is context for the person, not a second
     party, and splitting them invites reading it as both. */
  return seat.user_name && seat.team_name
    ? `${esc(seat.user_name)} <span class="muted small">· ${esc(seat.team_name)}</span>`
    : esc(who);
}

async function riskPeople() {
  /* `user:read` is not granted to every role that may read the register --
     an auditor, for instance. The picker degrades to a message instead of an
     empty select that looks like "this organization has no people". */
  try { return pageOf(await get('/users?limit=200')).items || []; }
  catch { return null; }
}

/* ── The scale, explained where the scale is used ───────────────────────

   A 1-5 picker with no anchors is not a scale, it is five numbers: one
   person's "4" is another's "2" and the register stops being comparable --
   which is the entire reason the score is computed rather than typed.

   Two rules this screen obeys:

   1. NOTHING here restates a threshold. The bands and the whole 5x5 are
      rendered from `meta.band_of` -- the 1..25 -> band map the API publishes
      for exactly this ("two different band boundaries is two different
      registers", `api/v1/risk_register.meta`). It had shipped with no
      consumer. A copy of `>=15 is critical` in JS is a second authority that
      goes wrong silently the day somebody moves the boundary in Python.
   2. The level anchors ARE console copy and say so. VEYRS stores the number,
      not the word; presenting a house convention as if the platform enforced
      it is how a reader stops questioning a 3 that should have been a 5. */
const RISK_LEVEL_ANCHORS = {
  likelihood: [
    [1, 'Rare', 'No known occurrence here or in comparable estates.'],
    [2, 'Unlikely', 'Credible, but it would be a surprise this year.'],
    [3, 'Possible', 'Has happened to organisations like this one.'],
    [4, 'Likely', 'Expected within the year; near misses already seen here.'],
    [5, 'Almost certain', 'Happening now, or will unless something changes.'],
  ],
  impact: [
    [1, 'Negligible', 'Absorbed by the team. No customer, money or regulator.'],
    [2, 'Minor', 'A day of work or a degraded service. Contained internally.'],
    [3, 'Moderate', 'Customers notice. Reportable inside the organisation.'],
    [4, 'Major', 'Customer data or revenue lost; a contract or regulator engaged.'],
    [5, 'Severe', 'The business cannot operate, or the breach is notifiable.'],
  ],
};

/* Contiguous score ranges per band, read OFF the server's map rather than
   assumed to be four. A fifth band, or a moved boundary, reflows this table
   and the heat map together because both read the same source. */
function riskBandRanges(bandOf) {
  const out = [];
  for (let n = 1; n <= 25; n++) {
    const band = bandOf[String(n)] || bandOf[n];
    if (!band) continue;
    const last = out[out.length - 1];
    if (last && last.band === band && last.hi === n - 1) last.hi = n;
    else out.push({ band, lo: n, hi: n });
  }
  return out;
}

async function riskMatrixModal() {
  let meta;
  try { meta = await get('/risks/meta'); }
  catch (e) { return err(e.detail || 'Could not read the scale from the server.'); }

  const bandOf = meta.band_of || {};
  const bandAt = n => bandOf[String(n)] || bandOf[n] || null;
  const ranges = riskBandRanges(bandOf);

  /* Impact descends down the rows so the worst corner is top-right, which is
     where every printed risk matrix a reader has seen before puts it. */
  const head = [`<div class="rm-cell rm-head rm-corner"><span class="rm-axis">×</span></div>`]
    .concat([1, 2, 3, 4, 5].map(l => `<div class="rm-cell rm-head">${l}</div>`)).join('');
  const rows = [5, 4, 3, 2, 1].map(i => {
    const cells = [1, 2, 3, 4, 5].map(l => {
      const n = l * i, band = bandAt(n);
      return `<div class="rm-cell ${band ? RISK_BAND_CLASS[band] || '' : ''}">
        <span class="rm-n">${n}</span><span class="rm-b">${esc(band || '—')}</span></div>`;
    }).join('');
    return `<div class="rm-cell rm-head">${i}</div>${cells}`;
  }).join('');

  const anchorTable = (kind) => `<div class="table-wrap"><table>
    <thead><tr><th>${kind === 'likelihood' ? 'Likelihood' : 'Impact'}</th><th>Read it as</th></tr></thead>
    <tbody>${RISK_LEVEL_ANCHORS[kind].map(([n, name, hint]) => `<tr>
      <td><span class="mono">${n}</span> <strong>${esc(name)}</strong></td>
      <td class="small muted">${esc(hint)}</td></tr>`).join('')}</tbody></table></div>`;

  await modal({
    title: 'How a risk is scored',
    wide: true,
    dismiss: 'Close',
    body: `
      <p class="small muted">The score is <strong>likelihood × impact</strong> on a 5×5, and VEYRS computes
         it — you never type it. Two risks written by two people six months apart have to land in the same
         place, which only holds if both of them read the levels the same way.</p>

      <div>
        <label>The 5×5, and the band each score falls in</label>
        <div class="rm-wrap">
          <div class="rm-side">Impact</div>
          <div>
            <div class="rm-grid">${head}${rows}</div>
            <div class="rm-foot small muted">Likelihood →</div>
          </div>
        </div>
      </div>

      <div>
        <label>Bands</label>
        <p class="rm-bands">${ranges.map(r =>
          `<span class="pill ${RISK_BAND_CLASS[r.band] || 'st-neutral'}">${esc(r.band)}</span>
           <span class="small muted">${r.lo === r.hi ? r.lo : `${r.lo}–${r.hi}`}</span>`).join('')}</p>
        <p class="small muted">Bands are derived from the score, never stored as text, and these boundaries
           come from the server — this table cannot disagree with how a risk was actually filed.</p>
      </div>

      <div>
        <label>What each level means</label>
        <div class="grid cols-2">${anchorTable('likelihood')}${anchorTable('impact')}</div>
        <p class="small muted">These wordings are a reading convention, not a rule the platform enforces:
           VEYRS stores the number. Agree them once, or the register drifts one assessor at a time.</p>
      </div>

      <div>
        <label>Inherent and residual</label>
        <p class="small muted"><strong>Inherent</strong> is the score before the controls you are counting on.
           <strong>Residual</strong> is what is left once the treatment is actually in place — and it stays
           empty until somebody assesses it. It is deliberately not pre-filled with the inherent score:
           <em>“we have not looked yet”</em> and <em>“the controls changed nothing”</em> are different
           answers and must never render identically.</p>
      </div>`,
  });
}

/* Delegated once, so the same button works from the page header and from
   inside the Add/Edit dialog -- where the 1-5 is actually being chosen, and
   where `modal()` gives no handle to bind against before it resolves. The
   nested backdrop is a SIBLING under `#modal-root`, so the click never
   reaches the form's own handler and the half-typed risk survives. */
document.addEventListener('click', e => {
  if (e.target.closest?.('[data-risk-matrix]')) riskMatrixModal();
});

route('risks', async (view, parts, params) => {
  if (parts.length) return riskDetail(view, parts[0]);

  const q = params.get('q') || '';
  const query = new URLSearchParams();
  ['status', 'band', 'category', 'treatment'].forEach(k => {
    if (params.get(k)) query.set(k, params.get(k));
  });
  ['open_only', 'review_overdue', 'unassigned', 'mine'].forEach(k => {
    if (params.get(k) === 'true') query.set(k, 'true');
  });
  if (q) query.set('q', q);
  query.set('size', '200');

  const [page, sum] = await Promise.all([
    get('/risks?' + query.toString()).then(pageOf),
    get('/risks/summary').catch(() => null),
  ]);

  /* `grid` is not decoration here: `.cols-4` only carries the column template,
     and the rule it belongs to is `.grid.cols-4`. Written alone it resolves to
     nothing, so the four stat cards stacked as plain blocks with no gap at all
     -- touching, which is what "the divs are too close together" looked like. */
  const cards = sum ? `<div class="grid cols-4 mb-3">
    <div class="card stat"><div class="label">Open risks</div><div class="value">${fmtNum(sum.open)}</div>
      <div class="small muted">${fmtNum(sum.total)} in the register</div></div>
    <div class="card stat"><div class="label">Critical &amp; high</div>
      <div class="value">${fmtNum((sum.by_band.critical || 0) + (sum.by_band.high || 0))}</div>
      <div class="small muted">by inherent score</div></div>
    <div class="card stat"><div class="label">Nobody accountable</div><div class="value">${fmtNum(sum.unassigned)}</div>
      <div class="small muted">open, with no A named</div></div>
    <div class="card stat"><div class="label">Review overdue</div><div class="value">${fmtNum(sum.review_overdue)}</div>
      <div class="small muted">past their review date</div></div>
  </div>` : '';

  view.innerHTML = `
    <div class="page-head">
      <div><h1>Risk Register</h1>
        <p>Risks that are not tied to an asset — suppliers, processes, people, contracts — with a
           RACI that says who answers for each one. Linking a risk to an asset or a finding is
           optional and never required.</p></div>
      <div class="page-actions">
        <!-- Deliberately NOT gated on the write permission. The people who only
             read this register -- an auditor, a board member, the team named in
             a RACI seat -- are the ones most likely to be looking at a 12 they
             did not assign and have no other way to interpret it. -->
        <button class="btn btn-ghost" data-risk-matrix>How a risk is scored</button>
        ${can('riskregister:write') ? '<button class="btn btn-primary" id="add">Add a risk</button>' : ''}
      </div>
    </div>
    ${cards}
    <div class="filters" role="search" aria-label="Filter risks">
      <input id="q" type="search" aria-label="Search code or title" placeholder="Search code or title" value="${esc(q)}">
      ${[['unassigned', 'Nobody accountable'], ['review_overdue', 'Review overdue'], ['mine', 'Mine'], ['open_only', 'Open only']]
        .map(([k, l]) => { const on = params.get(k) === 'true';
          // (0.45.0) Real toggle buttons: the spans took no keyboard focus and
          // said nothing about being on or off.
          return `<button type="button" class="chip ${on ? 'chip-on' : ''}" aria-pressed="${on}" data-f="${k}">${l}</button>`; }).join('')}
    </div>
    <div id="risk-list"></div>`;

  $('#risk-list', view).innerHTML = table([
    { label: 'Ref', cell: r => `<span class="mono small">${esc(r.code)}</span>` },
    { label: 'Risk', cell: r => `${esc(r.title)}${r.category ? ` <span class="chip-tag">${esc(r.category)}</span>` : ''}` },
    { label: 'Inherent', cell: r => `${riskBandPill(r.band)}${r.score ? ` <span class="small muted">${r.likelihood}×${r.impact} = ${r.score}</span>` : ''}` },
    { label: 'Residual', cell: r => r.residual_score ? `${riskBandPill(r.residual_band)} <span class="small muted">${r.residual_score}</span>` : '<span class="muted small">—</span>' },
    /* The column that makes this a register rather than a list. An open risk
       with nobody accountable is called out here, not buried in a detail page
       nobody opens. */
    { label: 'Accountable', cell: r => r.accountable
        ? esc(r.accountable)
        : (r.is_open ? '<span class="pill st-warn">Nobody</span>' : '<span class="muted small">—</span>') },
    { label: 'Status', cell: r => `<span class="pill st-${r.is_open ? 'neutral' : 'closed'}">${esc(r.status)}</span>` },
    { label: 'Review', cell: r => r.review_due_at
        ? `<span class="${r.review_overdue ? 'err' : ''}">${esc(r.review_due_at)}</span>`
        : '<span class="muted small">—</span>' },
  ], page.items, {
    onRow: true, idOf: r => r.id,
    emptyTitle: 'No risks recorded',
    emptyHint: 'This register is for what a scanner will never find: a single supplier, an undocumented process, a key person, a contract with no exit.',
  });

  $('#risk-list', view).onclick = e => {
    const tr = e.target.closest('tr[data-id]');
    if (tr && tr.dataset.id) location.hash = '#/risks/' + tr.dataset.id;
  };
  $$('.chip[data-f]', view).forEach(chip => chip.onclick = () => {
    const p = new URLSearchParams(location.hash.split('?')[1] || '');
    const key = chip.dataset.f;
    if (p.get(key) === 'true') p.delete(key); else p.set(key, 'true');
    location.hash = '#/risks' + (p.toString() ? '?' + p.toString() : '');
  });
  const search = $('#q', view);
  search.onkeydown = e => {
    if (e.key !== 'Enter') return;
    const p = new URLSearchParams(location.hash.split('?')[1] || '');
    if (search.value.trim()) p.set('q', search.value.trim()); else p.delete('q');
    location.hash = '#/risks' + (p.toString() ? '?' + p.toString() : '');
  };
  const add = $('#add', view);
  if (add) add.onclick = () => riskForm();
});

async function riskForm(existing) {
  const meta = await get('/risks/meta');
  const r = existing || {};
  const opts = (list, sel) => list.map(v =>
    `<option value="${esc(v)}" ${v === sel ? 'selected' : ''}>${esc(v)}</option>`).join('');
  const scale = sel => [1, 2, 3, 4, 5].map(n =>
    `<option value="${n}" ${String(n) === String(sel) ? 'selected' : ''}>${n}</option>`).join('');
  let created = null;
  const submit = async f => {
    const body = riskPayload(f);
    if (existing) await patch('/risks/' + existing.id, body);
    else created = await post('/risks', body);
  };

  const form = await modal({
    title: existing ? `Edit ${r.code}` : 'Add a risk',
    wide: true,
    body: `
      <div><label>What could go wrong *</label>
        <input name="title" required maxlength="300" value="${esc(r.title || '')}"
               placeholder="Single supplier for the payment gateway"></div>
      <div><label>Description</label>
        <textarea name="description" rows="3" placeholder="What happens, to whom, and why it matters">${esc(r.description || '')}</textarea></div>
      <div class="grid2">
        <div><label>Category</label><select name="category">
          <option value="">—</option>${opts(meta.categories, r.category)}</select></div>
        <div><label>Where it came from</label><select name="source">
          <option value="">—</option>${opts(meta.sources, r.source)}</select></div>
        <div><label>Status</label><select name="status">${opts(meta.statuses, r.status || 'identified')}</select></div>
        <div><label>Treatment</label><select name="treatment">${opts(meta.treatments, r.treatment || 'pending')}</select></div>
      </div>
      <div class="grid2">
        <div><label>Likelihood (1–5)</label><select name="likelihood"><option value="">—</option>${scale(r.likelihood)}</select></div>
        <div><label>Impact (1–5)</label><select name="impact"><option value="">—</option>${scale(r.impact)}</select></div>
      </div>
      <p class="small muted">The score is likelihood × impact and is computed by VEYRS, not typed in —
         two risks written by two people six months apart have to be comparable.
         <button type="button" class="btn btn-ghost btn-sm" data-risk-matrix>What do 1–5 mean?</button></p>
      <div class="grid2">
        <div><label>Review again on</label><input type="date" name="review_due_at" value="${esc(r.review_due_at || '')}"></div>
        <div><label>Reference elsewhere</label><input name="external_ref" maxlength="300" value="${esc(r.external_ref || '')}" placeholder="GRC-1042 / board pack Q3"></div>
      </div>
      <div><label>Treatment plan</label>
        <textarea name="treatment_plan" rows="2" placeholder="What is being done about it">${esc(r.treatment_plan || '')}</textarea></div>
      <div><label>Closure note</label>
        <input name="closure_note" value="${esc(r.closure_note || '')}" placeholder="Required to set the status to closed"></div>
      <p class="small muted">A risk cannot leave the register without a sentence saying why — that is the
         first question asked about a closed risk, and it is unrecoverable a year later.</p>`,
    actions: [{ label: existing ? 'Save' : 'Add to the register', run: f => submit(f) }],
  });
  if (!form) return;
  if (existing) { ok('Risk updated.'); render(); return; }
  ok(`${created.code} added. Name who is accountable next — an entry nobody owns is the one that sits untouched for a year.`);
  location.hash = '#/risks/' + created.id;
}

/* Kept out of the dialog literal for readability; runs inside its `run`, so a
   refusal is shown in the dialog with the form still filled in. */
function riskPayload(form) {
  return {
    title: form.title, description: form.description || null,
    category: form.category || null, source: form.source || null,
    status: form.status, treatment: form.treatment,
    treatment_plan: form.treatment_plan || null,
    likelihood: form.likelihood ? Number(form.likelihood) : null,
    impact: form.impact ? Number(form.impact) : null,
    review_due_at: form.review_due_at || null,
    external_ref: form.external_ref || null,
    closure_note: form.closure_note || null,
  };
}

async function riskDetail(view, id) {
  const [risk, meta, people] = await Promise.all([
    get('/risks/' + id), get('/risks/meta'), riskPeople(),
  ]);
  const teamRows = await teams();
  const writable = can('riskregister:write');

  view.innerHTML = `
    <div class="page-head">
      <div>
        <p class="small muted"><a href="#/risks">← Risk Register</a></p>
        <h1><span class="mono">${esc(risk.code)}</span> ${esc(risk.title)}</h1>
        <p>${riskBandPill(risk.band)} <span class="pill st-neutral">${esc(risk.status)}</span>
           <span class="pill st-neutral">${esc(risk.treatment)}</span>
           ${risk.review_overdue ? '<span class="pill st-warn">Review overdue</span>' : ''}</p>
      </div>
      <div class="page-actions">
        ${writable ? '<button class="btn" id="edit">Edit</button>' : ''}
        ${can('riskregister:delete') ? '<button class="btn btn-danger" id="drop">Remove</button>' : ''}
      </div>
    </div>

    <!-- `.grid2` is the FORM-field primitive (12px gap, 260px columns, and a
         margin reset for `.field`). Two page-level cards are `.grid.cols-2`
         everywhere else in this console: 14px apart, and they break to one
         column at 320px instead of staying squeezed side by side. -->
    <div class="grid cols-2">
      <div class="card">
        <h2>The risk</h2>
        <p class="pre-wrap">${esc(risk.description || 'No description.')}</p>
        <dl class="kv">
          <dt>Category</dt><dd>${esc(risk.category || '—')}</dd>
          <dt>Where it came from</dt><dd>${esc(risk.source || '—')}</dd>
          <dt>Identified</dt><dd>${esc(risk.identified_at || '—')}</dd>
          <dt>Review again on</dt><dd>${esc(risk.review_due_at || '—')}</dd>
          <dt>Reference elsewhere</dt><dd>${esc(risk.external_ref || '—')}</dd>
          <dt>Treatment plan</dt><dd>${esc(risk.treatment_plan || '—')}</dd>
          ${risk.closure_note ? `<dt>Closed because</dt><dd>${esc(risk.closure_note)}</dd>` : ''}
        </dl>
      </div>
      <div class="card">
        <h2>Score</h2>
        <dl class="kv">
          <dt>Inherent</dt><dd>${risk.score ? `${risk.likelihood} × ${risk.impact} = <strong>${risk.score}</strong> ${riskBandPill(risk.band)}` : '<span class="muted">not assessed</span>'}</dd>
          <dt>Residual</dt><dd>${risk.residual_score ? `${risk.residual_likelihood} × ${risk.residual_impact} = <strong>${risk.residual_score}</strong> ${riskBandPill(risk.residual_band)}` : '<span class="muted">not assessed</span>'}</dd>
        </dl>
        <p class="small muted">Residual is deliberately empty until somebody assesses it. “We have not looked
           yet” and “the controls changed nothing” are different answers and must not look the same.</p>
        ${writable ? `<form id="residual" class="form-grid mt-3">
          <div class="field"><span class="lbl">Residual likelihood</span>
            <select name="residual_likelihood"><option value="">—</option>${[1,2,3,4,5].map(n => `<option value="${n}" ${String(n) === String(risk.residual_likelihood) ? 'selected' : ''}>${n}</option>`).join('')}</select></div>
          <div class="field"><span class="lbl">Residual impact</span>
            <select name="residual_impact"><option value="">—</option>${[1,2,3,4,5].map(n => `<option value="${n}" ${String(n) === String(risk.residual_impact) ? 'selected' : ''}>${n}</option>`).join('')}</select></div>
          <div><button class="btn btn-sm" type="submit">Save residual</button></div>
        </form>` : ''}
      </div>
    </div>

    <div class="card mt-4">
      <h2>RACI</h2>
      <p class="small muted">Accountable is <strong>one named person</strong> — a team cannot be called into a
         room, and a seat everybody holds is a seat nobody holds. Responsible, Consulted and Informed
         take teams or people, in any number.</p>
      <div id="raci-table"></div>
      ${writable ? `<form id="raci-add" class="form-grid mt-4">
        <div class="field"><span class="lbl">Seat</span><select name="raci">
          ${meta.raci.map(r => `<option value="${r.key}">${esc(r.key)} — ${esc(r.label)}</option>`).join('')}</select></div>
        <div class="field"><span class="lbl">Who</span><select name="party">
          <optgroup label="Teams">${teamRows.map(t => `<option value="team:${t.id}">${esc(t.name || t.slug)}</option>`).join('')}</optgroup>
          ${people ? `<optgroup label="People">${people.map(u => `<option value="user:${u.id}">${esc(u.full_name || u.email)}</option>`).join('')}</optgroup>` : ''}
        </select></div>
        <div class="field"><span class="lbl">In team (people only)</span><select name="context">
          <option value="">—</option>${teamRows.map(t => `<option value="${t.id}">${esc(t.name || t.slug)}</option>`).join('')}</select></div>
        <div class="field"><span class="lbl">Why this seat</span>
          <input name="note" maxlength="400" placeholder="signs off the exit plan"></div>
        <div class="form-actions"><button class="btn btn-sm btn-primary" type="submit">Add seat</button></div>
      </form>
      ${people ? '' : '<p class="small muted">Your role cannot read the user list, so only teams can be named from this screen.</p>'}
      <p class="small muted">Naming somebody <em>in</em> a team is checked against the membership: a matrix that
         names a person under a team they left is worse than an empty one, because it looks answered.</p>` : ''}
    </div>

    <div class="card mt-4">
      <h2>Linked to the estate <span class="small muted">(optional)</span></h2>
      <div id="risk-links"></div>
      ${writable ? `<form id="link-add" class="form-grid mt-4">
        <div class="field"><span class="lbl">Type</span><select name="object_type">
          ${meta.link_types.map(t => `<option value="${t}">${esc(t)}</option>`).join('')}</select></div>
        <div class="field" style="grid-column:span 2"><span class="lbl">Identifier</span>
          <input name="object_id" placeholder="UUID of the asset, finding, vulnerability or control"></div>
        <div><button class="btn btn-sm" type="submit">Link</button></div>
      </form>
      <p class="small muted">A risk with no link at all is completely ordinary — that is the reason this
         section exists. A link enriches the record; it never owns it.</p>` : ''}
    </div>

    <div class="card mt-4">
      <h2>History</h2>
      ${table([
        { label: 'When', cell: e => fmtDate(e.created_at) },
        { label: 'What', cell: e => esc(e.event) },
        { label: 'Who', cell: e => esc(e.actor_label || 'system') },
        { label: 'Detail', cell: e => `<span class="small mono">${esc(JSON.stringify(e.details || {}).slice(0, 180))}</span>` },
      ], risk.events || [], { emptyTitle: 'No history yet' })}
    </div>`;

  const seats = [...(risk.raci || [])].sort(
    (a, b) => RACI_ORDER.indexOf(a.raci) - RACI_ORDER.indexOf(b.raci));
  $('#raci-table', view).innerHTML = table([
    { label: 'Seat', cell: s => `<span class="pill st-neutral">${esc(s.raci)}</span> <span class="small">${esc(s.raci_label)}</span>` },
    { label: 'Who', cell: s => riskSeatLabel(s) },
    { label: 'Why', cell: s => `<span class="small muted">${esc(s.note || '—')}</span>` },
    ...(writable ? [{ label: '', cell: s => `<button class="btn btn-sm btn-danger" data-seat="${esc(s.id)}">Remove</button>` }] : []),
  ], seats, {
    emptyTitle: 'Nobody is named yet',
    emptyHint: 'An open risk with no Accountable is the one the next incident review will find.',
  });

  $('#risk-links', view).innerHTML = table([
    { label: 'Type', cell: l => esc(l.object_type) },
    { label: 'What it was called', cell: l => esc(l.label || '—') },
    { label: 'Id', cell: l => `<span class="mono small">${esc(l.object_id)}</span>` },
    ...(writable ? [{ label: '', cell: l => `<button class="btn btn-sm btn-danger" data-link="${esc(l.id)}">Unlink</button>` }] : []),
  ], risk.links || [], { emptyTitle: 'Not linked to anything' });

  /* Every seat change PUTs the WHOLE matrix, because that is what the API
     takes and why: swapping the Accountable through two calls would leave a
     window in which the register says nobody is accountable. */
  const putSeats = async list => {
    try {
      await put(`/risks/${risk.id}/raci`, { raci: list });
      ok('RACI updated.');
      render();
    } catch (e) { err(e.detail); }
  };
  const currentSeats = () => (risk.raci || []).map(s => ({
    raci: s.raci, party_type: s.party_type, team_id: s.team_id, user_id: s.user_id, note: s.note,
  }));

  const raciAdd = $('#raci-add', view);
  if (raciAdd) raciAdd.onsubmit = e => {
    e.preventDefault();
    const [kind, partyId] = e.target.party.value.split(':');
    const seat = { raci: e.target.raci.value, party_type: kind, note: e.target.note.value || null };
    if (kind === 'team') seat.team_id = partyId;
    else { seat.user_id = partyId; seat.team_id = e.target.context.value || null; }
    putSeats([...currentSeats(), seat]);
  };
  $('#raci-table', view).onclick = e => {
    const seatId = e.target.dataset.seat;
    if (!seatId) return;
    const keep = (risk.raci || []).filter(s => s.id !== seatId).map(s => ({
      raci: s.raci, party_type: s.party_type, team_id: s.team_id, user_id: s.user_id, note: s.note,
    }));
    putSeats(keep);
  };

  const linkAdd = $('#link-add', view);
  if (linkAdd) linkAdd.onsubmit = async e => {
    e.preventDefault();
    try {
      await post(`/risks/${risk.id}/links`, {
        object_type: e.target.object_type.value, object_id: e.target.object_id.value.trim(),
      });
      ok('Linked.'); render();
    } catch (ex) { err(ex.detail); }
  };
  $('#risk-links', view).onclick = async e => {
    const linkId = e.target.dataset.link;
    if (!linkId) return;
    try { await del(`/risks/${risk.id}/links/${linkId}`); ok('Unlinked.'); render(); }
    catch (ex) { err(ex.detail); }
  };

  const residual = $('#residual', view);
  if (residual) residual.onsubmit = async e => {
    e.preventDefault();
    try {
      await patch('/risks/' + risk.id, {
        residual_likelihood: e.target.residual_likelihood.value ? Number(e.target.residual_likelihood.value) : null,
        residual_impact: e.target.residual_impact.value ? Number(e.target.residual_impact.value) : null,
      });
      ok('Residual score saved.'); render();
    } catch (ex) { err(ex.detail); }
  };

  const edit = $('#edit', view);
  if (edit) edit.onclick = () => riskForm(risk);
  const drop = $('#drop', view);
  if (drop) drop.onclick = async () => {
    const confirmed = await modal({
      title: `Remove ${risk.code}?`,
      body: `<p class="small">This is for the duplicate and the typo. The ordinary way to retire a risk is
               to <strong>close</strong> it with a note — a risk that was on the register and is not any
               more is itself a fact an auditor asks about.</p>
             <p class="small muted">The entry is soft-deleted: it leaves this screen and stays in the database.</p>`,
      actions: [{ label: 'Remove', cls: 'btn-danger' }],
    });
    if (!confirmed) return;
    try { await del('/risks/' + risk.id); ok('Removed from the register.'); location.hash = '#/risks'; }
    catch (e) { err(e.detail); }
  };
}

/* ── Administration → Secret storage ────────────────────────────────────
   Where stored third-party credentials live (VEYRS_SECRET_BACKEND), in plain
   language, with the command that changes it. READ-ONLY ON PURPOSE: moving
   every tenant's credentials needs the host and the vault policy, so it is
   `veyrs secrets migrate` on the host and never a button in this console. */
async function secretStorageTab(body) {
  let st;
  try { st = await get('/secret-storage'); }
  catch (e) {
    body.innerHTML = `<div class="card"><p class="muted">${e.status === 403
      ? 'Secret storage is readable with <em>settings:admin</em> and an estate-wide grant only.'
      : 'Could not read the secret storage status: ' + esc(e.detail || e.message)}</p></div>`;
    return;
  }
  const v = st.vault || {};
  const yn = x => x === true ? 'Yes' : x === false ? 'No' : '—';
  const label = { local: 'Local (database + key on this host)', mirror: 'Mirror (vault + local copy)', vault: 'External vault only' }[st.mode] || st.mode;
  const pill = st.mode === 'vault' ? 'st-ok' : st.mode === 'mirror' ? 'st-warn' : 'st-neutral';
  const healthy = v.reachable && v.auth_ok && !v.sealed;
  const t = st.totals || {};
  body.innerHTML = `
    <div class="card">
      <div class="row row-split">
        <div>
          <h2 class="mt-0">Stored credentials: ${esc(label)}</h2>
          <p class="small muted" style="max-width:70ch">${esc(st.meaning)}</p>
        </div>
        <span class="pill ${pill} nowrap">${esc(st.mode)}</span>
      </div>
      <dl class="kv mt-3">
        <dt>Still on this host</dt><dd>${st.on_host
          ? `<strong>${fmtNum(st.on_host)}</strong> credential(s) of this organization can be read by anyone who can read this server's disk`
          : 'None for this organization'}</dd>
        <dt>Vault address</dt><dd>${v.addr ? `<span class="mono">${esc(v.addr)}</span>` : 'Not configured'}</dd>
        ${v.addr ? `
        <dt>Mount / auth</dt><dd><span class="mono">${esc(v.mount || '—')}</span> · ${esc(v.auth_method || '—')}${v.namespace ? ' · ' + esc(tr('namespace {name}', { name: v.namespace })) : ''}</dd>
        <dt>Reachable</dt><dd>${yn(v.reachable)}</dd>
        <dt>Sealed</dt><dd>${yn(v.sealed)}</dd>
        <dt>VEYRS can log in</dt><dd>${yn(v.auth_ok)}</dd>
        ${v.error ? `<dt>Problem</dt><dd><span class="pill st-failed">${esc(v.error)}</span></dd>` : ''}
        ${(v.problems || []).length ? `<dt>Missing settings</dt><dd>${(v.problems || []).map(esc).join('<br>')}</dd>` : ''}` : ''}
        <dt>Next step</dt><dd>${esc(st.next_step)}</dd>
      </dl>
      ${st.mode !== 'local' && !healthy ? `<p class="small mt-3"><span class="pill st-failed">Vault not usable</span>
        ${esc(tr(st.mode === 'mirror'
          ? 'Features that need a stored credential will fail until it is back — except mirrored ones, which fall back to their local copy.'
          : 'Features that need a stored credential will fail until it is back.'))}</p>` : ''}
    </div>

    <div class="card mt-4">
      <h2>This organization's credentials, by where they are stored</h2>
      ${table([
        { label: 'Stored in', cell: r => `<span class="mono small">${esc(r.column)}</span>` },
        { label: 'Local', cell: r => fmtNum(r.local) },
        { label: 'Mirror', cell: r => fmtNum(r.mirror) },
        { label: 'Vault', cell: r => fmtNum(r.vault) },
        { label: 'Empty', cell: r => fmtNum(r.empty) },
        { label: 'Unrecognised', cell: r => r.unknown ? `<span class="pill st-failed">${fmtNum(r.unknown)}</span>` : '0' },
      ], st.columns || [])}
      <p class="small muted">Totals: ${fmtNum(t.local)} local · ${fmtNum(t.mirror)} mirror · ${fmtNum(t.vault)} vault · ${fmtNum(t.empty)} empty.</p>
    </div>

    <div class="card mt-4">
      <h2>What each mode means</h2>
      ${table([
        { label: 'Mode', cell: r => `<span class="mono">${esc(r[0])}</span>` },
        { label: 'Where the credential is', cell: r => esc(r[1]) },
        { label: 'Readable from this host’s disk?', cell: r => r[2] ? '<span class="pill st-failed">Yes</span>' : '<span class="pill st-ok">No</span>' },
      ], [
        ['local', 'Database, encrypted with VEYRS_ENCRYPTION_KEY — which is stored on the same host.', true],
        ['mirror', 'External vault, plus the local encrypted copy as a fallback. A migration step.', true],
        ['vault', 'External vault only; the database keeps a reference.', false],
      ])}
    </div>

    <div class="card mt-4">
      <h2>Changing it</h2>
      <p class="small muted measure">There is deliberately no button here. Migrating moves the credentials of
        every organization on this platform and needs the server and the vault policy, so it is done by the platform
        operator on the host. Every command is a dry run until <span class="mono">--apply</span> is added, and a credential
        that cannot be read is reported and left as it was.</p>
      <dl class="kv">
        <dt>See the whole platform</dt><dd><span class="mono">${esc(st.commands.status)}</span></dd>
        <dt>Step 1 · mirror</dt><dd>set <span class="mono">VEYRS_SECRET_BACKEND=mirror</span>, restart, then <span class="mono">${esc(st.commands.to_mirror)}</span></dd>
        <dt>Step 2 · vault only</dt><dd>set <span class="mono">VEYRS_SECRET_BACKEND=vault</span>, restart, then <span class="mono">${esc(st.commands.to_vault)}</span></dd>
        <dt>Roll back</dt><dd>set <span class="mono">VEYRS_SECRET_BACKEND=local</span> (keep the vault settings), restart, then <span class="mono">${esc(st.commands.to_local)}</span></dd>
        <dt>Remove orphans</dt><dd><span class="mono">${esc(st.commands.gc)}</span></dd>
      </dl>
    </div>`;
}

/* ── Administration → Software update ─────────────────────────────────
   What is installed, what the latest release is, whether it is SIGNED, and --
   on a native install only -- a button that QUEUES the update. The API never
   updates itself: it drops a request that the root veyrs-updater.service acts
   on (signature check, backup hook, installer, health check), and the steps of
   each run come back as the history below. Platform administrators only: the
   version belongs to the installation, not to one organization. */
/* Who is a platform administrator (security/platform.py): an Organization
   Administrator or Platform Administrator of the organization VEYRS was
   installed for, or an account granted on the host. Appended to every
   installation-wide page that answers 403, so nobody is left guessing. */
const PLATFORM_HINT = ' Organization Administrators of the organization VEYRS was installed for have it; anyone else needs the <strong>Platform Administrator</strong> role (Settings → Administration → Users).';

async function adminSoftwareUpdate(body, refresh = false) {
  let st;
  try { st = await get('/admin/updates' + (refresh ? '?refresh=true' : '')); }
  catch (e) {
    body.innerHTML = `<div class="card"><h2>Software update</h2><p class="muted">${e.status === 403
      ? 'Only a platform administrator can see or apply software updates: they concern the whole installation, not one organization.' + PLATFORM_HINT
      : 'Could not read the update status: ' + esc(e.detail || e.message)}</p></div>`;
    return;
  }
  const modes = { native: 'Native (install.sh)', docker: 'Docker', git: 'Git checkout (git deploy)', unknown: 'Unknown' };
  const chk = st.check || {};
  const latest = st.latest
    ? `<span class="mono">${esc(st.latest)}</span>${st.published_at ? ` <span class="small muted">published ${fmtDate(st.published_at)}</span>` : ''}`
    : `<span class="muted">${chk.disabled ? 'checks are disabled' : 'unknown'}</span>`;
  const signed = !st.latest ? ''
    : st.signed ? ' <span class="pill st-succeeded" title="The release carries SHA256SUMS.sig">Signed</span>'
    : ' <span class="pill st-failed" title="The release carries no SHA256SUMS.sig">Unsigned</span>';
  const notes = /^https:\/\//.test(st.notes_url || '')
    ? `<a href="${esc(st.notes_url)}" target="_blank" rel="noopener noreferrer">Release notes</a>` : '—';
  const runPill = h => `<span class="pill ${h.ok ? 'st-succeeded' : h.state === 'running' ? 'st-neutral' : 'st-failed'}">${esc(h.state || (h.ok ? 'succeeded' : 'failed'))}</span>`;
  const hist = st.history || [];
  /* Update methods (0.43.0): signed packages, the git repository, or both.
     The method decides which of the cards below may apply anything; the
     repository itself is set in .env on the host, never here. */
  const m = st.methods || { method: st.method || 'both', choices: [] };
  const git = st.git || {};
  const gs = st.git_source || {};
  const pkgOff = m.method === 'git', gitOff = m.method === 'packages';
  const offNote = sentence => `<p class="small muted mt-2">${sentence}</p>`;
  const gitTags = (git.versions || []).slice(0, 6).map(v => `<span class="mono small">v${esc(v)}</span>`).join(' · ');
  const methodCard = `
    <div class="card">
      <h2 class="mt-0">Update method</h2>
      <p class="small muted measure">How this installation may take a new version. <strong>Signed packages</strong> are release
        files (downloaded from the release site, uploaded here, or copied to the host) whose signature is checked against
        the release key of this installation. <strong>Git repository</strong> fetches the tag <span class="mono">v&lt;version&gt;</span>
        from the repository configured on the host. Choose one, or allow both.</p>
      <div class="seg mt-3" role="radiogroup" aria-label="Update method">${(m.choices || []).map(c =>
        `<button type="button" role="radio" data-method="${esc(c.value)}" aria-checked="${c.value === m.method}" class="${c.value === m.method ? 'active' : ''}">${esc(c.label)}</button>`).join('')}</div>
      <p class="small muted mt-2">${m.explicit ? esc(tr(m.updated_by ? (m.updated_at ? 'Set by {who} on {date}.' : 'Set by {who}.') : (m.updated_at ? 'Set on {date}.' : 'Set.'), { who: m.updated_by, date: fmtDate(m.updated_at) })) : 'Not chosen yet: both methods are allowed.'}</p>
    </div>`;
  const gitCard = `
    <div class="card mt-4${gitOff ? ' is-off' : ''}">
      <div class="row row-split">
        <div><h2 class="mt-0">From the git repository</h2>
          <p class="small muted measure">The root updater clones the tag <span class="mono">v&lt;version&gt;</span> ${esc(tr(git.signed_tags_required
              ? "of the repository, checks that it declares that version and that its tag signature verifies, runs the pre-update backup and installs it like a release. Point it at our public repository or at your own copy: one your pipeline cloned, reviewed and tagged. Whatever this repository serves is installed on the host as root, so only a platform administrator can change it, every change is audited, and listing your pipeline's signing key under"
              : "of the repository, checks that it declares that version, runs the pre-update backup and installs it like a release. Point it at our public repository or at your own copy: one your pipeline cloned, reviewed and tagged. Whatever this repository serves is installed on the host as root, so only a platform administrator can change it, every change is audited, and listing your pipeline's signing key under"))}
            <em>Allowed signers</em> makes sure only tags it signed are installed. The Python packages come from PyPI or your
            package index.</p></div>
        <span class="pill ${git.update_available ? 'st-warn' : git.configured ? 'st-succeeded' : 'st-neutral'} nowrap">${git.update_available ? 'Newer tag' : git.configured ? 'Up to date' : 'Not configured'}</span>
      </div>
      <dl class="kv mt-3">
        <dt>Repository</dt><dd>${git.url ? `<span class="mono small">${esc(git.url)}</span>` : '<span class="muted">not configured</span>'}</dd>
        <dt>Newest tag</dt><dd>${git.latest ? `<span class="mono">v${esc(git.latest)}</span>` : '<span class="muted">—</span>'}${gitTags ? `<div class="small muted">${gitTags}</div>` : ''}</dd>
        <dt>Tag signatures</dt><dd>${git.signed_tags_required ? 'Required (<span class="mono">VEYRS_UPDATE_GIT_ALLOWED_SIGNERS</span>)' : 'Not required — set <span class="mono">VEYRS_UPDATE_GIT_ALLOWED_SIGNERS</span> to require them'}</dd>
        ${git.checked_at ? `<dt>Last checked</dt><dd>${fmtDate(git.checked_at)}${git.cached ? ' <span class="small muted">(cached)</span>' : ''}</dd>` : ''}
        ${git.error ? `<dt>Note</dt><dd class="small">${esc(git.error)}</dd>` : ''}
        <dt>Can be applied here</dt><dd>${git.can_apply ? 'Yes' : 'No'} — <span class="small">${esc(git.reason || '')}</span></dd>
      </dl>
      ${git.can_apply ? `<div class="row mt-3"><button class="btn btn-sm btn-primary" id="upd-git">Update to v${esc(git.latest)}…</button></div>` : ''}
      ${gitOff ? offNote('The git repository is switched off by the update method above.') : ''}
      ${gs.locked
        ? `<p class="small mt-3">The repository is pinned on the host by <span class="mono">VEYRS_UPDATE_GIT_URL</span> in
            <span class="mono">.env</span>; remove it there to set the repository here.</p>`
        : `<form id="git-src" class="form-stack mt-4">
        <h3 class="mt-0">Repository</h3>
        <div class="field"><label for="gs-url">Repository URL</label>
          <input id="gs-url" name="url" value="${esc(gs.url || '')}" placeholder="https://git.example.com/security/veyrs.git" spellcheck="false" autocomplete="off">
          <p class="small muted mt-0">https:// (recommended) or ssh://. Empty = no repository. Tags must be named
            <span class="mono">v&lt;version&gt;</span>, for example <span class="mono">v0.44.0</span>.</p></div>
        <div class="field"><label for="gs-token">Access token${gs.has_token ? ' <span class="pill st-succeeded">stored</span>' : ''}</label>
          <input id="gs-token" name="token" type="password" autocomplete="new-password" placeholder="${gs.has_token ? 'Leave empty to keep the stored token' : 'Only for a private repository'}">
          ${gs.has_token ? '<label class="inline small"><input type="checkbox" name="clear_token"> Remove the stored token</label>' : ''}
          <p class="small muted mt-0">Kept encrypted and never shown again. Sent to the server as the password of HTTP Basic
            authentication.</p></div>
        <div class="field"><label for="gs-signers">Allowed signers (optional)</label>
          <textarea id="gs-signers" name="allowed_signers" rows="3" spellcheck="false" placeholder="release@yourcompany ssh-ed25519 AAAAC3Nza…">${esc(gs.allowed_signers || '')}</textarea>
          <p class="small muted mt-0">OpenSSH <span class="mono">allowed_signers</span> lines. With them, a tag is installed only if its
            signature (<span class="mono">git tag -s</span>, SSH format) verifies against one of these keys.</p></div>
        <div class="row gap-2"><button class="btn btn-sm btn-primary">Save the repository</button>
          ${gs.updated_by ? `<span class="small muted">Last changed by ${esc(gs.updated_by)}${gs.updated_at ? ' on ' + fmtDate(gs.updated_at) : ''}.</span>` : ''}</div>
      </form>`}
    </div>`;
  body.innerHTML = methodCard + `
    <div class="card mt-4${pkgOff ? ' is-off' : ''}">
      <div class="row row-split">
        <div><h2 class="mt-0">${st.update_available ? 'An update is available' : 'Software update'}</h2>
          <p class="small muted measure">Releases are verified by signature (<span class="mono">SHA256SUMS.sig</span>)
            against the release key shipped with this installation. Applying one only queues it: a root service on this
            host downloads, verifies, backs up, installs and checks health. The API restarts during the install.</p></div>
        <span class="pill ${st.update_available ? 'st-warn' : 'st-succeeded'} nowrap">${st.update_available ? 'Update available' : 'Up to date'}</span>
      </div>
      <dl class="kv mt-3">
        <dt>Installed</dt><dd class="mono">${esc(st.current)}</dd>
        <dt>Latest release</dt><dd>${latest}${signed}</dd>
        <dt>Release notes</dt><dd>${notes}</dd>
        <dt>Install mode</dt><dd>${esc(modes[st.mode] || st.mode)}</dd>
        <dt>Last checked</dt><dd>${fmtDate(chk.checked_at)}${chk.cached ? ' <span class="small muted">(cached)</span>' : ''}</dd>
        ${chk.error ? `<dt>Check failed</dt><dd class="small">${esc(chk.error)}</dd>` : ''}
        <dt>Can be applied here</dt><dd>${st.can_apply ? 'Yes' : 'No'} — <span class="small">${esc(st.reason)}</span></dd>
      </dl>
      ${st.command ? `<p class="small mt-3">On the Docker host, run:</p><pre class="mono small">${esc(st.command)}</pre>` : ''}
      <div class="row" style="margin-top:14px;gap:8px">
        <button class="btn btn-sm" id="upd-refresh">Check now</button>
        ${st.can_apply ? `<button class="btn btn-sm btn-primary" id="upd-apply">Apply ${esc(st.latest)}…</button>` : ''}
      </div>
      ${pkgOff ? offNote('Signed packages are switched off by the update method above.') : ''}
    </div>
    <div class="card mt-4${pkgOff ? ' is-off' : ''}">
      <h2>Install from a local copy</h2>
      <p class="small muted measure">For a host that cannot reach GitHub, or one that must not. Copy the files of
        a release — <span class="mono">SHA256SUMS</span>, <span class="mono">SHA256SUMS.sig</span>,
        <span class="mono">veyrs-setup.sh</span>, <span class="mono">veyrs-&lt;version&gt;-src.tar.gz</span> and
        <span class="mono">veyrs-&lt;version&gt;-wheels-x86_64.tar.gz</span> (the Python packages; without it the update
        needs PyPI) — then upload them here, or put them in the local update directory
        (a USB disk or a share mounted there). Nothing is trusted because of where it came from: the signature is checked
        against the release key of this installation, here and again by the root updater before it installs.</p>
      <p class="small muted measure">The <span class="mono">veyrs-&lt;version&gt;-update.tar</span> package can also be
        uploaded as it is: only the release files inside it are kept. On Docker it keeps its images too,
        and the host updater installed with 0.56.0 applies it.</p>
      <dl class="kv mt-2">
        <dt>Local update directory</dt><dd>${st.local_dir ? `<span class="mono">${esc(st.local_dir)}</span>` : '<span class="muted">not set — <span class="mono">VEYRS_UPDATE_LOCAL_DIR</span> in .env (not under /home or /root: the API cannot read those)</span>'}</dd>
        <dt>Uploads are kept in</dt><dd class="mono small">${esc(st.upload_dir || '—')}</dd>
      </dl>
      ${table([
        { label: 'Version', cell: i => `<span class="mono">${esc(i.version)}</span>` },
        { label: 'From', cell: i => `${i.origin === 'upload' ? 'Uploaded here' : 'Local directory'}<div class="small muted mono">${esc(i.path)}</div>` },
        { label: 'Files', cell: i => `${fmtNum(i.files.length)} · ${(i.bytes / 1048576).toFixed(1)} MB${i.has_wheels ? '' : ' <span class="pill st-warn" title="Without the wheelhouse the update downloads the Python packages from PyPI">no wheels</span>'}` },
        { label: 'Signature', cell: i => `<span class="pill ${i.verification === 'signed' ? 'st-succeeded' : i.verification === 'host' ? 'st-ok' : 'st-failed'}" title="${esc(i.verification_detail || '')}">${esc(i.verification === 'signed' ? 'verified' : i.verification === 'host' ? 'checked by the host' : i.verification)}</span>` },
        { label: 'Apply', cell: i => i.can_apply
            ? `<button class="btn btn-sm btn-primary" data-apply="${esc(i.version)}" data-src="${esc(i.origin)}">Apply ${esc(i.version)}…</button>`
            : `<span class="small">${esc(i.reason || '')}</span>` },
        { label: '', cell: i => i.origin === 'upload' ? `<button class="btn btn-sm" data-del="${esc(i.version)}">Delete</button>` : '' },
      ], st.local || [], { emptyTitle: 'No local copy found', emptyHint: 'Upload a release below, or fill the local update directory.' })}
      <div class="mt-3">
        <label>Upload the files of ONE release</label>
        <input type="file" id="upd-files" multiple>
        <div class="row" style="gap:8px;margin-top:8px;align-items:center">
          <button class="btn btn-sm" id="upd-upload">Upload</button>
          <span class="small muted" id="upd-progress"></span>
        </div>
      </div>
    </div>
    ${gitCard}
    <div class="card mt-4">
      <h2>Recent updates</h2>
      ${hist.length ? hist.map(h => `
        <details style="margin-bottom:8px">
          <summary>${runPill(h)} ${esc(h.from_version || '?')} → ${esc(h.target_version || '?')}
            <span class="small muted">${fmtDate(h.started_at)}${h.requested_by ? ' · ' + esc(h.requested_by) : ''}</span></summary>
          ${h.error ? `<p class="small">${esc(h.error)}</p>` : ''}
          ${table([
            { label: 'Step', cell: s => esc(s.name) },
            { label: 'Result', cell: s => s.ok ? '<span class="pill st-succeeded">ok</span>' : '<span class="pill st-failed">failed</span>' },
            { label: 'Detail', cell: s => `<span class="small">${esc(s.detail)}</span>` },
            { label: 'At', cell: s => fmtDate(s.at) },
          ], h.steps || [], { emptyTitle: 'No steps recorded' })}
        </details>`).join('') : '<p class="small muted">No update has run on this installation yet.</p>'}
    </div>`;
  $('#upd-refresh', body).onclick = () => adminSoftwareUpdate(body, true);
  $$('[data-method]', body).forEach(b => { b.onclick = async () => {
    if (b.dataset.method === m.method) return;
    try {
      await put('/admin/updates/methods', { method: b.dataset.method });
      ok('Update method: ' + b.textContent + '.');
      adminSoftwareUpdate(body);
    } catch (e) { err(e.detail); }
  }; });
  const gsForm = $('#git-src', body);
  if (gsForm) gsForm.onsubmit = async e => {
    e.preventDefault();
    const f = e.target;
    try {
      await put('/admin/updates/git', { url: f.url.value.trim(), token: f.token.value || null,
        clear_token: !!(f.clear_token && f.clear_token.checked), allowed_signers: f.allowed_signers.value });
      ok('Repository saved.');
      adminSoftwareUpdate(body, true);
    } catch (ex) { err(ex.detail); }
  };
  const gitBtn = $('#upd-git', body);
  if (gitBtn) gitBtn.onclick = async () => {
    const yes = await modal({
      title: `Update VEYRS to v${git.latest} from the git repository?`,
      body: `<p class="small">The root updater clones tag <span class="mono">v${esc(git.latest)}</span> of
               <span class="mono">${esc(git.url || '')}</span>${esc(tr(git.signed_tags_required
                 ? ', refuses it unless the tag signature verifies, checks the version it declares, runs the pre-update backup, re-runs the installer and checks that'
                 : ', checks the version it declares, runs the pre-update backup, re-runs the installer and checks that'))}
               <span class="mono">/healthz</span> reports ${esc(git.latest)}.</p>
             <p class="small muted">The API restarts during the install. The outcome appears under Recent updates.</p>`,
      actions: [{ label: 'Queue the update' }],
    });
    if (!yes) return;
    try { await post('/admin/updates/apply', { version: git.latest, source: 'git' }); ok('Update queued.'); adminSoftwareUpdate(body); }
    catch (e) { err(e.detail); }
  };
  $$('[data-apply]', body).forEach(b => { b.onclick = async () => {
    const v = b.dataset.apply, src = b.dataset.src;
    const yes = await modal({
      title: tr(src === 'upload' ? 'Update VEYRS to {version} from the uploaded copy?' : 'Update VEYRS to {version} from the local copy?', { version: v }),
      body: `<p class="small">${esc(tr(b.closest('tr')?.textContent.includes('no wheels')
               ? 'The root updater copies the files into its own directory, refuses them unless the signature verifies, runs the pre-update backup, re-runs the installer and checks that'
               : 'The root updater copies the files into its own directory, refuses them unless the signature verifies, runs the pre-update backup, re-runs the installer with the bundled Python packages (no PyPI) and checks that'))}
               <span class="mono">/healthz</span> reports ${esc(v)}.</p>
             <p class="small muted">The API restarts during the install. The outcome appears under Recent updates.</p>`,
      actions: [{ label: 'Queue the update' }],
    });
    if (!yes) return;
    try { await post('/admin/updates/apply', { version: v, source: src }); ok('Update queued.'); adminSoftwareUpdate(body); }
    catch (e) { err(e.detail); }
  }; });
  $$('[data-del]', body).forEach(b => { b.onclick = async () => {
    try { await del('/admin/updates/uploads/' + encodeURIComponent(b.dataset.del)); ok('Uploaded copy deleted.'); adminSoftwareUpdate(body); }
    catch (e) { err(e.detail); }
  }; });
  $('#upd-upload', body).onclick = async () => {
    const files = [...($('#upd-files', body).files || [])];
    const prog = $('#upd-progress', body);
    if (!files.length) { err('Choose the release files first.'); return; }
    const button = $('#upd-upload', body);
    button.disabled = true;
    try {
      const { upload_id, chunk_bytes } = await post('/admin/updates/uploads');
      const total = files.reduce((n, f) => n + f.size, 0);
      let sent = 0;
      for (const f of files) {
        for (let off = 0; off < f.size; off += chunk_bytes) {
          const part = f.slice(off, Math.min(f.size, off + chunk_bytes));
          await api(`/admin/updates/uploads/${upload_id}/${encodeURIComponent(f.name)}?offset=${off}&total=${f.size}`,
                    { method: 'PUT', body: part });
          sent += part.size;
          prog.textContent = `${f.name}: ${Math.round(100 * sent / total)} %`;
        }
      }
      const item = await post(`/admin/updates/uploads/${upload_id}/finish`);
      prog.textContent = '';
      (['signed', 'host'].includes(item.verification) ? ok : err)(`Release ${item.version} uploaded: ${item.verification_detail || item.verification}`);
      adminSoftwareUpdate(body);
    } catch (e) { prog.textContent = ''; err(e.detail); }
    finally { button.disabled = false; }
  };
  const apply = $('#upd-apply', body);
  if (apply) apply.onclick = async () => {
    const yes = await modal({
      title: `Update VEYRS to ${st.latest}?`,
      body: `<p class="small">The root updater will download release <span class="mono">${esc(st.latest)}</span>,
               refuse it unless its signature verifies, run the pre-update backup, re-run the installer and
               check that <span class="mono">/healthz</span> reports the new version.</p>
             <p class="small muted">The API restarts during the install: this console will be unavailable
               for a few minutes. The outcome appears under Recent updates.</p>`,
      actions: [{ label: 'Queue the update' }],
    });
    if (!yes) return;
    try {
      await post('/admin/updates/apply', { version: st.latest });
      ok('Update queued. The root updater has taken it over.');
      adminSoftwareUpdate(body);
    } catch (e) { err(e.detail); }
  };
}

/* ── Administration → Password policy (0.44.0) ──────────────────────────
   services/password_policy.py. Explained field by field; read-only without
   settings:admin. Applies to passwords VEYRS keeps, not to directory, RADIUS
   or SSO accounts. */
async function adminPasswordPolicy(body) {
  let st;
  try { st = await get('/password-policy'); }
  catch (e) { body.innerHTML = `<div class="card"><p class="muted">${esc(e.detail || e.message)}</p></div>`; return; }
  const p = st.policy, edit = can('settings:admin');
  const dis = edit ? '' : ' disabled';
  const chk = (name, label, help) => `<div class="field"><label class="inline"><input type="checkbox" name="${name}"${p[name] ? ' checked' : ''}${dis}> ${label}</label>
      <p class="small muted mt-0">${help}</p></div>`;
  body.innerHTML = `
    <div class="card">
      <h2 class="mt-0">What people are asked for today</h2>
      <p class="small">${esc(st.rules.join('; '))}.</p>
      <p class="small muted">These rules apply to passwords VEYRS keeps itself. Accounts that sign in through your directory, RADIUS
        or single sign-on follow the rules of that system. A new rule is checked the next time a password is set; an
        expiry takes effect at the next sign-in or session renewal.</p>
      ${st.accounts ? `<dl class="kv mt-2"><dt>Accounts these rules reach</dt><dd>${fmtNum(st.accounts.local)} with a password kept by VEYRS
          (${fmtNum(st.accounts.other)} more sign in through a directory or single sign-on)</dd>
        <dt>Expiring soon</dt><dd>${fmtNum(st.accounts.expiring)}</dd>
        <dt>Expired</dt><dd>${fmtNum(st.accounts.expired)}</dd>
        <dt>Change required by an administrator</dt><dd>${fmtNum(st.accounts.must_change)}</dd></dl>
        <p class="small muted">Who exactly: the Password column under Users.</p>` : ''}
    </div>
    <form id="pp-form" class="card mt-4 form-stack">
      <h2 class="mt-0">Length and content</h2>
      <div class="field"><label for="pp-len">Minimum length</label>
        <input id="pp-len" name="min_length" type="number" min="${st.floor}" max="128" value="${esc(p.min_length)}" style="max-width:140px"${dis}>
        <p class="small muted mt-0">Length is what makes a password hard to guess. This installation never accepts fewer than ${esc(st.floor)}
          (<span class="mono">VEYRS_PASSWORD_MIN_LENGTH</span>); you can ask for more.</p></div>
      ${chk('require_uppercase', 'Require an upper-case letter', 'A–Z at least once.')}
      ${chk('require_lowercase', 'Require a lower-case letter', 'a–z at least once.')}
      ${chk('require_digit', 'Require a digit', '0–9 at least once.')}
      ${chk('require_symbol', 'Require a symbol', 'Anything that is not a letter or a digit, such as ! or #.')}
      <p class="small muted">Current guidance (NIST SP 800-63B) prefers length over these character rules: they tend to produce
        predictable passwords such as “Password1!”. Turn them on when an audit requires them.</p>
      ${chk('forbid_personal', 'Refuse passwords that contain the person’s name, user name or e-mail address', 'Parts of four letters or more are checked.')}
      <h2 class="mt-4">Reuse and age</h2>
      <div class="field"><label for="pp-hist">Previous passwords that may not be reused</label>
        <input id="pp-hist" name="history" type="number" min="0" max="24" value="${esc(p.history)}" style="max-width:140px"${dis}>
        <p class="small muted mt-0">0 = no check. With 5, a new password may not be any of the last 5 (the current one included).</p></div>
      <div class="field"><label for="pp-age">Maximum age (days)</label>
        <input id="pp-age" name="max_age_days" type="number" min="0" max="3650" value="${esc(p.max_age_days)}" style="max-width:140px"${dis}>
        <p class="small muted mt-0">0 = passwords do not expire (the current recommendation, unless one is known to be leaked). With a
          value, a password older than that opens only the change-password screen, and an open session stops renewing: the
          person is asked to sign in and choose a new one. Switching it on starts every clock today, so nobody expires at once.</p></div>
      <div class="field"><label for="pp-warn">Warn this many days before</label>
        <input id="pp-warn" name="warn_days" type="number" min="0" max="90" value="${esc(p.warn_days)}" style="max-width:140px"${dis}>
        <p class="small muted mt-0">From then on the console shows “Password expires in N days” and My account the date. Must be
          fewer than the maximum age; 0 = no warning.</p></div>
      <h2 class="mt-4">Forgotten passwords</h2>
      ${chk('self_service_reset', 'Let people reset a forgotten password with a code sent to their e-mail address',
        'The code is eight digits, valid for 15 minutes, works once, and five wrong tries burn it. Off: only an administrator can set a new password.')}
      ${edit ? '<div><button class="btn btn-primary">Save the policy</button></div>' : '<p class="small muted">Changing the policy needs <em>settings:admin</em>.</p>'}
    </form>`;
  const form = $('#pp-form', body);
  if (edit) form.onsubmit = async e => {
    e.preventDefault();
    const f = e.target;
    const payload = { min_length: Number(f.min_length.value), history: Number(f.history.value),
      max_age_days: Number(f.max_age_days.value), warn_days: Number(f.warn_days.value) };
    ['require_uppercase', 'require_lowercase', 'require_digit', 'require_symbol', 'forbid_personal', 'self_service_reset']
      .forEach(k => { payload[k] = f[k].checked; });
    try { await put('/password-policy', payload); ok('Password policy saved.'); adminPasswordPolicy(body); }
    catch (ex) { err(ex.detail); }
  };
}

/* ── Administration → Installed software ──────────────────────────────
   What this node runs: the platform components (with the version the binary
   reports AND the one the package manager records -- the second is what an
   advisory names) and every Python package in the API's interpreter, checked
   against the lock in requirements.txt. Drift is flagged, because two app
   nodes on different packages is how a failover serves different code.
   Platform administrators only; read-only. */
async function adminInstalledSoftware(body, refresh = false) {
  let inv;
  try { inv = await get('/admin/system/software' + (refresh ? '?refresh=true' : '')); }
  catch (e) {
    body.innerHTML = `<div class="card"><h2>Installed software</h2><p class="muted">${e.status === 403
      ? 'Only a platform administrator can see what this installation runs: versions of every component are reconnaissance data.' + PLATFORM_HINT
      : 'Could not read the inventory: ' + esc(e.detail || e.message)}</p></div>`;
    return;
  }
  const n = inv.node || {}, s = inv.summary || {};
  const modes = { native: 'Native (install.sh)', docker: 'Docker', git: 'Git checkout (git deploy)', unknown: 'Unknown' };
  const compState = { ok: ['st-succeeded', 'found'], no_version: ['st-warn', 'no version'],
    not_found: ['st-neutral', 'not installed'], unreachable: ['st-failed', 'unreachable'] };
  const pkgState = { ok: ['st-succeeded', 'matches lock'], differs: ['st-failed', 'differs from lock'],
    not_in_lock: ['st-warn', 'not in lock'], missing: ['st-failed', 'missing'],
    tooling: ['st-neutral', 'venv tooling'], no_lock: ['st-neutral', 'no lock file'],
    application: ['st-neutral', 'this application'] };
  const pill = (map, k) => { const [c, l] = map[k] || ['st-neutral', k]; return `<span class="pill ${c}">${esc(l)}</span>`; };
  const pkgs = inv.python_packages || [];
  body.innerHTML = `
    <div class="card">
      <div class="row row-split">
        <div><h2 class="mt-0">This node</h2>
          <p class="small muted measure">What the node that answered this page runs. Behind the proxy that is the
            primary node unless it is down; check each node before a failover test. Python packages are compared with the
            lock (<span class="mono">requirements.txt</span>): a difference is drift, not a preference.</p></div>
        <span class="pill ${s.drift ? 'st-failed' : 'st-succeeded'} nowrap">${s.drift ? esc(tr('{n} drifted', { n: fmtNum(s.drift) })) : 'Matches the lock'}</span>
      </div>
      <dl class="kv mt-3">
        <dt>Node</dt><dd class="mono">${esc(n.hostname || '—')}</dd>
        <dt>VEYRS</dt><dd><span class="mono">${esc(n.veyrs_version || '—')}</span>${n.revision ? ` <span class="small muted">commit ${esc(n.revision)}</span>` : ''}</dd>
        <dt>Install mode</dt><dd>${esc(modes[n.install_mode] || n.install_mode || '—')}</dd>
        <dt>Operating system</dt><dd>${esc(n.os || '—')} <span class="small muted">kernel ${esc(n.kernel || '?')} · ${esc(n.architecture || '?')}</span></dd>
        <dt>Python</dt><dd><span class="mono">${esc(n.python || '—')}</span> <span class="small muted mono">${esc(n.python_executable || '')}</span></dd>
        <dt>Package manager</dt><dd>${esc(n.package_manager || 'none found')}</dd>
        <dt>Generated</dt><dd>${fmtDate(inv.generated_at)}${inv.cached ? ' <span class="small muted">(cached)</span>' : ''}</dd>
      </dl>
      <div class="row mt-4"><button class="btn btn-sm" id="inv-refresh">Re-read now</button></div>
    </div>
    <div class="card mt-4">
      <h2>Platform components</h2>
      <p class="small muted measure">"Running" is what the binary or server reports; "Package" is what the
        package manager has on record — the version a security advisory names. PostgreSQL and Redis may live on another host.</p>
      ${table([
        { label: 'Component', cell: c => `<strong>${esc(c.name)}</strong>${c.host ? `<div class="small muted mono">${esc(c.host)}</div>` : ''}` },
        { label: 'Running', cell: c => c.version ? `<span class="mono">${esc(c.version)}</span>` : '<span class="muted">—</span>' },
        { label: 'Package', cell: c => c.package ? `<span class="mono small">${esc(c.package)} ${esc(c.package_version || '')}</span>` : '<span class="muted small">—</span>' },
        { label: 'State', cell: c => pill(compState, c.state) },
        { label: 'Used by', cell: c => `<span class="small">${esc(c.used_by || '')}</span>` },
      ], inv.components || [], { emptyTitle: 'No components measured' })}
    </div>
    <div class="card mt-4">
      <h2>Scan agents</h2>
      <p class="small muted measure">The scanners run on each agent's own host, so their versions are the ones the
        agent declared when it last registered — not measured from here.</p>
      ${(inv.agents || []).length ? table([
        { label: 'Agent', cell: a => `<strong>${esc(a.name)}</strong>${a.hostname ? `<div class="small muted mono">${esc(a.hostname)}</div>` : ''}` },
        { label: 'Agent version', cell: a => a.agent_version ? `<span class="mono">${esc(a.agent_version)}</span>` : '<span class="muted">—</span>' },
        { label: 'Tools', cell: a => (a.tools || []).map(t => `<span class="mono small">${esc(t.name)} ${esc(t.version || '?')}</span>${t.enabled ? '' : ' <span class="small muted">(off)</span>'}`).join('<br>') || '<span class="muted small">none declared</span>' },
        { label: 'Last heartbeat', cell: a => a.disabled ? '<span class="pill st-neutral">disabled</span>' : fmtDate(a.last_heartbeat_at) },
      ], inv.agents) : '<p class="small muted">No agent is registered in this organization.</p>'}
    </div>
    <div class="card mt-4">
      <h2>Python packages <span class="small muted">${fmtNum(s.python_packages || 0)} installed · ${fmtNum(s.direct || 0)} direct</span></h2>
      <p class="small muted measure">Every distribution in the interpreter that runs the API, not a curated subset.
        <em>Direct</em> = declared in <span class="mono">pyproject.toml</span>; the rest are what those pull in. Packages are
        updated with a VEYRS release, never one by one: the lock is tested as a whole.</p>
      ${table([
        { label: 'Package', cell: p => `<span class="mono">${esc(p.name)}</span>${p.direct ? ' <span class="pill st-neutral">direct</span>' : ''}${p.summary ? `<div class="small muted">${esc(p.summary)}</div>` : ''}` },
        { label: 'Installed', cell: p => p.version ? `<span class="mono">${esc(p.version)}</span>` : '<span class="muted">—</span>' },
        { label: 'Lock', cell: p => p.locked ? `<span class="mono small">${esc(p.locked)}</span>` : '<span class="muted small">—</span>' },
        { label: 'State', cell: p => pill(pkgState, p.state) },
        { label: 'Licence', cell: p => `<span class="small">${esc(p.license || '—')}</span>` },
      ], pkgs, { emptyTitle: 'No packages found' })}
    </div>`;
  $('#inv-refresh', body).onclick = () => adminInstalledSoftware(body, true);
}

/* ── Configure → Platform → Web certificate ─────────────────────────────────
   The certificate VEYRS itself serves. Three steps, in this order on the page:
   request (the key is generated on the server and never leaves it), attach
   what the CA signed (every check shown), install (each app node's root
   veyrs-tls-sync.timer applies it and reports back below). Platform
   administrators only (services/web_tls.py). */
const WEBTLS_NODE = { applied: ['st-succeeded', 'Serving HTTPS'], off: ['st-neutral', 'HTTP only'],
  not_configured: ['st-warn', 'nginx not prepared'], error: ['st-failed', 'Error'],
  not_reporting: ['st-failed', 'Not reporting'],
  /* Docker stack (0.57.0): the console container is loading the files / serves
     them on its container port while the host publishes no HTTPS port. */
  pending: ['st-warn', 'Loading'], not_published: ['st-warn', 'Not published'] };
const WEBTLS_RUN = { running: ['st-warn', 'running'], succeeded: ['st-succeeded', 'done'],
  failed: ['st-failed', 'failed'], refused: ['st-failed', 'refused'] };
const WEBTLS_CHECK = { pass: ['st-succeeded', 'pass'], warn: ['st-warn', 'warning'], fail: ['st-failed', 'fail'] };
let webTlsPoll = null;
const WEBTLS_PATH_LS = 'veyrs.webcert.path';

function webTlsChecks(checks) {
  if (!(checks || []).length) return '';
  return table([
    { label: 'Check', cell: c => `<strong>${esc(c.check)}</strong>` },
    { label: 'Result', cell: c => { const [k, l] = WEBTLS_CHECK[c.result] || ['st-neutral', c.result]; return `<span class="pill ${k}">${esc(l)}</span>`; } },
    { label: 'Detail', cell: c => `<span class="small">${esc(c.detail)}</span>` },
  ], checks);
}
function webTlsExpiry(c) {
  if (!c || !c.not_after) return '—';
  const k = c.expiry === 'expired' ? 'st-failed' : c.expiry === 'expiring' ? 'st-warn' : 'st-succeeded';
  const l = c.expiry === 'expired' ? 'expired' : `${fmtNum(c.days_left)} days left`;
  return `${fmtDay(c.not_after)} <span class="pill ${k}">${esc(l)}</span>`;
}
async function fileAsText(file) {
  const buf = await file.arrayBuffer();
  const text = new TextDecoder('ascii').decode(buf);
  if (text.includes('-----BEGIN')) return text;
  const bytes = new Uint8Array(buf); let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);           // DER / PKCS#12: the API takes base64
}

async function adminWebCertificate(body) {
  if (webTlsPoll) { clearTimeout(webTlsPoll); webTlsPoll = null; }
  let st;
  try { st = await get('/admin/web-certificate'); }
  catch (e) {
    body.innerHTML = `<div class="card"><h2>Web certificate</h2><p class="muted">${e.status === 403
      ? 'Only a platform administrator can manage the certificate VEYRS serves: whoever controls it can impersonate VEYRS to every user.' + PLATFORM_HINT
      : 'Could not read the web certificate state: ' + esc(e.detail || e.message)}</p></div>`;
    return;
  }
  const a = st.active, nodes = st.nodes || [];
  const dep = st.deployment || {}, docker = dep.mode === 'docker';
  const allSynced = nodes.length > 0 && nodes.every(n => n.in_sync);
  /* "Installing…" only while something is actually installing it. With no node
     reporting at all (a Docker stack older than 0.57.0, a host without the
     timer) nothing ever will, and the page says so instead of waiting forever. */
  const broken = nodes.some(n => ['error', 'not_reporting', 'not_configured'].includes(n.state));
  const head = !a ? ['st-neutral', 'No certificate installed']
    : allSynced ? ['st-succeeded', 'Serving HTTPS']
    : !nodes.length ? ['st-failed', 'Not served: nothing installs it']
    : broken ? ['st-failed', 'Not served: see App nodes']
    : nodes.some(n => n.state === 'not_published') ? ['st-warn', 'Not published on the host']
    : ['st-warn', 'Installing…'];
  const pub = dep.publish || null;
  const pubRunning = !!(pub && pub.state === 'running') || (dep.pending || []).length > 0;
  const firstName = a ? ((a.names || []).find(n => !n.startsWith('*.') && !/^[0-9.:]+$/.test(n)) || '') : '';
  const bindNow = dep.https_bind || '0.0.0.0:443';
  const urlFor = bind => { const p = (bind.split(':')[1] || '443'); return firstName ? `https://${firstName}${p === '443' ? '' : ':' + p}` : ''; };
  const keyOpts = (st.key_types || []).map(k => `<option value="${esc(k.value)}" ${k.value === st.default_key_type ? 'selected' : ''}>${esc(k.label)}</option>`).join('');
  const pendingOpts = (st.pending || []).map(p => `<option value="${esc(p.id)}">${esc(p.common_name)} (${esc(p.key_label)}, ${fmtDay(p.created_at)})</option>`).join('');
  /* Two ways in (0.42.0, owner request): A = CSR generated here and signed by
     the operator's CA, B = certificate + key brought from elsewhere. The
     choice is remembered per browser; a request waiting for its certificate
     always opens on A, where it is. */
  let path = 'csr';
  try { if (localStorage.getItem(WEBTLS_PATH_LS) === 'import') path = 'import'; } catch { /* private mode */ }
  if ((st.pending || []).length) path = 'csr';
  body.innerHTML = `
    <div class="card">
      <div class="row row-split">
        <div><h2 class="mt-0">Current certificate</h2>
          <p class="small muted measure">${docker
            ? 'The certificate VEYRS presents on HTTPS. On this Docker install the console container serves it, and the host publishes it on the port set under HTTPS on this host below. Get one below in either of two ways. Either way its private key is kept sealed like every other credential and is never shown or downloaded again.'
            : 'The certificate VEYRS presents on HTTPS (port 443 of every app node: console, documentation and product site). Get one below in either of two ways. Either way its private key is kept sealed like every other credential and is never shown or downloaded again.'}</p></div>
        <span class="pill ${head[0]} nowrap">${head[1]}</span>
      </div>
      ${a ? `<dl class="kv mt-3">
          <dt>Names</dt><dd class="mono small">${esc((a.names || []).join(', '))}</dd>
          <dt>Subject</dt><dd class="mono small">${esc(a.subject)}</dd>
          <dt>Issued by</dt><dd class="mono small">${esc(a.issuer)}</dd>
          <dt>Valid until</dt><dd>${webTlsExpiry(a)}</dd>
          <dt>Key</dt><dd>${esc(tr(a.source === 'csr' ? '{key} · generated by VEYRS' : '{key} · imported', { key: a.key_label }))}</dd>
          <dt>SHA-256</dt><dd class="mono small">${esc(a.fingerprint)}</dd>
          <dt>Installed</dt><dd>${a.activated_by ? esc(tr('{date} by {who}', { date: fmtDate(a.activated_at), who: a.activated_by })) : fmtDate(a.activated_at)}</dd>
        </dl>
        <div class="row mt-3"><button class="btn btn-sm btn-danger" id="wt-uninstall">Stop serving HTTPS</button></div>`
      : `<p class="small mt-3">Nothing is installed: every node serves plain HTTP only. Get a certificate below, then install it.</p>`}
    </div>

    <div class="card mt-4">
      <h2 class="mt-0">Get a certificate</h2>
      <p class="small muted measure">Choose how. Whichever way it arrives, VEYRS checks it before it can be installed:
        names, dates, key, signature, usage (server authentication) and the chain of trust. A failing check says why and
        nothing is stored.</p>
      <div class="wt-paths mt-3" role="radiogroup" aria-label="How to get the certificate">
        <button type="button" role="radio" class="wt-path" data-path="csr" aria-checked="${path === 'csr'}">
          <span class="wt-path-title">A · Request it here, sign it with your CA <span class="pill st-ok">Recommended</span></span>
          <span class="small muted">VEYRS generates the private key and a CSR. Your CA (corporate or public) signs the
            CSR and you upload the certificate it returns. The private key never leaves VEYRS.</span>
        </button>
        <button type="button" role="radio" class="wt-path" data-path="import" aria-checked="${path === 'import'}">
          <span class="wt-path-title">B · Upload a certificate and its private key</span>
          <span class="small muted">For a certificate issued elsewhere: a PEM certificate with its private key, or a
            PKCS#12 file (.pfx, .p12). The key is sealed on arrival.</span>
        </button>
      </div>

      <div class="wt-pane" data-pane="csr"${path === 'csr' ? '' : ' hidden'}>
        <h3 class="mt-4">1 · Generate the key and the request</h3>
        <p class="small muted measure">The common name and every extra name must be the names users type to reach VEYRS
          (and the node names, if anything connects to a node directly). Browsers only read the names list (SAN), which
          VEYRS fills with all of them.</p>
        <form id="wt-req" class="mt-3">
          <label>Common name</label><input name="common_name" required maxlength="253" value="${esc(location.hostname)}">
          <label class="mt-3">Extra names (one per line: host names or IP addresses)</label>
          <textarea name="extra_names" rows="3" class="mono small"></textarea>
          <label class="mt-3">Key</label><select name="key_type">${keyOpts}</select>
          <label class="mt-3">Organization (optional)</label><input name="organization" maxlength="64">
          <label class="mt-3">Organizational unit (optional)</label><input name="organizational_unit" maxlength="64">
          <label class="mt-3">City (optional)</label><input name="locality" maxlength="64">
          <label class="mt-3">State or province (optional)</label><input name="state" maxlength="64">
          <label class="mt-3">Country (optional, two letters)</label><input name="country" maxlength="2">
          <button class="btn btn-primary mt-3" type="submit">Generate key and request</button>
        </form>
        <h3 class="mt-4">2 · Have the CSR signed</h3>
        <p class="small muted measure">Download the CSR and submit it to your CA. It is public: names and public key only.</p>
        ${(st.pending || []).length ? table([
          { label: 'Names', cell: p => `<span class="mono small">${esc(p.requested_names.join(', '))}</span>` },
          { label: 'Key', cell: p => esc(p.key_label) },
          { label: 'Created', cell: p => `${fmtDate(p.created_at)}${p.created_by ? `<div class="small muted">${esc(p.created_by)}</div>` : ''}` },
          { label: '', cell: p => `<span class="nowrap"><button class="btn btn-sm btn-primary" data-csr="${esc(p.id)}" data-cn="${esc(p.common_name)}">Download CSR</button>
              <button class="btn btn-sm" data-showcsr="${esc(p.id)}">Show</button>
              <button class="btn btn-sm btn-danger" data-discard="${esc(p.id)}" data-what="request for ${esc(p.common_name)}">Discard</button></span>` },
        ], st.pending) : '<p class="small muted">No request yet: generate one in step 1.</p>'}
        <h3 class="mt-4">3 · Upload the signed certificate</h3>
        <p class="small muted measure">What the CA returned, ideally with its intermediate chain (a "full chain" file is
          fine). VEYRS finds the request it belongs to by its public key. If your CA is private, import its root in
          <a href="#/admin?tab=truststore">Trust store</a> first.</p>
        ${(st.pending || []).length ? `<form id="wt-attach" class="mt-3">
          <label>Request</label><select name="request_id"><option value="">Find it automatically</option>${pendingOpts}</select>
          <label class="mt-3">Certificate file (.crt, .cer, .pem; PEM or DER)</label><input type="file" name="file" accept=".crt,.cer,.pem,.der">
          <label class="mt-3">Or paste the PEM (certificate, then chain)</label><textarea name="certificate" rows="8" class="mono small" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
          <label class="mt-3">Chain file (optional, if the CA sent it separately)</label><input type="file" name="chain" accept=".crt,.cer,.pem,.p7b">
          <button class="btn btn-primary mt-3" type="submit">Check and attach</button>
        </form>` : '<p class="small muted">Nothing is waiting for a certificate: generate a request in step 1 first.</p>'}
        <div id="wt-checks" class="mt-3"></div>
      </div>

      <div class="wt-pane" data-pane="import"${path === 'import' ? '' : ' hidden'}>
        <h3 class="mt-4">Certificate and private key</h3>
        <p class="small muted measure">Either the PKCS#12 file, or the certificate (PEM, with its chain) and its private
          key (PEM). The passphrase is used once to open the key and is not kept.</p>
        <form id="wt-import" class="mt-3">
        <label>PKCS#12 file (.pfx, .p12)</label><input type="file" name="p12" accept=".pfx,.p12">
        <label class="mt-3">Or certificate (PEM, with chain)</label><textarea name="certificate" rows="5" class="mono small"></textarea>
        <label class="mt-3">and private key (PEM)</label><textarea name="private_key" rows="5" class="mono small" autocomplete="off"></textarea>
        <label class="mt-3">Passphrase (if the key or the file has one)</label><input name="passphrase" type="password" autocomplete="off">
        <button class="btn btn-primary mt-3" type="submit">Check and import</button>
        </form>
        <div id="wt-imp-checks" class="mt-3"></div>
      </div>
    </div>

    <div class="card mt-4">
      <h2>Ready to install</h2>
      <p class="small muted measure">Accepted certificates, from either path. Installing makes one THE certificate of the
        installation; the checks run again at that moment. Each app node writes it, tests nginx's configuration before
        reloading (a refused configuration is rolled back and never reloaded), connects to its own port 443 and reports
        under App nodes.</p>
      ${(st.ready || []).length ? table([
        { label: 'Names', cell: c => `<span class="mono small">${esc((c.names || []).join(', '))}</span>` },
        { label: 'Issued by', cell: c => `<span class="mono small">${esc(c.issuer)}</span>` },
        { label: 'Valid until', cell: c => webTlsExpiry(c) },
        { label: 'Checks', cell: c => { const w = (c.checks || []).filter(x => x.result === 'warn').length; return w ? `<span class="pill st-warn">${esc(tr(w === 1 ? '{n} warning' : '{n} warnings', { n: w }))}</span>` : '<span class="pill st-succeeded">all passed</span>'; } },
        { label: '', cell: c => `<span class="nowrap"><button class="btn btn-sm btn-primary" data-install="${esc(c.id)}">Install</button>
            <button class="btn btn-sm" data-details="${esc(c.id)}">Checks</button>
            <button class="btn btn-sm btn-danger" data-discard="${esc(c.id)}" data-what="certificate ${esc(c.common_name)}">Discard</button></span>` },
      ], st.ready) : '<p class="small muted">No certificate is ready to install.</p>'}
      <div id="wt-inst-checks" class="mt-3"></div>
    </div>

    <div class="card mt-4">
      <div class="row row-split"><h2 class="mt-0">App nodes</h2><button class="btn btn-sm" id="wt-refresh">Refresh</button></div>
      ${docker ? `<p class="small muted measure">What the stack reports after its last check (every 30 seconds, by
        its <span class="mono">tls</span> service). The console container tests the certificate with nginx before
        loading it, and keeps serving what it served if the test fails. "Serving HTTPS" is measured: the
        <span class="mono">tls</span> service connected to the console and compared the certificate it received with the one installed here.</p>`
      : `<p class="small muted measure">What each node reports after its last check (every 30 seconds, by the root
        <span class="mono">veyrs-tls-sync.timer</span>). "Serving HTTPS" is measured: the node connected to its own port
        443 and compared the certificate it received with the one installed here.</p>`}
      ${nodes.length ? table([
        { label: 'Node', cell: n => `<strong class="mono">${esc(n.node)}</strong>${n.nginx_version ? `<div class="small muted">nginx ${esc(n.nginx_version)}</div>` : ''}` },
        { label: 'State', cell: n => { const [k, l] = WEBTLS_NODE[n.state] || ['st-neutral', n.state]; return `<span class="pill ${k}">${esc(l)}</span>${n.redirect_http ? ' <span class="pill st-neutral">HTTP redirects</span>' : ''}`; } },
        { label: 'Detail', cell: n => `<span class="small">${esc(n.state === 'not_reporting' ? `No report for over ${Math.round(st.stale_seconds / 60)} minutes: check systemctl status veyrs-tls-sync.timer on this node. Last report: ${n.detail}` : n.detail)}</span>` },
        { label: 'Last check', cell: n => fmtDate(n.checked_at) },
      ], nodes) : docker ? `<p class="small"><span class="pill st-failed">No report from the stack</span> The
        <span class="mono">tls</span> service that installs the certificate on Docker arrived in 0.57.0. Apply the 0.57.0
        update (Settings → Software update) or run <span class="mono">veyrs-docker up</span>; until then the
        certificate is stored here but not served.</p>`
      : `<p class="small"><span class="pill st-failed">No node has reported</span> Each app node needs the root
        timer <span class="mono">veyrs-tls-sync.timer</span> (installed by <span class="mono">install.sh</span> from 0.41.0).</p>`}
    </div>

    ${docker ? `<div class="card mt-4">
      <h2 class="mt-0">HTTPS on this host</h2>
      <p class="small muted measure">Inside the stack the console answers HTTPS on port 8443. Which address and port of
        this host lead to it is a decision of the Docker host: the host updater (root) checks that the port is free,
        updates <span class="mono">veyrs.env</span>, recreates the stack and puts everything back if the console stops
        answering. Use 0.0.0.0:443 for https://name with no port.</p>
      <dl class="kv mt-3">
        <dt>Published</dt><dd>${dep.https_published
          ? `<span class="mono">${esc(dep.https_bind)}</span> → console:8443`
          : '<span class="pill st-neutral">not published</span>'}</dd>
        <dt>HTTP</dt><dd class="mono small">${esc(dep.http_bind || '—')}</dd>
        <dt>Public URL</dt><dd class="mono small">${esc(dep.public_url || '—')}</dd>
      </dl>
      ${dep.can_publish ? `<div class="form-grid mt-3">
          <label>Publish HTTPS on (address:port)<input id="wt-pub-bind" class="mono" value="${esc(bindNow)}" placeholder="0.0.0.0:443"></label>
          <label>Public URL (links in e-mails)<input id="wt-pub-url" class="mono" value="${esc(urlFor(bindNow))}" placeholder="https://veyrs.example.com"></label>
        </div>
        <label class="row mt-2 small"><input type="checkbox" id="wt-pub-seturl" ${firstName ? 'checked' : ''}> Also make this the public URL</label>
        <div class="row mt-3">
          <button class="btn btn-sm btn-primary" id="wt-publish" ${pubRunning ? 'disabled' : ''}>${dep.https_published ? 'Change' : 'Publish HTTPS'}</button>
          ${dep.https_published ? `<button class="btn btn-sm btn-danger" id="wt-unpublish" ${pubRunning ? 'disabled' : ''}>Stop publishing</button>` : ''}
          ${pubRunning ? '<span class="pill st-warn">The host is applying a change…</span>' : ''}
        </div>`
      : `<p class="small mt-3"><span class="pill st-warn">Not available from the console</span> This Docker host does not
        run <span class="mono">veyrs-docker-updater</span> (installed by <span class="mono">veyrs-setup.sh</span> from 0.56.0). On the host: set
        <span class="mono">VEYRS_HTTPS_BIND=0.0.0.0:443</span> in <span class="mono">veyrs.env</span> and run <span class="mono">veyrs-docker up</span>.</p>`}
      ${pub ? `<h3 class="mt-4">Last change on the host</h3>
        <p class="small">${(() => { const [k, l] = WEBTLS_RUN[pub.state] || ['st-neutral', pub.state]; return `<span class="pill ${k}">${esc(l)}</span>`; })()}
          <span class="mono">${esc(pub.https_bind || '—')}</span> · ${fmtDate(pub.finished_at || pub.started_at)}</p>` + table([
          { label: 'Step', cell: s => `<strong>${esc(s.name)}</strong>` },
          { label: 'Result', cell: s => `<span class="pill ${s.ok ? 'st-succeeded' : 'st-failed'}">${s.ok ? 'ok' : 'failed'}</span>` },
          { label: 'Detail', cell: s => `<span class="small">${esc(s.detail)}</span>` },
        ], pub.steps || []) : ''}
    </div>` : ''}

    <div class="card mt-4">
      <h2>Redirect HTTP to HTTPS</h2>
      <p class="small muted measure">When on, every node answers plain HTTP with a redirect to HTTPS, except
        <span class="mono">/healthz</span>, <span class="mono">/readyz</span> and <span class="mono">/metrics</span> (load balancers and monitoring reach those on
        HTTP). Turn it on only when every user and every proxy in front of VEYRS reaches it on port 443: a proxy that
        still talks HTTP to the nodes would loop.</p>
      <div class="row mt-3">
        <span class="pill ${st.policy.redirect_http ? 'st-succeeded' : 'st-neutral'}">${st.policy.redirect_http ? 'On' : 'Off'}</span>
        <button class="btn btn-sm" id="wt-redirect" ${a ? '' : 'disabled'}>${st.policy.redirect_http ? 'Turn off' : 'Turn on'}</button>
      </div>
    </div>

    ${(st.retired || []).length ? `<div class="card mt-4"><h2>Previous certificates</h2>
      <p class="small muted measure">Kept so a change can be rolled back: install one again to serve it.</p>` + table([
        { label: 'Names', cell: c => `<span class="mono small">${esc((c.names || []).join(', '))}</span>` },
        { label: 'Issued by', cell: c => `<span class="mono small">${esc(c.issuer)}</span>` },
        { label: 'Valid until', cell: c => webTlsExpiry(c) },
        { label: '', cell: c => `<span class="nowrap"><button class="btn btn-sm" data-install="${esc(c.id)}">Install again</button>
            <button class="btn btn-sm btn-danger" data-discard="${esc(c.id)}" data-what="certificate ${esc(c.common_name)}">Discard</button></span>` },
      ], st.retired) + '</div>' : ''}`;

  const all = [].concat(st.ready || [], st.retired || [], a ? [a] : []);
  $$('.wt-path', body).forEach(b => {
    b.onclick = () => {
      $$('.wt-path', body).forEach(x => x.setAttribute('aria-checked', String(x === b)));
      $$('.wt-pane', body).forEach(x => { x.hidden = x.dataset.pane !== b.dataset.path; });
      try { localStorage.setItem(WEBTLS_PATH_LS, b.dataset.path); } catch { /* private mode */ }
    };
  });
  // Each path reports its refused checks next to its own form.
  const showChecks = (e, where = '#wt-checks') => {
    const out = $(where, body);
    const data = e && e.data;
    out.innerHTML = data && data.checks
      ? `<p class="small"><span class="pill st-failed">Not accepted</span> Nothing was stored. Fix the failing checks and upload again.</p>` + webTlsChecks(data.checks)
      : '';
    err(e.detail || e.message);
  };

  const req = $('#wt-req', body);
  req.onsubmit = async e => {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(req).entries());
    try {
      const r = await post('/admin/web-certificate/requests', f);
      ok(`Key and request created for ${r.common_name}. Download the CSR and send it to your CA.`);
      adminWebCertificate(body);
    } catch (ex) { err(ex.detail || ex.message); }
  };

  const att = $('#wt-attach', body);
  if (att) att.onsubmit = async e => {
    e.preventDefault();
    const file = att.file.files[0], chainFile = att.chain.files[0];
    let cert = att.certificate.value.trim();
    if (file && cert) return err('Choose a file or paste PEM, not both.');
    if (file) cert = await fileAsText(file);
    if (!cert) return err('Upload or paste the signed certificate.');
    const payload = { certificate: cert, request_id: att.request_id.value || null };
    if (chainFile) payload.chain = await fileAsText(chainFile);
    try {
      const r = await post('/admin/web-certificate/certificate', payload);
      ok(`Certificate for ${(r.names || []).join(', ')} accepted. Install it under Ready to install.`);
      await adminWebCertificate(body);
      $('#wt-checks', body).innerHTML = '<p class="small"><span class="pill st-succeeded">Accepted</span> Checks:</p>' + webTlsChecks(r.checks);
    } catch (ex) { showChecks(ex); }
  };

  const imp = $('#wt-import', body);
  imp.onsubmit = async e => {
    e.preventDefault();
    const p12 = imp.p12.files[0];
    const payload = { passphrase: imp.passphrase.value || null };
    if (p12) payload.pkcs12_base64 = await fileAsText(p12);
    else { payload.certificate = imp.certificate.value.trim() || null; payload.private_key = imp.private_key.value.trim() || null; }
    try {
      await post('/admin/web-certificate/import', payload);
      imp.reset();
      ok('Certificate and key imported. Install it under Ready to install.');
      adminWebCertificate(body);
    } catch (ex) { showChecks(ex, '#wt-imp-checks'); }
  };

  $('#wt-refresh', body).onclick = () => adminWebCertificate(body);
  const unin = $('#wt-uninstall', body);
  if (unin) unin.onclick = async () => {
    const r = await modal({ title: 'Stop serving HTTPS?', actions: [{ label: 'Stop HTTPS', cls: 'btn-danger' }],
      body: `<p>${esc(tr(st.policy.redirect_http
        ? 'Every app node removes its port 443 block within about 30 seconds and serves plain HTTP only. Anyone reaching VEYRS directly on HTTPS loses access, and the HTTP to HTTPS redirect is switched off with it. The certificate is kept under Previous certificates.'
        : 'Every app node removes its port 443 block within about 30 seconds and serves plain HTTP only. Anyone reaching VEYRS directly on HTTPS loses access. The certificate is kept under Previous certificates.'))}</p>` });
    if (!r) return;
    try { await post('/admin/web-certificate/uninstall'); ok('HTTPS is being removed from the nodes.'); adminWebCertificate(body); }
    catch (ex) { err(ex.detail || ex.message); }
  };
  const pubBtn = $('#wt-publish', body), unpubBtn = $('#wt-unpublish', body);
  const bindIn = $('#wt-pub-bind', body), urlIn = $('#wt-pub-url', body);
  if (bindIn && urlIn) bindIn.oninput = () => { const u = urlFor(bindIn.value.trim()); if (u) urlIn.value = u; };
  const publish = async (bind, url) => {
    try {
      await post('/admin/web-certificate/publish', { https_bind: bind, public_url: url || null });
      ok(bind ? tr('Queued: the host publishes HTTPS on {bind} within a minute.', { bind }) : 'Queued: the host stops publishing HTTPS within a minute.');
      adminWebCertificate(body);
    } catch (ex) { err(ex.detail && ex.detail.message ? ex.detail.message : (ex.detail || ex.message)); }
  };
  if (pubBtn) pubBtn.onclick = async () => {
    const bind = bindIn.value.trim(), url = $('#wt-pub-seturl', body).checked ? urlIn.value.trim() : '';
    const r = await modal({ title: 'Publish HTTPS on this host?', actions: [{ label: 'Publish' }],
      body: `<p>${esc(tr('The host will publish {bind} → console:8443 and recreate the stack (about a minute; the console reloads).', { bind }))}
        ${url ? esc(tr('The public URL becomes {url}.', { url })) : ''}
        ${esc('If the port is in use, or the console does not come back, nothing is changed.')}</p>` });
    if (r) publish(bind, url);
  };
  if (unpubBtn) unpubBtn.onclick = async () => {
    const r = await modal({ title: 'Stop publishing HTTPS?', actions: [{ label: 'Stop publishing', cls: 'btn-danger' }],
      body: '<p>The host closes the HTTPS port and recreates the stack. The certificate stays installed. Turn off Redirect HTTP to HTTPS first if it is on.</p>' });
    if (r) publish('', '');
  };

  const redir = $('#wt-redirect', body);
  redir.onclick = async () => {
    const on = !st.policy.redirect_http;
    if (on) {
      const r = await modal({ title: 'Redirect HTTP to HTTPS?', actions: [{ label: 'Turn on' }],
        body: `<p>Plain HTTP requests will be answered with a redirect to HTTPS (except /healthz, /readyz and /metrics). Confirm that
          users and any proxy in front of VEYRS already use port 443; otherwise they will loop or lose access.</p>` });
      if (!r) return;
    }
    try { await put('/admin/web-certificate/policy', { redirect_http: on }); ok(on ? 'HTTP now redirects to HTTPS.' : 'HTTP no longer redirects.'); adminWebCertificate(body); }
    catch (ex) { err(ex.detail || ex.message); }
  };

  body.onclick = async e => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.csr) {
      try {
        const pem = await api('/admin/web-certificate/' + encodeURIComponent(b.dataset.csr) + '/csr');
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([pem], { type: 'application/pkcs10' }));
        link.download = b.dataset.cn.replace('*', 'wildcard').replace(/[^A-Za-z0-9.-]/g, '_') + '.csr';
        document.body.appendChild(link); link.click(); link.remove();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      } catch (ex) { err(ex.detail || ex.message); }
    } else if (b.dataset.showcsr) {
      const p = (st.pending || []).find(x => x.id === b.dataset.showcsr);
      await modal({ title: 'Certificate signing request', wide: true, dismiss: 'Close', actions: [],
        body: `<p class="small muted">Public: it contains the names and the public key, never the private key. Paste it into your CA's request form.</p>
          <pre class="mono small pre-wrap mt-3">${esc(p ? p.csr_pem : '')}</pre>` });
    } else if (b.dataset.details) {
      const c = all.find(x => x.id === b.dataset.details);
      await modal({ title: 'Checks for ' + (c ? c.common_name : ''), wide: true, dismiss: 'Close', actions: [], body: webTlsChecks(c ? c.checks : []) });
    } else if (b.dataset.install) {
      const c = all.find(x => x.id === b.dataset.install) || {};
      const r = await modal({ title: 'Install this certificate?', actions: [{ label: 'Install' }],
        body: `<p>Every app node will serve <span class="mono">${esc((c.names || []).join(', '))}</span> ${esc(tr(a
          ? "on port 443 within about 30 seconds, replacing the current certificate (kept under Previous certificates). Each node tests nginx's configuration first and keeps its current one if the test fails."
          : "on port 443 within about 30 seconds. Each node tests nginx's configuration first and keeps its current one if the test fails."))}</p>` });
      if (!r) return;
      try {
        await post('/admin/web-certificate/' + encodeURIComponent(b.dataset.install) + '/install');
        ok('Installing: the nodes apply it within about 30 seconds.');
        adminWebCertificate(body);
      } catch (ex) { showChecks(ex, '#wt-inst-checks'); }
    } else if (b.dataset.discard) {
      const r = await modal({ title: 'Discard the ' + b.dataset.what + '?', actions: [{ label: 'Discard', cls: 'btn-danger' }],
        body: '<p>Its private key is destroyed: a certificate the CA issues later for this request can no longer be attached. Recorded in the audit trail.</p>' });
      if (!r) return;
      try { await del('/admin/web-certificate/' + encodeURIComponent(b.dataset.discard)); ok('Discarded.'); adminWebCertificate(body); }
      catch (ex) { err(ex.detail || ex.message); }
    }
  };

  /* While a change is reaching the nodes, re-read the state every 10 s (at most
     two minutes, and only while this page is open). */
  const converging = pubRunning || (a ? (!allSynced && nodes.length > 0 && !broken)
    : nodes.some(n => n.reported_state !== 'off' && n.state !== 'not_reporting'));
  if (converging) {
    let left = 12;
    const tick = async () => {
      if (!body.isConnected || !location.hash.includes('tab=webcert') || --left < 0) return;
      await adminWebCertificate(body);
    };
    webTlsPoll = setTimeout(tick, 10000);
  }
}

/* ── Configure → Platform → Trust store ─────────────────────────────────────
   The certificate authorities VEYRS accepts when it connects OUT: asset
   sources, scanner connectors, ITSM, directory, single sign-on, SMTP, AI
   endpoints, the vault and the intelligence feeds. They are ADDED to the
   public roots, never substituted. Installation-wide, so platform
   administrators only (services/trust_store.py). */
const TRUST_STATE = { valid: ['st-succeeded', 'valid'], expiring: ['st-warn', 'expires soon'],
  expired: ['st-failed', 'expired'], not_yet_valid: ['st-warn', 'not yet valid'] };

/* A DER upload becomes PEM here, so the API only ever parses one text format. */
function derToPem(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return `-----BEGIN CERTIFICATE-----\n${btoa(bin).replace(/(.{64})/g, '$1\n')}\n-----END CERTIFICATE-----\n`;
}
async function certFileText(file) {
  const buf = await file.arrayBuffer();
  const text = new TextDecoder('ascii').decode(buf);
  return text.includes('-----BEGIN') ? text : derToPem(buf);
}

async function adminTrustStore(body) {
  let st;
  try { st = await get('/admin/trust-store'); }
  catch (e) {
    body.innerHTML = `<div class="card"><h2>Trust store</h2><p class="muted">${e.status === 403
      ? 'Only a platform administrator can change which certificate authorities this installation trusts: the store applies to every organization.' + PLATFORM_HINT
      : 'Could not read the trust store: ' + esc(e.detail || e.message)}</p></div>`;
    return;
  }
  const s = st.summary || {};
  const statePill = c => { const [k, l] = TRUST_STATE[c.state] || ['st-neutral', c.state]; return `<span class="pill ${k}">${esc(l)}</span>`; };
  body.innerHTML = `
    <div class="card">
      <div class="row row-split">
        <div><h2 class="mt-0">Status</h2>
          <p class="small muted measure">The certificate authorities VEYRS accepts when it connects <em>out</em>: asset
            sources, scanner connectors, ITSM and Confluence, directory (LDAPS / StartTLS), single sign-on, SMTP, AI
            endpoints, the secret vault and the intelligence feeds. They are added to the ${fmtNum(st.public_roots)}
            public roots, never substituted for them. A connector with TLS verification switched off stays unverified.
            A change reaches every API node within ${fmtNum(st.refresh_seconds)} seconds.</p></div>
        <span class="pill ${s.enabled ? 'st-succeeded' : 'st-neutral'} nowrap">${s.enabled ? esc(tr('{n} trusted', { n: fmtNum(s.enabled) })) : 'Public roots only'}</span>
      </div>
      <dl class="kv mt-3">
        <dt>Root CAs</dt><dd>${fmtNum(s.roots || 0)}</dd>
        <dt>Intermediate CAs</dt><dd>${fmtNum(s.intermediates || 0)}</dd>
        <dt>Disabled</dt><dd>${fmtNum((s.total || 0) - (s.enabled || 0))}</dd>
        <dt>Expired / expiring</dt><dd>${fmtNum(s.expired || 0)} / ${fmtNum(s.expiring || 0)}</dd>
      </dl>
      ${(st.gaps || []).length ? `<p class="small mt-3"><span class="pill st-warn">Incomplete chain</span> ${st.gaps.map(g =>
        `<strong>${esc(g.name)}</strong> was issued by <span class="mono">${esc(g.issuer)}</span>, which is neither here nor a public root. Import that CA too, or every server it signs fails with "unable to get issuer certificate".`).join('<br>')}</p>` : ''}
    </div>
    <div class="card mt-4">
      <h2>Certificate authorities</h2>
      ${table([
        { label: 'Name', cell: c => `<strong>${esc(c.name)}</strong>${c.note ? `<div class="small muted">${esc(c.note)}</div>` : ''}` },
        { label: 'Role', cell: c => `<span class="pill st-neutral">${c.role === 'root' ? 'Root' : 'Intermediate'}</span>` },
        { label: 'Subject', cell: c => `<span class="mono small">${esc(c.subject)}</span>` },
        { label: 'Expires', cell: c => `${fmtDay(c.not_after)} ${statePill(c)}` },
        { label: 'In use', cell: c => c.is_enabled ? '<span class="pill st-succeeded">enabled</span>' : '<span class="pill st-neutral">disabled</span>' },
        { label: '', cell: c => `<span class="nowrap"><button class="btn btn-sm" data-view="${esc(c.id)}">View</button>
            <button class="btn btn-sm" data-toggle="${esc(c.id)}" data-on="${c.is_enabled ? 1 : 0}">${c.is_enabled ? 'Disable' : 'Enable'}</button>
            <button class="btn btn-sm btn-danger" data-del="${esc(c.id)}" data-name="${esc(c.name)}">Remove</button></span>` },
      ], st.items || [], { emptyTitle: 'No private certificate authority', emptyHint: ' VEYRS trusts the public roots only. Import your company root below.' })}
    </div>
    <div class="card mt-4">
      <h2>Import a CA</h2>
      <p class="small muted measure">Choose a <span class="mono">.pem</span>, <span class="mono">.crt</span> or
        <span class="mono">.cer</span> file (PEM or DER) or paste one certificate or a whole chain (root + intermediates).
        Only CA certificates are accepted; a server certificate in the paste is skipped with the reason. Importing a CA
        that is already here updates it instead of adding a duplicate.</p>
      <form id="ts-import" class="mt-3">
        <label>Certificate file</label><input type="file" name="file" accept=".pem,.crt,.cer,.der">
        <label class="mt-3">Or paste PEM</label><textarea name="pem" rows="8" class="mono small" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
        <label class="mt-3">Name (optional: defaults to the certificate's common name)</label><input name="name" maxlength="180">
        <label class="mt-3">Note (optional)</label><input name="note" maxlength="500">
        <button class="btn btn-primary mt-3" type="submit">Import</button>
      </form>
    </div>
    <div class="card mt-4">
      <h2>Test a server</h2>
      <p class="small muted measure">Connects from the API node that answers this page and checks the server's
        certificate against the store as it is now. When it fails it names the cause: untrusted issuer, wrong host
        name, expired, or self-signed. Each test is recorded in the audit trail.</p>
      <form id="ts-probe" class="row mt-3">
        <input name="host" placeholder="Host name or IP address" required maxlength="253" aria-label="Host">
        <input name="port" type="number" min="1" max="65535" value="443" required aria-label="Port">
        <button class="btn" type="submit">Test</button>
      </form>
      <div id="ts-probe-out"></div>
    </div>`;

  $('#ts-import', body).onsubmit = async e => {
    e.preventDefault();
    const f = e.target;
    const file = f.file.files[0];
    let pem = f.pem.value.trim();
    if (file && pem) return err('Choose a file or paste PEM, not both.');
    if (file) pem = await certFileText(file);
    if (!pem) return err('Choose a certificate file or paste PEM.');
    try {
      const r = await post('/admin/trust-store', { pem, name: f.name.value.trim() || null, note: f.note.value.trim() || null });
      const parts = [];
      if (r.imported.length) parts.push(`Imported ${r.imported.map(i => i.name).join(', ')}`);
      if (r.updated.length) parts.push(`updated ${r.updated.map(i => i.name).join(', ')}`);
      if (r.rejected.length) parts.push(`skipped ${r.rejected.map(i => i.name).join(', ')} (not a CA)`);
      ok(parts.join('; ') + '.');
      adminTrustStore(body);
    } catch (ex) { err(ex.detail || ex.message); }
  };

  $('#ts-probe', body).onsubmit = async e => {
    e.preventDefault();
    const out = $('#ts-probe-out', body);
    out.innerHTML = '<div class="loading">Testing…</div>';
    try {
      const r = await post('/admin/trust-store/probe', { host: e.target.host.value.trim(), port: Number(e.target.port.value) });
      const l = r.leaf || {};
      out.innerHTML = `<dl class="kv mt-3">
          <dt>Result</dt><dd><span class="pill ${r.verified ? 'st-succeeded' : 'st-failed'}">${r.verified ? 'Verifies' : 'Does not verify'}</span> ${esc(r.reason)}</dd>
          <dt>What to do</dt><dd>${esc(r.advice)}</dd>
          ${r.leaf ? `<dt>Subject</dt><dd class="mono small">${esc(l.subject)}</dd>
          <dt>Issuer</dt><dd class="mono small">${esc(l.issuer)}</dd>
          <dt>Names covered</dt><dd class="mono small">${esc((l.sans || []).join(', ') || l.common_name || '—')}</dd>
          <dt>Valid until</dt><dd>${fmtDate(l.not_after)}</dd>
          <dt>Protocol</dt><dd class="mono small">${esc(l.protocol || '')} ${esc(l.cipher || '')}</dd>` : ''}
        </dl>`;
    } catch (ex) { out.innerHTML = ''; err(ex.detail || ex.message); }
  };

  body.onclick = async e => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.view) {
      try {
        const c = await get('/admin/trust-store/' + encodeURIComponent(b.dataset.view));
        const x = c.content || {};
        await modal({ title: c.name, wide: true, dismiss: 'Close', actions: [], body: `
          <dl class="kv">
            <dt>Subject</dt><dd class="mono small">${esc(x.subject)}</dd>
            <dt>Issuer</dt><dd class="mono small">${esc(x.issuer)}</dd>
            <dt>Valid</dt><dd>${fmtDate(x.not_before)} → ${fmtDate(x.not_after)}</dd>
            <dt>Public key</dt><dd>${esc(x.public_key)} · ${esc(x.signature_algorithm)}</dd>
            <dt>Serial</dt><dd class="mono small">${esc(x.serial)}</dd>
            <dt>SHA-256</dt><dd class="mono small">${esc(x.sha256)}</dd>
            ${(x.extensions || []).map(ex => `<dt>${ex.critical ? esc(tr('{name} (critical)', { name: ex.name })) : esc(ex.name)}</dt><dd class="mono small">${esc(ex.value || '—')}</dd>`).join('')}
            <dt>Added</dt><dd>${c.added_by ? esc(tr('{date} by {who}', { date: fmtDate(c.created_at), who: c.added_by })) : fmtDate(c.created_at)}</dd>
          </dl>
          <pre class="mono small pre-wrap mt-3">${esc(x.pem)}</pre>` });
      } catch (ex) { err(ex.detail || ex.message); }
    } else if (b.dataset.toggle) {
      try {
        await patch('/admin/trust-store/' + encodeURIComponent(b.dataset.toggle), { is_enabled: b.dataset.on !== '1' });
        ok(b.dataset.on === '1' ? 'Disabled: no client trusts it any more.' : 'Enabled.');
        adminTrustStore(body);
      } catch (ex) { err(ex.detail || ex.message); }
    } else if (b.dataset.del) {
      const r = await modal({ title: 'Remove ' + b.dataset.name + '?', actions: [{ label: 'Remove', cls: 'btn-danger' }],
        body: `<p>Servers signed by this CA stop verifying on every connector. Disable keeps the record; Remove deletes it.
          The removal is recorded in the audit trail.</p>` });
      if (!r) return;
      try { await del('/admin/trust-store/' + encodeURIComponent(b.dataset.del)); ok('Removed.'); adminTrustStore(body); }
      catch (ex) { err(ex.detail || ex.message); }
    }
  };
}

/* ── Administration → Outbound proxy (0.58.0) ─────────────────────────
   The HTTP(S) proxy every outbound connection goes through when the network
   only lets traffic out that way. Installation-wide, platform administrators
   only. Read by every node and worker within refresh_seconds: no restart, no
   file to edit on the host, no container variable. Rules and why it is not
   HTTPS_PROXY: services/outbound_proxy.py. */
async function adminOutboundProxy(body) {
  let st;
  try { st = await get("/admin/outbound-proxy"); }
  catch (e) {
    body.innerHTML = `<div class="card"><h2>Outbound proxy</h2><p class="muted">${e.status === 403
      ? "Only a platform administrator can set the outbound proxy: every organization connects out through it." + PLATFORM_HINT
      : "Could not read the outbound proxy setting: " + esc(e.detail || e.message)}</p></div>`;
    return;
  }
  const envVars = (st.environment_proxy || []).join(", ");
  const envNote = envVars
    ? `<p class="small mt-3"><span class="pill st-warn">Environment</span> ${esc(tr("This node also defines {vars} in its environment. While the proxy below is on, it wins for every connection VEYRS makes. While it is off, the environment still applies.", { vars: envVars }))}</p>` : "";
  body.innerHTML = `
    <div class="card">
      <div class="row row-split">
        <div><h2 class="mt-0">Status</h2>
          <p class="small muted measure">For networks that let traffic out to the Internet only through a proxy. Every
            connection VEYRS opens goes through it: the intelligence feeds (NVD, EPSS, CISA KEV, CWE, OSV, GHSA and the other
            sources), the update check, cloud and SaaS connectors, AI endpoints, single sign-on and Telegram. Addresses in
            your own network stay direct. A change reaches every node and worker within ${fmtNum(st.refresh_seconds)}
            seconds, without a restart.</p></div>
        <span class="pill ${st.enabled ? "st-succeeded" : "st-neutral"} nowrap">${st.enabled ? esc(tr("Through {url}", { url: st.url })) : "Direct connection"}</span>
      </div>
      ${st.updated_at ? `<p class="small muted mt-2">Last changed ${fmtDate(st.updated_at)}${st.updated_by ? " by " + esc(st.updated_by) : ""}.</p>` : ""}
      ${envNote}
    </div>
    <div class="card mt-4">
      <h2>Proxy</h2>
      <form id="px-form" class="mt-2">
        <label class="inline"><input type="checkbox" name="enabled"${st.enabled ? " checked" : ""}> Connect out through a proxy</label>
        <label class="mt-3">Proxy address</label>
        <input name="url" value="${esc(st.url)}" placeholder="http://proxy.example.com:8080" maxlength="300" class="mono">
        <p class="small muted">Scheme, host and port, for example http://proxy.example.com:8080. If the proxy inspects TLS, import its CA in the trust store too.
          <a href="#/admin?tab=truststore">Open the trust store</a></p>
        <div class="grid cols-2 mt-3">
          <div><label>User name (optional)</label><input name="username" value="${esc(st.username)}" maxlength="255" autocomplete="off"></div>
          <div><label>${st.has_password ? "Password (stored: leave empty to keep it)" : "Password (optional)"}</label><input name="password" type="password" maxlength="500" autocomplete="new-password"></div>
        </div>
        ${st.has_password ? `<label class="inline mt-2"><input type="checkbox" name="clear_password"> Remove the stored password</label>` : ""}
        <label class="mt-3">Reach these directly, without the proxy</label>
        <textarea name="bypass" rows="4" class="mono small" placeholder="corp.example.com&#10;192.0.2.0/24&#10;jira.internal">${esc((st.bypass || []).join("\n"))}</textarea>
        <p class="small muted">One per line: a host name, a domain (it covers its subdomains), an IP address or a CIDR range.
          No DNS lookup is made, so list the domains of internal systems whose names look public.</p>
        <label class="inline mt-2"><input type="checkbox" name="bypass_private"${st.bypass_private ? " checked" : ""}> Always reach private, loopback and link-local addresses and single-word host names directly</label>
        <div class="row mt-3">
          <button class="btn btn-primary" type="submit">Save</button>
          <button class="btn" type="button" id="px-test-form">Test before saving</button>
        </div>
      </form>
    </div>
    <div class="card mt-4">
      <h2>Test</h2>
      <p class="small muted measure">Fetches an address from the API node that answers this page, the way a feed would,
        with the setting as saved. Any HTTP answer proves the path works. Each test is recorded in the audit trail.</p>
      <form id="px-test" class="row mt-3">
        <input name="url" class="mono" placeholder="${esc(st.default_test_url)}" maxlength="2000" aria-label="Address to fetch">
        <button class="btn" type="submit">Test</button>
      </form>
      <div id="px-out"></div>
    </div>`;

  const form = $("#px-form", body);
  const out = $("#px-out", body);
  const values = () => {
    const v = {
      enabled: form.enabled.checked,
      url: form.url.value.trim() || null,
      username: form.username.value.trim() || null,
      bypass: form.bypass.value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean),
      bypass_private: form.bypass_private.checked,
    };
    if (form.clear_password && form.clear_password.checked) v.password = "";
    else if (form.password.value) v.password = form.password.value;
    return v;
  };
  const show = r => {
    out.innerHTML = `<dl class="kv mt-3">
      <dt>Result</dt><dd><span class="pill ${r.reachable ? "st-succeeded" : "st-failed"}">${r.reachable ? "Reachable" : "Not reachable"}</span></dd>
      <dt>Address</dt><dd class="mono small">${esc(r.url)}</dd>
      <dt>Route</dt><dd>${r.route === "proxy" ? esc(tr("Through {url}", { url: r.proxy })) : "Direct"}</dd>
      <dt>HTTP status</dt><dd>${r.status == null ? "—" : esc(String(r.status))}</dd>
      <dt>Time</dt><dd>${r.elapsed_ms == null ? "—" : fmtNum(r.elapsed_ms) + " ms"}</dd>
      ${r.error ? `<dt>Problem</dt><dd>${esc(r.error)}</dd>` : ""}
    </dl>`;
  };
  const runTest = async payload => {
    out.innerHTML = `<p class="small muted mt-3">Testing…</p>`;
    try { show(await post("/admin/outbound-proxy/test", payload)); }
    catch (ex) { out.innerHTML = ""; err(ex.detail || ex.message); }
  };
  form.onsubmit = async e => {
    e.preventDefault();
    try {
      await put("/admin/outbound-proxy", values());
      ok(tr("Saved. Every node and worker uses it within {n} seconds.", { n: st.refresh_seconds }));
      adminOutboundProxy(body);
    } catch (ex) { err(ex.detail || ex.message); }
  };
  $("#px-test-form", body).onclick = () => runTest({ url: $("#px-test", body).url.value.trim() || null, settings: values() });
  $("#px-test", body).onsubmit = e => { e.preventDefault(); runTest({ url: e.target.url.value.trim() || null }); };
}

/* ── Administration → Network access ──────────────────────────────────
   Every destination VEYRS contacts, when, why, and what to do on a host that
   cannot reach it -- the page a firewall team asks for before go-live. The
   fixed list comes from services/network_requirements.py (a test keeps it in
   step with the code); below it, what THIS installation's settings and THIS
   organization's connectors add. Platform administrators only; read-only. */
async function adminNetworkAccess(body) {
  let net;
  try { net = await get('/admin/system/network'); }
  catch (e) {
    body.innerHTML = `<div class="card"><h2>Network access</h2><p class="muted">${e.status === 403
      ? 'Only a platform administrator can see the network requirements: they name the internal hosts this installation depends on.' + PLATFORM_HINT
      : 'Could not read the network requirements: ' + esc(e.detail || e.message)}</p></div>`;
    return;
  }
  const need = { required: ['st-failed', 'required'], recommended: ['st-warn', 'recommended'], optional: ['st-neutral', 'optional'] };
  const needPill = k => { const [c, l] = need[k] || ['st-neutral', k]; return `<span class="pill ${c}">${esc(l)}</span>`; };
  const dests = net.destinations || [];
  const hostCell = d => d.hosts.map(h => /\s/.test(h) ? `<em>${esc(h)}</em>` : `<span class="mono">${esc(h)}</span>`).join('<br>')
    + `<div class="small muted">${esc(d.protocol)} ${esc(String(d.port))}</div>`;
  const runtime = dests.filter(d => ['intelligence', 'updates', 'ai'].includes(d.group) && !d.disabled);
  const allow = [...new Set(runtime.flatMap(d => d.hosts.filter(h => !/\s/.test(h)).map(h => `${h}:${d.port}`)))];
  const groupCard = g => {
    const rows = dests.filter(d => d.group === g.key);
    if (!rows.length) return '';
    return `<div class="card mt-4"><h2>${esc(g.label)}</h2>${g.key === "intelligence" ? `<div id="intel-refresh" class="mt-2"></div>` : ""}${table([
      { label: 'Destination', cell: hostCell },
      { label: 'What for', cell: d => `<span class="small">${esc(d.purpose)}</span><div class="small muted">${esc(d.used_by)}</div>${d.note ? `<div class="small muted">${esc(d.note)}</div>` : ''}` },
      { label: 'Need', cell: d => needPill(d.need) + (d.disabled ? ' <span class="pill st-neutral" title="Switched off by this installation\'s settings">off here</span>' : '') + (d.moved ? ' <span class="pill st-neutral" title="Pointed at a mirror by a setting">mirror</span>' : '') },
      { label: 'Setting', cell: d => d.setting ? `<span class="mono small">${esc(d.setting)}</span>` : '<span class="muted small">—</span>' },
      { label: 'Without it', cell: d => `<span class="small">${esc(d.offline)}</span>` },
    ], rows)}</div>`;
  };
  body.innerHTML = `
    <div class="card">
      <h2 class="mt-0">Network access</h2>
      <p class="small muted measure">Every destination VEYRS contacts, when, and what to do on a host that cannot
        reach it. All internet destinations are outbound HTTPS. ${esc(net.browser)} ${esc(net.inbound)}</p>
      <p class="small mt-2">Run-time internet allowlist for this installation (feeds, update check, enabled external AI):</p>
      <pre class="mono small">${allow.length ? esc(allow.join('\n')) : '(none: every run-time internet destination is switched off)'}</pre>
      <p class="small muted">Install-time destinations are listed separately below: they are needed while installing or
        updating, not while running, and the offline bundle replaces all of them.</p>
    </div>
    ${(net.groups || []).map(groupCard).join('')}
    <div class="card mt-4">
      <h2>This installation's own services</h2>
      <p class="small muted">From the settings in <span class="mono">.env</span>; usually inside your network.</p>
      ${table([
        { label: 'Service', cell: r => `<strong>${esc(r.name)}</strong>` },
        { label: 'Host', cell: r => `<span class="mono">${esc(r.host)}${r.port ? ':' + esc(String(r.port)) : ''}</span>` },
        { label: 'What for', cell: r => `<span class="small">${esc(r.purpose)}</span>` },
        { label: 'Need', cell: r => needPill(r.need) },
        { label: 'Setting', cell: r => `<span class="mono small">${esc(r.setting)}</span>` },
      ], net.platform || [], { emptyTitle: 'Nothing configured' })}
    </div>
    <div class="card mt-4">
      <h2>Configured in this organization</h2>
      <p class="small muted">Enabled connectors only: a disabled connector contacts nothing.</p>
      ${table([
        { label: 'Kind', cell: r => esc(r.kind) },
        { label: 'Name', cell: r => `${esc(r.name)} <span class="small muted mono">${esc(r.driver)}</span>` },
        { label: 'Host', cell: r => r.host ? `<span class="mono">${esc(r.host)}${r.port ? ':' + esc(String(r.port)) : ''}</span>` : '<span class="pill st-warn">no URL set</span>' },
        { label: 'What for', cell: r => `<span class="small">${esc(r.purpose)}</span>` },
      ], net.configured || [], { emptyTitle: 'No enabled connectors', emptyHint: 'Ticketing, scanners, asset sources, AI providers and the directory appear here once enabled.' })}
    </div>`;
  intelRefreshPanel($("#intel-refresh", body));
}

/* ── Network access → Threat intelligence feeds: refresh now (0.59.0) ──
   Owner request: force CWE, NVD, EPSS and KEV from the console instead of a
   shell on the host. POST /admin/intel-refresh queues it; the intelligence
   worker (host timer / intel container, every minute) runs it, because EPSS
   alone takes over an hour. The NVD history load (2002 onwards) is shown too:
   until it is complete every NVD pull continues it from its cursor. */
const REFRESH_FEED_LABEL = { cwe: "MITRE CWE", nvd: "NVD", epss: "FIRST EPSS", kev: "CISA KEV" };
const REFRESH_PILL = { ok: "st-ok", skipped: "st-neutral", failed: "st-failed", running: "st-warn", pending: "st-neutral" };
let intelRefreshPoll = null;
async function intelRefreshPanel(el) {
  if (!el) return;
  clearTimeout(intelRefreshPoll);
  let st;
  try { st = await get("/admin/intel-refresh"); }
  catch (e) { el.innerHTML = `<p class="small muted">${esc(e.detail || e.message)}</p>`; return; }
  if (!el.isConnected) return;
  const req = st.request || {};
  const active = ["queued", "running"].includes(req.status);
  const hist = st.nvd_history || {};
  const histDate = fmtDay(hist.cursor);
  const histPct = fmtPct(hist.progress || 0, 0);
  const histLine = hist.status === "complete"
    ? `<span class="pill st-ok">${esc(tr("loaded"))}</span>`
      + (hist.completed_at ? ` <span class="small muted">${esc(tr("on {date}", { date: fmtDate(hist.completed_at) }))}</span>` : "")
    : `<span class="pill st-warn">${esc(tr("not loaded yet"))}</span> <span class="small">${esc(tr("Loaded up to {date} ({pct}). Every NVD pull continues it from there until it reaches today; the first load takes 30 to 60 minutes without an NVD API key.", { date: histDate, pct: histPct }))}</span>`;
  const who = req.requested_by || "?";
  const feedNow = REFRESH_FEED_LABEL[req.current] || req.current || "…";
  let state;
  if (!req.status) state = tr("No refresh has been asked for yet.");
  else if (req.status === "queued") {
    state = tr("Queued by {who} at {when}.", { who, when: fmtDate(req.requested_at) });
    if (st.tick_running) state += " " + tr("The intelligence worker is finishing its scheduled run; this refresh starts right after it.");
    else if (req.unclaimed) state += " " + tr("Not picked up yet: the intelligence worker is not running (Docker: start the stack with --with-workers) or still wakes only hourly (host: reinstall veyrs-intel-sync.timer). From a shell: veyrs intel-refresh run-requested");
    else state += " " + tr("The intelligence worker starts it within a minute.");
  } else if (req.status === "running") state = tr("Running: {feed}.", { feed: feedNow })
    + (req.cancel_requested ? " " + tr("Stops before the next feed.") : "");
  else if (req.status === "done") state = tr("Last refresh finished at {when}.", { when: fmtDate(req.finished_at) });
  else if (req.status === "failed") state = tr("Last refresh finished with errors at {when}.", { when: fmtDate(req.finished_at) });
  else if (req.status === "cancelled") state = tr("Last refresh was cancelled.");
  else if (req.status === "interrupted") state = tr("The last refresh was interrupted; the worker continues it on its next minute.");
  else state = req.status;
  const rows = (st.steps || []).map(k => ({ k, step: (req.steps || {})[k] || {}, feed: (st.feeds || {})[k] || {} }));
  el.innerHTML = `
    <div class="row row-split">
      <div><h3 class="mt-0">${esc(tr("Refresh now"))}</h3>
        <p class="small muted measure mt-0">${esc(tr("Downloads MITRE CWE, NVD, FIRST EPSS and CISA KEV now, in that order, whatever the schedule, and re-scores the findings they touch. It runs in the intelligence worker, through the outbound proxy if one is set; EPSS alone can take over an hour."))}</p></div>
      <div class="page-actions">${active
        ? `<button class="btn btn-sm" id="ir-cancel">${esc(tr("Cancel"))}</button>`
        : `<button class="btn btn-primary" id="ir-run">${esc(tr("Refresh all feeds now"))}</button>`}</div>
    </div>
    ${active ? "" : `<label class="small"><input type="checkbox" id="ir-full"> ${esc(tr("Also reload the whole NVD history from 2002 (hours without an NVD API key)"))}</label>`}
    <p class="small mt-2"><strong>${esc(tr("NVD history"))}:</strong> ${histLine}</p>
    <p class="small">${esc(state)}</p>
    ${table([
      { label: 'Feed', cell: r => `<strong>${esc(REFRESH_FEED_LABEL[r.k] || r.k)}</strong>` },
      { label: 'This refresh', cell: r => r.step.status
          ? `<span class="pill ${REFRESH_PILL[r.step.status] || "st-neutral"}">${esc(tr(r.step.status))}</span>`
            + ((r.step.summary || r.step.error) ? `<div class="small muted">${esc(r.step.summary || r.step.error)}</div>` : "")
          : `<span class="muted small">—</span>` },
      { label: 'Last success', cell: r => fmtDate(r.feed.last_success_at) },
      { label: 'Last run', cell: r => r.feed.last_status
          ? `<span class="small">${esc(r.feed.last_status)} · ${fmtDate(r.feed.last_started_at)}</span>`
            + (r.feed.last_error ? `<div class="small muted">${esc(r.feed.last_error)}</div>` : "")
          : `<span class="muted small">${esc(tr("never"))}</span>` },
    ], rows)}`;
  const run = $("#ir-run", el);
  if (run) run.onclick = async () => {
    run.disabled = true;
    try {
      await post("/admin/intel-refresh", { full_nvd: !!($("#ir-full", el) || {}).checked });
      toast(tr("Refresh queued: the intelligence worker starts it within a minute."), "ok");
    } catch (e) { toast(e.detail || e.message, "err"); }
    intelRefreshPanel(el);
  };
  const cancel = $("#ir-cancel", el);
  if (cancel) cancel.onclick = async () => {
    cancel.disabled = true;
    try { await del("/admin/intel-refresh"); } catch (e) { toast(e.detail || e.message, "err"); }
    intelRefreshPanel(el);
  };
  /* Re-read every 5 s while queued or running, and only while this page is open. */
  if (active) intelRefreshPoll = setTimeout(() => {
    if (el.isConnected && location.hash.includes("tab=network")) intelRefreshPanel(el);
  }, 5000);
}


/* ── My account: two-factor sign-in and password ───────────────────────
   Three methods: an authenticator app (the code is computed on the phone),
   a code by e-mail, or a code from a Telegram bot. Enrolling never turns the
   second factor on by itself: the person types back a code first, which is
   the only proof that the app works or the message actually arrived. The
   recovery codes are shown once, at activation. */
const MFA_LABEL = { totp: 'Authenticator app', email: 'E-mail code', telegram: 'Telegram code' };

/* Administration → Organization: the organization-wide two-factor policy
   (0.41.0, PUT /mfa-policy). Never a lock-out: an account without a factor
   proves its password and lands on the enrolment screen (enrolmentScreen). */
async function mfaPolicyCard(card) {
  let st;
  try { st = await get('/mfa-policy'); }
  catch (e) { card.innerHTML = `<h2 class="mt-0">Two-factor policy</h2><p class="muted">${esc(e.detail || e.message)}</p>`; return; }
  const n = st.users_without_mfa || 0;
  card.innerHTML = `
    <div class="row row-split">
      <div><h2 class="mt-0">Two-factor policy</h2>
        <p class="small muted measure">Require a second factor for every account of this organization,
          administrators included. Accounts without one are taken to the set-up screen right after their
          password; nobody is locked out. To require it for one person only, use
          <a href="#/admin?tab=users">Users</a> → Edit.</p></div>
      <span class="pill ${st.require_mfa ? 'st-ok' : 'st-warn'}">${st.require_mfa ? 'Required' : 'Optional'}</span>
    </div>
    <p class="small">${n === 0 ? 'Every active account already has a second factor.'
      : esc(tr(n === 1
        ? (st.require_mfa ? '{n} active account has no second factor yet and will be asked to set one up at the next sign-in.' : '{n} active account has no second factor yet.')
        : (st.require_mfa ? '{n} active accounts have no second factor yet and will be asked to set one up at the next sign-in.' : '{n} active accounts have no second factor yet.'),
      { n }))}</p>
    <button class="btn btn-sm ${st.require_mfa ? '' : 'btn-primary'}" id="mfa-policy-toggle">
      ${st.require_mfa ? 'Stop requiring two-factor' : 'Require two-factor sign-in'}</button>
    <h3 class="mt-4">Methods people may set up</h3>
    <p class="small muted measure mt-0">Switching a method off stops new set-ups with it. Accounts that already
      use it keep signing in with it, so nobody is locked out; they move to another method when they next set one up.</p>
    <form id="mfa-methods">${['totp', 'email', 'telegram'].map(m => {
        const inst = (st.installed || {})[m] !== false;
        const used = (st.users_by_method || {})[m] || 0;
        return `<div class="field"><label class="inline"><input type="checkbox" name="${m}"${(st.methods || []).includes(m) ? ' checked' : ''}${inst ? '' : ' disabled'}>
          ${esc(MFA_LABEL[m])}</label>
          <p class="small muted mt-0">${inst ? '' : `<span>${m === 'email' ? 'Not configured on this installation (VEYRS_SMTP_HOST).' : 'Not configured on this installation (VEYRS_TELEGRAM_BOT_TOKEN).'}</span> `}<span>${esc(tr(used === 1 ? '{n} account uses it.' : '{n} accounts use it.', { n: used }))}</span></p></div>`;
      }).join('')}
      <button class="btn btn-sm" type="submit">Save methods</button></form>`;
  $('#mfa-methods', card).onsubmit = async e => {
    e.preventDefault();
    const methods = ['totp', 'email', 'telegram'].filter(m => e.target[m].checked);
    if (!methods.length) { err('Keep at least one method.'); return; }
    try { await put('/mfa-policy', { methods }); ok('Two-factor methods saved.'); mfaPolicyCard(card); }
    catch (ex) { err(ex.detail); }
  };
  $('#mfa-policy-toggle', card).onclick = async () => {
    try {
      await put('/mfa-policy', { require_mfa: !st.require_mfa });
      ok(st.require_mfa ? 'Two-factor sign-in is optional again.' : 'Two-factor sign-in is now required.');
      mfaPolicyCard(card);
    } catch (e) { err(e.detail); }
  };
}

/* The organization requires a second factor and this account has none: the
   sign-in returned an enrolment-only token (no refresh token, every other
   route answers 403 mfa_enrollment_required). Show only the set-up card; the
   activation answer carries the full token pair. Survives a reload through
   `veyrs.enroll`. */
function enrolmentScreen() {
  localStorage.setItem('veyrs.enroll', '1');
  $('#shell').hidden = true;
  $('#login').hidden = false;
  const panel = $('.login-panel');
  $('#login-form').hidden = true;
  let card = $('#enrol-card');
  if (!card) {
    card = document.createElement('div');
    card.id = 'enrol-card';
    card.className = 'card enrol-card';
    panel.insertBefore(card, panel.firstChild);
  }
  card.hidden = false;
  const intro = document.createElement('p');
  intro.className = 'small';
  intro.textContent = 'Your organization requires two-factor sign-in. Set it up now to continue.';
  renderMfaCard(card).then(() => card.insertBefore(intro, card.firstChild));
}

/* The organization's password policy says this password is too old: the
   sign-in returned a token that reaches only /auth/password (0.44.0). Show
   only the change form; afterwards every session ends, so sign in again. */
async function passwordChangeScreen(reason) {
  /* reason (0.45.0): 'administrator' when somebody else set the password or
     asked for a new one, otherwise it expired. Kept across a reload. */
  reason = reason || localStorage.getItem('veyrs.pwchange.reason') || 'expired';
  localStorage.setItem('veyrs.pwchange', '1');
  localStorage.setItem('veyrs.pwchange.reason', reason);
  $('#shell').hidden = true;
  $('#login').hidden = false;
  $('#login-form').hidden = true;
  const panel = $('.login-panel');
  let card = $('#pwchange-card');
  if (!card) {
    card = document.createElement('div');
    card.id = 'pwchange-card';
    card.className = 'card enrol-card';
    panel.insertBefore(card, panel.firstChild);
  }
  card.hidden = false;
  let rules = [];
  try { rules = (await get('/auth/password/policy')).rules || []; } catch { /* the form still works */ }
  const admin = reason === 'administrator';
  card.innerHTML = `<h2 class="mt-0">${admin ? 'Choose your own password' : 'Your password has expired'}</h2>
    <p class="small">${admin
      ? 'An administrator set this password or asked for a new one, so only you should know the next one.'
      : 'Your organization’s policy asks for a new password now.'} It must be: ${esc(rules.join('; ') || 'at least 12 characters')}.</p>
    <form id="pwchange-form" class="form-stack">
      <div class="field"><label for="pc-cur">Current password</label><input id="pc-cur" name="current_password" type="password" autocomplete="current-password" required></div>
      <div class="field"><label for="pc-new">New password</label><input id="pc-new" name="new_password" type="password" autocomplete="new-password" required></div>
      <div class="field"><label for="pc-again">Repeat the new password</label><input id="pc-again" name="again" type="password" autocomplete="new-password" required></div>
      <div class="row gap-2"><button class="btn btn-primary" type="submit">Change password</button>
        <button class="btn" type="button" id="pc-cancel">Sign out</button></div>
    </form>`;
  const leave = msg => {
    store.clear();
    card.hidden = true;
    $('#login-form').hidden = false;
    if (msg) ok(msg);
  };
  $('#pc-cancel', card).onclick = () => leave();
  $('#pwchange-form', card).onsubmit = async e => {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.target));
    if (f.new_password !== f.again) { err('The two new passwords differ.'); return; }
    try {
      await post('/auth/password', { current_password: f.current_password, new_password: f.new_password });
      leave('Password changed. Sign in with the new one.');
    } catch (ex) { err(ex.detail); }
  };
}

async function finishEnrolment(tokens) {
  store.save(tokens);
  localStorage.removeItem('veyrs.enroll');
  const card = $('#enrol-card');
  if (card) card.hidden = true;
  $('#login-form').hidden = false;
  await enterApp(await get('/auth/me'));
}

function showRecoveryCodes(card, codes, onDone) {
  const text = '# VEYRS recovery codes -- each works once. Keep them offline.\n' + codes.join('\n') + '\n';
  card.innerHTML = `
    <h2 class="mt-0">Save your recovery codes</h2>
    <p class="small measure">If you lose your phone, your mailbox or your Telegram account, each of these
      codes signs you in <strong>once</strong>, typed where the six-digit code goes. They are shown only now.</p>
    <pre class="mono" style="columns:2;max-width:420px">${codes.map(esc).join('\n')}</pre>
    <div class="row gap-2 mt-2">
      <button class="btn btn-sm" id="rc-dl">Download as .txt</button>
      <button class="btn btn-sm btn-primary" id="rc-done">I have saved them</button>
    </div>`;
  $('#rc-dl', card).onclick = () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    a.download = 'veyrs-recovery-codes.txt';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  $('#rc-done', card).onclick = () => (onDone ? onDone() : renderMfaCard(card));
}

async function renderMfaCard(card) {
  let st;
  try { st = await get('/auth/mfa'); }
  catch (e) { card.innerHTML = `<h2>Two-factor sign-in</h2><p class="muted">${esc(e.detail || e.message)}</p>`; return; }
  const av = st.available || {};
  /* (0.52.0) `available` = what this person may set up; `installed` = what
     the installation could deliver. The difference is the organization's choice. */
  const inst = st.installed || av;
  if (st.enabled) {
    const delivered = st.method === 'email' || st.method === 'telegram';
    card.innerHTML = `
      <div class="row row-split">
        <div><h2 class="mt-0">Two-factor sign-in</h2>
          <p class="small muted measure">After your password, VEYRS asks for a second code.</p></div>
        <span class="pill st-succeeded">On</span>
      </div>
      <dl class="kv mt-2">
        <dt>Method</dt><dd>${esc(MFA_LABEL[st.method] || st.method)}</dd>
        ${st.destination ? `<dt>Codes go to</dt><dd class="mono">${esc(st.destination)}</dd>` : ''}
        <dt>Recovery codes left</dt><dd>${fmtNum(st.recovery_codes_left)}${st.recovery_codes_left < 3 ? ' <span class="pill st-warn">replace them soon</span>' : ''}</dd>
      </dl>
      <div class="row gap-2 mt-3">
        ${delivered ? '<button class="btn btn-sm" id="mfa-send">Send me a code</button>' : ''}
        <button class="btn btn-sm" id="mfa-rc">New recovery codes…</button>
        <button class="btn btn-sm btn-danger" id="mfa-off">Turn off…</button>
      </div>`;
    const ask = (title, label) => modal({
      title,
      body: `<div><label>Password *</label><input name="password" type="password" autocomplete="current-password" required></div>
             <div><label>${esc(delivered ? 'Code we sent you, or a recovery code' : 'Code from your app, or a recovery code')} *</label>
               <input name="code" autocomplete="one-time-code" spellcheck="false" required></div>`,
      actions: [{ label, cls: label.startsWith('Turn') ? 'btn-danger' : 'btn-primary' }],
    });
    const send = $('#mfa-send', card);
    if (send) send.onclick = async () => {
      try { const r = await post('/auth/mfa/send-code');
        ok(r.throttled ? `A code was sent moments ago to ${r.sent_to}; it is still valid.` : `Code sent to ${r.sent_to}.`);
      } catch (e) { err(e.detail); }
    };
    $('#mfa-rc', card).onclick = async () => {
      const f = await ask('Replace recovery codes', 'Replace');
      if (!f) return;
      try { const r = await post('/auth/mfa/recovery-codes', f); showRecoveryCodes(card, r.recovery_codes); }
      catch (e) { err(e.detail); }
    };
    $('#mfa-off', card).onclick = async () => {
      const f = await ask('Turn off two-factor sign-in', 'Turn off');
      if (!f) return;
      try { await post('/auth/mfa/disable', f); ok('Two-factor sign-in is off.'); renderMfaCard(card); }
      catch (e) { err(e.detail); }
    };
    return;
  }

  const opt = (m, hint) => `<label class="row" style="gap:8px;align-items:flex-start;margin:6px 0;${av[m] ? '' : 'opacity:.55'}">
      <input type="radio" name="mfa-m" value="${m}" ${av[m] ? '' : 'disabled'} style="margin-top:4px">
      <span><strong>${MFA_LABEL[m]}</strong><br><span class="small muted">${hint}</span></span></label>`;
  card.innerHTML = `
    <div class="row row-split">
      <div><h2 class="mt-0">Two-factor sign-in</h2>
        <p class="small muted measure">A second code after your password. Choose how you receive it;
          nothing changes until you type back a code, so a wrong choice cannot lock you out.</p></div>
      <span class="pill st-warn">Off</span>
    </div>
    ${st.local_password ? '' : '<p class="small">Your account signs in through the directory; two-factor here protects the VEYRS session only.</p>'}
    <div class="mt-2">
      ${opt('totp', av.totp ? 'Google Authenticator, Microsoft Authenticator, 1Password, Aegis… Works offline.' : 'Turned off by your organization.')}
      ${opt('email', av.email ? 'A code to your account e-mail address.' : inst.email ? 'Turned off by your organization.' : 'Not available: this installation has no mail relay (VEYRS_SMTP_HOST).')}
      ${opt('telegram', av.telegram ? `A code from the Telegram bot${st.telegram_bot ? ' <span class="mono">@' + esc(st.telegram_bot) + '</span>' : ''}.` : inst.telegram ? 'Turned off by your organization.' : 'Not available: no Telegram bot is configured (VEYRS_TELEGRAM_BOT_TOKEN).')}
    </div>
    <div id="mfa-tg" hidden style="margin-top:8px;max-width:520px">
      <label>Your Telegram chat id *</label><input id="mfa-chat" inputmode="numeric" placeholder="123456789">
      <p class="small muted">First open ${st.telegram_bot ? '<span class="mono">@' + esc(st.telegram_bot) + '</span>' : 'the VEYRS bot'} in Telegram and press
        <strong>Start</strong> (a bot cannot write to you before that). Your chat id is the number
        <span class="mono">@userinfobot</span> replies with.</p>
    </div>
    <div class="row mt-3"><button class="btn btn-sm btn-primary" id="mfa-start" disabled>Continue</button></div>
    <div id="mfa-step"></div>`;
  let method = null;
  $$('input[name="mfa-m"]', card).forEach(r => { r.onchange = () => {
    method = r.value; $('#mfa-start', card).disabled = false; $('#mfa-tg', card).hidden = method !== 'telegram';
  }; });
  $('#mfa-start', card).onclick = async () => {
    const body = { method };
    if (method === 'telegram') body.telegram_chat_id = $('#mfa-chat', card).value.trim();
    let r;
    try { r = await post('/auth/mfa/enroll', body); } catch (e) { err(e.detail); return; }
    const step = $('#mfa-step', card);
    step.innerHTML = `<div style="margin-top:14px;max-width:560px">
        ${method === 'totp' ? `
          <p class="small">Scan this with your authenticator app, or type the key by hand.</p>
          ${r.qr_svg ? `<div style="background:#fff;display:inline-block;padding:6px;border-radius:8px">${r.qr_svg}</div>` : ''}
          <p class="small">Key: <span class="mono">${esc((r.secret || '').replace(/(.{4})/g, '$1 ').trim())}</span></p>`
        : `<p class="small">${r.throttled ? 'A code was sent moments ago to' : 'We sent a code to'} <span class="mono">${esc(r.sent_to || '')}</span>.
             It expires in ${Math.round((r.expires_in || 300) / 60)} minutes.</p>`}
        <label>Code *</label><input id="mfa-code" autocomplete="one-time-code" inputmode="numeric" maxlength="6">
        <div class="row gap-2 mt-2">
          <button class="btn btn-sm btn-primary" id="mfa-act">Turn on</button>
          ${method === 'totp' ? '' : '<button class="btn btn-sm" id="mfa-resend">Send another code</button>'}
        </div></div>`;
    const resend = $('#mfa-resend', step);
    if (resend) resend.onclick = async () => {
      try { const x = await post('/auth/mfa/send-code'); ok(x.throttled ? 'The last code is still valid; wait a few seconds for a new one.' : `Code sent to ${x.sent_to}.`); }
      catch (e) { err(e.detail); }
    };
    $('#mfa-act', step).onclick = async () => {
      try {
        const a = await post('/auth/mfa/activate', { code: $('#mfa-code', step).value.trim() });
        ok('Two-factor sign-in is on.');
        // After a policy-forced enrolment the answer carries the full token
        // pair (0.41.0): the enrolment-only token cannot open anything else.
        showRecoveryCodes(card, a.recovery_codes, a.tokens ? () => finishEnrolment(a.tokens) : null);
      } catch (e) { err(e.status === 422 ? 'That code is not right, or it expired.' : e.detail); }
    };
  };
}

route('account', async view => {
  const me = await get('/auth/me');
  const local = me.local_account !== false;
  let rules = [];
  try { rules = (await get('/auth/password/policy')).rules || []; } catch { /* shown without the rules */ }
  view.innerHTML = `
    <div class="page-head"><div><h1>My account</h1>
      <p>How you sign in, and how the console looks in this browser.</p></div></div>
    <div class="card" id="mfa-card"><div class="loading">Loading…</div></div>
    <div class="card mt-4" id="email-card">
      <h2 class="mt-0">E-mail address</h2>
      <p class="small muted">Where sign-in codes, password resets and notifications go. A new address takes effect once you type
        the code we send to it, so a typo cannot lock you out; your old address is told about the change.</p>
      <dl class="kv mt-2"><dt>Current</dt><dd class="mono">${esc(me.email)}</dd></dl>
      ${local ? `<form id="email-form" class="form-stack mt-3">
        <div class="field"><label for="em-new">New e-mail address</label><input id="em-new" name="new_email" type="email" autocomplete="email" required></div>
        <div class="field"><label for="em-pw">Current password</label><input id="em-pw" name="current_password" type="password" autocomplete="current-password" required></div>
        <div><button class="btn btn-sm btn-primary">Send a code to the new address</button></div>
      </form>
      <form id="email-confirm" class="form-stack mt-3" hidden>
        <p class="small" id="em-sent"></p>
        <div class="field"><label for="em-code">Code from the e-mail</label><input id="em-code" name="code" autocomplete="one-time-code" inputmode="numeric" spellcheck="false" required></div>
        <div class="row gap-2"><button class="btn btn-sm btn-primary">Confirm the new address</button>
          <button type="button" class="btn btn-sm" id="em-cancel">Cancel</button></div>
      </form>` : `<p class="small mt-2">This account signs in through your directory or single sign-on: its e-mail address comes from there.</p>`}
    </div>
    <div class="card mt-4" id="pw-card">
      <h2 class="mt-0">Password</h2>
      ${local ? `<dl class="kv mt-2"><dt>Last changed</dt><dd>${me.password_changed_at ? fmtDate(me.password_changed_at) : '—'}</dd>
        <dt>Expires</dt><dd>${me.password_expires_at
          ? `${fmtDate(me.password_expires_at)} (${esc(passwordDaysText(me.password_days_left ?? 0))})${me.password_warn ? ' <span class="pill st-warn">Change it soon</span>' : ''}`
          : 'Never: your organization sets no maximum age'}</dd></dl>
      <p class="small muted">Your organization's rules: ${esc(rules.join('; ') || 'at least 12 characters')}.
        Changing it signs you out everywhere, here included. Forgot it? Use “Forgot your password?” on the sign-in screen.</p>
      <form id="pw-form" class="form-stack mt-3">
        <div class="field"><label for="pw-cur">Current password</label><input id="pw-cur" name="current_password" type="password" autocomplete="current-password" required></div>
        <div class="field"><label for="pw-new">New password</label><input id="pw-new" name="new_password" type="password" autocomplete="new-password" required></div>
        <div class="field"><label for="pw-again">Repeat the new password</label><input id="pw-again" name="again" type="password" autocomplete="new-password" required></div>
        <div><button class="btn btn-sm btn-primary">Change password</button></div>
      </form>` : `<p class="small">Your password is kept by your directory or identity provider: change or reset it there.</p>`}
    </div>
    <div class="card mt-4" id="display-card"></div>
    <div class="card mt-4" id="appearance-card">
      <h2 class="mt-0" id="appearance-h">Appearance</h2>
      <p class="small muted">Applies at once and is stored on your account, so every browser you sign in from uses it. The same choices are in the account menu (top right) and in the command palette.</p>
      <h3 class="small mt-3 mb-2" id="style-h">Style</h3>
      <fieldset class="theme-choice style-choice" aria-labelledby="style-h">
        <legend class="sr-only">Style</legend>
        ${STYLES.map(st => `<label class="theme-opt">
          <input type="radio" name="style-pref" value="${st}"${st === styleChoice ? ' checked' : ''}>
          <span class="style-swatch style-swatch-lg" data-swatch="${st}" aria-hidden="true"></span>
          <span class="theme-opt-text"><strong>${STYLE_LABEL[st]}</strong><span class="small muted">${esc(STYLE_HINT[st])}</span></span>
        </label>`).join('')}
      </fieldset>
      <h3 class="small mt-4 mb-2" id="mode-h">Light, dark or system</h3>
      <fieldset class="theme-choice" aria-labelledby="mode-h">
        <legend class="sr-only">Theme</legend>
        ${THEME_PREFS.map(t => `<label class="theme-opt">
          <input type="radio" name="theme-pref" value="${t}"${t === themeChoice ? ' checked' : ''}>
          <span class="theme-opt-ico">${themeSvg(t)}</span>
          <span class="theme-opt-text"><strong>${THEME_LABEL[t]}</strong><span class="small muted">${esc(THEME_HINT[t])}</span></span>
        </label>`).join('')}
      </fieldset>
      <p class="small muted mt-2 m-0" id="theme-now" aria-live="polite"></p>
    </div>`;
  $$('input[name="theme-pref"]', view).forEach(r => { r.onchange = () => { if (r.checked) setThemePref(r.value); }; });
  $$('input[name="style-pref"]', view).forEach(r => { r.onchange = () => { if (r.checked) setStylePref(r.value); }; });
  syncThemeControls();
  renderMfaCard($('#mfa-card'));
  displayCard($('#display-card'));
  const ef = $('#email-form'), ec = $('#email-confirm');
  if (ef) ef.onsubmit = async e => {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.target));
    try {
      const r = await post('/auth/me/email', f);
      $('#em-sent').textContent = `We sent a code to ${r.sent_to}. It is valid for ${Math.round(r.expires_in / 60)} minutes and works once.`;
      ef.hidden = true; ec.hidden = false; $('#em-code').focus();
    } catch (ex) { err(ex.detail); }
  };
  if (ec) {
    ec.onsubmit = async e => {
      e.preventDefault();
      try {
        const r = await post('/auth/me/email/confirm', { code: $('#em-code').value.trim() });
        ok('Your e-mail address is now ' + r.email + '.');
        render();
      } catch (ex) { err(ex.detail); }
    };
    $('#em-cancel').onclick = () => { ec.hidden = true; ef.hidden = false; };
  }
  const pf = $('#pw-form');
  if (pf) pf.onsubmit = async e => {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.target));
    if (f.new_password !== f.again) { err('The two new passwords differ.'); return; }
    try {
      await post('/auth/password', { current_password: f.current_password, new_password: f.new_password });
      ok('Password changed. Sign in again with the new one.');
      setTimeout(logout, 1200);
    } catch (ex) { err(ex.detail); }
  };
});

/* ── Administration → RADIUS ───────────────────────────────────────────
   Sign-in through the organization's RADIUS server (FortiAuthenticator, NPS,
   Duo proxy, FreeRADIUS...) with ITS second factor: when the server answers
   Access-Challenge, the console shows the server's own message and sends the
   code back. Message-Authenticator is required on every answer and cannot be
   switched off (Blast-RADIUS). The shared secret is write-only. */
async function adminRadius(body) {
  let st;
  try { st = await get('/radius'); }
  catch (e) { body.innerHTML = `<div class="card"><h2>RADIUS</h2><p class="muted">${esc(e.detail || e.message)}</p></div>`; return; }
  const map = Object.entries(st.value_role_map || {}).map(([k, v]) => `${k}=${v}`).join('\n');
  body.innerHTML = `
    <div class="card">
      <div class="row row-split">
        <div><h2 class="mt-0">RADIUS sign-in</h2>
          <p class="small muted measure">People sign in with the password and the second factor of your
            RADIUS server — the same ones as the VPN. When the server asks for a code (Access-Challenge), VEYRS shows its
            message and sends the code back; that is the second factor, so VEYRS does not ask for its own. Accounts must
            exist here first (their username or e-mail is the RADIUS User-Name). Platform administrators always use their
            local password. Register VEYRS on the server as a RADIUS client with the address of every app node.</p></div>
        <span class="pill ${st.enabled ? 'st-succeeded' : 'st-neutral'}">${st.enabled ? 'On' : 'Off'}</span>
      </div>
      <form id="rad-form" style="max-width:640px;margin-top:10px">
        <label>Servers (host or host:port, one per line, tried in order on timeout) *</label>
        <textarea name="servers" rows="3" spellcheck="false">${esc((st.servers || []).join('\n'))}</textarea>
        <label>Shared secret ${st.secret_set ? '<span class="small muted">(stored — leave empty to keep it)</span>' : '*'}</label>
        <input name="secret" type="password" autocomplete="new-password" placeholder="${st.secret_set ? '••••••••' : 'at least 16 characters'}">
        <div class="row gap-3">
          <div><label>Timeout (s)</label><input name="timeout_seconds" type="number" min="1" max="120" value="${esc(String(st.timeout_seconds))}"></div>
          <div><label>Retries</label><input name="retries" type="number" min="0" max="3" value="${esc(String(st.retries))}"></div>
          <div><label>NAS-Identifier</label><input name="nas_identifier" value="${esc(st.nas_identifier || 'veyrs')}"></div>
        </div>
        <p class="small muted">Push approval (FortiToken Mobile, Duo push) holds the answer until the person approves: use 60 s.</p>
        <label>Role from the reply attribute</label>
        <select name="role_attribute">${['', 'Class', 'Filter-Id'].map(a => `<option value="${a}" ${st.role_attribute === a ? 'selected' : ''}>${a || '— roles are managed in VEYRS —'}</option>`).join('')}</select>
        <label>Value → role slug (one per line, e.g. <span class="mono">veyrs-admins=org-admin</span>)</label>
        <textarea name="value_role_map" rows="3" spellcheck="false">${esc(map)}</textarea>
        <dl class="kv mt-2"><dt>Message-Authenticator</dt><dd>${esc(st.message_authenticator)} — answers without it are discarded (CVE-2024-3596)</dd></dl>
        <div class="row gap-2 mt-2">
          <button class="btn btn-sm btn-primary" data-save="1">Save</button>
          <button class="btn btn-sm" data-save="toggle">${st.enabled ? 'Turn off' : 'Save and turn on'}</button>
        </div>
      </form>
    </div>
    <div class="card mt-4">
      <h2>Test with a test account</h2>
      <p class="small muted measure">A real exchange with the SAVED settings. RADIUS has no lookup, so the test
        needs a password: use a dedicated test account, never a colleague's. Nothing is stored or logged but the user name.</p>
      <form id="rad-test" style="max-width:420px">
        <label>User name</label><input name="user_name" autocomplete="off" spellcheck="false" required>
        <label>Password</label><input name="password" type="password" autocomplete="off" required>
        <label>Code <span class="small muted">(only after the server asked for one)</span></label><input name="code" autocomplete="off">
        <button class="btn btn-sm mt-2">Run the test</button>
      </form>
      <div id="rad-result" class="mt-2"></div>
    </div>`;
  const form = $('#rad-form', body);
  const read = () => {
    const f = Object.fromEntries(new FormData(form));
    const out = {
      servers: f.servers.split('\n').map(s => s.trim()).filter(Boolean),
      timeout_seconds: Number(f.timeout_seconds), retries: Number(f.retries),
      nas_identifier: f.nas_identifier.trim(), role_attribute: f.role_attribute,
      value_role_map: Object.fromEntries(f.value_role_map.split('\n').map(l => l.split('=').map(x => x.trim())).filter(p => p.length === 2 && p[0] && p[1])),
    };
    if (f.secret) out.secret = f.secret;
    return out;
  };
  form.onclick = async e => {
    const which = e.target.dataset.save;
    if (!which) return;
    e.preventDefault();
    const payload = read();
    if (which === 'toggle') payload.enabled = !st.enabled;
    try { await put('/radius', payload); ok('RADIUS settings saved.'); adminRadius(body); }
    catch (ex) { err(ex.detail); }
  };
  $('#rad-test', body).onsubmit = async e => {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.target));
    const out = $('#rad-result', body);
    out.innerHTML = '<p class="small muted">Asking the server…</p>';
    try {
      const r = await post('/radius/test', { user_name: f.user_name, password: f.password, code: f.code || null });
      out.innerHTML = (r.challenge ? `<p class="small"><strong>The server asks:</strong> ${esc(r.message || tr('a code'))}. Type it in Code and run the test again.</p>` : '')
        + table([
          { label: 'Step', cell: s => esc(s.step) },
          { label: 'Result', cell: s => s.ok ? '<span class="pill st-succeeded">ok</span>' : '<span class="pill st-failed">failed</span>' },
          { label: 'Detail', cell: s => `<span class="small">${esc(s.detail)}</span>` },
        ], r.steps || []);
    } catch (ex) { out.innerHTML = ''; err(ex.detail); }
  };
}

/* ── Administration → Single sign-on (OIDC) ────────────────────────────
   Any OpenID Connect provider (Authentik, Entra ID, Okta, Keycloak...). Off
   until configured here; the client secret is write-only. The redirect URI to
   register at the provider is this console's own address. */
async function adminSso(body) {
  let st;
  try { st = await get('/oidc'); }
  catch (e) { body.innerHTML = `<div class="card"><h2>Single sign-on</h2><p class="muted">${esc(e.detail || e.message)}</p></div>`; return; }
  const suggested = location.origin + '/api/v1/auth/oidc/callback';
  const map = Object.entries(st.group_role_map || {}).map(([k, v]) => `${k}=${v}`).join('\n');
  body.innerHTML = `
    <div class="card">
      <div class="row row-split">
        <div><h2 class="mt-0">Single sign-on (OpenID Connect)</h2>
          <p class="small muted measure">People sign in at your identity provider — Authentik, Entra ID,
            Okta, Keycloak — with its password, second factor and policies, and come back signed in. Create a confidential
            OIDC client there with the redirect URI below. Accounts are matched by e-mail; platform administrators always
            use their local password. Nothing changes until you turn it on.</p></div>
        <span class="pill ${st.enabled ? 'st-succeeded' : 'st-neutral'}">${st.enabled ? 'On' : 'Off'}</span>
      </div>
      <form id="sso-form" style="max-width:680px;margin-top:10px">
        <label>Issuer URL *</label>
        <input name="issuer" spellcheck="false" placeholder="https://auth.example.com/application/o/veyrs/" value="${esc(st.issuer || '')}">
        <label>Client ID *</label><input name="client_id" spellcheck="false" value="${esc(st.client_id || '')}">
        <label>Client secret ${st.client_secret_set ? '<span class="small muted">(stored — leave empty to keep it)</span>' : '*'}</label>
        <input name="client_secret" type="password" autocomplete="new-password">
        <label>Redirect URI (register exactly this at the provider) *</label>
        <input name="redirect_uri" spellcheck="false" value="${esc(st.redirect_uri || suggested)}">
        <label>Scopes</label><input name="scopes" value="${esc(st.scopes || 'openid email profile')}">
        <div class="row gap-3">
          <div><label>E-mail claim</label><input name="email_claim" value="${esc(st.email_claim || 'email')}"></div>
          <div><label>Groups claim</label><input name="groups_claim" value="${esc(st.groups_claim || 'groups')}"></div>
          <div><label>Button label</label><input name="button_label" value="${esc(st.button_label || 'Sign in with SSO')}"></div>
        </div>
        <label>Group → role slug (one per line, e.g. <span class="mono">veyrs-admins=org-admin</span>; empty = roles are managed in VEYRS)</label>
        <textarea name="group_role_map" rows="3" spellcheck="false">${esc(map)}</textarea>
        <label class="row" style="gap:8px;margin-top:8px"><input type="checkbox" name="jit_provisioning" ${st.jit_provisioning ? 'checked' : ''}>
          Create the account on first sign-in (off: the account must exist here)</label>
        <label class="row" style="gap:8px"><input type="checkbox" name="require_mfa_amr" ${st.require_mfa_amr ? 'checked' : ''}>
          Refuse a sign-in the provider does not report as multi-factor (<span class="mono">amr</span> claim)</label>
        <div class="row gap-2 mt-3">
          <button class="btn btn-sm btn-primary" data-save="1">Save</button>
          <button class="btn btn-sm" data-save="toggle">${st.enabled ? 'Turn off' : 'Save and turn on'}</button>
          <button class="btn btn-sm" data-save="test">Check the provider</button>
        </div>
      </form>
      <div id="sso-result" class="mt-2"></div>
    </div>`;
  const form = $('#sso-form', body);
  const read = () => {
    const f = Object.fromEntries(new FormData(form));
    const out = {
      issuer: f.issuer.trim(), client_id: f.client_id.trim(), redirect_uri: f.redirect_uri.trim(),
      scopes: f.scopes.trim(), email_claim: f.email_claim.trim(), groups_claim: f.groups_claim.trim(),
      button_label: f.button_label.trim(), jit_provisioning: !!f.jit_provisioning, require_mfa_amr: !!f.require_mfa_amr,
      group_role_map: Object.fromEntries(f.group_role_map.split('\n').map(l => l.split('=').map(x => x.trim())).filter(p => p.length === 2 && p[0] && p[1])),
    };
    if (f.client_secret) out.client_secret = f.client_secret;
    return out;
  };
  form.onclick = async e => {
    const which = e.target.dataset.save;
    if (!which) return;
    e.preventDefault();
    if (which === 'test') {
      const out = $('#sso-result', body);
      out.innerHTML = '<p class="small muted">Asking the provider…</p>';
      try {
        const r = await post('/oidc/test');
        out.innerHTML = table([
          { label: 'Step', cell: s => esc(s.step) },
          { label: 'Result', cell: s => s.ok ? '<span class="pill st-succeeded">ok</span>' : '<span class="pill st-failed">failed</span>' },
          { label: 'Detail', cell: s => `<span class="small">${esc(s.detail)}</span>` },
        ], r.steps || []);
      } catch (ex) { out.innerHTML = ''; err(ex.detail); }
      return;
    }
    const payload = read();
    if (which === 'toggle') payload.enabled = !st.enabled;
    try { await put('/oidc', payload); ok('Single sign-on settings saved.'); adminSso(body); }
    catch (ex) { err(ex.detail); }
  };
}

/* Back from the identity provider: #/sso?h=<one-time handoff> or ?error=... */
async function ssoLanding() {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  history.replaceState(null, '', location.pathname);            // the handoff never stays in the address bar
  if (params.get('error')) {
    $('#login').hidden = false;
    const box = $('#login-error'); box.textContent = 'Single sign-on: ' + params.get('error'); box.hidden = false;
    return true;
  }
  if (!params.get('h')) return false;
  try {
    const tok = await api('/auth/oidc/exchange', { method: 'POST', body: JSON.stringify({ handoff: params.get('h') }) });
    store.save(tok, $('#l-org').value.trim() || store.org);
    await enterApp(await get('/auth/me'));
  } catch (ex) {
    $('#login').hidden = false;
    const box = $('#login-error'); box.textContent = 'Single sign-on failed: ' + (ex.detail || 'try again'); box.hidden = false;
  }
  return true;
}

async function ssoButton() {
  try {
    const r = await api('/auth/sso');
    if (!r || !r.available) return;
    $('#sso-btn').hidden = false;
    $('#sso-btn').onclick = async () => {
      const org = $('#l-org').value.trim();
      const box = $('#login-error');
      if (!org) { box.textContent = 'Type your organization first.'; box.hidden = false; return; }
      try {
        const s = await api('/auth/oidc/' + encodeURIComponent(org) + '/start');
        localStorage.setItem('veyrs.org', org);
        location.href = s.authorization_url;
      } catch (ex) { box.textContent = ex.detail || 'Single sign-on is not available for this organization.'; box.hidden = false; }
    };
  } catch { /* SSO is optional: no button */ }
}

/* Eighteen tabs in one row wrapped onto three lines and read as one list.
   They are three questions: who gets in, what flows in, how it runs. The
   sidebar uses the same three labels (`sec:` in NAV). */
const ADMIN_SECTIONS = [
  ['Access',      ['users', 'teams', 'roles', 'departments', 'apikeys', 'passwords', 'directory', 'radius', 'sso']],
  ['Data intake', ['ticketing', 'sources', 'teamimport', 'scanning']],
  ['Policies & automation', ['riskregister']],
  ['Platform',    ['org', 'secrets', 'software', 'network', 'proxy', 'truststore', 'webcert', 'updates', 'modules', 'jobs', 'diagnostics']],
];
const adminSection = tab => (ADMIN_SECTIONS.find(([, keys]) => keys.includes(tab)) || ADMIN_SECTIONS[0])[1];

/* Each Administration tab is a page of its own in the Settings menu
   (0.42.0), so the head names it and says what it is for. */
const ADMIN_BLURB = {
  users: 'Accounts that can sign in, how each one is authenticated, and what it can see.',
  teams: 'Groups that own assets and receive the findings and tickets assigned to them.',
  roles: 'Named sets of permissions. Every endpoint checks them on the server; the console only reflects them.',
  departments: 'The departments of this organization.',
  apikeys: 'Credentials for scripts and integrations, each with its own scopes and expiry.',
  directory: 'LDAP / Active Directory sign-in and group mapping.',
  radius: 'Sign-in through your RADIUS server, with its password and second factor (FortiToken, Duo and the like).',
  sso: 'OpenID Connect providers users can sign in with.',
  ticketing: 'Whether tickets live in VEYRS or in your ITSM, and how the two stay in step.',
  sources: 'Other inventories (CMDB, NetBox, virtualisation) VEYRS reads assets from on a schedule.',
  teamimport: 'Create teams from another system of record, such as NetBox.',
  scanning: 'The switch that decides whether VEYRS may probe anything itself, or only ingest results.',
  riskregister: 'Turn the risk register on or off for this organization.',
  secrets: 'Where the credentials VEYRS uses are stored: sealed in its database or in an external vault.',
  passwords: 'Whether a second factor is required, what a password kept by VEYRS must look like, how often it changes, and whether people may reset a forgotten one by e-mail.',
  org: 'Name, default language and sign-in identifier (slug) of this organization.',
  software: 'What the node that answered runs: component versions, and Python packages compared with the lock.',
  network: 'The hosts this installation must reach, and what each one is for.',
  proxy: 'The HTTP or HTTPS proxy VEYRS uses to reach the Internet: feeds, update check, cloud connectors, AI endpoints.',
  truststore: 'Private certificate authorities VEYRS trusts when it connects out to your systems.',
  webcert: 'The certificate VEYRS presents to browsers on HTTPS: request one here and have it signed, or upload one with its key.',
  updates: 'The installed version, signed releases, and applying one through the root updater.',
  modules: 'Switch whole sections of VEYRS on or off for this installation. A module that is off uses no resources; its data is kept.',
  jobs: 'The background jobs of the modules that are on: when each last ran, how long it took and whether it worked.',
  diagnostics: 'What runs on every node against what should, and what to do about each difference.',
};
function adminTabLabel(tab) {
  const it = (configureGroup() || { items: [] }).items.find(i => i.path === 'admin');
  const kids = (it && it.children) || [];
  const c = kids.find(k => k.q && k.q.tab === tab) || (!tab && kids.find(k => k.def));
  return c ? c.label : '';
}

route('admin', async (view, _p, params) => {
  const tab = params.get('tab') || 'users';
  view.innerHTML = `
    <div class="page-head"><div><h1>${esc(adminTabLabel(tab) || 'Administration')}</h1>
      <p>${esc(ADMIN_BLURB[tab] || 'Who can sign in, where data comes from, and how this installation runs.')}</p></div></div>
    <nav class="seg" aria-label="Administration sections">${ADMIN_SECTIONS.map(([label, keys]) =>
      `<button type="button" data-t="${keys[0]}" class="${keys.includes(tab) ? 'active' : ''}">${label}</button>`).join('')}</nav>
    <div class="tabs">${[['users', 'Users'], ['teams', 'Teams'], ['roles', 'Roles'], ['departments', 'Departments'], ['apikeys', 'API keys'], ['passwords', 'Password policy'], ['directory', 'Directory'], ['radius', 'RADIUS'], ['sso', 'Single sign-on'], ['ticketing', 'Ticketing'], ['sources', 'Asset sources'], ['teamimport', 'Import teams'], ['scanning', 'Scanning'], ['riskregister', 'Risk register'], ['org', 'Organization'], ['secrets', 'Secret storage'], ['software', 'Installed software'], ['network', 'Network access'], ['proxy', 'Outbound proxy'], ['truststore', 'Trust store'], ['webcert', 'Web certificate'], ['updates', 'Software update'], ['modules', 'Modules'], ['jobs', 'Jobs'], ['diagnostics', 'Diagnostics']]
      .filter(([k]) => adminSection(tab).includes(k))
      .map(([k, l]) => `<button data-t="${k}" class="${tab === k ? 'active' : ''}">${l}</button>`).join('')}</div>
    <div id="adm-body"><div class="loading">Loading…</div></div>`;
  view.querySelectorAll('.tabs, .seg').forEach(el => { el.onclick = e => { if (e.target.dataset.t) location.hash = '#/admin?tab=' + e.target.dataset.t; }; });
  const body = $('#adm-body');

  /* NetBox explorer (0.68.0; shared with Import teams since 0.70.0). */
  /* ── NetBox source form (0.68.0, owner request) ─────────────────────
     Connection → Credentials → What to sync → Behaviour. What to sync is
     either a template (the standard devices one, or the file
     netbox-explorer.py saves) or picked by browsing NetBox right here, the
     way the explorer does it: open a list, filter it, look at real records,
     tick fields. Both end in the same "What syncs" table; Save stores it and
     starts a sync. No value translation and no promotion step: what NetBox
     says goes straight into the asset register. */
  const NB_ASSET_TARGETS = ['name', 'hostname', 'fqdn', 'serial', 'asset_type', 'operating_system',
    'os_version', 'environment', 'criticality', 'exposure', 'data_classification', 'location',
    'owner_label', 'team_label', 'status_label', 'ip_addresses', 'mac_addresses', 'tags'];
  const NB_ASSET_COLLECTIONS = ['dcim.devices', 'virtualization.virtual-machines'];
  /* What VEYRS makes of a NetBox device with no other instruction (the explorer's DEFAULT_TARGETS). */
  const NB_DEFAULT_TARGETS = { name: 'hostname', serial: 'serial', 'platform.name': 'operating_system',
    'site.name': 'location', 'cluster.name': 'location', 'tenant.name': 'team_label',
    'status.value': 'status_label', 'primary_ip4.address': 'ip_addresses' };
  const NB_STANDARD = { 'dcim.devices': { filter: '', fields: { hostname: 'name', serial: 'serial',
    operating_system: 'platform.name', location: 'site.name', team_label: 'tenant.name',
    status_label: 'status.value', ip_addresses: 'primary_ip4.address' } } };
  const nbGuess = (path, teams) => {
    if (teams) { const last = path.split('.').pop(); return ['name', 'slug', 'description', 'email'].includes(last) ? last : ''; }
    if (NB_DEFAULT_TARGETS[path]) return NB_DEFAULT_TARGETS[path];
    let n = path.replace(/\[\d+\]/g, '').toLowerCase().replace(/\./g, '_').replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
    if (!/^[a-z]/.test(n)) n = 'f_' + n;
    return 'extra.' + n.slice(0, 50);
  };
  /* NetBox template (0.66.0): the JSON the standalone NetBox explorer saves.
     root.nbTpl holds it while the editor is open; the table below is its
     editable view and nbTplRead folds the edits back before any call. */
  const TPL_KIND = 'veyrs.netbox-template/1';
  const TEAM_TARGETS = ['name', 'slug', 'description', 'email'];
  const nbTpl = root => {
    if (!root.nbTpl) {
      let t = null;
      try { t = JSON.parse(root.dataset.tpl || 'null'); } catch (_) { t = null; }
      root.nbTpl = { kind: TPL_KIND, assets: (t && t.assets) || {}, teams: (t && t.teams) || null };
    }
    return root.nbTpl;
  };
  const nbTplRender = root => {
    const box = root.querySelector('#nb-tpl');
    if (!box) return;
    const t = nbTpl(root);
    const sec = (key, entry, teams) => `<div class="card mt-1" data-tplsec="${teams ? 'teams' : 'assets'}" data-tplcol="${esc(key)}">
      <div class="row gap-2" style="align-items:flex-end">
        <div><strong class="mono">${esc(key)}</strong><br><span class="small muted">${esc(teams ? tr('teams') : tr('asset fields'))}</span></div>
        <label class="field" style="flex:1"><span class="lbl">NetBox filter</span>
          <input name="tplf" value="${esc(entry.filter || '')}" placeholder="${esc(tr('every record'))}" autocomplete="off"></label>
      </div>
      <div class="table-wrap"><table><thead><tr><th>${esc(teams ? tr('Team attribute') : tr('VEYRS field'))}</th>
        <th>NetBox path</th><th></th></tr></thead><tbody>
      ${Object.entries(entry.fields || {}).map(([target, path]) => `<tr data-tplpath="${esc(path)}">
        <td>${teams ? `<select name="tplt">${TEAM_TARGETS.map(x => `<option ${x === target ? 'selected' : ''}>${x}</option>`).join('')}</select>`
                    : `<input name="tplt" value="${esc(target)}" list="veyrs-fields">`}</td>
        <td class="mono">${esc(path)}</td>
        <td><button type="button" class="btn btn-sm nb-tpl-del" title="Remove this field">✕</button></td></tr>`).join('')}
      </tbody></table></div></div>`;
    const assets = root.dataset.only === 'teams' ? [] : Object.entries(t.assets || {});
    box.innerHTML = assets.length || t.teams
      ? assets.map(([c, e]) => sec(c, e, false)).join('') + (t.teams ? sec(t.teams.collection, t.teams, true) : '')
      : `<p class="small muted">${esc(tr('Nothing selected yet: use a template, or pick fields from NetBox.'))}</p>`;
  };
  const nbTplRead = root => {
    const t = nbTpl(root);
    root.querySelectorAll('#nb-tpl [data-tplsec]').forEach(card => {
      const teams = card.dataset.tplsec === 'teams';
      const entry = teams ? t.teams : t.assets[card.dataset.tplcol];
      if (!entry) return;
      entry.filter = card.querySelector('[name="tplf"]').value.trim();
      const fields = {};
      card.querySelectorAll('tr[data-tplpath]').forEach(row => {
        const target = row.querySelector('[name="tplt"]').value.trim();
        if (!target) return;
        if (fields[target]) throw { detail: tr('“{field}” is chosen twice in {list}; one path per field.', { field: target, list: card.dataset.tplcol }) };
        fields[target] = row.dataset.tplpath;
      });
      entry.fields = fields;
    });
    Object.keys(t.assets).forEach(c => { if (!Object.keys(t.assets[c].fields).length) delete t.assets[c]; });
    if (t.teams && !Object.keys(t.teams.fields).length) t.teams = null;
    return { kind: TPL_KIND, assets: t.assets, teams: t.teams };
  };
  /* The connection typed in the form; what is blank comes from the saved source. */
  const nbxConn = root => {
    const v = n => root.querySelector(`[name="${n}"]`)?.value?.trim() || '';
    const creds = v('cred_mode') === 'password'
      ? { username: v('cred:username'), password: root.querySelector('[name="cred:password"]').value }
      : { token: v('cred:token') };
    return { source_id: root.dataset.sid || null, base_url: v('base_url'),
             verify_tls: root.querySelector('[name="verify_tls"]') ? root.querySelector('[name="verify_tls"]').checked : null,
             credentials: Object.values(creds).some(Boolean) ? creds : null };
  };
  const nbxLimit = root => Math.max(1, Math.min(200, Number(root.querySelector('#nbx-limit').value) || 10));
  /* The selected record as the explorer's object tree: field, value, type, path.
     Clicking a field ticks it in the Fields table below. */
  const nbxObj = (val, path) => {
    const kids = Array.isArray(val) ? val.map((v, i) => [`[${i}]`, v, `${path}[${i}]`])
      : Object.entries(val).map(([k, v]) => [k, v, path ? `${path}.${k}` : k]);
    return `<ul class="nbx-obj">${kids.map(([k, v, p]) => {
      if (v && typeof v === 'object') {
        const sum = Array.isArray(v) ? `[${v.length}]` : (v.display || v.name || `{${Object.keys(v).length}}`);
        return `<li><details><summary><span class="mono">${esc(k)}</span> <span class="muted">${esc(sum)}</span></summary>${nbxObj(v, p)}</details></li>`;
      }
      return `<li><button type="button" class="nbx-leaf" data-nbpick="${esc(p)}" title="${esc(p)}"><span class="mono">${esc(k)}</span>
        <span>${esc(v === null ? 'null' : String(v))}</span> <span class="muted small">${esc(v === null ? 'null' : typeof v)}</span></button></li>`;
    }).join('')}</ul>`;
  };
  const nbxPreview = (root, r) => {
    root.nbx = r;
    const teams = !NB_ASSET_COLLECTIONS.includes(r.list_key);
    const n = (r.rows || []).length;
    const teamSel = guess => `<select name="nbx-target">${['', 'name', 'slug', 'description', 'email']
      .map(x => `<option value="${x}" ${x === guess ? 'selected' : ''}>${x || '—'}</option>`).join('')}</select>`;
    root.querySelector('#nbx-out').innerHTML = `
      <div class="row gap-2" style="align-items:flex-end;flex-wrap:wrap">
        <label class="field" style="flex:1;min-width:240px"><span class="lbl">${esc(tr('Filter (NetBox query, e.g. q=router&site=zrh&status=active)'))}</span>
          <input id="nbx-filter" value="${esc(r.filter || '')}" autocomplete="off" spellcheck="false"></label>
        <button type="button" class="btn btn-sm" id="nbx-reload">${esc(tr('Reload'))}</button>
      </div>
      <p><strong class="mono">${esc(r.list_key)}</strong> · ${esc(tr('{c} records match the filter; showing {n}.',
        { c: fmtNum(r.count ?? 0), n: fmtNum(n) }))}
        <span class="pill ${teams ? 'st-neutral' : 'st-ok'}">${esc(tr(teams ? 'teams list' : 'assets'))}</span></p>
      <div class="nbx-recs">
        <div class="table-wrap"><table><thead><tr>${teams ? `<th><input type="checkbox" id="nbx-selall" aria-label="${esc(tr('Select every record shown'))}"></th>` : ''}<th>id</th><th>${esc(tr('display / name'))}</th></tr></thead><tbody>
        ${(r.rows || []).map((row, i) => `<tr data-nbrow="${i}" style="cursor:pointer" title="${esc(tr('Show this record'))}" ${i ? '' : 'aria-current="true"'}>
          ${teams ? `<td><input type="checkbox" name="nbx-sel" value="${esc(row.id)}" aria-label="${esc(row.display || row.name || row.id)}"></td>` : ''}
          <td class="mono">${esc(row.id)}</td><td>${esc(row.display || row.name || '')}</td></tr>`).join('')}
        </tbody></table></div>
        <div class="nbx-rec" id="nbx-rec">${n ? nbxObj(r.rows[0], '') : `<p class="small muted">${esc(tr('No record matches.'))}</p>`}</div>
      </div>
      ${teams ? `<p class="small muted">${esc(tr('Tick the records to import only those teams; with none ticked, every record the filter matches is imported.'))}</p>` : ''}
      <h4>${esc(tr('Fields'))}</h4>
      <input id="nbx-fsearch" class="mb-2" placeholder="${esc(tr('Search fields'))}" autocomplete="off">
      <div class="table-wrap"><table><thead><tr><th></th><th>${esc(tr('NetBox path'))}</th><th>${esc(tr('Type'))}</th>
        <th>${esc(tr('Filled'))}</th><th>${esc(tr('Examples'))}</th><th>${esc(tr(teams ? 'Team attribute' : 'VEYRS field'))}</th></tr></thead><tbody>
        ${(r.fields || []).map(f => `<tr data-nbfield="${esc(f.path)}">
          <td><input type="checkbox" name="nbx-pick" aria-label="${esc(f.path)}"></td>
          <td class="mono">${esc(f.path)}</td><td class="small">${esc((f.types || []).join(', '))}</td>
          <td>${f.filled}/${n}</td><td class="small">${esc((f.examples || []).join(' | '))}</td>
          <td>${teams ? teamSel(nbGuess(f.path, true))
            : `<input name="nbx-target" list="nb-asset-targets" placeholder="${esc(nbGuess(f.path, false))}" autocomplete="off">`}</td></tr>`).join('')}
        </tbody></table></div>
      ${r.filter ? `<label class="field mt-2"><span class="lbl">${esc(tr('What the filter {f} does when the ticked fields are added', { f: r.filter }))}</span>
        <select id="nbx-scope"><option value="search">${esc(tr('Only narrows this search: sync every record of the list'))}</option>
          <option value="sync">${esc(tr('Also limits the sync: only the records it matches'))}</option></select></label>` : ''}
      <button type="button" class="btn btn-sm btn-primary mt-2" id="nbx-add">${esc(tr('Add ticked fields to what syncs'))}</button>
      <p class="small muted">${esc(tr('Assets come only from dcim/devices and virtualization/virtual-machines; any other list becomes the teams list.'))}</p>`;
  };
  /* `quiet` = called by Save: nothing ticked is not an error, a bad pick throws
     into the dialog (Save stops) instead of a toast. Returns whether fields were added. */
  /* Ticks are pending picks: cleared once added, so Save (which re-runs
     nbxAdd quietly) cannot put back a filter edited later in What syncs. */
  const nbxUntick = root => root.querySelectorAll('#nbx-out input[type="checkbox"]:checked').forEach(b => { b.checked = false; });
  const nbxAdd = async (root, quiet = false) => {
    const r = root.nbx;
    if (!r) return false;
    const fail = msg => { if (quiet) throw { detail: msg }; err(msg); return false; };
    const teams = !NB_ASSET_COLLECTIONS.includes(r.list_key);
    if (!teams && root.dataset.only === 'teams') return fail(tr('{list} holds assets, not teams: open the list your teams live in (tenancy → tenants).', { list: r.list_key }));
    const mapping = {};
    const t = nbTpl(root);
    nbTplRead(root);
    /* Ticked records become `id=` terms of the list's filter (NetBox ORs repeated
       keys, ANDs them with the rest): the import reads exactly those. */
    const ids = teams ? [...root.querySelectorAll('[name="nbx-sel"]:checked')].map(b => b.value) : [];
    /* The filter on screen goes into the sync only when asked (0.73.0): by
       default it narrows the search and the sync reads the whole list. */
    const scoped = root.querySelector('#nbx-scope')?.value === 'sync';
    const kept = (scoped ? r.filter || '' : '').split('&').filter(p => p.trim() && !(ids.length && /^\s*id=/i.test(p)));
    const filter = [...kept, ...ids.map(i => `id=${i}`)].join('&');  // the filter of the records on screen, not an unapplied edit
    const rows = [...root.querySelectorAll('#nbx-out tr[data-nbfield]')].filter(x => x.querySelector('[name="nbx-pick"]').checked);
    if (!rows.length && ids.length && t.teams && t.teams.collection === r.list_key) {
      t.teams.filter = filter;
      nbxUntick(root);
      nbTplRender(root);
      if (!quiet) ok(tr('{n} records chosen in {list}.', { n: ids.length, list: r.list_key }));
      return true;
    }
    if (!rows.length) return quiet ? false : fail(tr('Tick one or more fields first.'));
    for (const row of rows) {
      const box = row.querySelector('[name="nbx-target"]');
      const target = (box.value || '').trim() || (teams ? '' : box.placeholder);
      if (!target) continue;
      if (!teams && !NB_ASSET_TARGETS.includes(target) && !/^extra\.[a-z][a-z0-9_]{0,49}$/.test(target)) {
        return fail(tr('“{t}” is not a VEYRS field: pick one from the list, or a name that starts with extra.', { t: target }));
      }
      if (mapping[target]) return fail(tr('“{field}” is chosen twice in {list}; one path per field.', { field: target, list: r.list_key }));
      mapping[target] = row.dataset.nbfield;
    }
    if (!Object.keys(mapping).length) return fail(tr('Choose which team attribute each ticked field fills.'));
    let entry;
    if (teams) {
      if (t.teams && t.teams.collection !== r.list_key) {
        const sure = await modal({ title: tr('Replace the teams list?'),
          body: `<p>${esc(tr('Teams come from one list. {old} would be replaced by {new}.', { old: t.teams.collection, new: r.list_key }))}</p>`,
          actions: [{ label: tr('Replace') }] });
        if (!sure) return false;
        t.teams = null;
      }
      entry = t.teams = t.teams || { collection: r.list_key, filter: '', fields: {} };
    } else {
      entry = t.assets[r.list_key] = t.assets[r.list_key] || { filter: '', fields: {} };
    }
    entry.filter = filter;
    Object.assign(entry.fields, mapping);
    nbxUntick(root);
    nbTplRender(root);
    if (!quiet) ok(tr('{n} fields of {list} added to what syncs.', { n: Object.keys(mapping).length, list: r.list_key }));
    return true;
  };
  const nbxPanel = () => `
    <div class="row gap-2">
      <button type="button" class="btn btn-sm btn-primary" id="nbx-connect">${esc(tr('Connect'))}</button>
      <label class="inline">${esc(tr('Sample rows'))}
        <input id="nbx-limit" type="number" min="1" max="200" value="10" style="width:80px"></label>
      <span class="small muted" id="nbx-status">${esc(tr('Not connected.'))}</span>
    </div>
    <div class="nbx-grid mt-2">
      <div class="nbx-tree" id="nbx-tree"><p class="small muted">${esc(tr('Connect to see the NetBox API tree.'))}</p></div>
      <div class="nbx-main" id="nbx-out"><p class="small muted">${esc(tr('Open a list in the tree (dcim → devices) to see its records.'))}</p></div>
    </div>`;
  const nbxNodes = children => `<ul class="nbx-list">${(children || []).map(c =>
    `<li><button type="button" class="nbx-node" data-nbpath="${esc(c.path)}" ${c.path.includes('/') ? '' : 'aria-expanded="false"'}>${esc(c.name)}</button></li>`).join('')}</ul>`;
  /* One GET through the API, as the explorer's load_node: "" connects and
     fills the tree, an app expands under its node, a list fills the right side. */
  const nbxRead = async (root, btn, path, filter) => {
    const tree = root.querySelector('#nbx-tree');
    const out = root.querySelector('#nbx-out');
    const status = root.querySelector('#nbx-status');
    btn.disabled = true;
    if (!path) { status.className = 'small muted'; status.textContent = tr('Connecting…'); }
    try {
      const r = await post('/asset-sources/netbox-browse', { ...nbxConn(root), path, filter, limit: nbxLimit(root) });
      if (!path) {
        root.nbx = null;
        status.className = 'small st-ok';
        status.textContent = `NetBox ${r.netbox_version || '?'} · API ${r.api_version || '?'} · ${nbxConn(root).base_url || root.dataset.url || ''}`;
        tree.innerHTML = nbxNodes(r.children);
        out.innerHTML = `<p class="small muted">${esc(tr('Open a list in the tree (dcim → devices) to see its records.'))}</p>`;
      } else if (r.kind === 'index') {
        btn.insertAdjacentHTML('afterend', nbxNodes(r.children));
        btn.setAttribute('aria-expanded', 'true');
      } else {
        root.querySelectorAll('.nbx-node[aria-current]').forEach(x => x.removeAttribute('aria-current'));
        root.querySelector(`.nbx-node[data-nbpath="${CSS.escape(path)}"]`)?.setAttribute('aria-current', 'true');
        nbxPreview(root, r);
      }
    } catch (e2) {
      const why = e2.detail || e2.message || String(e2);
      if (!path) {
        status.className = 'small st-bad';
        status.textContent = why;
        tree.innerHTML = `<p class="small muted">${esc(tr('Not connected.'))}</p>`;
      } else {
        out.querySelector('.nbx-err')?.remove();
        out.insertAdjacentHTML('afterbegin', `<p class="small st-bad nbx-err">${esc(why)}</p>`);
      }
    } finally { btn.disabled = false; }
  };
  const nbWire = root => {
    root.addEventListener('change', e => {
      const n = e.target.name;
      if (n === 'cred_mode') {
        /* One method at a time: the other is hidden, disabled and emptied, so
           what is saved is exactly what is visible. */
        root.querySelectorAll('[data-credmode]').forEach(i => {
          const on = i.dataset.credmode === e.target.value;
          i.disabled = !on;
          i.closest('label').hidden = !on;
          if (!on) i.value = '';
        });
      } else if (e.target.id === 'nbx-selall') {
        root.querySelectorAll('[name="nbx-sel"]').forEach(b => { b.checked = e.target.checked; });
      } else if (n === 'nb_how') {
        root.querySelectorAll('[data-nbhow]').forEach(p => { p.hidden = p.dataset.nbhow !== e.target.value; });
      }
    });
    root.addEventListener('input', e => {
      if (e.target.id !== 'nbx-fsearch') return;
      const q = e.target.value.trim().toLowerCase();
      root.querySelectorAll('#nbx-out tr[data-nbfield]').forEach(row => {
        row.hidden = !!q && !row.textContent.toLowerCase().includes(q);
      });
    });
    root.addEventListener('click', async e => {
      const el = e.target;
      if (el.id === 'nb-std') {
        const t = nbTpl(root);
        nbTplRead(root);
        t.assets = JSON.parse(JSON.stringify(NB_STANDARD));
        nbTplRender(root);
        ok(tr('Standard devices template in place: every device, the usual fields. Save to sync it.'));
        return;
      }
      if (el.classList.contains('nb-tpl-del')) {
        el.closest('tr').remove();
        try { nbTplRead(root); } catch (x) { err(x.detail || String(x)); }
        nbTplRender(root);
        return;
      }
      if (el.id === 'nbx-add') { nbxAdd(root); return; }
      const rowEl = el.closest('tr[data-nbrow]');
      if (rowEl && root.nbx) {
        root.querySelectorAll('#nbx-out tr[data-nbrow]').forEach(x => x.toggleAttribute('aria-current', x === rowEl));
        root.querySelector('#nbx-rec').innerHTML = nbxObj(root.nbx.rows[Number(rowEl.dataset.nbrow)], '');
        return;
      }
      const leaf = el.closest('.nbx-leaf');
      if (leaf) {
        const fieldRow = [...root.querySelectorAll('#nbx-out tr[data-nbfield]')].find(x => x.dataset.nbfield === leaf.dataset.nbpick);
        if (fieldRow) {
          fieldRow.querySelector('[name="nbx-pick"]').checked = true;
          fieldRow.hidden = false;
          ok(tr('{p} ticked in Fields.', { p: leaf.dataset.nbpick }));
        }
        return;
      }
      if (el.id === 'nbx-connect') { nbxRead(root, el, '', ''); return; }
      if (el.id === 'nbx-reload' && root.nbx) {
        nbxRead(root, el, root.nbx.path, root.querySelector('#nbx-filter').value.trim());
        return;
      }
      const node = el.closest('.nbx-node');
      if (!node) return;
      const kids = node.parentElement.querySelector(':scope > ul');
      if (kids) {  // an app already read: expand / collapse, as the explorer's tree does
        kids.hidden = !kids.hidden;
        node.setAttribute('aria-expanded', String(!kids.hidden));
        return;
      }
      const path = node.dataset.nbpath;
      // Same list again keeps its filter; another list starts unfiltered (a devices filter means nothing to sites).
      nbxRead(root, node, path, root.nbx && root.nbx.path === path ? root.querySelector('#nbx-filter').value.trim() : '');
    });
    root.addEventListener('keydown', e => {
      if (e.target.id === 'nbx-filter' && e.key === 'Enter') { e.preventDefault(); root.querySelector('#nbx-reload').click(); }
    });
  };

  if (tab === 'users') {
    const rows = pageOf(await get('/users?limit=100')).items;
    headActions(body, `<button class="btn btn-primary" id="add">Add user</button>`);
    body.innerHTML = table([
      // (0.45.0) Username under the name and a relative last login: the
      // table was 930 px in a 906 px column and clipped the Scope… action.
      { label: 'Name', cell: r => `<div>${esc(r.full_name || '—')}</div>${r.username ? `<div class="mono small muted">${esc(r.username)}</div>` : ''}` },
      { label: 'Email', cell: r => esc(r.email) + ((r.teams || []).length ? `<div class="small muted">${(r.teams || []).map(t =>
          esc(t.name) + (t.role_in_team === 'lead' ? ` (${esc(tr('responsible'))})` : '')).join(', ')}</div>` : '') },
      /* Where this account's password is checked. It is the first question
         asked when somebody reports "my password stopped working", and
         answering it otherwise means opening the database. */
      { label: 'Source', cell: r => r.ldap_dn
          ? `<span class="pill st-neutral" title="${esc(r.ldap_dn)}">Directory</span>`
          : '<span class="pill st-neutral">Local</span>' },
      { label: 'Roles', cell: r => (r.roles || []).map(x => `<span class="pill st-neutral">${esc(x)}</span>`).join(' ') },
      /* "Required" (0.51.0, SI-0020): an administrator asked for a second
         factor on this account and it has none yet -- the next sign-in opens
         only the set-up screen. */
      { label: 'MFA', cell: r => r.mfa_enabled ? '<span class="pill st-remediated">On</span>'
          : r.mfa_required ? '<span class="pill st-warn" title="The next sign-in opens only the two-factor set-up">Required</span>'
          : '<span class="pill st-warn">Off</span>' },
      /* Password age under the policy (0.45.0). Directory and SSO accounts
         are rotated by their own system: VEYRS shows nothing for them. */
      { label: 'Password', cell: r => {
          const st = r.password_state;
          if (!st || st === 'not_local') return '<span class="muted small">—</span>';
          const exp = r.password_expires_at ? ` title="Expires ${esc(fmtDate(r.password_expires_at))}"` : '';
          const pill = st === 'change_required' ? '<span class="pill st-warn">Change required</span>'
            : st === 'expired' ? `<span class="pill st-warn"${exp}>Expired</span>`
            : st === 'expiring' ? `<span class="pill st-warn"${exp}>Expires soon</span>`
            : r.password_expires_at ? `<span class="small"${exp}>Until ${esc(fmtDay(r.password_expires_at))}</span>`
            : '<span class="small muted">No expiry</span>';
          const btn = can('user:write') && st !== 'change_required'
            ? ` <button class="btn btn-sm" data-pwreset="${esc(r.id)}" data-who="${esc(r.email)}">Require change</button>` : '';
          return pill + btn;
        } },
      { label: 'Active', cell: r => r.is_active === false ? 'No' : 'Yes' },
      { label: 'Last login', cell: r => r.last_login_at ? `<span title="${esc(fmtDate(r.last_login_at))}">${esc(fmtAgo(r.last_login_at))}</span>` : '<span class="muted small">never</span>' },
      { label: 'Visibility', cell: r => can('role:admin')
          ? `<button class="btn btn-sm" data-scope="${esc(r.id)}">Scope…</button>` : '' },
      /* (0.51.0, SI-0018) The API could always update a user; the console
         had no way to ask it. */
      { label: '', cell: r => can('user:write')
          ? `<button class="btn btn-sm" data-edit-user="${esc(r.id)}">Edit</button>` : '' },
    ], rows, { caption: 'Users' });
    $$('[data-scope]', body).forEach(b => { b.onclick = () => scopeUser(b.dataset.scope); });
    $$('[data-edit-user]', body).forEach(b => {
      b.onclick = () => editUser(rows.find(x => x.id === b.dataset.editUser));
    });
    $$('[data-pwreset]', body).forEach(b => {
      b.onclick = async () => {
        const go = await modal({
          title: 'Require a new password',
          body: `<p class="small">${esc(b.dataset.who)} is signed out everywhere now, and the next sign-in opens only the
            change-password screen. Use it when a password may be known to somebody else.</p>`,
          actions: [{ label: 'Require change' }],
        });
        if (!go) return;
        try { await post(`/users/${b.dataset.pwreset}/require-password-change`, {}); ok('The next sign-in asks for a new password.'); render(); }
        catch (e) { err(e.detail); }
      };
    });
    $('#add').onclick = async () => {
      const roles = pageOf(await get('/roles')).items;
      const mayTeams = can('team:write');
      const allTeams = mayTeams ? pageOf(await get('/teams?limit=500').catch(() => ({ items: [] }))).items || [] : [];
      const r = await modal({
        title: 'Add user',
        body: `<p class="small muted">The account is active as soon as you create it: nothing is e-mailed.
            Give the person the password yourself.</p>
          <div><label>Email *</label><input name="email" type="email" required></div>
          <div><label>Username</label><input name="username" spellcheck="false" autocapitalize="none" placeholder="jsmith">
            <p class="small muted">Optional. A second way to sign in, alongside the email address.
               Letters, digits, dot, underscore and hyphen — no "@", which would be
               ambiguous with an address. For a directory account, use the same
               name it has upstream (<span class="mono">sAMAccountName</span>).</p></div>
          <div><label>Full name *</label><input name="full_name" required minlength="2"></div>
          <div><label>Password *</label><input name="password" type="password" required></div>
          <div><label class="inline"><input type="checkbox" name="require_password_change" checked> Ask for a new password at the first sign-in</label>
            <p class="small muted mt-0">Recommended: then only the person knows their password.</p></div>
          <div><label class="inline"><input type="checkbox" name="require_mfa"> Require two-factor sign-in for this account</label>
            <p class="small muted mt-0">The first sign-in opens only the two-factor set-up; nothing else until it is done.</p></div>
          <div><label>Role</label><select name="role">${roles.map(x => `<option value="${esc(x.slug || x.id)}">${esc(x.name)}</option>`).join('')}</select></div>
          ${mayTeams ? userTeamsHtml(allTeams, []) : ''}`,
        actions: [{ label: 'Create user', run: async (r, dlg) => {
          // UserCreate.full_name is required (2+ characters). The dialog used to
          // mark it optional and send null, which the API refused with a 422.
          const fullName = String(r.full_name || '').trim();
          if (fullName.length < 2) throw new Error('Full name is required (2 characters minimum).');
          const made = await post('/users', {
            email: r.email, full_name: fullName, password: r.password,
            require_password_change: !!r.require_password_change,
            require_mfa: !!r.require_mfa,
            // Omitted rather than sent as "" -- the field is optional and an
            // empty string is not a username, it is a validation error.
            ...(r.username ? { username: r.username } : {}),
            role_slugs: [r.role],
          });
          if (mayTeams && made && made.id) await saveUserTeams(dlg, made.id, []);
        } }],
      });
      if (!r) return;
      ok('User created.'); render();
    };
  } else if (tab === 'teams') {
    const rows = pageOf(await get('/teams?limit=100')).items;
    const mayWrite = can('team:write');
    /* 0.71.0: one or more addresses per team and per person, typed separated
       by commas, spaces or new lines. */
    const mails = v => String(v || '').split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
    const teamMails = r => ((r.emails || []).length ? r.emails : (r.email ? [r.email] : []));
    headActions(body, mayWrite ? `<button class="btn btn-primary" id="add">New team</button>` : '');
    body.innerHTML = table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Slug', cell: r => `<span class="mono small">${esc(r.slug || '')}</span>` },
      { label: 'Responsibles', cell: r => (r.leads || []).map(esc).join('<br>') || '<span class="muted">—</span>' },
      { label: 'Members', num: true, cell: r => fmtNum(r.member_count ?? (r.members || []).length) },
      { label: 'Email', cell: r => teamMails(r).map(esc).join('<br>') || '—' },
      { label: '', cell: r => mayWrite ? `<button class="btn btn-sm" data-team="${esc(r.id)}">${esc(tr('Edit'))}</button>` : '' },
    ], rows, { emptyTitle: 'No teams', emptyHint: 'Assignment rules route findings to teams — without teams, nothing gets an owner.' });
    if (!mayWrite) return;
    $('#add').onclick = async () => {
      const r = await modal({ title: 'New team', body: `<div><label>Name *</label><input name="name" required placeholder="Network Security"></div>
        <div><label>${esc(tr('Team emails (one or more)'))}</label><textarea name="emails" rows="2" placeholder="soc@example.com, noc@example.com"></textarea></div>`,
        // TeamCreate requires `slug` (^[a-z0-9][a-z0-9-]*$, 2+ chars); the
        // dialog never sent one, so every New team was a 422 until 0.35.3.
        actions: [{ label: 'Create', run: r => post('/teams', { name: r.name, slug: slugify(r.name, 'team'), emails: mails(r.emails) }) }] });
      if (!r) return;
      ok('Team created.'); render();
    };
    const memberRow = (m, lead) => `<tr data-uid="${esc(m.user_id)}">
      <td>${esc(m.email)}${m.full_name ? `<br><span class="small muted">${esc(m.full_name)}</span>` : ''}</td>
      <td><label class="inline"><input type="checkbox" data-lead ${lead ? 'checked' : ''}> ${esc(tr('Responsible'))}</label></td>
      <td><input data-memails value="${esc((m.emails || []).join(', '))}" placeholder="${esc(tr('extra addresses, optional'))}" aria-label="${esc(tr('Extra emails'))}"></td>
      <td><button type="button" class="btn btn-sm" data-mdel title="${esc(tr('Remove from the team'))}">✕</button></td></tr>`;
    $$('[data-team]', view).forEach(b => b.onclick = async () => {
      const team = rows.find(x => x.id === b.dataset.team);
      const [members, people] = await Promise.all([
        get(`/teams/${team.id}/members`).catch(() => []),
        get('/users?limit=500').then(pageOf).then(p => p.items || []).catch(() => null),
      ]);
      const pending = modal({ title: tr('Team: {name}', { name: team.name }), wide: true, body: `
        <div class="grid2">
          <div><label>Name *</label><input name="name" required value="${esc(team.name)}"></div>
          <div><label>${esc(tr('Description'))}</label><input name="description" value="${esc(team.description || '')}"></div>
        </div>
        <div><label>${esc(tr('Team emails (one or more)'))}</label>
          <textarea name="emails" rows="2">${esc(teamMails(team).join(', '))}</textarea></div>
        <h3>${esc(tr('Responsibles and members'))}</h3>
        <p class="small muted">${esc(tr('A person is matched to a VEYRS account by email or username. Tick Responsible for the team leads; their extra addresses also receive this team\'s notifications.'))}</p>
        <div class="table-wrap"><table><thead><tr><th>${esc(tr('Person'))}</th><th>${esc(tr('Role'))}</th><th>${esc(tr('Extra emails'))}</th><th></th></tr></thead>
          <tbody id="tm-rows">${members.map(m => memberRow(m, m.role_in_team === 'lead')).join('')}</tbody></table></div>
        <div class="row gap-2 mt-2" style="align-items:flex-end">
          <label class="field" style="flex:1"><span class="lbl">${esc(tr('Add a person (email or username)'))}</span>
            <input id="tm-new" list="tm-people" autocomplete="off"></label>
          <label class="inline"><input type="checkbox" id="tm-newlead"> ${esc(tr('Responsible'))}</label>
          <button type="button" class="btn btn-sm" id="tm-add">${esc(tr('Add'))}</button>
        </div>
        <datalist id="tm-people">${(people || []).map(u => `<option value="${esc(u.email)}">${esc(u.full_name || '')}</option>`).join('')}</datalist>
        ${people ? '' : `<p class="small st-warn">${esc(tr('Listing accounts needs user:read, so a person cannot be added from here.'))}</p>`}`,
        actions: [{ label: tr('Save'), run: async (f, dlg) => {
          await patch(`/teams/${team.id}`, { name: f.name, description: f.description || null, emails: mails(f.emails) });
          const now = new Map($$('#tm-rows tr[data-uid]', dlg).map(r => [r.dataset.uid, r]));
          for (const m of members) if (!now.has(m.user_id)) await del(`/teams/${team.id}/members/${m.user_id}`);
          for (const [uid, r] of now) {
            const was = members.find(m => m.user_id === uid);
            const want = { role_in_team: $('[data-lead]', r).checked ? 'lead' : 'member', emails: mails($('[data-memails]', r).value) };
            if (!was) await post(`/teams/${team.id}/members/${uid}`, {});
            if (!was || was.role_in_team !== want.role_in_team || (was.emails || []).join() !== want.emails.join()) {
              await patch(`/teams/${team.id}/members/${uid}`, want);
            }
          }
        } }] });
      /* Add / remove rows in the open dialog; nothing is written until Save. */
      const dlg = $('#modal-root').lastElementChild;
      dlg.addEventListener('click', e => {
        if (e.target.closest('[data-mdel]')) { e.target.closest('tr').remove(); return; }
        if (e.target.id !== 'tm-add') return;
        const q = $('#tm-new', dlg).value.trim().toLowerCase();
        const u = (people || []).find(p => (p.email || '').toLowerCase() === q || (p.username || '').toLowerCase() === q);
        if (!u) { err(tr('No VEYRS account has that email or username. Put the address in the team emails, or create the account first.')); return; }
        if ($(`tr[data-uid="${CSS.escape(u.id)}"]`, dlg)) { err(tr('{who} is already in this team.', { who: u.email })); return; }
        $('#tm-rows', dlg).insertAdjacentHTML('beforeend',
          memberRow({ user_id: u.id, email: u.email, full_name: u.full_name, emails: [] }, $('#tm-newlead', dlg).checked));
        $('#tm-new', dlg).value = '';
      });
      if (await pending) { ok(tr('Team saved.')); render(); }
    });
  } else if (tab === 'roles') {
    const [roles, perms] = await Promise.all([get('/roles').then(pageOf), get('/permissions').catch(() => [])]);
    const plist = Array.isArray(perms) ? perms : (perms.items || perms.permissions || []);
    body.innerHTML = table([
      { label: 'Role', cell: r => esc(r.name) },
      { label: 'Slug', cell: r => `<span class="mono small">${esc(r.slug || '')}</span>` },
      { label: 'Built-in', cell: r => r.is_builtin || r.organization_id == null ? 'Yes' : '' },
      { label: 'Permissions', num: true, cell: r => fmtNum((r.permissions || []).length) },
    ], roles.items) + `<div class="card mt-4"><h2>Permission catalogue</h2>
      <p class="small muted">${fmtNum(plist.length)} permissions across ${new Set(plist.map(p => String(p.code || p).split(':')[0])).size} resources.</p>
      <p class="small mono">${plist.slice(0, 200).map(p => esc(p.code || p)).join(' · ')}</p></div>`;
  } else if (tab === 'departments') {
    const rows = pageOf(await get('/departments')).items;
    headActions(body, `<button class="btn btn-primary" id="add">New department</button>`);
    body.innerHTML =
      table([{ label: 'Name', cell: r => esc(r.name) }, { label: 'Slug', cell: r => `<span class="mono small">${esc(r.slug || '')}</span>` }], rows, { emptyTitle: 'No departments' });
    $('#add').onclick = async () => {
      const r = await modal({ title: 'New department', body: `<div><label>Name *</label><input name="name" required></div>`,
        actions: [{ label: 'Create', run: v => post('/departments', { name: v.name }) }] });
      if (!r) return;
      ok('Created.'); render();
    };
  } else if (tab === 'apikeys') {
    const rows = pageOf(await get('/api-keys')).items;
    headActions(body, `<button class="btn btn-primary" id="add">Create API key</button>`);
    body.innerHTML = table([
      { label: 'Name', cell: r => esc(r.name) },
      { label: 'Prefix', cell: r => `<span class="mono">${esc(r.prefix || '')}</span>` },
      { label: 'Created', cell: r => fmtDate(r.created_at) },
      { label: 'Last used', cell: r => fmtDate(r.last_used_at) },
      { label: 'Expires', cell: r => fmtDay(r.expires_at) },
      { label: '', cell: r => `<button class="btn btn-sm btn-danger" data-del="${esc(r.id)}">Revoke</button>` },
    ], rows, { emptyTitle: 'No API keys' });
    $('#add').onclick = async () => {
      let k;
      const r = await modal({ title: 'Create API key', body: `<div><label>Name *</label><input name="name" required></div><p class="small muted">The secret is shown once and never again — VEYRS stores only a hash.</p>`, actions: [{ label: 'Create', run: async v => { k = await post('/api-keys', { name: v.name }); } }] });
      if (!r) return;
      await modal({ title: 'Copy this key now', dismiss: 'Close', body: `<p class="small muted">This is the only time it will be shown.</p><div class="score-vector">${esc(k.api_key || '')}</div>`, actions: [] });
      render();
    };
    $$('[data-del]', view).forEach(b => b.onclick = async () => {
      try { await del('/api-keys/' + b.dataset.del); ok('Revoked.'); render(); } catch (e) { err(e.detail); }
    });
  } else if (tab === 'sources') {
    /* ── Asset sources ───────────────────────────────────────────────────
       Somebody else's inventory, read on a schedule. Lives under
       Administration because connecting a CMDB is a configuration act done
       once, not a work queue — the queue it produces is the record list
       below it.

       The form deliberately shows the field mapping for EVERY driver, not
       only the ones that require it. NetBox's published schema is known and
       mapped for you; `custom_fields.*` is installation-specific by
       definition and is the half no driver can know. Hiding the mapping
       whenever it is optional is exactly how this estate's `pve_node`,
       `pve_tags` and `vmid` stayed unreachable. */
    /* `importer:*`, NOT `settings:admin`. Gating the screen on the wrong
       permission family hides it from exactly the role built to use it, and
       the person affected sees a missing page rather than a refusal. */
    if (!can('importer:read')) {
      body.innerHTML = `<div class="card"><p class="muted">Asset sources need <em>importer:read</em>.</p></div>`;
      return;
    }
    const mayAdmin = can('importer:admin');
    const [drivers, sources] = await Promise.all([
      get('/asset-sources/drivers').catch(() => []),
      get('/asset-sources').catch(() => []),
    ]);
    const byDriver = Object.fromEntries((drivers.drivers || drivers || []).map(d => [d.driver, d]));
    const KNOWN = drivers.fields || (byDriver.netbox || byDriver.file || {}).fields || [];

    const kvRows = (obj, aName, bName, aList) => Object.entries(obj || {}).map(([k, v]) => `
      <div class="kv-row">
        <input name="${aName}" value="${esc(k)}" placeholder="hostname" list="${aList}">
        <input name="${bName}" value="${esc(v)}" placeholder="custom_fields.pve_node">
        <button type="button" class="btn btn-sm kv-del" title="Remove this row">✕</button>
      </div>`).join('');

    /* The fields are grouped for reading, not for the wire: the form still
       submits the flat `include_fields` list. Anything the API adds later and
       this map has not heard of lands in "Other", so a new field can never
       disappear from the picker by omission. */
    const FIELD_GROUPS = [
      ['Identity', ['external_id', 'name', 'hostname', 'fqdn', 'serial', 'ip_addresses', 'mac_addresses']],
      ['Classification', ['asset_type', 'environment', 'criticality', 'exposure', 'data_classification']],
      ['Platform', ['operating_system', 'os_version']],
      ['Ownership and context', ['location', 'owner_label', 'team_label', 'status_label', 'tags']],
    ];
    const groupedFields = (known) => {
      const seen = new Set();
      const out = FIELD_GROUPS
        .map(([title, fs]) => [title, fs.filter(f => known.includes(f) && seen.add(f))])
        .filter(([, fs]) => fs.length);
      const rest = known.filter(f => !seen.has(f));
      return rest.length ? [...out, ['Other', rest]] : out;
    };

    /* The match ladder names `ip`; the field that satisfies it is
       `ip_addresses`. Comparing the two literally is how the picker would warn
       about a selection the server accepts. */
    const LADDER_FIELD = f => (f === 'ip' ? 'ip_addresses' : f);
    const blindPick = (on, ladder) => {
      const keys = new Set(ladder.map(LADDER_FIELD));
      return on.length > 0 && !on.some(f => keys.has(f));
    };
    const incText = (on, total, ladder) => !on.length
      ? `Nothing ticked — every field (${total}) is collected`
      : blindPick(on, ladder)
        ? `${on.length} of ${total} — no match field ticked, the server will refuse this`
        : `${on.length} of ${total} fields`;

    const netboxEditor = (s) => {
      const t = s.netbox_template || {};
      const how = (Object.keys(t.assets || {}).length || t.teams) ? 'api' : 'template';
      const sec = (title, inner) => `<div class="formsec"><h3>${esc(tr(title))}</h3>${inner}</div>`;
      return `
      <datalist id="veyrs-fields">${KNOWN.map(f => `<option value="${esc(f)}">`).join('')}</datalist>
      <datalist id="nb-asset-targets">${NB_ASSET_TARGETS.map(f => `<option value="${esc(f)}">`).join('')}</datalist>
      ${sec('Connection', `
        <div class="grid2">
          <label class="field"><span class="lbl">Name</span><input name="name" value="${esc(s.name || '')}"></label>
          <label class="field"><span class="lbl">Slug</span><input name="slug" value="${esc(s.slug || '')}" ${s.id ? 'disabled' : ''}></label>
          <label class="field"><span class="lbl">Base URL</span><input name="base_url" value="${esc(s.base_url || '')}" placeholder="https://netbox.example.internal"></label>
          <label class="field"><span class="lbl">Sign-in method</span>
            <select name="cred_mode"><option value="token">${esc(tr('API token'))}</option>
              <option value="password">${esc(tr('Username and password'))}</option></select></label>
          <label class="field"><span class="lbl">Priority</span><input name="priority" type="number" value="${s.priority ?? 100}"></label>
        </div>
        <label class="field mt-3"><span class="lbl">Description</span>
          <input name="description" value="${esc(s.description || '')}"></label>`)}
      ${sec('Credentials', `
        <p class="lede">${esc(tr(s.credentials_set
          ? 'Encrypted at rest and never returned by any response. A credential is stored; leave blank to keep it.'
          : 'Encrypted at rest and never returned by any response. None stored yet.'))}</p>
        <div class="grid2">
          <label class="field"><span class="lbl">${esc(tr('API token'))}</span>
            <input name="cred:token" type="password" data-credmode="token" autocomplete="new-password"></label>
          <label class="field" hidden><span class="lbl">${esc(tr('Username'))}</span>
            <input name="cred:username" type="text" data-credmode="password" disabled autocomplete="off"></label>
          <label class="field" hidden><span class="lbl">${esc(tr('Password'))}</span>
            <input name="cred:password" type="password" data-credmode="password" disabled autocomplete="new-password"></label>
        </div>
        <p class="small muted">${esc(tr('Only the method you choose is saved; saving replaces whatever was stored before.'))}</p>`)}
      ${sec('What to sync', `
        <div class="row gap-2 mb-2" role="radiogroup" aria-label="${esc(tr('What to sync'))}">
          <label class="inline"><input type="radio" name="nb_how" value="template" ${how === 'template' ? 'checked' : ''}> ${esc(tr('By template'))}</label>
          <label class="inline"><input type="radio" name="nb_how" value="api" ${how === 'api' ? 'checked' : ''}> ${esc(tr('By API selection'))}</label>
        </div>
        <div data-nbhow="template" ${how === 'template' ? '' : 'hidden'}>
          <p class="lede">${esc(tr('Every device NetBox has, with the standard fields, or the template file netbox-explorer.py saves (Template tab).'))}</p>
          <div class="row gap-2">
            <button type="button" class="btn btn-sm" id="nb-std">${esc(tr('Use the standard devices template'))}</button>
            <button type="button" class="btn btn-sm" id="nb-tpl-open">${esc(tr('Open template file…'))}</button>
            <input type="file" id="nb-tpl-file" accept=".json,application/json" hidden>
            <button type="button" class="btn btn-sm" id="nb-tpl-down">${esc(tr('Download'))}</button>
          </div>
        </div>
        <div data-nbhow="api" ${how === 'api' ? '' : 'hidden'}>
          <p class="lede">${esc(tr('Browse NetBox with the connection above, the way netbox-explorer.py does: open a list, filter it, look at real records, tick the fields to import and add them.'))}</p>
          ${nbxPanel()}
        </div>
        <h4 class="mt-3">${esc(tr('What syncs'))}</h4>
        <p class="small muted">${esc(tr('Only these fields, of the records each filter matches. Save stores it and starts a sync; follow it under Jobs.'))}</p>
        <div id="nb-tpl" class="mt-2"></div>`)}
      ${sec('Behaviour', `
        <div class="switches">
          <label><input type="checkbox" name="is_enabled" ${s.is_enabled ? 'checked' : ''}>
            <span class="t">Enabled<span class="d">A disabled source is kept and configured, but never run.</span></span></label>
          <label><input type="checkbox" name="verify_tls" ${s.verify_tls !== false ? 'checked' : ''}>
            <span class="t">Verify TLS<span class="d">Off accepts any certificate the host presents.</span></span></label>
        </div>`)}`;
    };

    const editor = (s) => {
      if (s.driver === 'netbox') return netboxEditor(s);
      const d = byDriver[s.driver] || {};
      const isNetbox = s.driver === 'netbox';
      const tplAssets = isNetbox && Object.keys((s.netbox_template || {}).assets || {}).length > 0;
      const inc = s.include_fields || [];
      const ladder = s.match_order || ['external_id', 'serial', 'fqdn', 'hostname', 'ip', 'name'];
      return `
      <datalist id="veyrs-fields">${KNOWN.map(f => `<option value="${esc(f)}">`).join('')}</datalist>

      <div class="formsec">
        <h3>Identification</h3>
        <div class="grid2">
          <label class="field"><span class="lbl">Name</span><input name="name" value="${esc(s.name || '')}"></label>
          <label class="field"><span class="lbl">Slug</span><input name="slug" value="${esc(s.slug || '')}" ${s.id ? 'disabled' : ''}></label>
          <label class="field"><span class="lbl">Base URL</span><input name="base_url" value="${esc(s.base_url || '')}" placeholder="https://netbox.example.internal"></label>
          <label class="field"><span class="lbl">Priority</span><input name="priority" type="number" value="${s.priority ?? 100}"></label>
        </div>
        <label class="field mt-3"><span class="lbl">Description</span>
          <input name="description" value="${esc(s.description || '')}"></label>
      </div>

      ${isNetbox ? '' : `<div class="formsec">
        <h3>Collections</h3>
        <p class="lede">What this source is asked to read. Empty means it is inert: it will run and read nothing.</p>
        ${(d.collections || []).length
          ? `<div class="checkgrid">${(d.collections).map(c => `<label><input type="checkbox" name="col:${esc(c)}"
               ${(s.collections || []).includes(c) ? 'checked' : ''}><span class="mono">${esc(c)}</span></label>`).join('')}</div>`
          : `<label class="field"><span class="lbl">Paths, one per line</span>
               <textarea name="collections_text" rows="3">${esc((s.collections || []).join('\n'))}</textarea></label>`}
      </div>`}

      ${isNetbox ? `${s.id ? `<div class="formsec">
        <h3>NetBox template</h3>
        <p class="lede">The <strong>only</strong> thing this source syncs: the file
          <span class="mono">netbox-explorer.py</span> saves (Template tab). Per collection its NetBox filter and
          the path that fills each VEYRS field; under teams, the NetBox list that Import teams reads.
          Every record the filter matches is read, page by page, the way the explorer reads it. Records the
          filter leaves out stay as they are (out of scope), never marked absent. No template, nothing synced.</p>
        <div class="row gap-2">
          <button type="button" class="btn btn-sm" id="nb-tpl-open">Open template file…</button>
          <input type="file" id="nb-tpl-file" accept=".json,application/json" hidden>
          <button type="button" class="btn btn-sm" id="nb-tpl-down">Download</button>
          <button type="button" class="btn btn-sm" id="nb-tpl-plan">Preview changes</button>
          <button type="button" class="btn btn-sm btn-primary" id="nb-tpl-apply">Apply…</button>
          <button type="button" class="btn btn-sm" id="nb-tpl-remove">Remove template…</button>
        </div>
        ${tplAssets ? '' : `<p class="small st-warn mt-2">${esc(tr('No template with asset fields yet: a sync reads nothing.'))}</p>`}
        <div id="nb-tpl" class="mt-2"></div>
        <div id="nb-tpl-out" class="mt-2"></div>
      </div>` : `<div class="formsec"><h3>NetBox template</h3>
        <p class="small muted">${esc(tr('Create the source first, then open it again to load its template.'))}</p></div>`}` : ''}

      ${isNetbox ? '' : `<div class="formsec">
        <h3>Field mapping (required)</h3>
        <p class="lede">Which path in the source holds each VEYRS field.</p>
        <details class="why"><summary>Why this is required</summary>
          <div>
            <p>Guessing which column is the hostname is how an import files 900 hosts under a
                 serial number.</p>
            <p>To keep a value VEYRS has no column for, name the target
               <span class="mono">extra.something</span> — the prefix is required so a typo like
               <span class="mono">hostnmae</span> is refused instead of quietly disappearing.</p>
          </div>
        </details>
        <div class="kv-head two mt-2"><span>VEYRS field</span><span>Path in the source</span><span></span></div>
        <div id="fm-rows">${kvRows(s.field_map, 'fm_k', 'fm_v', 'veyrs-fields')
          || '<p class="kv-empty">No overrides — every field takes the driver\'s default.</p>'}</div>
        <button type="button" class="btn btn-sm mt-2" id="fm-add">Add a mapping</button>
      </div>`}

      <div class="formsec">
        <h3>Value translation</h3>
        <p class="lede">For the fields VEYRS holds as a fixed vocabulary — say what your own role
          and status names mean.</p>
        <details class="why"><summary>Why a translation and not a default</summary>
          <div><p>A role slug this driver does not recognise collapses to
            <span class="mono">server</span>, which is indistinguishable from a deliberate answer.
            Read on the <em>raw</em> NetBox token (<span class="mono">role.slug</span>), not on the
            value we already derived from it.</p></div>
        </details>
        <div class="kv-head three mt-2"><span>VEYRS field</span><span>Their value</span><span>VEYRS value</span><span></span></div>
        <div id="vm-rows">${Object.entries(s.value_maps || {}).flatMap(([field, m]) =>
          Object.entries(m || {}).map(([from, to]) => `
          <div class="vm-row">
            <input name="vm_f" value="${esc(field)}" placeholder="asset_type" list="veyrs-fields">
            <input name="vm_from" value="${esc(from)}" placeholder="hypervisor">
            <input name="vm_to" value="${esc(to)}" placeholder="server">
            <button type="button" class="btn btn-sm vm-del" title="Remove this row">✕</button>
          </div>`)).join('')
          || '<p class="kv-empty">No translations — the driver\'s own vocabulary is used.</p>'}</div>
        <button type="button" class="btn btn-sm mt-2" id="vm-add">Add a translation</button>
      </div>

      ${isNetbox ? '' : `<div class="formsec">
        <h3>Which data to collect</h3>
        <p class="lede">Nothing ticked means <strong>every field</strong>. Tick a subset and this source
          may only report those.</p>
        <details class="why"><summary>Keep at least one field the match ladder reads</summary>
          <div><p>The ladder is
            <span class="mono">${esc(ladder.join(' → '))}</span>. Narrow past all of it and every record
            stages as unmatched — which reads as "the CMDB disagrees with the estate" rather than as a
            filter set too tight. The server refuses that combination.</p></div>
        </details>
        <div class="pickbar mt-3">
          <button type="button" class="btn btn-sm" data-incpick="all">Everything</button>
          <button type="button" class="btn btn-sm" data-incpick="none">Nothing</button>
          <button type="button" class="btn btn-sm" data-incpick="identity">Identity only</button>
          <span class="count ${blindPick(inc, ladder) ? 'warn' : ''}" id="inc-count">${esc(incText(inc, KNOWN.length, ladder))}</span>
        </div>
        ${groupedFields(KNOWN).map(([title, fs]) => `
          <div class="checkgroup">
            <div class="gh">${esc(title)}</div>
            <div class="checkgrid">${fs.map(f => `<label><input type="checkbox" name="inc:${esc(f)}"
              ${inc.includes(f) ? 'checked' : ''}><span class="mono">${esc(f)}</span></label>`).join('')}</div>
          </div>`).join('')}
      </div>`}

      <div class="formsec">
        <h3>Credentials</h3>
        <p class="lede">${esc(tr(s.credentials_set
          ? 'Encrypted at rest and never returned by any response. A credential is stored; leave blank to keep it.'
          : 'Encrypted at rest and never returned by any response. None stored yet.'))}</p>
        ${d.credential_hint ? `<p class="small muted">${esc(d.credential_hint)}</p>` : ""}
        ${s.driver === "netbox" ? `<div class="row gap-2 mb-2" role="radiogroup" aria-label="Sign-in method">
          <label class="inline"><input type="radio" name="cred_mode" value="token" checked> ${esc(tr("API token"))}</label>
          <label class="inline"><input type="radio" name="cred_mode" value="password"> ${esc(tr("Username and password"))}</label>
        </div>
        <p class="small muted">${esc(tr("Only the method you choose is saved; saving replaces whatever was stored before."))}</p>` : ""}
        <div class="grid2">
          ${(d.credential_fields || ['token']).map(f => {
            const mode = s.driver !== "netbox" ? "" : (f === "token" ? "token" : "password");
            return `<label class="field"><span class="lbl">${esc(f)}</span>
            <input name="cred:${esc(f)}" type="${/pass|token|secret/.test(f) ? 'password' : 'text'}"
            ${mode ? `data-credmode="${mode}"` : ""} ${mode === "password" ? "disabled" : ""}
            autocomplete="new-password"></label>`; }).join('')}
        </div>
      </div>

      <div class="formsec">
        <h3>Behaviour</h3>
        <div class="switches">
          <label><input type="checkbox" name="is_enabled" ${s.is_enabled ? 'checked' : ''}>
            <span class="t">Enabled<span class="d">A disabled source is kept and configured, but never run.</span></span></label>
          <label><input type="checkbox" name="verify_tls" ${s.verify_tls !== false ? 'checked' : ''}>
            <span class="t">Verify TLS<span class="d">Off accepts any certificate the host presents.</span></span></label>
          <label><input type="checkbox" name="auto_promote" ${s.auto_promote ? 'checked' : ''}>
            <span class="t">Write straight into the asset register<span class="d">Skips the staging queue. With this on and
              two sources enabled, the last sync of the day decides what the estate looks like.</span></span></label>
          <label><input type="checkbox" name="promote_creates_assets" ${s.promote_creates_assets ? 'checked' : ''}>
            <span class="t">Promotion may create assets<span class="d">Off, a record that matches nothing stays staged
              instead of adding a host.</span></span></label>
        </div>
      </div>`;
    };

    const readEditor = (root, s) => {
      const val = n => root.querySelector(`[name="${n}"]`)?.value?.trim() || '';
      const chk = n => !!root.querySelector(`[name="${n}"]`)?.checked;
      const d = byDriver[s.driver] || {};
      const collections = (d.collections || []).length
        ? (d.collections).filter(c => chk('col:' + c))
        : val('collections_text').split('\n').map(x => x.trim()).filter(Boolean);
      const field_map = {};
      root.querySelectorAll('.kv-row').forEach(r => {
        const k = r.querySelector('[name="fm_k"]').value.trim();
        const v = r.querySelector('[name="fm_v"]').value.trim();
        if (k && v) field_map[k] = v;
      });
      const value_maps = {};
      root.querySelectorAll('.vm-row').forEach(r => {
        const f = r.querySelector('[name="vm_f"]').value.trim();
        const from = r.querySelector('[name="vm_from"]').value.trim();
        const to = r.querySelector('[name="vm_to"]').value.trim();
        if (f && from && to) (value_maps[f] = value_maps[f] || {})[from] = to;
      });
      const include_fields = KNOWN.filter(f => chk('inc:' + f));
      const credentials = {};
      (d.credential_fields || []).forEach(f => {
        if (root.querySelector(`[name="cred:${f}"]`)?.disabled) return;   // the other method
        const v = val('cred:' + f);
        if (v) credentials[f] = v;
      });
      if (s.driver === "netbox" && !!credentials.username !== !!credentials.password) {
        throw { detail: tr("Type both the username and the password.") };
      }
      const out = {
        name: val('name'), description: val('description') || null,
        base_url: val('base_url'), priority: Number(val('priority') || 100),
        collections, field_map, value_maps, include_fields,
        is_enabled: chk('is_enabled'), verify_tls: chk('verify_tls'),
        auto_promote: chk('auto_promote'),
        promote_creates_assets: chk('promote_creates_assets'),
      };
      /* Only sent when something was typed. An empty object would be
         indistinguishable from "clear the token", and clearing it silently
         is how a working source starts failing to authenticate overnight. */
      if (Object.keys(credentials).length) out.credentials = credentials;
      if (!s.id) { out.slug = val('slug'); out.driver = s.driver; }
      /* 0.67.0: for NetBox the template owns these three; saving the form must not touch them. */
      if (s.driver === 'netbox') { delete out.collections; delete out.field_map; delete out.include_fields; }
      return out;
    };

    const openEditor = async (s) => {
      const pending = modal({
        title: s.id ? `Edit ${s.name}` : `New ${(byDriver[s.driver] || {}).label || s.driver} source`,
        wide: true,
        body: `<div id="src-ed" data-sid="${esc(s.id || '')}" data-ladder="${esc((s.match_order || ['external_id', 'serial', 'fqdn', 'hostname', 'ip', 'name']).join(','))}"
          data-tpl="${esc(JSON.stringify(s.netbox_template || null))}"
          data-tpl-assets="${Object.keys((s.netbox_template || {}).assets || {}).length ? '1' : ''}">${editor(s)}</div>`,
        actions: [{ label: s.id ? 'Save' : 'Create', keepOpen: true, run: async (_f, back) => {
          const root = back.querySelector('#src-ed');
          const payload = readEditor(root, s);
          // Ticked is chosen: Save takes the ticked fields of the open list without a separate "Add".
          if (s.driver === 'netbox') await nbxAdd(root, true);
          const tpl = s.driver === 'netbox' ? nbTplRead(root) : null;   // throws on a field chosen twice
          const saved = s.id ? await patch('/asset-sources/' + s.id, payload)
                             : await post('/asset-sources', payload);
          if (tpl) {
            /* 0.68.0: Save is the whole act -- the selection is stored and the sync starts. */
            const had = s.netbox_template || {};
            const same = JSON.stringify({ a: had.assets || {}, t: had.teams || null })
                      === JSON.stringify({ a: tpl.assets, t: tpl.teams });
            if (Object.keys(tpl.assets).length || tpl.teams) {
              if (!same) await put(`/asset-sources/${saved.id}/netbox-template`, { template: tpl });
            } else if (s.netbox_template) {
              await del(`/asset-sources/${saved.id}/netbox-template`);
            }
            if (Object.keys(tpl.assets).length && saved.is_enabled) {
              ok(tr('Saved. The sync runs as a job: follow it under Jobs.'));
              post(`/asset-sources/${saved.id}/sync`, {})
                .then(run => ok(tr('Sync of {name} finished: {n} records read, {c} assets created.',
                  { name: saved.name, n: fmtNum(run.records_seen), c: fmtNum(run.assets_created || 0) })))
                .catch(e2 => err(tr('Sync of {name} failed: {why}', { name: saved.name, why: e2.detail || e2.message })));
              return true;
            }
          }
          if (tpl && !Object.keys(tpl.assets).length && !tpl.teams) {
            err(tr('Saved, but nothing is selected to sync: under What to sync, use a template or tick fields of a NetBox list, then Save.'));
            return true;
          }
          ok(s.id ? 'Source saved.' : 'Source created.');
          return true;
        } }],
      });
      /* modal() inserts the dialog synchronously; the template table is drawn into it. */
      const edRoot = document.querySelector('#modal-root #src-ed');
      if (edRoot) nbTplRender(edRoot);
      if (edRoot && s.driver === 'netbox') nbWire(edRoot);
      const form = await pending;
      if (form || edRoot?.dataset.tplChanged) render();
    };

    /* Live count for the field picker. Nothing ticked is not "0 of 19" -- it
       is the default, and saying so is the whole point of the line. */
    const incCount = (root) => {
      const out = root.querySelector('#inc-count');
      if (!out) return;
      const boxes = [...root.querySelectorAll('[name^="inc:"]')];
      const on = boxes.filter(b => b.checked).map(b => b.name.slice(4));
      const ladder = (root.dataset.ladder || '').split(',');
      out.classList.toggle('warn', blindPick(on, ladder));
      out.textContent = incText(on, boxes.length, ladder);
    };

    const nbPlanHtml = (r, title) => {
      const counts = Object.entries(r.netbox || {}).map(([c, n]) => {
        const out = (n.total != null && n.in_filter != null) ? n.total - n.in_filter : 0;
        return `<li><span class="mono">${esc(c)}</span>: ${esc(tr('{m} of {n} records match the filter.', { m: n.in_filter ?? '?', n: n.total ?? '?' }))}
          ${out ? esc(tr('The other {k} stay as they are (out of scope); none is marked absent.', { k: out })) : ''}</li>`;
      }).join('');
      return `<div class="card"><h4 class="mt-0">${esc(title)}</h4>
        ${r.governs_assets ? `
          <p>${esc(tr('Collections'))}: <span class="mono">${esc(r.collections.before.join(', ') || '—')}</span> →
             <span class="mono">${esc(r.collections.after.join(', '))}</span></p>
          <p>${esc(tr('Fields synced'))}: <span class="mono">${esc(r.fields.after.join(', '))}</span></p>
          ${r.fields.lost.length ? `<p class="st-warn">${esc(tr('No longer synced'))}: <span class="mono">${esc(r.fields.lost.join(', '))}</span></p>` : ''}
          ${r.cleared && (r.cleared.field_overrides.length || r.cleared.include_fields.length)
            ? `<p class="small muted">${esc(tr('Field overrides and Which data to collect are replaced by the template.'))}</p>` : ''}
          ${counts ? `<ul class="small">${counts}</ul>` : ''}
          ${r.netbox_error ? `<p class="small st-bad">${esc(tr('NetBox could not be counted:'))} ${esc(r.netbox_error)}</p>` : ''}
          ${(r.out_of_scope_collections || []).length ? `<p class="small muted">${esc(tr('Staged records of {c} stay as they are (out of scope).', { c: r.out_of_scope_collections.join(', ') }))}</p>` : ''}`
          : `<p>${esc(tr('No asset fields: the asset sync is unchanged.'))}</p>`}
        ${r.teams ? `<p>${esc(tr('Teams are imported from {list}; use it under Teams → Import.', { list: r.teams.collection }))}
          ${r.teams.filter ? `<span class="mono small">${esc(r.teams.filter)}</span>` : ''}</p>` : ''}
      </div>`;
    };
    const nbTplCall = async (root, btn, what) => {
      const out = root.querySelector('#nb-tpl-out');
      const sid = root.dataset.sid;
      btn.disabled = true;
      try {
        if (what === 'down') {
          const doc = { ...nbTplRead(root), netbox_url: '', netbox_version: '' };
          const a = document.createElement('a');
          a.href = URL.createObjectURL(new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' }));
          a.download = 'veyrs-netbox-template.json';
          a.click();
          setTimeout(() => URL.revokeObjectURL(a.href), 1000);
          return;
        }
        if (what === 'remove') {
          const sure = await modal({ title: tr('Remove the NetBox template?'),
            body: `<p>${esc(tr('Without a template the source syncs nothing and Import teams cannot read it. Staged records stay as they are.'))}</p>`,
            actions: [{ label: tr('Remove'), cls: 'btn-danger' }] });
          if (!sure) return;
          await del(`/asset-sources/${sid}/netbox-template`);
          root.nbTpl = { kind: TPL_KIND, assets: {}, teams: null };
          root.dataset.tplAssets = '';
          root.dataset.tplChanged = '1';
          nbTplRender(root);
          out.innerHTML = '';
          ok(tr('Template removed.'));
          return;
        }
        const template = nbTplRead(root);
        nbTplRender(root);
        out.innerHTML = `<p class="small muted">${esc(tr('Reading NetBox…'))}</p>`;
        const plan = await post(`/asset-sources/${sid}/netbox-template/plan`, { template });
        out.innerHTML = nbPlanHtml(plan, tr('What applying changes — nothing written yet'));
        if (what !== 'apply') return;
        const sure = await modal({ title: tr('Apply this NetBox template?'), wide: true,
          body: nbPlanHtml(plan, tr('This is what changes')), actions: [{ label: tr('Apply') }] });
        if (!sure) return;
        const r = await put(`/asset-sources/${sid}/netbox-template`, { template });
        root.dataset.tplAssets = r.governs_assets ? '1' : '';
        root.dataset.tplChanged = '1';
        out.innerHTML = nbPlanHtml(r, tr('Applied. The next sync reads exactly this.'));
        ok(tr('Template applied. Close and reopen the source to see its collections.'));
      } catch (e) {
        out.innerHTML = `<p class="small st-bad">${esc(e.detail || e.message || String(e))}</p>`;
      } finally { btn.disabled = false; }
    };

    /* Delegated once, on the modal root, so rows added after render work. */
    document.getElementById('modal-root').onclick = e => {
      const root = e.target.closest('#src-ed');
      if (!root) return;
      if (e.target.id === 'nb-tpl-open') { root.querySelector('#nb-tpl-file').click(); return; }
      if (e.target.id === 'nb-tpl-down') { nbTplCall(root, e.target, 'down'); return; }
      if (e.target.id === 'nb-tpl-plan') { nbTplCall(root, e.target, 'plan'); return; }
      if (e.target.id === 'nb-tpl-apply') { nbTplCall(root, e.target, 'apply'); return; }
      if (e.target.id === 'nb-tpl-remove') { nbTplCall(root, e.target, 'remove'); return; }
      if (e.target.id === 'fm-add') {
        root.querySelector('#fm-rows').querySelector('.kv-empty')?.remove();
        root.querySelector('#fm-rows').insertAdjacentHTML('beforeend',
          `<div class="kv-row">
            <input name="fm_k" placeholder="hostname" list="veyrs-fields">
            <input name="fm_v" placeholder="custom_fields.pve_node">
            <button type="button" class="btn btn-sm kv-del" title="Remove this row">✕</button></div>`);
      } else if (e.target.id === 'vm-add') {
        root.querySelector('#vm-rows').querySelector('.kv-empty')?.remove();
        root.querySelector('#vm-rows').insertAdjacentHTML('beforeend',
          `<div class="vm-row">
            <input name="vm_f" placeholder="asset_type" list="veyrs-fields">
            <input name="vm_from" placeholder="hypervisor">
            <input name="vm_to" placeholder="server">
            <button type="button" class="btn btn-sm vm-del" title="Remove this row">✕</button></div>`);
      } else if (e.target.classList.contains('kv-del') || e.target.classList.contains('vm-del')) {
        /* `.row` was the old hook. It is a generic class, so the nearest one
           was not necessarily this row. */
        e.target.closest('.kv-row, .vm-row')?.remove();
      } else if (e.target.dataset && e.target.dataset.incpick) {
        const pick = e.target.dataset.incpick;
        const identity = new Set((FIELD_GROUPS.find(g => g[0] === 'Identity') || [, []])[1]);
        root.querySelectorAll('[name^="inc:"]').forEach(b => {
          const f = b.name.slice(4);
          b.checked = pick === 'all' ? true : pick === 'none' ? false : identity.has(f);
        });
        incCount(root);
      }
    };

    /* Test = a full read with nothing written (POST /preview): every record
       the next sync would stage, its state against what is already staged,
       the asset it would link to, and which fields carry data. The operator
       ticks the fields and the records, and only those are imported. A
       partial import never marks anything absent (server rule). */
    const PV_STATE = { new: "st-ok", changed: "st-warn", unchanged: "st-neutral" };
    const PV_LABEL = { new: "New", changed: "Changed", unchanged: "Unchanged" };
    const pvVal = v => Array.isArray(v) ? v.join(", ") : (v == null ? "" : String(v));
    /* Sections a preview can read one at a time (0.60.0). NetBox lists its
       own closed set; other drivers preview the whole source. */
    const COL_LABEL = { "dcim.devices": "devices", "virtualization.virtual-machines": "virtual machines" };
    const colLabel = c => COL_LABEL[c] || c;
    const previewCols = r => {
      const d = byDriver[r.driver] || {};
      if (d.is_upload || r.driver === 'netbox') return [];   // 0.67.0: the explorer + template plan
      return (d.collections || []).length ? d.collections : [""];
    };

    /* Test = sign in and read ONE record of each section (POST /test). It
       answers "does it connect, and how big is it" in seconds; reading the
       records is what Preview is for. */
    const openTest = async (s, out, btn) => {
      btn.disabled = true;
      out.innerHTML = `<div class="card"><p class="muted">${esc(tr("Signing in and reading one record…"))}</p></div>`;
      try {
        const r = await post(`/asset-sources/${s.id}/test`, {});
        const cols = (r.collections || []).map(c =>
          `<li>${esc(colLabel(c.collection))}: <strong>${esc(Number(c.count).toLocaleString())}</strong></li>`).join("");
        const f = (r.sample && r.sample.fields) || {};
        const name = f.name || f.hostname || (r.sample && r.sample.external_key) || "";
        const how = r.auth === "token" ? tr("Signed in with the API token.")
          : r.auth ? tr("Signed in with the username and password; a short-lived read-only token was issued.") : "";
        out.innerHTML = `<div class="card"><h2 class="mt-0"><span class="pill st-ok">${esc(tr("Connected"))}</span></h2>
          ${r.detail ? `<p class="small">${esc(r.detail)}</p>` : ""}
          ${cols ? `<p>${esc(tr("Records in the source:"))}</p><ul>${cols}</ul>`
                 : (r.records != null ? `<p>${esc(tr("{n} records on the first page.", { n: r.records }))}</p>` : "")}
          ${how ? `<p class="small muted">${esc(how)}</p>` : ""}
          ${name ? `<p class="small muted">${esc(tr("Sample record:"))} <span class="mono">${esc(name)}</span></p>` : ""}
          <p class="small muted">${esc(tr("Nothing was written. Preview shows what an import would stage."))}</p></div>`;
      } catch (e2) {
        out.innerHTML = `<div class="card"><h2 class="mt-0">Failed</h2>
          <p class="small">${esc(e2.detail || e2.message || "unknown error")}</p></div>`;
      } finally { btn.disabled = false; }
    };

    /* Records (0.64.0) = the staging area of one source. A sync stages and never
       writes to the asset register; this is where the staged records are read,
       narrowed and promoted. Until 0.64.0 the sync result sent the operator to a
       "records view" that did not exist. Every filter is server-side: a NetBox
       stages tens of thousands of rows and a page holds 100. "Promote all" walks
       the filter in batches of 500 (POST /promote-batch) with a progress line,
       so 20,000 records never depend on one request. */
    const REC_FACETS = [["location", "Site / location"], ["owner_label", "Tenant / owner"],
      ["asset_type", "Type"], ["status_label", "Status"]];
    const REC_MATCH = { matched: "st-ok", unmatched: "st-neutral", ignored: "st-warn" };
    const openRecords = async (s, out) => {
      const st = { q: "", match_status: "", promoted: "false", location: "", owner_label: "",
                   asset_type: "", status_label: "", offset: 0 };
      const LIMIT = 100;
      const FILTER_KEYS = ["q", "match_status", "location", "owner_label", "asset_type", "status_label"];
      const picked = new Set();
      const mayPromote = can("asset:write");
      let facets = null, rows = [], stop = false, running = false;
      const filters = () => {
        const f = {};
        FILTER_KEYS.forEach(k => { if (st[k] !== "") f[k] = st[k]; });
        return f;
      };
      const qs = extra => {
        const p = new URLSearchParams({ source_id: s.id, ...filters() });
        if (st.promoted !== "") p.set("promoted", st.promoted);
        Object.entries(extra || {}).forEach(([k, v]) => p.set(k, v));
        return p.toString();
      };
      out.innerHTML = `<div class="card" id="rec-pane" data-no-sort>
        <h2 class="mt-0">${esc(tr("Staged records of {name}", { name: s.name }))}</h2>
        <p class="small muted">${esc(tr("What the last sync staged. The asset register changes only when you promote."))}</p>
        <div id="rec-sum" class="mt-2"></div>
        <div id="rec-facets" class="mt-2"></div>
        <div class="pickbar mt-2">
          <input type="search" id="rec-q" placeholder="Search name, site, tenant, platform, IP..." aria-label="Search staged records">
          <select id="rec-promoted" aria-label="Promotion">
            <option value="false">Not promoted yet</option><option value="true">Promoted</option><option value="">All</option>
          </select>
          <select id="rec-match" aria-label="Match">
            <option value="">Any match</option><option value="matched">Matches an asset</option>
            <option value="unmatched">Matches no asset</option><option value="ignored">Ignored</option>
          </select>
        </div>
        <div id="rec-active" class="mt-2"></div>
        ${mayPromote ? `<div class="pickbar mt-2" id="rec-actions">
          <label class="inline"><input type="checkbox" id="rec-create" ${s.promote_creates_assets ? "checked" : ""}>
            Create an asset for each record that matches none</label>
          <button class="btn btn-sm btn-primary" type="button" id="rec-promote-sel" disabled>Promote selected</button>
          <button class="btn btn-sm" type="button" id="rec-promote-all">Promote all that match</button>
          <button class="btn btn-sm" type="button" id="rec-stop" hidden>Stop</button>
          <span class="count" id="rec-progress" aria-live="polite"></span>
        </div>` : `<p class="small muted">Promoting needs the asset:write permission.</p>`}
        <div id="rec-table" class="mt-2"></div>
        <div class="row gap-2 mt-2" id="rec-pager"></div>
      </div>`;
      const pane = document.getElementById("rec-pane");
      const $r = sel => pane.querySelector(sel);
      const drawSummary = () => {
        if (!facets) return;
        $r("#rec-sum").innerHTML = `<p>${esc(tr("{n} records match: {p} promoted, {e} not promoted yet, {m} match an existing asset, {u} match none, {i} ignored, {a} no longer reported.",
          { n: fmtNum(facets.total), p: fmtNum(facets.promoted), e: fmtNum(facets.promotable), m: fmtNum(facets.matched),
            u: fmtNum(facets.unmatched), i: fmtNum(facets.ignored), a: fmtNum(facets.absent) }))}</p>`;
        $r("#rec-facets").innerHTML = `<div class="grid2">${REC_FACETS.map(([key, label]) => {
          const f = facets.facets[key] || { values: [], distinct: 0 };
          if (st[key]) return "";
          const more = f.distinct > f.values.length
            ? `<p class="small muted">${esc(tr("Top {n} of {t}; search to find the rest.", { n: f.values.length, t: fmtNum(f.distinct) }))}</p>` : "";
          return `<details${f.values.length && f.values.length <= 12 ? " open" : ""}><summary><strong>${esc(label)}</strong>
              <span class="small muted">${esc(fmtNum(f.distinct))}</span></summary>
            ${f.values.length ? `<div class="row" style="gap:6px;flex-wrap:wrap;margin:6px 0">${f.values.map(v =>
              `<button type="button" class="btn btn-sm" data-facet="${esc(key)}" data-val="${esc(v.value)}">${esc(v.value)} <span class="muted">${esc(fmtNum(v.count))}</span></button>`).join("")}</div>`
              : `<p class="small muted">No record carries it.</p>`}${more}</details>`;
        }).join("")}</div>`;
        const chips = REC_FACETS.filter(([key]) => st[key]).map(([key, label]) =>
          `<button type="button" class="btn btn-sm" data-unfacet="${esc(key)}" title="Remove this filter">${esc(label)}: <strong>${esc(st[key])}</strong> &times;</button>`);
        $r("#rec-active").innerHTML = chips.length ? `<div class="row" style="gap:6px;flex-wrap:wrap">${chips.join("")}</div>` : "";
        const all = $r("#rec-promote-all");
        if (all) {
          all.textContent = tr("Promote all {n} that match", { n: fmtNum(facets.promotable) });
          all.disabled = running || !facets.promotable;
        }
      };
      const drawTable = () => {
        const list = rows.map(r => ({ ...r, id: r.id }));
        $r("#rec-table").innerHTML = table([
          { label: "Name", cell: r => `<strong>${esc(r.name || r.hostname || r.fqdn || r.external_key)}</strong>${r.serial ? `<br><span class="small muted mono">${esc(r.serial)}</span>` : ""}` },
          { label: "Type", cell: r => esc(r.asset_type || "") },
          { label: "Site / location", cell: r => esc(r.location || "") },
          { label: "Tenant / owner", cell: r => esc(r.owner_label || "") },
          { label: "Status", cell: r => esc(r.status_label || "") },
          { label: "Platform", cell: r => `<span class="small">${esc(r.operating_system || "")}</span>` },
          { label: "IP addresses", cell: r => `<span class="small mono">${esc((r.ip_addresses || []).join(", "))}</span>` },
          { label: "Match", cell: r => `<span class="pill ${REC_MATCH[r.match_status] || ""}">${esc(r.match_status)}</span>${r.matched_by ? ` <span class="small muted">${esc(r.matched_by)}</span>` : ""}` },
          { label: "Promoted", cell: r => r.promoted_at ? esc(String(r.promoted_at).slice(0, 16).replace("T", " ")) : `<span class="small muted">not yet</span>` },
        ], list, { selectable: mayPromote, caption: "Staged records", rowLabel: r => r.name || r.external_key,
                   emptyTitle: "No staged record matches this filter" });
        pane.querySelectorAll("[data-pick]").forEach(i => { i.checked = picked.has(i.dataset.pick); });
        const allBox = pane.querySelector("[data-pick-all]");
        if (allBox) allBox.checked = list.length > 0 && list.every(r => picked.has(r.id));
        const sel = $r("#rec-promote-sel");
        if (sel) {
          sel.disabled = running || !picked.size;
          sel.textContent = picked.size ? tr("Promote {n} selected", { n: fmtNum(picked.size) }) : "Promote selected";
        }
        const total = facets ? facets.total : rows.length;
        const from = rows.length ? st.offset + 1 : 0;
        $r("#rec-pager").innerHTML = `<span class="small muted">${esc(tr("{a}-{b} of {t}", { a: fmtNum(from), b: fmtNum(st.offset + rows.length), t: fmtNum(total) }))}</span>
          <button type="button" class="btn btn-sm" data-page="-1" ${st.offset ? "" : "disabled"}>Previous</button>
          <button type="button" class="btn btn-sm" data-page="1" ${st.offset + rows.length < total ? "" : "disabled"}>Next</button>`;
      };
      const load = async (withFacets = true) => {
        $r("#rec-table").innerHTML = `<p class="muted">Reading the staged records...</p>`;
        try {
          const [list, fc] = await Promise.all([
            get(`/asset-sources/records?${qs({ limit: LIMIT, offset: st.offset })}`),
            withFacets ? get(`/asset-sources/records/facets?${qs()}`) : Promise.resolve(facets),
          ]);
          rows = list; facets = fc;
          drawSummary(); drawTable();
        } catch (e2) {
          $r("#rec-table").innerHTML = `<p class="small">${esc(e2.detail || e2.message || "Could not read the staged records.")}</p>`;
        }
      };
      const refilter = () => { st.offset = 0; load(true); };
      let typing = null;
      pane.addEventListener("input", e => {
        if (e.target.id !== "rec-q") return;
        clearTimeout(typing);
        typing = setTimeout(() => { st.q = e.target.value.trim(); refilter(); }, 350);
      });
      pane.addEventListener("change", e => {
        const el = e.target;
        if (el.id === "rec-promoted") { st.promoted = el.value; refilter(); }
        else if (el.id === "rec-match") { st.match_status = el.value; refilter(); }
        else if (el.dataset.pick !== undefined && el.dataset.pick !== "") {
          if (el.checked) picked.add(el.dataset.pick); else picked.delete(el.dataset.pick);
          drawTable();
        } else if (el.hasAttribute("data-pick-all")) {
          rows.forEach(r => { if (el.checked) picked.add(r.id); else picked.delete(r.id); });
          drawTable();
        }
      });
      const afterPromote = (r, label) => {
        $r("#rec-progress").textContent = tr("{label}: {p} promoted, {c} assets created, {d} declined.",
          { label, p: fmtNum(r.promoted), c: fmtNum(r.created), d: fmtNum(r.declined) })
          + (r.declined && !$r("#rec-create").checked ? " " + tr("Declined records match no asset; tick Create to promote them.") : "");
      };
      pane.addEventListener("click", async e => {
        const t = e.target.closest("button");
        if (!t) return;
        if (t.dataset.facet) { st[t.dataset.facet] = t.dataset.val; refilter(); return; }
        if (t.dataset.unfacet) { st[t.dataset.unfacet] = ""; refilter(); return; }
        if (t.dataset.page) { st.offset = Math.max(0, st.offset + Number(t.dataset.page) * LIMIT); load(false); return; }
        if (t.id === "rec-stop") { stop = true; t.disabled = true; return; }
        if (t.id === "rec-promote-sel") {
          const create = $r("#rec-create").checked;
          running = true; drawTable();
          try {
            const r = await post("/asset-sources/promote", { record_ids: [...picked], create_assets: create });
            picked.clear();
            afterPromote(r, "Promoted the selection");
          } catch (e2) { err(e2.detail || "Could not promote."); }
          running = false;
          return load(true);
        }
        if (t.id === "rec-promote-all") {
          const create = $r("#rec-create").checked;
          const n = facets ? facets.promotable : 0;
          const go = await modal({ title: tr("Promote {n} records?", { n: fmtNum(n) }), body: `
            <p>${esc(tr("Every staged record that matches the current filter and is not promoted yet is copied into the asset register, 500 at a time."))}</p>
            <p>${create ? esc(tr("Records that match no asset create a new asset ({u} match none in this filter).", { u: fmtNum(facets.unmatched) }))
                        : esc(tr("Records that match no asset are skipped: Create is not ticked."))}</p>
            <p class="small muted">${esc(tr("You can stop at any time; running it again carries on with what is left. Clear data on the source removes the assets it created."))}</p>`,
            actions: [{ label: "Promote" }] });
          if (!go) return;
          running = true; stop = false;
          $r("#rec-stop").hidden = false; $r("#rec-stop").disabled = false;
          drawSummary(); drawTable();
          const sum = { promoted: 0, created: 0, declined: 0 };
          let after = null;
          try {
            while (!stop) {
              const r = await post(`/asset-sources/${s.id}/promote-batch`,
                { ...filters(), create_assets: create, after_id: after, limit: 500 });
              sum.promoted += r.promoted; sum.created += r.created; sum.declined += r.declined;
              $r("#rec-progress").textContent = tr("Working... {p} promoted, {c} created, {d} declined, {r} left.",
                { p: fmtNum(sum.promoted), c: fmtNum(sum.created), d: fmtNum(sum.declined), r: fmtNum(r.remaining) });
              if (r.done) break;
              after = r.next_after;
            }
            afterPromote(sum, stop ? "Stopped" : "Finished");
          } catch (e2) {
            afterPromote(sum, "Interrupted");
            err((e2.detail || "Promotion failed.") + " " + tr("Run it again to carry on."));
          }
          running = false;
          $r("#rec-stop").hidden = true;
          return load(true);
        }
      });
      await load(true);
    };

    const openPreview = async (s, out, col) => {
      out.innerHTML = `<div class="card"><p class="muted">Reading the source…</p></div>`;
      let pv;
      try { pv = await post(`/asset-sources/${s.id}/preview`, col ? { collections: [col] } : {}); }
      catch (e2) {
        out.innerHTML = `<div class="card"><h2 class="mt-0">Failed</h2>
          <p class="small">${esc(e2.detail || e2.message || "unknown error")}</p></div>`;
        return;
      }
      out.innerHTML = "";
      const ladder = s.match_order || ["external_id", "serial", "fqdn", "hostname", "ip", "name"];
      const picked = new Set(pv.records.map(r => r.external_key));
      let result = "";
      const fieldsOn = new Set((s.include_fields || []).length ? s.include_fields : KNOWN);
      const c = pv.counts;
      const body = `<div id="src-pv">
        <p>${esc(tr("{n} records read: {a} new, {b} changed, {u} unchanged. {m} match an existing asset, {x} do not.",
          { n: pv.total, a: c.new, b: c.changed, u: c.unchanged, m: c.matched, x: c.unmatched }))}
          ${c.absent ? esc(tr("{n} staged records are no longer reported; only a full sync marks them absent.", { n: c.absent })) : ""}
          ${c.duplicate ? esc(tr("{n} duplicate keys will be rejected.", { n: c.duplicate })) : ""}</p>
        ${pv.complete === false ? `<p class="small"><span class="pill st-warn">${esc(tr("Partial read"))}</span> ${esc(tr("The preview reads at most {n} records per section so it stays fast; the counts cover those. Sync reads everything.", { n: pv.read_limit }))}</p>` : ""}
        ${pv.truncated ? `<p class="small"><span class="pill st-warn">Partial list</span> ${esc(tr("Only the first {n} records are listed; importing a selection skips the rest.", { n: pv.shown }))}</p>` : ""}
        ${s.is_enabled ? "" : `<p class="small"><span class="pill st-warn">Disabled</span> This source can be previewed, but enable it before importing.</p>`}
        ${pv.auto_promote ? `<p class="small"><span class="pill st-warn">Auto-promote</span> This source writes straight into the asset register.</p>` : `<p class="small muted">Importing writes staging records only. The asset register changes when you promote them.</p>`}
        <div class="formsec">
          <h3>Fields to import</h3>
          <p class="lede">The count beside each field is how many records carry a value for it. Every field ticked means
            everything the source reports.</p>
          <div class="pickbar">
            <button type="button" class="btn btn-sm" data-pvpick="all">Everything</button>
            <button type="button" class="btn btn-sm" data-pvpick="data">Only fields with data</button>
            <button type="button" class="btn btn-sm" data-pvpick="identity">Identity only</button>
            <span class="count" id="pv-inc-count"></span>
          </div>
          ${groupedFields(KNOWN).map(([title, fs]) => `
            <div class="checkgroup">
              <div class="gh">${esc(title)}</div>
              <div class="checkgrid">${fs.map(f => `<label><input type="checkbox" name="pvf:${esc(f)}"
                ${fieldsOn.has(f) ? "checked" : ""}><span class="mono">${esc(f)}</span>
                <span class="small muted">${pv.coverage[f] || 0}/${pv.total}</span></label>`).join("")}</div>
            </div>`).join("")}
        </div>
        <div class="formsec">
          <h3>Records to import</h3>
          <div class="pickbar">
            <input type="search" id="pv-q" placeholder="Filter by any value" aria-label="Filter records">
            <select id="pv-state" aria-label="Filter by state">
              <option value="">All states</option><option value="new">New</option>
              <option value="changed">Changed</option><option value="unchanged">Unchanged</option>
            </select>
            <span class="count" id="pv-sel-count"></span>
          </div>
          <div id="pv-table" class="mt-2"></div>
        </div>
        ${mayAdmin ? `<label class="inline mt-2"><input type="checkbox" name="pv_save">
          Save these fields as what this source collects from now on</label>` : ""}
      </div>`;
      const done = modal({
        title: tr("Preview import from {name}", { name: s.name }), wide: true, body,
        actions: [{ label: "Import selected", run: async (form) => {
          if (!picked.size) throw { detail: "Select at least one record." };
          const on = KNOWN.filter(f => form["pvf:" + f]);
          const payload = { include_fields: on.length === KNOWN.length ? [] : on };
          if (picked.size !== pv.records.length || pv.truncated || pv.complete === false) payload.external_keys = [...picked];
          if (form.pv_save) payload.save_include_fields = true;
          const run = await post(`/asset-sources/${s.id}/sync`, payload);
          result = `<div class="card"><h2 class="mt-0">Import ${esc(run.status)}</h2>
            <p>${esc(tr("{s} seen, {a} new, {b} changed, {m} matched an asset, {x} did not, {r} rejected.",
              { s: run.records_seen, a: run.records_created, b: run.records_updated,
                m: run.assets_matched, x: run.assets_unmatched, r: run.records_rejected }))}</p>
            <p class="small muted">${esc(payload.external_keys
              ? tr("{n} records selected; nothing was marked absent.", { n: picked.size })
              : tr("Every record was imported."))}</p></div>`;
          return true;
        } }],
      });
      const root = document.getElementById("src-pv");
      const onFields = () => KNOWN.filter(f => root.querySelector(`[name="pvf:${f}"]`)?.checked);
      const visible = () => {
        const q = root.querySelector("#pv-q").value.trim().toLowerCase();
        const st = root.querySelector("#pv-state").value;
        return pv.records.filter(r => (!st || r.state === st) && (!q
          || [r.external_key, r.asset?.name, ...Object.values(r.fields).map(pvVal)].join(" ").toLowerCase().includes(q)));
      };
      const draw = () => {
        const on = onFields();
        const inc = on.length === KNOWN.length ? [] : on;
        const cnt = root.querySelector("#pv-inc-count");
        cnt.classList.toggle("warn", blindPick(inc, ladder));
        cnt.textContent = incText(inc, KNOWN.length, ladder);
        const cols = on.filter(f => pv.coverage[f]);
        const rows = visible().map(r => ({ ...r, id: r.external_key }));
        root.querySelector("#pv-table").innerHTML = table([
          { label: "State", cell: r => `<span class="pill ${PV_STATE[r.state] || ""}">${esc(PV_LABEL[r.state] || r.state)}</span>` },
          ...cols.map(f => ({ label: f, cell: r => `<span class="small">${esc(pvVal(r.fields[f]))}</span>` })),
          { label: "Asset in VEYRS", cell: r => r.asset
              ? `${esc(r.asset.name)} <span class="small muted">${esc(r.matched_by || "")}</span>`
              : `<span class="small muted">no match</span>` },
        ], rows, { selectable: true, caption: "Records the source reported",
                   rowLabel: r => r.fields.hostname || r.fields.name || r.external_key,
                   emptyTitle: "No record matches this filter" });
        root.querySelectorAll("[data-pick]").forEach(i => { i.checked = picked.has(i.dataset.pick); });
        const all = root.querySelector("[data-pick-all]");
        if (all) all.checked = rows.length > 0 && rows.every(r => picked.has(r.id));
        root.querySelector("#pv-sel-count").textContent =
          tr("{n} of {t} records selected", { n: picked.size, t: pv.records.length });
      };
      root.addEventListener("change", e => {
        const el = e.target;
        if (el.dataset.pick !== undefined && el.dataset.pick !== "") {
          if (el.checked) picked.add(el.dataset.pick); else picked.delete(el.dataset.pick);
          draw();
        } else if (el.hasAttribute("data-pick-all")) {
          visible().forEach(r => { if (el.checked) picked.add(r.external_key); else picked.delete(r.external_key); });
          draw();
        } else if (el.name && el.name.startsWith("pvf:") || el.id === "pv-state") draw();
      });
      root.addEventListener("input", e => { if (e.target.id === "pv-q") draw(); });
      root.addEventListener("click", e => {
        const pick = e.target.dataset.pvpick;
        if (!pick) return;
        const identity = new Set(["external_id", "name", "hostname", "fqdn", "serial", "ip_addresses", "mac_addresses"]);
        KNOWN.forEach(f => {
          const box = root.querySelector(`[name="pvf:${f}"]`);
          if (box) box.checked = pick === "all" || (pick === "data" ? !!pv.coverage[f] : identity.has(f));
        });
        draw();
      });
      draw();
      await done;
      if (!result) return;
      /* Re-read the list (Collects and Last sync changed), then put the
         result back: render() rebuilds #src-out. */
      await render();
      const again = document.getElementById("src-out");
      if (again) again.innerHTML = result;
    };

    /* A tick is a `change`, not a `click` on the label -- and the count must
       follow the boxes however they were reached, keyboard included. */
    document.getElementById('modal-root').onchange = async e => {
      const root = e.target.closest('#src-ed');
      if (root && e.target.name && e.target.name.startsWith('inc:')) incCount(root);
      if (root && e.target.id === 'nb-tpl-file' && e.target.files[0]) {
        /* Opened as is; the server validates it on Preview / Apply. */
        try {
          const doc = JSON.parse(await e.target.files[0].text());
          if (!doc || doc.kind !== TPL_KIND) throw new Error(tr('Not a VEYRS NetBox template (kind {kind}).', { kind: TPL_KIND }));
          root.nbTpl = { kind: TPL_KIND, assets: doc.assets || {}, teams: doc.teams || null };
          nbTplRender(root);
          ok(tr('Template opened. Preview, then Apply.'));
        } catch (x) { err(x.detail || x.message || String(x)); }
        e.target.value = '';
      }
    };

    body.innerHTML = explainer('assetsources', {
      title: 'Asset sources (CMDB, NetBox, uploads)',
      what: 'Where VEYRS reads somebody else\'s inventory from, and which of its fields it is allowed to keep.',
      who: 'A platform administrator, once per source — and again when a token rotates.',
      effect: 'A sync writes STAGING rows and links them to assets it recognises. It does not change the asset ' +
              'register until you promote, which is the only reason two sources can be compared instead of ' +
              'overwriting each other.',
      warn: 'A source narrowed past its own match keys stages every host as unmatched, which looks like the CMDB ' +
            'disagreeing with the estate rather than a filter set too tight. The server refuses that combination.',
    }) + `
      <div class="row" style="gap:8px;margin-bottom:12px;flex-wrap:wrap">
        ${mayAdmin ? (drivers.drivers || drivers || []).map(d => `<button class="btn btn-sm btn-primary" data-new="${esc(d.driver)}">New ${esc(d.label)}</button>`).join('')
          : '<p class="small muted">Adding or editing a source needs <em>importer:admin</em>.</p>'}
      </div>
      <div id="src-list"></div>`;

    $('#src-list').innerHTML = (sources.length ? table([
      { label: 'Source', cell: r => `<strong>${esc(r.name)}</strong><br><span class="mono small muted">${esc(r.slug)}</span>` },
      { label: 'Driver', cell: r => esc((byDriver[r.driver] || {}).label || r.driver) },
      { label: 'State', cell: r => (r.is_enabled ? '<span class="pill st-ok">Enabled</span>' : '<span class="pill st-neutral">Disabled</span>')
          + (r.is_inert ? ' <span class="pill st-warn" title="It will run and read nothing">Inert</span>' : '') },
      { label: 'Collects', cell: r => (r.include_fields || []).length
          ? `<span class="small">${esc(r.include_fields.join(', '))}</span>`
          : '<span class="small muted">every field</span>' },
      { label: 'Overrides', cell: r => Object.keys(r.field_map || {}).length
          ? `<span class="small mono">${esc(Object.keys(r.field_map).join(', '))}</span>`
          : '<span class="small muted">—</span>' },
      { label: 'Last sync', cell: r => r.last_sync_at ? esc(String(r.last_sync_at).slice(0, 16).replace('T', ' ')) : '<span class="muted">never</span>' },
      { label: '', cell: r => `<div class="row gap-2">
          ${can("importer:write") ? `<button class="btn btn-sm" data-test="${r.id}" title="Sign in and read one record: a few seconds, whatever the size of the source">Test</button>
          ${previewCols(r).map(c => `<button class="btn btn-sm" data-preview="${r.id}" data-col="${esc(c)}">${esc(c ? tr("Preview {what}", { what: colLabel(c) }) : tr("Preview"))}</button>`).join("")}
          <button class="btn btn-sm" data-sync="${r.id}">Sync</button>` : ""}
          ${can("asset:read") ? `<button class="btn btn-sm" data-records="${r.id}" title="The staged records of this source: filter them by site, tenant, type or status and promote them into the asset register">Records</button>` : ""}
          ${mayAdmin ? `<button class="btn btn-sm" data-edit="${r.id}">Edit</button>
          <button class="btn btn-sm" data-clear="${r.id}" title="Remove what it imported, keep its configuration">Clear data</button>
          <button class="btn btn-sm btn-danger" data-del="${r.id}">Delete</button>` : ''}</div>` },
    ], sources) : `<div class="card"><p class="muted">No asset source yet. Add your NetBox URL;
        you will need an API token from it.</p></div>`)
      + `<div id="src-out"></div>`;

    body.onclick = async e => {
      const t = e.target;
      if (t.dataset.new) return openEditor({ driver: t.dataset.new, is_enabled: t.dataset.new === 'netbox', verify_tls: true });
      const id = t.dataset.test || t.dataset.preview || t.dataset.sync || t.dataset.edit || t.dataset.del || t.dataset.clear || t.dataset.records;
      if (!id) return;
      const s = sources.find(x => x.id === id);
      const out = $('#src-out');
      if (t.dataset.edit) return openEditor(s);
      if (t.dataset.del) {
        const go = await modal({ title: `Delete ${s.name}?`, body: `<p>Its staged records go with it. The assets
          it matched are NOT touched — a source is a description of the estate, not the estate.</p>`,
          actions: [{ label: 'Delete', cls: 'btn-danger' }] });
        if (!go) return;
        try { await del('/asset-sources/' + id); ok('Source deleted.'); render(); }
        catch (e2) { err(e2.detail || 'Could not delete it.'); }
        return;
      }
      if (t.dataset.clear) {
        /* 0.62.0: empty a source, keep its configuration. A = staged records
           and run history only; B = also the assets it created that no other
           source describes, soft-deleted like Assets -> Delete. */
        let sum;
        try { sum = await get(`/asset-sources/${id}/clear`); }
        catch (e2) { err(e2.detail || 'Could not read what the source holds.'); return; }
        const mayAssets = can('asset:delete');
        const canB = mayAssets && sum.assets > 0;
        const opt = (v, on, head, hint) => `<label class="row" style="gap:8px;align-items:flex-start;margin:6px 0;${on ? '' : 'opacity:.55'}">
            <input type="radio" name="what" value="${v}"${v === 'a' ? ' checked' : ''}${on ? '' : ' disabled'} style="margin-top:4px">
            <span><strong>${head}</strong><br><span class="small muted">${hint}</span></span></label>`;
        const form = await modal({ title: `Clear data of ${s.name}?`, body: `
          <p>The source keeps its configuration (URL, credentials, sections, fields).
             Removed: <strong>${sum.records}</strong> staged records and <strong>${sum.runs}</strong> sync runs.</p>
          ${opt('a', true, 'A. Data only', 'The asset register is not touched. The next sync brings the records back.')}
          ${opt('b', canB, 'B. Data and the assets this source created',
            `${sum.assets} assets (${sum.open_findings} open findings, ${sum.open_tickets} open tickets) are deleted
             the way Assets &rarr; Delete does it: hidden and inactive, their history kept.`
            + (sum.assets_shared ? ` ${sum.assets_shared} assets another source also describes are kept.` : '')
            + (mayAssets ? '' : ' Needs the asset:delete permission.'))}
          <label>Type <span class="mono">${esc(s.slug)}</span> to confirm<input name="confirm" required autocomplete="off" spellcheck="false"></label>`,
          actions: [{ label: 'Clear data', cls: 'btn-danger' }] });
        if (!form) return;
        try {
          const r = await post(`/asset-sources/${id}/clear`, { delete_assets: form.what === 'b', confirm: form.confirm });
          ok(`Cleared: ${r.records} records, ${r.runs} runs` + (r.assets_deleted ? `, ${r.assets_deleted} assets deleted.` : '.'));
          render();
        } catch (e2) { err(e2.detail || 'Could not clear it.'); }
        return;
      }
      if (t.dataset.records) return openRecords(s, out);
      if (t.dataset.preview) return openPreview(s, out, t.dataset.col || null);
      if (t.dataset.test) return openTest(s, out, t);
      t.disabled = true;
      out.innerHTML = `<div class="card"><p class="muted">${t.dataset.test ? 'Reaching the source…' : 'Syncing… a large NetBox takes a few minutes.'}</p></div>`;
      try {
        {
          const run = await post(`/asset-sources/${id}/sync`, {});
          /* 0.67.0: every counter, and WHY rows were rejected (the run always stored it). */
          const why = Object.entries(run.reject_reasons || {});
          out.innerHTML = `<div class="card"><h2 class="mt-0">Sync ${esc(run.status)}</h2>
            <p>${run.records_seen} seen · ${run.records_created} new · ${run.records_updated} changed ·
               ${run.records_unchanged ?? 0} unchanged · ${run.records_absent ?? 0} absent ·
               ${run.assets_matched} matched an asset · ${run.assets_unmatched} did not ·
               ${run.records_rejected} rejected.</p>
            ${why.length ? `<ul class="small">${why.map(([k, n]) => `<li>${esc(tr('Rejected'))} ${n}: ${esc(k)}</li>`).join('')}</ul>` : ''}
            ${s.driver === 'netbox'
              ? `<p class="small muted">${esc(tr('{p} records went straight into the asset register, {c} of them as new assets.', { p: fmtNum(run.assets_promoted || 0), c: fmtNum(run.assets_created || 0) }))}</p>`
              : `<p class="small muted">Nothing was written to the asset register yet. Open <strong>Records</strong>
               on this source to review the staged records and promote them.</p>`}</div>`;
        }
      } catch (e2) {
        out.innerHTML = `<div class="card"><h2 class="mt-0">Failed</h2>
          <p class="small">${esc(e2.detail || e2.message || 'unknown error')}</p></div>`;
      } finally { t.disabled = false; }
    };

  } else if (tab === 'teamimport') {
    /* ── Import teams ────────────────────────────────────────────────────
       Teams that already exist somewhere else. Two providers because the
       answer to "who owns this host" lives in two places and neither is
       wrong: NetBox knows which tenant a device belongs to, the directory
       knows where the humans are.

       Preview is a separate call and the same function backs both, so the
       screen the operator approved and the summary shown afterwards cannot
       describe two different things. */
    if (!can('team:write')) {
      body.innerHTML = `<div class="card"><p class="muted">Importing teams needs <em>team:write</em>.</p></div>`;
      return;
    }
    const providers = await get('/teams/import/providers').catch(() => []);
    const nb = providers.find(p => p.provider === 'netbox') || {};
    const ld = providers.find(p => p.provider === 'ldap') || {};

    body.innerHTML = explainer('teamimport', {
      title: 'Import teams from NetBox or the directory',
      what: 'Creates VEYRS teams from the teams list a NetBox template names, or from LDAP / Active Directory groups.',
      who: 'A platform administrator, when the estate is first laid out and after a reorganisation.',
      effect: 'Ownership flows from the asset: a finding with no explicit owner belongs to its asset\'s team. ' +
              'Importing the teams is what turns the label NetBox already gives every device into something ' +
              'SLAs and escalation chains can hang off.',
      warn: 'This never deletes. A team absent from the source is reported and left alone — reconciling ' +
            'ownership by deletion means one expired bind password detaches every ticket that pointed at it. ' +
            'It never creates a user account either; membership only seats people who already exist here.',
    }) + `
      <div class="grid2" style="gap:14px;align-items:start">
        <div class="card" ${nb.ready && can('importer:admin') ? 'style="grid-column:1/-1"' : ''}>
          <h2 class="mt-0">NetBox <span class="pill ${nb.ready ? 'st-ok' : 'st-neutral'}">${nb.ready ? 'ready' : 'not ready'}</span></h2>
          ${nb.ready ? `
            <label>Source<select id="nb-src">${(nb.sources || []).map(s =>
              `<option value="${s.id}">${s.is_enabled ? esc(s.name) : esc(tr('{name} (disabled)', { name: s.name }))}</option>`).join('')}</select></label>
            ${can('importer:admin') ? `
            <p class="lede">${esc(tr('Browse NetBox with this source\'s connection, the way netbox-explorer.py does: open the list your teams live in (tenancy → tenants), filter it, tick fields and choose which team attribute each fills. Preview and Import use what is ticked and store it as the source\'s teams list.'))}</p>
            <div id="ti-nbx" data-only="teams"></div>`
            : `<p class="small muted">${esc(tr('Teams come from the teams list of the source\'s NetBox template: every record of that list its filter matches, with the paths it names.'))}</p>
            <div id="nb-tinfo" class="mt-2"></div>`}
            <label class="row gap-2"><input type="checkbox" id="nb-upd"> Also update teams that already exist</label>
            <div class="row gap-2 mt-2">
              <button class="btn btn-sm" id="nb-prev">Preview</button>
              <button class="btn btn-sm btn-primary" id="nb-run">Import</button>
            </div>
            <hr class="rule">
            <h3 style="margin:0 0 4px">Assign assets to the teams</h3>
            <p class="small muted mt-0">Reads the label captured by the last sync, not NetBox —
              so it agrees with what you reviewed and works while NetBox is down. An asset somebody assigned
              by hand keeps that assignment unless you tick overwrite.</p>
            <label class="row gap-2"><input type="checkbox" id="nb-over"> Overwrite existing assignments</label>
            <div class="row gap-2 mt-2">
              <button class="btn btn-sm" id="nb-adry">Dry run</button>
              <button class="btn btn-sm btn-primary" id="nb-assign">Assign</button>
            </div>`
            : `<p class="muted">${esc(nb.detail || 'Not available.')}</p>
               <p class="small">Add one under <a href="#/admin?tab=sources">Asset sources</a>.</p>`}
        </div>
        <div class="card">
          <h2 class="mt-0">LDAP / Active Directory <span class="pill ${ld.ready ? 'st-ok' : 'st-neutral'}">${ld.ready ? 'ready' : 'not ready'}</span></h2>
          ${ld.detail ? `<p class="small muted">${esc(ld.detail)}</p>` : ''}
          ${ld.ready ? `
            <p class="small muted">Every group under the configured group base becomes a candidate team.
              Not filtered by the group-to-role map: that map says which groups grant a ROLE, and a team is
              not a role — an estate routinely has teams nobody signs in as.</p>
            <label class="row gap-2"><input type="checkbox" id="ld-mem"> Also seat members</label>
            <p class="small muted">${esc(ld.member_detail || '')}. Matched on username first and email second —
              the two identifiers the sign-in page already accepts.</p>
            <label class="row gap-2"><input type="checkbox" id="ld-upd"> Also update teams that already exist</label>
            <div class="row gap-2 mt-2">
              <button class="btn btn-sm" id="ld-prev">Preview</button>
              <button class="btn btn-sm btn-primary" id="ld-run">Import</button>
            </div>`
            : `<p class="small">Configure it under <a href="#/admin?tab=directory">Directory</a>.
               Importing teams reads the directory even when sign-in against it is off.</p>`}
        </div>
      </div>
      <div id="ti-out" class="mt-4"></div>`;

    /* 0.67.0: what the import reads is the source's template, shown as is. */
    const nbTeamsInfo = () => {
      const box = $('#nb-tinfo');
      if (!box) return;
      const src = (nb.sources || []).find(x => x.id === $('#nb-src').value);
      const t = src && src.template_teams;
      box.innerHTML = t
        ? `<div class="card"><p class="small">${esc(tr('List'))}: <span class="mono">${esc(t.collection)}</span>
             · ${esc(tr('Filter'))}: <span class="mono">${esc(t.filter || tr('every record'))}</span></p>
           <div class="table-wrap"><table><thead><tr><th>${esc(tr('Team attribute'))}</th><th>NetBox path</th></tr></thead><tbody>
           ${Object.entries(t.fields || {}).map(([k, p]) => `<tr><td>${esc(k)}</td><td class="mono">${esc(p)}</td></tr>`).join('')}
           </tbody></table></div></div>`
        : `<p class="small st-warn">${esc(tr('This source\'s NetBox template has no teams list, so there is nothing to import from it.'))}</p>`;
    };
    /* 0.70.0: the same explorer as the NetBox source form, on the saved
       source's connection; what is picked is the teams list of its template. */
    const nbxRoot = $('#ti-nbx');
    const nbxLoad = async () => {
      const sid = $('#nb-src').value;
      const src = (nb.sources || []).find(x => x.id === sid) || {};
      const t = await get(`/asset-sources/${sid}/netbox-template`).catch(() => null);
      Object.assign(nbxRoot.dataset, { sid, url: (t && t.template.netbox_url) || '',
        tpl: JSON.stringify(t && t.applied ? t.template : null) });
      nbxRoot.nbTpl = null;
      nbxRoot.nbx = null;
      nbxRoot.innerHTML = nbxPanel() + `<h4 class="mt-3">${esc(tr('Teams list'))}</h4><div id="nb-tpl" class="mt-2"></div>`;
      nbTplRender(nbxRoot);
      if (!src.template_teams) $('#nb-tpl').innerHTML = `<p class="small muted">${esc(tr('No teams list yet: pick one above.'))}</p>`;
    };
    /* Ticked is chosen, as Save in the source form: stored only when it changed. */
    const nbxSaveTeams = async () => {
      if (!nbxRoot) return;
      await nbxAdd(nbxRoot, true);
      const tpl = nbTplRead(nbxRoot);
      const had = JSON.parse(nbxRoot.dataset.tpl || 'null') || {};
      if (JSON.stringify(had.teams || null) === JSON.stringify(tpl.teams)) return;
      const sid = nbxRoot.dataset.sid;
      if (tpl.teams || Object.keys(tpl.assets).length) await put(`/asset-sources/${sid}/netbox-template`, { template: tpl });
      else await del(`/asset-sources/${sid}/netbox-template`);
      nbxRoot.dataset.tpl = JSON.stringify(tpl);
      const src = (nb.sources || []).find(x => x.id === sid);
      if (src) src.template_teams = tpl.teams;
      ok(tr('Teams list stored in the source\'s NetBox template.'));
    };
    if (nbxRoot) { nbWire(nbxRoot); await nbxLoad(); } else nbTeamsInfo();
    const nbSrcSel = $('#nb-src');
    if (nbSrcSel) nbSrcSel.onchange = () => (nbxRoot ? nbxLoad() : nbTeamsInfo());

    const ACTION_PILL = { create: 'st-ok', update: 'st-warn', unchanged: 'st-neutral',
                          orphan: 'st-neutral', conflict: 'st-crit' };
    const showPlan = (res, title) => {
      const counts = Object.entries(res.counts || {}).map(([k, v]) => `${v} ${k}`).join(' · ');
      $('#ti-out').innerHTML = `<div class="card"><h2 class="mt-0">${esc(title)}</h2>
        <p>${esc(counts || tr('nothing to do'))}${res.members ? ' · ' + esc(tr(res.members.added === 1 ? '{n} member seated' : '{n} members seated', { n: res.members.added })) : ''}</p>
        ${res.members && res.members.unmatched_total
          ? `<p class="small muted">${esc(tr(res.members.unmatched_total === 1
               ? '{n} directory account matched nobody in VEYRS and was skipped:'
               : '{n} directory accounts matched nobody in VEYRS and were skipped:', { n: res.members.unmatched_total }))}
             <span class="mono">${esc((res.members.unmatched || []).join(', '))}</span>.
             Nothing here creates an account.</p>` : ''}
        ${(res.created || []).length ? `<p><a href="#/admin?tab=teams">${esc(tr('Open Teams to set their emails and responsibles →'))}</a></p>` : ''}
        </div>` + table([
        { label: 'Team', cell: r => `<strong>${esc(r.name)}</strong><br><span class="mono small muted">${esc(r.slug)}</span>` },
        { label: 'Action', cell: r => `<span class="pill ${ACTION_PILL[r.action] || 'st-neutral'}">${esc(r.action)}</span>` },
        { label: 'Detail', cell: r => r.detail ? `<span class="small">${esc(r.detail)}</span>` : '<span class="muted">—</span>' },
      ], res.rows || []);
    };

    const call = async (path, payload, title, btn) => {
      btn.disabled = true;
      $('#ti-out').innerHTML = `<div class="card"><p class="muted">Reading…</p></div>`;
      try { showPlan(await post(path, payload), title); }
      catch (e) { $('#ti-out').innerHTML = `<div class="card"><h2 class="mt-0">Failed</h2>
        <p class="small">${esc(e.detail || e.message || 'unknown error')}</p></div>`; }
      finally { btn.disabled = false; }
    };

    body.onclick = async e => {
      const t = e.target, id = t.id;
      if (!id) return;
      const nbPayload = () => ({ provider: 'netbox', source_id: $('#nb-src').value,
                                 update_existing: $('#nb-upd').checked });
      const ldPayload = () => ({ provider: 'ldap', import_members: $('#ld-mem').checked,
                                 update_existing: $('#ld-upd').checked });
      if (id === 'nb-prev' || id === 'nb-run') {
        try { await nbxSaveTeams(); } catch (x) { err(x.detail || x.message || String(x)); return; }
      }
      if (id === 'nb-prev') return call('/teams/import/preview', nbPayload(), tr('Preview — nothing written'), t);
      if (id === 'nb-run')  return call('/teams/import', nbPayload(), 'Imported from NetBox', t);
      if (id === 'ld-prev') return call('/teams/import/preview', ldPayload(), 'Preview — nothing written', t);
      if (id === 'ld-run')  return call('/teams/import', ldPayload(), 'Imported from the directory', t);
      if (id === 'nb-adry' || id === 'nb-assign') {
        t.disabled = true;
        try {
          const r = await post('/teams/import/assign-assets', {
            source_id: $('#nb-src').value, dry_run: id === 'nb-adry',
            overwrite: $('#nb-over').checked });
          $('#ti-out').innerHTML = `<div class="card">
            <h2 class="mt-0">${r.dry_run ? 'Dry run — nothing written' : 'Assets assigned'}</h2>
            <p>${esc(tr(r.dry_run
               ? (r.assigned === 1
                 ? (r.records === 1 ? '{n} asset would be pointed at a team, out of {records} staged record carrying a team label.'
                   : '{n} asset would be pointed at a team, out of {records} staged records carrying a team label.')
                 : (r.records === 1 ? '{n} assets would be pointed at a team, out of {records} staged record carrying a team label.'
                   : '{n} assets would be pointed at a team, out of {records} staged records carrying a team label.'))
               : (r.assigned === 1
                 ? (r.records === 1 ? '{n} asset pointed at a team, out of {records} staged record carrying a team label.'
                   : '{n} asset pointed at a team, out of {records} staged records carrying a team label.')
                 : (r.records === 1 ? '{n} assets pointed at a team, out of {records} staged record carrying a team label.'
                   : '{n} assets pointed at a team, out of {records} staged records carrying a team label.')),
             { n: r.assigned, records: r.records }))}</p>
            ${r.already_assigned_elsewhere
              ? `<p class="small muted">${esc(tr(r.dry_run
                   ? '{n} already belong to a different team and would be left alone.'
                   : '{n} already belong to a different team and were left alone.', { n: r.already_assigned_elsewhere }))}</p>` : ''}
            ${r.unknown_labels_total
              ? `<p class="small muted">${esc(tr(r.unknown_labels_total === 1
                   ? '{n} label match no team here — import them first:'
                   : '{n} labels match no team here — import them first:', { n: r.unknown_labels_total }))}
                 <span class="mono">${esc((r.unknown_labels || []).join(', '))}</span></p>` : ''}
            </div>`;
        } catch (e2) { err(e2.detail || 'Could not assign.'); }
        finally { t.disabled = false; }
      }
    };
  } else if (tab === 'directory') {
    /* LDAP / Active Directory. Configuration, not a work queue -- which is why
       it lives under Configure and carries an explainer rather than a table.

       `settings:admin` on the READ too, unlike Scanning. This payload names the
       directory host, the service-account DN, the search base and the exact
       group-to-role mapping: a map of how to become an administrator here. */
    if (!can('settings:admin')) {
      body.innerHTML = `<div class="card"><p class="muted">Directory settings need <em>settings:admin</em>.
        They decide how everybody in this organization signs in, so they are not readable
        with a narrower grant.</p></div>`;
      return;
    }
    const st = await get('/ldap').catch(e => ({ error: e }));
    if (st.error) { body.innerHTML = `<div class="card"><p class="muted">Could not read the directory settings.</p></div>`; return; }
    const on = st.enabled === true;
    const b = v => v === true;
    body.innerHTML = explainer('directory', {
      title: 'Directory authentication (LDAP / Active Directory)',
      what: 'Whether passwords are checked by VEYRS or by your LDAP / Active Directory server.',
      who: 'An identity or platform administrator, once — and again when the service account rotates.',
      effect: 'With it on, people sign in with their domain password and VEYRS stores none of it. ' +
              'Roles can follow directory groups. Local passwords already set keep working, and the ' +
              'platform superuser is never delegated, so a bad configuration here cannot lock you out of fixing it.',
      warn: 'Creating accounts on first sign-in is a separate switch, and it is off. Turning it on lets ' +
            'everyone your directory will bind sign in to the platform holding this estate\'s unpatched vulnerabilities.',
    }) + `
      <div class="card">
        <div class="row row-split">
          <div>
            <h2 class="mt-0">${on ? 'Directory authentication is ON' : 'Directory authentication is OFF'}</h2>
            <p class="small muted measure">
              ${on
                ? `Sign-in checks the local password first, then binds against
                   <span class="mono">${esc(st.host || '')}</span>. VEYRS never stores a domain password.`
                : `Every account signs in against a password stored here. Turn this on to delegate the
                   credential check to your directory and keep offboarding in one place.`}
            </p>
          </div>
          <span class="pill ${on ? 'st-succeeded' : 'st-neutral'} nowrap">${on ? 'Delegated' : 'Local only'}</span>
        </div>
        ${st.library_available === false ? `<div class="scope-banner mt-3" role="status">
          <strong>The <span class="mono">ldap3</span> package is not installed on this node.</strong>
          <span>Settings can be saved, but no login will reach the directory until it is installed and the API restarted.</span></div>` : ''}
      </div>

      <form id="ldap-form" class="card mt-4">
        <div class="formsec">
          <h3>Connection</h3>
          <p class="lede">Where the directory is and how the channel is protected.</p>
          <div class="grid2">
            <label class="field"><span class="lbl">Host <span class="req">*</span></span>
              <input name="host" value="${esc(st.host || '')}" placeholder="dc01.corp.local"></label>
            <label class="field"><span class="lbl">Port</span>
              <input name="port" type="number" min="1" max="65535" value="${esc(String(st.port ?? 636))}"></label>
            <label class="field"><span class="lbl">Timeout (seconds)</span>
              <input name="timeout_seconds" type="number" min="1" max="60" value="${esc(String(st.timeout_seconds ?? 8))}"></label>
          </div>
          <div class="switches mt-2">
            <label><input type="checkbox" name="use_ssl" ${b(st.use_ssl) ? 'checked' : ''}>
              <span class="t">LDAPS<span class="d">Encrypted from the first byte. Port 636.</span></span></label>
            <label><input type="checkbox" name="start_tls" ${b(st.start_tls) ? 'checked' : ''}>
              <span class="t">StartTLS<span class="d">Upgrades a plaintext connection. Port 389.</span></span></label>
            <label><input type="checkbox" name="verify_certificate" ${st.verify_certificate !== false ? 'checked' : ''}>
              <span class="t">Verify certificate<span class="d">Off accepts any certificate the host presents.</span></span></label>
          </div>
          <details class="why"><summary>One or the other, never both</summary>
            <div><p>StartTLS upgrades a plaintext connection and there is nothing to upgrade inside an
              SSL one. An unencrypted bind sends the password in cleartext, so VEYRS refuses to enable
              one.</p></div>
          </details>
        </div>

        <div class="formsec">
          <h3>Service account</h3>
          <p class="lede">A read-only account that may search the directory. VEYRS finds the person
            first, then binds as the entry it found.</p>
          <label class="field"><span class="lbl">Bind DN <span class="req">*</span></span>
            <input name="bind_dn" value="${esc(st.bind_dn || '')}" placeholder="CN=veyrs,OU=Service Accounts,DC=corp,DC=local"></label>
          <!-- A div, not a label: the "erase it" control is itself a label and
               nesting two is invalid HTML with no defined click behaviour. -->
          <div class="field"><span class="lbl">Bind password</span>
            <input name="bind_password" type="password" autocomplete="new-password"
              placeholder="${st.bind_password_set ? 'stored — leave blank to keep it' : 'not set'}">
            <p class="hint">Fernet-encrypted and never returned by the API.${st.bind_password_set
              ? ' <label style="display:inline-flex;gap:5px;align-items:center;margin-left:6px"><input type="checkbox" name="clear_bind_password" style="width:14px"> erase it</label>'
              : ''}</p></div>
          <details class="why"><summary>Why an account is needed at all</summary>
            <div><p>Without one, group membership and email cannot be read — so nothing can be
              provisioned, and no group can be mapped to a role. Direct bind would authenticate people
              into an estate it can tell you nothing about.</p></div>
          </details>
        </div>

        <div class="formsec">
          <h3>Search</h3>
          <p class="lede">Where to look, and which attributes carry the account name, address and groups.</p>
          <label class="field"><span class="lbl">Base DN <span class="req">*</span></span>
            <input name="base_dn" value="${esc(st.base_dn || '')}" placeholder="DC=corp,DC=local"></label>
          <label class="field"><span class="lbl">User filter</span>
            <input name="user_filter" class="mono" value="${esc(st.user_filter || '')}">
            <span class="hint">Must contain <span class="mono">{username}</span>;
              <span class="mono">{attr}</span> is replaced by the account attribute below.</span></label>
          <details class="why"><summary>Why the shipped filter excludes computer accounts</summary>
            <div><p><span class="mono">objectClass=user</span> on its own matches every workstation in
              the domain.</p></div>
          </details>
          <div class="grid2 mt-3">
            <label class="field"><span class="lbl">Account attribute</span>
              <input name="attr_username" value="${esc(st.attr_username || '')}" placeholder="sAMAccountName"></label>
            <label class="field"><span class="lbl">Email attribute</span>
              <input name="attr_email" value="${esc(st.attr_email || '')}" placeholder="mail"></label>
            <label class="field"><span class="lbl">Display-name attribute</span>
              <input name="attr_full_name" value="${esc(st.attr_full_name || '')}" placeholder="displayName"></label>
            <label class="field"><span class="lbl">Group attribute</span>
              <input name="attr_member_of" value="${esc(st.attr_member_of || '')}" placeholder="memberOf"></label>
          </div>
        </div>

        <div class="formsec">
          <h3>Groups and roles</h3>
          <p class="lede">One per line, <span class="mono">group = role-slug</span>. The group may be a
            full DN or the bare CN.</p>
          <label class="field"><span class="lbl">Group → role mapping</span>
            <textarea name="group_role_map" rows="5" class="mono" placeholder="SOC Analysts = security-analyst
CN=Vuln Managers,OU=Groups,DC=corp,DC=local = security-manager">${esc(Object.entries(st.group_role_map || {}).map(([g, r]) => `${g} = ${r}`).join('\n'))}</textarea></label>
          <details class="why"><summary>What this never does</summary>
            <div><p>Nothing is granted by name resemblance — an unmapped group grants nothing. Roles you
              assign by hand are never removed by this.</p></div>
          </details>
          <div class="switches mt-2">
            <label><input type="checkbox" name="sync_roles_on_login" ${st.sync_roles_on_login !== false ? 'checked' : ''}>
              <span class="t">Re-apply group roles on every sign-in<span class="d">Off, the mapping is applied once and
                a group removed in the directory keeps its role here.</span></span></label>
          </div>
        </div>

        <div class="formsec">
          <h3>Account provisioning</h3>
          <p class="lede">Whether a person your directory accepts, but VEYRS has never seen, gets an
            account on the spot.</p>
          <div class="switches">
            <label><input type="checkbox" name="jit_provisioning" ${b(st.jit_provisioning) ? 'checked' : ''}>
              <span class="t">Create accounts on first sign-in<span class="d">Off by default, and it should usually
                stay off.</span></span></label>
          </div>
          <div class="scope-banner mt-2" role="status">
            <strong>With this on, everyone your directory will bind can sign in.</strong>
            <span>Contractors, the service desk, the intern — into the platform holding this estate's
              unpatched vulnerabilities. What they then see is the default role below; empty means an
              account that signs in and reads nothing.</span>
          </div>
          <label class="field mt-3"><span class="lbl">Default roles for new accounts</span>
            <input name="default_role_slugs" class="mono" value="${esc((st.default_role_slugs || []).join(', '))}" placeholder="viewer"></label>
        </div>

        <div class="row" style="gap:10px;margin-top:20px;padding-top:14px;border-top:1px solid var(--border)">
          <button class="btn btn-primary" type="submit">Save</button>
          <button class="btn" type="button" id="ldap-test">Test connection</button>
          <button class="btn ${on ? 'btn-danger' : ''}" type="button" id="ldap-flip">${on ? 'Turn directory authentication off' : 'Turn it on and save'}</button>
        </div>
        <div id="ldap-result"></div>
      </form>`;

    /* The form is read once and turned into the PUT body. `enabled` is NOT in
       here: it is flipped by its own button, so that saving a half-finished
       form can never switch authentication on by accident. */
    const readForm = () => {
      const f = $('#ldap-form', body);
      const map = {};
      (f.group_role_map.value || '').split('\n').forEach(line => {
        const i = line.indexOf('=');
        if (i < 0) return;
        const g = line.slice(0, i).trim(), r = line.slice(i + 1).trim();
        if (g && r) map[g] = r;
      });
      const payload = {
        host: f.host.value.trim(), port: Number(f.port.value) || 636,
        use_ssl: f.use_ssl.checked, start_tls: f.start_tls.checked,
        verify_certificate: f.verify_certificate.checked,
        timeout_seconds: Number(f.timeout_seconds.value) || 8,
        bind_dn: f.bind_dn.value.trim(), base_dn: f.base_dn.value.trim(),
        user_filter: f.user_filter.value.trim(),
        attr_username: f.attr_username.value.trim(), attr_email: f.attr_email.value.trim(),
        attr_full_name: f.attr_full_name.value.trim(), attr_member_of: f.attr_member_of.value.trim(),
        group_role_map: map,
        jit_provisioning: f.jit_provisioning.checked,
        sync_roles_on_login: f.sync_roles_on_login.checked,
        default_role_slugs: f.default_role_slugs.value.split(',').map(s => s.trim()).filter(Boolean),
      };
      // Only sent when actually typed. An empty box means "keep the stored
      // one", never "set the password to the empty string".
      if (f.bind_password.value) payload.bind_password = f.bind_password.value;
      if (f.clear_bind_password && f.clear_bind_password.checked) payload.clear_bind_password = true;
      return payload;
    };

    $('#ldap-form', body).onsubmit = async e => {
      e.preventDefault();
      try { await put('/ldap', { ...readForm(), enabled: on }); ok('Directory settings saved.'); render(); }
      catch (ex) { err(ex.detail); }
    };
    $('#ldap-flip', body).onclick = async () => {
      const r = await modal({
        title: on ? 'Turn directory authentication off' : 'Turn directory authentication on',
        body: on
          ? `<p class="small">Sign-in goes back to local passwords only. Accounts that were created from the
               directory and have no local password <strong>will not be able to sign in</strong> until somebody
               sets one for them.</p>`
          : `<p class="small">The settings on screen are saved and applied. VEYRS will check the local password
               first and fall back to the directory.</p>
             <p class="small muted">If the settings are wrong, sign-in for local accounts is unaffected and the
               platform superuser is never delegated — so this is reversible from the same screen.</p>`,
        actions: [{ label: on ? 'Turn off' : 'Turn on' }],
      });
      if (!r) return;
      try { await put('/ldap', { ...readForm(), enabled: !on }); ok(on ? 'Directory authentication is off.' : 'Directory authentication is on.'); render(); }
      catch (ex) { err(ex.detail); }
    };
    $('#ldap-test', body).onclick = async () => {
      const box = $('#ldap-result', body);
      box.innerHTML = `<p class="small muted mt-3">Testing the <strong>saved</strong> settings…</p>`;
      const r = await modal({
        title: 'Test the saved configuration',
        body: `<p class="small">This tests what is stored, not what is on screen — that is the configuration
                 sign-in will actually use. Save first if you have changed anything.</p>
               <div><label>Look somebody up (optional)</label><input name="sample" placeholder="jsmith">
                 <p class="small muted">Proves the filter finds the right entry. No password needed.</p></div>`,
        actions: [{ label: 'Run test' }],
      });
      if (!r) { box.innerHTML = ''; return; }
      try {
        const res = await post('/ldap/test', { sample_identifier: r.sample || null });
        box.innerHTML = `<div class="card mt-4"><h2>${res.ok ? 'Directory reachable' : 'Test failed'}</h2>` +
          table([
            { label: 'Step', cell: s => esc(s.step) },
            { label: '', cell: s => s.ok ? '<span class="pill st-succeeded">OK</span>' : '<span class="pill st-failed">Failed</span>' },
            { label: 'Detail', cell: s => `<span class="small muted">${esc(s.detail || '')}</span>` },
          ], res.steps || []) + '</div>';
      } catch (ex) { box.innerHTML = `<p class="form-error mt-3">${esc(ex.detail || 'Test failed.')}</p>`; }
    };
  } else if (tab === 'ticketing') {
    /* Which system owns remediation work. A page rather than a toggle in a
       corner, for the same reason Scanning is one: the answer changes what the
       platform IS for everyone who logs in, and an operator who cannot find
       Tickets has to be able to read WHY here instead of filing a bug. */
    const st = await get('/ticketing').catch(e => ({ error: e }));
    if (st.error) { body.innerHTML = `<div class="card"><p class="muted">Could not read the ticketing mode.</p></div>`; return; }
    const ext = st.mode === 'external';
    const conns = can('ticket:read')
      ? await get('/integrations/connectors').catch(() => []) : [];
    body.innerHTML = `
      <div class="card">
        <div class="row row-split">
          <div>
            <h2 class="mt-0">${ext ? 'Remediation work lives in your ITSM' : "Remediation work lives in VEYRS' own queue"}</h2>
            <p class="small muted" style="max-width:66ch">
              ${ext
                ? `The <strong>Tickets</strong> section is gone from this console and
                   <code>POST /tickets</code> is refused. Raising remediation for a finding creates
                   the issue in <strong>${esc(st.connector_name || 'the configured system')}</strong>
                   and VEYRS records the relation — which issue, which finding, which device, raised
                   when, due when — under <a href="#/issues">Issues</a>.`
                : `VEYRS owns the ticket: reference, state machine, comments, approvals, the SLA
                   mirror and the escalation chain. An ITSM connector can still mirror those tickets
                   outward; that is a copy, and VEYRS stays the authority.`}
            </p>
          </div>
          <span class="pill ${ext ? (st.usable ? 'st-ok' : 'st-failed') : 'st-neutral'} nowrap">${
            ext ? (st.usable ? esc(st.connector_system || 'external') : 'broken') : 'internal'}</span>
        </div>
        ${ext && !st.usable ? `<p class="form-error mt-3">External ticketing is selected
          but its connector is missing or disabled. <strong>No new remediation work can be raised in
          either system.</strong> Fix the connector under
          <a href="#/integrations?tab=itsm">Integrations → ITSM</a>, or switch back to the internal queue.</p>` : ''}
        <dl class="kv mt-3">
          <dt>Set explicitly</dt><dd>${st.explicit ? 'Yes' : 'No — this is the shipped default'}</dd>
          <dt>Connector</dt><dd>${ext ? `${esc(st.connector_name || '—')} <span class="small muted">${st.connector_enabled === false ? esc(tr('{system} · disabled', { system: st.connector_system || '' })) : esc(st.connector_system || '')}</span>` : '—'}</dd>
          <dt>Last changed</dt><dd>${fmtDate(st.changed_at) || '—'}</dd>
          <dt>Reason</dt><dd>${esc(st.reason || '—')}</dd>
          <dt>Open internal tickets</dt><dd>${fmtNum(st.open_internal_tickets ?? 0)}${
            ext && st.open_internal_tickets ? ' <span class="small muted">— still open, still closable at <a href="#/tickets">/tickets</a></span>' : ''}</dd>
        </dl>
        ${can('settings:admin') ? `<div class="row mt-4">
          <button class="btn ${ext ? '' : 'btn-primary'}" id="tk-flip">${ext ? 'Move back to the VEYRS queue' : 'Hand ticketing to an external ITSM'}</button>
        </div>` : `<p class="small muted mt-4">Changing this needs <em>settings:admin</em>.</p>`}
      </div>

      <div class="card mt-4">
        <h2>What handing ticketing over does, exactly</h2>
        <p class="small muted">A mode that only hides a menu is not a mode — the API, the automation and
           the workflow engine would carry on filling a queue you believe is closed. This one is enforced
           where work is <strong>created</strong>, and deliberately not where work is
           <strong>finished</strong> or <strong>read</strong>.</p>
        ${table([
          { label: 'Capability', cell: r => esc(r[0]) },
          { label: 'In external mode', cell: r => r[1]
              ? '<span class="pill st-failed">Refused</span>'
              : '<span class="pill st-succeeded">Still works</span>' },
          { label: 'Why', cell: r => `<span class="small muted">${esc(r[2])}</span>` },
        ], [
          ['Create a VEYRS ticket (API or console)', true, 'The internal queue is no longer the authority; creating there would split remediation in two.'],
          ['Raise remediation for a finding', false, 'Redirected: the issue is created in your ITSM and the relation is recorded here.'],
          ['Automatic tickets, workflow actions', false, 'Redirected through the same dispatcher, so automation cannot route around the switch.'],
          ['Transition an existing internal ticket', false, 'The one that matters: flipping the switch must not strand tickets already open and unclosable.'],
          ['Read the Tickets list and its history', false, 'History from before the flip is evidence. Hiding it would destroy an audit trail to tidy a menu.'],
          ['The inbound webhook from your ITSM', false, 'It updates the relation, which is the record external mode keeps.'],
        ])}
        <p class="small muted mt-2">Nothing is migrated, closed or deleted when you flip
           this. Tickets that exist keep existing.</p>
      </div>

      <details class="why mt-4"><summary>Why the setting is not called "Jira"</summary>
        <p class="small muted">The connector layer speaks Jira Cloud, Jira Data Center, ServiceNow and a
          generic webhook. Naming the tenant policy after one vendor is how <code>/rest/api/3</code> got
          hardcoded and Data Center stopped working. The mode names the shape of the decision; the
          connector names who holds the authority — so "where did this ticket go?" is answered by a row
          and not by a guess.</p></details>`;

    const flip = $('#tk-flip', body);
    if (flip) flip.onclick = async () => {
      if (!ext && !conns.length) {
        err('Create an ITSM connector first, under Integrations → ITSM.');
        return;
      }
      const r = await modal({
        title: ext ? 'Move ticketing back to VEYRS' : 'Hand ticketing to an external ITSM',
        body: ext
          ? `<p class="small">New remediation work will open VEYRS tickets again. Issues already raised
               in ${esc(st.connector_name || tr('the external system'))} are <strong>not</strong> closed or
               deleted — their relations stay readable under Issues.</p>
             <div class="field"><label>Reason</label><input name="reason" placeholder="Bringing remediation back in house"></div>`
          : `<p class="small">The <strong>Tickets</strong> section will disappear from this console for
               everyone in this organization, and <code>POST /tickets</code> will be refused. Remediation
               for a finding will be raised in the system you pick here.</p>
             <div class="field"><label>Which system owns the work *</label>
               <select name="connector_id" required>
                 <option value="">Choose an ITSM connector…</option>
                 ${conns.map(c => `<option value="${esc(c.id)}">${esc(c.name)} — ${c.is_enabled === false ? esc(tr('{name} (disabled)', { name: c.system })) : esc(c.system)}</option>`).join('')}
               </select></div>
             <div class="field"><label>Reason</label><input name="reason" placeholder="Engineering works out of Jira"></div>
             ${st.open_internal_tickets ? `<p class="small muted"><strong>${fmtNum(st.open_internal_tickets)}
               internal ticket(s) are open.</strong> They are not closed or migrated: they stay reachable at
               <code>/tickets</code> and can still be transitioned, so nothing in flight is stranded. New work
               goes to the external system.</p>` : ''}
             <p class="small muted">VEYRS still owns the finding, the risk score, the SLA clock and
               verification. A remote closure is evidence that the work was done, never proof the
               finding is fixed.</p>`,
        actions: [{ label: ext ? 'Use the VEYRS queue' : 'Hand it over' }],
      });
      if (!r) return;
      try {
        await put('/ticketing', {
          mode: ext ? 'internal' : 'external',
          connector_id: ext ? null : (r.connector_id || null),
          reason: r.reason || null,
        });
        // Move the in-memory flag before re-rendering, exactly as the scanning
        // switch does: waiting for the next `/auth/me` would leave the operator
        // looking at a menu that still offers the section they just switched
        // off, and the obvious next move -- a reload -- hides the confirmation.
        ticketingMode = ext ? 'internal' : 'external';
        ok(ext ? 'Remediation work is back in the VEYRS queue.' : 'Remediation work now goes to your ITSM.');
        render();
      } catch (e) { err(e.detail); }
    };
  } else if (tab === 'riskregister') {
    /* The switch that decides whether this tenant keeps a risk register at all.
       Rendered as a page rather than a toggle in a corner for the same reason
       the scanning one is: an operator who turns it off is entitled to see, on
       the same screen and before they press the button, exactly what stops
       working and exactly how much is in there. */
    const st = await get('/risk-register').catch(e => ({ error: e }));
    if (st.error) { body.innerHTML = `<div class="card"><p class="muted">Could not read the risk register setting.</p></div>`; return; }
    const on = st.enabled !== false;
    body.innerHTML = `
      <div class="card">
        <div class="row row-split">
          <div>
            <h2 class="mt-0">${on ? 'The risk register is ON' : 'The risk register is OFF'}</h2>
            <p class="small muted measure">
              ${on
                ? `VEYRS keeps a register of risks that are <strong>not tied to an asset</strong> —
                   suppliers, processes, contracts, people — each with a RACI naming who answers for it.
                   It sits beside the CVE-derived risk on your estate; it is not computed from it.`
                : `This organization keeps its enterprise risk somewhere else. The section is out of the
                   menu and every write is refused — <strong>nothing has been deleted</strong>${esc(tr(st.entries === 1
                   ? ', and the {n} entry already recorded stays readable and exportable.'
                   : ', and the {n} entries already recorded stay readable and exportable.', { n: fmtNum(st.entries) }))}`}
            </p>
          </div>
          <span class="pill ${on ? 'st-succeeded' : 'st-neutral'} nowrap">${on ? 'Register kept' : 'Not kept here'}</span>
        </div>
        <dl class="kv mt-3">
          <dt>Set explicitly</dt><dd>${st.explicit ? 'Yes' : 'No — this is the shipped default'}</dd>
          <dt>Last changed</dt><dd>${fmtDate(st.changed_at) || '—'}</dd>
          <dt>Reason</dt><dd>${esc(st.reason || '—')}</dd>
          <dt>Entries recorded</dt><dd>${fmtNum(st.entries)} (${fmtNum(st.open_entries)} open)</dd>
        </dl>
        ${can('settings:admin') ? `<div class="row mt-4">
          <button class="btn ${on ? '' : 'btn-primary'}" id="flip-reg">${on ? 'Turn the risk register off' : 'Turn the risk register back on'}</button>
        </div>` : `<p class="small muted mt-4">Changing this needs <em>settings:admin</em>.</p>`}
      </div>

      <div class="card mt-4">
        <h2>What turning it off does, exactly</h2>
        <p class="small muted">Hiding a menu entry is not a switch. This one is enforced where entries are
           <strong>created and changed</strong>, and deliberately not where they are <strong>read</strong>.</p>
        ${table([
          { label: 'Capability', cell: r => esc(r[0]) },
          { label: 'With the register off', cell: r => r[1]
              ? '<span class="pill st-failed">Refused</span>'
              : '<span class="pill st-succeeded">Still works</span>' },
          { label: 'Why', cell: r => `<span class="small muted">${esc(r[2])}</span>` },
        ], [
          ['Add a risk', true, 'No new entries in a register this organization does not keep.'],
          ['Change a risk', true, 'Including its status, its score and its treatment.'],
          ['Change a RACI', true, 'Assignment is the work this module does.'],
          ['Link a risk to an asset', true, 'Same reason.'],
          ['Remove a risk', true, 'Deliberate: turning the module off must not become a quiet way to erase risk records. Turn it back on and delete them on the record.'],
          ['Read the register', false, 'Entries written before the flip are evidence. Hiding them to tidy a menu destroys the reason somebody wrote them down.'],
          ['Read the summary counts', false, 'So this screen can tell you how much you are about to hide, instead of letting you decide blind.'],
        ])}
      </div>`;
    const flipReg = $('#flip-reg', body);
    if (flipReg) flipReg.onclick = async () => {
      const r = await modal({
        title: on ? 'Turn the risk register off' : 'Turn the risk register back on',
        body: on
          ? `<p class="small">${esc(tr(st.entries === 1
               ? 'The Risk Register section leaves the menu and every write is refused. The {n} entry already recorded is'
               : 'The Risk Register section leaves the menu and every write is refused. The {n} entries already recorded are', { n: fmtNum(st.entries) }))}
               <strong>not deleted</strong> ${esc(tr(st.entries === 1 ? 'and stays readable.' : 'and stay readable.'))}</p>
             <div><label>Reason *</label><input name="reason" required placeholder="Our enterprise risk lives in the GRC tool"></div>`
          : `<p class="small">The section comes back, with everything that was already in it.</p>
             <div><label>Reason</label><input name="reason" placeholder="Bringing enterprise risk into VEYRS"></div>`,
        actions: [{ label: on ? 'Turn off' : 'Turn on' }],
      });
      if (!r) return;
      try {
        await put('/risk-register', { risk_register_enabled: !on, reason: r.reason || null });
        // Move the in-memory flag before re-rendering, exactly as the scanning
        // switch does: waiting for the next `/auth/me` leaves the operator
        // looking at a menu that still offers the section they just removed.
        riskRegisterOn = !on;
        ok(on ? 'The risk register is off and has left the menu. Nothing was deleted.'
              : 'The risk register is back in the menu.');
        render();
      } catch (e) { err(e.detail); }
    };
  } else if (tab === 'sso') {
    await adminSso(body);
  } else if (tab === 'radius') {
    await adminRadius(body);
  } else if (tab === 'software') {
    await adminInstalledSoftware(body);
  } else if (tab === 'network') {
    await adminNetworkAccess(body);
  } else if (tab === 'proxy') {
    await adminOutboundProxy(body);
  } else if (tab === 'truststore') {
    await adminTrustStore(body);
  } else if (tab === 'webcert') {
    await adminWebCertificate(body);
  } else if (tab === 'updates') {
    await adminSoftwareUpdate(body);
  } else if (tab === 'modules') {
    await adminModules(body);
  } else if (tab === 'jobs') {
    await adminJobs(body);
  } else if (tab === 'diagnostics') {
    await adminDiagnostics(body);
  } else if (tab === 'passwords') {
    /* (0.51.0, SI-0020) The two-factor policy is a sign-in rule: it lives
       with the password rules under Access. It used to be only at the foot
       of Organization, where nobody looking for it found it. */
    body.innerHTML = `<div class="card" id="mfa-policy-card"><div class="loading">Loading…</div></div>
      <div class="mt-4" id="pp-body"></div>`;
    await mfaPolicyCard($('#mfa-policy-card'));
    await adminPasswordPolicy($('#pp-body'));
  } else if (tab === 'scanning') {
    /* The switch that decides whether VEYRS probes anything at all.
       Rendered as a page rather than a toggle in a corner because the answer
       changes what the whole platform IS, and an operator arriving at an empty
       scan queue has to be able to tell "nothing is scheduled" from "this
       deployment does not scan". */
    const st = await get('/scanning').catch(e => ({ error: e }));
    if (st.error) { body.innerHTML = `<div class="card"><p class="muted">Could not read the scanning mode.</p></div>`; return; }
    const on = st.active_scanning_enabled !== false;
    body.innerHTML = `
      <div class="card">
        <div class="row row-split">
          <div>
            <h2 class="mt-0">${on ? 'Active scanning is ON' : 'Active scanning is OFF'}</h2>
            <p class="small muted measure">
              ${on
                ? `VEYRS may run scans itself: an enrolled agent claims authorised jobs and runs the
                   scanner on its own host. It also ingests everything you send it.`
                : `VEYRS runs as an <strong>ingest-only vulnerability management platform</strong>.
                   It probes nothing. Findings arrive from your own scanner — uploads, scanner
                   connectors, agent results — and VEYRS does the triage, ownership, SLA, ticketing
                   and traceability on top of them.`}
            </p>
          </div>
          <span class="pill ${on ? 'st-succeeded' : 'st-neutral'} nowrap">${on ? 'Scanning' : 'Ingest only'}</span>
        </div>
        <dl class="kv mt-3">
          <dt>Set explicitly</dt><dd>${st.explicit ? 'Yes' : 'No — this is the shipped default'}</dd>
          <dt>Last changed</dt><dd>${fmtDate(st.changed_at) || '—'}</dd>
          <dt>Reason</dt><dd>${esc(st.reason || '—')}</dd>
          <dt>Jobs queued</dt><dd>${fmtNum(st.queued_jobs ?? 0)}</dd>
        </dl>
        ${can('settings:admin') ? `<div class="row mt-4">
          <button class="btn ${on ? '' : 'btn-primary'}" id="flip">${on ? 'Turn active scanning off' : 'Turn active scanning back on'}</button>
        </div>` : `<p class="small muted mt-4">Changing this needs <em>settings:admin</em>.</p>`}
      </div>

      <div class="card mt-4">
        <h2>What turning it off does, exactly</h2>
        <p class="small muted">A control that only hides a button is not a control. This one is enforced
           where work is <strong>created</strong> and where it is <strong>handed out</strong> — and
           deliberately not where work is <strong>finished</strong>.</p>
        ${table([
          { label: 'Capability', cell: r => esc(r[0]) },
          { label: 'With scanning off', cell: r => r[1]
              ? '<span class="pill st-failed">Refused</span>'
              : '<span class="pill st-succeeded">Still works</span>' },
          { label: 'Why', cell: r => `<span class="small muted">${esc(r[2])}</span>` },
        ], [
          ['Queue a scan job', true, 'No new scan is scheduled.'],
          ['An agent claims a job', true, 'The one that matters: work queued before the switch was thrown must not drain into the estate afterwards.'],
          ['Enrol a new agent', true, 'A runner cannot be added to a platform that does not run scans.'],
          ['Agent heartbeat', false, 'A live agent is told to stand down instead of polling a door that now refuses it.'],
          ['Submit a scan result', false, 'A scan already in flight has already touched the estate; refusing its output would discard it and wedge the job in "running" forever.'],
          ['Report host inventory', false, 'Reporting what is installed is not scanning, and it is what the correlation engine reads.'],
          ['Import a file or pull a connector', false, 'Ingestion is the entire point of this mode.'],
        ])}
      </div>`;
    const flip = $('#flip', body);
    if (flip) flip.onclick = async () => {
      const r = await modal({
        title: on ? 'Turn active scanning off' : 'Turn active scanning back on',
        body: on
          ? `<p class="small">VEYRS will stop running scans of its own. It keeps ingesting, triaging and
               tracking everything your scanners report.</p>
             <div><label>Reason *</label><input name="reason" required placeholder="We run Nessus; VEYRS manages the findings"></div>
             <div><label><input type="checkbox" name="cancel" checked> Cancel the ${fmtNum(st.queued_jobs ?? 0)} job(s) already queued</label></div>
             <p class="small muted">A job that can never be claimed is not queued, it is stuck — and a queue
               depth counting work nobody will run is a number this console would report wrongly.
               Jobs already <em>running</em> are left alone so they can deliver their output.</p>`
          : `<p class="small">VEYRS will be able to queue and run scans again through its enrolled agents.</p>
             <div><label>Reason</label><input name="reason" placeholder="Bringing the internal runner back"></div>`,
        actions: [{ label: on ? 'Turn off' : 'Turn on' }],
      });
      if (!r) return;
      try {
        await put('/scanning', {
          active_scanning_enabled: !on,
          reason: r.reason || null,
          cancel_queued_jobs: on ? r.cancel !== false : false,
        });
        // Move the in-memory flag before re-rendering. Waiting for the next
        // `/auth/me` would leave the operator looking at a menu that still
        // offers the page they just switched off -- and the obvious next move,
        // a reload, is the one thing that hides the confirmation too.
        activeScanning = !on;
        ok(on
          ? 'Active scanning is off. VEYRS is now ingest-only, and the scanner screens have left the menu.'
          : 'Active scanning is back on, and the scanner is back in the menu.');
        render();
      } catch (e) { err(e.detail); }
    };
  } else if (tab === 'secrets') {
    await secretStorageTab(body);
  } else {
    const o = await get('/organization');
    body.innerHTML = `<div class="card" style="max-width:600px"><h2>Details</h2>
      <form id="org"><label>Name</label><input name="name" value="${esc(o.name || '')}">
      <label class="mt-3">Default locale</label>
      <select name="default_locale">${['en', 'es', 'de', 'fr', 'it'].map(l => `<option value="${l}" ${o.default_locale === l ? 'selected' : ''}>${l.toUpperCase()}</option>`).join('')}</select>
      <button class="btn btn-primary btn-block" type="submit">Save</button></form>
      <dl class="kv mt-5"><dt>Organization ID</dt><dd class="mono">${esc(o.id)}</dd>
      <dt>Created</dt><dd>${fmtDate(o.created_at)}</dd></dl></div>
      <div class="card mt-4" style="max-width:600px"><h2>Sign-in identifier (slug)</h2>
        <p class="small muted">What people type in the <strong>Organization</strong> field when they sign in. It is also
          part of the Sentinel blocklist URL a firewall fetches, of SOAR inbound webhook URLs and of the single
          sign-on start URL.</p>
        <form id="org-slug"><label>Slug</label>
          <input name="slug" value="${esc(o.slug || '')}" required minlength="2" maxlength="80" pattern="[a-z0-9][a-z0-9-]*"
            spellcheck="false" autocapitalize="none"${can('settings:admin') ? '' : ' disabled'}>
          <p class="small muted mt-0">Lower-case letters, digits and hyphens.</p>
          ${can('settings:admin') ? '<button class="btn" type="submit">Change slug</button>' : '<p class="small muted">Changing it needs <em>settings:admin</em>.</p>'}</form>
        ${(o.previous_slugs || []).length ? `<p class="small mt-3">Previous slugs that still work:
          ${o.previous_slugs.map(s => `<span class="pill st-neutral mono">${esc(s)}</span>`).join(' ')}</p>` : ''}</div>
      <p class="small muted mt-4">Two-factor sign-in for everyone or for one person:
        <a href="#/admin?tab=passwords">Password policy</a> and <a href="#/admin?tab=users">Users</a> → Edit.</p>`;
    $('#org').onsubmit = async e => {
      e.preventDefault();
      try { await patch('/organization', { name: e.target.name.value, default_locale: e.target.default_locale.value }); ok('Saved.'); } catch (ex) { err(ex.detail); }
    };
    /* (0.52.0) The old slug stays valid (services/org_slug.py), so the change
       locks nobody out and breaks no firewall feed; the dialog says so. */
    const slugForm = $('#org-slug');
    if (slugForm && can('settings:admin')) slugForm.onsubmit = async e => {
      e.preventDefault();
      const next = e.target.slug.value.trim().toLowerCase();
      if (next === o.slug) { ok('That is already the slug.'); return; }
      const go = await modal({
        title: 'Change the organization slug',
        body: `<p class="small">From now on people sign in with <span class="mono">${esc(next)}</span>.
            <span class="mono">${esc(o.slug)}</span> keeps working as well: at sign-in, and in the Sentinel
            blocklist, SOAR webhook and single sign-on URLs already handed out.</p>
          <p class="small muted">New links show the new slug. Nothing else changes: users, data and settings stay as they are.</p>`,
        actions: [{ label: 'Change slug', run: () => put('/organization/slug', { slug: next }) }],
      });
      if (!go) return;
      // This browser remembers the slug for the sign-in form: keep it current.
      if (localStorage.getItem('veyrs.org')) localStorage.setItem('veyrs.org', next);
      ok('Slug changed.'); render();
    };
  }
});

/* ── Global search ──────────────────────────────────────────────────── */


/* ── Forgotten password (0.44.0) ────────────────────────────────────────
   Two steps on the sign-in screen: ask for a code (always the same answer,
   whether or not the account exists), then the code and a new password. Only
   accounts whose password VEYRS keeps can do this; a directory or SSO account
   resets in its own system. */
function showResetForm(show) {
  $('#login-form').hidden = show;
  $('#reset-form').hidden = !show;
  if (show) {
    $('#r-org').value = $('#l-org').value || store.org || '';
    $('#r-id').value = $('#l-email').value || '';
    $('#r-step2').hidden = true;
    $('#r-msg').textContent = '';
    $('#r-id').focus();
  }
}

/* ══ Wiring ════════════════════════════════════════════════════════════ */

/* Top-level element wiring goes through on(): a single missing element would
   otherwise throw here, abort the module BEFORE boot() runs, and leave both
   #login and #shell hidden -- a blank white page with nothing on screen to
   say why. tests/test_phase31_console_wiring.py keeps the ids honest. */
const on = (sel, ev, fn) => { const el = $(sel); if (el) el.addEventListener(ev, fn); };

on('#forgot-btn', 'click', () => showResetForm(true));
on('#r-back', 'click', () => showResetForm(false));
on('#r-send', 'click', async () => {
  const identifier = $('#r-id').value.trim();
  if (!identifier) { $('#r-id').focus(); return; }
  try {
    const r = await post('/auth/password/forgot', { organization: $('#r-org').value.trim() || null, identifier });
    $('#r-msg').textContent = r.detail;
    $('#r-step2').hidden = false;
    $('#r-code').focus();
  } catch (ex) { $('#r-msg').textContent = ex.detail; }
});
on('#reset-form', 'submit', async e => {
  e.preventDefault();
  const pw = $('#r-new').value;
  if (pw !== $('#r-again').value) { $('#r-msg').textContent = 'The two new passwords differ.'; return; }
  try {
    await post('/auth/password/reset', { organization: $('#r-org').value.trim() || null,
      identifier: $('#r-id').value.trim(), code: $('#r-code').value.trim(), new_password: pw });
    showResetForm(false);
    $('#l-pass').value = '';
    ok('Password changed. Sign in with the new one.');
  } catch (ex) { $('#r-msg').textContent = ex.detail; }
});

on('#login-form', 'submit', async e => {
  e.preventDefault();
  const errBox = $('#login-error');
  errBox.hidden = true;
  const org = $('#l-org').value.trim();
  /* `identifier` accepts a username OR an email address. `organization` is the
     field the API has always declared -- the console sent `organization_slug`,
     pydantic dropped the extra key, and the Organization box on this form had
     never done anything. The backend now accepts both spellings so older
     clients keep working; this one sends the declared name. */
  const payload = { identifier: $('#l-email').value.trim(), password: $('#l-pass').value, organization: org };
  const mfa = $('#l-mfa').value.trim();
  if (mfa) payload.mfa_code = mfa;
  // The answer to a RADIUS Access-Challenge carries the id VEYRS handed out.
  if (mfa && window.__radiusChallenge) payload.radius_challenge = window.__radiusChallenge;
  try {
    const tok = await api('/auth/login', { method: 'POST', body: JSON.stringify(payload) });
    store.save(tok, org);
    if (tok.mfa_enrollment_required) { enrolmentScreen(); return; }
    if (tok.password_change_required) { passwordChangeScreen(tok.password_change_reason); return; }
    const me = await get('/auth/me');
    await enterApp(me);
  } catch (ex) {
    /* The API answers a password that needs a second factor with
       {error: 'mfa_required', method, sent_to}; api() hands that over as JSON
       text. For e-mail and Telegram the code has ALREADY been sent. */
    let info = null;
    try { info = JSON.parse(ex.detail).detail; } catch { /* a plain message */ }
    let msg = ex.detail || 'Sign-in failed.';
    window.__radiusChallenge = null;   // single use: a new round needs a new challenge
    if (info && info.error === 'mfa_required') {
      $('#l-mfa-wrap').hidden = false; $('#l-mfa').focus();
      const to = info.sent_to ? ` to ${info.sent_to}` : '';
      if (info.method === 'radius') window.__radiusChallenge = info.radius_challenge;
      $('#l-mfa-label').textContent = info.method === 'radius' ? (info.message || 'Code')
        : info.method === 'totp' ? 'Code from your authenticator app'
        : info.method === 'telegram' ? 'Code from Telegram' : 'Code from your e-mail';
      $('#l-mfa').value = '';
      msg = info.method === 'radius' ? (info.message || 'Your authentication server asks for a code.')
        : info.method === 'totp' ? 'Enter the 6-digit code from your authenticator app.'
        : info.throttled ? `A code was sent moments ago${to}: use it, or try again in ${info.retry_after || 30} s for a new one.`
        : `We sent a code${to}. It expires in a few minutes.`;
    } else if (info && info.error === 'mfa_delivery_failed') {
      msg = 'Your sign-in code could not be sent: ' + (info.message || 'delivery failed') + '. Use a recovery code, or ask an administrator.';
      $('#l-mfa-wrap').hidden = false;
    }
    errBox.textContent = msg;
    errBox.hidden = false;
  }
});

on('#logout-btn', 'click', async () => {
  try { await post('/auth/logout', { refresh_token: store.rt }); } catch { /* local logout regardless */ }
  logout();
});

/* The top-bar search and the palette are one tool (0.45.0, UX#11): typing
   or pasting into the bar, clicking it, or Enter, opens the palette with the
   text carried over, and its first row is "All results for …" (the Search
   page). Tabbing onto the bar opens nothing by itself. The form submit stays
   as the fallback that lands on #/search. */
on('#search-form', 'submit', e => {
  e.preventDefault();
  const q = $('#q').value.trim();
  $('#q').value = '';
  paletteOpen(q);
});
on('#q', 'input', () => {
  const q = $('#q').value;
  $('#q').value = '';
  paletteOpen(q);
});
on('#q', 'click', () => { if (!palette.el) paletteOpen($('#q').value); });
on('#q', 'keydown', e => {
  if (e.key === 'ArrowDown') { e.preventDefault(); paletteOpen($('#q').value); }
});

on('#notif-btn', 'click', () => { location.hash = '#/notifications'; });

/* ── Sidebar per width (0.45.0, a11y#1, a11y#18) ──────────────────────
   < 768 px    a modal drawer: hidden and out of the tab order until opened,
               a scrim behind it, the page inert, Escape or the scrim closes
               it, focus goes in on open and back to Menu on close.
   768–1199    a 60 px icon rail by default; "Expand" lays the full sidebar
               OVER the page (it does not reflow it) until Escape, a click
               outside or a navigation.
   ≥ 1200      the full sidebar, or the rail if the operator chose it (kept
               per browser, as before). */
const mqDrawer = window.matchMedia('(max-width: 767px)');
const mqTablet = window.matchMedia('(min-width: 768px) and (max-width: 1199px)');
let railPeek = false;

function setDrawer(open, { focus = true } = {}) {
  const sb = $('#sidebar'), shell = $('#shell'), btn = $('#menu-btn');
  if (!sb || !shell) return;
  open = !!open && mqDrawer.matches;
  const was = sb.classList.contains('open');
  sb.classList.toggle('open', open);
  shell.classList.toggle('nav-open', open);
  if (btn) btn.setAttribute('aria-expanded', String(open));
  const main = $('.main', shell);
  if (main) main.inert = open;
  const skip = $('#skip-link');
  if (skip) skip.inert = open;
  if (open && !was && focus) {
    const t = sb.querySelector('#nav a[aria-current], #nav-pinned a[aria-current], #nav a.active')
      || sb.querySelector('#drawer-close');
    if (t) t.focus();
  } else if (!open && was && focus && btn) btn.focus();
}

function railPref() {
  try { return localStorage.getItem(NAV_LS.rail) === '1'; } catch { return false; }
}
/* The icon rail is a layout state on the shell, not on the sidebar, because
   the grid column it collapses is defined there. Not used below 768 px: the
   sidebar is an off-canvas drawer at that width. */
function applyRail() {
  const shell = $('#shell');
  if (!shell) return;
  const tablet = mqTablet.matches;
  if (!tablet) railPeek = false;
  const rail = tablet ? !railPeek : railPref();
  shell.classList.toggle('rail', rail);
  shell.classList.toggle('peek', tablet && railPeek);
  const b = $('#rail-btn');
  if (b) {
    // The button carries a drawn panel icon (0.38.0); its state is the title.
    b.title = rail ? 'Expand sidebar' : 'Collapse sidebar';
    b.setAttribute('aria-label', b.title);
    b.setAttribute('aria-expanded', String(!rail));
  }
  requestAnimationFrame(navOverflow);
}
function setRailPeek(on, { focus = true } = {}) {
  if (!!on === railPeek) return;
  railPeek = !!on && mqTablet.matches;
  applyRail();
  if (!railPeek && focus) { const b = $('#rail-btn'); if (b) b.focus(); }
}
applyRail();
on('#rail-btn', 'click', () => {
  if (mqTablet.matches) { setRailPeek(!railPeek, { focus: false }); return; }
  const rail = !$('#shell').classList.contains('rail');
  try { localStorage.setItem(NAV_LS.rail, rail ? '1' : '0'); } catch { /* private mode */ }
  applyRail();
});
on('#menu-btn', 'click', () => setDrawer(!$('#sidebar').classList.contains('open')));
on('#drawer-close', 'click', () => setDrawer(false));
const onWidth = () => { if (!mqDrawer.matches) setDrawer(false, { focus: false }); applyRail(); };
[mqDrawer, mqTablet].forEach(mq => (mq.addEventListener ? mq.addEventListener('change', onWidth) : mq.addListener(onWidth)));
document.addEventListener('click', e => {
  const shell = $('#shell');
  if (!shell || !e.target.closest) return;
  const inSidebar = e.target.closest('#sidebar');
  if (shell.classList.contains('nav-open') && !inSidebar && !e.target.closest('#menu-btn')) setDrawer(false);
  if (railPeek && !inSidebar) setRailPeek(false, { focus: false });
});
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape' || e.defaultPrevented || overlayOpen()) return;
  if ($('#sidebar') && $('#sidebar').classList.contains('open')) { e.preventDefault(); setDrawer(false); }
  else if (railPeek) { e.preventDefault(); setRailPeek(false); }
});
let resizeTimer = null;
window.addEventListener('resize', () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => { navOverflow(); $$('.tabs').forEach(tabsOverflow); }, 120);
});

/* One delegated listener for both collapse levels. Both re-render the nav,
   so the control that was clicked gets its focus back afterwards: a keyboard
   user must not be dropped to <body> for opening a group. */
const navClick = e => {
  const toggle = e.target.closest('.nav-toggle[data-item]');
  if (toggle) {
    e.preventDefault();
    e.stopPropagation();
    const k = toggle.dataset.item;
    if (NAV.some(g => g.items.some(i => i.path === k && i.open))) return;   // always expanded
    const cur = navPick.item === undefined ? navCtx.name : navPick.item;
    navPick.item = cur === k ? '' : k;            // accordion: one item open at most
    renderNav(navCtx.name, navCtx.params);
    const again = $(`#sidebar .nav-toggle[data-item="${CSS.escape(k)}"]`);
    if (again) again.focus();
    return;
  }
  const group = e.target.closest('.nav-group[data-group]');
  if (group) {
    const k = group.dataset.group;
    const cur = navPick.group === undefined ? navGroupOf(navCtx.name) : navPick.group;
    navPick.group = cur === k ? '' : k;           // accordion: one group open at most
    renderNav(navCtx.name, navCtx.params);
    const again = $(`#sidebar .nav-group[data-group="${CSS.escape(k)}"]`);
    if (again) again.focus();
  }
};
on('#nav', 'click', navClick);
on('#nav-pinned', 'click', navClick);
on('#nav', 'scroll', navOverflow);

/* ── Account menu (0.48.0; keyboard contract from the 0.45 theme menu) ──
   Top-right corner (owner request). A menu button: My account, the console
   style, light / dark / system, the language, Documentation and Sign out.
   Enter, Space or Arrow keys open it on the first checked item; arrows, Home
   and End move across every item; Enter or Space picks (a radio keeps the
   menu open so the change can be seen, a link or Sign out closes it); Escape
   closes and returns focus to the button; Tab or a click outside closes. */
function renderLangMenu() {
  const box = $('#acct-lang');
  if (!box) return;
  box.innerHTML = LANGUAGES.map(([c, n]) => `<button type="button" role="menuitemradio" class="theme-item"
      data-lang-set="${esc(c)}" aria-checked="${c === I18N.lang}" tabindex="-1" lang="${esc(c)}"><span class="lang-code" aria-hidden="true">${esc(c.toUpperCase())}</span><span class="theme-item-label">${esc(n)}</span><span class="theme-check" aria-hidden="true"></span></button>`).join('');
}
/* 0.49.0 (owner request): Style, Appearance and Language are submenus.
   The account menu lists one row per choice with its current value; the row
   opens its own menu beside it (to the left: the account menu sits at the
   right edge), or below it on a phone. Top level: arrows, Home and End move
   across the rows; Enter, Space or ArrowRight on a submenu row opens it on
   the checked choice. In a submenu: arrows, Home and End move inside it,
   Enter or Space picks (the submenu stays open so the change can be seen),
   ArrowLeft or Escape returns to its row; Tab or a click outside closes all. */
function acctItems() { return $$('#acct-menu [role="menuitem"]'); }
function acctFlyItems(fly) { return [...fly.querySelectorAll('[role="menuitemradio"]')]; }
function acctSub(btn, open, { focus = true } = {}) {
  const fly = btn && $('#' + btn.getAttribute('aria-controls'));
  if (!fly) return;
  if (open) $$('#acct-menu .acct-sub-btn').forEach(b => { if (b !== btn) acctSub(b, false); });
  fly.hidden = !open;
  btn.setAttribute('aria-expanded', String(!!open));
  btn.parentElement.classList.toggle('open', !!open);
  if (!open || !focus) return;
  const items = acctFlyItems(fly);
  const target = items.find(b => b.getAttribute('aria-checked') === 'true') || items[0];
  if (target) target.focus();
}
const acctSubsClose = () => $$('#acct-menu .acct-sub-btn').forEach(b => acctSub(b, false));
function acctMenu(open, { focus = 'first' } = {}) {
  const m = $('#acct-menu'), btn = $('#acct-btn');
  if (!m || !btn) return;
  if (open && !$('#acct-lang [data-lang-set]')) renderLangMenu();
  acctSubsClose();
  m.hidden = !open;
  btn.setAttribute('aria-expanded', String(!!open));
  if (!open) return;
  syncThemeControls();
  const items = acctItems();
  const target = focus === 'last' ? items[items.length - 1] : items[0];
  if (target) target.focus();
}
on('#acct-btn', 'click', () => acctMenu($('#acct-menu').hidden, { focus: 'first' }));
on('#acct-btn', 'keydown', e => {
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); acctMenu(true, { focus: e.key === 'ArrowUp' ? 'last' : 'first' }); }
});
on('#acct-menu', 'click', e => {
  const sub = e.target.closest('.acct-sub-btn');
  if (sub) { acctSub(sub, sub.getAttribute('aria-expanded') !== 'true'); return; }
  const t = e.target.closest('[data-theme-set], [data-style-set], [data-lang-set]');
  if (!t) {
    if (e.target.closest('[role="menuitem"]')) acctMenu(false);   // a link or Sign out
    return;
  }
  if (t.dataset.themeSet) setThemePref(t.dataset.themeSet);
  else if (t.dataset.styleSet) setStylePref(t.dataset.styleSet);
  else if (t.dataset.langSet && t.dataset.langSet !== I18N.lang) { setLanguage(t.dataset.langSet); return; }
  t.focus();
});
/* A mouse resting on a submenu row opens it (without taking focus); resting
   on any other row closes the open one. Touch screens open on tap only. */
on('#acct-menu', 'mouseover', e => {
  if (!window.matchMedia || !matchMedia('(hover: hover)').matches) return;
  const row = e.target.closest('#acct-menu [role="menuitem"]');
  if (!row) return;
  if (row.classList.contains('acct-sub-btn')) { if (row.getAttribute('aria-expanded') !== 'true') acctSub(row, true, { focus: false }); }
  else acctSubsClose();
});
on('#acct-menu', 'keydown', e => {
  if (e.key === 'Tab') { acctMenu(false); return; }
  const fly = document.activeElement && document.activeElement.closest('.acct-flyout');
  if (fly) {
    const btn = $(`#acct-menu [aria-controls="${fly.id}"]`);
    if (e.key === 'Escape' || e.key === 'ArrowLeft') { e.preventDefault(); e.stopPropagation(); acctSub(btn, false); btn.focus(); return; }
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); document.activeElement.click(); return; }
    const items = acctFlyItems(fly);
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
    e.preventDefault();
    let i = items.indexOf(document.activeElement);
    i = e.key === 'Home' ? 0 : e.key === 'End' ? items.length - 1
      : (i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length;
    items[i].focus();
    return;
  }
  const items = acctItems();
  let i = items.indexOf(document.activeElement);
  if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); acctMenu(false); $('#acct-btn').focus(); return; }
  const cur = document.activeElement;
  if (cur && cur.classList.contains('acct-sub-btn') && ['ArrowRight', 'Enter', ' '].includes(e.key)) {
    e.preventDefault(); acctSub(cur, true); return;
  }
  if ((e.key === 'Enter' || e.key === ' ') && cur && cur.matches('button')) {
    e.preventDefault(); cur.click(); return;
  }
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
  e.preventDefault();
  acctSubsClose();
  i = e.key === 'Home' ? 0 : e.key === 'End' ? items.length - 1
    : (i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length;
  items[i].focus();
});
document.addEventListener('click', e => {
  const m = $('#acct-menu');
  if (m && !m.hidden && e.target.closest && !e.target.closest('#acct-menu, #acct-btn')) acctMenu(false);
});

document.addEventListener('click', async e => {
  const b = e.target.closest('[data-read]');
  if (!b) return;
  try { await post(`/notifications/${b.dataset.read}/read`, {}); refreshNotifications(); render(); } catch { /* ignore */ }
});

/* Delegated actions. Inline on* attributes are deliberately absent so the
   console runs under a Content-Security-Policy without 'unsafe-inline'. */
const ACTIONS = {
  reload: () => location.reload(),
  retry: () => render(),
  palette: () => paletteOpen(),
  newAsset: () => window.newAsset(),
  assetColumns: () => assetColumnsDialog(),
  newTicket: () => window.newTicket(),
  uploadDoc: () => window.uploadDoc(),
  newArticle: () => window.newArticle(),
};
document.addEventListener('click', e => {
  const b = e.target.closest('[data-act]');
  if (b && ACTIONS[b.dataset.act]) { e.preventDefault(); ACTIONS[b.dataset.act](); }
});

window.addEventListener('hashchange', render);

/* ══════════════════════════════════════════════════════════════════════
   v0.22.0 — the disposition half of the product
   ──────────────────────────────────────────────────────────────────────
   Measured in production before any of this was written: 408 findings, of
   which 149 had never been touched and exactly ONE had reached `remediated`;
   5 tickets; 0 risk acceptances; 74 notifications generated and nothing that
   ever left the console; one of two users had not signed in for thirteen days.

   The ingestion half of VEYRS works. What did not exist was anywhere to make
   a decision, any way to keep the query you make it from, and any reason to
   come back tomorrow. Three additions, in that order:

     · saved views   the filter set survives the session
     · ⌘K + digest   reach the operator instead of waiting for them

   ══════════════════════════════════════════════════════════════════════ */

/* ══ "Not configured" vs "no results" ══════════════════════════════════
   Every list in this console rendered the same "Nothing here yet" whether the
   module had never been set up or the operator's filter simply matched
   nothing. Those are opposite situations: one needs a setup step, the other
   needs the Clear button. Conflating them is why a fresh deployment reads as a
   working one with an empty estate — and why an over-filtered list reads as a
   broken integration. `listView` now picks between them on whether any filter
   is applied, which is the only signal that distinguishes them. */
function notConfigured({ title, hint = '', steps = [] }) {
  return `<div class="not-configured">
    <strong>${esc(title)}</strong>
    ${hint ? `<p>${hint}</p>` : ''}
    ${steps.length ? `<ol class="nc-steps">${steps.map(s =>
      `<li>${s.href ? `<a href="${esc(s.href)}">${esc(s.label)}</a>` : `<strong>${esc(s.label)}</strong>`}
        ${s.note ? `<span class="muted"> — ${esc(s.note)}</span>` : ''}</li>`).join('')}</ol>` : ''}
  </div>`;
}

/* ══ Saved views ═══════════════════════════════════════════════════════
   A view names a query. It never answers one -- applying it goes back through
   `/findings`, which is permission- and team-scope aware -- so a shared,
   estate-wide view opened by a restricted operator shows their slice rather
   than 403ing or leaking somebody else's estate. */

const savedViews = { items: null };

async function loadViews({ force = false, seed = false } = {}) {
  if (savedViews.items && !force) return savedViews.items;
  try {
    const r = await get('/saved-views' + qs({ seed: seed ? 'true' : '' }));
    savedViews.items = r.items || [];
  } catch { savedViews.items = []; }     // never let a bookmark break a queue
  return savedViews.items;
}

/* Two filter sets are the same view when they ask the same question, so the
   comparison is over sorted key/value pairs and not over the URL text: the
   same query with its parameters in a different order must light the same
   chip, or the operator is told they left a view they are still inside. */
function sameFilters(a, b) {
  const norm = o => Object.entries(o || {})
    .filter(([, v]) => v !== '' && v !== null && v !== undefined)
    .map(([k, v]) => k + '=' + v).sort().join('&');
  return norm(a) === norm(b);
}

function viewChips(entity, active) {
  const rows = (savedViews.items || []).filter(v => v.entity === entity && v.is_pinned);
  if (!rows.length) return '';
  return `<div class="view-chips" role="group" aria-label="Saved views">
    ${rows.map(v => `<button type="button" class="chip${sameFilters(v.filters, active) ? ' chip-on' : ''}"
        data-view="${esc(v.id)}" title="${esc(v.description || Object.entries(v.filters).map(([k, x]) => k + '=' + x).join(' · '))}">
      ${esc(v.name)}${v.is_shared ? '<span class="chip-tag" title="Shared with the organization">shared</span>' : ''}
    </button>`).join('')}
  </div>`;
}

async function saveViewDialog(entity, filters, { existing = null } = {}) {
  if (!Object.keys(filters || {}).length && !existing) {
    err('Pick some filters first — an empty view is the unfiltered list.');
    return null;
  }
  const summary = Object.entries(filters || {}).map(([k, v]) =>
    `<span class="chip chip-static">${esc(extraLabel(k, v))}</span>`).join(' ') || '<em>no filters</em>';
  let row = null;
  const form = await modal({
    title: existing ? 'Rename this view' : 'Save this view',
    body: `
      <p class="muted small">This view will re-run <strong>${esc(entity)}</strong> with ${summary}.
      It stores the question, not the answer: what you see when you open it is
      whatever your permissions and team scope allow at that moment.</p>
      <label>Name *<input name="name" required maxlength="120" value="${esc(existing ? existing.name : '')}" placeholder="Critical, internet-facing"></label>
      <label>Note (optional)<input name="description" maxlength="400" value="${esc(existing ? (existing.description || '') : '')}"></label>
      <label class="check"><input type="checkbox" name="is_shared" ${existing && existing.is_shared ? 'checked' : ''}>
        Share with everyone in this organization</label>
      <p class="small muted">Shared means <em>visible</em>. Only you can rename or delete it.</p>`,
    actions: [{ label: existing ? 'Rename' : 'Save view', run: async f => {
      if (!String(f.name || '').trim()) throw new Error('Give the view a name.');
      const body = { name: f.name.trim(), description: f.description || null,
                     is_shared: !!f.is_shared };
      row = existing
        ? await patch('/saved-views/' + existing.id, body)
        : await post('/saved-views', Object.assign({ entity, filters }, body));
    } }],
  });
  if (!form) return null;
  savedViews.items = null;
  await loadViews({ force: true }).catch(() => {});
  ok(existing ? 'View renamed.' : 'View saved.');
  return row;
}

async function deleteViewDialog(view) {
  const confirmed = await modal({
    title: 'Delete this view?',
    body: `<p>${esc(tr(view.is_shared
      ? '“{name}” will be removed for everyone it was shared with. The findings it selects are untouched.'
      : '“{name}” will be removed. The findings it selects are untouched.', { name: view.name }))}</p>`,
    actions: [{ label: 'Delete', cls: 'btn-danger' }],
  });
  if (!confirmed) return false;
  try {
    await del('/saved-views/' + view.id);
    savedViews.items = null;
    await loadViews({ force: true });
    ok('View deleted.');
    return true;
  } catch (e) { err(e.detail || 'Could not delete the view.'); return false; }
}

/* ══ Command palette (⌘K / Ctrl-K) ═════════════════════════════════════
   Twenty-eight screens behind seven collapsed nav groups is a product you have
   to learn before you can use it. The palette is the second answer to that,
   after the nav split in v0.21.0: type what you want, not where it lives.

   It searches the same permission-aware endpoint the Search page uses, so it
   cannot surface a row the caller may not read. */

const palette = { el: null, items: [], sel: 0, seq: 0, timer: null, term: null };

function paletteCommands() {
  const out = [];
  NAV.forEach(group => (group.items || []).forEach(item => {
    if (item.perm && !can(item.perm)) return;
    // The palette is the second door into every screen. Filtering the nav and
    // not this would leave a hidden page one Ctrl-K away, which is worse than
    // not hiding it: the menu would be lying rather than merely tidy.
    if (item.scan && !activeScanning) return;
    if (item.reg && !riskRegisterOn) return;
    if (item.hidden !== true) {
      out.push({ kind: group.group, label: item.label, href: '#/' + item.path });
    }
    (item.children || []).forEach(child => out.push({
      kind: group.group, label: item.label + ' › ' + child.label, href: navChildHref(child),
    }));
  }));
  // Saved views of every list that keeps them (0.45.0): assets and tickets
  // were missing because only findings were read here.
  (savedViews.items || []).filter(v => v.entity && routes[v.entity]).forEach(v => out.push({
    kind: 'Saved view', label: v.name, sub: titleCase(v.entity),
    href: '#/' + v.entity + qs(Object.assign({ limit: 50 }, v.filters)),
  }));
  // The same setter as the sidebar menu and the Account page.
  THEME_PREFS.forEach(t => out.push({
    kind: 'Action', label: 'Theme: ' + THEME_LABEL[t], sub: t === themeChoice ? 'Current' : '',
    run: () => setThemePref(t),
  }));
  STYLES.forEach(st => out.push({
    kind: 'Action', label: 'Style: ' + STYLE_LABEL[st], sub: st === styleChoice ? 'Current' : '',
    run: () => setStylePref(st),
  }));
  out.push({ kind: 'Action', label: 'Sign out', run: () => logout() });
  return out;
}

/* Search hits come back grouped by entity type, not as a flat page:
   `{query, results: {cve: [...], asset: [...]}, total}`. Flattening is what
   turns them into rows -- reading `.items` off that envelope yields an empty
   list for a search that matched, which is what the Search page did until now. */
function flattenSearch(payload) {
  const results = (payload && payload.results) || {};
  const href = {
    cve: r => '#/intel/cve/' + encodeURIComponent(r.id),
    vulnerability: r => '#/vulnerabilities/' + r.id,
    finding: r => '#/findings/' + r.id,
    asset: r => '#/assets/' + r.id,
    ticket: r => '#/tickets/' + r.id,
    document: r => '#/documents/' + r.id,
    knowledge: r => '#/knowledge/' + r.id,
    product: () => null,
    news: () => null,
  };
  const label = {
    cve: r => r.id, vulnerability: r => r.cve_id || r.title, finding: r => r.title,
    asset: r => r.name, ticket: r => (r.reference ? r.reference + ' — ' : '') + (r.title || ''),
    document: r => r.filename, knowledge: r => r.title || r.slug, product: r => r.name,
    news: r => r.title,
  };
  const sub = {
    cve: r => [r.kev ? 'KEV' : '', r.score != null ? 'CVSS ' + r.score : '',
               (r.title || '').slice(0, 80)].filter(Boolean).join(' · '),
    vulnerability: r => [r.risk_level, r.risk_score != null ? 'risk ' + fmtScore(r.risk_score) : ''].filter(Boolean).join(' · '),
    finding: r => [titleCase(r.state), r.risk_score != null ? 'risk ' + fmtScore(r.risk_score) : '',
                   r.sla_breached ? 'SLA breached' : ''].filter(Boolean).join(' · '),
    asset: r => [r.type, r.criticality, r.exposure].filter(Boolean).map(titleCase).join(' · '),
    ticket: r => titleCase(r.state || ''),
    document: r => [r.class, (r.snippet || '').slice(0, 80)].filter(Boolean).join(' · '),
    knowledge: r => (r.summary || '').slice(0, 80),
    product: r => r.type || '',
    news: r => r.source || '',
  };
  const out = [];
  Object.entries(results).forEach(([type, rows]) => (rows || []).forEach(r => {
    const to = (href[type] || (() => null))(r);
    out.push({
      kind: titleCase(type), label: String((label[type] || (x => x.id))(r) || '').slice(0, 120),
      sub: (sub[type] || (() => ''))(r), href: to,
      // A product or a news item has no console page of its own. Sending it to
      // the Search results page is honest; a dead `#` teaches people the
      // palette is decorative.
      fallback: '#/search?q=' + encodeURIComponent(payload.query || ''),
    });
  }));
  return out;
}

function paletteClose({ restore = true } = {}) {
  if (!palette.el) return;
  clearTimeout(palette.timer); palette.timer = null;
  palette.el.remove(); palette.el = null;
  // Focus goes back where it came from (the top-bar search included: focus
  // alone never opens the palette, only typing, a click or Enter do).
  const back = palette.back; palette.back = null;
  if (restore && back && back.isConnected) back.focus();
}

function paletteRender() {
  if (!palette.el) return;      // a delayed search can land after the palette closed
  const list = $('#pal-list', palette.el);
  if (!list) return;
  if (!palette.items.length) {
    list.innerHTML = '<li class="pal-none">Nothing matched. Try a CVE id, a hostname or a ticket reference.</li>';
    return;
  }
  list.innerHTML = palette.items.map((it, i) => `
    <li class="pal-row${i === palette.sel ? ' on' : ''}" id="pal-opt-${i}" data-i="${i}" role="option" aria-selected="${i === palette.sel}">
      <span class="pal-kind">${esc(it.kind)}</span>
      <span class="pal-label">${esc(it.label)}</span>
      ${it.sub ? `<span class="pal-sub" title="${esc(it.sub)}">${esc(it.sub)}</span>` : ''}
    </li>`).join('');
  const on = list.querySelector('.on');
  const input = $('#pal-input', palette.el);
  if (input) { if (on) input.setAttribute('aria-activedescendant', on.id); else input.removeAttribute('aria-activedescendant'); }
  if (on) on.scrollIntoView({ block: 'nearest' });
}

function paletteRun(i) {
  const it = palette.items[i];
  if (!it) return;
  paletteClose({ restore: !!it.run });
  if (it.run) return it.run();
  const to = it.href || it.fallback;
  if (!to) return;
  // Navigating to the hash you are already on fires no `hashchange`, so the
  // palette would close over an unchanged screen and look broken.
  if (location.hash === to) render(); else location.hash = to;
}

async function paletteSearch(term) {
  palette.term = term;
  const commands = paletteCommands().filter(c =>
    c.label.toLowerCase().includes(term.toLowerCase()) ||
    c.kind.toLowerCase().includes(term.toLowerCase()));
  if (!term) { palette.items = commands.slice(0, 12); palette.sel = 0; paletteRender(); return; }
  /* First row (0.45.0, UX#11): the full Search page for this text, so the
     palette is a superset of the top-bar search it replaced. */
  const all = { kind: 'Search', label: `All results for “${term}”`, href: '#/search?q=' + encodeURIComponent(term) };
  palette.items = [all].concat(commands.slice(0, 6));
  palette.sel = 0;
  paletteRender();
  const seq = ++palette.seq;
  let hits = [];
  try { hits = flattenSearch(await get('/search' + qs({ q: term, limit_per_type: 5 }))); }
  catch { hits = []; }
  // A slower earlier keystroke must not overwrite a faster later one.
  if (seq !== palette.seq || !palette.el) return;
  palette.items = [all].concat(commands.slice(0, 6), hits.slice(0, 24));
  palette.sel = Math.min(palette.sel, palette.items.length - 1);
  paletteRender();
}

/* ⌘ on Apple keyboards, Ctrl everywhere else: one label for the top bar,
   the Search page and anything else that names the shortcut. */
const MOD_KEY = /Mac|iPhone|iPad|iPod/.test((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent) ? '⌘' : 'Ctrl';
(() => { const k = $('#q-kbd'); if (k) k.textContent = MOD_KEY === '⌘' ? '⌘K' : 'Ctrl K'; })();

function paletteOpen(initial = '') {
  if (palette.el) {
    const inp = $('#pal-input', palette.el);
    if (initial) { inp.value += initial; inp.dispatchEvent(new Event('input')); }
    inp.focus();
    return;
  }
  palette.back = document.activeElement;
  const el = document.createElement('div');
  el.className = 'pal-backdrop';
  el.innerHTML = `
    <div class="pal" role="dialog" aria-modal="true" aria-label="Command palette">
      <input id="pal-input" placeholder="Jump to a screen, or search a CVE, asset, finding or ticket…"
             autocomplete="off" spellcheck="false" role="combobox" aria-expanded="true" aria-controls="pal-list">
      <ul id="pal-list" class="pal-list" role="listbox"></ul>
      <footer class="pal-foot"><kbd>↑</kbd><kbd>↓</kbd> move · <kbd>↵</kbd> open · <kbd>esc</kbd> close</footer>
    </div>`;
  document.body.appendChild(el);
  palette.el = el;
  const input = $('#pal-input', el);
  input.addEventListener('input', () => {
    clearTimeout(palette.timer);
    palette.timer = setTimeout(() => paletteSearch(input.value.trim()), 160);
  });
  el.addEventListener('click', e => {
    if (e.target === el) return paletteClose();
    const row = e.target.closest('[data-i]');
    if (row) paletteRun(Number(row.dataset.i));
  });
  input.addEventListener('keydown', e => {
    if (e.key === 'Escape') { e.preventDefault(); return paletteClose(); }
    if (e.key === 'ArrowDown') { e.preventDefault(); palette.sel = Math.min(palette.items.length - 1, palette.sel + 1); return paletteRender(); }
    if (e.key === 'ArrowUp') { e.preventDefault(); palette.sel = Math.max(0, palette.sel - 1); return paletteRender(); }
    if (e.key === 'Enter') {
      e.preventDefault();
      // Typed faster than the 160 ms debounce: the rows on screen belong to
      // an older term. Rebuild them for the text in the box first (the sync
      // part of paletteSearch puts "All results for …" at row 0).
      const term = input.value.trim();
      if (term !== palette.term) { clearTimeout(palette.timer); palette.timer = null; paletteSearch(term); }
      return paletteRun(palette.sel);
    }
  });
  input.value = initial || '';
  paletteSearch(input.value.trim());
  input.focus();
  input.setSelectionRange(input.value.length, input.value.length);
}

document.addEventListener('keydown', e => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    // Only inside the app: on the login screen there is nothing to jump to and
    // no token to search with.
    if ($('#shell') && $('#shell').hidden) return;
    // Not over an open dialog: Esc would then close both and the typed input
    // in the dialog would be lost.
    if ($('#modal-root') && $('#modal-root').children.length) return;
    e.preventDefault();
    paletteOpen();
  }
});

/* ══ Search page ═══════════════════════════════════════════════════════
   Re-registered over the v0.21.0 version, which read `.items` off an envelope
   that has never carried one. Every search rendered "No matches", including
   the ones that matched. */
route('search', async (view, _p, params) => {
  const q = params.get('q') || '';
  view.innerHTML = `<div class="page-head"><div><h1>Search</h1>
    <p>Permission-aware across CVEs, vulnerabilities, findings, assets, products, tickets,
    documents and articles. A result you are not entitled to is never returned — not hidden,
    not returned.</p></div>
    <div class="page-actions"><button class="btn btn-sm" id="open-pal">Open the palette (${MOD_KEY === '⌘' ? '⌘K' : 'Ctrl K'})</button></div></div>
    <div id="s-body"><div class="loading">Searching…</div></div>`;
  const palBtn = $('#open-pal', view);
  if (palBtn) palBtn.onclick = () => paletteOpen();
  if (!q) {
    $('#s-body').innerHTML = `<div class="empty"><strong>Type a query in the bar above</strong>
      A CVE id, a hostname, a ticket reference or any word in a finding title.</div>`;
    return;
  }
  const [lex, sem] = await Promise.all([
    get('/search' + qs({ q, limit_per_type: 10 })).catch(e => ({ results: {}, error: e.detail })),
    get('/search/semantic' + qs({ q, limit: 10 })).catch(() => ({ results: {} })),
  ]);
  const rows = flattenSearch(lex);
  const semRows = flattenSearch(sem).filter(r => !rows.some(x => x.href && x.href === r.href));
  const cols = [
    { label: 'Type', cell: r => `<span class="pill st-neutral">${esc(r.kind)}</span>` },
    { label: 'Match', cell: r => r.href ? `<a href="${esc(r.href)}">${esc(r.label)}</a>` : esc(r.label) },
    { label: 'Context', cell: r => esc(r.sub || '') },
  ];
  const denied = (lex.denied_types || []);
  $('#s-body').innerHTML = `
    <div class="card"><h2>Results for “${esc(q)}”</h2>
      ${lex.error ? `<p class="form-error">${esc(lex.error)}</p>` : ''}
      ${table(cols, rows, { emptyTitle: 'No matches',
                            emptyHint: 'Lexical search is exact-ish on purpose: a CVE id has to find that CVE.' })}
      ${denied.length ? `<p class="small muted">Not searched, because your role cannot read them:
        ${denied.map(d => esc(titleCase(d))).join(', ')}.</p>` : ''}</div>
    ${semRows.length ? `<div class="card mt-4">
      <h2>Semantically related${sem.mode === 'lexical' ? ' <span class="pill st-neutral">lexical fallback</span>' : ''}</h2>
      ${sem.note ? `<p class="small muted">${esc(sem.note)}</p>` : ''}
      ${table(cols, semRows)}</div>` : ''}`;
});

/* ══ Notifications, preferences and the daily digest ═══════════════════
   The list this replaces read `created_at`, `kind`, `message` and `title`.
   `GET /notifications` returns `at`, `event`, `subject` and `body`, and has
   since it was written — so every row rendered with three blank columns, and
   its "Mark read" button was never wired to anything. Same defect family as
   the Integrations page in v0.19.0: a surface that renders perfectly, is
   wrong, and never changes a status code. */

const NOTIF_TABS = ['inbox', 'preferences', 'digest'];

route('notifications', async (view, _p, params) => {
  const tab = NOTIF_TABS.includes(params.get('tab')) ? params.get('tab') : 'inbox';
  view.innerHTML = `
    <div class="page-head"><div><h1>Notifications</h1>
      <p>What VEYRS told you, what it is allowed to tell you, and what it sends without being asked.</p></div></div>
    <div class="tabs">
      ${NOTIF_TABS.map(t => `<button data-t="${t}" class="${t === tab ? 'active' : ''}">${esc(titleCase(t))}</button>`).join('')}
    </div><div id="n-body"><div class="loading">Loading…</div></div>`;
  view.querySelector('.tabs').onclick = e => {
    if (e.target.dataset.t) location.hash = '#/notifications?tab=' + e.target.dataset.t;
  };
  const body = $('#n-body', view);
  if (tab === 'inbox') return notifInbox(body, params);
  if (tab === 'preferences') return notifPreferences(body);
  return notifDigest(body);
});

/* A notification body is plain text written for e-mail: ISO timestamps and
   bare API paths. Read here, they become the console's dates and links. */
const NOTIF_LINK = { findings: 'Finding', tickets: 'Ticket', assets: 'Asset', vulnerabilities: 'Vulnerability', risks: 'Risk' };
function notifText(text) {
  return esc(String(text || '').slice(0, 400))
    .replace(/\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?/g, m => fmtDate(m))
    .replace(/(^|[\s(])#?\/(findings|tickets|assets|vulnerabilities|risks)\/([0-9a-f-]{36})\b/g,
      (_m, pre, kind, id) => `${pre}<a href="#/${kind}/${id}">${NOTIF_LINK[kind]} ${id.slice(0, 8)}</a>`);
}

async function notifInbox(body, params = new URLSearchParams()) {
  /* (0.45.0) Paged, with an unread-only view, instead of the newest 50 of
     8,973 with no way to the rest. */
  const size = 50;
  const offset = Math.max(0, Number(params.get('offset') || 0));
  const unread = params.get('unread') === 'true';
  const mk = o => '#/notifications' + qs(Object.assign(Object.fromEntries(params), o));
  const data = await get('/notifications' + qs({ page: Math.floor(offset / size) + 1, size, unread_only: unread ? 'true' : '' }));
  const d = pageOf(data);
  if (d.total > 0 && offset >= d.total) { location.replace(mk({ offset: lastOffset(d.total, size) || '' })); return; }
  const rows = data.items || [];
  const unreadHere = rows.filter(r => !r.read_at).length;
  body.innerHTML = `
    <div class="card">
      <div class="row-between"><h2>Inbox</h2>
        <span class="mono small">${fmtNum(data.unread || 0)} unread of ${fmtNum(data.total || 0)}</span></div>
      <div class="row mb-2">
        <div class="seg seg-sm" role="group" aria-label="Show">
          <a class="btn-seg${unread ? '' : ' active'}" href="${esc(mk({ unread: '', offset: '' }))}"${unread ? '' : ' aria-current="true"'}>All</a>
          <a class="btn-seg${unread ? ' active' : ''}" href="${esc(mk({ unread: 'true', offset: '' }))}"${unread ? ' aria-current="true"' : ''}>Unread</a></div>
        <span class="spacer"></span>
        ${unreadHere ? `<button class="btn btn-sm" id="read-page">${esc(tr(unreadHere === 1 ? 'Mark this one as read' : 'Mark all {n} on this page as read', { n: fmtNum(unreadHere) }))}</button>` : ''}
      </div>
      ${table([
        // The message leads: it is what the row is for, and on a phone the
        // first column is the one that stays readable.
        { label: 'Message', cell: r => `<div class="notif-msg"><strong>${esc(r.subject)}</strong>${r.body
            ? `<div class="small muted pre-wrap">${notifText(r.body)}</div>` : ''}</div>` },
        { label: 'When', cell: r => fmtDate(r.at) },
        { label: 'Event', cell: r => `<span class="pill st-neutral mono">${esc(r.event)}</span>` },
        { label: 'Links', cell: r => [
            r.finding_id ? `<a href="#/findings/${esc(r.finding_id)}">Finding</a>` : '',
            r.ticket_id ? `<a href="#/tickets/${esc(r.ticket_id)}">Ticket</a>` : '',
          ].filter(Boolean).join(' · ') || '—' },
        { label: '', cell: r => r.read_at
            ? `<span class="small muted">read ${fmtShortDate(r.read_at)}</span>`
            : `<button class="btn btn-sm" data-read="${esc(r.id)}">Mark read</button>` },
      ], rows, unread ? { emptyTitle: 'Nothing unread', emptyHint: 'Everything in the inbox has been read.', caption: 'Notifications' }
               : { emptyTitle: 'Nothing yet', caption: 'Notifications',
                   emptyHint: 'In-app messages appear here when a finding is raised, an SLA is at risk, or a ticket moves.' })}
      ${pager({ total: d.total, offset: d.offset, limit: d.limit || size, mk, noun: 'notifications' })}
    </div>`;
  /* No bulk endpoint exists (api/v1/tickets.py has only the per-id POST), and
     the API contract is not changed for this: the visible page is marked one
     call at a time, which is exactly what "on this page" promises. */
  const all = $('#read-page', body);
  if (all) all.onclick = async () => {
    const ids = $$('[data-read]', body).map(b => b.dataset.read);
    all.disabled = true; all.setAttribute('aria-busy', 'true');
    let done = 0, failed = 0;
    for (const id of ids) {
      try { await post(`/notifications/${id}/read`, {}); done++; }
      catch { failed++; }
    }
    if (failed) err(`${failed} could not be marked read.`);
    if (done) ok(`${fmtNum(done)} marked as read.`);
    refreshNotifications();
    render();
  };
  body.onclick = async e => {
    const b = e.target.closest('[data-read]');
    if (!b) return;
    try { await post(`/notifications/${b.dataset.read}/read`, {}); b.replaceWith(document.createTextNode('read')); refreshNotifications(); }
    catch (ex) { err(ex.detail || 'Could not mark it read.'); }
  };
}

async function notifPreferences(body) {
  const data = await get('/notifications/preferences');
  body.innerHTML = `
    ${explainer('notif-prefs', {
      title: 'What you can and cannot switch off',
      what: 'Per-event delivery, per channel, for you alone. Nobody else’s inbox is affected.',
      who: 'Every user, for themselves.',
      effect: 'Turning a channel off stops that message reaching you from the moment you save it. Messages already queued are still delivered — the queue is a record of what VEYRS decided to tell you, not a draft folder.',
      warn: 'SLA breaches and escalations ignore this screen entirely. A product whose alerts can be silently switched off is worse than one with no alerts.',
    })}
    <div class="card"><h2>My delivery preferences</h2>
      ${table([
        { label: 'Event', cell: r => `<span class="mono">${esc(r.event)}</span>` },
        { label: 'In-app', cell: r => `<label class="check"><input type="checkbox" data-pref="${esc(r.event)}"
            data-ch="in_app" ${r.in_app ? 'checked' : ''}></label>` },
        { label: 'Email', cell: r => `<label class="check"><input type="checkbox" data-pref="${esc(r.event)}"
            data-ch="email" ${r.email ? 'checked' : ''}></label>` },
        { label: '', cell: r => r.explicit ? '<span class="small muted">changed</span>' : '<span class="small muted">default</span>' },
      ], data.events || [], { emptyTitle: 'No events' })}
    </div>
    <div class="card mt-4"><h2>Always delivered</h2>
      <p class="muted small">These ignore preferences by design.</p>
      <p>${(data.unmutable || []).map(e2 => `<span class="pill st-neutral mono">${esc(e2)}</span>`).join(' ')}</p>
    </div>`;
  body.onchange = async e => {
    const box = e.target.closest('[data-pref]');
    if (!box) return;
    const event = box.dataset.pref;
    const row = box.closest('tr');
    const wanted = {
      event,
      in_app: $(`[data-pref="${event}"][data-ch="in_app"]`, row).checked,
      email: $(`[data-pref="${event}"][data-ch="email"]`, row).checked,
    };
    try { await put('/notifications/preferences', wanted); ok('Saved.'); }
    catch (ex) { err(ex.detail || 'Could not save.'); box.checked = !box.checked; }
  };
}

async function notifDigest(body) {
  const admin = can('notification:admin');
  const [policy, preview] = await Promise.all([
    get('/notifications/digest').catch(() => null),
    post('/notifications/digest/preview', {}).catch(() => null),
  ]);
  const c = (preview && preview.counts) || {};
  body.innerHTML = `
    ${explainer('digest', {
      title: 'The daily digest',
      what: 'One message a day per person: what arrived, what is late, what is being exploited, and what nobody has looked at — each recipient’s own slice of it.',
      who: 'An administrator turns it on for the organization; each user can mute it for themselves under Preferences.',
      effect: 'From the next scheduled hour, every user whose role can read findings starts receiving it on the channels you pick. Somebody with nothing to report is skipped rather than sent an empty message — that is what keeps the one that matters from being deleted unread.',
      warn: 'Email needs SMTP configured on the API host. With no transport the messages queue, stay visible in-app, and retry — they are not lost, but they do not arrive either.',
    })}
    ${preview ? `<h2 class="section-h">What yours would say right now</h2>
      <div class="grid cols-4">
        <div class="card stat"><span class="label">New (${esc(preview.min_severity)}+)</span><span class="value">${fmtNum(c.new_findings)}</span><span class="hint">in the last ${preview.window_hours} h</span></div>
        <div class="card stat ${tone('crit', c.sla_breached)}"><span class="label">Past deadline</span><span class="value">${fmtNum(c.sla_breached)}</span></div>
        <div class="card stat ${tone('warn', c.kev_open)}"><span class="label">Known exploited, open</span><span class="value">${fmtNum(c.kev_open)}</span></div>
        <div class="card stat"><span class="label">Never triaged</span><span class="value">${fmtNum(c.untriaged)}</span><span class="hint">${fmtNum(c.open_tickets)} open tickets</span></div>
      </div>
      <div class="card mt-4">
      ${preview.scope && preview.scope.restricted ? `<p class="small muted">These are your teams only — the digest is built under each recipient’s own scope, never once for the estate and fanned out.</p>` : ''}
      <details><summary>The message itself</summary><pre class="pre-wrap">${esc(preview.body || '')}</pre></details>
      ${preview.empty ? `<p class="small muted">Nothing to report: a digest in this state is <strong>not sent</strong>.</p>` : ''}
    </div>` : ''}
    ${policy ? `<div class="card mt-4">
      <div class="row-between"><h2>Organization policy</h2>
        <span class="pill ${policy.enabled ? 'st-succeeded' : 'st-neutral'}">${policy.enabled ? 'Enabled' : 'Disabled'}</span></div>
      <form id="dig-form" class="form-grid" ${admin ? '' : 'inert'}>
        <label class="check"><input type="checkbox" name="enabled" ${policy.enabled ? 'checked' : ''}> Send the daily digest</label>
        <label>Hour (UTC)<input type="number" name="hour" min="0" max="23" value="${esc(policy.hour)}"></label>
        <label>Look back (hours)<input type="number" name="window_hours" min="1" max="168" value="${esc(policy.window_hours)}"></label>
        <label>Minimum severity<select name="min_severity">
          ${['critical', 'high', 'medium', 'low'].map(s => `<option value="${s}" ${policy.min_severity === s ? 'selected' : ''}>${titleCase(s)}</option>`).join('')}
        </select></label>
        <label class="check"><input type="checkbox" name="ch_in_app" ${(policy.channels || []).includes('in_app') ? 'checked' : ''}> In-app</label>
        <label class="check"><input type="checkbox" name="ch_email" ${(policy.channels || []).includes('email') ? 'checked' : ''}> Email</label>
        ${admin ? `<div class="form-actions">
          <button class="btn btn-primary" type="submit">Save policy</button>
          <button class="btn" type="button" id="dig-dry">Preview the send</button>
          <button class="btn" type="button" id="dig-now">Send it now</button>
        </div>` : '<p class="small muted">Read-only: changing this needs notification:admin.</p>'}
      </form>
      <p class="small muted">Recipients: <strong>${fmtNum(policy.recipients)}</strong> — every active user whose role
      grants <code>finding:read</code>. Membership of a team does not add anybody: membership says whose queue
      something is, grants say what may be read.</p>
      ${policy.last_run_at ? `<p class="small muted">Last run ${fmtDate(policy.last_run_at)} · ${fmtNum(policy.last_recipients)} recipient(s).</p>` : ''}
    </div>` : '<div class="card"><p class="muted">Your role cannot read the digest policy.</p></div>'}`;

  const form = $('#dig-form', body);
  if (form && admin) {
    const read = () => {
      const o = {};
      $$('[name]', form).forEach(i => { o[i.name] = i.type === 'checkbox' ? i.checked : i.value; });
      const channels = [];
      if (o.ch_in_app) channels.push('in_app');
      if (o.ch_email) channels.push('email');
      return { enabled: o.enabled, hour: Number(o.hour), window_hours: Number(o.window_hours),
               min_severity: o.min_severity, channels };
    };
    form.onsubmit = async e => {
      e.preventDefault();
      try { await put('/notifications/digest', read()); ok('Digest policy saved.'); render(); }
      catch (ex) { err(ex.detail || 'Could not save the policy.'); }
    };
    const dry = $('#dig-dry', body);
    if (dry) dry.onclick = async () => {
      try {
        const r = await post('/notifications/digest/send' + qs({ dry_run: 'true' }), {});
        await modal({
          title: 'Nobody was sent anything',
          body: `<p>${fmtNum(r.recipients)} eligible recipient(s); ${fmtNum(r.skipped_empty)} had nothing to report and would be skipped.</p>
            ${table([{ label: 'Recipient', cell: x => esc(x.user) },
                     { label: 'Would send', cell: x => x.empty ? '<span class="muted">skipped — nothing to say</span>' : 'yes' },
                     { label: 'New', num: true, cell: x => fmtNum((x.counts || {}).new_findings) },
                     { label: 'Late', num: true, cell: x => fmtNum((x.counts || {}).sla_breached) }],
                    r.detail || [])}`,
          wide: true, actions: [],
        });
      } catch (ex) { err(ex.detail || 'Preview failed.'); }
    };
    const now = $('#dig-now', body);
    if (now) now.onclick = async () => {
      const go = await modal({
        title: 'Send the digest now?',
        body: `<p>This queues and delivers a message to every eligible recipient immediately,
          <strong>including the ones with nothing to report</strong> — an operator asking for it now
          is asking to see it. Per-user mutes are still honoured.</p>`,
        actions: [{ label: 'Send now', cls: 'btn-danger' }],
      });
      if (!go) return;
      try {
        const r = await post('/notifications/digest/send' + qs({ dry_run: 'false' }), {});
        ok(`Queued ${r.queued} message(s); dispatch ${JSON.stringify(r.dispatch || {})}`);
        refreshNotifications();
      } catch (ex) { err(ex.detail || 'Send failed.'); }
    };
  }
}

/* ══════════════════════════════════════════════════════════════════════
   0.46 — the platform layer: optional modules, languages, themes
   ──────────────────────────────────────────────────────────────────────
   Four things live here, and other module authors code against them
   (docs/functional/modules.md, docs/functional/i18n.md):

     · window.VEYRS        the public API a module script uses
     · the module loader   GET /system/modules after sign-in, then the
                           enabled modules' /modules/<asset>?v=<version>
     · i18n                VEYRS.t(source, vars) and a post-render pass that
                           translates what app.js renders, by exact source
     · themes              Light / Dark / System, resolved to data-theme

   ══════════════════════════════════════════════════════════════════════ */

/* ══ i18n core (pure) ══════════════════════════════════════════════════
   No DOM in this block: tests/js/console_i18n.mjs evaluates it in node.
   Catalogs map the ENGLISH source text (whitespace-normalised) to its
   translation. A key with {name} placeholders is a pattern: "{n} findings"
   matches "12 findings" and keeps the 12. Placeholders whose name says
   "number" only match digits, so "{n} findings" never eats "Critical". */
const I18N_NUMERIC = new Set(['n', 'count', 'total', 'num', 'days', 'hours', 'minutes',
  'seconds', 'size', 'limit', 'pct', 'percent', 'score', 'rows', 'items']);
const I18N_PH = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
function i18nNorm(s) { return String(s).replace(/\s+/g, ' ').trim(); }
function i18nFill(text, vars) {
  return !vars ? text : text.replace(I18N_PH, (m, k) =>
    Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m);
}
function i18nPattern(source, translation) {
  const names = [];
  let re = '^', last = 0, lit = '';
  source.replace(I18N_PH, (m, name, at) => {
    const chunk = source.slice(last, at);
    if (chunk.trim().length > lit.length) lit = chunk.trim();
    re += chunk.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    re += I18N_NUMERIC.has(name) ? '([-+]?\\d[\\d.,\'\\u00a0\\u202f]*%?)' : '(.+?)';
    names.push(name);
    last = at + m.length;
    return m;
  });
  const tail = source.slice(last);
  if (tail.trim().length > lit.length) lit = tail.trim();
  if (!/[A-Za-z]/.test(lit)) return null;          // nothing literal to anchor on
  re += tail.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$';
  return { re: new RegExp(re), names, lit, out: translation, weight: source.length - names.length * 3 };
}
/* `catalog` = {source: translation}; untranslated (empty) entries are skipped,
   so the English source shows through string by string. */
function i18nCompile(catalog) {
  const exact = new Map(), patterns = [];
  for (const [src, dst] of Object.entries(catalog || {})) {
    if (typeof dst !== 'string' || !dst) continue;
    const key = i18nNorm(src);
    exact.set(key, dst);                            // VEYRS.t() looks templates up by source
    if (key.search(I18N_PH) >= 0) {
      const p = i18nPattern(key, dst);
      if (p) patterns.push(p);
    }
  }
  patterns.sort((a, b) => b.weight - a.weight);    // the most specific first
  return { exact, patterns };
}
function i18nLookup(compiled, text) {
  const key = i18nNorm(text);
  if (!key) return null;
  const hit = compiled.exact.get(key);
  if (hit !== undefined) return hit;
  if (key.length > 400) return null;
  for (const p of compiled.patterns) {
    if (!key.includes(p.lit)) continue;
    const m = p.re.exec(key);
    if (!m) continue;
    const vals = {};
    p.names.forEach((n, i) => { vals[n] = m[i + 1]; });
    return i18nFill(p.out, vals);
  }
  return null;
}
/* ══ end i18n core ══ */

/* Themes: ONE implementation, the 0.45 theme manager (themePref /
   setThemePref / syncThemeControls above, theme-boot.js before the first
   paint). The module API's VEYRS.setTheme is that setter. */

/* ── Languages ──────────────────────────────────────────────────────── */
const LANG_LS = 'veyrs.lang';
let LANGUAGES = [['en', 'English'], ['de', 'Deutsch'], ['es', 'Español'], ['fr', 'Français'],
  ['it', 'Italiano']];
const I18N = { lang: 'en', compiled: { exact: new Map(), patterns: [] }, raw: {}, parts: new Set(),
  observer: null, done: new WeakSet(), attrs: new WeakMap() };
/* The asset version before sign-in is app.js's own ?v= (index.html bumps it
   with every release); after sign-in, the API's version (/system/modules). */
const APP_V = ((document.currentScript && document.currentScript.src) || '').split('v=')[1] || '0';
const moduleState = { loaded: false, version: APP_V, enabled: new Set(), names: {}, modules: [],
  assets: new Set(), registered: {} };

function tr(source, vars) {
  const s = String(source ?? '');
  if (I18N.lang === 'en') return i18nFill(s, vars);
  const hit = I18N.compiled.exact.get(i18nNorm(s));
  return i18nFill(hit !== undefined ? hit : s, vars);
}
function storedLang() {
  let v = null;
  try { v = localStorage.getItem(LANG_LS); } catch { /* private mode */ }
  return LANGUAGES.some(([c]) => c === v) ? v : 'en';
}
async function loadCatalog(lang, part, version) {
  if (lang === 'en' || I18N.parts.has(lang + '/' + part)) return;
  I18N.parts.add(lang + '/' + part);
  if (!/^[a-z0-9_]+$/.test(part)) return;
  try {
    const r = await fetch(`/i18n/${lang}/${part}.json?v=${encodeURIComponent(version)}`);
    if (!r.ok) return;                          // no catalog yet: English, string by string
    const data = await r.json();
    if (data && typeof data === 'object') Object.assign(I18N.raw, data);
    I18N.compiled = i18nCompile(I18N.raw);
  } catch { /* a broken catalog must never break the console */ }
}

/* Never translated: code, identifiers, anything an operator typed, and every
   container that renders API data (data-no-i18n: table cells of names and
   titles, record headings, the account and organization names). */
const I18N_SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'CODE', 'PRE', 'TEXTAREA', 'KBD', 'SAMP']);
const I18N_ATTRS = ['title', 'placeholder', 'aria-label', 'alt'];
const i18nSkipEl = el => I18N_SKIP_TAGS.has(el.tagName) || el.hasAttribute('data-no-i18n')
  || (el.classList && el.classList.contains('mono')) || el.isContentEditable;
function i18nText(node) {
  if (I18N.done.has(node)) return;
  const raw = node.nodeValue;
  if (!raw || !/[A-Za-z]/.test(raw)) return;
  const out = i18nLookup(I18N.compiled, raw);
  if (out === null) return;
  const lead = raw.match(/^\s*/)[0], trail = raw.match(/\s*$/)[0];
  I18N.done.add(node);
  node.nodeValue = lead + out + trail;
}
function i18nAttr(el, name) {
  const v = el.getAttribute(name);
  if (!v || !/[A-Za-z]/.test(v)) return;
  const seen = I18N.attrs.get(el);
  if (seen && seen[name] === v) return;            // our own write, coming back
  const out = i18nLookup(I18N.compiled, v);
  if (out === null || out === v) return;
  I18N.attrs.set(el, Object.assign(seen || {}, { [name]: out }));
  el.setAttribute(name, out);
}
function i18nTranslate(root) {
  if (I18N.lang === 'en' || !root) return;
  const parent = root.nodeType === 1 ? root : root.parentElement;
  if (parent && parent.closest && parent.closest('[data-no-i18n],code,pre,textarea,.mono')) return;
  if (root.nodeType === 3) { i18nText(root); return; }
  if (root.nodeType !== 1 && root.nodeType !== 11) return;
  const visitEl = el => {
    I18N_ATTRS.forEach(a => { if (el.hasAttribute(a)) i18nAttr(el, a); });
    if (el.tagName === 'INPUT' && /^(button|submit|reset)$/i.test(el.type) && el.value) {
      const out = i18nLookup(I18N.compiled, el.value);
      if (out !== null) el.value = out;
    }
  };
  if (root.nodeType === 1) visitEl(root);
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
    acceptNode: n => (n.nodeType === 1 && i18nSkipEl(n)) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT,
  });
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (n.nodeType === 3) i18nText(n); else visitEl(n);
  }
}
/* The post-render pass. One observer for the whole document covers every
   render(), modal, toast, nav repaint and module page, including content a
   page fills in later. It only exists while the language is not English. */
function i18nObserve() {
  if (I18N.observer || I18N.lang === 'en' || typeof MutationObserver === 'undefined') return;
  I18N.observer = new MutationObserver(records => {
    for (const r of records) {
      if (r.type === 'childList') r.addedNodes.forEach(n => i18nTranslate(n));
      else if (r.type === 'attributes' && r.target.nodeType === 1 && !i18nSkipEl(r.target)) i18nAttr(r.target, r.attributeName);
    }
  });
  I18N.observer.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: I18N_ATTRS });
}
async function i18nActivate(lang, parts, version) {
  I18N.lang = lang;
  document.documentElement.lang = lang;
  for (const part of parts) await loadCatalog(lang, part, version);
  if (lang === 'en') return;
  i18nTranslate(document.body);
  i18nObserve();
}
/* Before sign-in: the language this browser last used, so the sign-in page
   is already in it. */
async function i18nBoot() {
  const lang = storedLang();
  await i18nActivate(lang, ['core'], APP_V);
  syncThemeControls();                             // the theme button's label, translated
}
/* Changing language reloads the console: text already on screen cannot be
   un-translated in place, and a reload is what guarantees every string comes
   from the same catalog. */
async function setLanguage(lang) {
  try { localStorage.setItem(LANG_LS, lang); } catch { /* private mode */ }
  if (store.at) { try { await put('/auth/me/locale', { locale: lang }); } catch { /* kept locally */ } }
  location.reload();
}

/* ══ Module loader ═════════════════════════════════════════════════════
   After sign-in and BEFORE the first render: the enabled modules, their
   console assets (one at a time, in the order the API lists them, so a
   module may rely on the one it depends on), the language catalogs for the
   core and each enabled module. An API without /system/modules (older
   node mid-update) leaves every built-in section shown, as before. */
const moduleOn = key => !moduleState.loaded || moduleState.enabled.has(key);
const ASSET_RE = /^[A-Za-z0-9_-]+(\/[A-Za-z0-9_.-]+)*\.(js|css)$/;
function loadAsset(asset, version) {
  return new Promise(resolve => {
    if (!ASSET_RE.test(asset) || asset.includes('..') || moduleState.assets.has(asset)) { resolve(false); return; }
    moduleState.assets.add(asset);
    const url = `/modules/${asset}?v=${encodeURIComponent(version)}`;
    let el;
    if (asset.endsWith('.css')) {
      el = document.createElement('link');
      el.rel = 'stylesheet';
      el.href = url;
    } else {
      el = document.createElement('script');
      el.src = url;
      el.async = false;
    }
    el.onload = () => resolve(true);
    el.onerror = () => { console.warn('VEYRS: module asset failed to load', asset); resolve(false); };
    (asset.endsWith('.css') ? document.head : document.body).appendChild(el);
  });
}
async function loadPlatform(me) {
  let info = null;
  try { info = await get('/system/modules'); } catch { info = null; }
  if (info && Array.isArray(info.enabled)) {
    moduleState.loaded = true;
    moduleState.version = String(info.version || APP_V);
    moduleState.enabled = new Set(info.enabled);
    moduleState.modules = info.modules || [];
    [...(info.modules || []), ...(info.disabled || [])].forEach(m => { moduleState.names[m.key] = m.name; });
    if (Array.isArray(info.languages) && info.languages.length) {
      LANGUAGES = info.languages.map(l => [l.code, l.name]);
    }
  }
  // The account's stored language wins (it is also what its e-mails use).
  const server = (info && info.locale) || (me && me.locale) || null;
  const want = LANGUAGES.some(([c]) => c === server) ? server : storedLang();
  if (want !== I18N.lang) {
    try { localStorage.setItem(LANG_LS, want); } catch { /* private mode */ }
    if (I18N.lang !== 'en') { location.reload(); return; }   // see setLanguage
  }
  const parts = ['core', ...moduleState.modules.map(m => m.key)];
  await i18nActivate(want, parts, moduleState.version);
  for (const m of moduleState.modules) {
    for (const asset of (m.console || [])) await loadAsset(asset, moduleState.version);
  }
}

/* Which module a route belongs to, when that module is OFF: a built-in
   section's NAV entry (or Administration tab) carries `module:`; a feature
   module's routes are its key and `<key>-…` (its script is not loaded while
   it is off, so its own registration cannot be asked). */
function routeModuleOff(name, params) {
  if (!moduleState.loaded) return null;
  for (const g of NAV) {
    for (const i of g.items) {
      if (i.path !== name) continue;
      if (i.module && !moduleOn(i.module)) return i.module;
      const tab = params.get('tab');
      const kid = (i.children || []).find(c => c.module && c.q && c.q.tab === tab);
      if (kid && !moduleOn(kid.module)) return kid.module;
    }
  }
  if (routes[name]) return null;
  const key = Object.keys(moduleState.names).find(k => name === k || name.startsWith(k + '-')
    || name === k.replace(/_/g, '-'));
  return key && !moduleOn(key) ? key : null;
}
function moduleOffState(key) {
  const name = moduleState.names[key] || titleCase(key);
  const admin = can('platform:admin');
  return `<div class="empty module-off"><strong>${esc(tr('This module is turned off on this installation'))}</strong>
    <span data-no-i18n>${esc(name)}</span>
    <p class="small muted">${esc(tr('Its data is kept. Turning it back on brings back its pages, its API and its jobs.'))}</p>
    ${admin ? `<p><a class="btn btn-sm" href="#/admin?tab=modules">${esc(tr('Settings → Modules'))}</a></p>`
      : `<p class="small muted">${esc(tr('A platform administrator can turn it on under Settings → Modules.'))}</p>`}</div>`;
}

/* ══ registerModule ════════════════════════════════════════════════════
   VEYRS.registerModule({
     key: 'cases',                          // the ModuleSpec key
     nav: [ {group: 'work', path: 'cases', label: 'Cases', ico: 'tickets', perm: 'case:read',
             children: [...]},             // NAV-style items; `group` = an existing group key
            {group: 'soc', groupLabel: 'Security operations', groupIco: 'shield',
             before: 'assets', path: 'alerts', label: 'Alerts', ico: 'bell'} ],   // or a new group
     configure: [ { path: 'cases-config', label: 'Case settings', ico: 'admin', perm: 'case:admin',
                    sec: 'Policies & automation', blurb: 'One line for the hub.' } ],
     sections: { 'Security operations': ['shield', 'What this Settings group is for.'] },
     icons: { shield: '<path d="..."/>' }, // drawn like ICONS: 24-unit grid, stroke only
     routes: { cases: async (el, parts, params) => { el.innerHTML = ... } },
   })
   Every nav/configure entry is tagged with the module key, so it disappears
   with the module. Routes are registered with route(); a Configure page
   renders inside the Configure frame like the built-in ones. */
function registerModule(spec) {
  if (!spec || typeof spec.key !== 'string' || !/^[a-z][a-z0-9_]*$/.test(spec.key)) {
    throw new Error('registerModule: a module key is required');
  }
  const key = spec.key;
  Object.entries(spec.icons || {}).forEach(([n, svg]) => { if (!ICONS[n]) ICONS[n] = String(svg); });
  Object.entries(spec.sections || {}).forEach(([sec, v]) => { if (!CONFIGURE_SECTION[sec]) CONFIGURE_SECTION[sec] = v; });
  for (const raw of (spec.nav || [])) {
    const { group: asked, groupLabel, groupIco, before, ...item } = raw;
    // 0.49.0: the Configure group became Settings; a module written against
    // the old key still lands in it instead of growing a second group.
    const group = asked === 'configure' ? 'settings' : asked;
    item.module = key;
    let g = NAV.find(x => x.key === group);
    if (!g) {
      g = { group: groupLabel || titleCase(group || key), key: group || key, ico: groupIco || item.ico || 'dashboard', items: [] };
      const at = before ? NAV.findIndex(x => x.key === before) : -1;
      const cfg = NAV.findIndex(x => x.pin === 'bottom');
      NAV.splice(at >= 0 ? at : (cfg >= 0 ? cfg : NAV.length), 0, g);
    }
    if (!g.items.some(i => i.path === item.path)) g.items.push(item);
  }
  const cfg = configureGroup();
  for (const raw of (spec.configure || [])) {
    const { blurb, ...item } = raw;
    item.module = key;
    item.sec = item.sec || 'Platform';
    if (blurb) CONFIGURE_BLURB[item.path] = blurb;
    if (cfg && !cfg.items.some(i => i.path === item.path)) {
      // Before Administration, which stays the last row of the menu.
      const adminAt = cfg.items.findIndex(i => i.path === 'admin');
      cfg.items.splice(adminAt >= 0 ? adminAt : cfg.items.length, 0, item);
    }
  }
  Object.entries(spec.routes || {}).forEach(([name, fn]) => {
    if (typeof fn === 'function') route(name, fn);
  });
  Object.entries(spec.panels || {}).forEach(([slot, fn]) => {
    if (typeof fn !== 'function') return;
    const list = MODULE_PANELS[slot] || (MODULE_PANELS[slot] = []);
    if (!list.some(p => p.module === key)) list.push({ module: key, fn });
  });
  (spec.findingStates || []).forEach(s => { if (!FINDING_STATES.includes(s)) FINDING_STATES.push(s); });
  moduleState.registered[key] = { nav: (spec.nav || []).length, routes: Object.keys(spec.routes || {}) };
  if (typeof spec.configureHook === 'function') spec.configureHook();
}

/* Module panels on core detail pages: `panels: { 'finding-detail': (el, ctx) => ...,
   'cve-detail': ... }` in registerModule. The core page appends one empty card per
   registered panel and hands it over; a panel that fails shows one muted line
   instead of breaking the page. `findingStates` adds lifecycle states to the
   transition list while that module is loaded. */
const MODULE_PANELS = {};
function fillPanels(slot, host, ctx) {
  for (const p of MODULE_PANELS[slot] || []) {
    const el = document.createElement('div');
    el.className = 'card mt-4';
    el.dataset.modulePanel = p.module;
    host.appendChild(el);
    Promise.resolve().then(() => p.fn(el, ctx)).catch(() => {
      el.innerHTML = `<p class="small muted">${esc(tr('This panel could not be loaded.'))}</p>`;
    });
  }
}

/* ══ Configure → Platform → Modules ════════════════════════════════════ */
const JOB_PILL = { ok: 'st-ok', failing: 'st-failed', stale: 'st-warn', never_run: 'st-neutral', disabled: 'st-neutral' };
const JOB_LABEL = { ok: 'OK', failing: 'Failing', stale: 'Stale', never_run: 'Never run', disabled: 'Module off' };
function jobPill(status) {
  return `<span class="pill ${JOB_PILL[status] || 'st-neutral'}">${esc(tr(JOB_LABEL[status] || titleCase(status || '—')))}</span>`;
}
function fmtDuration(ms) {
  if (ms === null || ms === undefined) return '—';
  return ms < 1000 ? `${ms} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms / 60000)} min`;
}
function fmtInterval(s) {
  return s % 3600 === 0 ? tr('every {hours} h', { hours: s / 3600 })
    : s % 60 === 0 ? tr('every {minutes} min', { minutes: s / 60 }) : tr('every {seconds} s', { seconds: s });
}
async function adminModules(body) {
  let data;
  try { data = await get('/admin/modules'); }
  catch (e) {
    if (e.status === 403) {
      body.innerHTML = `<div class="card"><h2>${esc(tr('Platform administrators only'))}</h2>
        <p class="muted">${esc(tr('Module switches change this installation for every organization on it.'))}${PLATFORM_HINT}</p></div>`;
      return;
    }
    throw e;
  }
  const mods = data.modules || [];
  const byKey = Object.fromEntries(mods.map(m => [m.key, m]));
  const domains = [...new Set(mods.map(m => m.domain))].sort((a, b) => a.localeCompare(b));
  const row = m => {
    const deps = (m.depends || []).map(k => (byKey[k] || { name: k }).name);
    const needed = (m.dependents || []).map(k => (byKey[k] || { name: k }).name);
    const state = m.effective ? '<span class="pill st-ok">On</span>'
      : m.enabled ? `<span class="pill st-warn" title="${esc(tr('Switched on, but a module it needs is off'))}">Waiting</span>`
      : '<span class="pill st-neutral">Off</span>';
    const jobs = (m.jobs || []).map(j => `<li><span class="mono small">${esc(j.name)}</span> ${jobPill(j.status)}
        <span class="small muted">${esc(fmtInterval(j.interval_seconds))} · ${esc(tr('last run'))} ${esc(j.last_started_at ? fmtDate(j.last_started_at) : '—')}</span>
        ${j.last_error ? `<span class="small form-error" data-no-i18n>${esc(j.last_error)}</span>` : ''}</li>`).join('');
    return `<div class="mod-row" data-mod="${esc(m.key)}">
      <div class="switches"><label>
        <input type="checkbox" data-mod-switch="${esc(m.key)}"${m.enabled ? ' checked' : ''}>
        <span><span class="t"><strong>${esc(m.name)}</strong> ${state}${m.builtin ? ' <span class="pill st-neutral">Built-in</span>' : ''}</span>
        <span class="d">${esc(m.description)}</span></span></label></div>
      <div class="mod-meta small">
        ${deps.length ? `<span>${esc(tr('Needs'))}: <strong>${esc(deps.join(', '))}</strong></span>` : ''}
        ${needed.length ? `<span>${esc(tr('Needed by'))}: <strong>${esc(needed.join(', '))}</strong></span>` : ''}
        ${m.resource_note ? `<span class="muted">${esc(tr('When off'))}: ${esc(m.resource_note)}</span>` : ''}
        ${(m.units || []).length ? `<span>${esc(tr('Units'))}: ${(m.units || []).map(u => `<span class="mono">${esc(u)}</span>`).join(', ')}</span>` : ''}
      </div>
      ${jobs ? `<ul class="mod-jobs">${jobs}</ul>` : ''}
      <p class="form-error" data-mod-err="${esc(m.key)}" hidden></p>
    </div>`;
  };
  body.innerHTML = `<p class="small muted measure">${esc(tr('A module that is off answers 404 on its API, runs no jobs, has its workers stopped on every node within a minute, and its pages are not downloaded. Nothing is deleted: turning it back on restores it as it was.'))}</p>
    ${domains.map(d => `<section class="card mt-3"><h2>${esc(d)}</h2>
      ${mods.filter(m => m.domain === d).map(row).join('')}</section>`).join('')}
    <p class="small muted mt-3">${esc(tr('Changes reach every app node within about 30 seconds. Pages of a module switched on appear after the console is reloaded.'))}</p>`;
  $$('[data-mod-switch]', body).forEach(box => {
    box.onchange = async () => {
      const key = box.dataset.modSwitch, m = byKey[key], on = box.checked;
      const errEl = body.querySelector(`[data-mod-err="${CSS.escape(key)}"]`);
      errEl.hidden = true;
      if (!on) {
        const go = await modal({
          title: tr('Turn off {name}?', { name: m.name }),
          body: `<p>${esc(tr('Its pages and API disappear for everyone on this installation, its jobs stop and its workers are stopped.'))}</p>
            <p class="small muted">${esc(tr('Its data is kept: turning it back on brings everything back.'))}</p>`,
          actions: [{ label: tr('Turn off'), cls: 'btn-danger' }],
        });
        if (!go) { box.checked = true; return; }
      }
      box.disabled = true;
      try {
        await put(`/admin/modules/${encodeURIComponent(key)}`, { enabled: on });
        ok(on ? tr('{name} is on.', { name: m.name }) : tr('{name} is off.', { name: m.name }));
        const hasAssets = (m.console || []).length > 0;
        if (hasAssets) {
          const reload = await modal({ title: tr('Reload the console?'), body: `<p>${esc(tr('The pages of this module are loaded when the console starts.'))}</p>`,
            actions: [{ label: tr('Reload now') }], dismiss: tr('Later') });
          if (reload) { location.reload(); return; }
        }
        moduleState.enabled[on ? 'add' : 'delete'](key);
        render();
      } catch (e) {
        box.checked = !on;
        box.disabled = false;
        errEl.textContent = e.detail || e.message;
        errEl.hidden = false;
      }
    };
  });
}

/* ══ Configure → Platform → Jobs ═══════════════════════════════════════ */
async function adminJobs(body) {
  let data;
  try { data = await get('/system/jobs?limit=50'); }
  catch (e) {
    if (e.status === 403) {
      body.innerHTML = `<div class="card"><h2>${esc(tr('Platform administrators only'))}</h2><p class="muted">${PLATFORM_HINT}</p></div>`;
      return;
    }
    throw e;
  }
  const jobs = data.jobs || [];
  const bad = jobs.filter(j => j.status === 'failing' || j.status === 'stale').length;
  body.innerHTML = `<div class="card"><div class="row-between"><h2>${esc(tr('Module jobs'))}</h2>
      <span class="small muted">${bad ? esc(tr('{count} need attention', { count: bad })) : esc(tr('Nothing needs attention'))}</span></div>
    <p class="small muted">${esc(tr('Run by veyrs-jobs.timer every minute (the jobs service in Docker). Each job runs on its own interval, once per installation.'))}</p>
    ${table([
      { label: 'Job', cell: j => `<span class="mono small">${esc(j.name)}</span><div class="small muted">${esc(j.description || '')}</div>` },
      { label: 'Module', cell: j => esc(moduleState.names[j.module] || j.module) },
      { label: 'Status', cell: j => jobPill(j.status) },
      { label: 'Interval', cell: j => esc(fmtInterval(j.interval_seconds)) },
      { label: 'Last run', cell: j => fmtDate(j.last_started_at) },
      { label: 'Duration', num: true, cell: j => esc(fmtDuration(j.last_duration_ms)) },
      { label: 'Last success', cell: j => fmtDate(j.last_success_at) },
      { label: 'Next due', cell: j => fmtDate(j.next_due_at) },
      { label: 'Last error', data: true, cell: j => j.last_error ? `<span class="small">${esc(j.last_error)}</span>` : '' },
    ], jobs, { emptyTitle: 'No module declares a job', emptyHint: 'Jobs appear here when a module that has them is installed.' })}</div>
    <div class="card mt-4"><h2>${esc(tr('Latest runs'))}</h2>
    ${table([
      { label: 'Started', cell: r => fmtDate(r.started_at) },
      { label: 'Job', cell: r => `<span class="mono small">${esc(r.name)}</span>` },
      { label: 'Status', cell: r => `<span class="pill ${r.status === 'ok' ? 'st-ok' : r.status === 'error' ? 'st-failed' : 'st-neutral'}">${esc(titleCase(r.status))}</span>` },
      { label: 'Duration', num: true, cell: r => esc(fmtDuration(r.duration_ms)) },
      { label: 'Node', cell: r => `<span class="mono small">${esc(r.node || '—')}</span>` },
      { label: 'Result', data: true, cell: r => `<span class="small">${esc(r.error || r.result || '')}</span>` },
    ], data.runs || [], { emptyTitle: 'No run recorded yet', emptyHint: 'The first tick after a module with jobs is switched on records here.' })}</div>`;
}

/* ══ Settings → Platform → Diagnostics (0.50) ═══════════════════════════
   services/diagnostics judges; this page only shows. Problems first, each
   with what was seen and the command that fixes it; then, per node, every
   unit with what it SHOULD do on that node's role next to what it does. */
const DIAG_PILL = { fail: 'st-failed', warn: 'st-warn', info: 'st-neutral', ok: 'st-ok', absent: 'st-neutral' };
const DIAG_LABEL = { fail: 'Failing', warn: 'Warning', info: 'Note', ok: 'OK', absent: 'Not installed' };
const DIAG_SHOULD = { run: 'Should run', stop: 'Should be stopped', any: 'Either' };
function diagPill(sev) {
  return `<span class="pill ${DIAG_PILL[sev] || 'st-neutral'}">${esc(tr(DIAG_LABEL[sev] || titleCase(sev || '—')))}</span>`;
}
function diagUnitState(u) {
  if (!u.installed) return `<span class="muted">${esc(tr('Not installed'))}</span>`;
  const run = ['active', 'activating', 'reloading'].includes(u.active);
  return `<span class="pill ${u.active === 'failed' ? 'st-failed' : run ? 'st-ok' : 'st-neutral'}">${esc(titleCase(u.active || 'inactive'))}</span>
    <span class="small muted">${esc(u.sub || '')} · ${esc(u.enabled || '—')}</span>`;
}
async function adminDiagnostics(body) {
  let d;
  try { d = await get('/system/diagnostics'); }
  catch (e) {
    if (e.status === 403) {
      body.innerHTML = `<div class="card"><h2>${esc(tr('Platform administrators only'))}</h2><p class="muted">${PLATFORM_HINT}</p></div>`;
      return;
    }
    throw e;
  }
  const c = d.counts || {};
  const problems = (d.checks || []).filter(x => x.severity !== 'ok');
  const passed = (d.checks || []).filter(x => x.severity === 'ok');
  const verdict = d.status === 'fail' ? 'Something is failing'
    : d.status === 'warn' ? 'Working, with warnings' : 'Everything checked is working';
  body.innerHTML = `
    <div class="kpis">
      ${kpi({ label: 'Failing', tone: tone('crit', c.fail), value: fmtNum(c.fail || 0) })}
      ${kpi({ label: 'Warnings', tone: tone('warn', c.warn), value: fmtNum(c.warn || 0) })}
      ${kpi({ label: 'Notes', value: fmtNum(c.info || 0) })}
      ${kpi({ label: 'Passed', tone: tone('ok', c.ok), value: fmtNum(c.ok || 0) })}
    </div>
    <div class="card mt-4"><div class="row-between"><h2>${esc(tr(verdict))}</h2>
      <span class="row gap-2"><span class="small muted">${esc(tr('Checked {when}', { when: fmtDate(d.generated_at) }))}</span>
      <button class="btn" id="diag-refresh">${esc(tr('Check again'))}</button></span></div>
      <p class="small muted">${esc(tr('Every app node reports its units each minute (veyrs-diagnose.timer); the rest is read live. Nothing here changes anything: the actions are commands for an operator.'))}</p>
      ${table([
        { label: 'Status', cell: x => diagPill(x.severity) },
        { label: 'Finding', data: true, cell: x => `<strong>${esc(x.title)}</strong>${x.detail ? `<div class="small muted">${esc(x.detail)}</div>` : ''}` },
        { label: 'Node', cell: x => `<span class="mono small">${esc(x.node || '—')}</span>` },
        { label: 'What to do', data: true, cell: x => x.action ? `<span class="small">${esc(x.action)}</span>` : '' },
      ], problems, { emptyTitle: 'No problem found', emptyHint: 'Every check below passed.' })}</div>
    ${(d.nodes || []).map(n => `
    <div class="card mt-4"><div class="row-between"><h2><span class="mono">${esc(n.node)}</span> · ${esc(tr(n.role === 'primary' ? 'Primary node' : 'Secondary node'))}</h2>
      <span class="row gap-2"><span class="pill ${n.fresh ? 'st-ok' : 'st-failed'}">${esc(tr(n.fresh ? 'Reporting' : 'Not reporting'))}</span>
      <span class="small muted">${esc(tr('Last report {when}', { when: fmtAgo(n.collected_at) }))}</span>
      ${n.fresh ? '' : `<button class="btn btn-danger" data-forget="${esc(n.node)}">${esc(tr('Forget node'))}</button>`}</span></div>
      <p class="small muted"><span class="mono">${esc(n.version || '—')} · ${esc((n.commit || '').slice(0, 10) || '—')}</span>${n.clock_skew !== null && n.clock_skew !== undefined ? ` · ${esc(tr('clock {skew} s from the database', { skew: n.clock_skew }))}` : ''}</p>
      ${n.units && n.units.length ? table([
        { label: 'Unit', cell: u => `<span class="mono small">${esc(u.unit)}</span><div class="small muted">${esc(u.purpose || '')}</div>` },
        { label: 'Expected', cell: u => esc(tr(DIAG_SHOULD[u.should] || u.should)) },
        { label: 'Actual', cell: u => diagUnitState(u) },
        { label: 'Last fired', cell: u => u.last_trigger ? fmtAgo(new Date(u.last_trigger * 1000).toISOString()) : '—' },
        { label: 'Verdict', cell: u => diagPill(u.verdict) },
      ], n.units) : `<p class="small muted">${esc(tr(n.fresh ? 'No unit list: this node has no systemd.' : 'Its units are not judged until it reports again.'))}</p>`}
    </div>`).join('')}
    <div class="card mt-4"><h2>${esc(tr('Passed'))}</h2>
      ${table([
        { label: 'Status', cell: x => diagPill(x.severity) },
        { label: 'Check', data: true, cell: x => esc(x.title) },
        { label: 'Node', cell: x => `<span class="mono small">${esc(x.node || '—')}</span>` },
      ], passed, { emptyTitle: 'Nothing passed yet', emptyHint: 'Checks appear here once they pass.' })}</div>`;
  $('#diag-refresh', body).onclick = () => adminDiagnostics(body);
  $$('[data-forget]', body).forEach(b => {
    b.onclick = async () => {
      const node = b.dataset.forget;
      const answer = await modal({
        title: tr('Forget {node}?', { node }),
        body: `<p class="small muted">${esc(tr('Its last report is removed. If the node is still alive it reports again within a minute.'))}</p>`,
        actions: [{ label: 'Forget node', cls: 'btn-danger' }],
      });
      if (answer === null) return;
      try {
        await del('/system/diagnostics/nodes/' + encodeURIComponent(node));
        ok(tr('{node} forgotten.', { node }));
        adminDiagnostics(body);
      } catch (e) { err(e.detail); }
    };
  });
}

/* ══ My account → Language ══════════════════════════════════════════════
   The theme has its own Appearance card (the 0.45 theme manager); this card
   is the language, which is stored on the account. */
function displayCard(card) {
  if (!card) return;
  card.innerHTML = `<h2 class="mt-0">${esc(tr('Language'))}</h2>
    <p class="small muted">${esc(tr('The language is stored on your account: the console and the e-mails VEYRS sends you use it.'))}</p>
    <div class="field mt-2"><label for="ui-lang">${esc(tr('Language'))}</label>
      <select id="ui-lang" data-no-i18n>${LANGUAGES.map(([c, n]) => `<option value="${esc(c)}"${c === I18N.lang ? ' selected' : ''}>${esc(n)}</option>`).join('')}</select></div>`;
  $('#ui-lang', card).onchange = e => setLanguage(e.target.value);
}

/* Columns whose cells are API data (names, titles, addresses) are never
   translated; `data: true` on a column says so explicitly. */
const DATA_COLUMNS = new Set(['Title', 'Name', 'Asset', 'Hostname', 'Host', 'Description', 'Summary',
  'Email', 'E-mail', 'User', 'Owner', 'Team', 'Assignee', 'Product', 'Vendor', 'Component', 'Package',
  'Filename', 'File', 'URL', 'Organization', 'Actor', 'Object', 'Who', 'Target']);
const dataCol = c => !!c.data || DATA_COLUMNS.has(c.label);

/* A file from the API saved by the browser. Exports need the bearer token,
   so a bare <a href> cannot fetch them; modules use this instead (0.46). */
async function download(path, filename, opts) {
  const res = await rawFetch(path, opts || {});
  if (!res.ok) {
    let detail = 'HTTP ' + res.status;
    try { const b = await res.json(); if (typeof b.detail === 'string') detail = b.detail; } catch { /* not JSON */ }
    throw new ApiError(res.status, detail);
  }
  const cd = res.headers.get('content-disposition') || '';
  const m = /filename="([^"]+)"/.exec(cd);
  const url = URL.createObjectURL(await res.blob());
  const link = document.createElement('a');
  link.href = url; link.download = (m && m[1]) || filename || 'veyrs-download';
  link.click(); URL.revokeObjectURL(url);
  return { sha256: res.headers.get('x-content-sha256') || null };
}

/* ══ window.VEYRS — the API module scripts code against ═════════════════
   Frozen: a module adds pages, it does not replace the core's helpers. */
window.VEYRS = Object.freeze({
  get version() { return moduleState.version; },
  get lang() { return I18N.lang; },
  get languages() { return LANGUAGES.map(([code, name]) => ({ code, name })); },
  get theme() { return { pref: themePref(), resolved: document.documentElement.getAttribute('data-theme') }; },
  // HTTP (same origin, bearer + refresh handled, errors are ApiError {status, detail, data})
  api, get, post, put, patch, del, ApiError, download,
  // strings and markup
  t: tr, esc, icon, titleCase, qs, pageOf,
  // routing and navigation
  route, render, registerModule, moduleOn, can, navigate: hash => { location.hash = hash; },
  // feedback
  toast, ok, err, modal, explainer, notConfigured,
  // formatting
  fmtDate, fmtDay, fmtShortDate, fmtNum, fmtPct, fmtScore, fmtDuration,
  sevPill, critPill, statePill,
  // tables and charts (SVG, tokens only)
  table, kpi, bars, stackBar, donut, trendChart, smoothPath, sparkline, meter, ring, histogram,
  rankedBars, splitBars,
  // 0.46 redesign helpers: list pager, full-page states, relative times
  pager, statePage, fmtAgo,
  // DOM
  $, $$,
  i18n: Object.freeze({ translate: i18nTranslate, setLanguage }),
  // the console's one theme setter: 'light' | 'dark' | 'system'
  setTheme: pref => setThemePref(pref),
});

/* Last statement in the file, and the test that pins it is not pedantry:
   every route above must be registered before render() can be asked for one,
   and anything that throws after boot() leaves a half-initialised console
   rather than none at all. */
boot();
