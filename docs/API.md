---
title: API overview
purpose: Give API consumers a hand-written tour of the REST API, its conventions and the less obvious route behaviour.
scope: Conventions and route families with worked behaviour; the exhaustive per-endpoint reference is generated (api/reference/) and the cross-cutting guide with live examples is api/guide.md.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/main.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/api/v1/schemas.py, backend/veyrs/security/auth.py, backend/veyrs/security/deps.py, backend/veyrs/security/permissions.py, backend/veyrs/security/platform.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/lockout.py, backend/veyrs/observability.py, backend/veyrs/config.py, backend/veyrs/modules.py, backend/veyrs/api/v1/updates.py, backend/veyrs/api/v1/fix_plan.py, backend/veyrs/api/v1/attribution.py, backend/veyrs/api/v1/integrations.py, backend/veyrs/api/v1/knowledge.py, backend/veyrs/api/v1/reports.py, backend/veyrs/api/v1/exports.py, backend/veyrs/api/v1/report_builder.py, backend/veyrs/api/v1/background_jobs.py, backend/veyrs/services/background_jobs.py, backend/veyrs/services/fix_plan.py, backend/veyrs/services/attribution.py, backend/veyrs/services/report_builder.py, backend/veyrs/services/reporting.py, backend/veyrs/services/search.py, docker/console.conf, site/devref/data/routes.json]
related: [api/guide.md, reference/permissions.md, SECURITY.md]
---

# API

Base URL: `https://veyrs.example.com/api/v1`
OpenAPI: `GET /api/v1/openapi.json` · Interactive: `/docs`. `/redoc` too. All three are off in production unless `VEYRS_EXPOSE_OPENAPI=true` (0.41.0; `backend/veyrs/main.py:74-85`).

907 routes at 0.91.0 (904 in the OpenAPI document, over 713 paths; `site/devref/data/routes.json`, collected at 0.90.1, routes unchanged in 0.91.0), more than half of them in optional modules that answer 404 `module_disabled` while switched off. Every one authorizes server-side.

## Authentication

Two credentials, same authorization model.

```bash
# 1. Bearer token (humans)
curl -X POST https://veyrs.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"you@example.com","password":"...","organization":"acme"}'
# → {"access_token":"...","refresh_token":"...","token_type":"bearer","expires_at":"...",...}

curl https://veyrs.example.com/api/v1/findings \
  -H "Authorization: Bearer $TOKEN"

# 2. API key (machines)
curl https://veyrs.example.com/api/v1/findings \
  -H "X-API-Key: veyrs_<prefix>_<secret>"
```

`identifier` is a username or an e-mail address (the older field `email` is still accepted). `organization` is required only when the identifier exists in more than one tenant.
Access tokens live `VEYRS_ACCESS_TOKEN_MINUTES` (code default 30; the `.env` that
`install.sh` writes sets 60); refresh tokens last `VEYRS_REFRESH_TOKEN_DAYS` (14) and
rotate on use (replaying a rotated refresh token revokes that sign-in's token family).

**Permissions are re-read from the database on every request**, not trusted from
the token, so a revoked role takes effect immediately rather than at expiry. The
access token still carries `perms` and `su` claims (`security/auth.py`), but they are
informational: `security/deps.py` reads only `sub`, `org`, the token version `tv` and
the restricted scope `scp`, and loads roles and the superuser flag from the database.

## Authorization

`resource:action` where action ∈ `read | write | delete | admin`: 50 resources,
200 permissions at 0.91.0 (`security/permissions.py`) (the module features added resources such as `event`,
`detection`, `case`, `grc`, `xdr`, and 0.42.2 added `platform`); the list and the
role matrix are generated in [Permissions](reference/permissions.md). Wildcards
`*:*` and `resource:*` are accepted in role definitions.

Fourteen built-in roles: `org-admin, platform-admin, security-manager,
security-engineer, soc-analyst, detection-engineer, sentinel-approver,
team-lead, asset-owner, compliance-officer, executive, auditor,
service-account, read-only`.

A permission string not in the registry raises at **import time**, so a typo in a
route decorator can never silently authorize everyone.

## Conventions

**Pagination.** Most collections take `?page=` (1-based) and `?size=` (default 50, at
most 200 on the findings and ticket lists); some (agent jobs, AI conversations) take
`?limit=` and `?offset=` instead. Both answer the same `Page` shape (a few
non-collection reads, such as the CMDB comparison, take `limit` and return their
own shape):

```json
{"items": [...], "total": 412, "limit": 50, "offset": 0, "page": 1, "size": 50}
```

Both representations are returned so clients need not convert.

**Errors.**

```json
{"error": "validation_error", "detail": [...], "correlation_id": "..."}
```

Validation errors (`422`) echo `loc`, `msg` and `type` but **never the submitted
value** — request bodies here routinely carry credentials and vulnerability
detail. Other handled errors: a unique-constraint violation is `409`
`{"error": "conflict", ...}`, an unreadable stored credential `503`
`secret_storage_unavailable`, any other database error `500` `internal_error`
(all with `correlation_id`); an explicit refusal is FastAPI's `{"detail": ...}`.

**Correlation.** Send `X-Correlation-ID` and it is echoed on the response and
attached to every log line for that request. Absent, or not 1-64 characters of
`[A-Za-z0-9._:-]` (longer values are cut to 64), a UUID is generated.

**Rate limits.** `X-RateLimit-Limit` / `X-RateLimit-Remaining` on every
response except `/healthz`, `/readyz`, `/metrics` and `OPTIONS`; `429`
`rate_limited` with `Retry-After` when exceeded. The general budget is
`VEYRS_RATE_LIMIT_PER_MINUTE` (240) per identity: the bearer token's subject, a
verified API key, otherwise the client address. The sign-in paths
(`/auth/login`, `/auth/refresh`, `/auth/mfa*`, `/auth/password*`,
`/auth/me/email*`) share a much stricter budget,
`VEYRS_AUTH_RATE_LIMIT_PER_MINUTE` (10), keyed by client address only. Failed
credentials are also charged per account and source by `security/lockout.py`
(per-source back-off, plus an account lock that needs failures from several
addresses); the lock is cleared by a successful sign-in or `veyrs unlock --email`
on the host — no API route clears it. The limiter keeps its window in Redis when
reachable, otherwise per worker process.

**Cross-tenant reads return `404`, not `403`** — existence itself is not
disclosed.

## Route map

### Authentication — `/auth`
`POST /login` · `POST /refresh` · `POST /logout` · `GET /me` (plus `GET /me/scope`,
`GET|PATCH /me/preferences`, `PUT /me/locale`, `POST /me/email` and
`/me/email/confirm`) · `POST /password` · `POST /password/forgot` ·
`POST /password/reset` · `GET /password/policy` · second factor: `GET /mfa`,
`POST /mfa/enroll|activate|disable|recovery-codes|send-code` · single sign-on:
`GET /sso`, `GET /oidc/{org_slug}/start`, `GET /oidc/callback` (not in the OpenAPI
document), `POST /oidc/exchange`. None of these declares a permission; they act on
the caller's own account or run before there is one.

### Administration
`/users` (`user:*`; `PUT /users/{id}/scope` needs `role:admin`) · `/teams` and
`/teams/{id}/members` (`team:*`) · `/teams/import` (`preview`, `providers`,
`match-assets`, `assign-assets`; `team:write`) · `GET|POST /departments` ·
`GET|POST /roles`, `PATCH /roles/{id}` (`role:admin`; no delete) · `GET /permissions` ·
`GET|POST /api-keys`, `DELETE /api-keys/{id}` · `GET|PATCH /organization`,
`PUT /organization/slug` (`settings:admin`) · `GET /audit` and `GET /auth-events`
(sign-in and session events; both `audit:read`). There is no route that creates,
deactivates or deletes an organization: organizations are created on the host with
`veyrs bootstrap`.

Organization settings, each `GET` (`settings:read`, or `settings:admin` where noted) and
`PUT` (`settings:admin`): `/password-policy`, `/mfa-policy`, `/ldap`, `/oidc` and
`/radius` (all three `settings:admin` to read, each with `POST /test`), `/scanning`
(may VEYRS run scans itself), `/ticketing` (internal queue or an external ITSM),
`/risk-register` (the register's on/off switch). `GET|PUT /satom-link` and
`POST /satom-link/code` (`agent:read` / `agent:admin`) hold the SATOM connection and
its pairing code. `GET /system/modules` (any signed-in identity) is what the console
loads at boot.

`GET /secret-storage` (`settings:admin`, refused to team-scoped identities) —
where stored credentials live: `mode` (`local` | `mirror` | `vault`), vault
`addr`/`mount`/`auth_method`, `reachable` / `sealed` / `auth_ok`, this
organization's counts per column by storage kind, `on_host`, `next_step` and the
CLI `commands`. Never a token, secret-id or value. Read-only by design: there is
no write method; migration is `veyrs secrets migrate` on the host.

`GET /admin/updates` (installed vs latest release, signed, install mode,
`can_apply` + reason, updater history; `?refresh=true` skips the one-hour cache) ·
`PUT /admin/updates/methods` and `PUT /admin/updates/git` (0.43.0 / 0.44.0:
packages, git or both, and the git repository) · `POST /admin/updates/apply`
(`202`: queues the chosen source for the root updater; native installs, and
since 0.56.0 Docker installs from an uploaded package; `409` with the reason
otherwise) · the chunked upload routes under `/admin/updates/uploads` (`POST`,
`PUT /{upload_id}/{name}`, `POST /{upload_id}/finish`, `DELETE /{version}`). All are
**platform administrator** only: `is_superuser`, or `platform:admin` in the
organization VEYRS was installed for (0.42.2; `platform_admin()`,
`backend/veyrs/api/v1/updates.py:29-40`), never an API key; the apply is audited
as `software.update.requested`. The other installation-wide routes behind the
same gate: `/admin/outbound-proxy`, `/admin/trust-store`,
`/admin/web-certificate`, `/admin/intel-refresh`, `/admin/modules`,
`/admin/system/software`, `/admin/system/network`, `/system/diagnostics`,
`GET /system/jobs`, `POST /intel/feeds/nvd|epss|kev` and the `intel_plus` writes
under `/intel/feed-sources/{key}`. In `routes.json` these routes show an empty
permission list because the check is this dependency, not `require()`.

### CVSS — `/cvss`
`POST /score` (any version, auto-detected from the vector) ·
`POST /explain` · `POST /validate` · `POST /generate` · `POST /compare` ·
`POST /assist` · `GET /versions` · `GET /metrics/{version}` · `GET /severity`

```bash
curl -X POST .../api/v1/cvss/score -H "Authorization: Bearer $T" \
  -H 'Content-Type: application/json' \
  -d '{"vector":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}'
# → {"version":"4.0","base_score":9.3,"base_severity":"Critical",...}
```

### Intelligence — `/intel`
`GET /cve` · `GET /cve/{id}` (plus `/exposure`, `/epss-history`) · `GET /cwe/{id}` ·
`GET /kev` · `GET /news` · `GET|POST /sources` · `POST /articles` · `GET /feeds/runs` ·
`GET /health` · `POST /feeds/nvd|epss|kev` (synchronous, 200) · `GET|PUT /schedule` ·
`GET /due` · `GET /vendors`; the `intel_plus` module adds `/feed-sources` (`GET`; per
key `GET`, `PUT`, `PUT /credential`, `POST /sync`), `/history`, `/lifecycle` and the
per-CVE `GET /cves/{id}/timeline|history|exploitability` (note the plural `cves`).

The per-tenant threat sources of `GET|POST /sources` (`kind` is free text, default
`rss`; the model's `SourceKind` names `rss`, `atom`, `json`, `misp`, `opencti`,
`vendor_advisory`, `cert`, `manual`, but the API does not enforce it) are a registry
only: nothing polls them, `poll_interval_minutes` is
stored and never read, and articles arrive through `POST /articles`. The installation-wide
sources that are polled belong to the `intel_plus` module ([Threat intelligence](integrations/threat-intel.md)).

### Assets — `/assets`
`GET|POST /assets` · `GET|PATCH|DELETE /assets/{id}` · `GET|POST /assets/services` ·
`POST /assets/bulk-assign` · `POST /assets/{id}/products` (and `/products/bulk`,
`DELETE /products/{install_id}`) · `POST /assets/{id}/rescan` ·
`GET /assets/{id}/synced` and `GET /assets/synced-fields` (what the CMDB sources
own) · inventory: `GET /assets/inventory/aliases`, `GET /assets/inventory/coverage`,
`POST /assets/inventory/import`, `POST /assets/inventory/resolve`. Reads need
`asset:read`, writes `asset:write`, delete `asset:delete`.

Asset sources (`/asset-sources`, built-in module `cmdb`): `GET /drivers`, `GET|POST`,
`GET /summary`, `GET /compare`, `GET /records` (and `/records/facets`),
`PATCH /records/{record_id}`, `POST /promote`, `POST /netbox-browse`; per source
`GET|PATCH|DELETE /{source_id}` and `POST /test`, `/preview`, `/upload`, `/sync`,
`/promote-batch`, `GET /runs`, `GET|POST /clear`, `GET|PUT|DELETE /netbox-template`
and `POST /netbox-template/plan`. Source configuration is `importer:admin`, a sync
or upload `importer:write`, the records and promotion `asset:read` / `asset:write`.
A sync runs only when called: nothing schedules it.

### Vulnerabilities & findings
`GET /vulnerabilities`, `GET /vulnerabilities/{id}` (`vulnerability:read`) ·
`GET /findings` · `GET /findings/groups?by=cve|asset|team|severity`
(0.48.0) · `POST /findings/{id}/transition` · `POST /findings/bulk-transition` and
`/bulk-assign` (`finding:write`) · `POST /findings/{id}/accept-risk` (`risk:admin`) ·
`POST /findings/{id}/rescore` (`risk:write`) · `POST /findings/{id}/remediation`
(`ticket:write`) · `GET /findings/{id}` (carries `events`) ·
`GET /findings/{id}/priority` · `GET /findings/{id}/timeline` ·
`GET /findings/{id}/fix-plan` · `GET /assets/{id}/fix-plan`

Vendor advisories (`/advisories`, 0.63.0): `POST /parse` and `POST /preview` (write
nothing), `POST` (records the advisory and raises a finding on every affected asset),
`GET`, `GET /{id}`, `POST /{id}/recheck`.

Since 0.78.0 `GET /findings` and `/findings/groups` take `risk_score`,
`cvss_score`, `epss_score` and `age_days` as a comparison (`9.8`, `>=7`, `<5`,
`7-9`; a malformed expression is a 422), parsed by `services/num_filter.py`.

**Fix plan.** Deterministic, computed per request, stored nowhere. For the
installed product behind a finding (or every installed product on an asset
with open findings) it returns the installed version, per-finding fix
information (`fix_status`: `known` / `after` / `unknown`), every candidate
version newer than the installed one with the findings it fixes,
`best_single_target` (the lowest version fixing all findings with a known fix,
or `null` with `best_single_target_reason`), `nearest_on_branch`, the step
class (`patch` / `minor` / `major` / `unknown`), the upgrade path with hops and
prerequisites from the tenant's upgrade-path rules, `no_fix_known`, a
`coverage` block and `computed_at`. Requires `finding:read` (plus `asset:read`
on the asset route); team scope applies to the row (out of scope answers 404,
like the detail routes) **and** to the findings the plan lists. A finding with
no installed product answers `{"available": false, "reason": ...}`.

```bash
curl .../api/v1/findings/$FID/fix-plan -H "Authorization: Bearer $T"
# → {"installed_version":"1.2.3","best_single_target":{"version":"2.0.1","step":"major",
#    "fixes":[...],"path":{"hops":[...],"path_required":true}}, "coverage":{"statement":
#    "2 of 3 open findings have a known fixed version; computed from 3 CPE ranges and 0 advisories"},...}
```

`GET /findings/{id}/attribution` · `GET /findings/changes`

**Attribution** (`finding:read`, tenant- and team-scoped like the finding
detail; 404 when the finding is not visible). `GET /findings/{id}/attribution`
returns every state transition, oldest first:

```json
{"finding_id": "…", "state": "new", "detail_recorded_since": "0.33.0",
 "transitions": [
   {"at": "…", "from": "new", "to": "remediated", "kind": "closed",
    "cause": "reimport_absence", "cause_label": "Absent from re-import",
    "actor": {"kind": "system", "label": "importer", "component": "re-import reconciliation"},
    "evidence": {"sentence": "Closed after 2 consecutive runs of scan test 'Weekly external' (nessus) did not report it (import runs 1a2b3c4d, 5e6f7a8b); …",
                 "ids": {"scan_test_id": "…", "import_run_ids": ["…", "…"]}},
    "missing": []},
   {"at": "…", "from": "remediated", "to": "new", "kind": "reopened",
    "cause": "rescan_seen_again", "…": "…",
    "regression": {"closed_at": "…", "seconds_after_closure": 172800,
                   "seen_again_by": {"scanner": "nessus", "import_run_id": "…"},
                   "inventory_changes": [{"product": "…", "old_version": "1.2.3", "new_version": "1.2.4", "detected_by": "agent:probe-1"}],
                   "sentence": "…"}}],
 "last_closed": {…}, "last_reopened": {…}}
```

`kind` is `closed` (entered remediated / verification / a closed state),
`reopened` (left it) or `progressed`. `cause` is one of `operator`,
`verification_passed`, `verification_failed`, `reimport_absence`,
`rescan_seen_again`, `ticket_resolved`, `ticket_closed_external`,
`ticket_reopened_external`, `workflow_rule`, `acceptance_approved`,
`acceptance_expired`, `acceptance_revoked`, `inventory_version_changed`,
`correlation_rescan`, `sla_policy`, `assignment_rule`, `unknown`.
`ticket_reopened_external` and `sla_policy` are reserved: no code path
produces those transitions today. `unknown` always comes with `missing`
naming the fact that was not recorded. Nothing is inferred and no AI is used.

`GET /findings/changes?since=<ISO>&kind=closed|reopened&cause=<cause>&page=&size=`
lists closes and reopens across the caller's visible estate, newest first
(default window: 30 days). Each item carries the finding, asset, from/to,
`cause`, `actor` and the evidence sentence. The cause filter is applied after
classification over at most 5,000 events per request; `truncated: true` says
the window held more. An unknown `cause` is a 422.

### Risk & policy — `/risk`, `/policies`
`GET|POST /risk/profiles` · `POST /risk/simulate` · `POST /risk/rescore` (`risk:admin`) ·
`/policies/sla` (`GET|POST`, `PATCH|DELETE /{policy_id}`) · `/policies/escalation`
and `/policies/assignment` (`GET|POST` only: an escalation ladder or an assignment rule
is replaced by posting a new one, never edited or deleted through the API) ·
`POST /policies/assignment/test` · `POST /policies/sla/evaluate` ·
`GET /policies/sla/summary` · `GET /policies/sla/events` · `GET|PUT /policies/code-owners`
(plus `POST /import`, `POST /resolve`) · `GET|POST /upgrade-path-rules` ·
`PATCH|DELETE /upgrade-path-rules/{id}`

Upgrade-path rules are operator-maintained vendor requirements the fix plan
applies (`vendor`, `product`, `from_start_including|excluding`,
`from_end_including|excluding`, `via_version`, `prerequisite`, `source_url`,
`is_enabled`). Reads need `finding:read`; writes need `sla:write` and an
estate-wide grant (a team-scoped identity gets 403) and are audited as
`upgrade_path_rule.create|update|delete`. Versions and ranges are validated
with the same comparator the plan uses: an empty range, two start (or two end)
bounds, a non-version, a via version at or below the range start, a rule with
neither via version nor prerequisite, or a non-http(s) source URL is a 422.

### Tickets — `/tickets`
`GET|POST /tickets` (`top_level`, `parent_id` filters; rows carry `parent_id`,
`is_group`, `children_total`, `children_open`, `allowed_transitions`; 0.80.0) ·
`GET /tickets/{id}` · `POST /tickets/{id}/transition` · `POST /tickets/{id}/comments` (`parent_id`
for a reply, 0.87.0) · `PATCH|DELETE /tickets/{id}/comments/{comment_id}`
(0.80.0) · `GET /tickets/mentionable` (`ticket:write`, 0.87.0) ·
`GET|PUT /tickets/comment-policy` · `GET|PUT /tickets/automation` (the automatic
ticket policy) with `POST /automation/preview` and `POST /automation/backfill`
(`ticket:admin`) · `GET /tickets-metrics`

Notifications (`/notifications`): `GET` (my in-app notifications),
`POST /{id}/read`, `GET|PUT /preferences` (my per-event opt-outs; these four need only
a signed-in identity) · `POST /dispatch` (flush the queue, `notification:admin`) ·
`GET|PUT /digest` (the daily digest policy), `POST /digest/preview` (`finding:read`),
`POST /digest/send` (`notification:admin`). Workflows (`/workflows`): `GET|POST`,
`PATCH /{id}`, `GET /actions`, `GET /runs`, `POST /seed` (`workflow:*`; no delete).
Saved views (`/saved-views`): `GET|POST`, `PATCH|DELETE /{id}`; any signed-in identity,
own views plus the ones shared in the organization.

### Knowledge & search
`/documents` (`GET|POST`, `GET|PATCH|DELETE /{id}`; upload, extract, correlate; the
uploaded bytes are not kept after text extraction) · `/knowledge` (`GET|POST`,
`GET|PATCH /{id}`, `GET /{id}/revisions/{version}`, `POST /{id}/view`; publishing to
Confluence: `POST /{id}/publish`, `GET /{id}/publications`,
`GET /knowledge-publishing`) · `GET /search` (lexical, `ILIKE`) · `GET /search/semantic`:
no vector backend ships (`NullVectorBackend`, `services/search.py`, and nothing installs
another), so it always answers the lexical results with `"mode": "lexical"` and a note
that semantic search is not configured

### AI — `/ai`
`GET|PUT /policy` · `/providers` · `GET /capabilities` ·
`POST /cve/{id}/analysis` · `POST /findings/{id}/explain` ·
`POST /findings/{id}/remediation` · `POST /findings/{id}/ticket-draft` ·
`POST /findings/{id}/suggest-team` · `POST /threat-summary` ·
`POST /search` (natural language) · `GET /search/grammar` · `POST /ask` ·
`/conversations` · `GET /audit` · `POST /scan`

### Compliance — `/compliance`
`GET|POST /frameworks` · `GET /frameworks/{id}/controls` ·
`POST /frameworks/{id}/controls:import` · `GET /frameworks/{id}/coverage` ·
`POST /frameworks/{id}/refresh-signals` · `GET /signals` ·
`PUT /controls/{id}/implementation` · `GET /controls/{id}/chain` ·
`/controls/{id}/links` · `/controls/{id}/evidence` · `/evidence` ·
`/assessments` · `POST /assessments/{id}/complete`

### Integrations — `/integrations`
**Push (upload):** `GET /importers` · `POST /imports` (multipart) ·
`GET /imports[/{id}]`
**Pull (scanner connectors):** `GET /scanner-drivers` · `/scanners` ·
`PATCH|DELETE /scanners/{connector_id}` · `GET /scanners/{connector_id}/scans` ·
`POST /scanners/{connector_id}/test` · `POST /scanners/{connector_id}/sync`
**ITSM:** `GET|POST /connectors`, `PATCH|DELETE /connectors/{id}`,
`POST /connectors/{id}/test|pull|inbound-secret` (`ticket:admin`, except `pull`:
`ticket:write`) · `POST /connectors/{id}/push/{ticket_id}` · `GET /links` ·
`GET /tickets/{ticket_id}/links` · `POST /links/{id}/refresh|unlink` · the signed
inbound webhook `POST /itsm/{organization_slug}/{connector_slug}/inbound` (no
session; an HMAC-SHA256 signature in `X-VEYRS-Signature` over `X-VEYRS-Timestamp` and
the body, keyed with the connector's inbound secret).

Scanner sync, ITSM pull and link refresh run only when these routes are called;
nothing schedules them. There is no outbound-webhook route: the `webhook_endpoints`
table and the `sign_webhook` helper exist, but nothing writes an endpoint or sends a
webhook (the SOAR module's `/soar/webhooks` are inbound triggers). A scan test's
`dedupe_config` is read by the importer and shown by `GET /engagements/tests/{id}`,
but no route sets it, and `POST /imports` has no `dedupe_config` or `allow_empty`
field.

```bash
curl -X POST .../api/v1/integrations/imports -H "Authorization: Bearer $T" \
  -F file=@scan.nessus -F source=nessus -F create_assets=false
```

A pulled export goes through the **same parser** as an uploaded one, so a
connector cannot introduce a second deduplication rule. Connectors are created
**disabled**, and an empty `allowed_scans` means **inert**, not "every scan" —
a sync names the scans it may pull or it does nothing. A `scan_ids` argument
outside that list is rejected, never filtered. `close_absent` requires an
`engagement_id`: absence-based closure outside a scope marks hosts the scan
never looked at as remediated. Credentials are stored through `security/secrets.py`
(Fernet ciphertext in the database; with `VEYRS_SECRET_BACKEND` `vault` only a
reference, with `mirror` both) and no response schema carries them; `credentials_set` reports only that they exist.

```bash
curl -X POST .../api/v1/integrations/scanners -H "Authorization: Bearer $T" \
  -H 'Content-Type: application/json' -d '{
    "slug":"nessus-lab", "name":"Nessus (lab)", "driver":"nessus",
    "base_url":"https://nessus.example:8834",
    "credentials":{"access_key":"...","secret_key":"..."}}'
curl -X POST .../api/v1/integrations/scanners/$ID/sync -H "Authorization: Bearer $T" \
  -H 'Content-Type: application/json' -d '{"dry_run":true}'
```

### Dashboards & reports
`GET /dashboard/executive|technical|sla|trends` (`report:read`; `sla` needs
`sla:read`) · `GET /reports` (each entry says whether it is `available` to the caller) ·
`GET /reports/{slug}` · `GET /reports/{slug}/export?format=json|csv|xlsx|pdf|docx`
(`docx` since 0.86.0). Each report declares its own permission, checked inside the
route (`principal.require`), so `routes.json` lists none; the detail and export refuse
a team-scoped identity, because a report is an estate-wide document ·
`POST /exports/section` (any signed-in identity; 0.86.0: the console's
per-section export; body `{title, format, source, sheets: [{name, columns,
rows}]}`, formats `csv`, `xlsx`, `json`, `docx`; audited `report.exported`) ·
module `dashboards` (on by default): `/dashboards` (posture dashboards: layouts,
`widgets`, `POST /data`; `dashboard:*`) and `/dashboards-reports` (`types`,
`run/{key}`, `schedules` with `POST /{id}/run`, `history` with
`/{snapshot_id}/download`; all `report:read`).

CSV and XLSX exports neutralise any cell that starts with `=`, `+`, `-`, `@`,
tab or carriage return by prefixing an apostrophe (formula injection,
CWE-1236). Scanner-supplied titles reach these files, so the guard sits in the
shared renderer and covers every export.

### Report builder
Ad-hoc tabular reports. The client sends a **JSON spec**, never SQL; the server
compiles it from a curated catalog, and any entity, field, operator, aggregate
or key the catalog does not offer is a `422` naming it.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/report-builder/catalog` | entities, typed fields (enum values included), operators per type, aggregates, limits; `available` per entity for this caller; `can_share` |
| `POST` | `/report-builder/run` | body: spec. Returns `columns`, `rows`, `row_count`, `truncated`, `limit`, `provenance` |
| `POST` | `/report-builder/export?format=csv\|xlsx\|json` | body: spec. Same renderer and provenance header as the fixed reports; audited as `report.exported` |
| `GET` | `/report-builder/queries` | my saved reports plus the shared ones; each carries `valid` / `problem` against today's catalog |
| `POST` | `/report-builder/queries` | `{name, description?, spec, is_shared?}` |
| `GET` / `PATCH` / `DELETE` | `/report-builder/queries/{id}` | read: own or shared. Write: owner only (`404` otherwise) |
| `POST` | `/report-builder/queries/{id}/run` · `/export?format=` | re-validates the stored spec; a field removed since it was saved is a `422`, not a `500` |

```json
{
  "entity": "findings",
  "filters": [
    {"field": "is_open", "op": "eq", "value": true},
    {"field": "severity", "op": "eq", "value": "critical"}
  ],
  "group_by": ["asset.business_service", "owning_team.name"],
  "aggregates": [{"fn": "count"}, {"fn": "avg", "field": "age_days"}],
  "sort": [{"field": "count", "dir": "desc"}],
  "limit": 200
}
```

* **Entities**: `findings`, `assets`, `vulnerabilities` (the tenant view),
  `tickets`, `risks` (the risk register). Related fields use a dotted key
  (`asset.criticality`, `owning_team.name`, `vulnerability.cve_id`). Joins are
  many-to-one only, so a related field never multiplies rows.
* **Operators** by type: string `eq ne in not_in contains not_contains
  starts_with`; number `eq ne gt gte lt lte between in`; date `gt gte lt lte
  between last_days older_than_days next_days`; bool `eq`; enum `eq ne in
  not_in`; every type also `is_null not_null`. `contains` is a case-insensitive
  match with `%` and `_` escaped, so a value matches itself literally.
* **Grouped reports**: up to 3 `group_by` fields and up to 6 aggregates
  (`count`, `count_distinct`, `avg`, `sum`, `min`, `max`); `columns` must then
  be empty and `sort` names a group-by field or an aggregate key (`count`,
  `avg:age_days`). Date and derived count fields are not groupable.
* **Limits**: 25 columns, 20 filters, 100 values per `in`, 3 sort keys; at most
  5 000 rows on `run` and 50 000 on `export` (`truncated` says when the cap
  bit); each statement runs under `SET LOCAL statement_timeout = 20s` and a
  report that hits it is a `422` asking for narrower filters.
* **Authorization**: every route needs `report:read`; running or exporting an
  entity also needs that entity's own read permission (`finding:read`,
  `asset:read`, `vulnerability:read`, `ticket:read`, `riskregister:read`).
  Team scope is **applied**, as on the list routes: a restricted operator's
  rows, group counts and files cover their slice, and the provenance `scope`
  line says so. Saving a private report needs `report:read`; sharing it with
  the organization needs `report:write`. API keys may run and export but not
  save.

### Operations
`GET /healthz` (liveness) · `GET /readyz` (readiness: DB + Redis) — both
unauthenticated · `GET /metrics` (Prometheus; needs
`Authorization: Bearer <VEYRS_METRICS_TOKEN>`, answers `404` otherwise and
always `404` in production when no token is set). Neither the console vhost that
`install.sh` writes nor the container console proxies `/metrics`
(`docker/console.conf` answers `404`): scrape the API process directly.

### Agents — `/agents`
Control plane (`agent:*`): `GET|POST /agents`, `GET|PATCH|DELETE /agents/{id}`,
`POST /{id}/rotate-token`, `GET /{id}/tools`, `PATCH /{id}/tools/{tool_name}`, jobs
(`GET|POST /jobs`, `GET /jobs/summary`, `GET /jobs/{id}`, `POST /jobs/{id}/cancel`,
`GET /jobs/{id}/events`) and `POST /maintenance/reap` (also run hourly by the tick
step `reap-agents`). Data plane `/agents/self/*` (`heartbeat`, `inventory`,
`jobs/claim`, and per job `lease`, `events`, `result`, `fail`): authenticated by
`X-Agent-Token`, not by a user permission. Detail: [Execution agent](integrations/agent.md).

### Engagements and risk acceptances — `/engagements`
`GET|POST /engagements` (`importer:*`; no edit or delete), `GET /{id}`,
`GET /{id}/tests`, `GET /tests/{test_id}`, `GET /dedupe-registry`,
`GET /endpoints/search`, `GET /findings/{finding_id}/endpoints`,
`POST /findings/{finding_id}/endpoints/mitigate` (`asset:write`). Formal risk
acceptances: `POST /risk-acceptances`, `GET /risk-acceptances/list`,
`POST /risk-acceptances/{id}/approve|reject|revoke` and
`POST /risk-acceptances/expire` (`risk:read` / `risk:write`); an acceptance is never
edited, and its expiry is also run by the tick step `expire-acceptances`.

### Risk register — `/risks`
`GET|POST /risks`, `GET /risks/meta`, `GET /risks/summary`,
`GET|PATCH|DELETE /risks/{id}`, `POST /{id}/links`, `DELETE /{id}/links/{link_id}`,
`PUT /{id}/raci` (`riskregister:*`; built-in module `risk_register`, switched per
organization by `PUT /risk-register`).

### Background jobs — `/background-jobs`
A `POST`, `PUT`, `PATCH` or `DELETE` under `/api/v1` sent with a user's bearer token
and `Prefer: respond-async` (0.68.0) answers `202` with a job id and runs in the
background with the same route, permissions and audit; `/auth/*`, the jobs API itself,
API keys, restricted sessions and bodies over 64 MiB or of unknown length run
synchronously. `GET /background-jobs` (yours; every job of the organization for a
superuser or `settings:admin`), `GET /{id}`, `GET /{id}/result` (only the person who
started it; the original response replayed with its status code),
`POST /{id}/cancel` (cooperative: the request's session is rolled back).

### Optional modules
Each answers `404` `module_disabled` while switched off (`GET|PUT /admin/modules`);
of these, `dashboards` and `intel_plus` are on by default and the rest off. Every route checks
the module's own resource (`event:*`, `detection:*`, and so on; `hunting` also reads
`event:read`). The per-route reference is generated in [API reference](api/reference/README.md).

| Prefix | Module | Main sub-resources |
|---|---|---|
| `/events` | `events` | `ingest`, `search` (VQL), `fields`, `sources`, `trusted-networks`, `maintenance-windows`, `risk`, `settings` |
| `/detection` | `detection` | `alerts`, `rules`, `test`, `sigma`, `hits`, `performance`, `suppressions`, `exceptions`, `attack`, `settings`, `meta` |
| `/cases` | `cases` | cases (`GET|POST`, per case `GET|PATCH|PUT|POST|DELETE`), `summary`, `settings`, `meta` |
| `/sentinel` | `sentinel` | `status`, `metrics`, `incidents`, `actions`, `catalog`, `mode`, `policies`, `devices`, `metric-queries`, `peer`, `feed`, `sweep`, `settings` |
| `/tip` | `tip` | `indicators`, `lookup`, `objects`, `relationships`, `graph`, `sightings`, `import`, `export`, `feeds`, `stats`, `settings` |
| `/hunting` | `hunting` | `hunts`, `pivot`, `export`, `saved-queries`, `templates`, `coverage` |
| `/ueba` | `ueba` | `entities`, `anomalies`, `suppressions`, `run`, `overview`, `settings` |
| `/easm` | `easm` | `scopes`, `runs`, `hosts`, `services`, `certificates`, `changes`, `overview`, `settings` |
| `/attack-paths` | `attack_paths` | `recompute`, `graph`, `analyses`, `paths`, `assets`, `zones`, `flows`, `relationships`, `settings` |
| `/business-services` | `bizservices` | services (`GET|POST`, per service `GET|PATCH|DELETE`), `kpis`, `map`, `for-assets`, `settings` |
| `/sbom` | `sbom` | `subjects`, `versions`, `import`, `diff`, `summary`, `settings` |
| `/cloud` | `cloud` | `clusters`, `posture`, `rbac`, `docker`, `analyses`, `discovery`, `overview` |
| `/identity` | `identity` | `directories`, `principals`, `privileged`, `detections`, `policies`, `summary` |
| `/secrets-exposure` | `secrets_exposure` | `repositories`, `scan`, `scans`, `import`, `sync`, `secrets`, `sightings`, `rules`, `guidance`, `export`, `summary` |
| `/soar` | `soar` | `playbooks`, `starters`, `runs`, `approvals`, `catalogue`, `expression`, `kill-switch`, `webhooks`, `inbound`, `settings` |
| `/remediation` | `remediation_plus` | `guidance`, `scripts`, `platforms`, `cves`, `findings` |
| `/changes` | `changes` | `requests`, `windows`, `calendar`, `next-window`, `policies` |
| `/grc` | `grc` | `library`, `frameworks`, `controls`, `mappings`, `attack`, `posture`, `collectors`, `findings`, `policies`, `assessments`, `treatment-plans`, `exceptions`, `audit-packages` |
| `/xdr` | `xdr` | `connectors`, `chains`, `detections`, `signals`, `timeline`, `correlate`, `overview`, `settings` |
| `/dashboards`, `/dashboards-reports` | `dashboards` | see Dashboards & reports above |
| `/intel/feed-sources`, `/intel/history`, `/intel/lifecycle`, `/intel/cves/*` | `intel_plus` | see Intelligence above |

The built-in modules `ai`, `compliance`, `risk_register`, `reports` (`/reports` and
the report builder; not `/dashboard/*`), `agents`, `cmdb` (asset sources) and
`knowledge` (knowledge, publishing, documents; not search or threat news) gate their
routes the same way; they are on by default. Behaviour per area is in the
[functional area guides](functional/README.md); cross-cutting behaviour (error shapes,
scope rules, rate limits) in the [API guide](api/guide.md).

## Natural-language search

`POST /ai/search` translates a question into a **validated structured query**
against a closed grammar — never SQL. `GET /ai/search/grammar` returns the
complete allowed field set, so the interpretation is inspectable and editable.

```json
{"question": "critical KEV findings on internet-facing systems with EPSS above 0.5"}
```

returns the rows **and** the query it ran, with a plain-English restatement.
