---
title: Authorization
purpose: Explain how VEYRS decides what an authenticated caller may do, how tenants and teams are isolated, and which routes are public or authenticated-without-a-permission.
scope: RBAC model, permission evaluation, built-in roles summary, row level security as a control, team scope, platform administrators, public and permissionless routes; the full role by permission matrix is generated in reference/permissions.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/security/permissions.py, backend/veyrs/security/deps.py, backend/veyrs/security/scope.py, backend/veyrs/security/platform.py, backend/veyrs/security/tenant_guard.py, backend/veyrs/db.py, backend/veyrs/cli.py, backend/veyrs/main.py, backend/veyrs/api/v1/admin.py, backend/veyrs/api/v1/updates.py, backend/veyrs/api/v1/knowledge.py, backend/veyrs/services/search.py, infrastructure/nginx-veyrs-docs.conf, install.sh, tests/test_phase10_hardening.py, site/devref/data/routes.json, site/devref/data/schema.json]
related: [reference/permissions.md, security/authentication.md, security/security-architecture.md, security/risk-register.md, DATABASE.md]
---

# Authorization

> [!NOTE]
> The full role by permission matrix and the permission list per route are generated from the code in [the permissions reference](../reference/permissions.md). This page explains the *model* and judges the exceptions.

## 1. Model

A **permission** is the string `resource:action`.

- **52 resources**: the 29 core ones (`organization`, `user`, `team`, `role`, `apikey`, `audit`, `asset`, `product`, `vulnerability`, `finding`, `cve`, `risk`, `riskprofile`, `riskregister`, `ticket`, `sla`, `escalation`, `workflow`, `intel`, `document`, `knowledge`, `compliance`, `evidence`, `report`, `importer`, `notification`, `ai`, `settings`, `agent`), `platform` (since 0.42.2, see section 6) and 22 for the optional modules (`event`, `detection`, `case`, `sentinel`, `easm`, `attackpath`, `bizservice`, `tip`, `hunt`, `ueba`, `sbom`, `cloud`, `identity`, `secretexposure`, `soar`, `remediation`, `change`, `grc`, `dashboard`, `xdr`, `ipblock`, `dnsreview`). A permission on a disabled module is harmless: the module answers 404 before authorization is consulted (`RESOURCES`, `backend/veyrs/security/permissions.py:9-25`).
- **4 actions**: `read`, `write`, `delete`, `admin` (`ACTIONS`, `permissions.py:26`). Actions are independent: `write` does not imply `read`, and `admin` does not imply `write`. The built-in roles grant `read` alongside `write` through the `_write` helper (`permissions.py:60-61`), but a custom role can contain either alone.
- **200 concrete permissions** (50 x 4), plus the wildcards `resource:*` (all four actions on one resource) and `*:*` (everything) (`ALL_PERMISSIONS`, `permissions.py:28-33`).

A **role** is a named list of permission strings. A user holds zero or more roles through `user_roles` rows; each row may carry a `team_id` (see [section 5](#5-team-scope)) and an `origin` (`manual` or `directory`). Built-in roles have `organization_id = NULL` and are shared by all tenants; custom roles belong to one organization and are managed through `GET /api/v1/roles` (`role:read`), `POST /api/v1/roles` and `PATCH /api/v1/roles/{role_id}` (`role:admin`) (`backend/veyrs/api/v1/admin.py:1384-1493`). There is no route that deletes a custom role.

## 2. How a request is authorized

1. `get_principal` authenticates the credential ([authentication.md](authentication.md)) and builds a frozen `Principal` (`Principal`, `get_principal`: `backend/veyrs/security/deps.py:47-77,237-263`).
2. For a user, `effective_permissions` takes the **union** of `Role.permissions` over every role granted to the user and expands wildcards with `permissions.expand` (`effective_permissions`, `deps.py:107-127`; `expand`, `permissions.py:42-53`). For an API key, the key's `scopes` are expanded and intersected with its creator's current permissions (none for a superuser creator; SEC-03, `deps.py:220-222`).
3. The tenant is bound for the request (`set_tenant`), then the team scope is checked against the route's OpenAPI tag (`deps.py:250-259`; `enforce_route_policy`, `scope.py:269-286`).
4. The route's dependency `require("resource:action", ...)` returns 403 `missing permission: ...` unless **all** listed permissions are held (`require`, `deps.py:306-321`). `Principal.can()` returns true for any permission when `is_superuser` is set (`deps.py:68-69`).

Properties worth knowing:

- **Typos fail at import, not at request time.** `require()` raises `ValueError` for an unknown permission string, and the built-in roles are validated by `validate_builtins` (`require`, `deps.py:306-314`; `permissions.py:239-244`).
- **The JWT is not the source of truth.** The `perms` claim is ignored; permissions are re-read per request, so a revoked role takes effect on the next call (`_principal_from_jwt`, `deps.py:130,170-183`).
- **Only valid permissions count.** `expand()` silently drops strings that are not valid permissions, so a malformed entry in a custom role grants nothing (`expand`, `permissions.py:42-53`).
- **No deny rules.** The model is purely additive. There is no way to subtract a permission that another role grants.
- **Cross-tenant objects look absent.** Lookups run on a tenant-bound session, so another tenant's object answers 404, not 403 (for example `get_user`, `admin.py:970-972`).
- **A disabled or deleted organization is refused** at sign-in and on every token and API key (`is_active`, `is_deleted`; `deps.py:161-162,218-219`), but no route, console action or CLI command sets either field: disabling a tenant is a direct database update.

### Privilege-escalation guards

| Action | Guard | Source |
|---|---|---|
| Assign roles to a user | Nobody except a superuser grants a role containing permissions they do not hold, `role:admin` included; in the home organization `platform:admin` (also inside `*:*`) is granted only by a platform administrator | `backend/veyrs/api/v1/admin.py` (`_within_ceiling`, `_assign_roles`) |
| Create or edit a custom role | Requires `role:admin`; permission strings validated; built-in roles are immutable; the same ceiling applies to the permissions a create or an edit adds (removing one you do not hold is allowed) | `admin.py` (`create_role`, `update_role`) |
| Issue an API key | Scopes must be a subset of the creator's permissions unless the creator is a superuser; at request time the key acts with its scopes intersected with the creator's current permissions, and is refused once the creator is deactivated or deleted | `admin.py` (`create_api_key`), `security/deps.py` (`_principal_from_api_key`) |
| Directory-derived roles | Reconciled at login; manual grants are never removed by a directory sync | `_sync_directory_roles`, `backend/veyrs/api/v1/auth.py:191-234` |

`role:admin` can therefore hand out only what its holder already has: a custom role editor without `*:*` cannot create or assign a role with `*:*`.

## 3. Built-in roles

Sixteen roles are seeded by `init-db` from `BUILTIN_ROLES` (`permissions.py:67-238`; `seed_roles` in `backend/veyrs/cli.py`). They map to operational personas rather than generic admin/editor/viewer tiers. Counts are concrete permissions after `expand()` of each role's list at 0.91.0. Module permissions grant nothing while the module is switched off.

| Role slug | Concrete permissions | Intended persona | Notable grants and omissions |
|---|---|---|---|
| `org-admin` | all 208 (`*:*`) | Organization administrator | The only role holding `user:write`, `apikey:*`, `role:*`, `settings:*`, `organization:*`, `agent:admin`; holds `platform:admin` through the wildcard |
| `platform-admin` | 1 | Installation operator (0.42.2) | `platform:admin` only: the installation-wide pages, in the home organization only |
| `security-manager` | 69 | Owns risk posture | read/write on assets, findings, risk, SLA, escalation, workflow, importers, agents; `riskregister:delete`; `ticket:admin`; `ai:read`, `ai:write`; read-only on users, teams, audit; read/write on EASM, attack paths, business services, remediation, change, SBOM, cloud, identity, secrets exposure, dashboards; read on the SOC modules |
| `security-engineer` | 37 | Daily triage | read/write on findings, vulnerabilities, tickets, assets, documents, remediation, change, SBOM, secrets exposure; `agent:read`, `agent:write` but not `agent:admin`; `ai:read` |
| `soc-analyst` | 26 | Events, alerts, cases | read/write on cases, hunts, TIP, events; read on detection, Sentinel, UEBA, XDR, SOAR and the estate; sees Sentinel actions but can neither propose nor approve one |
| `detection-engineer` | 19 | Detection content | read/write on detection, SOAR, hunts, UEBA, XDR, TIP |
| `ip-blocker` | 2 | Blocks and unblocks IP addresses | `ipblock:read`, `ipblock:write` and nothing else; no other role but `org-admin` holds `ipblock` ([IP blocking](../functional/ip-blocking.md)) |
| `dns-reviewer` | 2 | Sees which names each device asked for | `dnsreview:read`, `dnsreview:write` and nothing else; no other role but `org-admin` holds `dnsreview`, and every look is audited ([DNS review](../functional/dns-review.md)) |
| `sentinel-approver` | 7 | Approves Sentinel actions | `sentinel:write` plus reads; approval is an input to the 13 controls, never a way around them; nobody approves their own proposal while another approver exists, and an API key never approves |
| `team-lead` | 14 | Team queue and SLA | read/write on tickets and findings; read on assets, risk, SLA, escalation, reports |
| `asset-owner` | 11 | Business owner | read/write on assets and tickets; read on vulnerabilities, findings, risk |
| `compliance-officer` | 21 | Controls and evidence | read/write on GRC, compliance, evidence, documents, knowledge, reports, risk register; read on audit |
| `executive` | 22 | CISO view | read across the estate and the posture dashboards, `risk:write`, `riskregister:write` (accepting a risk) but not delete |
| `auditor` | 19 | Immutable read | read only, including `audit:read`, `evidence:read`, `workflow:read`, GRC, cases, Sentinel, detection, SOAR, change, remediation |
| `service-account` | 11 | Importers, ITSM, event shippers | read/write on findings, assets, importers; `event:write`; read on products, CVEs, vulnerabilities, tickets |
| `read-only` | 11 | Baseline visibility | read on assets, products, vulnerabilities, findings, risk, risk register, tickets, reports, CVEs, compliance, dashboards |

Only `org-admin` holds the `delete` action broadly, and only `org-admin` can manage users, roles, API keys and settings. Custom roles can be created per organization for anything else.

## 4. Tenant isolation as a security control

Tenant isolation exists in two layers, with an important caveat about the first:

1. **Application layer.** Handlers filter by `organization_id` explicitly (for example `admin.py:971`, `search.py:125`). This is a coding convention, and the `db.py` docstring now says so: nothing refuses a statement without the filter; `TenantSession` is a session with the tenant bound. Since 0.41.0 (R-23) `backend/veyrs/security/tenant_guard.py` adds two guards around RLS, the real control: the production API refuses to start under a role that bypasses RLS (superuser or `BYPASSRLS`), and an ORM hook flags any statement on a strictly isolated table run with **no tenant bound** (logged with `VEYRS_DEBUG`; `tests/test_fix_auth.py` walks every GET route with it and fails on any). It does not check that a bound query also filters correctly within the tenant, nor raw `text()` SQL.
2. **Database layer (PostgreSQL RLS).** `init-db` enables **and forces** row level security and creates the policy `veyrs_tenant_isolation` on every table with an `organization_id` column except a skip list (`RLS_TABLES_SKIP`) and except tables whose tenant column is nullable, unless they are listed as pre-auth or strict-nullable (`backend/veyrs/cli.py:67-98,339-377`). The policy compares `organization_id` with `current_setting('veyrs.current_org', true)`, and `set_tenant` sets that variable transaction-locally and re-applies it on every new transaction of the session (`set_tenant`, `backend/veyrs/db.py:66-93`).

From the production schema collected on 2026-12-19 at 0.90.1 (`site/devref/data/schema.json`; 0.91.0 adds no table): 237 logical tables (236 ORM tables plus the partitioned `security_events`; the catalogue lists 266 relations because it also counts 29 daily partitions), of which 27 have no tenant column (global reference data such as `cve`, `cwe`, `kev_entries`, `compliance_controls`, installation tables such as `trusted_cas`, `web_certificates`, `job_runs`, `diagnostic_nodes`, module catalogues such as `intel_advisories` and `sbom_osv_packages`, plus `feed_runs` and `organizations`), and 207 carry the policy `veyrs_tenant_isolation` (203 strict, 4 pre-auth; the partitions carry it too). The exceptions inside the 210 tables with a tenant column:

| Class | Tables | Why |
|---|---|---|
| Skipped by `init-db` | `roles`, `compliance_frameworks` (tenant column present, deliberately not RLS) | Built-in roles and frameworks are shared; both have a nullable `organization_id` (custom roles, custom frameworks) and are isolated by the application (`RLS_TABLES_SKIP`, `cli.py:65-71`) |
| Own policies (`schema_steps/step_auth.py`, since 0.41.0) | `auth_events` | Written before a tenant is known, often with none: any session may INSERT; a session READS only its bound organization's rows; rows with no organization are readable only with `veyrs.auth_events_unattributed = 'on'` (the API sets it for platform administrators who ask). Like `audit_log` and `ai_audit_log` it also has the `veyrs_audit_prune_read`/`veyrs_audit_prune_delete` policies used by retention pruning |
| Permissive while the tenant is unbound | `users`, `refresh_tokens`, `api_keys`, `exec_agents` | Login looks up users by e-mail, refresh by token hash, API keys by prefix, agents by prefix, all before the tenant is known. With no tenant bound the row is visible; once bound, the strict predicate applies (`RLS_TABLES_PREAUTH`, `cli.py:73-96`) |
| Strict, nullable tenant column | `audit_log`, `ai_audit_log` | Isolated like the rest (`RLS_TABLES_STRICT_NULLABLE`, `cli.py:88`) |

Consequences for operators:

- **The application database role must not be a superuser and must not have `BYPASSRLS`.** A PostgreSQL superuser bypasses every policy silently. The container stack creates the role correctly (`docker/initdb.d/10-app-role.sh`); on a native install verify it with the command in [hardening.md](hardening.md).
- **Backups must use a role that can read RLS tables**, otherwise a dump is silently empty. See the recovery manual.
- A code path that forgets to call `set_tenant` before touching a credential-keyed table sees every tenant's rows in that table. The authentication code binds explicitly after identifying the user (for example `auth.py:288,378,432`).

## 5. Team scope

Team scope narrows **which assets, findings and tickets** a principal sees inside its tenant (`backend/veyrs/security/scope.py`). It is not a second tenant boundary.

**How a principal becomes restricted.** From its role grants, not from team membership (`resolve_for_user`, `scope.py:238-266`):

- Superuser: unrestricted.
- No grants at all: restricted to nothing (empty result rather than the estate).
- Any grant with `team_id IS NULL`: unrestricted. Every pre-existing grant is of this kind, so nothing changes until an administrator scopes a grant on purpose.
- Otherwise: restricted to the union of the teams named in the grants. Assets with no owning team are invisible unless the organization sets `settings.team_scope.unowned_visible = true`.
- **Joining a team does not widen visibility.** `TeamMember` answers "whose queue is this"; authorization comes from grants only.
- **API keys are never narrowed** (`_principal_from_api_key`, `deps.py:199-235`).

**Route policy** (`SCOPED_TAGS`, `EXEMPT_TAGS`, `REFUSED_TAGS`: `scope.py:52-136`; `enforce_route_policy`, `scope.py:269-286`, called by `get_principal`). When the principal is restricted, the route's OpenAPI tag decides (compared case-insensitively, so the module tags `Security orchestration`, `Remediation intelligence` and `Change management` match their lower-case entries):

| Tag set | Tags | Effect for a restricted principal |
|---|---|---|
| `SCOPED_TAGS` | assets, vulnerability management, ticketing, dashboards & reports, policies, cvss, risk register, posture dashboards | Served, filtered by team |
| `EXEMPT_TAGS` | authentication, intelligence & knowledge, threat intelligence, operations, administration, saved views | Served unfiltered (no per-asset tenant data, or filtered downstream) |
| `REFUSED_TAGS` | agents, ai, compliance, engagements, integrations, asset sources, and the module tags sbom, cloud security, identity exposure, secrets exposure, detection, cases, EASM, Attack paths, Business services, Threat intelligence platform, Threat hunting, UEBA, GRC, XDR, security orchestration, remediation intelligence, change management | 403: "reports on the whole estate and cannot be narrowed to a team" |
| any other tag | | 403 "not team-scope aware; refused rather than served unfiltered" |

A route with **no tag** is not checked by this policy (`enforce_route_policy` requires `tags` to be non-empty, `scope.py:282-286`).

> [!WARNING]
> `GET /api/v1/search` and `GET /api/v1/search/semantic` belong to the exempt tag `intelligence & knowledge`, so the router policy lets team-restricted principals through; since 0.41.0 `services/search.py` receives `principal.scope` and narrows vulnerabilities, findings, assets and tickets like the list endpoints do (risk R-03, fixed). Documents, knowledge articles and news are not team-owned and are not narrowed.

## 6. Platform administrators

Since 0.42.2 a platform administrator is either an account with `users.is_superuser` ("superuser" in the code, granted on the host) or an account holding `platform:admin` (the built-in `platform-admin` role, or `org-admin` through its wildcard) **in the home organization**, the oldest active organization (`is_platform_admin`, `backend/veyrs/security/platform.py`). API keys and restricted (enrolment-only or password-change) sessions never qualify. The administrator of another tenant holds the same wildcard and is refused.

1. The `platform_admin` dependency gates the installation-wide routes (`backend/veyrs/api/v1/updates.py:29-39`): software update, installed software, network access, trust store, web certificate, outbound proxy, the global feeds and the built-in compliance frameworks. The live route table has 43 routes behind it (40 through `updates.platform_admin`, 3 through the Intelligence+ module's `_platform_admin`).
2. `is_superuser` alone also makes `Principal.can()` true for every permission (`deps.py:68-69`) and leaves team scope unrestricted (`scope.py:246-247`); `platform:admin` does not.

A platform administrator is **not** a cross-tenant super-user at the database: the session is still bound to the administrator's own organization, so RLS applies (`deps.py:250`). Other properties: the flag is never delegated to LDAP or SSO and such accounts cannot sign in through SSO (`auth.py:327-328,1699`); it can only be granted or revoked with `python -m veyrs platform-admin --email <address> [--revoke]` on the host, which refuses to remove the last one and audits the change (`platform_admin`, `backend/veyrs/cli.py:796-843`). The `platform-admin` role, by contrast, is granted in the console like any other role.

## 7. Public and permissionless routes

The live route table (`site/devref/data/routes.json`, collected at 0.90.1) has 907 operations on 716 paths. 108 have no `require(...)` permission in their dependency tree; 43 of those are platform-admin routes, the other 65 fall into the groups below. The counts are those of 0.90.1: the routes added since (0.92.x SATOM nuclei scans; 0.93.0 API key policy, asset groups, engagement and scan-test edit and delete, outbound webhooks, notification template overrides) all carry a `require(...)` permission, except the agent route `POST /agents/self/satom` and the header form of the Sentinel feed, both listed in 7.2.

### 7.1 Public (no credential)

The authoritative list is `PUBLIC_PATHS` in `tests/test_phase10_hardening.py:219-241`, enforced by `test_every_route_is_protected` (line 249), which probes every other route anonymously and accepts only 401, 403 or 405.

| Route | Why it is public | Judgement |
|---|---|---|
| `POST /api/v1/auth/login` | Entry point | Acceptable. Per-IP limit, generic errors, lockout. |
| `POST /api/v1/auth/refresh` | The access token is expired; the refresh token is the credential | Acceptable. Reuse detection; same limit tier as login. |
| `POST /api/v1/auth/password/forgot`, `/auth/password/reset` (0.44.0) | The person cannot sign in | Acceptable. Same answer whether or not the account exists; 8-digit single-use code, 15 minutes; local accounts only; `/auth/password` rate budget. |
| `GET /api/v1/auth/sso` | Console needs to know whether to show an SSO button | Acceptable. Boolean only; does not list organizations. |
| `GET /api/v1/auth/oidc/{org_slug}/start` | Browser redirect to the IdP | Acceptable. Same 404 for unknown and unconfigured organization. Starts a flow; costs one discovery request (cached 1 h). |
| `GET /api/v1/auth/oidc/callback` | IdP redirect target | Acceptable. Requires a single-use `state` and the binder cookie set by `start` in the same browser (R-11, fixed in 0.41.0). Hidden from the OpenAPI schema. |
| `POST /api/v1/auth/oidc/exchange` | Browser swaps a one-time handoff for tokens | Acceptable. Handoff is random, single-use, 60 s. |
| `GET /healthz`, `GET /readyz` | Liveness and readiness probes, exempt from rate limiting (`EXEMPT_PATHS`, `ratelimit.py:45`) | Acceptable. `/healthz` discloses app name and version; `/readyz` discloses which dependency is down by exception class name. Keep them off the public internet where possible. |
| `GET /metrics` | Prometheus | Acceptable. Requires `Authorization: Bearer <VEYRS_METRICS_TOKEN>` (constant-time compare), 404 otherwise, always 404 in production if no token is set (`main.py:140-164`). The console vhost written by `install.sh` and the Compose console (`docker/console.conf`, `location = /metrics { return 404; }`) do not proxy it. The node's `default_server` vhost `infrastructure/nginx-veyrs-docs.conf` (port 80, not written by `install.sh`; it no longer serves the Docs Center, only redirects the retired documentation host name to `/docs-center/` of the product site) proxies `/metrics` to the API behind an nginx address allowlist of loopback and one monitoring address; that allowlist is defence in depth only, the token is the control. Exempt from rate limiting, so a leaked token allows unthrottled scraping. |
| `GET /api/v1/openapi.json` | FastAPI default | Off in production unless `VEYRS_EXPOSE_OPENAPI=true` (R-17, fixed in 0.41.0); served in development. |
| `GET /docs`, `/redoc`, `/docs/oauth2-redirect` | Swagger UI | Acceptable. Not mounted when `VEYRS_ENVIRONMENT=production` unless `VEYRS_EXPOSE_OPENAPI=true` (`expose_api_docs`, `main.py:76,85-87`). Available in `development` and `staging`, and in the container stack's default `development` mode. |

### 7.2 Authenticated by something other than a principal

| Route | Credential | Judgement |
|---|---|---|
| `POST /api/v1/integrations/itsm/{organization_slug}/{connector_slug}/inbound` | HMAC-SHA256 signature over `timestamp.body` with a per-connector secret, 5-minute timestamp window, and each verified signature accepted once (Redis replay cache, `first_delivery`; a replay answers 409, an unreachable Redis 503; SEC-09) | Acceptable. Tenant comes from the path, not the body; every failure before the signature verifies (unknown org or connector, disabled inbound, bad secret, stale timestamp, oversize body) answers the same 404, the reason going to the log only (`itsm_webhook`, `backend/veyrs/api/v1/integrations.py`); body capped at 1 MB by the application (and 128 MB by nginx), so the body is read before the cap applies. |
| `GET /api/v1/sentinel/feed/{org_slug}/blocklist.txt` (Sentinel module) | Token in `Authorization` (HTTP Basic password or Bearer; a firewall threat feed cannot sign in) | Unknown organization, wrong or unset token and a disabled feed answer the same 404; no secret in the URL. |
| `GET /api/v1/sentinel/feed/{org_slug}/{token}/blocklist.txt` (legacy) | Token in the path | Kept for FortiGates already configured with it; same 404 rule; the shipped nginx vhosts do not log this path, a proxy in front may. |
| `POST /api/v1/soar/inbound/{organization_slug}/{webhook_slug}` (SOAR module) | Per-webhook HMAC, replay refused | Acceptable. Same 401 for an unknown organization or webhook and a bad signature. |
| `POST /api/v1/agents/self/heartbeat`, `/jobs/claim`, `/jobs/{job_id}/events`, `/lease`, `/result`, `/fail`, `/inventory`, `/satom` (8 routes; `/satom` since 0.92.0) | `X-Agent-Token` | Acceptable. Separate credential type, no principal. Every route resolves the agent first; they answer 401 anonymously (covered by the route walk). |

### 7.3 Authenticated, no permission needed (self-service)

These require a valid principal but no `resource:action`, because they concern the caller's own data. Each is judged by whether it can leak or alter data beyond the caller.

| Route | Judgement |
|---|---|
| `POST /auth/logout`, `GET /auth/me`, `GET /auth/me/scope`, `GET`/`PATCH /auth/me/preferences`, `POST /auth/password` | Self only. `/auth/me/scope` reports the caller's own team scope. `/auth/password` requires the current password and charges a wrong one to the lockout budget. An enrolment-only token (organization `require_mfa`) reaches only `/auth/me`, `/auth/mfa*` and `/auth/logout`. |
| `GET /auth/mfa`, `POST /auth/mfa/enroll`, `/send-code`, `/activate`, `/recovery-codes`, `/disable` | Self only; disabling and regenerating need password and a valid code. |
| `PUT /auth/me/locale`, `GET /auth/password/policy`, `POST /auth/me/email`, `/auth/me/email/confirm` | Self only. An e-mail change needs the current password and a code sent to the new address; the old address is told. |
| `GET /system/modules`, `GET /background-jobs`, `/background-jobs/{id}`, `/result`, `POST /background-jobs/{id}/cancel` | Module switch state. Background jobs (0.68.0): a caller sees and cancels only the jobs they requested unless they are a superuser or hold `settings:admin`; only the requester can read a job's stored response, and an API key is refused on all four routes (`backend/veyrs/api/v1/background_jobs.py`). Responses that show a secret once are never stored (`SECRET_ROUTES`, `services/background_jobs.py`). Acceptable. |
| `POST /exports/section` (0.86.0) | The browser sends the rows it already shows and the route only renders them to CSV, XLSX, JSON or Word (formula guard, at most 50,000 rows); it cannot widen access because the caller already received every value through permission-checked routes. Audited as `report.exported` (`backend/veyrs/api/v1/exports.py`). Acceptable. |
| `GET /detection/alerts*`, `PATCH`, comments, bulk; `GET /soar/approvals`, `POST /soar/approvals/{id}/decide` (modules) | Checked inline by module dependencies (`_alert_reader`, `_triage_dep`, `_approver`), so the route table shows no permission. An API key cannot decide an approval (403). |
| `GET /notifications`, `POST /notifications/{id}/read`, `GET`/`PUT /notifications/preferences` | Filtered by `recipient_user_id = principal.user_id`; another user's notification answers 404 (`backend/veyrs/api/v1/tickets.py:951-1098`). Acceptable. |
| `GET /search`, `GET /search/semantic` | Permission-filtered per entity type, tenant-filtered and, since 0.41.0, team-scoped for vulnerabilities, findings, assets and tickets (`global_search`, `semantic`: `backend/veyrs/api/v1/knowledge.py:718-744`; see the warning in section 5). Acceptable. |
| `GET /reports` | Returns the catalogue annotated with what the caller may export. Acceptable. |
| `GET /reports/{slug}`, `GET /reports/{slug}/export` | The decorator has no `require`, but the handler calls `principal.require(spec.permission)` and refuses team-restricted callers; exports are audited as egress (`export_report`, `backend/veyrs/api/v1/reports.py:130-201`). Acceptable, but invisible to the route table: a reviewer reading `routes.json` alone sees them as open. |
| `GET`, `POST /saved-views`, `PATCH`, `DELETE /saved-views/{id}` | Stores a query, never a row; edits only by the owner, 404 for other users' views; API keys cannot own views. Shared views are visible to the whole organization. Acceptable. |

### 7.4 What the route table cannot show

`routes.json` records permissions declared through `require(...)`. Handlers that call `principal.require(...)` or `principal.can(...)` inline (reports, parts of `ai.py`, `admin.py`) are not in that column. Treat the generated reference as a lower bound and read the handler when auditing a route.
