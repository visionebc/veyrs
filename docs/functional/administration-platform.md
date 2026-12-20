---
title: Administration and platform settings
purpose: Document the organization-level switches and settings (scanning, ticketing mode, risk register, directory, SSO, RADIUS, secret storage) and the organization record, feature by feature.
scope: The organization and settings routes of api/v1/admin.py and the services behind them, and the background jobs API. Users, teams, roles, API keys and audit are in authentication-accounts.md; software update and platform-admin pages are in updates.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/admin.py, backend/veyrs/api/v1/schemas.py, backend/veyrs/models/tenancy.py, backend/veyrs/services/org_slug.py, backend/veyrs/security/deps.py, backend/veyrs/security/platform.py, backend/veyrs/services/scanning.py, backend/veyrs/services/ticketing_mode.py, backend/veyrs/services/risk_register_mode.py, backend/veyrs/services/ldap_auth.py, backend/veyrs/services/oidc_auth.py, backend/veyrs/services/radius_auth.py, backend/veyrs/services/secret_storage.py, backend/veyrs/security/scope.py, backend/veyrs/api/v1/background_jobs.py, backend/veyrs/services/background_jobs.py, frontend/console/app.js]
related: [functional/authentication-accounts.md, functional/updates.md, reference/configuration.md, api/reference/administration.md, security/security-architecture.md, api/guide.md]
---

# Administration and platform settings

All routes here are in the router tagged `administration` (`backend/veyrs/api/v1/admin.py:45`). The tag is exempt from team scoping (`EXEMPT_TAGS`, `security/scope.py:84-94`), so the handlers call `team_scope.refuse_if_restricted` themselves: every settings write, the slug change, and every read of the directory, SSO, RADIUS and secret-storage blocks answer 403 with an explanatory detail to a team-scoped identity. The `GET`s of the organization record, of the three mode switches and of the MFA and password policies do not refuse, because the console reads them on every page.

Per-organization settings live in the JSONB column `organizations.settings`, one block per key: `scanning`, `ticketing`, `risk_register`, `ldap`, `oidc`, `radius`, `team_scope` and, since 0.93.0, `api_key_policy` ([authentication-accounts](authentication-accounts.md#feature-api-keys)). Every service writes by **reassigning** the dictionary (`settings = dict(...); organization.settings = settings`) because SQLAlchemy does not track in-place changes of a plain dict inside JSONB.

All three mode switches (scanning, ticketing, risk register) share a pattern: `GET` is open to anyone with `settings:read` because the console reads it on every page load to decide which menu entries to paint; `PUT` needs `settings:admin` and an estate-wide grant; each change records `reason`, the previous state and is written to `audit_log`; nothing is ever deleted or migrated by flipping a switch.

Console: Settings, in four groups (`ADMIN_SECTIONS`, `frontend/console/app.js:11645-11650`; since 0.42.0 each tab is a menu entry of its own, with its own title): **Access** (users, teams, roles, departments, API keys, password policy, directory, RADIUS, single sign-on), **Data intake** (ticketing, asset sources, import teams, scanning, SATOM), **Policies & automation** (risk register) and **Platform** (organization, secret storage, installed software, network access, outbound proxy, trust store, web certificate, software update, modules, jobs (module jobs), diagnostics). The route is still `#/admin?tab=...`. Since 0.91.0 every tab has an ⓘ button beside its title (*About this section*: purpose, what you will find, what you can do), keyed `admin:<tab>` in `PAGE_HELP` (`frontend/console/app.js:891`, rendered by `decoratePageHelp`, `:1285`).

## Feature: organization record

- **What**: `GET /organization`, `PATCH /organization` (`api/v1/admin.py:65-98`).
- **Why**: name, invoicing code, default locale and timezone of the caller's own tenant. The tenant is always taken from the principal, never from the request.
- **How it works**: PATCH applies every field in `OrganizationUpdate` that was sent (`name`, `invoicing_code`, `default_locale` matching `^(en|es|de|fr|it)$` (`LOCALE_PATTERN`, `api/v1/schemas.py`; since 0.93.0 `rm`, withdrawn from the catalogs in 0.48.0, is refused with 422 here and in the user create/update schemas), `timezone`) with `setattr` and audits `organization.update` with a diff. The console tab *Settings → Organization* edits only the name and the default locale (en, es, de, fr, it) and shows the ID, creation date and slug (`frontend/console/app.js:14052-14075`); the invoicing code and the time zone can be set through the API only.
- **Permissions**: `organization:read` / `organization:write`.
- **Data**: `organizations`.
- **Errors**: 404 `organization not found`; 422 validation.
- **Slug (0.52.0)**: `PUT /organization/slug` (`settings:admin`, estate-wide; audited `organization.slug_changed`). The old slug is kept in `settings["previous_slugs"]` (5 at most) and still resolves through `services/org_slug.find` (`services/org_slug.py:40`, `KEEP = 5` at `:29`) at sign-in, forgotten password, directory JIT, SSO start, the Sentinel blocklist URL, SOAR inbound webhooks and `cli bootstrap`; an exact slug wins over an alias. 422 for a malformed slug or one that is another organization's slug or alias. `GET /organization` returns `previous_slugs`.
- **Exceptional**: since 0.41.0 `OrganizationUpdate` rejects unknown fields, so a body carrying `settings` or `is_active` answers 422. Settings blocks are changed only through their own guarded routes (`settings:admin`); `is_active` is not a tenant decision (TD-23, fixed).
- **Status**: Verified.

## Feature: organization lifecycle (active, deleted)

- **What**: `organizations.is_active` and `organizations.deleted_at` (`SoftDeleteMixin`) exist on the model (`models/tenancy.py:32-42`). No API route, console action or CLI command changes either: `OrganizationUpdate` forbids `is_active`, and `veyrs bootstrap` only creates an organization. Deactivating or retiring a tenant is a database operation on the host.
- **Effect when set in the database**: an access token of an inactive or deleted organization is refused (`security/deps.py:148`), password sign-in answers 401 for an inactive organization (`api/v1/auth.py:547`) and a refresh token is refused with reason `organization_inactive` (`api/v1/auth.py:712`). The hourly maintenance (`run_maintenance`, `services/tick.py:197`) and the module jobs iterate active organizations only (for example `features/easm/jobs.py:20`), and the platform home organization is the oldest active, non-deleted one (`security/platform.py:53`). Since 0.93.0 the API-key path refuses a key of an inactive or deleted organization too (`_principal_from_api_key`, `security/deps.py:174-193`, SEC-03); before, a key kept working until it was revoked.
- **Status**: Verified.

## Feature: active scanning switch

- **What**: `GET /scanning`, `PUT /scanning` (`api/v1/admin.py:141-191`, service `services/scanning.py`). Decides whether this tenant may run scans itself through enrolled agents; ingestion of scanner results is unaffected.
- **Why**: an operator who already owns a scanner wants VEYRS as a vulnerability management and traceability platform, not as a second prober. The switch is enforced where work is created and handed out, not only in the menu (`services/scanning.py:1-48`).
- **How it works**: state `active_scanning_enabled` (default **true**, so upgrades do not change behaviour), `explicit` (was it ever set), `reason`, `changed_at`, `changed_by_id`. `GET` adds `queued_jobs`. `PUT` body: `active_scanning_enabled`, `reason`, `cancel_queued_jobs` (default true; ignored when enabling). Turning it off cancels `queued` agent jobs one by one through `agents.cancel_job` so each cancellation is audited and has its own event; leased/running jobs are left alone (`cancel_queued`, `scanning.py:117-146`). Enforcement points (`queue_job`, `claim_next` and `enroll` refuse; heartbeat, results, inventory and imports stay open) are tabled with their reasons in the [Administrator Guide](../ADMIN_GUIDE.md#what-off-actually-refuses) (code table in `scanning.py:13-31`, agent side in [agents](agents.md)).
- **Permissions**: `settings:read` (GET), `settings:admin` (PUT), estate-wide grant only.
- **Data**: `organizations.settings["scanning"]`, `agent_jobs`, `agent_job_events`, `audit_log` (`organization.scanning_mode_changed`).
- **Errors**: 403 team-scoped identity; 422 body; refusals elsewhere raise `ScanningDisabled` (mapped by the agent routes, see [agents](agents.md)).
- **Status**: Verified. `GET` returns `active_scanning_enabled, changed_at, changed_by_id, reason, explicit` (`state`, `services/scanning.py:79-91`) plus `queued_jobs`. Test: `tests/test_phase34_inventory_and_scanning.py`.

## Feature: ticketing mode (internal queue or external ITSM)

- **What**: `GET /ticketing`, `PUT /ticketing` (`api/v1/admin.py:326-395`, `services/ticketing_mode.py`). Chooses which system owns remediation work: the built-in tickets, or one ITSM connector (Jira, ServiceNow etc., see [integrations](integrations.md)).
- **How it works**: `mode` is `internal` (default) or `external`. External requires a `connector_id` of this organization (`validate`, `services/ticketing_mode.py:187-206`; `set_mode`, `:209`). The connector need not be enabled yet: `state()["usable"]` reports it, and a mode with a missing/disabled connector is reported as broken, not silently treated as internal. Nothing is migrated or closed; existing internal tickets stay transitionable. The audit entry records `open_internal_tickets` at the moment of the flip. The service guards ticket creation paths through `require_internal` (`services/ticketing_mode.py:173`), which raises `TicketingModeError`.
- **Permissions**: `settings:read`, `settings:admin` (estate-wide).
- **Data**: `organizations.settings["ticketing"]`, `itsm_connectors`, `tickets`, `audit_log` (`organization.ticketing_mode_changed`).
- **Errors**: 403 team-scoped; 422 `mode must be one of internal, external`, `external ticketing needs a connector`, `connector not found in this organization`.
- **Status**: Verified. `GET` returns `mode, connector_id, connector_name, connector_system, connector_enabled, usable, changed_at, changed_by_id, reason, explicit, open_internal_tickets` (`services/ticketing_mode.py:124-141`). Test: `tests/test_phase45_ticketing_mode.py`.

## Feature: risk register switch

- **What**: `GET /risk-register`, `PUT /risk-register` (`api/v1/admin.py:397-461`, `services/risk_register_mode.py`).
- **How it works**: `enabled` defaults to **true**. With it off, `POST/PATCH/DELETE /risks`, RACI and link writes answer 409 (`RiskRegisterDisabled`), while reads of existing entries and `/risks/summary` stay open, so records written earlier remain evidence (table in `risk_register_mode.py:8-33`). The audit entry records `entries` and `open_entries` at the flip. Detail of the register itself is in [risk-register](risk-register.md).
- **Permissions**: `settings:read`, `settings:admin` (estate-wide).
- **Data**: `organizations.settings["risk_register"]`, `risk_entries`, `audit_log` (`organization.risk_register_changed`).
- **Errors**: 403 team-scoped.
- **Status**: Verified. `GET` returns `enabled, changed_at, changed_by_id, reason, explicit, entries, open_entries` (`services/risk_register_mode.py:98-114`).

## Feature: OIDC, LDAP, RADIUS configuration

- **What**: for each method a `GET` (redacted state), a `PUT` (configure) and a `POST .../test`: `/ldap`, `/ldap/test`, `/oidc`, `/oidc/test`, `/radius`, `/radius/test` (`api/v1/admin.py:463-680`). Runtime behaviour is in [authentication-accounts](authentication-accounts.md).
- **Why**: these decide who can sign in. They are therefore **not** read-open: the payload names hosts, the service-account DN and the group-to-role map, which is a map of how to become an administrator (`get_ldap` docstring, `api/v1/admin.py:464-476`).
- **How it works**:
  - Updates use `exclude_unset`: an absent key means "leave as is". Secrets (`bind_password`, `client_secret`, `secret`) are optional on update; absent keeps the stored one. LDAP additionally has `clear_bind_password`. Secrets are encrypted with `security/secrets.py` and never returned; the state exposes `*_set` booleans (`client_secret_set`, `secret_set`).
  - `validate` returns all problems at once, joined in a 422. LDAP refuses an unencrypted connection (no LDAPS and no StartTLS) when enabling, requires service-account DN, base DN, `{username}` in the filter, timeout 1-60, at most 100 group mappings, and since 0.93.0 (SEC-16) refuses turning certificate verification off when `VEYRS_ENVIRONMENT` is `production` (add the directory's CA to the trust store instead; a configuration saved before keeps working and logs a warning on every bind) (`validate`, `ldap_auth.py:245-320`). OIDC requires https issuer, a redirect URI that ends in `/api/v1/auth/oidc/callback`, `openid` scope, and a client secret to enable (`oidc_auth.py:120-170`). RADIUS allows at most four servers, timeout 1-120, retries 0-3, `role_attribute` empty/`Class`/`Filter-Id` (`radius_auth.py:290-317`).
  - `test` endpoints diagnose the **saved** configuration, step by step, and never 500 on a bad directory: LDAP steps `library, configuration, bind, search base, user lookup` (`test_connection`, `ldap_auth.py:715`); OIDC steps `configuration, discovery, signing keys, PKCE S256` (`test_discovery`, `oidc_auth.py:442`); RADIUS performs a real exchange with a test account and optional `code` for a challenge, and audits `organization.radius_tested` (the audit records the user name, never the password) (`test_radius`, `api/v1/admin.py:661-677`).
  - Changes are audited as `organization.directory_configured`, `organization.oidc_configured`, `organization.radius_configured`; diffs are taken over the redacted state so a secret cannot reach the log.
- **Permissions**: `settings:admin`, estate-wide grant only (all GET/PUT/POST).
- **Data**: `organizations.settings["ldap"|"oidc"|"radius"]`, `audit_log`.
- **Dependencies**: `ldap3` package (LDAP), outbound HTTPS to the issuer (OIDC; discovery, keys and the token endpoint pass the outbound guard since 0.93.0), UDP to RADIUS servers, Redis for OIDC flow state and RADIUS challenges, encryption key or vault (`secret_storage`).
- **Errors**: 403 team-scoped; 422 `validate` problems (semicolon separated).
- **Exceptional**: a platform superuser is never authenticated through LDAP, RADIUS or SSO, so the break-glass account can repair a bad configuration.
- **Status**: Verified in code (`tests/test_phase41_directory_auth.py`, `test_phase57_radius.py`, `test_phase58_oidc.py`).

## Feature: secret storage status

- **What**: `GET /secret-storage` (`api/v1/admin.py:683-703`, `status`, `services/secret_storage.py:272`). Read-only page: storage mode (`local`, `mirror`, `vault`), vault health, per-column counts of where this organization's encrypted credentials live, and the next suggested command.
- **Why**: credentials (`*_enc` columns, `users.mfa_secret`, and the LDAP bind password, RADIUS secret and OIDC client secret inside `organizations.settings`) can be kept as local ciphertext or in an external vault. Since 0.93.0 the registry also lists the optional modules' token columns (counted only once their table exists) and the installation-wide secrets (web certificate key, git update token, outbound proxy password, Intelligence+ credentials), which the CLI migrates and re-keys; this page counts the organization's own columns only (`TENANT_LABELS`, `GLOBAL_COLUMNS`, `INSTALLATION_SECRETS`, `services/secret_storage.py`). Moving them is a platform operation, so there is deliberately **no PUT**: `web_migration` is always false.
- **How it works**: `status` probes the vault (`secret_vault.probe`) and counts each registered column by kind (`local, mirror, vault, empty, unknown`) with the tenant bound, because the tables are RLS-forced and an unbound read would silently report zero. The registry `COLUMNS` is enforced by a test so a new `*_enc` column cannot be missed. The CLI commands returned in `commands` are `veyrs secrets status`, `migrate --to mirror|vault|local [--apply]`, `gc --apply`, `rekey --apply` (`COMMANDS`, `secret_storage.py:112`). Configuration of the backend is through `VEYRS_SECRET_BACKEND` and `VEYRS_VAULT_*` ([configuration reference](../reference/configuration.md)).
- **Permissions**: `settings:admin`, estate-wide.
- **Data**: all `*_enc` columns (read for counts), vault (HTTP).
- **Errors**: 403 team-scoped. Unreadable credentials elsewhere in the API produce the global `503 secret_storage_unavailable` (see [guide](../api/guide.md#error-envelope)).
- **Status**: Verified. Test: `tests/test_phase48_secret_vault.py`, `tests/test_secret_rekey.py`.

## Feature: team-scope guardrail (settings block)

- **What**: not a route. `organizations.settings["team_scope"]["unowned_visible"]` (default false) makes assets and findings with no owning team visible to team-scoped identities (`security/scope.py:23-30`, read at `:257`). Since 0.41.0 `PATCH /organization` refuses a `settings` field (422), so the flag can only be changed in the database; there is no endpoint or console control.
- **Status**: Verified; no dedicated UI or endpoint.

## Feature: background jobs (0.68.0)

- **What**: every write the console makes (`POST`/`PUT`/`PATCH`/`DELETE` sent with `Prefer: respond-async`, RFC 7240) runs as a background job. `BackgroundJobMiddleware` (`services/background_jobs.py:251`) records a `background_jobs` row, answers **202** with the job id at once, runs the same request (same route, permissions and audit) in the background of the same process and keeps its response (`services/background_jobs.py:1-29`). Before anything is recorded or buffered, the bearer token is checked exactly as `get_principal` checks it (0.93.0, SEC-07: account active and not locked, token not revoked by logout or a password change, organization active); a token that fails runs as an ordinary request and answers 401, with no job row. Requests without the preference (agents, API keys, scripts) run as before; `/auth/*` and the jobs API never become jobs (`SYNC_PREFIXES`, `:50`); a body over 64 MiB runs as an ordinary request.
- **Routes**: `GET /background-jobs` (yours; everybody's for `settings:admin` or a superuser), `GET /background-jobs/{job_id}`, `GET /background-jobs/{job_id}/result` (the original response, replayed with its status code), `POST /background-jobs/{job_id}/cancel` (audited `background_job.cancel`) (`api/v1/background_jobs.py:56-104`). Another person's job is 404 unless the caller sees all.
- **How it works**: stopping is cooperative: `cancel` sets `cancel_requested`, and the next `checkpoint()` (every NetBox page, `services/netbox_reader.py:89`; every 250 staged asset-source records, `services/cmdb.py:1508`; every 250 imported findings, `services/importers/base.py:891`; the OS-to-CVE matching after a sync) raises, so nothing the request did is committed. A process that stops writing its heartbeat (restart, update) leaves its jobs `interrupted` after `STALE_SECONDS` (60). Jobs are kept `KEEP_DAYS` (14).
- **Console**: an action still running after a second shows *Running as a job. Open in Jobs* (0.74.0), linking to `#/jobs?id=<id>` (`frontend/console/app.js:196`). The Jobs page lists state, progress, duration (milliseconds under a second since 0.74.0) and outcome; since 0.85.1 it opens from an icon beside Settings at the foot of the sidebar (`side`, `frontend/console/app.js:2071`; route `jobs` at `:4776`). *Settings → Module jobs* is a different page: the optional modules' scheduled jobs.
- **Data**: `background_jobs` (tenant data, RLS).
- **Status**: Verified. Tests: `tests/test_background_jobs_0680.py`, `tests/test_job_link_0740.py`.

## Route coverage

Covered here: `GET/PATCH /organization`, `PUT /organization/slug`, `GET/PUT /scanning`, `GET/PUT /ticketing`, `GET/PUT /risk-register`, `GET/PUT /ldap`, `POST /ldap/test`, `GET/PUT /oidc`, `POST /oidc/test`, `GET/PUT /radius`, `POST /radius/test`, `GET /secret-storage` (19 routes), and the 4 `/background-jobs` routes. `GET/PUT /mfa-policy` and `GET/PUT /password-policy` are in [authentication-accounts](authentication-accounts.md); `/admin/updates*` and `/admin/system/*` are in [updates](updates.md).
