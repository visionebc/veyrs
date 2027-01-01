---
title: Security architecture and code-level audit
purpose: Locate every security control in the code, judge what each one does and does not guarantee, and act on the numbered findings.
scope: Authentication, sessions, authorization, tenant isolation, API edge, input handling, SQL, CSRF/XSS, secrets, certificates, privileged operations, audit logging and every unauthenticated route. Not covered - infrastructure outside the repository (fleet reverse proxy, PostgreSQL host configuration, production .env), the 1,000+ console innerHTML sinks one by one, third-party dependency CVEs.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/security/auth.py, backend/veyrs/security/deps.py, backend/veyrs/security/permissions.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/lockout.py, backend/veyrs/security/tenant_guard.py, backend/veyrs/security/platform.py, backend/veyrs/security/agent_auth.py, backend/veyrs/security/scope.py, backend/veyrs/security/secrets.py, backend/veyrs/security/mfa.py, backend/veyrs/security/mfa_delivery.py, backend/veyrs/security/account_codes.py, backend/veyrs/api/v1/auth.py, backend/veyrs/api/v1/admin.py, backend/veyrs/api/v1/updates.py, backend/veyrs/api/v1/integrations.py, backend/veyrs/api/v1/background_jobs.py, backend/veyrs/api/v1/reports.py, backend/veyrs/features/soar/api.py, backend/veyrs/features/sentinel/api.py, backend/veyrs/features/sentinel/feed.py, backend/veyrs/main.py, backend/veyrs/config.py, backend/veyrs/db.py, backend/veyrs/cli.py, backend/veyrs/observability.py, backend/veyrs/services/audit.py, backend/veyrs/services/background_jobs.py, backend/veyrs/services/updates.py, backend/veyrs/services/oidc_auth.py, backend/veyrs/services/ldap_auth.py, backend/veyrs/services/itsm_inbound.py, backend/veyrs/services/net_guard.py, backend/veyrs/services/xmlsafe.py, backend/veyrs/services/web_tls.py, backend/veyrs/services/agents.py, backend/veyrs/services/retention.py, backend/veyrs/schema_steps/step_auth.py, backend/veyrs/features/events/vql/dialects.py, frontend/console/app.js, infrastructure/nginx-veyrs-console.conf, infrastructure/nginx-veyrs-docs.conf, infrastructure/nginx-veyrs-web.conf, backend/veyrs/services/outbound_proxy.py, scripts/migrate-service-user.sh, infrastructure/systemd/veyrs-api.service, integrations/systemd/veyrs-intel-sync.service, infrastructure/systemd/veyrs-digest.service, infrastructure/backup/veyrs-pgdump.sh, scripts/veyrs-updater.sh, scripts/sync-intel.sh, site/devref/data/routes.json, site/devref/data/schema.json]
related: [dev/architecture.md, dev/processes.md, dev/api.md, dev/database.md, security/security-architecture.md, security/authentication.md, security/authorization.md, security/hardening.md, security/risk-register.md, security/sentinel-isolation.md, THREAT_MODEL.md]
---

# Security architecture and code-level audit

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Method: every control below was read in the code at the cited function; route facts come from `routes.json` (907 operations, the live FastAPI table) and RLS facts from `schema.json` (the production catalogue). Nothing was executed against a running system. A control that exists is described as "present", never as "secure".

## Summary

| Area | Control (where) | Status |
|---|---|---|
| Passwords | Argon2id, `argon2-cffi` defaults (`hash_password`) | Verified |
| Access tokens | HS256/384/512 JWT, 30 min, `tv` version claim (`create_access_token`) | Verified |
| Refresh tokens | Opaque, SHA-256 at rest, rotation with family reuse detection (`refresh`) | Verified |
| API keys | `veyrs_<prefix>_<secret>`, Argon2 hash, scopes capped at creation (`create_api_key`) | Verified; since 0.93.0 a key acts for its creator: refused once the creator is deactivated, scopes intersected with the creator's current permissions, expiry capped by the organization's API key policy (SEC-03 fixed) |
| MFA | TOTP with replay guard, e-mail/Telegram codes, recovery codes (`_second_factor_ok`) | Verified; since 0.93.0 an SSO sign-in without a provider-reported second factor meets the organization's MFA requirement locally (SEC-04 fixed) |
| Lockout | Per-source back-off + per-account tripwire (`lockout.charge`) | Verified; depends on a real client address (SEC-02) |
| RBAC | 51 resources x 4 actions = 204 permissions, 15 built-in roles (`permissions.py`) | Verified |
| Tenant isolation | PostgreSQL RLS, `FORCE` on 207 tables, the `security_events` parent and its 29 partitions (`init_db`) | Verified from catalogue |
| Rate limiting | Two tiers, Redis or in-process (`RateLimitMiddleware`) | Verified; SSO routes on the strict tier since 0.93.0 (SEC-18 fixed); keyed on proxy address when misconfigured (SEC-02) |
| Secrets at rest | Fernet envelope, optional vault (`encrypt`) | Verified |
| Privileged updates | Root updater driven by a spool file (`put_git_source`) | Verified; since 0.93.0 a console git repository installs only tags signed by host-controlled signers (SEC-01 fixed) |
| Audit | `audit_log`, `auth_events`, `ai_audit_log`, append-only trigger (`audit.record`) | Verified; fail-open for ordinary actions, fail-closed for security-relevant ones since 0.93.0 (SEC-15 fixed) |

Route population (computed from `routes.json`, collected before 0.93.0; the header feed route added in 0.93.0 is listed separately [below](#operations-without-an-authenticated-principal)): 886 operations depend on `get_principal`, 7 on `get_agent`, 14 on neither (reviewed in [Operations without an authenticated principal](#operations-without-an-authenticated-principal)). Of the 886, 799 carry a `require()` permission, 43 only the `platform_admin` dependency and 44 no route-level permission (own-account routes, or a check inside the handler; see [Authorization](#authorization)).

## Security boundaries

```mermaid
flowchart LR
  subgraph Internet["Untrusted callers"]
    B["Browser console<br/>Bearer in localStorage"]
    W["Webhook senders<br/>HMAC"]
    FG["FortiGate<br/>feed token in header (or legacy URL)"]
    AG["Scan agent<br/>X-Agent-Token"]
  end
  FP["Fleet reverse proxy<br/>TLS termination"]
  subgraph Node["App node"]
    NG["nginx :80/:443<br/>CSP, HSTS, 128m body cap"]
    subgraph API["uvicorn as user veyrs, 127.0.0.1:8000"]
      MW["CORS -> RequestContext -> RateLimit -> BackgroundJob"]
      DEP["get_principal / get_agent<br/>require(), team scope"]
    end
    ROOT["Root units: updater, tls-sync,<br/>modules-sync"]
    RESP["veyrs-responder<br/>user veyrs-responder"]
    SPOOL[("update spool<br/>0770 root:veyrs")]
  end
  DB[("PostgreSQL<br/>RLS FORCE, role = table owner")]
  RD[("Redis<br/>rate limit, MFA codes, OIDC flows")]
  B --> FP --> NG --> MW --> DEP --> DB
  W --> FP
  FG --> FP
  AG --> FP
  MW --> RD
  DEP --> SPOOL --> ROOT
  ROOT --> DB
  RESP --> DB
  click DEP "dev-f-backend-veyrs-security-deps-py.html#fn-get_principal"
  click MW "dev-f-backend-veyrs-main-py.html#fn-create_app"
  click SPOOL "dev-f-backend-veyrs-services-updates-py.html#fn-git_source"
  click RESP "dev-f-backend-veyrs-features-sentinel-responder-py.html#fn-run_cli"
```

The zone model and its narrative are owned by [security architecture](../security/security-architecture.md#trust-boundaries); this diagram adds the privilege boundaries (root units, spool, responder). Trust boundaries that matter, each with the code that enforces it:

| Boundary | Crossing | Enforcement | Judgement |
|---|---|---|---|
| Internet to nginx | every request | fleet proxy (outside repo), nginx headers (nginx-veyrs-console.conf) | Needs manual verification of the proxy |
| nginx to uvicorn | loopback only | `--host 127.0.0.1`, `--forwarded-allow-ips=${VEYRS_FORWARDED_ALLOW_IPS}` (veyrs-api.service) | Client address correctness depends on `.env` (SEC-02) |
| API process to OS | none intended | `User=veyrs`, `ProtectSystem=strict`, empty capability set, `ReadWritePaths` = `var/` + spool | Verified in unit file |
| API to root | spool file, DB rows read by root units | `veyrs-updater.sh`, `web_tls.render` (fixed templates) | A console git repository needs host-controlled signers since 0.93.0 (SEC-01 fixed); the intelligence and digest timers run as `veyrs` (SEC-05 fixed) |
| API to WAF devices | `sentinel_actions` rows only | responder is a separate user with `LoadCredential=` ([sentinel-isolation](../security/sentinel-isolation.md)) | Verified in unit file |
| Tenant to tenant | every query | RLS + `set_tenant` per request | Verified from catalogue; the API's role owns no table once the SEC-08 split is applied (0.94.0) |

## Authentication

### Credential types

| Credential | Transport | Resolver | Result |
|---|---|---|---|
| JWT access token | `Authorization: Bearer` | `_principal_from_jwt` | `Principal(kind="user")` |
| API key | `X-API-Key` (wins over Bearer) | `_principal_from_api_key` | `Principal(kind="apikey")`, never team-scoped |
| Agent token | `X-Agent-Token` | `get_agent` -> `agents.authenticate` | `ExecAgent`, never a `Principal` |
| Agent lease | `X-Agent-Lease` header only (the `?lease_token=` query form was removed in 0.93.0, SEC-10) | `lease_token`, `verify_lease` | per-job write right |
| Webhook HMAC | `X-VEYRS-Signature` + `X-VEYRS-Timestamp` | `itsm_inbound.verify_signature`, `inbound_webhook` | tenant from the URL path |
| Feed token | `Authorization: Bearer` or HTTP Basic password (`feed_public_header`, 0.93.0), or the legacy URL path segment | `feed.token_ok` | read-only blocklist |
| Metrics token | `Authorization: Bearer` | `create_app.<locals>.metrics` | 404 on mismatch |

### Passwords

- `hash_password` (`auth.py:54`) refuses fewer than `password_min_length` (default 12, `config.py:67`) characters, then `PasswordHasher().hash`. Organization policy adds rules through `password_policy` via `_policy_or_422`.
- `verify_password` burns one Argon2 hash when the account has no local password; `login` also calls it for an unknown identifier (`auth.py:528`), so the miss path costs comparable time. **Verified.**
- Rehash on login only for `credential == "local"` (`api/v1/auth.py:693`), so a directory password is never copied into `password_hash`. **Verified.**

### Sign-in order (`login`, `_check_credential`)

The decision flow and its rationale are owned by [authentication](../security/authentication.md#sign-in-paths-in-order); the code-level facts:

- A platform superuser is never delegated to LDAP/RADIUS (`backend/veyrs/api/v1/auth.py:332`) and is refused by SSO (oidc_callback at `backend/veyrs/api/v1/auth.py:1731`, oidc_exchange at `:1559`). **Verified.**
- An unreachable directory returns `directory_unavailable`, still a 401, still charged to the lockout budget (`auth.py:574-584`). **Verified.**
- Inactive user/org is checked after the password, with the same generic 401 (`auth.py:584-591`). **Verified.**

### JWT access tokens

- Claims: `sub`, `org`, `perms`, `su`, `aud=veyrs:access`, `iss=VEYRS`, `iat`, `exp`, `jti`, `tv`, optional `scp` (`create_access_token`, `backend/veyrs/security/auth.py:82-111`). The signing key is the `secret_key` setting, at least 32 characters (`backend/veyrs/config.py:266-271`). `perms` and `su` are informational: authorization reads permissions and the superuser flag from the database on every request, never from these claims (`_principal_from_jwt`).
- `decode_access_token` pins the algorithm list to the configured one, checks audience and issuer; `verify_iat` is off.
- `_principal_from_jwt` reloads the user each request: inactive, deleted, locked, wrong `tv`, inactive org -> 401. Permissions come from the database (`effective_permissions`), never from `perms`. **Verified.**
- `scp=mfa_enroll` reaches only the enrolment route set and `scp=password_change` only the password-change route set; an unknown `scp` is refused (`backend/veyrs/security/deps.py:166-171`; the route sets at `backend/veyrs/security/deps.py:268-278`). The match is on the routed template, not the raw URL (`_refuse_outside`). **Verified.**
- A token whose `org` differs from the user's own organization is refused, superuser or not (`deps.py:156`; the superuser exception was removed in 0.93.0, SEC-17). Every token is minted by `_issue`, `_issue_enrollment` or `_issue_password_change` with `user.organization_id`. Test: `test_a_token_for_another_tenant_is_refused`. **Verified.**

### Sessions: refresh, logout, revocation

- Refresh token = `secrets.token_urlsafe(48)`, stored as SHA-256 (`new_refresh_token`), default life 14 days (`refresh_token_days`, `backend/veyrs/config.py:71`), row in refresh_tokens with `family_id`, `auth_method`, IP, user agent.
- `refresh`: unknown -> 401; already revoked -> revoke the whole family (`auth.py:741-752`); expired -> revoke; user inactive, org inactive, MFA newly required (for every session without a second factor: `password` and, since 0.93.0, `sso`; `mfa` and `sso_mfa` pass, `auth.py:782`), password expired -> revoke + 401. The row is read `FOR UPDATE`, so one token cannot be spent twice at the same moment. A lock does not stop a refresh. Success revokes the presented row and issues a new one in the same family. **Verified.**
- `end_sessions` bumps `users.token_version` and revokes every refresh row. Called by `logout`, `change_password`, `password_reset`, and the admin user routes (`admin.py:1004`, `:986`, `:1039`, `:1097`). It does not touch the API key table; since 0.93.0 a key of a deactivated or deleted creator is refused at request time instead (SEC-03, [API keys](#api-keys)).
- Lockout does not bump `token_version` (`auth.py:13-15` docstring): a guesser cannot sign the owner out.

### Lockout and credential throttling (`lockout.py`)

| Layer | Key | Rule | Storage |
|---|---|---|---|
| Per source | `veyrs:lockout:<user>:<gen>:<sha256(ip)[:24]>` (IPv6: its /64) | 5 free failures, then wait 30 s doubling to 15 min; remembered 24 h | Redis |
| Per account | `users.failed_logins`, `locked_until` | only a source's free failures count; 20 -> lock 1 min doubling to 1 h | PostgreSQL, SQL increment |
| Exemption | `VEYRS_LOCKOUT_EXEMPT_NETWORKS` | exempt from the account lock only | config |

`charge` is called for wrong passwords, wrong MFA codes, wrong current passwords on `/auth/password`, `/auth/me/email`, `/auth/mfa/enroll`, `/auth/mfa/disable`, `/auth/mfa/recovery-codes` (`_verify_password_or_charge`) and wrong e-mail-change codes. Without Redis every failure counts toward the account layer. `ip` is `request.client.host` (`_client`); if that is the fleet proxy for everyone, "per source" means "per installation" (SEC-02).

### MFA and other factors

| Method | Code | Guess bound | Storage |
|---|---|---|---|
| TOTP (RFC 6238, SHA-1, 6 digits, +/-1 step) | `mfa.verify` | lockout budget; replay refused by `mfa_last_step` | `users.mfa_secret` Fernet-sealed (`mfa.seal`) |
| E-mail / Telegram code (6 digits, `mfa_code_ttl` 300 s) | `mfa_delivery.issue`, `check` | 5 tries per code (atomic INCR), 1 send / 30 s, 6 / 15 min | Redis, SHA-256(user:code) |
| Recovery codes (10 x 12 chars) | `use_recovery_code` | lockout budget | `users.mfa_recovery_codes` SHA-256 |
| RADIUS Access-Challenge | `radius_auth.answer_challenge` | RADIUS server | Redis challenge id, single use |
| OIDC `amr` | `oidc_auth.finish`, `mfa_asserted` | IdP | enforced by `finish` when `require_mfa_amr`; otherwise recorded in the hand-off and read by `oidc_exchange` (0.93.0) |

- Fail closed: an enabled TOTP whose secret cannot be unsealed refuses the login (`mfa.unseal`, `auth.py:635-650`); a Redis error in code checking returns "no" (`auth.py:1383-1386`). **Verified.**
- Disable and recovery-code replacement need password **and** a code (`mfa_disable`). **Verified.**
- Organization policy: `mfa_policy.required_for` gates password logins, SSO exchanges and refreshes. Since 0.93.0 (SEC-04) an SSO exchange whose provider reported no second factor in `amr` opens enrolment only when the user has no local factor, asks for the local code (401 `mfa_required`, hand-off restored for one more try) when it has one, and issues `auth_method="sso_mfa"` only with a factor (`auth.py:1742-1777`); a refresh of a plain `sso` session ends it when the organization requires MFA (`auth.py:782`). Test: `test_org_mfa_without_a_factor_opens_enrolment_only`. **Verified.**

### Directory and federated sign-in

| Source | Code | Controls present |
|---|---|---|
| LDAP / AD | `ldap_auth.authenticate` | `escape_filter_chars` on the identifier (`_escape`); TLS required when enabled (`validate`, `ldap_auth.py:272`); certificate verification can be switched off per org only outside production since 0.93.0 (`validate`, `ldap_auth.py:286`; a setting saved earlier keeps working with a warning, `ldap_auth.py:438`); DN identity match (_identity_matches); JIT off by default, default roles empty |
| RADIUS | `radius_auth.authenticate` | response authenticator verified (`verify_response`); secret Fernet-sealed |
| OIDC | `oidc_auth.start` / `finish` / `verify_id_token` | discovery, keys and the discovery-named token endpoint pass `net_guard.check_url` (`_guard`, 0.93.0); PKCE S256, nonce, single-use `state` in Redis, browser-binding cookie (HttpOnly, SameSite=Lax, path `/api/v1/auth/oidc`), asymmetric algorithms only, `at_hash`, `email_verified is True`, one-time hand-off code bound to the same cookie |

Directory/RADIUS/OIDC role sync (`_sync_directory_roles`) only adds/removes rows with `origin="directory"` and always estate-wide (`team_id=None`).

### Account recovery and e-mail change

`password_forgot` always answers 202; only a unique, active, local account of an org with `self_service_reset` gets an 8-digit code (`account_codes.issue`, 15 min, 5 tries, Redis, fail closed). `password_reset` answers one 400 for every failure and ends all sessions on success. E-mail change requires the current password, sends the code to the new address, notifies the old one (`email_change_confirm`). **Verified.**

### API keys

`new_api_key`: prefix `token_hex(4)`, secret `token_urlsafe(32)`, Argon2 hash of the secret. `create_api_key` needs `apikey:write`, refuses scopes beyond the creator's permissions (`admin.py:1515-1521`), default expiry 365 days. Since 0.93.0 the expiry is capped at 365 days (`API_KEY_MAX_DAYS`, `admin.py:1458`; `null` becomes 365, longer is 422, `admin.py:1523`) unless the organization's API key policy allows keys without expiry (`get_api_key_policy` / `set_api_key_policy`, `GET|PUT /api/v1/api-key-policy`, `settings:admin`, estate-wide grants only, audited). _principal_from_api_key checks `revoked_at` and `expires_at` (`ApiKey.is_usable`) and, since 0.93.0, the creator: a missing, inactive, deleted or moved creator or an inactive organization is 401, and the key's permissions are its scopes intersected with the creator's current `effective_permissions` (`deps.py:209-222`; SEC-03). A key issued without expiry before the policy existed keeps working. Tests: `test_a_key_dies_with_its_creator`, `test_a_key_never_holds_more_than_its_creator_now`. API keys are never platform administrators (`is_platform_admin`).

### Agents and enrolment

Agent tokens use the scheme word `veyrsagent`, so `split_api_key` rejects them outright (`new_agent_token`). Enrolment, rotation, tool toggles: `agent:admin` (`enroll_agent`). An agent reaches only `/agents/self/*` (7 operations); claim re-authorises target and tool (`claim_next`); writes require the lease, read from the `X-Agent-Lease` header only (`lease_token`, `agent_auth.py:86`; the query form was removed in 0.93.0, SEC-10) and compared in constant time (`verify_lease`). A disabled agent gets 403, not 401 (`backend/veyrs/security/agent_auth.py:52-59`). The reference agent rebuilds argv locally from a tool template and its own allowlist (agent docstring). **Verified.** "Enrolment routes" in the MFA sense are `ENROLLMENT_ROUTES` (`deps.py:268`).

## User management

| Operation | Route permission | Code | Guard |
|---|---|---|---|
| Grant roles | `user:write` / `role:admin` | `_assign_roles` | nobody but a superuser grants a role exceeding own permissions, `role:admin` included since 0.93.0; `platform:admin` in the home organization only by a platform administrator (`_within_ceiling`, `admin.py:895`); team must belong to the tenant |
| Narrow grants to teams | `role:admin` | `set_user_scope` | caller cannot narrow own grants |
| Custom roles | `role:admin` | `create_role`, `update_role` | permission strings validated; built-ins immutable; since 0.93.0 the same ceiling caps the permissions a create (`admin.py:1408`) or an edit adds (`admin.py:1441`) (SEC-06 fixed) |
| Deactivate | `user:delete` | `delete_user` | not self; soft delete + `end_sessions`; the user's API keys stop authenticating at the next request (`_principal_from_api_key`) |
| Superuser flag | host only | `platform_admin` (CLI) | no API path sets `is_superuser` |
| Unlock | host only | `lockout.unlock` via `veyrs unlock --email` (`mfa_admin.unlock`, audited `user.unlock_by_operator`) | bumps the per-source generation; otherwise the lock lapses at `locked_until` and the next successful sign-in resets the counters (`succeeded`); no API route or console action unlocks |

## Roles and permissions

`permissions.py`: `RESOURCES` has **50** entries (`permissions.py:9-25`), `ACTIONS` 4, `ALL_PERMISSIONS` **200**; wildcards `resource:*` and `*:*`. Unknown strings fail at import in `require` and `validate_builtins`. **Verified** (counted by importing the module).

The 15 built-in roles (`BUILTIN_ROLES`), their concrete permission counts and personas are listed in [authorization, built-in roles](../security/authorization.md#3-built-in-roles); the escalation guards in [authorization](../security/authorization.md#privilege-escalation-guards).

## Authorization

- `require` -> `Principal.require` -> `Principal.can`: `is_superuser or permission in permissions`; 403 `missing permission: X`.
- Platform administrator (`is_platform_admin`): `kind=="user"`, no restriction, and either `is_superuser` or `platform:admin` in the **home organization** = oldest active organization (`home_organization_id`, 60 s cache). Route dependency: `platform_admin` on 43 operations (updates, software, network, trust store, outbound proxy, web certificate, modules, jobs, diagnostics).
- Team scope (`scope.py`): `resolve_for_user` restricts only when every grant has a `team_id`; `enforce_route_policy` refuses routes tagged in `REFUSED_TAGS` and any tag outside `SCOPED_TAGS | EXEMPT_TAGS` (fail closed); scoped routers filter with `assets` / `findings` / `tickets`; estate-wide actions call `refuse_if_restricted`. Superusers and API keys are never restricted.
- Module guard: a disabled module answers 404 before authorization (`module_guard`).

The 44 authenticated operations without a route-level permission, grouped:

| Group | Operations | Where the check is |
|---|---|---|
| Own account (`/auth/me*`, `/auth/password*`, `/auth/mfa*`, logout) | 16 | the principal's own user row |
| Notifications, saved views | 8 | rows filtered by `user_id` / owner |
| `/background-jobs*` | 4 | `_job`: requester, or `settings:admin`; result only to the requester |
| `/reports`, `/reports/{slug}`, `/reports/{slug}/export` | 3 | `build_report`: `principal.require(spec.permission)` in the handler |
| `/search`, `/search/semantic` | 2 | `search_service.search` receives permissions and scope |
| `/exports/section` | 1 | renders rows the client sent; reads no tenant data besides provenance |
| `/system/modules` | 1 | module list, no tenant data |
| Detection alerts | 7 | `_alert_reader` / `_triage_dep`: `detection:*` or `case:*` |
| SOAR approvals | 2 | `_approver`: `soar:read` or `sentinel:write`; decision checks the step's approver role |

## Tenant isolation

```mermaid
sequenceDiagram
  participant R as Request
  participant D as get_principal
  participant S as Session
  participant P as PostgreSQL
  R->>D: Bearer / X-API-Key
  D->>S: lookup users / api_keys (PREAUTH policy, tenant unset)
  D->>S: set_tenant(org)
  S->>P: SELECT set_config('veyrs.current_org', org, true)
  Note over S,P: after_begin re-applies it on every new transaction
  R->>S: ORM queries
  P-->>S: rows WHERE organization_id = current_org (FORCE RLS)
```

- `set_tenant` sets a transaction-local GUC and remembers it in `Session.info`; `_rebind_tenant` re-applies it after each commit. **Verified.**
- `init_db` enables + forces RLS and creates `veyrs_tenant_isolation` on every model table with a non-null `organization_id`, except `RLS_TABLES_SKIP` (cli.py:65); credential tables `users`, `refresh_tokens`, `api_keys`, `exec_agents` get the PREAUTH predicate (visible while unbound, strict once bound, `cli.py:80`, `:94`).
- Production refuses to start under a superuser or `BYPASSRLS` role (`lifespan`, `rls_bypass_problem`). The unbound-query guard `tenant_guard._check` is `off` in production (`MODE`, `tenant_guard.py:41`).
- Extra policies: `audit_log`, `ai_audit_log`, `auth_events` add `veyrs_audit_prune_read/delete` (`current_setting('veyrs.audit_prune') = 'on'`); `auth_events` reads unattributed rows only under `veyrs.auth_events_unattributed = 'on'` (step_auth.py). Since 0.94.0 the prune policies are created `TO` the table owner and the trigger's prune exit checks the owner, so `veyrs.audit_prune` does nothing for the API's non-owner role; `veyrs.auth_events_unattributed` stays a session setting because the API is its legitimate reader (`list_auth_events`) (SEC-08).

**FORCE RLS coverage (from `schema.json`)**: 237 relations forced = 207 tables + the partitioned parent `security_events` + its 29 `security_events_p*` partitions; the collector reads ordinary and partitioned tables (devref-collect.py:101), and the code enables and forces the parent (events/schema.py).

Tables **without** forced RLS (29), judged:

| Table | Tenant column | Judgement |
|---|---|---|
| `cve`, `cwe`, `cpe`, `cve_references`, `cve_cpe_match`, `epss_scores`, `epss_history`, `kev_entries`, `vendors`, `products`, `product_versions` | none | Global reference data, `RLS_TABLES_SKIP`. Correct. |
| `intel_advisories`, `intel_cve_history`, `intel_exploit_refs`, `sbom_osv_advisories`, `sbom_osv_packages` | none | Global intelligence (module `global_tables`). Correct. |
| `compliance_controls` | none | Controls of built-in and custom frameworks; tenant reached through the framework. App-layer only: callers resolve the framework first (`visible_control`). Acceptable; a missed join leaks custom control text. |
| `compliance_frameworks` | nullable | Built-ins (`NULL`) + per-tenant custom. App-layer filter `organization_id IN (NULL, own)` present in `_framework`, `visible_framework`, `_compliance`, `b_compliance`. Convention, not a guard. |
| `roles` | nullable | Built-ins + custom roles. Filters present in `list_roles`, `update_role`, `_assign_roles`. Convention. |
| `organizations` | n/a | Readable by every session (`home_organization_id` relies on it). Contains `settings` JSONB with LDAP bind password (sealed). Every reader must filter by id. |
| `feed_runs`, `job_runs`, `job_state` | none | Installation operations. Correct. |
| `installation_settings` | none | Installation config incl. sealed git token, update method, module switches. Written only by platform-admin routes. Correct. |
| `trusted_cas`, `web_certificates`, `web_tls_nodes` | none | Installation TLS; `web_certificates.key_sealed` is Fernet-sealed. Platform-admin only. Correct. |
| `diagnostic_nodes`, `sentinel_responder_status` | none | Per-node health. Correct. |

Live row estimates show 1 organization: today the installation is single-tenant, so cross-tenant findings are latent.

## API security

| Control | Implementation | Judgement |
|---|---|---|
| Middleware order (outer -> inner) | CORS, RequestContext, RateLimit, BackgroundJob (`create_app`, `routes.json.middleware`) | Verified |
| CORS | `allow_origins = VEYRS_CORS_ORIGINS` (empty by default), `allow_credentials=True`, fixed method/header lists (`main.py:101-110`) | Empty list = no cross-origin. Credentials flag is moot without cookie auth. |
| Security headers | API: `SECURITY_HEADERS` incl. CSP `script-src 'self'`, set by `RequestContextMiddleware`; console vhost: CSP without `unsafe-inline` for scripts, HSTS, `X-Frame-Options DENY` (nginx-veyrs-console.conf) | Verified. Since 0.93.0 the Docs Center is served under `/docs-center/` of the product-site vhost with its own CSP (`script-src 'self'`) and HSTS (nginx-veyrs-web.conf:54-63); the `default_server` vhost (nginx-veyrs-docs.conf) only answers 301 to the old page paths and proxies `/api/` (SEC-13 fixed). |
| Correlation id | client value sanitised (`sanitize_correlation_id`) | Verified |
| Rate limit | auth paths (`AUTH_PATH_MARKERS`, `ratelimit.py:49`: login, refresh, mfa, password, me/email and, since 0.93.0, `/auth/oidc/` and `/auth/sso`): 10/min per `client_ip`; others: 240/min per verified JWT subject, verified API key id, else IP; `/healthz`, `/readyz`, `/metrics`, `OPTIONS` exempt (`_identity`) | Verified (SEC-18 fixed in 0.93.0, `test_sso_routes_share_the_strict_auth_budget`). In-process fallback multiplies by worker count (4). |
| Client address | `client_ip` = `request.client.host`; uvicorn 0.34.0 `--proxy-headers` walks `X-Forwarded-For` right-to-left past `VEYRS_FORWARDED_ALLOW_IPS` (default `127.0.0.1`) | The application never reads `X-Forwarded-For` itself (verified). nginx appends (`$proxy_add_x_forwarded_for`); with a fleet proxy in front and the default trust list, every caller resolves to the proxy (SEC-02). |
| Request size | nginx `client_max_body_size 128m` on `/api/`; no app-wide cap. Per-feature caps: webhooks `MAX_INBOUND_BYTES`, background jobs 64 MiB (`MAX_BODY`), agent results 64 MiB | Verified. File uploads and raw bodies stop at the cap (`uploads.py`). |
| Background jobs | `BackgroundJobMiddleware` turns a write with `Prefer: respond-async` into a job after `_claims` checks the JWT signature and, since 0.93.0, `_principal_ok` runs the `get_principal` checks (user active, token version, organization active; `background_jobs.py:292`); the replay runs the full dependency tree | Authorization holds (replayed request re-authenticates). A logged-out or deactivated token no longer creates a row (SEC-07 fixed, `test_a_logged_out_token_queues_nothing`); no per-user concurrency cap. |
| Statement bounds | `statement_timeout 30s`, `idle_in_transaction_session_timeout 60s` per connection (`_harden_connection`) | Verified (best effort; logged once if refused) |
| Error bodies | validation errors echo `loc/msg/type` only; DB errors -> generic 500 with correlation id (`main.py:166-237`) | Verified |
| OpenAPI | off in production unless `VEYRS_EXPOSE_OPENAPI` (`main.py:83`) | Verified |
| Production gate | `assert_production_safe`: debug off, explicit secret key, no bootstrap DB password, https `public_base_url`, explicit `encryption_key`, vault config | Verified |

## Input validation

- Pydantic models on every JSON body (FastAPI); the validation handler never echoes values (`main.py:166-180`). Field limits are per schema (e.g. `ApiKeyCreate.name` 2-160, `expires_in_days` 1-3650).
- Closed grammar for AI search (a model's output is never executed as a query; it is validated against fixed tables first): `nlquery.validate` / `_validate_filter` check field, operator and value against fixed tables; `compile_query` builds an ORM statement and always appends `Finding.organization_id == organization_id`. **Verified.**
- XML: `xmlsafe.reject_entity_declarations` before every `ElementTree.fromstring` (importers, SBOM, documents, intel_plus, CWE feed). External entities are not resolved by ElementTree. **Verified** at the five call sites.
- Outbound URLs: `net_guard.check_url` resolves and checks every address; link-local and metadata always blocked; private allowed by default (`outbound_allow_private=True`, the LAN connectors that need it are listed in the module docstring). Since 0.93.0 (SEC-16) clients built with `outbound_proxy.client_kwargs(..., guard=True)` (`client_kwargs`) connect through `guarded_transport` to the address `pinned_address` judged at connect time, so DNS rebinding is closed for them (CMDB, scanners, XDR, SBOM/OSV and registries, identity graph, intel_plus, TIP, Sentinel FortiWeb/metrics/peer, secrets-exposure fetch). One-shot calls (ITSM connectors, AI providers, OIDC discovery and token endpoint) are checked with `check_url`, not pinned; connections through the outbound proxy are not pinned.
- Subprocesses: list argv, no shell (`clone_and_scan` passes `--` before the URL, https only, `GIT_ALLOW_PROTOCOL=https`). **Verified.**

## SQL injection

Every `text()` built from a non-constant string, judged:

| Site | What is interpolated | Judgement |
|---|---|---|
| cli.py sync_columns (`backend/veyrs/cli.py:161-248`), init_db (`:357-362`) | table/column/constraint names from SQLAlchemy metadata | Code-defined identifiers, CLI only. Not injectable. |
| `partitions.drop_expired` (`partitions.py:53`) | partition name from `pg_class`, re-checked by `_NAME` regex | Not injectable. |
| `detection/engine.py` `:171,197,199,214` | constant `veyrs_detection_samples` | Not injectable. |
| `retention._run_rule` (`backend/veyrs/services/retention.py:130-141`) | `rule.table`, `rule.where` from the module's rule table (`retention.py:58`), an integer batch size; cutoff bound | Not injectable. |
| `events/store/postgres.py` `:153,164`, `detection/engine.py` `:167` | SQL compiled from VQL by `Compiler`; values through `Dialect.param`, identifiers through `Dialect.q` or the field catalogue, JSON paths as bound arrays, strftime formats as bound parameters | Parameterised by design (verified for `param`, `q`, `doc`, `strftime`). The full compiler (900+ lines) is **Needs manual verification**. |
| `report_builder.py:890` | `literal_column(f"g{i}")`, integer index | Not injectable. |
| `admin.py:1638`, `retention.py:125`, `tenant_guard.py:112` | constants | Not injectable. |

No f-string reaches `session.execute` with request data. ORM elsewhere.

## CSRF

Authentication is a header (`Authorization: Bearer`, `X-API-Key`, `X-Agent-Token`), never a cookie: a cross-site form cannot attach it, and CORS allows no origin by default. The only cookie is the OIDC binder (`HttpOnly`, `SameSite=Lax`, path-scoped, `_set_bind_cookie`); `SameSite=Lax` keeps it off cross-site `POST /auth/oidc/exchange`. **Verified:** no CSRF surface on authenticated routes.

## XSS

- Tokens live in `localStorage` (`app.js:16-26`): any script injection is token theft; the accepted risk and its rationale are in the [risk register, R-16](../security/risk-register.md).
- The rich-text renderer `richText()` at `frontend/console/app.js:6294` escapes first, then re-adds a fixed tag set; links only `https?://` or `mailto:`, `rel="noopener noreferrer"`; mention ids are hex. The plain escape function at `frontend/console/app.js:279` escapes `& < > " '`. **Verified** for the rich-text renderer.
- `app.js` has 272 `innerHTML` occurrences and 1,816 `esc(` calls (`grep -oE '\besc\('`, 0.93.0 tree); this article did not trace them one by one (see SEC-12). **Needs manual verification.**
- Mitigation: CSP `script-src 'self'` on the console vhost and the API; no inline handlers claimed by the nginx comment. MFA QR is server-rendered SVG (`qr_svg`).
- `_sso_back` HTML fallback escapes `<` only, in text context. Adequate for that context.

## Secret management

- `secrets.encrypt` / `decrypt`: `v1:` Fernet (key `VEYRS_ENCRYPTION_KEY`, HKDF-derived from the secret key when unset, refused in production), `vault:` KV v2 reference, `vm1:` mirror. Rotation via `VEYRS_ENCRYPTION_KEY_PREVIOUS` + `veyrs secrets rekey` (`reseal`). Registry of sealed columns: `secret_storage.COLUMNS`.
- One-way: passwords and API/agent key secrets (Argon2), refresh tokens and recovery codes (SHA-256), MFA codes (SHA-256 in Redis), feed tokens (`token_ok`). Agent lease tokens are stored in clear in `agent_jobs.lease_token` (short-lived).
- `.env`: `0600 root:root`, read by systemd for the units; vault credentials are file paths, not values (`config.py:57-61`). Audit payloads are scrubbed of credential-named keys (`scrub`).
- Trust store: `trust_store` adds platform-admin CAs to every outbound TLS context (`httpx_verify`); adding a CA is therefore an installation-wide MITM capability, platform-admin only.

## Certificate management

`web_tls`: CSR and key generated server-side, key sealed immediately and never returned; certificate attach/import runs chain verification (`evaluate`); install is a DB flag read by the root `veyrs tls-sync` every 30 s, which writes fixed templates (`render`), runs `nginx -t` and rolls back on failure (`sync_node`). All 10 `/admin/web-certificate*` operations require `platform_admin`. **Verified**; the DB-to-root channel carries PEM and fingerprints only, no free-text nginx directives.

## Privileged operations

| Operation | Who | Path to privilege | Judgement |
|---|---|---|---|
| Software update (release/upload/local) | platform admin | API writes a JSON request to the spool; root `veyrs-updater.sh` verifies `SHA256SUMS.sig` with the **installed** `release/allowed_signers` | Signature required. Verified. |
| Software update (git) | platform admin | console sets URL and token (`set_git_source` refuses allowed signers since 0.93.0) unless `.env` pins `VEYRS_UPDATE_GIT_URL`; a console URL is always verified against `VEYRS_UPDATE_GIT_ALLOWED_SIGNERS` or the installed `release/allowed_signers` (`git_source`; veyrs-updater.sh:386-390) | Signature required (SEC-01 fixed); only the host owner can lift that, for a `.env`-pinned repository, with `VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1`. |
| Module switch | platform admin | `installation_settings`; root `modules sync-units` starts/stops only units declared in code (`module_units.sync`) | Bounded. Verified. |
| Web certificate | platform admin | see above | Bounded. Verified. |
| Sentinel response | `sentinel:write` approves; responder applies | API only sets `queued`; responder (own user, `LoadCredential=`) re-checks 13 controls (responder) | Verified in code headers; controls themselves not re-audited here. |
| Agent execution | `agent:write` queues; `agent:admin` enrols | target authorised server-side (`authorise_target`) and agent-side allowlist; argv built by the agent | Verified. Agent unit runs as root (veyrs-agent.service). |
| Diagnostics node delete | platform admin | DB row | Bounded. |

## Audit logging

| Table | Writer | What | Protection |
|---|---|---|---|
| `audit_log` | `audit.record` | 192 distinct literal `action` strings in the 0.93.0 tree (organization, user, cmdb, web_certificate, agent, compliance, ... ); actor, IP (`request.client.host`, `audit_actor`), user agent, correlation id, scrubbed `changes` | RLS strict; append-only trigger; retention 400 days |
| `auth_events` | `audit.record_auth` | login, refresh, logout, password reset, MFA routes; reason codes (`bad_password`, `locked`, `throttled`, `reuse_detected`, `sso:*`); read through `GET /api/v1/auth-events` with `audit:read` | per-command policies; append-only trigger |
| `ai_audit_log` | `audit.record_ai` | AI gateway calls | RLS strict; append-only trigger |

Writes happen in a SAVEPOINT. For ordinary actions a failed audit insert is logged at ERROR and the business change commits (fail-open by design). Since 0.93.0 security-relevant actions fail closed (`fail_closed`: prefixes `role.`, `apikey.`, `user.`, `software.update.`, `web_certificate.`, `platform.module.` and the trust-store, sign-in-policy, directory/SSO and secret-storage actions, `audit.py:92-104`): the error is re-raised (`audit.py:146`) and the change rolls back with it (SEC-15, `test_a_security_relevant_change_fails_with_its_audit_row`). The append-only trigger does not bind the table owner, which is the application role (step_auth.py docstring).

## Operations without an authenticated principal

The 14 operations of dev-endpoints.html#public (no `get_principal`, `get_agent` or `lease_token` in `deps`; route table collected before 0.93.0), plus the header feed route added in 0.93.0 (last row), each reviewed:

| Operation | Handler | Authenticated another way? | Public by design? | Observations |
|---|---|---|---|---|
| `POST /api/v1/auth/login` | `login` | is the credential exchange | Yes | strict auth bucket, lockout, generic 401, audit |
| `POST /api/v1/auth/refresh` | `refresh` | refresh token (SHA-256 lookup) | Yes | strict bucket; family revocation |
| `POST /api/v1/auth/password/forgot` | `password_forgot` | none | Yes | constant 202; send throttle per account; can e-mail a known address 6 times / 15 min |
| `POST /api/v1/auth/password/reset` | `password_reset` | 8-digit e-mailed code, 5 tries | Yes | constant 400; ends sessions |
| `GET /api/v1/auth/sso` | `sso_available` | none | Yes | boolean only; iterates all active orgs per call (strict auth bucket since 0.93.0) |
| `GET /api/v1/auth/oidc/{org_slug}/start` | `oidc_start` | none | Yes | same 404 for unknown and unconfigured org; writes a Redis flow key per call; strict auth bucket since 0.93.0 (SEC-18) |
| `GET /api/v1/auth/oidc/callback` | `oidc_callback` | single-use `state` + binder cookie + IdP code | Yes | refuses superusers, locked, inactive; audit `sso:*` |
| `POST /api/v1/auth/oidc/exchange` | `oidc_exchange` | one-time hand-off + binder cookie | Yes | hand-off consumed before the binder check (a stolen code without the cookie only burns it) |
| `POST /api/v1/integrations/itsm/{organization_slug}/{connector_slug}/inbound` | `itsm_webhook` | HMAC-SHA256 over `timestamp.body`, 300 s window | Yes (machine) | since 0.93.0 every refusal before the signature verifies is the same 404 (reason logged), and a verified signature is accepted once: Redis replay cache `first_delivery`, 409 on a replay, 503 when Redis is down (SEC-09) |
| `GET /api/v1/sentinel/feed/{org_slug}/{token}/blocklist.txt` | `feed_public` | 256-bit token in path, hashed compare | Yes (FortiGate pull) | 404 for every refusal; legacy form kept for configured FortiGates; the shipped vhosts set `access_log off` for this path (SEC-11) |
| `POST /api/v1/soar/inbound/{organization_slug}/{webhook_slug}` | `inbound_webhook` | HMAC, 300 s window, signature-digest nonce in `soar_webhook_deliveries` | Yes (machine) | starts playbooks; body read before size check |
| `GET /healthz` | `healthz` | none | Yes | discloses app name and exact version |
| `GET /readyz` | `readyz` | none | Yes | discloses DB/Redis exception class names; takes a pooled DB connection and builds a new Redis client per call, rate-limit exempt |
| `GET /metrics` | `metrics` | `VEYRS_METRICS_TOKEN` (constant-time), 404 otherwise; 404 in production without a token | Protected inside the handler | rate-limit exempt |
| `GET /api/v1/sentinel/feed/{org_slug}/blocklist.txt` (0.93.0, not in `routes.json`) | `feed_public_header` | token in `Authorization` (Bearer, or HTTP Basic password, `_header_token`), hashed compare | Yes (FortiGate pull) | no secret in the URL; same 404 for every refusal |

## Findings

| ID | Severity | Label | Component | File:line | Description | Evidence | Impact | Recommendation |
|---|---|---|---|---|---|---|---|---|
| SEC-01 | High | Confirmed vulnerability; fixed in 0.93.0 | Software update (git) | services/updates.py:330-367, api/v1/updates.py:83, scripts/veyrs-updater.sh:389-393 | **Fixed in 0.93.0.** A console git repository is installed only if its tag signature verifies against signers the host controls (`VEYRS_UPDATE_GIT_ALLOWED_SIGNERS`, else the installed `release/allowed_signers`); the console can no longer set allowed signers. Was: a platform administrator set repository, token and signers, and verification ran only when signers were set. | `set_git_source` refuses non-empty `allowed_signers` (`updates.py:383`); `git_source` returns `signers: None` and points `signers_file` at `release/allowed_signers` for a console URL; the updater no longer reads `GIT_SRC_SIGNERS_B64` and refuses a console URL without a non-empty host signers file. Tests: `test_the_console_may_not_choose_who_signs_the_tags`, `test_updater_never_takes_signers_from_the_console`. | Residual: a platform administrator can still choose which signed tag of which repository to install; root code execution needs a signature by a host-trusted key. A `.env`-pinned repository keeps the old rule (signature only when signers are set), which is the host owner's choice. | none beyond keeping `release/allowed_signers` current |
| SEC-02 | Medium | Needs manual verification (configuration-dependent) | Rate limiting, lockout, audit IP | ratelimit.py:151, veyrs-api.service, nginx-veyrs-console.conf | Behind the fleet reverse proxy, the default `VEYRS_FORWARDED_ALLOW_IPS=127.0.0.1` makes uvicorn resolve every caller to the proxy address. No code change in 0.93.0: whether it applies depends on the production `.env` and the proxy. | Unit default `127.0.0.1`; nginx `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`; `main.py:142-152` states every request arrives from the fleet reverse proxy. Production `.env` not inspected. | One client exhausts the 10/min auth bucket for everybody (sign-in DoS); 5 bad passwords from anywhere put the target account's single "source" into back-off (the R-13 DoS, back); audit and `auth_events` record the proxy, not the actor. | Add the proxy to `VEYRS_FORWARDED_ALLOW_IPS` in `.env`, confirm the proxy overwrites rather than forwards `X-Forwarded-For`; add a startup warning when every request comes from one address. |
| SEC-03 | Medium | Confirmed vulnerability; fixed in 0.93.0 | API keys | deps.py:209-222, admin.py:1458-1523 | **Fixed in 0.93.0.** A key acts for its creator: refused once the creator is missing, inactive, deleted or in another organization (or the organization is inactive), and its permissions are its scopes intersected with the creator's current permissions. Expiry is capped at 365 days unless the organization's API key policy (`GET/PUT /api/v1/api-key-policy`) allows keys without expiry. Was: only `revoked_at`/`expires_at` were checked; `null` expiry was always accepted. | `_principal_from_api_key` loads `created_by_id`, checks state and intersects with `effective_permissions`; `create_api_key` applies `API_KEY_MAX_DAYS`. Tests: `test_a_key_dies_with_its_creator`, `test_a_key_never_holds_more_than_its_creator_now`, `test_no_expiry_needs_the_organization_policy`. | Residual: keys issued without expiry before 0.93.0 keep working until revoked; a locked (not deactivated) creator does not stop its keys, by design. | Review keys listed without expiry after the upgrade. |
| SEC-04 | Medium | Potential vulnerability; fixed in 0.93.0 | MFA policy / SSO | api/v1/auth.py:1774-1809, api/v1/auth.py:790, oidc_auth.py:396 | **Fixed in 0.93.0.** When the organization requires MFA and the provider reported no second factor in `amr`, the SSO exchange applies the password-sign-in rule: no local factor opens enrolment only, an enrolled factor must be presented (`OidcExchange.mfa_code`); only then is `auth_method="sso_mfa"` issued. A refresh ends a plain `sso` session when MFA is required. Was: SSO sessions skipped the MFA requirement unless `require_mfa_amr` was on. | `save_handoff` records `mfa_asserted(claims)`; `oidc_exchange` reads it; `refresh` exempts only `mfa`/`sso_mfa`. The default of the per-organization setting `require_mfa_amr` is still off (`oidc_auth.py:80`); it now only means "refuse instead of asking locally". Tests: `test_org_mfa_without_a_factor_opens_enrolment_only`, `test_org_mfa_accepts_a_second_factor_reported_by_the_provider`, `test_org_mfa_asks_for_the_local_factor_when_the_provider_reports_none`. | none now | none |
| SEC-05 | Medium | Potential vulnerability; fixed in 0.93.0 | Timers running app code as root | veyrs-intel-sync.service:17, veyrs-digest.service:18, sync-intel.sh | **Fixed in 0.93.0.** Both units run as `User=veyrs` with `NoNewPrivileges=yes`, an empty `CapabilityBoundingSet=` and `ProtectSystem=strict`. Was: `User=root`, no sandboxing, while parsing internet feeds every minute. | Unit files at the cited lines; `scripts/migrate-service-user.sh` moves existing installs. Test: `test_the_intel_and_digest_ticks_run_as_the_service_account_sandboxed`. | Residual: installed units change only when the deploy reinstalls them (dev-units). | Reinstall the two units on every node. |
| SEC-06 | Low | Potential vulnerability; fixed in 0.93.0 | Custom roles | admin.py:837, admin.py:1408, admin.py:1441, admin.py:895 | **Fixed in 0.93.0.** `role:admin` has a ceiling: `_within_ceiling` refuses (403) any permission the caller does not hold, on role assignment, role creation and the permissions a role edit adds; in the home organization `platform:admin` is granted only by a platform administrator. Was: `update_role` validated strings only and `_assign_roles` skipped the check for `role:admin`. | Code at the cited lines; superusers are exempt. Tests: `test_a_role_editor_cannot_widen_a_role_it_holds`, `test_a_role_editor_cannot_mint_an_org_admin`. | none now | none |
| SEC-07 | Low | Potential vulnerability; fixed in 0.93.0 | Background job middleware | background_jobs.py:220, :292 | **Fixed in 0.93.0.** Before a job row is created, `_principal_ok` runs `_principal_from_jwt` (user active and not locked, token version current, organization active); a refused token is passed through and the request itself answers 401. Was: signature only. | Middleware calls `run_in_threadpool(_principal_ok, scope)` after `_claims`. Test: `test_a_logged_out_token_queues_nothing`. | Residual: no cap on concurrent jobs per user (240 req/min x 64 MiB still possible for a valid session). | Cap concurrent jobs per user. |
| SEC-08 | Low | Fixed in 0.94.0 (mechanism) and 0.96.0 (installers and updates create the role by default) | Database privilege model | db_roles.py, step_auth.py | The API connected as the table owner; any session could set `veyrs.audit_prune`. Now the API and workers can connect as a non-owner role (`VEYRS_API_DB_ROLE`, `.env.api`) with SELECT/INSERT only on the audit tables; prune policies apply `TO` the owner; partition DDL goes through SECURITY DEFINER functions. | `tests/test_sec08_api_role_0940.py` (as the API role: DISABLE TRIGGER, DROP POLICY, DELETE, TRUNCATE refused; prune setting reveals 0 rows). | An external database whose login cannot create roles keeps the old exposure until the operator applies the split; the API warns at start-up. | Nothing for managed databases; external ones: [hardening](../security/hardening.md#sec-08-the-apis-database-role). |
| SEC-09 | Low | Confirmed vulnerability; fixed in 0.93.0 | ITSM inbound webhook | integrations.py:702, integrations.py:732, itsm_inbound.py:136 | **Fixed in 0.93.0.** Every refusal before the signature verifies (org, connector, secret, timestamp, size) answers the same 404, the reason going to the log; a verified signature is accepted once (`first_delivery`: SHA-256 of connector id and signature in Redis for twice the window), 409 on a replay, 503 when Redis is unreachable (fail closed). Was: replayable within 300 s; 401 vs 404 revealed configured connectors. | Code at the cited lines. Test: `test_a_captured_request_is_accepted_once`. | none now | none |
| SEC-10 | Low | Confirmed vulnerability; fixed in 0.93.0 | Agent lease token | agent_auth.py:77-86 | **Fixed in 0.93.0.** The deprecated `?lease_token=` query parameter is removed; the lease is read from `X-Agent-Lease` only. Was: still accepted at 0.91.0, "until the next minor release" after 0.41.0. | `lease_token` returns `x_agent_lease or None`; no `Query` parameter remains. Test: `test_lease_token_is_read_from_the_header_only`. | Agents older than 0.41.0 can no longer write job results (they must be updated). | none |
| SEC-11 | Low | Potential vulnerability; fixed in 0.93.0 | Sentinel blocklist feed | sentinel/api.py:893, :884 | **Fixed in 0.93.0.** A header route, `GET /sentinel/feed/{org_slug}/blocklist.txt`, takes the token as `Authorization: Bearer` or the HTTP Basic password (FortiGate external connector); `feed_status`/`feed_rotate` return its `header_path`. The token-in-path form stays for FortiGates already configured, and both shipped vhosts set `access_log off` for it. Was: token only in the URL path, logged. | `_header_token`; `location` blocks with `access_log off` in nginx-veyrs-console.conf:84-88 and nginx-veyrs-docs.conf:39-43. Tests: `test_feed_token_can_travel_in_a_header_not_the_url`, `test_the_vhosts_keep_a_token_in_the_path_out_of_their_access_logs`. | Residual: a fleet reverse proxy in front may still log the legacy path (outside the repository). | Move configured FortiGates to the header form. |
| SEC-12 | Low | No defect found (0.93.0 review) | Console XSS surface | app.js | Reviewed for 0.93.0: no unescaped sink with request data was found. The surface remains: 272 `innerHTML` sinks, tokens in `localStorage` (accepted risk R-16). | Counted in the 0.93.0 tree; this article itself read only the rich-text renderer (`app.js:6294`) and the escape function (`app.js:279`). | One unescaped sink = session theft (mitigated by CSP `script-src 'self'`). | Lint for `innerHTML` without `esc` so a future sink cannot regress silently. |
| SEC-13 | Low | Confirmed vulnerability; fixed in 0.93.0 | Docs Center vhost | nginx-veyrs-web.conf:54-63, nginx-veyrs-docs.conf | **Fixed in 0.93.0.** The Docs Center moved under `/docs-center/` of the product-site vhost (`alias /var/www/veyrs/`) with its own CSP (`script-src 'self'`, `style-src 'self' 'unsafe-inline'`), HSTS and the other headers restated in the location; the `default_server` vhost now serves no pages: 301 to the same path under `/docs-center/`, and the API locations. Was: static pages without CSP or HSTS. | nginx files at the cited lines; `site/build.py` `BASE = "/docs-center"`. Tests: `test_the_product_site_serves_the_docs_center_with_its_own_policy`, `test_the_old_docs_host_redirects_every_page_and_keeps_the_api`. | Residual: the Docs Center CSP allows inline styles (colour swatches, generated diagrams). | none |
| SEC-14 | Low | Potential vulnerability; fixed in 0.93.0 (host-key pin) | Logical backups | veyrs-pgdump.sh:44-49, :131-135 | **Fixed in 0.93.0 for the host key.** `REMOTE_KNOWN_HOSTS` pins the off-host copy's host key (`StrictHostKeyChecking=yes`, `UserKnownHostsFile=`); an unreadable pin file refuses the copy; without the setting the old trust-on-first-use (`accept-new`) stays. The dump itself is still copied unencrypted. | Script at the cited lines. Tests: `test_pgdump_pins_the_off_host_key_when_a_known_hosts_file_is_set`. | Residual: off-host host compromise yields hashes and sealed secrets (still need `VEYRS_ENCRYPTION_KEY`). | Set `REMOTE_KNOWN_HOSTS`; encrypt the dump (age/gpg) before the copy. |
| SEC-15 | Info | Needs manual verification; fixed in 0.93.0 | Audit writer | audit.py:92-104, audit.py:146 | **Fixed in 0.93.0.** Security-relevant actions fail closed: when their audit row cannot be written the error is re-raised and the change rolls back (`fail_closed`: role, API key, user, software update, web certificate, module, trust store, sign-in policy, directory/SSO, secret storage, slug actions). Ordinary actions stay fail-open (logged at ERROR). Was: every failure swallowed. | `except Exception: if fail_closed(action): raise`. Test: `test_a_security_relevant_change_fails_with_its_audit_row`. | Residual: lost rows of ordinary actions. | Alert on `veyrs.audit` ERROR lines ([hardening](../security/hardening.md), item 48). |
| SEC-16 | Low | Potential vulnerability; partly fixed in 0.93.0 | Outbound connections | net_guard.py:125, net_guard.py:162, oidc_auth.py:191, ldap_auth.py:285 | **Partly fixed in 0.93.0.** Long-lived connector clients (`client_kwargs(..., guard=True)`) connect to the address resolved and judged at connect time (DNS rebinding closed for them); the OIDC discovery, keys and discovery-named token endpoint pass `check_url`; LDAP certificate verification cannot be turned off in production (an earlier setting keeps working with a warning). The one-shot ITSM, webhook, AI, OIDC and metrics calls do the same through `outbound_proxy.guarded_client`. Open: private ranges stay allowed by default (LAN connectors, listed in the `net_guard` docstring); proxied connections are not pinned. | Tests: `test_a_rebinding_name_is_refused_at_connect_time`, `test_the_token_endpoint_from_discovery_passes_the_outbound_guard`, `test_ldap_certificate_verification_cannot_be_turned_off_in_production`. | Residual: admin-configured SSRF into the LAN. | Set `VEYRS_OUTBOUND_ALLOW_PRIVATE=false` where no connector is on the LAN. |
| SEC-17 | Info | Confirmed vulnerability; fixed in 0.93.0 | JWT resolver | deps.py:156 | **Fixed in 0.93.0.** A token whose `org` differs from the user's organization is refused, superuser or not. Was: a superuser token could name any `org` (dead branch, reachable only with the signing key). | `if user.organization_id != org_id: raise UNAUTHORIZED`. Test: `test_a_token_for_another_tenant_is_refused`. | none now | none |
| SEC-18 | Low | Potential vulnerability; fixed in 0.93.0 | Rate limit tiers | ratelimit.py:49 | **Fixed in 0.93.0.** `/auth/oidc/` and `/auth/sso` are in `AUTH_PATH_MARKERS`, the strict 10/min tier. Was: general 240/min tier. | Marker tuple at the cited line. Test: `test_sso_routes_share_the_strict_auth_budget`. | none now | none |

## What could not be verified

- Production `.env` (`VEYRS_FORWARDED_ALLOW_IPS`, `VEYRS_CORS_ORIGINS`, `VEYRS_METRICS_TOKEN`, `outbound_allow_private`, `secret_backend`) and the fleet reverse proxy's `X-Forwarded-For` handling: SEC-02 stays open until read.
- RLS flags of the partitioned parent `security_events` (not in `schema.json`).
- Whether the running units equal the repository copies (deploys do not reinstall units, per dev-units); SEC-05 is fixed in the repository copies, a node keeps root units until they are reinstalled.
- SEC-12: the 0.93.0 review found no defect; this article did not trace the 272 sinks itself.
- The 0.93.0 fixes were verified by reading the code and the tests that cover them (linked in [Findings](#findings)); the tests were not run for this article.
- The VQL compiler beyond `param`/`q`/`doc`/`strftime`; the Sentinel 13 controls; every `innerHTML` sink; LDAP/RADIUS libraries' own parsing.
- No dynamic test, fuzzing or dependency scan was run.
