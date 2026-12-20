---
title: Security architecture and code-level audit
purpose: Locate every security control in the code, judge what each one does and does not guarantee, and act on the numbered findings.
scope: Authentication, sessions, authorization, tenant isolation, API edge, input handling, SQL, CSRF/XSS, secrets, certificates, privileged operations, audit logging and every unauthenticated route. Not covered - infrastructure outside the repository (fleet reverse proxy, PostgreSQL host configuration, production .env), the 1,000+ console innerHTML sinks one by one, third-party dependency CVEs.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/security/auth.py, backend/veyrs/security/deps.py, backend/veyrs/security/permissions.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/lockout.py, backend/veyrs/security/tenant_guard.py, backend/veyrs/security/platform.py, backend/veyrs/security/agent_auth.py, backend/veyrs/security/scope.py, backend/veyrs/security/secrets.py, backend/veyrs/security/mfa.py, backend/veyrs/security/mfa_delivery.py, backend/veyrs/security/account_codes.py, backend/veyrs/api/v1/auth.py, backend/veyrs/api/v1/admin.py, backend/veyrs/api/v1/updates.py, backend/veyrs/api/v1/integrations.py, backend/veyrs/api/v1/background_jobs.py, backend/veyrs/api/v1/reports.py, backend/veyrs/features/soar/api.py, backend/veyrs/features/sentinel/api.py, backend/veyrs/features/sentinel/feed.py, backend/veyrs/main.py, backend/veyrs/config.py, backend/veyrs/db.py, backend/veyrs/cli.py, backend/veyrs/observability.py, backend/veyrs/services/audit.py, backend/veyrs/services/background_jobs.py, backend/veyrs/services/updates.py, backend/veyrs/services/oidc_auth.py, backend/veyrs/services/ldap_auth.py, backend/veyrs/services/itsm_inbound.py, backend/veyrs/services/net_guard.py, backend/veyrs/services/xmlsafe.py, backend/veyrs/services/web_tls.py, backend/veyrs/services/agents.py, backend/veyrs/services/retention.py, backend/veyrs/schema_steps/step_auth.py, backend/veyrs/features/events/vql/dialects.py, frontend/console/app.js, infrastructure/nginx-veyrs-console.conf, infrastructure/nginx-veyrs-docs.conf, infrastructure/systemd/veyrs-api.service, integrations/systemd/veyrs-intel-sync.service, infrastructure/systemd/veyrs-digest.service, infrastructure/backup/veyrs-pgdump.sh, scripts/veyrs-updater.sh, scripts/sync-intel.sh, site/devref/data/routes.json, site/devref/data/schema.json]
related: [dev/architecture.md, dev/processes.md, dev/api.md, dev/database.md, security/security-architecture.md, security/authentication.md, security/authorization.md, security/hardening.md, security/risk-register.md, security/sentinel-isolation.md, THREAT_MODEL.md]
---

# Security architecture and code-level audit

> Analysed at commit `8ab1dc5` (VEYRS 0.91.0, 2026-12-20). First written at `07c93fe` (0.90.1); re-checked against 8ab1dc5: every citation into a file that changed between the two commits was re-read, the other cited files are byte-identical. Method: every control below was read in the code at the cited function; route facts come from `routes.json` (907 operations, the live FastAPI table) and RLS facts from `schema.json` (the production catalogue). Nothing was executed against a running system. A control that exists is described as "present", never as "secure".

## Summary

| Area | Control (where) | Status |
|---|---|---|
| Passwords | Argon2id, `argon2-cffi` defaults (`hash_password`) | Verified |
| Access tokens | HS256/384/512 JWT, 30 min, `tv` version claim (`create_access_token`) | Verified |
| Refresh tokens | Opaque, SHA-256 at rest, rotation with family reuse detection (`refresh`) | Verified |
| API keys | `veyrs_<prefix>_<secret>`, Argon2 hash, scopes capped at creation (`create_api_key`) | Verified; survives owner offboarding (SEC-03) |
| MFA | TOTP with replay guard, e-mail/Telegram codes, recovery codes (`_second_factor_ok`) | Verified; bypassable through SSO by default (SEC-04) |
| Lockout | Per-source back-off + per-account tripwire (`lockout.charge`) | Verified; depends on a real client address (SEC-02) |
| RBAC | 50 resources x 4 actions = 200 permissions, 14 built-in roles (`permissions.py`) | Verified |
| Tenant isolation | PostgreSQL RLS, `FORCE` on 207 tables, the `security_events` parent and its 29 partitions (`init_db`) | Verified from catalogue |
| Rate limiting | Two tiers, Redis or in-process (`RateLimitMiddleware`) | Verified; keyed on proxy address when misconfigured (SEC-02) |
| Secrets at rest | Fernet envelope, optional vault (`encrypt`) | Verified |
| Privileged updates | Root updater driven by a spool file (`put_git_source`) | Platform admin reaches root (SEC-01) |
| Audit | `audit_log`, `auth_events`, `ai_audit_log`, append-only trigger (`audit.record`) | Verified; fail-open by design |

Route population (computed from `routes.json`): 886 operations depend on `get_principal`, 7 on `get_agent`, 14 on neither (reviewed in [Operations without an authenticated principal](#operations-without-an-authenticated-principal)). Of the 886, 799 carry a `require()` permission, 43 only the `platform_admin` dependency and 44 no route-level permission (own-account routes, or a check inside the handler; see [Authorization](#authorization)).

## Security boundaries

```mermaid
flowchart LR
  subgraph Internet["Untrusted callers"]
    B["Browser console<br/>Bearer in localStorage"]
    W["Webhook senders<br/>HMAC"]
    FG["FortiGate<br/>feed token in URL"]
    AG["Scan agent<br/>X-Agent-Token"]
  end
  FP["Fleet reverse proxy<br/>TLS termination"]
  subgraph Node["App node"]
    NG["nginx :80/:443<br/>CSP, HSTS, 128m body cap"]
    subgraph API["uvicorn as user veyrs, 127.0.0.1:8000"]
      MW["CORS -> RequestContext -> RateLimit -> BackgroundJob"]
      DEP["get_principal / get_agent<br/>require(), team scope"]
    end
    ROOT["Root units: updater, tls-sync,<br/>modules-sync, intel-sync, digest"]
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

Trust boundaries that matter, each with the code that enforces it:

| Boundary | Crossing | Enforcement | Judgement |
|---|---|---|---|
| Internet to nginx | every request | fleet proxy (outside repo), nginx headers (nginx-veyrs-console.conf) | Needs manual verification of the proxy |
| nginx to uvicorn | loopback only | `--host 127.0.0.1`, `--forwarded-allow-ips=${VEYRS_FORWARDED_ALLOW_IPS}` (veyrs-api.service) | Client address correctness depends on `.env` (SEC-02) |
| API process to OS | none intended | `User=veyrs`, `ProtectSystem=strict`, empty capability set, `ReadWritePaths` = `var/` + spool | Verified in unit file |
| API to root | spool file, DB rows read by root units | `veyrs-updater.sh`, `web_tls.render` (fixed templates) | Update path crosses to root under platform-admin control (SEC-01) |
| API to WAF devices | `sentinel_actions` rows only | responder is a separate user with `LoadCredential=` ([sentinel-isolation](../security/sentinel-isolation.md)) | Verified in unit file |
| Tenant to tenant | every query | RLS + `set_tenant` per request | Verified from catalogue; DB role owns the tables (SEC-08) |

## Authentication

### Credential types

| Credential | Transport | Resolver | Result |
|---|---|---|---|
| JWT access token | `Authorization: Bearer` | `_principal_from_jwt` | `Principal(kind="user")` |
| API key | `X-API-Key` (wins over Bearer) | `_principal_from_api_key` | `Principal(kind="apikey")`, never team-scoped |
| Agent token | `X-Agent-Token` | `get_agent` -> `agents.authenticate` | `ExecAgent`, never a `Principal` |
| Agent lease | `X-Agent-Lease` (query string still accepted) | `lease_token`, `verify_lease` | per-job write right |
| Webhook HMAC | `X-VEYRS-Signature` + `X-VEYRS-Timestamp` | `itsm_inbound.verify_signature`, `inbound_webhook` | tenant from the URL path |
| Feed token | URL path segment | `feed.token_ok` | read-only blocklist |
| Metrics token | `Authorization: Bearer` | `create_app.<locals>.metrics` | 404 on mismatch |

### Passwords

- `hash_password` (`auth.py:54`) refuses fewer than `password_min_length` (default 12, `config.py:67`) characters, then `PasswordHasher().hash`. Organization policy adds rules through `password_policy` via `_policy_or_422`.
- `verify_password` burns one Argon2 hash when the account has no local password; `login` also calls it for an unknown identifier (`auth.py:488`), so the miss path costs comparable time. **Verified.**
- Rehash on login only for `credential == "local"` (`api/v1/auth.py:639`), so a directory password is never copied into `password_hash`. **Verified.**

### Sign-in order (`login`, `_check_credential`)

```mermaid
flowchart TD
  A["POST /auth/login"] --> B{"identifier matches<br/>how many users?"}
  B -- "0" --> J["JIT from LDAP?<br/>_provision_from_directory"]
  J -- "no" --> X401["generic 401 + auth_events"]
  B -- ">1, no slug" --> M["try each eligible, 409 only<br/>if the password verified"]
  B -- "1" --> L{"lockout.retry_after"}
  L -- ">0" --> X401
  L -- "0" --> C["local Argon2 -> LDAP -> RADIUS"]
  C -- "fail" --> CH["lockout.charge"] --> X401
  C -- "RADIUS challenge" --> RC["401 mfa_required + challenge id"]
  C -- "ok" --> ACT{"user and org active?"}
  ACT -- "no" --> X401
  ACT -- "yes" --> P{"org requires MFA,<br/>user has none?"}
  P -- "yes" --> EN["15-min token, scp=mfa_enroll"]
  P -- "no" --> F{"mfa_enabled?"}
  F -- "yes, no code" --> MC["401 mfa_required<br/>(code sent if e-mail/Telegram)"]
  F -- "yes, code" --> V["_second_factor_ok"]
  V -- "fail" --> CH
  V -- "ok" --> PW
  F -- "no" --> PW{"password expired or<br/>must change?"}
  PW -- "yes" --> PC["15-min token, scp=password_change"]
  PW -- "no" --> T["_issue: access JWT + refresh row"]
  click A "dev-f-backend-veyrs-api-v1-auth-py.html#fn-login"
  click C "dev-f-backend-veyrs-api-v1-auth-py.html#fn-_check_credential"
  click CH "dev-f-backend-veyrs-security-lockout-py.html#fn-charge"
  click L "dev-f-backend-veyrs-security-lockout-py.html#fn-retry_after"
  click V "dev-f-backend-veyrs-api-v1-auth-py.html#fn-_second_factor_ok"
  click T "dev-f-backend-veyrs-api-v1-auth-py.html#fn-_issue"
  click J "dev-f-backend-veyrs-api-v1-auth-py.html#fn-_provision_from_directory"
```

- A platform superuser is never delegated to LDAP/RADIUS (`backend/veyrs/api/v1/auth.py:325`) and is refused by SSO (oidc_callback at `backend/veyrs/api/v1/auth.py:1529`, oidc_exchange at `:1555`). **Verified.**
- An unreachable directory returns `directory_unavailable`, still a 401, still charged to the lockout budget (`auth.py:534-544`). **Verified.**
- Inactive user/org is checked after the password, with the same generic 401 (`auth.py:546-553`). **Verified.**

### JWT access tokens

- Claims: `sub`, `org`, `perms`, `su`, `aud=veyrs:access`, `iss=VEYRS`, `iat`, `exp`, `jti`, `tv`, optional `scp` (`create_access_token`, `backend/veyrs/security/auth.py:82-111`). The signing key is the `secret_key` setting, at least 32 characters (`backend/veyrs/config.py:246-251`). `perms` and `su` are informational: authorization reads permissions and the superuser flag from the database on every request, never from these claims (`_principal_from_jwt`).
- `decode_access_token` pins the algorithm list to the configured one, checks audience and issuer; `verify_iat` is off.
- `_principal_from_jwt` reloads the user each request: inactive, deleted, locked, wrong `tv`, inactive org -> 401. Permissions come from the database (`effective_permissions`), never from `perms`. **Verified.**
- `scp=mfa_enroll` reaches only the enrolment route set and `scp=password_change` only the password-change route set; an unknown `scp` is refused (`backend/veyrs/security/deps.py:151-156`; the route sets at `backend/veyrs/security/deps.py:228-238`). The match is on the routed template, not the raw URL (`_refuse_outside`). **Verified.**
- `deps.py:144` lets a superuser token carry an `org` other than the user's own. Every token is minted by `_issue`, `_issue_enrollment` or `_issue_password_change` with `user.organization_id`, so the branch is reachable only with the signing key (SEC-17).

### Sessions: refresh, logout, revocation

- Refresh token = `secrets.token_urlsafe(48)`, stored as SHA-256 (`new_refresh_token`), default life 14 days (`refresh_token_days`, `backend/veyrs/config.py:65`), row in refresh_tokens with `family_id`, `auth_method`, IP, user agent.
- `refresh`: unknown -> 401; already revoked -> revoke the whole family (`auth.py:686-697`); expired -> revoke; user inactive, org inactive, MFA newly required (for `password` sessions), password expired -> revoke + 401; locked -> 401 without revoking. Success revokes the presented row and issues a new one in the same family. **Verified.**
- `end_sessions` bumps `users.token_version` and revokes every refresh row. Called by `logout`, `change_password`, `password_reset`, and the admin user routes (`admin.py:930`, `:975`, `:1028`, `:1086`). It does **not** touch `api_keys` (SEC-03).
- Lockout does not bump `token_version` (`auth.py:13-15` docstring): a guesser cannot sign the owner out.

### Lockout and credential throttling (`lockout.py`)

| Layer | Key | Rule | Storage |
|---|---|---|---|
| Per source | `veyrs:lockout:<user>:<gen>:<sha256(ip)[:24]>` | 5 free failures, then wait 30 s doubling to 15 min; remembered 24 h | Redis |
| Per account | `users.failed_logins`, `locked_until` | only a source's free failures count; 20 -> lock 1 min doubling to 1 h | PostgreSQL, SQL increment |
| Exemption | `VEYRS_LOCKOUT_EXEMPT_NETWORKS` | exempt from the account lock only | config |

`charge` is called for wrong passwords, wrong MFA codes, wrong current passwords on `/auth/password`, `/auth/me/email`, `/auth/mfa/disable`, `/auth/mfa/recovery-codes` (`_verify_password_or_charge`) and wrong e-mail-change codes. Without Redis every failure counts toward the account layer. `ip` is `request.client.host` (`_client`); if that is the fleet proxy for everyone, "per source" means "per installation" (SEC-02).

### MFA and other factors

| Method | Code | Guess bound | Storage |
|---|---|---|---|
| TOTP (RFC 6238, SHA-1, 6 digits, +/-1 step) | `mfa.verify` | lockout budget; replay refused by `mfa_last_step` | `users.mfa_secret` Fernet-sealed (`mfa.seal`) |
| E-mail / Telegram code (6 digits, `mfa_code_ttl` 300 s) | `mfa_delivery.issue`, `check` | 5 tries per code (atomic INCR), 1 send / 30 s, 6 / 15 min | Redis, SHA-256(user:code) |
| Recovery codes (10 x 12 chars) | `use_recovery_code` | lockout budget | `users.mfa_recovery_codes` SHA-256 |
| RADIUS Access-Challenge | `radius_auth.answer_challenge` | RADIUS server | Redis challenge id, single use |
| OIDC `amr` | `oidc_auth.finish` | IdP | only when `require_mfa_amr` |

- Fail closed: an enabled TOTP whose secret cannot be unsealed refuses the login (`mfa.unseal`, `auth.py:595-610`); a Redis error in code checking returns "no" (`auth.py:1224-1227`). **Verified.**
- Disable and recovery-code replacement need password **and** a code (`mfa_disable`). **Verified.**
- Organization policy: `mfa_policy.required_for` gates password logins and password-method refreshes; SSO sessions (`auth_method="sso"`) pass the refresh check (`auth.py:721-725`) regardless (SEC-04).

### Directory and federated sign-in

| Source | Code | Controls present |
|---|---|---|
| LDAP / AD | `ldap_auth.authenticate` | `escape_filter_chars` on the identifier (`_escape`); TLS required when enabled (`validate`, `ldap_auth.py:269`); certificate verification can be switched off per org (`verify_certificate`, `ldap_auth.py:419-421`); DN identity match (_identity_matches); JIT off by default, default roles empty |
| RADIUS | `radius_auth.authenticate` | response authenticator verified (`verify_response`); secret Fernet-sealed |
| OIDC | `oidc_auth.start` / `finish` / `verify_id_token` | PKCE S256, nonce, single-use `state` in Redis, browser-binding cookie (HttpOnly, SameSite=Lax, path `/api/v1/auth/oidc`), asymmetric algorithms only, `at_hash`, `email_verified is True`, one-time hand-off code bound to the same cookie |

Directory/RADIUS/OIDC role sync (`_sync_directory_roles`) only adds/removes rows with `origin="directory"` and always estate-wide (`team_id=None`).

### Account recovery and e-mail change

`password_forgot` always answers 202; only a unique, active, local account of an org with `self_service_reset` gets an 8-digit code (`account_codes.issue`, 15 min, 5 tries, Redis, fail closed). `password_reset` answers one 400 for every failure and ends all sessions on success. E-mail change requires the current password, sends the code to the new address, notifies the old one (`email_change_confirm`). **Verified.**

### API keys

`new_api_key`: prefix `token_hex(4)`, secret `token_urlsafe(32)`, Argon2 hash of the secret. `create_api_key` needs `apikey:write`, refuses scopes beyond the creator's permissions (`admin.py:1374-1380`), default expiry 365 days but `null` is accepted (no expiry, `backend/veyrs/api/v1/schemas.py:783`). _principal_from_api_key checks only `revoked_at` and `expires_at` (`ApiKey.is_usable`); the creator's state is not consulted (SEC-03). API keys are never platform administrators (`is_platform_admin`).

### Agents and enrolment

Agent tokens use the scheme word `veyrsagent`, so `split_api_key` rejects them outright (`new_agent_token`). Enrolment, rotation, tool toggles: `agent:admin` (`enroll_agent`). An agent reaches only `/agents/self/*` (7 operations); claim re-authorises target and tool (`claim_next`); writes require the lease (`verify_lease`, constant-time comparison). A disabled agent gets 403, not 401 (`backend/veyrs/security/agent_auth.py:53-60`). The reference agent rebuilds argv locally from a tool template and its own allowlist (agent docstring). **Verified.** "Enrolment routes" in the MFA sense are `ENROLLMENT_ROUTES` (`deps.py:228`).

## User management

| Operation | Route permission | Code | Guard |
|---|---|---|---|
| Grant roles | `user:write` / `role:admin` | `_assign_roles` | without `role:admin`, cannot grant a role exceeding own permissions; team must belong to the tenant |
| Narrow grants to teams | `role:admin` | `set_user_scope` | caller cannot narrow own grants |
| Custom roles | `role:admin` | `create_role`, `update_role` | permission strings validated; built-ins immutable; **no ceiling** (SEC-06) |
| Deactivate | `user:delete` | `delete_user` | not self; soft delete + `end_sessions`; keys untouched |
| Superuser flag | host only | `platform_admin` (CLI) | no API path sets `is_superuser` |
| Unlock | host only | `lockout.unlock` via `veyrs unlock --email` (`mfa_admin.unlock`, audited `user.unlock_by_operator`) | bumps the per-source generation; otherwise the lock lapses at `locked_until` and the next successful sign-in resets the counters (`succeeded`); no API route or console action unlocks |

## Roles and permissions

`permissions.py`: `RESOURCES` has **50** entries (`permissions.py:9-25`), `ACTIONS` 4, `ALL_PERMISSIONS` **200**; wildcards `resource:*` and `*:*`. Unknown strings fail at import in `require` and `validate_builtins`. **Verified** (counted by importing the module).

| Built-in role | Concrete permissions | Notes |
|---|---|---|
| `org-admin` | 200 | `*:*`; platform admin in the home organization |
| `platform-admin` | 1 | `platform:admin` |
| `security-manager` | 69 | includes `ticket:admin`, `riskregister:delete` |
| `security-engineer` | 37 | `agent:read/write`, not `agent:admin` |
| `soc-analyst` | 26 | reads `sentinel`, cannot approve |
| `detection-engineer` | 19 | |
| `sentinel-approver` | 7 | `sentinel:write` |
| `team-lead` | 14 | |
| `asset-owner` | 11 | |
| `compliance-officer` | 21 | |
| `executive` | 22 | `risk:write`, `riskregister:write` |
| `auditor` | 19 | read only |
| `service-account` | 11 | `event:write` |
| `read-only` | 11 | |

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
- `init_db` enables + forces RLS and creates `veyrs_tenant_isolation` on every model table with a non-null `organization_id`, except `RLS_TABLES_SKIP` (cli.py:48); credential tables `users`, `refresh_tokens`, `api_keys`, `exec_agents` get the PREAUTH predicate (visible while unbound, strict once bound, `cli.py:63`, `:77`).
- Production refuses to start under a superuser or `BYPASSRLS` role (`lifespan`, `rls_bypass_problem`). The unbound-query guard `tenant_guard._check` is `off` in production (`MODE`, `tenant_guard.py:41`).
- Extra policies: `audit_log`, `ai_audit_log`, `auth_events` add `veyrs_audit_prune_read/delete` (`current_setting('veyrs.audit_prune') = 'on'`); `auth_events` reads unattributed rows only under `veyrs.auth_events_unattributed = 'on'` (step_auth.py). Any session may set either GUC; only `retention` and `list_auth_events` do (SEC-08).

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
| CORS | `allow_origins = VEYRS_CORS_ORIGINS` (empty by default), `allow_credentials=True`, fixed method/header lists (`main.py:99-108`) | Empty list = no cross-origin. Credentials flag is moot without cookie auth. |
| Security headers | API: `SECURITY_HEADERS` incl. CSP `script-src 'self'`, set by `RequestContextMiddleware`; console vhost: CSP without `unsafe-inline` for scripts, HSTS, `X-Frame-Options DENY` (nginx-veyrs-console.conf) | Verified. Docs vhost has no CSP and no HSTS (nginx-veyrs-docs.conf) (SEC-13). |
| Correlation id | client value sanitised (`sanitize_correlation_id`) | Verified |
| Rate limit | auth paths (`AUTH_PATH_MARKERS`: login, refresh, mfa, password, me/email): 10/min per `client_ip`; others: 240/min per verified JWT subject, verified API key id, else IP; `/healthz`, `/readyz`, `/metrics`, `OPTIONS` exempt (`_identity`) | Verified. `/auth/oidc/*` and `/auth/sso` fall in the general tier (SEC-18). In-process fallback multiplies by worker count (4). |
| Client address | `client_ip` = `request.client.host`; uvicorn 0.34.0 `--proxy-headers` walks `X-Forwarded-For` right-to-left past `VEYRS_FORWARDED_ALLOW_IPS` (default `127.0.0.1`) | The application never reads `X-Forwarded-For` itself (verified). nginx appends (`$proxy_add_x_forwarded_for`); with a fleet proxy in front and the default trust list, every caller resolves to the proxy (SEC-02). |
| Request size | nginx `client_max_body_size 128m` on `/api/`; no app-wide cap. Per-feature caps: webhooks `MAX_INBOUND_BYTES` (checked after the body is read), background jobs 64 MiB (`MAX_BODY`), agent results 64 MiB | Verified. Bodies are read fully into memory before most caps apply. |
| Background jobs | `BackgroundJobMiddleware` turns a write with `Prefer: respond-async` into a job after `_claims` checks only the JWT signature; the replay runs the full dependency tree | Authorization holds (replayed request re-authenticates). Revoked tokens still create rows and buffer bodies (SEC-07). |
| Statement bounds | `statement_timeout 30s`, `idle_in_transaction_session_timeout 60s` per connection (`_harden_connection`) | Verified (best effort; logged once if refused) |
| Error bodies | validation errors echo `loc/msg/type` only; DB errors -> generic 500 with correlation id (`main.py:164-224`) | Verified |
| OpenAPI | off in production unless `VEYRS_EXPOSE_OPENAPI` (`main.py:74`) | Verified |
| Production gate | `assert_production_safe`: debug off, explicit secret key, no bootstrap DB password, https `public_base_url`, explicit `encryption_key`, vault config | Verified |

## Input validation

- Pydantic models on every JSON body (FastAPI); the validation handler never echoes values (`main.py:164-178`). Field limits are per schema (e.g. `ApiKeyCreate.name` 2-160, `expires_in_days` 1-3650).
- Closed grammar for AI search (a model's output is never executed as a query; it is validated against fixed tables first): `nlquery.validate` / `_validate_filter` check field, operator and value against fixed tables; `compile_query` builds an ORM statement and always appends `Finding.organization_id == organization_id`. **Verified.**
- XML: `xmlsafe.reject_entity_declarations` before every `ElementTree.fromstring` (importers, SBOM, documents, intel_plus, CWE feed). External entities are not resolved by ElementTree. **Verified** at the five call sites.
- Outbound URLs: `net_guard.check_url` resolves and checks every address; link-local and metadata always blocked; private allowed by default (`outbound_allow_private=True`); DNS rebinding documented as residual (SEC-16).
- Subprocesses: list argv, no shell (`clone_and_scan` passes `--` before the URL, https only, `GIT_ALLOW_PROTOCOL=https`). **Verified.**

## SQL injection

Every `text()` built from a non-constant string, judged:

| Site | What is interpolated | Judgement |
|---|---|---|
| cli.py sync_columns (`backend/veyrs/cli.py:135-222`), init_db (`:338-343`) | table/column/constraint names from SQLAlchemy metadata | Code-defined identifiers, CLI only. Not injectable. |
| `partitions.drop_expired` (`partitions.py:53`) | partition name from `pg_class`, re-checked by `_NAME` regex | Not injectable. |
| `detection/engine.py` `:171,197,199,214` | constant `veyrs_detection_samples` | Not injectable. |
| `retention._run_rule` (`backend/veyrs/services/retention.py:126-137`) | `rule.table`, `rule.where` from the module's rule table (`retention.py:54`), an integer batch size; cutoff bound | Not injectable. |
| `events/store/postgres.py` `:153,164`, `detection/engine.py` `:167` | SQL compiled from VQL by `Compiler`; values through `Dialect.param`, identifiers through `Dialect.q` or the field catalogue, JSON paths as bound arrays, strftime formats as bound parameters | Parameterised by design (verified for `param`, `q`, `doc`, `strftime`). The full compiler (900+ lines) is **Needs manual verification**. |
| `report_builder.py:890` | `literal_column(f"g{i}")`, integer index | Not injectable. |
| `admin.py:1488`, `retention.py:121`, `tenant_guard.py:112` | constants | Not injectable. |

No f-string reaches `session.execute` with request data. ORM elsewhere.

## CSRF

Authentication is a header (`Authorization: Bearer`, `X-API-Key`, `X-Agent-Token`), never a cookie: a cross-site form cannot attach it, and CORS allows no origin by default. The only cookie is the OIDC binder (`HttpOnly`, `SameSite=Lax`, path-scoped, `_set_bind_cookie`); `SameSite=Lax` keeps it off cross-site `POST /auth/oidc/exchange`. **Verified:** no CSRF surface on authenticated routes.

## XSS

- Tokens live in `localStorage` (`app.js:16-26`, risk register R-16 "Accepted"): any script injection is token theft.
- The rich-text renderer `richText()` at `frontend/console/app.js:5427` escapes first, then re-adds a fixed tag set; links only `https?://` or `mailto:`, `rel="noopener noreferrer"`; mention ids are hex. The plain escape function at `frontend/console/app.js:266` escapes `& < > " '`. **Verified** for the rich-text renderer.
- `app.js` has 270 `innerHTML` occurrences and 1,412 `esc(` calls; they were not traced one by one. **Needs manual verification.**
- Mitigation: CSP `script-src 'self'` on the console vhost and the API; no inline handlers claimed by the nginx comment. MFA QR is server-rendered SVG (`qr_svg`).
- `_sso_back` HTML fallback escapes `<` only, in text context. Adequate for that context.

## Secret management

- `secrets.encrypt` / `decrypt`: `v1:` Fernet (key `VEYRS_ENCRYPTION_KEY`, HKDF-derived from the secret key when unset, refused in production), `vault:` KV v2 reference, `vm1:` mirror. Rotation via `VEYRS_ENCRYPTION_KEY_PREVIOUS` + `veyrs secrets rekey` (`reseal`). Registry of sealed columns: `secret_storage.COLUMNS`.
- One-way: passwords and API/agent key secrets (Argon2), refresh tokens and recovery codes (SHA-256), MFA codes (SHA-256 in Redis), feed tokens (`token_ok`). Agent lease tokens are stored in clear in `agent_jobs.lease_token` (short-lived).
- `.env`: `0640 root:veyrs` per the unit comment; vault credentials are file paths, not values (`config.py:57-61`). Audit payloads are scrubbed of credential-named keys (`scrub`).
- Trust store: `trust_store` adds platform-admin CAs to every outbound TLS context (`httpx_verify`); adding a CA is therefore an installation-wide MITM capability, platform-admin only.

## Certificate management

`web_tls`: CSR and key generated server-side, key sealed immediately and never returned; certificate attach/import runs chain verification (`evaluate`); install is a DB flag read by the root `veyrs tls-sync` every 30 s, which writes fixed templates (`render`), runs `nginx -t` and rolls back on failure (`sync_node`). All 10 `/admin/web-certificate*` operations require `platform_admin`. **Verified**; the DB-to-root channel carries PEM and fingerprints only, no free-text nginx directives.

## Privileged operations

| Operation | Who | Path to privilege | Judgement |
|---|---|---|---|
| Software update (release/upload/local) | platform admin | API writes a JSON request to the spool; root `veyrs-updater.sh` verifies `SHA256SUMS.sig` with the **installed** `release/allowed_signers` | Signature required. Verified. |
| Software update (git) | platform admin | console sets URL, token **and** allowed signers (`set_git_source`) unless `.env` pins `VEYRS_UPDATE_GIT_URL`; signature check optional (`veyrs-updater.sh` `verify_git`) | Platform admin -> arbitrary code as root (SEC-01). |
| Module switch | platform admin | `installation_settings`; root `modules sync-units` starts/stops only units declared in code (`module_units.sync`) | Bounded. Verified. |
| Web certificate | platform admin | see above | Bounded. Verified. |
| Sentinel response | `sentinel:write` approves; responder applies | API only sets `queued`; responder (own user, `LoadCredential=`) re-checks 13 controls (responder) | Verified in code headers; controls themselves not re-audited here. |
| Agent execution | `agent:write` queues; `agent:admin` enrols | target authorised server-side (`authorise_target`) and agent-side allowlist; argv built by the agent | Verified. Agent unit runs as root (veyrs-agent.service). |
| Diagnostics node delete | platform admin | DB row | Bounded. |

## Audit logging

| Table | Writer | What | Protection |
|---|---|---|---|
| `audit_log` | `audit.record` | 174 distinct literal `action` strings (organization, user, cmdb, web_certificate, agent, compliance, ... ); actor, IP (`request.client.host`, `audit_actor`), user agent, correlation id, scrubbed `changes` | RLS strict; append-only trigger; retention 400 days |
| `auth_events` | `audit.record_auth` | login, refresh, logout, password reset, MFA routes; reason codes (`bad_password`, `locked`, `throttled`, `reuse_detected`, `sso:*`); read through `GET /api/v1/auth-events` with `audit:read` | per-command policies; append-only trigger |
| `ai_audit_log` | `audit.record_ai` | AI gateway calls | RLS strict; append-only trigger |

Writes happen in a SAVEPOINT and never raise into the caller: a failed audit insert is logged at ERROR and the business change commits (fail-open by design, `audit.py:1-6`). The append-only trigger does not bind the table owner, which is the application role (step_auth.py docstring).

## Operations without an authenticated principal

The 14 operations of dev-endpoints.html#public (no `get_principal`, `get_agent` or `lease_token` in `deps`), each reviewed:

| Operation | Handler | Authenticated another way? | Public by design? | Observations |
|---|---|---|---|---|
| `POST /api/v1/auth/login` | `login` | is the credential exchange | Yes | strict auth bucket, lockout, generic 401, audit |
| `POST /api/v1/auth/refresh` | `refresh` | refresh token (SHA-256 lookup) | Yes | strict bucket; family revocation |
| `POST /api/v1/auth/password/forgot` | `password_forgot` | none | Yes | constant 202; send throttle per account; can e-mail a known address 6 times / 15 min |
| `POST /api/v1/auth/password/reset` | `password_reset` | 8-digit e-mailed code, 5 tries | Yes | constant 400; ends sessions |
| `GET /api/v1/auth/sso` | `sso_available` | none | Yes | boolean only; iterates all active orgs per call (general bucket) |
| `GET /api/v1/auth/oidc/{org_slug}/start` | `oidc_start` | none | Yes | same 404 for unknown and unconfigured org; writes a Redis flow key per call; general bucket (SEC-18) |
| `GET /api/v1/auth/oidc/callback` | `oidc_callback` | single-use `state` + binder cookie + IdP code | Yes | refuses superusers, locked, inactive; audit `sso:*` |
| `POST /api/v1/auth/oidc/exchange` | `oidc_exchange` | one-time hand-off + binder cookie | Yes | hand-off consumed before the binder check (a stolen code without the cookie only burns it) |
| `POST /api/v1/integrations/itsm/{organization_slug}/{connector_slug}/inbound` | `itsm_webhook` | HMAC-SHA256 over `timestamp.body`, 300 s window | Yes (machine) | no replay nonce; 404 vs 401 reveals a configured connector (SEC-09) |
| `GET /api/v1/sentinel/feed/{org_slug}/{token}/blocklist.txt` | `feed_public` | 256-bit token in path, hashed compare | Yes (FortiGate pull) | 404 for every refusal; token lands in access logs (SEC-11) |
| `POST /api/v1/soar/inbound/{organization_slug}/{webhook_slug}` | `inbound_webhook` | HMAC, 300 s window, signature-digest nonce in `soar_webhook_deliveries` | Yes (machine) | starts playbooks; body read before size check |
| `GET /healthz` | `healthz` | none | Yes | discloses app name and exact version |
| `GET /readyz` | `readyz` | none | Yes | discloses DB/Redis exception class names; takes a pooled DB connection and builds a new Redis client per call, rate-limit exempt |
| `GET /metrics` | `metrics` | `VEYRS_METRICS_TOKEN` (constant-time), 404 otherwise; 404 in production without a token | Protected inside the handler | rate-limit exempt |

## Findings

| ID | Severity | Label | Component | File:line | Description | Evidence | Impact | Recommendation |
|---|---|---|---|---|---|---|---|---|
| SEC-01 | High | Confirmed vulnerability | Software update (git) | services/updates.py:317-353, api/v1/updates.py:82, scripts/veyrs-updater.sh:330-395 | Unless `.env` sets `VEYRS_UPDATE_GIT_URL`, a platform administrator sets the git repository, token and allowed-signers text from the console; the root updater clones that repository and installs it; signature verification runs only when signers are set, and the same admin sets them. | `git_source` returns `origin="console"` with `signers` from the DB row; `load_console_git_source` writes them to `$WORK/allowed_signers`; `verify_git` prints `not required` when unset. The comment at `backend/veyrs/config.py:225-229` states the console "may choose WHETHER ... never WHERE" - contradicted. | Any platform admin (any `org-admin` of the home organization, or holder of `platform:admin`) gets root code execution on every app node through `POST /admin/updates/apply` with `source=git`. A stolen platform-admin session becomes host compromise. | Make the git URL and allowed signers host-only (`.env`), or require a host-side signers file for console URLs; refuse `source=git` without a verified tag signature. |
| SEC-02 | Medium | Needs manual verification | Rate limiting, lockout, audit IP | ratelimit.py:149, veyrs-api.service, nginx-veyrs-console.conf | Behind the fleet reverse proxy, the default `VEYRS_FORWARDED_ALLOW_IPS=127.0.0.1` makes uvicorn resolve every caller to the proxy address. | Unit default `127.0.0.1`; nginx `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`; `main.py:140-150` states every request arrives from the fleet reverse proxy. Production `.env` not inspected. | One client exhausts the 10/min auth bucket for everybody (sign-in DoS); 5 bad passwords from anywhere put the target account's single "source" into back-off (the R-13 DoS, back); audit and `auth_events` record the proxy, not the actor. | Add the proxy to `VEYRS_FORWARDED_ALLOW_IPS` in `.env`, confirm the proxy overwrites rather than forwards `X-Forwarded-For`; add a startup warning when every request comes from one address. |
| SEC-03 | Medium | Confirmed vulnerability | API keys | deps.py:173-194, admin.py:1071-1087, auth.py:145 | API keys keep working after their creator is deactivated, deleted or loses roles; scopes are a snapshot taken at creation. | `_principal_from_api_key` checks only `ApiKey.is_usable` (revoked/expired); `delete_user` and `end_sessions` never touch `api_keys`; no code revokes keys by `created_by_id` (grep). `expires_in_days` accepts `null`. | A departed administrator's key keeps its full scopes (up to `*:*` minus platform admin) for up to 10 years or forever. | Revoke keys on creator deactivation/deletion, or intersect key scopes with the creator's current permissions at request time; cap expiry. |
| SEC-04 | Medium | Potential vulnerability | MFA policy / SSO | api/v1/auth.py:721-725, oidc_auth.py:374 | An organization with `require_mfa` still accepts SSO sign-ins with no second factor unless `require_mfa_amr` is on (default `False`). | `DEFAULTS["require_mfa_amr"] = False` (`backend/veyrs/services/oidc_auth.py:79`); the SSO exchange issues `auth_method="sso"`; the refresh handler exempts `sso` from the MFA check. | MFA requirement silently not enforced for SSO users when the IdP does not enforce it. | Default `require_mfa_amr` to the org's `require_mfa`, or show the gap in the MFA policy screen. |
| SEC-05 | Medium | Potential vulnerability | Timers running app code as root | veyrs-intel-sync.service, veyrs-digest.service, sync-intel.sh | The intelligence worker and the digest run the full application as `User=root` with no sandboxing; the scripts `source` `.env` as shell. | Unit files: `User=root`, no `ProtectSystem`, `NoNewPrivileges`, `CapabilityBoundingSet`. The worker parses NVD JSON, EPSS gzip, KEV JSON, CWE XML zip and `intel-sources` feeds (TAXII/MISP/CSV) from the internet every minute. | Any parser or dependency RCE runs as root instead of `veyrs`. | Run both as `User=veyrs` with the same hardening block as `veyrs-jobs.service`. |
| SEC-06 | Low | Potential vulnerability | Custom roles | admin.py:1329, admin.py:819 | `role:admin` has no ceiling: its holder can add any permission (incl. `*:*`, `platform:admin`) to a custom role it holds, effective on the next request. | `update_role` validates strings only; `_assign_roles` skips the excess check for `role:admin`. | A custom role granting `role:admin` to a non-admin equals full org control, and in the home org platform admin, which chains to SEC-01. | Apply the "cannot exceed own permissions" rule to role create/update too. |
| SEC-07 | Low | Potential vulnerability | Background job middleware | background_jobs.py:205, :234 | A job row is created and the body (up to 64 MiB) buffered on JWT signature alone; no check of `tv`, user state or concurrency. | `_claims` = `decode_access_token` only; `_create` inserts before the replay authenticates. | Logged-out or deactivated tokens (until `exp`, 30 min) can create `background_jobs` rows and hold memory; 240 req/min x 64 MiB per user. | Resolve the principal (or at least `tv`/active) before queueing; cap concurrent jobs per user. |
| SEC-08 | Low | Potential vulnerability | Database privilege model | step_auth.py, cli.py:338-343 | The API connects as the table owner; any session can set `veyrs.audit_prune` / `veyrs.auth_events_unattributed`. | step_auth docstring: owner can `DISABLE TRIGGER`; policies test only `current_setting(...)='on'`. | After any SQL injection, RLS, append-only audit and tenant isolation are all bypassable from the same role. Defence in depth only. | Connect the API as a non-owner role; gate the prune/unattributed policies on a role, not a GUC. |
| SEC-09 | Low | Confirmed vulnerability | ITSM inbound webhook | integrations.py:649, itsm_inbound.py:102 | A captured signed request can be replayed within 300 s; unknown org/connector answers 404 while a bad signature answers 401. | No nonce store (SOAR has `soar_webhook_deliveries`); docstring claims "the same 404/401 regardless". | Duplicate ticket transitions/comments; confirms which org+connector slugs have inbound enabled. | Reuse the SOAR signature-digest nonce; answer 404 for signature failures. |
| SEC-10 | Low | Confirmed vulnerability | Agent lease token | agent_auth.py:81-104 | `?lease_token=` is still accepted, "until the next minor release" after 0.41.0; still accepted at 0.91.0. | `Query(deprecated=True)` still wired into all 4 lease routes. | Lease tokens of old agents land in nginx/proxy access logs. | Remove the query parameter. |
| SEC-11 | Low | Potential vulnerability | Sentinel blocklist feed | sentinel/api.py:852 | The feed token is a URL path segment. | Route `/sentinel/feed/{org_slug}/{token}/blocklist.txt`; console vhost `access_log` on. | Anyone with access-log read access can read the block list (low sensitivity) and keep polling until rotation. | Accept the token in a header where the FortiGate supports it; scrub the path in logs. |
| SEC-12 | Low | Needs manual verification | Console XSS surface | app.js | 270 `innerHTML` sinks; tokens in `localStorage`. | Counted; only `esc` and `richText` read. | One unescaped sink = session theft (mitigated by CSP `script-src 'self'`). | Lint for `innerHTML` without `esc`; consider moving the refresh token to an HttpOnly cookie. |
| SEC-13 | Low | Confirmed vulnerability | Docs Center vhost | nginx-veyrs-docs.conf | The `default_server` vhost proxies `/api/` without CSP or HSTS. | File comments: "No Content-Security-Policy here"; no `Strict-Transport-Security`. | API responses carry their own CSP, so impact is limited to the static docs pages. | Add HSTS and a CSP once the Docs Center is audited. |
| SEC-14 | Low | Potential vulnerability | Logical backups | veyrs-pgdump.sh | Dumps are copied off-host unencrypted; first SSH contact is trusted (`StrictHostKeyChecking=accept-new`). | `scp` of the `-Fc` file; script comment: archive holds every password hash and Fernet blob. | Off-host host compromise yields hashes and sealed secrets (still need `VEYRS_ENCRYPTION_KEY`). | Encrypt the dump (age/gpg) before copy; pin the host key. |
| SEC-15 | Info | Needs manual verification | Audit writer | audit.py:83 | Audit insert failures are swallowed (logged) and the action commits. | `except Exception: log.exception(...)`. | A failure mode that breaks audit inserts leaves no trail of the actions. | Alert on `veyrs.audit` ERROR lines. |
| SEC-16 | Low | Potential vulnerability | Outbound connections | net_guard.py:74, ldap_auth.py:421 | Private ranges allowed by default; DNS rebinding not covered; LDAP certificate verification can be turned off; the OIDC token endpoint from discovery is not passed through `check_url`. | Module docstring "Residual risk"; `validate=ssl.CERT_NONE if not verify`. | Admin-configured SSRF into the LAN; MITM of directory binds when verification is off. | Pin the resolved address for the request; warn on `verify=false`. |
| SEC-17 | Info | Confirmed vulnerability | JWT resolver | deps.py:144 | A superuser token may name any `org`; no issuer mints one. | All three `create_access_token` callers pass `user.organization_id`. | Dead branch; with a leaked signing key it grants cross-tenant superuser access (the key already grants everything). | Remove the branch or require `org == user.organization_id`. |
| SEC-18 | Low | Potential vulnerability | Rate limit tiers | ratelimit.py:48 | `/auth/oidc/*` and `/auth/sso` are not in `AUTH_PATH_MARKERS`. | Marker tuple lists login, refresh, mfa, password, me/email only. | 240 unauthenticated OIDC starts/min per address, each a Redis write and possibly a discovery fetch. | Add `/auth/oidc` and `/auth/sso` to the strict tier. |

## What could not be verified

- Production `.env` (`VEYRS_FORWARDED_ALLOW_IPS`, `VEYRS_CORS_ORIGINS`, `VEYRS_METRICS_TOKEN`, `outbound_allow_private`, `secret_backend`) and the fleet reverse proxy's `X-Forwarded-For` handling: SEC-02 stays open until read.
- RLS flags of the partitioned parent `security_events` (not in `schema.json`).
- Whether the running units equal the repository copies (deploys do not reinstall units, per dev-units).
- The VQL compiler beyond `param`/`q`/`doc`/`strftime`; the Sentinel 13 controls; every `innerHTML` sink; LDAP/RADIUS libraries' own parsing.
- No dynamic test, fuzzing or dependency scan was run (brief: no test suite).
