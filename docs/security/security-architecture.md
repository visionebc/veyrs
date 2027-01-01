---
title: Security architecture
purpose: Show how VEYRS authenticates, authorizes, isolates tenants, protects secrets and records evidence, with the code location and verification status of every control.
scope: Controls implemented in the VEYRS backend, nginx configs, systemd unit and container stack at 0.93.0; it does not cover the operator's network, the hypervisor or third-party services.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/security/auth.py, backend/veyrs/security/lockout.py, backend/veyrs/security/secret_vault.py, backend/veyrs/security/platform.py, backend/veyrs/services/audit.py, backend/veyrs/services/net_guard.py, backend/veyrs/schema_steps/step_auth.py, backend/veyrs/modules.py, requirements.txt, install.sh, tests/test_phase10_hardening.py, tests/test_phase6_ai.py, backend/veyrs/security/deps.py, backend/veyrs/security/permissions.py, backend/veyrs/security/scope.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/secrets.py, backend/veyrs/main.py, backend/veyrs/observability.py, backend/veyrs/db.py, backend/veyrs/cli.py, infrastructure/nginx-veyrs-console.conf, infrastructure/systemd/veyrs-api.service, docker/compose.yaml]
related: [security/authentication.md, security/authorization.md, security/risk-register.md, security/hardening.md, THREAT_MODEL.md, SECURITY.md, AI_SECURITY.md]
---

# Security architecture

This is the map of VEYRS's security controls. Each control row names the code that implements it and a **Status** using the portal vocabulary. `Verified` means the behaviour was read in code at 0.93.0 and either observed on a running node on 2026-11-17 (read-only requests, release 0.39.1) or covered by a test whose assertions were read. `Implemented` means it is in the code and was read, but not observed at runtime. Findings against these controls are in the [risk register](risk-register.md).

## Security model in one page

1. **Every request is authenticated and authorized on the server.** There is no client-side-only check. The only public routes are the sign-in endpoints, the forgotten-password endpoints, the SSO entry points, the probes and (outside production) the OpenAPI schema; three more are authenticated by a signature or a path token instead of a principal ([authorization.md, section 7](authorization.md#7-public-and-permissionless-routes)).
2. **A principal always carries an organization.** `get_principal` binds the PostgreSQL session variable `veyrs.current_org` for the whole request, so row level security (RLS) filters every tenant table even if a query forgets its `WHERE`.
3. **Permissions are re-read from the database on every request.** The JWT's `perms` claim is informational; revoking a role takes effect on the next call.
4. **Secrets are reversibly encrypted or held in an external vault.** Passwords and API-key secrets are hashed with Argon2id; refresh tokens and recovery codes with SHA-256.
5. **Failures are generic to the caller and specific in the audit log.** A wrong password, unknown user, locked or disabled account all return the same `401 invalid credentials`.

## Trust boundaries

```mermaid
flowchart LR
  subgraph Z0["Untrusted"]
    U["Browser or API client"]
    AG["Execution agent"]
    EXT["External services: IdP, directory, RADIUS, vault, feeds, AI providers"]
  end
  subgraph Z1["Edge"]
    FP["TLS terminating proxy"]
    NG["nginx console vhost"]
  end
  subgraph Z2["Application node"]
    API["uvicorn: veyrs.main app"]
    RL["RateLimitMiddleware"]
    RC["RequestContextMiddleware"]
    DEP["get_principal and require"]
  end
  subgraph Z3["Data"]
    PG[("PostgreSQL with RLS")]
    RD[("Redis")]
  end
  U -->|"HTTPS"| FP
  AG -->|"HTTPS, X-Agent-Token"| FP
  FP -->|"HTTP"| NG
  NG -->|"proxy to 127.0.0.1:8000"| API
  API --> RC --> RL --> DEP
  DEP -->|"set_tenant"| PG
  API -->|"rate limits, MFA codes, SSO state"| RD
  API -->|"outbound, admin-configured URLs"| EXT
```

**Legend.** Rectangles are processes; cylinders are data stores; solid arrows are request flow. The boundary between *Untrusted* and *Edge* is where TLS is terminated; the vhost listens on plain HTTP and, since 0.42.0, includes the `listen 443 ssl` block that the root `veyrs-tls-sync.timer` writes once a certificate is chosen under Web certificate (`infrastructure/nginx-veyrs-console.conf:9-14`); without one, a TLS-terminating proxy in front of nginx is required. The application binds `127.0.0.1` only (`infrastructure/systemd/veyrs-api.service:29`). Middleware runs outside-in: CORS, then `RequestContextMiddleware`, then `RateLimitMiddleware`, then `BackgroundJobMiddleware` (0.68.0: a write sent with `Prefer: respond-async` becomes a background job after the limiter counted it), so a 429 or a 202 still carries a correlation id and the security headers (`backend/veyrs/main.py:90-109`).

| Boundary | Crossing | Controls | Status |
|---|---|---|---|
| Internet to edge | Browser, API client, agent | TLS at the front proxy (operator-supplied), HSTS header | Verified (header observed) |
| Edge to application | nginx to uvicorn on loopback | Trusted-proxy list `VEYRS_FORWARDED_ALLOW_IPS`; `--no-server-header` | Implemented |
| Application to database | SQLAlchemy | Parameterized queries, RLS bound per request, `statement_timeout` 30 s | Implemented |
| Application to Redis | Rate limits, sign-in back-off counters, MFA codes, SSO flow state | Fail closed for MFA and SSO; rate limits fall back to per-worker windows and retry Redis every 30 s; the back-off falls back to the account lock | Implemented |
| Application to external services | IdP, LDAP, RADIUS, vault, ITSM, scanners, asset sources (NetBox), XDR connectors, AI, feeds, outbound webhooks (0.93.0, HMAC-signed, `net_guard` on every attempt) | Admin-configured URLs only; TLS verification on by default; one outbound guard (`services/net_guard.py`) always refuses link-local/metadata, refuses loopback unless `VEYRS_OUTBOUND_ALLOW_LOOPBACK` (default off) and private ranges only when `VEYRS_OUTBOUND_ALLOW_PRIVATE` is turned off (default on; settings `outbound_allow_loopback` and `outbound_allow_private`, `backend/veyrs/config.py:89-92`; R-09); every HTTP client routes through the optional outbound proxy set by a platform administrator (0.58.0, `services/outbound_proxy.py`, proxy password sealed); TLS verification uses the installation trust store (0.40.0, `services/trust_store.py`) | Implemented |
| Agent to application | `/api/v1/agents/self/*` | Separate credential type, no permission set. The SATOM link (0.79.0) is an inventory-only agent whose allowlist is the SATOM addresses an administrator types; its token is the pairing code, shown once (`backend/veyrs/services/satom_link.py`) | Implemented |

## Request authentication and authorization decision flow

```mermaid
flowchart TD
  A["Request arrives"] --> B{"Path in rate-limit EXEMPT_PATHS?"}
  B -->|"yes: healthz readyz metrics"| R0["Route handler"]
  B -->|"no"| C{"Auth path marker?"}
  C -->|"yes"| D["Check per-IP budget 10 per minute"]
  C -->|"no"| E["Check per-credential budget 240 per minute"]
  D --> F{"Allowed?"}
  E --> F
  F -->|"no"| X429["429 with Retry-After"]
  F -->|"yes"| G{"Credential header"}
  G -->|"X-API-Key"| H["Prefix lookup then Argon2 verify"]
  G -->|"Bearer JWT"| I["Decode: signature, aud, iss, exp"]
  G -->|"none"| X401["401 not authenticated"]
  I --> J["Load user and org: active, not deleted"]
  H --> K["Key usable: not revoked, not expired"]
  J --> L["Re-read role permissions from DB"]
  K --> M["Expand key scopes"]
  J -->|"fail"| X401
  K -->|"fail"| X401
  L --> N["set_tenant: bind RLS"]
  M --> N
  N --> O{"Team scope restricted?"}
  O -->|"yes, tag not scoped or exempt"| X403["403 refused rather than served unfiltered"]
  O -->|"no or tag allowed"| P{"require permission held?"}
  P -->|"no"| X403b["403 missing permission"]
  P -->|"yes"| Q["Handler runs with tenant-bound session"]
```

**Legend.** Diamonds are decisions, rectangles are steps, `X4xx` boxes are terminal error responses. Sources: `RateLimitMiddleware`, `backend/veyrs/security/ratelimit.py:179-252`; `backend/veyrs/security/deps.py:107-321` (`effective_permissions`, `_principal_from_jwt`, `_principal_from_api_key`, `get_principal`, `require`); `enforce_route_policy`, `backend/veyrs/security/scope.py:269-286`. Not drawn: a disabled optional module answers 404 before any of this (`module_guard`), and a restricted token (`mfa_enroll`, `password_change`) is refused outside its few routes.

Agents do not take this path. `/agents/self/*` routes depend on `get_agent` (`backend/veyrs/security/agent_auth.py:37`), which resolves the `X-Agent-Token` header and binds the agent's tenant; it never produces a `Principal`.

## Control catalogue

### Authentication and sessions

| Control | Implementation | Status |
|---|---|---|
| Password hashing | Argon2id via `argon2-cffi` defaults, `backend/veyrs/security/auth.py:34,54-58`; rehash on login when parameters change (`backend/veyrs/api/v1/auth.py:693`) | Implemented |
| Constant-ish time for unknown users | A dummy hash is computed when the account is missing, federated-only, locked or backing off (`verify_password`, `backend/veyrs/security/auth.py:60-65`) | Implemented |
| Generic failure | One `GENERIC_401` body for every credential problem (`backend/veyrs/api/v1/auth.py:82-89`) | Implemented |
| Lockout | Per-source exponential back-off after 5 failures (30 s doubling to 15 min); account lock only from failures spread over several sources (20 counted, 1 min doubling to 1 h); exempt networks; `veyrs unlock`. Password and MFA failures share one budget, including the password checks of `/auth/password` and the MFA management routes (`backend/veyrs/security/lockout.py`) | Verified (`tests/test_fix_auth.py`) |
| MFA policy | Per organization `require_mfa` or per account `users.mfa_required` (0.51.0): an account without a factor gets an enrolment-only token from its password; the organization chooses the allowed methods (0.52.0) (`backend/veyrs/services/mfa_policy.py`, `backend/veyrs/security/deps.py`) | Verified (`tests/test_fix_auth.py`) |
| Password policy | Per organization (0.44.0): length above the installation floor, optional character classes, no personal data, reuse history, maximum age with forced change through a `password_change`-scoped token, self-service reset by an 8-digit e-mail code (`backend/veyrs/services/password_policy.py`, `backend/veyrs/security/account_codes.py`) | Implemented |
| Access token | JWT HS256/384/512, audience `veyrs:access`, issuer = app name, default 30 min, 60 in the `.env` written by `install.sh` (`create_access_token`, `backend/veyrs/security/auth.py:82-112`; `backend/veyrs/config.py:70-72`) | Verified (expired and forged token tests: `tests/test_phase10_hardening.py:389`) |
| Refresh token | Opaque 48-byte random, stored as SHA-256, rotated on use; one family per sign-in, replay revokes that family; refused for inactive users and disabled organizations (`backend/veyrs/security/auth.py`, `backend/veyrs/api/v1/auth.py` `refresh`) | Verified (`tests/test_fix_auth.py`) |
| Session end | Logout, password change, MFA reset, deactivation and deletion bump `users.token_version`, voiding every earlier access token (`backend/veyrs/security/auth.py` `end_sessions`, `deps.py` `_principal_from_jwt`) | Verified (`tests/test_fix_auth.py`) |
| API keys | `veyrs_<prefix>_<secret>`, Argon2id hash of the secret, prefix lookup, revocation; at most 365 days unless the organization allows no expiry; scopes capped to the creator's permissions at creation and intersected with them on every request; refused once the creator is deactivated or deleted (SEC-03; `new_api_key`, `verify_api_key_secret`, `backend/veyrs/security/auth.py:171-199`; `create_api_key`, `backend/veyrs/api/v1/admin.py:1503-1550`; `_principal_from_api_key`, `backend/veyrs/security/deps.py:199-234`) | Implemented |
| Agent tokens | `veyrsagent_<prefix>_<secret>`, distinct scheme, separate header and dependency (`backend/veyrs/security/auth.py:201-212`, `backend/veyrs/security/agent_auth.py`) | Implemented |
| MFA | TOTP (RFC 6238, replay-protected), e-mail and Telegram codes, 10 recovery codes (`backend/veyrs/security/mfa.py`, `backend/veyrs/security/mfa_delivery.py`) | Implemented |
| Federated sign-in | LDAP/AD, RADIUS (Message-Authenticator required), OIDC with PKCE S256, state and nonce (`backend/veyrs/services/ldap_auth.py`, `radius_auth.py`, `oidc_auth.py`) | Implemented |

Details and the sign-in order are in [authentication.md](authentication.md).

### Authorization and tenant isolation

| Control | Implementation | Status |
|---|---|---|
| RBAC | 51 resources x 4 actions = 204 permissions plus wildcards, 15 built-in roles; `require()` rejects unknown strings at import time (`backend/veyrs/security/permissions.py:9-53`, `backend/veyrs/security/deps.py:306-321`) | Verified (`tests/test_phase10_hardening.py:364`) |
| Anonymous probe of every route | Mechanical walk of the live route table (`tests/test_phase10_hardening.py:268`) | Verified |
| Optional modules | A switched-off module answers 404 on its routes before authorization (`module_guard`, `backend/veyrs/modules.py:273-319`); 23 feature packages under `backend/veyrs/features/` | Implemented |
| Privilege-escalation guard | Nobody but a superuser grants a role, adds a permission to a custom role or issues an API-key scope exceeding their own permissions, `role:admin` included; `platform:admin` in the home organization only from a platform administrator (SEC-06; `_within_ceiling`, `backend/veyrs/api/v1/admin.py:837-853`; `create_api_key`, `admin.py:1515-1521`) | Implemented |
| Row level security | `ENABLE` + `FORCE ROW LEVEL SECURITY` and policy `veyrs_tenant_isolation` on 207 of the 237 logical tables in the live schema (203 strict, 4 credential-keyed tables with a permissive-when-unbound variant; the 29 daily `security_events` partitions carry it too), plus `auth_events` with its own policies; `roles` and `compliance_frameworks` are app-isolated, 27 tables are global (`backend/veyrs/cli.py:67-98,339-377`, `site/devref/data/schema.json`) | Implemented |
| Tenant binding per request | `set_config('veyrs.current_org', ..., true)` and re-applied on every new transaction (`backend/veyrs/db.py:66-93`, `backend/veyrs/security/deps.py:249`) | Verified (`tests/test_phase10_hardening.py:371`, `tests/test_audit_rls.py`) |
| Non-superuser application role | The container initdb script creates the role `NOSUPERUSER NOBYPASSRLS` (`docker/initdb.d/10-app-role.sh`) | Implemented |
| Team scope | Grants with `team_id` narrow a principal; routes whose tag is not scope-aware are refused (`backend/veyrs/security/scope.py:52-286`) | Verified (`tests/test_phase26_scope.py`, existence read) |
| Platform administrator | `is_superuser`, or `platform:admin` in the home organization (0.42.2, `backend/veyrs/security/platform.py`); installation-wide pages call `platform_admin` (`backend/veyrs/api/v1/updates.py:29`); superusers never delegated to LDAP or SSO (`backend/veyrs/api/v1/auth.py:331-332,1731`) | Implemented |

Details in [authorization.md](authorization.md). Where the *application-layer* tenant filter is only a coding convention, not an enforced guard, see R-23 in the risk register.

### Secrets and cryptography

| Control | Implementation | Status |
|---|---|---|
| Reversible secrets at rest | Fernet (AES-128-CBC with HMAC-SHA256, from `cryptography`) with prefix `v1:`; `MultiFernet` for rotation (`backend/veyrs/security/secrets.py:60-113`) | Implemented |
| Key hygiene | `VEYRS_ENCRYPTION_KEY` required in production; must not also appear in `..._PREVIOUS` (`backend/veyrs/config.py:354-360`) | Verified (`tests/test_phase10_hardening.py:404`) |
| External vault | HashiCorp Vault or OpenBao KV v2; `local`, `mirror`, `vault` modes; credential files must not be world-readable (`backend/veyrs/security/secret_vault.py:146-170`, `backend/veyrs/security/secrets.py:228-292`) | Verified (`tests/test_phase48_secret_vault.py`, existence read) |
| Rekey | `veyrs secrets rekey --apply` re-seals local copies under the current key (`backend/veyrs/cli.py:1061`, `backend/veyrs/security/secrets.py:143`) | Implemented |
| Production boot guard | Refuses debug on, unset secret key, bootstrap DB password, unset or non-HTTPS public URL, SMTP host without sender, missing encryption key, incomplete vault block (`backend/veyrs/config.py` `assert_production_safe`); at start-up also a database role that bypasses RLS (`backend/veyrs/main.py`) | Verified (`tests/test_phase10_hardening.py`, `tests/test_fix_auth.py`) |
| Secret key | Minimum 32 characters; unset yields a random per-process key, which production refuses (`backend/veyrs/config.py`) | Verified (`tests/test_fix_auth.py`) |
| Key derivation | Development-only derived Fernet key: HKDF-SHA256 from `cryptography`, byte-identical to the earlier hand-written version (`backend/veyrs/security/secrets.py`) | Verified (`tests/test_fix_auth.py`, fixed vectors) |
| Credentials never in audit | `scrub()` redacts keys containing `password`, `secret`, `token` (`backend/veyrs/services/audit.py:67-78`) | Implemented |

### API protection and transport

| Control | Implementation | Status |
|---|---|---|
| Rate limiting | Per-IP auth budget (default 10/min); general budget (240/min) keyed by a verified identity (the subject of a bearer token that verifies, or an API key already verified in that worker), otherwise by client address; Redis with in-process fallback, Redis retried every 30 s (`backend/veyrs/security/ratelimit.py`) | Verified (`tests/test_phase10_hardening.py`, `tests/test_fix_auth.py`) |
| Client address | `request.client.host` only; uvicorn resolves it through `VEYRS_FORWARDED_ALLOW_IPS` (`client_ip`, `backend/veyrs/security/ratelimit.py:151-160`; `infrastructure/systemd/veyrs-api.service:24-30`) | Verified (`tests/test_phase10_hardening.py:153`) |
| CORS | Explicit origin list from `VEYRS_CORS_ORIGINS`, credentials allowed, fixed method and header lists (`backend/veyrs/main.py:101-109`) | Implemented |
| Security headers (API) | `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP/CORP `same-origin`, Permissions-Policy, CSP, HSTS (`backend/veyrs/observability.py:38-53,256-273`) | Verified (observed on a live node) |
| Security headers (console) | Same set plus CSP without script `unsafe-inline` (`infrastructure/nginx-veyrs-console.conf:30-36`, `docker/console.conf`); HSTS omitted in the container stack on purpose | Implemented |
| Error handling | Validation errors omit submitted values; DB errors return a correlation id; secret errors map to a generic 503 (`backend/veyrs/main.py:166-242`) | Verified (`tests/test_phase10_hardening.py:477`) |
| Operational endpoints | `/metrics` needs a Bearer token and answers 404 otherwise; always 404 in production without a token; `/docs`, `/redoc` and the OpenAPI schema disabled in production unless `VEYRS_EXPOSE_OPENAPI=true` (`backend/veyrs/main.py:76-87,140-160`) | Verified (observed on 2026-11-17: `/metrics` 404 without token, `/docs` 404) |
| Request size | nginx `client_max_body_size 128m`; per-endpoint caps 32 MB documents, 128 MB scanner exports, 8 MB compliance imports, 1 MB ITSM webhooks (`infrastructure/nginx-veyrs-console.conf:103`, `backend/veyrs/api/v1/knowledge.py:28`, `integrations.py:35`, `backend/veyrs/api/v1/compliance.py:35`, `services/itsm_inbound.py:58`) | Implemented |
| XML hardening | Entity declarations refused in every XML parser (`backend/veyrs/services/xmlsafe.py`) | Implemented |
| Inbound webhook | HMAC-SHA256 over `timestamp.body`, 5-minute window, each verified signature accepted once (Redis replay cache, fail closed), the same 404 for every failure before the signature verifies (SEC-09; `backend/veyrs/services/itsm_inbound.py:28-157`, `backend/veyrs/api/v1/integrations.py:678`) | Verified (`tests/test_phase17_itsm_inbound.py`, existence read) |

### Logging, audit and monitoring

| Control | Implementation | Status |
|---|---|---|
| Business audit | `audit_log` rows with actor, object, field diff, correlation id, IP, user agent (`backend/veyrs/services/audit.py:109-148`) | Implemented |
| Authentication events | `auth_events` for login, refresh, logout, SSO and the password checks of the account routes, with a reason code (`backend/veyrs/services/audit.py`); row policies per organization and `GET /api/v1/auth-events` (`audit:read`) | Verified (`tests/test_fix_auth.py`) |
| Append-only audit | A trigger refuses UPDATE, DELETE and TRUNCATE on `audit_log`, `ai_audit_log` and `auth_events`, except retention deletes under `SET LOCAL veyrs.audit_prune = 'on'` and foreign-key cascades (`backend/veyrs/schema_steps/step_auth.py`). The table owner (the application role, as shipped) can still disable a trigger; no shipped configuration runs the API as a non-owner role (R-05) | Implemented |
| AI audit | `ai_audit_log` per call, including blocked calls; prompt stored as digest only (`backend/veyrs/services/ai/gateway.py:252,377`) | Implemented |
| Structured logs | JSON lines with correlation id, org, actor, path, status, duration (`backend/veyrs/observability.py:56-73,229-287`) | Implemented |
| Correlation id | Accepted only if 1-64 characters of `[A-Za-z0-9._:-]` (longer values truncated, others replaced by a UUID; `observability.sanitize_correlation_id`) | Implemented (R-04, fixed in 0.41.0) |
| Audit write failure | Logged at ERROR; swallowed so the request survives for ordinary actions; for security-relevant actions (`FAIL_CLOSED_PREFIXES` / `FAIL_CLOSED_ACTIONS`, `backend/veyrs/services/audit.py`) re-raised, so the request fails and its change rolls back (SEC-15) | Implemented |
| Metrics | In-process Prometheus text, per-worker readings, bounded label space (`backend/veyrs/observability.py`) | Implemented |

### Platform hardening

| Control | Implementation | Status |
|---|---|---|
| systemd sandbox | `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `MemoryDenyWriteExecute`, `RestrictSUIDSGID`, no capabilities, writable paths limited to `/opt/veyrs/var` and the update spool; runs as the unprivileged `veyrs` account since 0.41.0 (`infrastructure/systemd/veyrs-api.service:14-15,39-63`) | Implemented (unit read at 0.93.0; on 2026-11-17, before the 0.41.0 fix, the service was observed running as `root`, R-06) |
| Container hardening | `cap_drop: ALL`, `no-new-privileges`, `read_only`, tmpfs `/tmp`, non-root UID 10001 for API and workers, internal DB with no published port (`x-hardening`, `docker/compose.yaml:161-170`; `docker/Dockerfile:82-85`) | Implemented |
| Self-update split | The API only writes a JSON request into the update spool; a root path-activated unit verifies and installs. Sources: signed release packages; a git repository (0.43.0) set in `.env` (tag signature required unless `VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1`) or by a platform administrator in the console (tag signature always required, against signers only the host sets: SEC-01, `scripts/veyrs-updater.sh:387-390`); and on Docker a host `veyrs-docker-updater` path unit that verifies against the installed release key and requires a signed image checksum (0.56.0) (`backend/veyrs/config.py:207-223`, `infrastructure/systemd/veyrs-api.service:55`, `scripts/veyrs-updater.sh`) | Implemented |
| Release signing | `SHA256SUMS` signed with an ed25519 OpenSSH key; installer verifies against an embedded copy of `release/allowed_signers` (`release/allowed_signers`, `veyrs-setup.sh`, `scripts/verify-release.sh`) | Verified (`tests/test_phase52_release_signing.py`, existence read; a real public key is committed) |
| Dependency pinning | 50 exact pins in `requirements.txt` (the full resolved runtime graph; the test tooling is in `requirements-dev.txt` since 0.93.0), each with its sha256 hashes, installed with `pip install --require-hashes` (`install.sh:1016`); `scripts/osv-check.py` queries OSV and `scripts/sbom.sh` writes an SBOM, both run by hand; the repository has no CI configuration (R-21); the installer can use an offline wheelhouse `VEYRS_PIP_WHEELHOUSE` (`install.sh:991-1000`) | Implemented |

### AI safeguards

The gateway, guardrails and classification ceilings are documented in [AI_SECURITY.md](../AI_SECURITY.md). Summary: every call goes through `backend/veyrs/services/ai/gateway.py:231` (capability check, permission check, budget, sanitization, provider selection, call or degrade, output guard, audit); external providers are off by default (`backend/veyrs/config.py:171-173`); hosted vendors cannot be labelled internal (`backend/veyrs/services/ai/providers.py:520`). Status: Verified; the confidential-data ceiling is asserted by `test_confidential_data_cannot_reach_an_external_provider` (`tests/test_phase6_ai.py:240`): with an external provider allowed for public data only, `select_provider` returns no provider for confidential data.

## What is verified live and what is not

On 2026-11-17, at release 0.39.1 and before the 0.41.0 fixes, the following were observed on a running node with read-only requests: security headers on `/healthz`; `/metrics` and `/docs` answering 404 anonymously; an anonymous `GET /api/v1/assets` answering 401; `/api/v1/auth/sso` answering `{"available":false}`; `/api/v1/openapi.json` answering 200 without credentials; the service running as `root`; `.env` mode `0600`; `VEYRS_ENVIRONMENT=production`, debug off, external AI off, a secret key of at least 32 characters, a metrics token set, and two entries in the forwarded-IP list. The node's access-token lifetime was 60 minutes (the code default is 30). No write request, login attempt or crafted request was sent. Three of these observations describe behaviour the code has since changed: the shipped unit runs as `veyrs` (R-06), `install.sh` sets `.env` to `0640 root:veyrs`, and the OpenAPI schema is off in production unless `VEYRS_EXPOSE_OPENAPI=true` (R-17). Nothing was re-observed live for 0.93.0.
