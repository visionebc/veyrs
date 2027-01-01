---
title: API architecture and reference guide
purpose: Call, extend or review the VEYRS REST API with an exact picture of its conventions, authentication, error format, pagination, background-job pattern, rate limits and six fully traced endpoints.
scope: The FastAPI application in backend/veyrs (907 operations in the live route table site/devref/data/routes.json, collected at 07c93fe; the 21 operations added by 0.92.x and 0.93.0 are listed separately from their decorators). Not covered — per-field reference of every endpoint (see dev-endpoints.html and the generated api/reference), the console UI, the product website.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/main.py, backend/veyrs/config.py, backend/veyrs/observability.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/api/v1/schemas.py, backend/veyrs/api/v1/vuln_schemas.py, backend/veyrs/api/v1/auth.py, backend/veyrs/api/v1/findings.py, backend/veyrs/api/v1/integrations.py, backend/veyrs/api/v1/tickets.py, backend/veyrs/api/v1/assets.py, backend/veyrs/api/v1/uploads.py, backend/veyrs/api/v1/background_jobs.py, backend/veyrs/api/v1/updates.py, backend/veyrs/security/auth.py, backend/veyrs/security/deps.py, backend/veyrs/security/agent_auth.py, backend/veyrs/security/permissions.py, backend/veyrs/security/platform.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/scope.py, backend/veyrs/services/background_jobs.py, backend/veyrs/services/importers/__init__.py, backend/veyrs/services/ticketing.py, backend/veyrs/services/num_filter.py, backend/veyrs/modules.py, backend/veyrs/features/cases/api.py, backend/veyrs/features/cases/service.py, backend/veyrs/features/cases/models.py, backend/veyrs/features/cases/config.py, frontend/console/app.js, infrastructure/nginx-veyrs-console.conf, infrastructure/systemd/veyrs-api.service, site/devref/data/routes.json, backend/veyrs/api/v1/notification_admin.py, backend/veyrs/api/v1/engagements.py, backend/veyrs/api/v1/admin.py, backend/veyrs/api/v1/agents.py, backend/veyrs/api/v1/satom_link.py, backend/veyrs/features/sentinel/api.py, backend/veyrs/services/audit.py]
related: [API.md, api/guide.md, reference/permissions.md, security/authentication.md, security/authorization.md]
---

# API architecture and reference guide

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Method: read the composition root, every security dependency, the middleware and six handlers end to end; counts come from `site/devref/data/routes.json` (the route table and the permissions each route's dependency tree really checks, collected from the running application). Example values are illustrative; field names and types follow the pydantic models.

## Conventions

| Convention | Rule | Evidence |
|---|---|---|
| Prefix | Every business route is below `settings.api_prefix` = `/api/v1`. Only `/healthz`, `/readyz` and `/metrics` live at the root. | `create_app`, `config.py` (`api_prefix`) |
| Router assembly | `api_router` includes 35 core/built-in routers (the 35th, `notification_admin`, is new in 0.93.0), 8 of them behind `module_guard(<key>)`, then every feature package's routers from the module registry, each behind its own guard. | `__init__.py` |
| Disabled module | 404 `{"detail": "module_disabled"}` before any permission check — a switched-off section "does not exist". | `module_guard` |
| OpenAPI | `/docs`, `/redoc`, `/api/v1/openapi.json` only outside production or with `VEYRS_EXPOSE_OPENAPI=true` (713 paths in the schema at 07c93fe, 716 in the committed `docs/api/openapi.json` of 0.92.2, which predates the 0.93.0 routes; 4 operations are `include_in_schema=False` since 0.93.0 added the header-token Sentinel feed). | `create_app` |
| Body format | JSON (`Content-Type: application/json`) except uploads (`multipart/form-data`) and exports. | handlers |
| Request headers honoured | `Authorization`, `X-API-Key`, `X-Agent-Token`, `X-Agent-Lease`, `Accept-Language`, `X-Correlation-ID`, `Prefer` (CORS `allow_headers`). | `create_app` |
| Response headers added | `X-Correlation-ID`, `X-Response-Time-ms`, security headers; `X-RateLimit-Limit`/`-Remaining`; on a background job `Preference-Applied`, `Location`. | `RequestContextMiddleware.dispatch`, `RateLimitMiddleware.dispatch` |
| CORS | `cors_origins` empty by default = no cross-origin browser access (the console is same-origin). | `config.py` |
| Out of tenant / out of team scope | 404, never 403, for single-object reads and writes (existence is not disclosed). | `_get_asset` |
| Idempotency | No `Idempotency-Key`. Specific operations are idempotent (e.g. `POST /tickets` with a `finding_id` returns the open remediation ticket). | `create_ticket` |

## Authentication

Three credential types, resolved by three dependencies. A route's dependency tree decides which one it accepts (`routes.json` `deps`).

| Credential | Header | Format / lifetime | Resolved by | Notes |
|---|---|---|---|---|
| Access token (JWT) | `Authorization: Bearer <jwt>` | HS256 by default (`jwt_algorithm` ∈ HS256/384/512), 30 min (`access_token_minutes`); claims `sub`, `org`, `perms`, `su`, `aud=veyrs:access`, `iss`, `iat`, `exp`, `jti`, `tv`, optional `scp` | `_principal_from_jwt` | Permissions are **re-read from the database** on every request (`effective_permissions`); `tv` must equal `users.token_version` (bumped by `end_sessions`); a token whose `org` differs from the user's organization is refused, superuser or not (the superuser exception was removed in 0.93.0, SEC-17; `deps.py:156`). |
| Refresh token | body of `POST /auth/refresh` | opaque, 14 days (`refresh_token_days`), stored as SHA-256; rotates on every use | `refresh` | Each sign-in starts its own family; replaying a rotated token revokes that family only. |
| API key | `X-API-Key: veyrs_<prefix>_<secret>` | Argon2 hash of the secret, looked up by prefix; scopes → permissions | `_principal_from_api_key` | Takes precedence over a Bearer header when both are sent (`get_principal`). Never team-narrowed. Updates `last_used_at`. Since 0.93.0 (SEC-03) a key acts for its creator: 401 when the creator is missing, inactive, deleted or in another organization, or the organization is inactive; its permissions are its scopes intersected with the creator's current permissions (superusers excepted) (`deps.py:209-222`). New keys live at most 365 days unless the organization's API key policy allows no expiry (`get_api_key_policy`, `set_api_key_policy`). |
| Agent token | `X-Agent-Token: veyrsagent_<prefix>_<secret>`; job lease in `X-Agent-Lease` | Argon2, separate scheme word so it can never pass as an API key | `get_agent`, `lease_token` | 8 operations (`/agents/self/*`; 7 in `routes.json`, plus `POST /agents/self/satom` of 0.92). The lease is read from `X-Agent-Lease` only: the `?lease_token=` query form was removed in 0.93.0 (SEC-10). A disabled agent gets 403. |

Restricted access tokens: `scp = mfa_enroll` reaches only `ENROLLMENT_ROUTES` (`/auth/me`, `/auth/mfa*`, `/auth/logout`) and `scp = password_change` only `PASSWORD_CHANGE_ROUTES`; anything else answers 403 with `{"detail": {"error": "mfa_enrollment_required" | "password_change_required", "message": …}}` (`_refuse_outside_enrollment`, `_refuse_outside`). An unknown `scp` is refused (401).

Failure answers: `401 {"detail": "not authenticated"}` with `WWW-Authenticate: Bearer` (`deps.UNAUTHORIZED`) for every credential problem; login failures answer `401 {"detail": "invalid credentials"}` (`auth.GENERIC_401`).

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant GP as get_principal
  participant DB as PostgreSQL
  C->>GP: request with X-API-Key or Authorization Bearer
  alt X-API-Key present
    GP->>DB: SELECT api_keys WHERE prefix = ... (pre-auth policy)
    GP->>GP: Argon2 verify, remember_api_key (rate-limit bucket)
  else Bearer
    GP->>GP: decode_access_token (signature, aud, iss, exp)
    GP->>DB: users, organizations by id, token_version check
    GP->>DB: set_tenant, then roles of user_roles (effective_permissions)
    GP->>DB: team scope (resolve_for_user)
  else neither
    GP-->>C: 401 not authenticated
  end
  GP->>DB: set_config('veyrs.current_org', org, true)
  GP->>GP: restricted scope check, enforce_route_policy (team scope)
  GP-->>C: Principal to require(...) and the handler
```

## Authorization

- **Permission strings** are `resource:action`, action ∈ `read | write | delete | admin`, over 51 resources (`RESOURCES` in `permissions.py`: 30 core, `platform`, 20 optional-module resources) = 204 permissions; role definitions may use `*:*` and `resource:*` (`expand`). 15 built-in roles (`BUILTIN_ROLES`).
- **`require(*perms)`** returns a dependency that calls `Principal.require` → `403 {"detail": "missing permission: <perm>"}`. An unknown permission string raises `ValueError` at import time (`require`).
- **Platform administration** (installation-wide pages): `platform_admin` → `is_platform_admin`: a user principal without restriction that is superuser, or holds `platform:admin` in the installation's home organization. API keys never qualify.
- **Role ceiling** (0.93.0, SEC-06): creating a role, adding permissions to one, or granting one answers 403 when its permissions exceed the caller's own (superusers excepted; `platform:admin` in the home organization only from a platform administrator) (`_within_ceiling`).
- **Fail-closed audit** (0.93.0, SEC-15): for security-relevant actions (roles, users, API keys, sign-in policies, updates, certificates, trust store, module switches, secret storage) a failed audit write fails the request (500) and rolls the change back (`fail_closed`).
- **Team scope**: `enforce_route_policy` works on route **tags** (`SCOPED_TAGS`, `EXEMPT_TAGS`, `REFUSED_TAGS`); tags are compared case-insensitively since 0.93.0 (module routers use capitalised tags); a team-scoped principal gets 403 on refused or unclassified tags; list queries are narrowed with `findings` and siblings; single objects use `asset_visible` / `finding_visible` (404 when hidden).

### Endpoint-to-permission summary

From `routes.json` (`perms` = permissions the live dependency tree checks; full matrix: dev-endpoints.html#perm-map). The 21 operations added since the table was collected are not counted here; their guards are in [Operations added after the route table](#operations-added-after-the-route-table).

| Guard in the dependency tree | Operations |
|---|---:|
| At least one `require(...)` permission | 799 (8 of them require two) |
| `platform_admin` / `_platform_admin` (no `require`) | 43 |
| Authenticated principal only — self-service (`/auth/me*`, `/auth/mfa*`, `/auth/password`, `/notifications*`, `/saved-views*`, `/background-jobs*`, `/exports/section`, `/system/modules`) or a permission checked inside the handler / by a custom dependency (`/reports*`, `/search*`, detection alert readers `_alert_reader`/`_triage_dep`, SOAR `_approver`) | 44 |
| Agent token (`get_agent`) | 7 |
| No principal | 14: sign-in (`/auth/login`, `/auth/refresh`, `/auth/password/forgot`, `/auth/password/reset`, `/auth/sso`, `/auth/oidc/*` ×3), three secret-in-path webhooks/feeds (`/integrations/itsm/{org}/{connector}/inbound`, `/soar/inbound/{org}/{webhook}`, `/sentinel/feed/{org}/{token}/blocklist.txt`), (0.93.0 adds the header-token feed `/sentinel/feed/{org}/blocklist.txt`), probes (`/healthz`, `/readyz`, `/metrics` — token-checked in the handler) — see dev-endpoints.html#public |

Most-checked permissions: `report:read` 22, `finding:read` 21, `grc:read` 20, `detection:read` 19, `sentinel:admin` 18, `asset:read` 17, `event:read` 17, `settings:admin` 16 (135 distinct permissions are checked by at least one route). The "principal only" row is **Verified** from `deps`; that each of its handlers performs its own check is **Needs manual verification** per route.

## Error format

Two envelopes coexist. Clients must treat `detail` as `string | object | list`.

| Source | Status | Body | Code |
|---|---|---|---|
| `HTTPException` raised by handlers and dependencies (FastAPI default handler) | 400-409, 413, 422, 502, 503 | `{"detail": "asset not found"}` or a structured object, e.g. `{"detail": {"error": "organization_required", "organizations": ["acme", "acme-lab"]}}` | handlers; 213 `HTTPException` raises in `api/v1` alone (analyzer) |
| `RequestValidationError` | 422 | `{"error": "validation_error", "detail": [{"loc": […], "msg": "…", "type": "…"}], "correlation_id": "…"}` — never echoes the submitted value | `create_app._validation_handler` |
| `IntegrityError` 23505 / other | 409 / 500 | `{"error": "conflict", "detail": "a record with the same unique value already exists", "correlation_id": …}` / `{"error": "internal_error", "correlation_id": …}` | `create_app._integrity_handler` |
| `SQLAlchemyError` | 500 | `{"error": "internal_error", "correlation_id": …}` | `create_app._db_handler` |
| `SecretError` | 503 | `{"error": "secret_storage_unavailable", "detail": "a stored credential could not be read or stored; an administrator can run `veyrs secrets status`", "correlation_id": …}` | `create_app._secret_handler` |
| Any other uncaught exception | 500 | `{"error": "internal_error", "detail": "internal server error", "correlation_id": …}` + security headers | `RequestContextMiddleware.dispatch` |
| Rate limit | 429 | `{"error": "rate_limited", "detail": "limit of 240 requests per minute exceeded"}` + `Retry-After` | `RateLimitMiddleware.dispatch` |

The correlation id comes from `X-Correlation-ID` after `sanitize_correlation_id`, or is generated; it is in every response header and in the JSON log line.

## Pagination and filter conventions

| Convention | Parameters | Response | Example routes |
|---|---|---|---|
| Page / size | `page` (≥1, default 1), `size` (default 50, max usually 200) via `Query(ge=, le=)` | `Page`: `{"items": […], "total": n, "limit": size, "offset": (page-1)*size, "page": p, "size": s}`, built with `Page.of` | `GET /api/v1/findings`, `GET /api/v1/tickets` (19 handlers declare `page: int = Query`) |
| Limit / offset | `limit` (default 50-100, max 200-2000), `offset` (≥0) | `Page` (page/size derived by its `model_validator`) or a feature-specific `{"items": […], "total": n}` | `list_teams`, `list_cases` (32 handlers declare `offset: int = Query`) |
| Equality filters | plain query parameters named after columns (`state`, `severity`, `asset_id`, …) | — | `_filtered_findings` |
| Numeric expressions | `risk_score=">=70"`, `cvss_score="7-9"`, `epss_score=">=10"` (percent), `age_days=">30"`; `max_length=40`; a bad expression → 422 | — | `condition` |
| Ordering | one `order` parameter constrained by a regex (`pattern="^(risk|sla|…)$"`) | — | `list_findings` |
| Comma lists (features) | `status=open,on_hold`, `severity=high,critical` | — | `list_cases` |

Out-of-range page parameters are a 422 (`RequestValidationError`); unknown query parameters are ignored (FastAPI default).

## Background-job (202) pattern

Since 0.68.0 every console write runs as a background job. `BackgroundJobMiddleware` (innermost middleware) takes a request when **all** of these hold (`BackgroundJobMiddleware._wanted`): method POST/PUT/PATCH/DELETE; path below `/api/v1/` and not `/auth/…`, `/background-jobs…` or a route that answers with a secret shown once (`SECRET_ROUTES`: the job would keep it for 14 days); header `Prefer: respond-async`; no `Transfer-Encoding`; `Content-Length` ≤ 64 MiB; and a valid, unrestricted **Bearer** token (API keys and agents always run synchronously). Since 0.93.0 (SEC-07) "valid" means the checks `get_principal` makes, not just the signature: `_principal_ok` runs `_principal_from_jwt` (user active, token version current, organization active) before a job row is created; otherwise the request runs synchronously and answers 401 itself.

```mermaid
sequenceDiagram
  autonumber
  participant UI as Console api()
  participant MW as BackgroundJobMiddleware
  participant DB as background_jobs table
  participant APP as Same route, same deps
  UI->>MW: PATCH /api/v1/assets/{id} + Prefer: respond-async
  MW->>DB: INSERT background_jobs (queued) via _create
  MW-->>UI: 202 {"job_id", "status":"queued", "title"} + Location + Preference-Applied
  MW->>APP: replay the request in an asyncio task (same process)
  APP-->>MW: status + body captured (max 20 MiB kept)
  MW->>DB: status succeeded / failed, http_status, result_body
  loop every 150 ms ... 2 s
    UI->>DB: GET /background-jobs/{id}
  end
  UI->>DB: GET /background-jobs/{id}/result
  DB-->>UI: original status code and body, replayed
```

Endpoints: `GET /api/v1/background-jobs/{job_id}`, `GET /api/v1/background-jobs/{job_id}/result` (403 unless you started it; 409 while queued/running or when cancelled/interrupted), `POST /api/v1/background-jobs/{job_id}/cancel` (cooperative: `checkpoint` raises `JobCancelled`, the request session rolls back), `GET /api/v1/background-jobs`. Heartbeat every 3 s; a job whose node stops heartbeating reads `interrupted` after 60 s; jobs are kept 14 days. A client that does not send `Prefer` gets the ordinary synchronous answer.

## Rate limits

`RateLimitMiddleware` runs inside the request-context middleware (a 429 still carries a correlation id).

| Bucket | Paths | Limit (default) | Key | Setting |
|---|---|---|---|---|
| Auth | path contains `/auth/login`, `/auth/refresh`, `/auth/mfa`, `/auth/password`, `/auth/me/email`, and since 0.93.0 `/auth/oidc/` or `/auth/sso` (SEC-18; `AUTH_PATH_MARKERS`, `ratelimit.py:49`) | 10 / 60 s | `auth:<client IP>` only | `VEYRS_AUTH_RATE_LIMIT_PER_MINUTE` |
| General | everything else except `/healthz`, `/readyz`, `/metrics` and `OPTIONS` | 240 / 60 s | `user:<sub>` of a bearer token that verifies; `apikey:<id>` of a key this process already verified; else `ip:<client IP>` (`_identity`) | `VEYRS_RATE_LIMIT_PER_MINUTE` |

Storage: Redis fixed window `veyrs:rl:<key>:<minute>`; on Redis failure the request is counted in an in-process sliding window (≈ N× the limit with N workers) and Redis is retried every 30 s (`check`). The client IP is `request.client.host` as resolved by uvicorn `--proxy-headers --forwarded-allow-ips` (`client_ip`).

## API architecture

```mermaid
flowchart TD
  subgraph Root["main.create_app()"]
    CORS["CORSMiddleware"] --> RC["RequestContextMiddleware<br/>correlation id, metrics, security headers, 500 envelope"]
    RC --> RL["RateLimitMiddleware<br/>auth 10/min, general 240/min"]
    RL --> BJ["BackgroundJobMiddleware<br/>Prefer: respond-async -> 202"]
    BJ --> AR["api_router (/api/v1)"]
    EH["exception handlers<br/>validation, IntegrityError, SQLAlchemyError, SecretError"]
  end
  AR --> CORE["core routers<br/>auth, admin, assets, findings, tickets, integrations, engagements ..."]
  AR --> BUILTIN["built-in sections behind module_guard<br/>cmdb, knowledge, ai, compliance, reports, agents, risk_register"]
  AR --> FEAT["feature routers from modules.registry()<br/>each behind module_guard(key)"]
  CORE --> DEPS["Depends: get_principal, require(), TenantSession, platform_admin, get_agent"]
  BUILTIN --> DEPS
  FEAT --> DEPS
  DEPS --> SVC["services/* and features/*/service.py"]
  SVC --> MOD["models (SQLAlchemy 2)"]
  MOD --> PG[("PostgreSQL 15, RLS forced")]
  SVC --> RD[("Redis: rate limit, event buffer")]
  click CORS "dev-f-backend-veyrs-main-py.html#fn-create_app"
  click RC "dev-f-backend-veyrs-observability-py.html#cls-RequestContextMiddleware"
  click RL "dev-f-backend-veyrs-security-ratelimit-py.html#cls-RateLimitMiddleware"
  click BJ "dev-f-backend-veyrs-services-background-jobs-py.html#cls-BackgroundJobMiddleware"
  click AR "dev-f-backend-veyrs-api-v1-init-py.html"
  click DEPS "dev-f-backend-veyrs-security-deps-py.html#fn-get_principal"
  click FEAT "dev-f-backend-veyrs-modules-py.html#fn-module_guard"
```

Middleware order is set by `add_middleware` calls in reverse (Starlette runs the last added outermost); the live order in `routes.json` `middleware` is CORS → RequestContext → RateLimit → BackgroundJob. **Verified.**

## Frontend-to-backend communication

The console (`frontend/console/app.js`) calls the API through one function, `api(path, opts)`; `get/post/patch/put/del` wrap it, and every feature script uses `const call = (method, path, body) => VEYRS.api(path, …)` (e.g. `frontend/console/modules/cases.js`). Inventory of console calls per route: dev-frontend.html. How the console itself is built: [Console reference](../frontend/console.md).

```mermaid
sequenceDiagram
  autonumber
  participant M as feature script call()
  participant A as app.js api()
  participant N as nginx location /api/
  participant U as uvicorn 127.0.0.1:8000 (4 workers)
  participant W as middleware stack
  participant H as route + dependencies
  M->>A: VEYRS.api(path, {method, body})
  A->>A: rawFetch: Authorization Bearer, Accept-Language, Prefer respond-async on writes
  A->>N: fetch('/api/v1' + path)
  N->>U: proxy_pass (X-Forwarded-For, 128 MB body, 300 s read timeout)
  U->>W: CORS, RequestContext, RateLimit, BackgroundJob
  W->>H: get_principal, require(), TenantSession, handler
  H-->>A: JSON / 202 job / error envelope
  alt 401 and a refresh token is stored
    A->>N: POST /api/v1/auth/refresh (one shared refresh)
    A->>N: retry the original request
  end
  alt 202 + Preference-Applied
    A->>N: poll /background-jobs/{id}, then /result
  end
  A-->>M: parsed body or ApiError(status, detail)
```

Console rules (from `app.js`): `/auth/login`, `/auth/refresh`, `/auth/sso`, `/auth/oidc/exchange` never trigger the refresh-then-logout path; a 401 elsewhere after a failed refresh signs the user out; error text is `detail` (string), the joined `loc: msg` list, or `detail.message`. nginx: `infrastructure/nginx-veyrs-console.conf` `location /api/`; uvicorn flags: `infrastructure/systemd/veyrs-api.service`.

## Endpoint inventory by tag

907 operations, 41 tags (`routes.json`): GET 396, POST 331, DELETE 68, PATCH 59, PUT 53. Explicit success codes: 201 on 109 operations, 204 on 74, 202 on 10, default 200 elsewhere. The tag link opens the first operation of that tag on dev-endpoints.html#all.

| Tag | Ops | GET | POST | PATCH | PUT | DELETE | Handler file(s) | Permission resources checked |
|---|---:|---:|---:|---:|---:|---:|---|---|
| administration | 87 | 33 | 24 | 6 | 16 | 8 | `api.v1.admin`, `api.v1.web_tls`, `api.v1.updates` … | `apikey`, `audit`, `organization`, `role`, `settings`, `team`, `user` |
| detection | 43 | 22 | 13 | 4 | 1 | 3 | `features.detection.api` | `detection` |
| GRC | 41 | 20 | 15 | 2 | 2 | 2 | `features.grc.api` | `grc` |
| Sentinel | 38 | 13 | 16 | 0 | 6 | 3 | `features.sentinel.api` | `sentinel` |
| cases | 35 | 15 | 13 | 3 | 2 | 2 | `features.cases.api` | `case` |
| ticketing | 31 | 12 | 12 | 2 | 4 | 1 | `api.v1.tickets` | `finding`, `notification`, `ticket`, `workflow` |
| asset sources | 30 | 11 | 14 | 2 | 1 | 2 | `api.v1.cmdb`, `api.v1.team_import` | `asset`, `importer`, `team` |
| Security orchestration | 30 | 11 | 14 | 1 | 2 | 2 | `features.soar.api` | `soar` |
| Threat intelligence platform | 30 | 11 | 11 | 3 | 1 | 4 | `features.tip.api` | `tip` |
| threat intelligence | 25 | 18 | 4 | 0 | 3 | 0 | `api.v1.intel`, `features.intel_plus.api` | `cve`, `finding`, `intel` |
| vulnerability management | 25 | 13 | 12 | 0 | 0 | 0 | `api.v1.findings`, `api.v1.advisories`, `api.v1.attribution` … | `asset`, `finding`, `risk`, `riskprofile`, `vulnerability` |
| integrations | 25 | 9 | 12 | 2 | 0 | 2 | `api.v1.integrations` | `importer`, `ticket` |
| Security events | 25 | 11 | 7 | 3 | 1 | 3 | `features.events.api` | `event` |
| authentication | 24 | 8 | 14 | 1 | 1 | 0 | `api.v1.auth` | — |
| agents | 22 | 7 | 12 | 2 | 0 | 1 | `api.v1.agents` | `agent` |
| Change management | 22 | 6 | 12 | 2 | 1 | 1 | `features.changes.api` | `change` |
| Threat hunting | 22 | 6 | 10 | 2 | 0 | 4 | `features.hunting.api` | `event`, `hunt` |
| EASM | 21 | 10 | 8 | 1 | 1 | 1 | `features.easm.api` | `easm` |
| policies | 20 | 7 | 8 | 2 | 1 | 2 | `api.v1.policies`, `api.v1.fix_plan` | `escalation`, `finding`, `sla` |
| intelligence & knowledge | 20 | 11 | 6 | 2 | 0 | 1 | `api.v1.knowledge` | `document`, `intel`, `knowledge` |
| ai | 20 | 7 | 11 | 0 | 1 | 1 | `api.v1.ai` | `ai`, `audit`, `cve`, `finding`, `intel`, `risk`, `ticket` |
| Business services | 20 | 7 | 6 | 2 | 1 | 4 | `features.bizservices.api` | `bizservice` |
| sbom | 20 | 13 | 3 | 1 | 1 | 2 | `features.sbom.api` | `sbom` |
| assets | 19 | 8 | 8 | 1 | 0 | 2 | `api.v1.assets`, `api.v1.fix_plan` | `asset`, `finding` |
| secrets exposure | 19 | 11 | 5 | 2 | 0 | 1 | `features.secrets_exposure.api` | `secretexposure` |
| dashboards & reports | 18 | 10 | 6 | 1 | 0 | 1 | `api.v1.report_builder`, `api.v1.reports`, `api.v1.exports` | `report`, `sla` |
| cloud security | 18 | 8 | 7 | 1 | 0 | 2 | `features.cloud.api` | `cloud` |
| Attack paths | 17 | 8 | 4 | 1 | 1 | 3 | `features.attack_paths.api` | `attackpath` |
| posture dashboards | 17 | 9 | 4 | 1 | 1 | 2 | `features.dashboards.api` | `dashboard`, `report` |
| Remediation intelligence | 17 | 7 | 6 | 2 | 0 | 2 | `features.remediation_plus.api` | `remediation` |
| compliance | 16 | 8 | 7 | 0 | 1 | 0 | `api.v1.compliance` | `compliance`, `evidence` |
| XDR | 16 | 9 | 4 | 1 | 1 | 1 | `features.xdr.api` | `xdr` |
| engagements | 15 | 8 | 7 | 0 | 0 | 0 | `api.v1.engagements` | `asset`, `finding`, `importer`, `risk` |
| identity exposure | 13 | 7 | 3 | 2 | 0 | 1 | `features.identity.api` | `identity` |
| UEBA | 13 | 7 | 2 | 2 | 1 | 1 | `features.ueba.api` | `ueba` |
| risk register | 10 | 4 | 2 | 1 | 1 | 2 | `api.v1.risk_register` | `riskregister` |
| cvss | 9 | 3 | 6 | 0 | 0 | 0 | `api.v1.cvss` | `vulnerability` |
| saved views | 4 | 1 | 1 | 1 | 0 | 1 | `api.v1.views` | — |
| background jobs | 4 | 3 | 1 | 0 | 0 | 0 | `api.v1.background_jobs` | — |
| satom | 3 | 1 | 1 | 0 | 1 | 0 | `api.v1.satom_link` | `agent` |
| operations | 3 | 3 | 0 | 0 | 0 | 0 | `main` | — |

### Operations added after the route table

`routes.json` was collected at 07c93fe. These 21 operations were added by 0.92.x (SATOM nuclei) and 0.93.0; read from the decorators (**Verified**), all below `/api/v1`:

| Operation | Handler | Guard |
|---|---|---|
| `GET /assets/groups` | `list_groups` | `asset:read` |
| `POST /assets/groups` · `PUT /assets/groups/{group_id}` · `DELETE /assets/groups/{group_id}` | `create_group`, `update_group`, `delete_group` | `asset:admin` |
| `PATCH /engagements/{engagement_id}` · `PATCH /engagements/tests/{test_id}` | `update_engagement`, `update_test` | `importer:write` |
| `DELETE /engagements/{engagement_id}` | `delete_engagement` | `importer:admin` |
| `GET /notifications/webhooks` · `GET /notifications/templates` | `list_webhooks`, `list_templates` | `notification:read` |
| `POST /notifications/webhooks` · `PATCH`/`DELETE /notifications/webhooks/{webhook_id}` · `POST /notifications/webhooks/{webhook_id}/secret` | `create_webhook`, `update_webhook`, `delete_webhook`, `rotate_webhook_secret` | `notification:admin` |
| `PUT`/`DELETE /notifications/templates/{event}/{locale}` | `put_template`, `delete_template` | `notification:admin` |
| `GET /api-key-policy` · `PUT /api-key-policy` | `get_api_key_policy`, `set_api_key_policy` | `settings:read` / `settings:admin` (the PUT refuses a team-scoped principal) |
| `GET /sentinel/feed/{org_slug}/blocklist.txt` | `feed_public_header` | no principal: the feed token in `Authorization` (`Bearer`, or HTTP Basic password), SEC-11; same refusals (404) as the token-in-path form |
| `PUT /satom-link/nuclei` · `POST /satom-link/nuclei/scan` | `put_nuclei`, `post_nuclei_scan` | `agent:admin` / `agent:write` |
| `POST /agents/self/satom` | `agent_satom` | agent token |

The webhook and template routes give writers to two tables that existed with none (`webhook_endpoints`, `notification_templates`); delivery goes through the notification dispatcher (`notification_admin.py` module docstring). Asset groups store selection criteria in `asset_groups`, which also had no writer. Feature descriptions: [notifications](../functional/notifications-digest.md), [assets](../functional/assets-inventory.md), [engagements](../functional/engagements-scan-import.md).

### Verbs that exist, and operations only scripts use

From `routes.json` and a search of `frontend/console/` for each path (**Verified**):

- **Create and read only.** Escalation policies (`GET`/`POST /api/v1/policies/escalation`) and assignment rules (`GET`/`POST /api/v1/policies/assignment`, plus `/assignment/test`) have no `PATCH`, `PUT` or `DELETE`. Engagements gained `PATCH` and `DELETE` and scan tests `PATCH` in 0.93.0 (table above); engagement endpoints and risk acceptances are still create and read only. SLA policies have all three. Organizations have `GET`/`PATCH /api/v1/organization` and `PUT /api/v1/organization/slug`, and no route deletes or deactivates one.
- **API only.** At 07c93fe the console called none of the engagement routes except `GET /engagements/risk-acceptances/list` (`frontend/console/modules/grc.js`) (0.93.0 console changes are not re-inventoried here; see dev-frontend.html), and neither `POST /ai/findings/{finding_id}/ticket-draft` nor `POST /ai/findings/{finding_id}/suggest-team`; these operations serve scripts and integrations. The per-route console call inventory is dev-frontend.html.
- **AI capabilities with no caller.** `document_analysis`, `article_draft`, `classify_vulnerability` and `classify_product` are values of `AiCapability` with a permission each (`models/ai.py`), but no route or service invokes the gateway with them; the AI routes above are the capabilities that run.

## Worked examples

### 1. Sign in — `POST /api/v1/auth/login`

| Item | Value |
|---|---|
| Handler | `login` · operation `POST /api/v1/auth/login` |
| Auth / permission | none (pre-auth); auth rate-limit bucket (10/min per IP) |
| Body | `LoginRequest`: `identifier` (1-320 chars, username or e-mail) **or** legacy `email` (≤320) — one is required (model validator); `password` (1-512, required); `organization` (alias `organization_slug`, optional slug); `mfa_code` (≤20: 6 digits or a recovery code); `radius_challenge` (≤64) |
| Response | `TokenPair` (200) |

Internal flow: `_client` (IP, user agent, correlation id) → `SELECT users JOIN organizations WHERE email = id OR username = id AND deleted_at IS NULL` (readable pre-auth through the credential-keyed policy) → several candidates without `organization`: verify the password on each eligible one, 409 `organization_required` only after a password matched → no local user: `_provision_from_directory` (LDAP just-in-time) → `retry_after` → `_check_credential` (local Argon2 via `verify_password`, directory or RADIUS) → failures: `_spend_attempt` + `record_auth` + commit + 401 → organization required MFA but none enrolled: `_issue_enrollment` → MFA enabled without code: 401 `mfa_required` (a delivered code is sent now) → `_second_factor_ok` → rehash if `needs_rehash` (local only) → `succeeded` → expired password: `_issue_password_change` → `_issue` (`effective_permissions`, `create_access_token`, `new_refresh_token`, `INSERT refresh_tokens`) → `record_auth(success=True)` → commit.

DB operations: SELECT `users`, `organizations`, `user_roles`/`roles`; UPDATE `users` (lockout counters, `last_login_at`, `password_hash`); INSERT `refresh_tokens`, `auth_events`; `audit_log` on recovery-code use.

```http
POST /api/v1/auth/login
Content-Type: application/json

{"identifier": "jdoe", "password": "correct horse battery staple", "organization": "acme"}
```

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.…",
  "refresh_token": "Q2hhbmdlZC1vbi1ldmVyeS11c2U…",
  "token_type": "bearer",
  "expires_at": "2026-12-19T10:30:00Z",
  "organization_id": "5b0c7a52-3f1e-4c3a-9a43-6f0e1d2b9c11",
  "user_id": "0e8f3d7a-41c2-4b8e-8d0e-2a6b9c5f7e10",
  "permissions": ["asset:read", "finding:read", "finding:write", "ticket:read", "ticket:write"],
  "mfa_enrollment_required": false,
  "password_change_required": false,
  "password_change_reason": null
}
```

| Status | When |
|---|---|
| 200 | tokens issued; also the enrolment-only (`mfa_enrollment_required: true`, `refresh_token: null`) and password-change-only variants |
| 401 `invalid credentials` | unknown user, wrong password, locked account or source back-off, inactive user/org, bad or unusable MFA — indistinguishable on purpose |
| 401 `{"error": "mfa_required", "method": …}` | second factor needed (RADIUS adds `radius_challenge`) |
| 409 `{"error": "organization_required", "organizations": […]}` | identifier and password valid in several tenants |
| 422 | body validation (no identifier, empty password) |
| 429 | auth rate limit |

### 2. List findings — `GET /api/v1/findings`

| Item | Value |
|---|---|
| Handler | `list_findings` · `GET /api/v1/findings` |
| Auth / permission | Bearer or API key · `finding:read` · `TenantSession` · team scope applies (tag `vulnerability management`) |
| Query | `q`, `state`, `open_only` (default true), `severity`, `risk_level`, `min_risk` (0-100), `kev`, `min_epss` (0-1), `exposure`, `asset_id`, `assigned_team_id`, `assigned_user_id`, `owning_team_id`, `my_teams`, `mine`, `unowned`, `sla_breached`, `risk_score`/`cvss_score`/`epss_score`/`age_days` (expressions, ≤40 chars), `vulnerability_id`, `order` ∈ `risk|sla|detected|severity|epss|cvss|oldest`, `page` ≥1, `size` 1-200 |
| Response | `Page[FindingOut]` (`FindingOut`) |

Internal flow: `_filtered_findings` builds one `SELECT findings WHERE organization_id = …` with each filter, `condition` for expressions (ValueError → 422), `findings` for team scope and `owning_team` for ownership → `SELECT count(*)` over the subquery → ordered page with `OFFSET/LIMIT` → `_label_findings` (batched team/user/CVE/asset names) → `Page.of`. Read-only; RLS applies on top of the explicit tenant filter.

```http
GET /api/v1/findings?severity=critical&kev=true&order=risk&page=1&size=2
Authorization: Bearer eyJhbGciOi…
```

```json
{
  "items": [
    {"id": "9a1f…", "vulnerability_id": "c2d4…", "asset_id": "7e3b…", "state": "assigned",
     "severity": "critical", "title": "CVE-2024-3400 on fw-edge-01", "port": 443, "protocol": "tcp",
     "path": null, "cvss_score": 10.0, "epss_score": 0.943, "kev": true, "risk_score": 97.5,
     "risk_level": "critical", "technical_risk": 100.0, "exploitability_risk": 98.0,
     "business_risk": 90.0, "exposure_risk": 100.0, "assigned_team_id": "4f6a…",
     "assigned_user_id": null, "assignment_reason": "asset team", "sla_due_at": "2026-12-22T09:00:00Z",
     "sla_breached": false, "escalation_level": 0, "detected_at": "2026-12-15T09:00:00Z",
     "remediated_at": null, "age_days": 4, "assigned_team_name": "Network", "assigned_user_name": null,
     "owning_team_id": "4f6a…", "owning_team_name": "Network", "cve_id": "CVE-2024-3400",
     "asset_name": "fw-edge-01"}
  ],
  "total": 37, "limit": 2, "offset": 0, "page": 1, "size": 2
}
```

Status codes: 200; 401; 403 (`missing permission: finding:read`, or team-scope route policy); 404 `module_disabled` never (core route); 422 (bad expression, `size` > 200, bad `order`).

### 3. Import a scan report — `POST /api/v1/integrations/imports`

| Item | Value |
|---|---|
| Handler | `create_import` (async) · `POST /api/v1/integrations/imports` |
| Auth / permission | Bearer or API key · `importer:write` · `TenantSession` |
| Body | `multipart/form-data`: `file` (required, ≤128 MiB `MAX_IMPORT_BYTES`, read by `read_capped`); `source` (one of `importers.PARSERS`, else auto-detected); `create_assets`, `dry_run`, `close_missing` (deprecated), `reuse_test` (default true), `import_inventory`, `inventory_from_plugin_output` (booleans); `min_severity` (a severity); `new_asset_criticality` (default `medium`), `new_asset_exposure` (default `internal`); `target_asset`; `engagement_id`, `test_id` (UUID); `close_absent` (bool), `absence_threshold` (0-30); `version`, `branch_tag`, `commit_hash`, `build_id`, `repository` (≤400); `skip_records` (comma-separated row numbers) + `review_hash` (must equal the reviewed file's hash) |
| Response | 201 `ImportRunOut` |

Internal flow: validate the form (422/409/413 below) → `ImportOptions(...)` → `run_import`: `INSERT import_runs (running)` + flush → `detect_format` / `get_parser` → parse (a `ParserError` becomes a `failed` run, not an exception) → `ingest` (assets, vulnerabilities, findings, endpoints, test reconciliation, absence closure) → optional inventory pass (failure recorded, not raised) → counters copied onto the run → `record` `import.run` → `dry_run`: `session.rollback()` (nothing persists, audit row included) else `commit()`.

DB operations: INSERT/UPDATE `import_runs`, `assets`, `vulnerabilities`, `findings`, `finding_events`, `finding_endpoints`, `test_findings`, `scan_tests`, `asset_products` (inventory), `audit_log` (exact set depends on the parser output; **Verified** for `import_runs` and `audit_log`, the rest from `ingest`'s call graph).

```http
POST /api/v1/integrations/imports
Authorization: Bearer eyJhbGciOi…
Content-Type: multipart/form-data; boundary=x

--x
Content-Disposition: form-data; name="file"; filename="weekly.nessus"
(binary)
--x
Content-Disposition: form-data; name="source"

nessus
--x
Content-Disposition: form-data; name="engagement_id"

2b7c9e40-0d4f-4a8b-b1f2-6e0c3a9d5f21
--x--
```

```json
{
  "id": "e1c0…", "source": "nessus", "filename": "weekly.nessus", "status": "complete",
  "records_seen": 412, "findings_created": 18, "findings_updated": 377, "assets_created": 0,
  "records_rejected": 17, "reject_reasons": {"below min_severity": 17}, "reject_samples": [],
  "stale_candidates": 6, "findings_marked_absent": 6, "findings_closed_absent": 2,
  "endpoints_created": 0, "inventory_hosts": 0, "inventory_added": 0, "inventory_updated": 0,
  "inventory_unmatched": 0, "engagement_id": "2b7c9e40-0d4f-4a8b-b1f2-6e0c3a9d5f21",
  "test_id": "a3f9…", "dedupe_algorithm": "hash_code", "error": null,
  "started_at": "2026-12-19T09:12:03Z", "finished_at": "2026-12-19T09:12:09Z",
  "content_hash": "4c1d…", "review": null, "review_truncated": false
}
```

`status` is one of `ImportStatus` (`running`, `complete`, `failed`, `preview`); `dedupe_algorithm` one of `services/dedupe.py` `ALGORITHMS`. Status codes: 201 (also for a parse failure: `status: "failed"`, `error` set); 401; 403; 409 (`skip_records` with a `review_hash` of another file); 413 (file over the cap); 422 (empty file, unknown `source`, bad `min_severity`, `absence_threshold` outside 0-30, malformed `skip_records`). Behind the console this is a background job (202 first).

### 4. Create a ticket — `POST /api/v1/tickets`

| Item | Value |
|---|---|
| Handler | `create_ticket` · `POST /api/v1/tickets` |
| Auth / permission | Bearer or API key · `ticket:write` · `TenantSession` |
| Body | `TicketCreate`: `title` (1-500, required); `ticket_type` (default `remediation`; since 0.93.0 a `Literal` of the `TicketType` values, before a free string); `priority` (default `medium`; `critical|high|medium|low` since 0.93.0); `description`; `finding_id`, `asset_id`, `business_service_id`, `assigned_team_id`, `assigned_user_id`, `parent_id` (UUIDs); `due_at`, `scheduled_start`, `scheduled_end` (datetimes); `labels` (list); `change_type`, `implementation_plan`, `rollback_plan` |
| Response | 201 `TicketOut` |

Internal flow: `require_internal` (external ITSM is the authority → 409) → with `finding_id`: `session.get(Finding)` + tenant + `finding_visible` (else 404); when `ticket_type` is `remediation`, an open ticket for the finding is **returned as is** (`open_ticket_for_finding`) → `create_ticket` → `next_reference` (`INSERT ticket_counters … ON CONFLICT DO NOTHING`, `SELECT … FOR UPDATE`, increment) → `INSERT tickets`, `ticket_events` → change fields copied → `attach_to_group` for finding tickets → `record` `ticket.create` → commit → `trigger` `ticket.created` → commit.

```http
POST /api/v1/tickets
Authorization: Bearer eyJhbGciOi…
Content-Type: application/json

{"title": "Patch PAN-OS on fw-edge-01", "finding_id": "9a1f…", "priority": "high", "labels": ["kev"]}
```

```json
{
  "id": "61d2…", "reference": "VEYRS-REM-000412", "ticket_type": "remediation", "state": "open",
  "priority": "high", "title": "Patch PAN-OS on fw-edge-01", "description": null, "resolution": null,
  "finding_id": "9a1f…", "vulnerability_id": "c2d4…", "asset_id": "7e3b…",
  "assigned_team_id": null, "assigned_user_id": null, "approver_id": null, "approved_at": null,
  "change_type": null, "scheduled_start": null, "scheduled_end": null,
  "due_at": "2026-12-22T09:00:00Z", "sla_breached": false, "resolved_at": null, "closed_at": null,
  "external_system": null, "external_key": null, "labels": ["kev"],
  "created_at": "2026-12-19T09:20:11Z", "parent_id": "58aa…", "is_group": false,
  "children_total": 0, "children_open": 0, "allowed_transitions": []
}
```

Since 0.93.0 this route returns the same shape as a list row: `_with_group_counts` fills `is_group`, `children_*` and `allowed_transitions` (before, `TicketOut.model_validate(ticket)` left them at their defaults). **Verified.** Status codes: 201 (also when the existing ticket is returned); 401; 403; 404 `finding not found`; 409 (ticketing mode external); 422 (title missing/too long, bad UUID, unknown `ticket_type` or `priority` — before 0.93.0 an over-long `ticket_type` was a 500).

### 5. Update an asset — `PATCH /api/v1/assets/{asset_id}`

| Item | Value |
|---|---|
| Handler | `update_asset` · `PATCH /api/v1/assets/{asset_id}` |
| Auth / permission | Bearer or API key · `asset:write` · `TenantSession` · team scope |
| Body | `AssetUpdate` — all optional, only **sent** fields apply (`exclude_unset`): `name` (1-255), `asset_type`, `hostname`, `fqdn`, `ip_addresses`, `operating_system`, `os_version`, `owner_id`, `team_id`, `department_id`, `business_service_id`, `criticality`, `data_classification`, `exposure`, `environment`, `location`, `compensating_controls`, `tags`, `attributes`, `is_active`. Since 0.93.0 the enum fields are validated like `AssetCreate` and an explicit `null` on a NOT NULL field is a 422 (`AssetUpdate._not_null`). |
| Response | 200 `AssetDetail` |

Internal flow: `_get_asset` (`session.get`, tenant, `deleted_at`, `asset_visible` → 404) → `_check_refs` (owner, team, department and business service must be this tenant's, else 422; 0.93.0) → snapshot `before` → `setattr` each sent field → flush → if any of `criticality`, `data_classification`, `exposure`, `environment`, `business_service_id`, `compensating_controls` changed: `SELECT` open findings of the asset and `rescore_findings` → `record` `asset.update` with `diff` → commit (the `before_commit` session hook moves open findings to the new owner when `team_id`/`owner_id` changed) → refresh → `_detail`.

```http
PATCH /api/v1/assets/7e3b…
Authorization: Bearer eyJhbGciOi…
Content-Type: application/json

{"criticality": "critical", "exposure": "internet", "tags": ["perimeter"]}
```

```json
{
  "id": "7e3b…", "name": "fw-edge-01", "asset_type": "firewall", "external_id": null,
  "hostname": "fw-edge-01", "fqdn": null, "ip_addresses": ["192.0.2.10"], "operating_system": "PAN-OS",
  "os_version": "11.1.0", "owner_id": null, "team_id": "4f6a…", "department_id": null,
  "business_service_id": null, "criticality": "critical", "data_classification": "internal",
  "exposure": "internet", "environment": "production", "location": null, "tags": ["perimeter"],
  "compensating_controls": [], "source": "manual", "is_active": true,
  "first_seen_at": "2026-11-02T08:00:00Z", "last_seen_at": "2026-12-19T06:00:00Z",
  "created_at": "2026-11-02T08:00:00Z", "team_name": "Network", "owner_name": null,
  "department_name": null, "synced": null, "products": [], "open_findings": 3, "max_risk_score": 97.5
}
```

`firewall` and `internet` are members of `AssetType` / `Exposure` (`models/assets.py`). Status codes: 200; 401; 403; 404 `asset not found` (missing, deleted, other tenant, outside team scope); 422 (bad UUID, `name` empty or null, unknown enum value, an owner/team/department/business service of another tenant). Foreign-key ids are checked against the tenant by `_check_refs` on create and update since 0.93.0 (test: `test_asset_refs_tenant.py`).

### 6. Module endpoint: open a case — `POST /api/v1/cases`

| Item | Value |
|---|---|
| Handler | `create_case` · `POST /api/v1/cases` |
| Auth / permission | Bearer or API key · module `cases` enabled (404 `module_disabled` otherwise; it depends on `detection`) · `case:write` · `TenantSession` |
| Body | `CaseCreate`: `title` (1-500, required); `description` (≤50,000, default ""); `severity` ∈ `informational|low|medium|high|critical` (default `medium`); `priority` ∈ `P1..P4` (default from severity); `tlp` ∈ `TLP:CLEAR|GREEN|AMBER|AMBER+STRICT|RED` (default `TLP:AMBER`); `pap` ∈ `PAP:CLEAR|GREEN|AMBER|RED` (default `PAP:AMBER`); `tags` (≤30); `team_id`, `assignee_id` (UUID); `entities` (≤100 dicts `{type, value}`); `alert_ids` (≤200 UUIDs) |
| Response | 201 `dict` from `serialize` (`full=True`) |

Internal flow: `create_case`: re-binds the tenant, validates title/severity/priority/TLP/PAP (`CaseError` → 422), default team from `get_settings`, `_team_ok` (team must belong to the tenant), `_next_number` (`pg_advisory_xact_lock` + `MAX(number)+1`), `apply_sla` (default medium: ack 240 min, resolve 4,320 min), `INSERT cases`, `event` (`case_events`), optional `assign`, `_soar` (`case.created` to SOAR) → for each alert `add_link` (`case_links`, `link_case`) → `_audit` `case.create` → commit.

```http
POST /api/v1/cases
Authorization: Bearer eyJhbGciOi…
Content-Type: application/json

{"title": "Brute force against VPN", "severity": "high", "tags": ["vpn"],
 "entities": [{"type": "ip", "value": "203.0.113.45"}]}
```

```json
{
  "id": "0c55…", "number": 128, "title": "Brute force against VPN", "severity": "high",
  "priority": "P2", "status": "new", "resolution": null, "owner_id": "0e8f…", "owner_label": "jdoe",
  "assignee_id": null, "assignee_label": null, "team_id": null, "tlp": "TLP:AMBER", "pap": "PAP:AMBER",
  "tags": ["vpn"], "source_kind": "manual", "entities": [{"type": "ip", "value": "203.0.113.45"}],
  "auto_grouped": false, "ack_due_at": "2026-12-19T10:20:00+00:00",
  "resolve_due_at": "2026-12-20T09:20:00+00:00", "acknowledged_at": null, "resolved_at": null,
  "sla_ack_breached": false, "sla_resolve_breached": false, "sla_overdue": false,
  "escalation_level": 0, "merged_into_id": null, "created_at": "2026-12-19T09:20:00+00:00",
  "updated_at": "2026-12-19T09:20:00+00:00", "last_activity_at": "2026-12-19T09:20:00+00:00",
  "description": "", "evidence": {}, "source_id": null, "resolution_note": null, "closed_at": null,
  "escalated_at": null, "created_by_label": "jdoe",
  "transitions": ["closed", "in_progress", "on_hold", "resolved"]
}
```

`owner_label` is the principal label (an e-mail address for users; shown here as `jdoe`). Status codes: 201; 401; 403 `missing permission: case:write`; 404 `module_disabled`; 422 (pydantic `Literal` violations, or `CaseError`: unknown team/user/link kind); `CaseError` may carry another status (`exc.status`, `_err`).

## Related generated pages

dev-endpoints.html (all operations, request gates, permission map) · dev-frontend.html · `veyrs.api.v1` · `veyrs.security` · [Database architecture](database.md) · [Code reference guide](code-reference.md)
