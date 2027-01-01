---
title: Sequence diagrams
purpose: Show the exact call order, decisions and failure responses of the six interactions that define VEYRS behaviour at runtime.
scope: Password login with MFA and token refresh, API key authentication, tenant session binding, agent job claim and result, scan import, and the AI gateway decision.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/auth.py, backend/veyrs/security/auth.py, backend/veyrs/security/deps.py, backend/veyrs/security/lockout.py, backend/veyrs/security/ratelimit.py, backend/veyrs/db.py, backend/veyrs/cli.py, backend/veyrs/security/agent_auth.py, backend/veyrs/services/agents.py, backend/veyrs/api/v1/agents.py, backend/veyrs/api/v1/integrations.py, backend/veyrs/services/importers/__init__.py, backend/veyrs/services/importers/base.py, backend/veyrs/services/ai/gateway.py, integrations/veyrs-agent/veyrs_agent.py, install.sh, veyrs-setup.sh, docker/initdb.d/10-app-role.sh]
related: [architecture/data-flows.md, architecture/overview.md, security/authentication.md]
---

# Sequence diagrams

Participants use the names of the code (`get_principal`, `set_tenant`, `claim_next`). Tests that exercise the same behaviour are named where they exist. Request-independent flows (feeds, SLA sweep) are in [data flows](data-flows.md).

## 1. Password login, MFA and refresh

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant RL as RateLimitMiddleware
  participant A as auth.login
  participant DB as PostgreSQL
  participant X as Directory or RADIUS
  participant M as MFA delivery
  C->>RL: POST /api/v1/auth/login with identifier, password, organization
  RL->>RL: per-IP budget on auth paths, 10 per minute
  RL->>A: pass
  A->>DB: select user by e-mail or username, join organization
  Note over A,DB: users is a credential-keyed table, readable before a tenant is bound
  alt no local user
    A->>X: just-in-time provision if the tenant enables it
  end
  A->>A: unknown user, or lockout.retry_after for this account and source, gives the same 401 body
  A->>A: local Argon2 verify first
  opt local check failed and not a platform admin
    A->>X: directory bind or RADIUS Access-Request
  end
  alt password wrong
    A->>DB: lockout.charge per source and per account, auth_events row
    A-->>C: 401 generic
  else password right and MFA enabled and no code sent
    A->>M: send code now if method is e-mail or Telegram
    A-->>C: 401 error mfa_required with method, no attempt spent
    C->>A: POST /auth/login again with mfa_code
    A->>A: TOTP with replay guard on mfa_last_step, or recovery code, or delivered code
  end
  alt second factor wrong
    A->>DB: lockout.charge, auth_events bad_mfa
    A-->>C: 401 generic
  else ok
    A->>DB: lockout.succeeded, rehash local password if parameters changed, last_login_at
    A->>DB: effective_permissions: bind tenant, read roles
    A->>DB: insert refresh_tokens row, new family for this sign-in, hash only
    A->>DB: auth_events success row, commit
    A-->>C: 200 access_token JWT, refresh_token, permissions
  end
  C->>A: POST /auth/refresh with refresh_token
  A->>DB: find by SHA-256 of token
  alt unknown token
    A-->>C: 401
  else already revoked
    A->>DB: revoke every token in the family, reuse_detected
    A-->>C: 401
  else expired
    A->>DB: revoke, expired
    A-->>C: 401
  else user or organization inactive, MFA or password policy unmet
    A->>DB: revoke, reason in auth_events
    A-->>C: 401
  else valid
    A->>DB: revoke old, insert new token in the same family
    A-->>C: 200 new token pair
  end
```

**Legend.** Solid arrows are calls, dashed arrows are responses, `Note` boxes explain the data-access rule. `alt`/`opt` blocks are the branches. Participant `A` is `api/v1/auth.py`. Defaults: access token 30 minutes in code (`access_token_minutes`; `install.sh` writes 60 into `.env`), refresh token 14 days (`refresh_token_days`). Lockout (`SOURCE_FREE`, `ACCOUNT_THRESHOLD`: `security/lockout.py:52-58`): per account and source, 5 free failures, then a wait of 30 s doubling to 15 minutes; per account, 20 counted failures (which needs at least four sources) lock it for 1 minute doubling to 1 hour. `veyrs unlock --email` clears both layers; there is no API or console action for it. Not drawn: the RADIUS Access-Challenge round, the enrolment-only token an organization that requires MFA gives an account without one, and the password-change token for an expired password.

Design points visible in the sequence:

- The 401 body is identical for unknown user, wrong password, locked, inactive and disabled organization, and a missing user still burns an Argon2 verification so timing does not reveal existence (`api/v1/auth.py:540`).
- When the same identifier exists in several tenants and no slug is supplied, only the local passwords are compared (a directory belongs to one tenant and must not receive a password typed for another), and VEYRS reveals the candidate slugs only after the password has been proven for more than one of them (HTTP 409 `organization_required`).
- An MFA challenge is not charged to the lockout budget; a wrong code is. Password failures and MFA failures share one budget on purpose (`_spend_attempt`, `api/v1/auth.py:181-188,626-671`).
- If the MFA secret cannot be decrypted (key rotated), login fails closed rather than falling back to password only (`api/v1/auth.py:649-663`).
- A directory login never writes a local password hash (`api/v1/auth.py:685-694`).
- Refresh-token reuse revokes only the family of that sign-in, not every session of the user (`_issue`, `api/v1/auth.py:96-116`).
- Permissions are not trusted from the token afterwards: every request re-reads them (see sequence 2).

Tests: `tests/test_phase2_core.py::test_refresh_rotates_and_reuse_kills_the_family`, `tests/test_phase24_mfa.py`, `tests/test_login_error_message.py`. Status: Verified (code and tests read; not replayed against a running system).

## 2. API key and bearer authentication on a normal request

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant RL as RateLimitMiddleware
  participant GP as get_principal
  participant DB as PostgreSQL
  participant S as scope
  participant R as Route with require
  C->>RL: GET /api/v1/findings with X-API-Key or Authorization Bearer
  RL->>RL: key = verified JWT subject, or API key id once verified in this process, else client IP, 240 per minute
  RL->>GP: pass
  alt X-API-Key present
    GP->>GP: split veyrs_prefix_secret, malformed gives 401
    GP->>DB: select api_keys where prefix = p
    Note over GP,DB: api_keys is credential-keyed, tenant not yet bound
    GP->>GP: record usable and Argon2 verify of the secret
    GP->>DB: last_used_at = now
    GP->>DB: creator active, same organization, organization active
    GP->>GP: Principal kind apikey, scopes narrowed to the creator's current permissions, no team narrowing
  else Bearer JWT
    GP->>GP: decode HS256, check audience veyrs:access, subject, org
    GP->>DB: load user, organization, check active, token_version current
    GP->>DB: effective_permissions, bind tenant, union of role permissions
    GP->>S: resolve_for_user: team scope from role grants
    GP->>GP: Principal kind user
  end
  GP->>DB: set_tenant(organization_id)
  GP->>S: enforce_route_policy by router tag
  S-->>GP: allowed, or 403 for a restricted principal on an estate-wide router
  GP->>R: Principal
  R->>R: require checks every permission string, else 403
  R-->>C: 200 or error, X-Correlation-ID header
```

**Legend.** Same conventions as above. `GP` is `security/deps.get_principal`. The rate-limit key is derived from the request headers, never from `request.state`, because middleware runs before the dependency that would set it: a bearer token is decoded (signature, audience, expiry; no database), an API key counts as itself only after `get_principal` has verified it once in this worker (`remember_api_key`), otherwise the client address is used (`security/ratelimit.py:171-214`). Not drawn: a token carrying the `mfa_enroll` or `password_change` scope gets an empty permission set and reaches only its few routes (`ENROLLMENT_ROUTES`, `PASSWORD_CHANGE_ROUTES`).

Properties:

- Permissions come from the database on every request, so a revoked role takes effect immediately, not at token expiry (`security/deps.py:173-180`).
- A token minted for another tenant is treated as forgery, for every user (`security/deps.py:156-159`); the exception for a superuser was removed in 0.93.0 (SEC-17).
- Logout, password change, MFA reset, deactivation and deletion bump `users.token_version`, so every access token issued before dies at the next request (`security/deps.py:142-154`).
- An API key acts for its creator (0.93.0, SEC-03): it is refused once the creator is deactivated, deleted or moved, and holds at most the creator's current permissions unless the creator is a superuser (`security/deps.py:209-222`).
- API keys are never narrowed by team scope: an importer that silently saw a third of the estate would close findings it merely could not observe (`security/deps.py:59-61`).
- An agent token is rejected here: it uses another scheme word (`veyrsagent`, `security/auth.py:198`), so `split_api_key` fails on it (`security/auth.py:178-182`).

Tests: `tests/test_phase10_hardening.py::test_a_token_from_one_tenant_cannot_read_another`, `tests/test_phase26_scope.py`. Status: Verified (code and tests read).

## 3. Tenant session binding (RLS)

```mermaid
sequenceDiagram
  autonumber
  participant R as Request handler
  participant D as deps.get_principal and tenant_session
  participant SA as SQLAlchemy Session
  participant EV as after_begin listener
  participant PG as PostgreSQL with RLS
  R->>D: dependency resolution
  D->>SA: get_session: new Session from pool
  D->>SA: set_tenant(org)
  SA->>SA: session.info veyrs_tenant = org
  SA->>PG: SELECT set_config veyrs.current_org, org, true
  Note over SA,PG: true means transaction-local: dies at COMMIT or ROLLBACK
  R->>SA: SELECT * FROM findings
  SA->>PG: query, no organization filter written
  PG->>PG: policy: organization_id = current_setting veyrs.current_org
  PG-->>R: only this tenant's rows
  R->>SA: commit
  SA->>PG: COMMIT, setting discarded
  R->>SA: next query in the same request
  SA->>EV: new transaction begins
  EV->>PG: set_config again from session.info
  PG-->>R: still only this tenant's rows
  R->>SA: close, connection returns to pool with no tenant
  Note over R,PG: A query on an unbound session matches no rows
```

**Legend.** `D` bundles two dependencies in `security/deps.py`. The policy text is `organization_id::text = NULLIF(current_setting('veyrs.current_org', true), '')` (`cli.py:90-92`). Four credential-keyed tables (`users`, `refresh_tokens`, `api_keys`, `exec_agents`) use a variant that also matches when no tenant is bound, which is what lets login find a user before knowing the tenant.

Why each step exists:

- **Transaction-local** so a pooled connection cannot carry one request's tenant into another (`db.py:63-81`).
- **`after_begin` re-bind** because a `commit()` ends the transaction; without it, handlers that create a ticket, commit, and then fire a workflow read zero rows (`db.py:88-93`).
- **Fail closed**: no tenant means no rows, not all rows.
- **Not a superuser**: a PostgreSQL superuser or a role with `BYPASSRLS` ignores the policies silently. `veyrs-setup.sh` refuses an external role that is either; `install.sh` creates a plain `LOGIN` role (PostgreSQL's default is `NOSUPERUSER NOBYPASSRLS`) and does not inspect a role that already exists; the Compose init script creates it with explicit `NOSUPERUSER ... NOBYPASSRLS` (`docker/initdb.d/10-app-role.sh`). `tests/test_audit_rls.py::test_the_suite_is_not_running_as_a_role_that_bypasses_rls` guards the test suite.
- **Background jobs** bind per tenant in a loop (`services/intel_pipeline.py`) and restore the binding that was in force on entry.

Tests: `tests/test_audit_rls.py`, `tests/test_phase15_unified_ingest.py::test_tenant_isolation_holds_for_the_new_tables`, `tests/test_phase16_agents.py::test_agents_and_jobs_are_invisible_across_tenants`. Status: Verified (policy and binding code and tests read; the live schema export in `site/devref/data/schema.json` shows RLS forced on 237 of 266 relations; the other 29 are global reference data and installation-wide tables, for example `organizations`, `roles` and `cve`, skipped by `init_db` because they are in `RLS_TABLES_SKIP`, have no `organization_id`, or have a nullable one, `cli.py:64,337-362`).

## 4. Agent job claim, lease and result

```mermaid
sequenceDiagram
  autonumber
  participant Op as Operator
  participant API as VEYRS API
  participant DB as PostgreSQL
  participant Ag as veyrs-agent
  participant Sc as Scanner binary
  Op->>API: POST /agents/jobs tool, target, optional agent
  API->>API: active scanning on, tool enabled, authorise_target
  API->>DB: insert agent_jobs state queued
  opt every 60 s
    Ag->>API: POST /agents/self/heartbeat with tools and version
    API->>DB: agent online, tools declared
    API-->>Ag: status, active_scanning flag
  end
  loop every poll interval, 15 s default, 5 s in the shipped unit
    Ag->>API: POST /agents/self/jobs/claim
    Note over API,DB: X-Agent-Token checked, tenant bound to the agent's organization
    API->>DB: select queued jobs FOR UPDATE SKIP LOCKED, priority then age
    API->>API: re-check enabled tool and authorise_target for this agent
    API->>DB: state leased, lease_token, lease_expires_at, attempts plus 1
    API-->>Ag: 200 job and lease_token, or 204 no work
  end
  Ag->>Ag: re-check own allowlist, build argv locally, no shell
  Ag->>Sc: execute
  loop while scanning
    Ag->>API: POST /jobs/id/events, header X-Agent-Lease
    API->>DB: verify_lease, append events, leased becomes running
    Ag->>API: POST /jobs/id/lease, header X-Agent-Lease
    API->>DB: lease_expires_at = now plus lease_seconds
  end
  Sc-->>Ag: output file
  Ag->>API: POST /jobs/id/result raw body, scanner, exit_code, X-Agent-Lease, X-Agent-Scan-Stats
  API->>DB: verify_lease, check size and coverage
  API->>API: run_import as in sequence 5, close_absent only if coverage attested
  API->>DB: job succeeded or failed, lease cleared, audit row
  API-->>Ag: job state, import_run_id, counts
  Note over API,DB: If the agent dies, the next hourly maintenance run (or POST /agents/maintenance/reap) reaps the lease
```

**Legend.** `Op` can be a person or a script with `agent:write`. The agent holds no user permissions; every self route needs the agent token and, for writes to a job, the lease token returned once at claim, sent in `X-Agent-Lease` only: the old `?lease_token=` query parameter is no longer read, so a lease token never lands in proxy access logs (`lease_token`, `security/agent_auth.py`).

Failure and edge behaviour:

| Situation | Result | Source |
|---|---|---|
| Disabled agent | 403 (not 401), so the agent can tell "rotate token" from "switched off" | `security/agent_auth.py:51-59` |
| Wrong or stolen lease token | Refused: only the current holder may write; terminal jobs refuse writes | `verify_lease`, `services/agents.py:778-787` |
| Lease expires | Requeued while `attempts < max_attempts`, else `expired`; by the hourly `veyrs maintenance` (while the `agents` module is on) or the reap endpoint | `services/agents.py:1294-1330`, `services/tick.py:157-168` |
| Empty result with no coverage statistics | Refused as a blind scanner; an empty result with attested coverage is accepted and may close findings | `api/v1/agents.py:337-375`, `services/agents.py:909` |
| Non-zero exit with no output | Job `failed`, no import | `services/agents.py:1055-1119` |
| Result larger than 64 MB | Refused; split the scan | `services/agents.py:57` |

Tests: `tests/test_phase16_agents.py` (claim, lease, expiry, tenant isolation, end to end over HTTP), `tests/test_phase16_runner.py`. Status: Verified (server code, agent code and tests read).

## 5. Scan import

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant API as POST /integrations/imports
  participant RI as importers.run_import
  participant P as Parser
  participant IN as base.ingest
  participant CO as correlation
  participant EN as engagements
  participant DB as PostgreSQL
  C->>API: multipart file, source, engagement_id, options
  API->>API: require importer:write, read body into memory, 128 MB cap
  API->>RI: payload, options, actor
  RI->>DB: insert import_runs status running, content hash
  RI->>P: get_parser(source) or detect_format
  alt unparseable
    P-->>RI: ParserError
    RI->>DB: run status failed with reason
    RI-->>API: failed run, still persisted
  else parsed
    P-->>RI: ScanRecord list
    RI->>IN: records, scanner
    IN->>EN: resolve_scope: engagement and test
    loop each record
      IN->>IN: reject if no title, below min_severity, or asset not resolvable
      IN->>CO: resolve vulnerability, installation
      IN->>IN: dedupe.resolve_identity
      IN->>CO: ensure_finding: create, update or reopen
      IN->>EN: record_sighting
      IN->>CO: process_finding: score, assign, SLA, auto-ticket, workflow
    end
    IN->>EN: reconcile_test: mark absent, close past threshold
    IN-->>RI: ImportResult counters
    RI->>DB: run complete with counts and reject samples
  end
  API->>DB: audit import.run, commit
  API-->>C: 201 ImportRun
```

**Legend.** Conventions as above. All DB writes happen on the tenant-bound session (sequence 3). With `dry_run` the route runs the whole import and then rolls the session back, audit row included, so a preview leaves nothing behind (`api/v1/integrations.py:233-345`). Parse failures are stored as failed runs so the operator can see later why a file was rejected.

Tests: `tests/test_phase15_parsers.py`, `tests/test_phase15_unified_ingest.py`, `tests/test_phase8_integrations.py`. Status: Verified (code and tests read).

## 6. AI gateway decision

```mermaid
sequenceDiagram
  autonumber
  participant U as User
  participant API as api/v1/ai
  participant CAP as capabilities
  participant GW as gateway.invoke
  participant G as guardrails
  participant PR as Provider
  participant DB as PostgreSQL
  U->>API: POST /ai/... question
  API->>API: require ai permission
  API->>CAP: build grounded facts from tenant data the user may read
  CAP->>GW: AiRequest capability, prompt, facts, classification
  GW->>DB: load ai_policies, or restrictive defaults
  alt ai module off, capability disabled, permission missing, over size or daily budget
    GW->>DB: ai_audit_log decision blocked
    GW-->>U: allowed false, block_reason
  else within policy
    GW->>G: sanitize: secrets, PII, injection
    alt injection and block_on_injection
      GW->>DB: ai_audit_log blocked
      GW-->>U: blocked
    else clean
      GW->>DB: select enabled providers, order by default, internal first
      GW->>GW: classification ceiling and allow-lists per provider
      alt none eligible
        GW->>PR: deterministic provider, no network
        GW->>DB: ai_audit_log degraded
      else provider chosen
        opt external provider
          GW->>G: redact internal addresses
        end
        GW->>PR: complete over HTTPS
        alt provider error
          GW->>PR: deterministic fallback
          GW->>DB: audit degraded, provider last_error
        else answer
          GW->>DB: audit allowed with tokens, duration, redactions
        end
      end
      GW->>G: scan_output for leaked secrets
      GW-->>API: AiResult text, decision, provider, redactions
      API-->>U: answer labelled degraded when applicable
    end
  end
```

**Legend.** `alt` branches are mutually exclusive outcomes; every outcome writes one `ai_audit_log` row (the audit write for a clean answer happens in `_finish`). Participant `PR` is any provider class in `services/ai/providers.py`. Facts are assembled by VEYRS before the call: the model supplies wording, not data.

Tests: `tests/test_phase6_ai.py` (default policy forbids external providers, confidential data cannot reach an external provider, degraded mode with no provider, provider failure, injection blocks, daily limit). The test suite uses the deterministic provider only and never reaches a real model. Status: Verified (gateway code and tests read).

## Sources

- `backend/veyrs/api/v1/auth.py:96-893`, `security/auth.py`, `security/deps.py`, `security/lockout.py`, `security/ratelimit.py`
- `backend/veyrs/db.py`, `cli.py:64-97,337-362`
- `backend/veyrs/security/agent_auth.py`, `services/agents.py`, `api/v1/agents.py:247-489`, `integrations/veyrs-agent/veyrs_agent.py`
- `backend/veyrs/api/v1/integrations.py`, `services/importers/__init__.py`, `importers/base.py`
- `backend/veyrs/services/ai/gateway.py`
